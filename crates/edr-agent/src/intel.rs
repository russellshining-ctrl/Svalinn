//! Threat-intelligence inventory, manual/scheduled signed updates, and latest threat queries.
use anyhow::{Context, Result, ensure};
use chrono::Utc;
use edr_behavior::RuleSet;
use edr_ipc::{Code, IntelStatus, Reply, ThreatItem, ThreatKind};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Component, Path, PathBuf},
};

const POLICY_FILE: &str = "intel_policy.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    auto_enabled: bool,
    interval_hours: u16,
    feed: String,
    public_key_path: String,
    last_check_at: Option<i64>,
    last_update_at: Option<i64>,
    next_check_at: Option<i64>,
    state: String,
    last_error: String,
}

impl Default for PolicyFile {
    fn default() -> Self {
        Self {
            auto_enabled: false,
            interval_hours: 24,
            feed: "github-release:latest".into(),
            public_key_path: String::new(),
            last_check_at: None,
            last_update_at: None,
            next_check_at: None,
            state: "NeverRun".into(),
            last_error: String::new(),
        }
    }
}

fn sanitize(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
}

fn valid_path_str(raw: &str) -> bool {
    if raw.is_empty() {
        return true;
    }
    if raw.len() > 2048 || raw.chars().any(char::is_control) {
        return false;
    }
    let p = Path::new(raw);
    p.is_absolute() && !p.components().any(|c| matches!(c, Component::ParentDir))
}

fn valid_feed(raw: &str) -> bool {
    if raw.is_empty() {
        return true;
    }
    if raw.len() > 2048 || raw.chars().any(char::is_control) {
        return false;
    }
    if let Some(tag) = raw.strip_prefix("github-release:") {
        if tag == "latest" {
            return true;
        }
        return tag.strip_prefix("svalinn-staging-").is_some_and(|n| {
            !n.is_empty()
                && n.len() <= 19
                && !n.starts_with('0')
                && n.bytes().all(|b| b.is_ascii_digit())
        });
    }
    if raw.starts_with("https://") {
        return edr_updater::Feed::https(raw).is_ok();
    }
    valid_path_str(raw)
}

pub(crate) struct IntelManager {
    store: PathBuf,
    policy: PolicyFile,
    running: bool,
}

impl IntelManager {
    pub(crate) fn open(store: &Path) -> Self {
        let mut policy = fs::read(store.join(POLICY_FILE))
            .ok()
            .filter(|b| b.len() <= 16_384)
            .and_then(|b| serde_json::from_slice::<PolicyFile>(&b).ok())
            .filter(|p| {
                (1..=168).contains(&p.interval_hours)
                    && valid_feed(&p.feed)
                    && valid_path_str(&p.public_key_path)
            })
            .unwrap_or_default();
        if policy.state == "Running" {
            policy.state = "Failed".into();
            policy.last_error = "Interrupted by daemon restart".into();
        }
        Self {
            store: store.to_owned(),
            policy,
            running: false,
        }
    }

    fn persist(&self) -> Result<()> {
        let mut tmp = tempfile::NamedTempFile::new_in(&self.store)?;
        serde_json::to_writer(&mut tmp, &self.policy)?;
        tmp.as_file().sync_all()?;
        tmp.persist(self.store.join(POLICY_FILE))?;
        Ok(())
    }

    pub(crate) fn save_config(
        &mut self,
        auto_enabled: bool,
        interval_hours: u16,
        feed: String,
        public_key_path: String,
        now: i64,
    ) -> edr_ipc::Result<()> {
        let feed = feed.trim().to_owned();
        let public_key_path = public_key_path.trim().to_owned();
        if !(1..=168).contains(&interval_hours)
            || !valid_feed(&feed)
            || !valid_path_str(&public_key_path)
        {
            return Err(Code::IpcInvalidParams);
        }
        if auto_enabled && (feed.is_empty() || public_key_path.is_empty()) {
            return Err(Code::IpcInvalidParams);
        }
        self.policy.auto_enabled = auto_enabled;
        self.policy.interval_hours = interval_hours;
        self.policy.feed = feed;
        self.policy.public_key_path = public_key_path;
        self.policy.next_check_at = if auto_enabled {
            Some(now + i64::from(interval_hours) * 3600)
        } else {
            None
        };
        self.persist().map_err(|_| Code::InternalError)
    }

    pub(crate) fn due(&self, now: i64) -> bool {
        !self.running
            && self.policy.auto_enabled
            && !self.policy.feed.is_empty()
            && !self.policy.public_key_path.is_empty()
            && self.policy.next_check_at.is_some_and(|t| now >= t)
    }

    pub(crate) fn begin_update(&mut self) -> edr_ipc::Result<(String, String)> {
        if self.running {
            return Err(Code::UpdateBusy);
        }
        if self.policy.feed.is_empty() || self.policy.public_key_path.is_empty() {
            return Err(Code::IpcInvalidParams);
        }
        self.running = true;
        self.policy.state = "Running".into();
        self.policy.last_error.clear();
        let _ = self.persist();
        Ok((
            self.policy.feed.clone(),
            self.policy.public_key_path.clone(),
        ))
    }

    pub(crate) fn finish_update(&mut self, outcome: Result<UpdateOutcome>, now: i64) {
        self.running = false;
        self.policy.last_check_at = Some(now);
        self.policy.next_check_at = if self.policy.auto_enabled {
            Some(now + i64::from(self.policy.interval_hours) * 3600)
        } else {
            None
        };
        match outcome {
            Ok(UpdateOutcome::Updated) => {
                self.policy.state = "Updated".into();
                self.policy.last_update_at = Some(now);
                self.policy.last_error.clear();
            }
            Ok(UpdateOutcome::UpToDate) => {
                self.policy.state = "UpToDate".into();
                self.policy.last_error.clear();
            }
            Err(err) => {
                self.policy.state = "Failed".into();
                self.policy.last_error = sanitize(&err.to_string(), 240);
            }
        }
        let _ = self.persist();
    }

    pub(crate) fn status(&self) -> Reply {
        let stats = edr_updater::inspect(&self.store)
            .ok()
            .flatten()
            .unwrap_or_default();
        let behavior_count = RuleSet::builtin()
            .map(|r| r.summaries().len() as u64)
            .unwrap_or(0);
        Reply::IntelStatus(Box::new(IntelStatus {
            sequence: stats.sequence,
            built_at: stats.built_at,
            expires_at: stats.expires_at,
            yara_count: stats.yara_count,
            ioc_count: stats.ioc_count,
            behavior_count,
            cve_count: stats.cve_count,
            kev_count: stats.kev_count,
            critical_cve_count: stats.critical_cve_count,
            auto_enabled: self.policy.auto_enabled,
            interval_hours: self.policy.interval_hours,
            feed: self.policy.feed.clone(),
            public_key_path: self.policy.public_key_path.clone(),
            state: if self.running {
                "Running".into()
            } else {
                self.policy.state.clone()
            },
            last_check_at: self.policy.last_check_at,
            last_update_at: self.policy.last_update_at,
            next_check_at: self.policy.next_check_at,
            last_error: self.policy.last_error.clone(),
        }))
    }
}

pub(crate) enum UpdateOutcome {
    Updated,
    UpToDate,
}

pub(crate) fn execute_update(
    store: &Path,
    feed: &str,
    public_key_path: &str,
    validator: &Path,
) -> Result<UpdateOutcome> {
    ensure!(valid_feed(feed) && !feed.is_empty(), "FORMAT: invalid feed");
    ensure!(
        valid_path_str(public_key_path) && !public_key_path.is_empty(),
        "FORMAT: invalid public key path"
    );
    let key_bytes = fs::read(public_key_path).context("FORMAT: unreadable public key")?;
    let k: [u8; 32] = key_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("FORMAT: expected raw 32-byte Ed25519 public key"))?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&k)?;
    let src = if let Some(tag) = feed.strip_prefix("github-release:") {
        edr_updater::Feed::github_staging(tag)?
    } else if feed.starts_with("https://") {
        edr_updater::Feed::https(feed)?
    } else {
        edr_updater::Feed::directory(feed)?
    };
    match edr_updater::install(store, &src, &key, validator) {
        Ok(_snap) => Ok(UpdateOutcome::Updated),
        Err(err)
            if err
                .to_string()
                .contains("ROLLBACK: non-increasing sequence") =>
        {
            Ok(UpdateOutcome::UpToDate)
        }
        Err(err) => Err(err),
    }
}

fn behavior_items(limit: usize) -> Vec<ThreatItem> {
    let Ok(rules) = RuleSet::builtin() else {
        return Vec::new();
    };
    let mut rows: Vec<ThreatItem> = rules
        .summaries()
        .into_iter()
        .map(|r| {
            let sev = if r.weight >= 85 {
                "Critical"
            } else if r.weight >= 65 {
                "High"
            } else if r.weight >= 40 {
                "Medium"
            } else {
                "Low"
            };
            ThreatItem {
                kind: ThreatKind::Behavior,
                id: sanitize(&r.reason_code, 128),
                score: format!("Weight {} · {}", r.weight, r.attack_id),
                severity: sev.into(),
                summary: sanitize(&r.summary, 240),
                source: "Svalinn Behavior".into(),
                updated_at: "Built-in".into(),
            }
        })
        .collect();
    rows.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.id.cmp(&b.id)));
    rows.truncate(limit);
    rows
}

fn map_row(row: edr_updater::ThreatRow) -> ThreatItem {
    let kind = match row.kind.as_str() {
        "Cve" => ThreatKind::Cve,
        "Virus" => ThreatKind::Virus,
        _ => ThreatKind::Ioc,
    };
    ThreatItem {
        kind,
        id: row.id,
        score: row.score,
        severity: row.severity,
        summary: row.summary,
        source: row.source,
        updated_at: row.updated_at,
    }
}

pub(crate) fn list_threats(store: &Path, kind: ThreatKind, limit: u16) -> Vec<ThreatItem> {
    let cap = usize::from(limit.clamp(1, edr_ipc::MAX_ITEMS));
    match kind {
        ThreatKind::Behavior => behavior_items(cap),
        ThreatKind::Cve => edr_updater::list_threats(store, "Cve", cap)
            .unwrap_or_default()
            .into_iter()
            .map(map_row)
            .collect(),
        ThreatKind::Virus => edr_updater::list_threats(store, "Virus", cap)
            .unwrap_or_default()
            .into_iter()
            .map(map_row)
            .collect(),
        ThreatKind::Ioc => edr_updater::list_threats(store, "Ioc", cap)
            .unwrap_or_default()
            .into_iter()
            .map(map_row)
            .collect(),
        ThreatKind::All => {
            let db_cap = cap.saturating_sub(cap / 4).max(1);
            let mut out: Vec<ThreatItem> = edr_updater::list_threats(store, "All", db_cap)
                .unwrap_or_default()
                .into_iter()
                .map(map_row)
                .collect();
            let rem = cap.saturating_sub(out.len());
            if rem > 0 {
                out.extend(behavior_items(rem));
            }
            out.truncate(cap);
            out
        }
    }
}

pub(crate) fn now_unix() -> i64 {
    Utc::now().timestamp()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_roundtrip_and_auto_due() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let mut mgr = IntelManager::open(dir.path());
        assert!(!mgr.due(1000));
        // Auto-enabled requires non-empty feed and public key path.
        assert_eq!(
            mgr.save_config(
                true,
                12,
                "github-release:latest".into(),
                String::new(),
                1000
            ),
            Err(Code::IpcInvalidParams)
        );
        let key = dir.path().join("fixture.pub");
        mgr.save_config(
            true,
            6,
            "github-release:latest".into(),
            key.to_string_lossy().into(),
            1000,
        )?;
        assert!(!mgr.due(1000 + 3600));
        assert!(mgr.due(1000 + 6 * 3600));

        // Reload from disk preserves settings.
        let reloaded = IntelManager::open(dir.path());
        assert!(reloaded.policy.auto_enabled);
        assert_eq!(reloaded.policy.interval_hours, 6);
        assert_eq!(reloaded.policy.feed, "github-release:latest");
        assert!(reloaded.due(1000 + 6 * 3600));
        Ok(())
    }

    #[test]
    fn behavior_threat_list_populated() {
        let dir = tempfile::tempdir().unwrap();
        let rows = list_threats(dir.path(), ThreatKind::Behavior, 50);
        assert!(!rows.is_empty());
        assert!(rows.iter().all(|r| r.kind == ThreatKind::Behavior));
    }
}
