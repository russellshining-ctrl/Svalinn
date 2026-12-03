#![forbid(unsafe_code)]
use super::service::Host;
use anyhow::{Result, ensure};
use edr_behavior::chain::{AllowContext, Observation, risk, tactic};
use edr_ipc::{Code, Command, Incident, Reply, TelemetryRow};
use edr_telemetry::Store;
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use uuid::Uuid;
pub(super) struct Forensics {
    pub db: Mutex<Store>,
    tx: mpsc::SyncSender<Option<Observation>>,
    pub drops: Arc<AtomicU64>,
    // Keep key-name-only registry gaps disjoint from all transport, queue,
    // storage and other sensor failures. Global health still counts both.
    pub unnamed_registry: Arc<AtomicU64>,
    pub etw_active: std::sync::atomic::AtomicBool,
    session: Uuid,
    pub dir: PathBuf,
    pub net: Mutex<crate::contain::Network>,
    pub drill: Mutex<(String, u32, u32)>,
}
fn envnum<T: std::str::FromStr>(key: &str, default: T) -> Result<T> {
    match std::env::var(key) {
        Ok(v) => v.parse().map_err(|_| anyhow::anyhow!("invalid {key}")),
        Err(std::env::VarError::NotPresent) => Ok(default),
        Err(e) => Err(e.into()),
    }
}
const ALLOW_BYTES: usize = 16 * 1024;
fn read_allow(p: &Path) -> Result<Option<Vec<u8>>> {
    match std::fs::symlink_metadata(p) {
        Ok(_) => {
            ensure!(
                super::vault::plain(p)?.is_file(),
                "invalid allow context file"
            );
            let mut bytes = vec![];
            std::fs::File::open(p)?
                .take(ALLOW_BYTES as u64 + 1)
                .read_to_end(&mut bytes)?;
            ensure!(bytes.len() <= ALLOW_BYTES, "allow list too large");
            Ok(Some(bytes))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}
impl Forensics {
    pub fn open(root: &Path) -> Result<(Self, mpsc::Receiver<Option<Observation>>)> {
        let dir = root.join("forensics-v1");
        edr_approval::private_directory(&dir)?;
        let allow = read_allow(&dir.join("allow.json"))?
            .map(|b| serde_json::from_slice(&b))
            .transpose()?
            .unwrap_or_default();
        for name in [
            "events.sqlite",
            "events.sqlite-journal",
            "events.sqlite-wal",
            "events.sqlite-shm",
        ] {
            let p = dir.join(name);
            if std::fs::symlink_metadata(&p).is_ok() {
                ensure!(
                    super::vault::plain(&p)?.is_file(),
                    "unsafe telemetry database"
                )
            }
        }
        let db = Store::open(
            &dir.join("events.sqlite"),
            envnum("SVALINN_TELEMETRY_DAYS", edr_telemetry::DEFAULT_DAYS)?,
            envnum("SVALINN_TELEMETRY_BYTES", edr_telemetry::DEFAULT_BYTES)?,
            allow,
        )?;
        let net = Mutex::new(crate::contain::Network::open(&dir)?);
        let (tx, rx) = mpsc::sync_channel(1024);
        Ok((
            Self {
                db: Mutex::new(db),
                net,
                drill: Mutex::new(("NotRun".into(), 0, 0)),
                tx,
                drops: Arc::default(),
                unnamed_registry: Arc::default(),
                etw_active: false.into(),
                session: Uuid::new_v4(),
                dir,
            },
            rx,
        ))
    }
    pub fn submit(&self, e: Observation) {
        if self.tx.try_send(Some(e)).is_err() {
            self.drops.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub fn stop(&self) {
        let _ = self.tx.send(None);
    }
    fn incident(db: &Store, id: Uuid) -> Result<Incident> {
        let (first, last, count, weight) = db.summary(id)?;
        Ok(Incident {
            incident_id: id,
            first,
            last,
            count,
            risk: risk(weight).into(),
            dwell_secs: db.dwell(id)?,
        })
    }
    pub fn allow_binding(&self, target: &str) -> Result<String> {
        use sha2::{Digest, Sha256};
        let existing = read_allow(&self.dir.join("allow.json"))?.unwrap_or_default();
        let mut h = Sha256::new();
        h.update(b"allowlist-v1\0");
        h.update(&existing);
        h.update(b"\0");
        h.update(target.as_bytes());
        Ok(format!("{:x}", h.finalize()))
    }
    pub fn apply_allow(&self, ctx: AllowContext) -> Result<()> {
        ensure!(ctx.valid(), "invalid allowlist context");
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("telemetry lock unavailable"))?;
        db.update_allow(ctx, |entries| {
            let bytes = serde_json::to_vec(entries)?;
            ensure!(bytes.len() <= ALLOW_BYTES, "allow list too large");
            let mut tmp = tempfile::NamedTempFile::new_in(&self.dir)?;
            tmp.write_all(&bytes)?;
            tmp.as_file().sync_all()?;
            tmp.persist(self.dir.join("allow.json"))?;
            Ok(())
        })
    }
    pub fn query(&self, c: &Command) -> edr_ipc::Result<Reply> {
        let mut db = self.db.lock().map_err(|_| Code::IpcUnavailable)?;
        self.query_locked(c, &mut db).map_err(|e| {
            if e.is::<edr_telemetry::InvalidQuery>() {
                Code::IpcInvalidParams
            } else if let Some(code) = e.downcast_ref::<Code>() {
                *code
            } else {
                Code::InternalError
            }
        })
    }
    fn query_locked(&self, c: &Command, db: &mut Store) -> Result<Reply> {
        let rows = |db: &Store, id: Option<Uuid>, before, limit| -> Result<Vec<TelemetryRow>> {
            Ok(db
                .query(id, before, limit)?
                .into_iter()
                .map(|(seq, incident_id, observation)| TelemetryRow {
                    seq,
                    incident_id,
                    tactic: tactic(&observation.technique).into(),
                    observation,
                })
                .collect())
        };
        let shared = self.drops.load(Ordering::Relaxed);
        let total = shared.saturating_add(self.unnamed_registry.load(Ordering::Relaxed));
        Ok(match c {
            Command::GetSensorHealth {} | Command::GetProcessEvidenceHealth {} => {
                Reply::SensorHealth {
                    dropped: if matches!(c, Command::GetProcessEvidenceHealth {}) {
                        shared
                    } else {
                        total
                    },
                    session: self.session,
                    etw_active: cfg!(windows).then(|| self.etw_active.load(Ordering::Relaxed)),
                }
            }
            Command::QueryTelemetry {
                before,
                limit,
                from_ts,
                to_ts,
                pid,
                keyword,
            } => Reply::Telemetry {
                rows: db
                    .query_filtered(
                        None,
                        *before,
                        *limit,
                        *from_ts,
                        *to_ts,
                        *pid,
                        keyword.as_deref(),
                    )?
                    .into_iter()
                    .map(|(seq, incident_id, observation)| TelemetryRow {
                        seq,
                        incident_id,
                        tactic: tactic(&observation.technique).into(),
                        observation,
                    })
                    .collect(),
                dropped: total,
            },
            Command::GetAttackChain {
                before,
                limit,
                incident_id: id,
            } => {
                let mut rows = rows(db, Some(*id), *before, *limit)?;
                rows.reverse();
                Reply::AttackChainTimeline {
                    incident: Self::incident(db, *id)?,
                    rows,
                }
            }
            Command::ListIncidents { limit } => Reply::Incidents {
                items: db
                    .incidents(*limit)?
                    .iter()
                    .map(|id| Self::incident(db, *id))
                    .collect::<Result<_>>()?,
            },
            Command::SetIncidentFeedback {
                incident_id,
                false_positive,
            } => {
                db.feedback(*incident_id, *false_positive)?;
                Reply::RuleFeedback { rules: db.stats()? }
            }
            Command::GetRuleStats {} => Reply::RuleFeedback { rules: db.stats()? },
            _ => return Err(Code::IpcUnknownMethod.into()),
        })
    }
}
pub(super) fn consume(host: Weak<Host>, rx: mpsc::Receiver<Option<Observation>>) {
    let mut seen = std::collections::HashSet::new();
    let mut cleaned = None;
    let mut drill: Option<Instant> = None;
    let mut ledger_checked = Instant::now();
    loop {
        let e = rx.recv_timeout(Duration::from_secs(1));
        if matches!(e, Ok(None) | Err(mpsc::RecvTimeoutError::Disconnected)) {
            break;
        }
        let Some(h) = host.upgrade() else { break };
        let Some(f) = &h.forensics else { break };
        let now = chrono::Utc::now().timestamp();
        if cleaned.is_none_or(|v: Instant| v.elapsed() >= Duration::from_secs(60)) {
            if let Err(error) = h.dispatch_reconcile(now) {
                eprintln!("network recovery: {error}")
            }
            if let Ok(mut db) = f.db.lock()
                && let Err(error) = db.clean(now)
            {
                eprintln!("telemetry retention: {error}")
            }
            cleaned = Some(Instant::now())
        }
        if h.has_vault() && drill.is_none_or(|d| d.elapsed() >= Duration::from_secs(86400)) {
            if let Err(e) = h.start_drill() {
                eprintln!("restore drill dispatch: {e}");
            }
            drill = Some(Instant::now())
        } else if !h.has_vault() && ledger_checked.elapsed() >= Duration::from_secs(86400) {
            if let Err(e) = h.verify_ledger() {
                eprintln!("approval ledger verification: {e}");
            }
            ledger_checked = Instant::now();
        }
        if let Ok(Some(e)) = e {
            let mut batch = vec![e];
            let mut stopping = false;
            while batch.len() < edr_telemetry::WRITE_BATCH {
                match rx.try_recv() {
                    Ok(Some(next)) => batch.push(next),
                    Err(mpsc::TryRecvError::Empty) => break,
                    Ok(None) | Err(mpsc::TryRecvError::Disconnected) => {
                        stopping = true;
                        break;
                    }
                }
            }
            let stored =
                f.db.lock()
                    .ok()
                    .map(|mut db| db.append_batch(&batch, chrono::Utc::now().timestamp()));
            if let Some(results) = stored {
                for (e, result) in batch.iter().zip(results) {
                    match result {
                        Ok((id, true)) if !seen.contains(&id) => match h.incident_proposal(id, e) {
                            Ok(()) => {
                                if seen.len() >= 8192 {
                                    seen.clear()
                                }
                                seen.insert(id);
                            }
                            Err(error) => eprintln!("incident proposal: {error}"),
                        },
                        Err(_) => {
                            f.drops.fetch_add(1, Ordering::Relaxed);
                        }
                        _ => (),
                    }
                }
            } else {
                f.drops.fetch_add(batch.len() as u64, Ordering::Relaxed);
            }
            if stopping {
                break;
            }
        }
    }
}

#[cfg(test)]
mod allow_tests {
    use super::*;
    use std::fs;

    fn ctx(i: usize) -> AllowContext {
        AllowContext {
            source: "fixture".into(),
            image: "i".repeat(128),
            parent: "p".repeat(128),
            rule: format!("RULE_{i}"),
        }
    }

    #[test]
    fn failed_persist_does_not_publish_and_retry_survives_restart() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let (f, _) = Forensics::open(tmp.path())?;
        let path = f.dir.join("allow.json");
        // Force the real atomic replacement to fail on all platforms without relying on ACLs.
        fs::create_dir(&path)?;
        assert!(f.apply_allow(ctx(0)).is_err());
        assert!(f.db.lock().unwrap().allow_entries().is_empty());
        assert!(path.is_dir());
        fs::remove_dir(&path)?;
        f.apply_allow(ctx(0))?;
        drop(f);
        let (f, _) = Forensics::open(tmp.path())?;
        assert_eq!(f.db.lock().unwrap().allow_entries(), &[ctx(0)]);
        Ok(())
    }

    #[test]
    fn oversize_update_preserves_binding_memory_and_restart() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let (f, _) = Forensics::open(tmp.path())?;
        let path = f.dir.join("allow.json");
        drop(f);
        let mut rules = Vec::new();
        let next = loop {
            rules.push(ctx(rules.len()));
            if serde_json::to_vec(&rules)?.len() > ALLOW_BYTES {
                break rules.pop().unwrap();
            }
        };
        let before = serde_json::to_vec(&rules)?;
        fs::write(&path, &before)?;
        let (f, _) = Forensics::open(tmp.path())?;
        let binding = f.allow_binding("fixture")?;
        assert!(
            f.apply_allow(next)
                .unwrap_err()
                .to_string()
                .contains("too large")
        );
        assert_eq!(f.db.lock().unwrap().allow_entries(), &rules);
        assert_eq!(fs::read(&path)?, before);
        assert_eq!(f.allow_binding("fixture")?, binding);
        drop(f);
        let (f, _) = Forensics::open(tmp.path())?;
        assert_eq!(f.db.lock().unwrap().allow_entries(), &rules);
        Ok(())
    }
}
