use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use edr_core::Manifest;
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde::Deserialize;
use std::{
    fs,
    path::{Path, PathBuf},
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    active: u64,
    last_sequence: u64,
}

pub(crate) struct Intel {
    pub dir: PathBuf,
    pub db: Connection,
    pub seq: u64,
    pub valid_from: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}
impl Intel {
    pub fn open(store: &Path) -> Result<Self> {
        let st: State = serde_json::from_slice(
            &fs::read(store.join("state.json")).context("STORE: missing committed state")?,
        )?;
        ensure!(
            st.active > 0 && st.active == st.last_sequence,
            "STORE: inconsistent state"
        );
        let dir = store.join("versions").join(st.active.to_string());
        let m = Manifest::parse_contract(&fs::read(dir.join("manifest.json"))?)?;
        let now = Utc::now();
        let valid_from = DateTime::parse_from_rfc3339(&m.built_at)?.to_utc();
        let expires_at = DateTime::parse_from_rfc3339(&m.expires_at)?.to_utc();
        ensure!(
            m.sequence == st.active && valid_from <= now && now < expires_at,
            "STORE: inactive or expired manifest"
        );
        let db = Connection::open_with_flags(
            dir.join("threat_intel.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_ONLY,
        )?;
        db.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON")?;
        let seq: String =
            db.query_row("SELECT value FROM db_meta WHERE key='sequence'", [], |r| {
                r.get(0)
            })?;
        ensure!(
            seq == st.active.to_string(),
            "STORE: database sequence mismatch"
        );
        Ok(Self {
            dir,
            db,
            seq: st.active,
            valid_from,
            expires_at,
        })
    }
    pub fn ioc(&self, kind: &str, value: &str) -> Result<Option<String>> {
        let row: Option<(Option<String>, String)> = self
            .db
            .query_row(
                "SELECT expires_at,source FROM iocs WHERE ioc_type=? AND value=?",
                [kind, value],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((expiry, source)) = row else {
            return Ok(None);
        };
        if let Some(t) = expiry
            && DateTime::parse_from_rfc3339(&t).context("IOC: invalid expiry")? <= Utc::now()
        {
            return Ok(None);
        }
        Ok(Some(source))
    }
}
/// Exact ASCII domain IOC lookup only; this does not observe network activity.
pub fn lookup_domain(store: &Path, domain: &str) -> Result<Option<String>> {
    let d = domain.strip_suffix('.').unwrap_or(domain);
    ensure!(
        d.len() <= 253
            && d.split('.').all(|l| !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')),
        "DOMAIN: expected ASCII hostname"
    );
    Intel::open(store)?.ioc("domain", &d.to_ascii_lowercase())
}
