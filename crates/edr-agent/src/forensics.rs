#![forbid(unsafe_code)]
use super::service::Host;
use anyhow::{Context, Result, ensure};
use edr_behavior::chain::{AllowContext, Observation, risk, tactic};
use edr_ipc::{Command, Incident, Reply, TelemetryRow};
use edr_telemetry::Store;
use std::{
    io::Read,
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
    pub drops: AtomicU64,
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
impl Forensics {
    pub fn open(root: &Path) -> Result<(Self, mpsc::Receiver<Option<Observation>>)> {
        let dir = root.join("forensics-v1");
        edr_approval::private_directory(&dir)?;
        let p = dir.join("allow.json");
        let allow: Vec<AllowContext> = match std::fs::symlink_metadata(&p) {
            Ok(_) => {
                ensure!(
                    super::vault::plain(&p)?.is_file(),
                    "invalid allow context file"
                );
                let mut b = vec![];
                std::fs::File::open(p)?.take(16385).read_to_end(&mut b)?;
                ensure!(b.len() <= 16384, "allow list too large");
                serde_json::from_slice(&b)?
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => vec![],
            Err(e) => return Err(e.into()),
        };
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
                drops: AtomicU64::new(0),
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
    pub fn query(&self, c: &Command) -> Result<Reply> {
        let mut db = self
            .db
            .lock()
            .map_err(|_| anyhow::anyhow!("telemetry unavailable"))?;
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
        Ok(match c {
            Command::QueryTelemetry { before, limit } => Reply::Telemetry {
                rows: rows(&db, None, *before, *limit)?,
                dropped: self.drops.load(Ordering::Relaxed),
            },
            Command::GetAttackChain {
                before,
                limit,
                incident_id: id,
            } => {
                let mut rows = rows(&db, Some(*id), *before, *limit)?;
                rows.reverse();
                Reply::AttackChainTimeline {
                    incident: Self::incident(&db, *id)?,
                    rows,
                }
            }
            Command::ListIncidents { limit } => Reply::Incidents {
                items: db
                    .incidents(*limit)?
                    .iter()
                    .map(|id| Self::incident(&db, *id))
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
            _ => anyhow::bail!("not a query"),
        })
    }
}
pub(super) fn consume(host: Weak<Host>, rx: mpsc::Receiver<Option<Observation>>) {
    let mut seen = std::collections::HashSet::new();
    let mut cleaned = None;
    let mut drill: Option<Instant> = None;
    loop {
        let e = rx.recv_timeout(Duration::from_secs(1));
        let Some(h) = host.upgrade() else { break };
        let Some(f) = &h.forensics else { break };
        let now = chrono::Utc::now().timestamp();
        if cleaned.is_none_or(|v: Instant| v.elapsed() >= Duration::from_secs(60)) {
            if let Ok(mut n) = f.net.try_lock()
                && let Err(error) = n.reconcile()
            {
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
            let _ = start_drill(&h);
            drill = Some(Instant::now())
        }
        if matches!(e, Ok(None)) {
            break;
        }
        if let Ok(Some(e)) = e {
            let stored = f.db.lock().ok().and_then(|mut db| db.append(&e, now).ok());
            match stored {
                Some((id, true)) if !seen.contains(&id) => match h.incident_proposal(id, &e) {
                    Ok(()) => {
                        if seen.len() >= 8192 {
                            seen.clear()
                        }
                        seen.insert(id);
                    }
                    Err(error) => eprintln!("incident proposal: {error}"),
                },
                None => {
                    f.drops.fetch_add(1, Ordering::Relaxed);
                }
                _ => (),
            }
        } else if matches!(e, Err(mpsc::RecvTimeoutError::Disconnected)) {
            break;
        }
    }
}
pub(super) fn start_drill(h: &Arc<Host>) -> Result<Reply> {
    let f = h.forensics.as_ref().context("no forensics")?;
    let mut d = f
        .drill
        .lock()
        .map_err(|_| anyhow::anyhow!("drill unavailable"))?;
    if d.0 != "Running" {
        *d = ("Running".into(), 0, 0);
        let weak = Arc::downgrade(h);
        std::thread::spawn(move || {
            if let Some(h) = weak.upgrade()
                && let Some(f) = &h.forensics
            {
                let result = h.drill_all();
                if let Ok(mut d) = f.drill.lock() {
                    *d = match result {
                        Ok((n, b)) => ((if b == 0 { "Complete" } else { "Failed" }).into(), n, b),
                        Err(e) => {
                            eprintln!("restore integrity drill: {e}");
                            ("Failed".into(), 0, 0)
                        }
                    }
                }
            }
        });
    }
    Ok(Reply::RestoreDrill {
        state: d.0.clone(),
        checked: d.1,
        failed: d.2,
    })
}
