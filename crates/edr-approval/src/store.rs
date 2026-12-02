use crate::{ActionProposal, Error, ProposalStatus, Result, description, private};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};
mod audit;
#[cfg(feature = "simulation-fixture")]
pub use audit::audit_fixture;
use audit::{Audit, Verified};
use ed25519_dalek::SigningKey;
use uuid::Uuid;

/// One authoritative JSONL history per proposal: audit and state commit together.
pub struct ApprovalStore {
    root: PathBuf,
    audit: Audit,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Snapshot {
    pub proposal: ActionProposal,
    pub status: ProposalStatus,
    /// An exclusive, non-reissuable execution claim was already committed.
    pub execution_started: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    proposal_id: Uuid,
    at: DateTime<Utc>,
    event: Event,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
enum Event {
    ProposalCreated { proposal: ActionProposal },
    ProposalApproved,
    ProposalRejected { reason: String },
    TargetDrift,
    ProposalExpired,
    ExecutionStarted,
    ExecutionSucceeded,
    ExecutionFailed,
}

impl Snapshot {
    fn apply(&mut self, event: &Event, at: DateTime<Utc>) -> Result<()> {
        use ProposalStatus::*;
        let expired = at >= self.proposal.expires_at;
        let s = self.status;
        self.status = match event {
            Event::ProposalApproved if s == Pending && !expired => Approved,
            Event::ProposalRejected { reason }
                if s == Pending && !expired && description(reason) =>
            {
                Rejected
            }
            Event::TargetDrift
                if (s == Pending || s == Approved) && !self.execution_started && !expired =>
            {
                Rejected
            }
            Event::ProposalExpired
                if (s == Pending || s == Approved) && !self.execution_started && expired =>
            {
                Expired
            }
            Event::ExecutionStarted if s == Approved && !self.execution_started && !expired => {
                self.execution_started = true;
                Approved
            }
            Event::ExecutionSucceeded if s == Approved && self.execution_started => Executed,
            Event::ExecutionFailed if s == Approved && self.execution_started => Failed,
            _ => return Err(Error::InvalidProposal),
        };
        Ok(())
    }
}

struct History {
    verified: Verified,
    snapshot: Snapshot,
    last_at: DateTime<Utc>,
}

/// A single-use receipt, not a reusable authorization. Dropping it or crashing
/// leaves a consumed claim with unknown outcome; no automatic retry is possible.
#[must_use]
pub struct ExecutionClaim<'a> {
    store: &'a ApprovalStore,
    id: Uuid,
}
impl ExecutionClaim<'_> {
    pub fn finish(self, succeeded: bool) -> Result<Snapshot> {
        self.finish_with_clock(succeeded, Utc::now)
    }
    fn finish_with_clock(
        self,
        succeeded: bool,
        clock: impl FnOnce() -> DateTime<Utc>,
    ) -> Result<Snapshot> {
        let _lock = self.store.lock()?;
        let history = self.store.load(self.id)?;
        let now = clock();
        const MAX_TERMINAL_CLOCK_ROLLBACK: chrono::TimeDelta = chrono::TimeDelta::seconds(60);
        if history.last_at - now > MAX_TERMINAL_CLOCK_ROLLBACK {
            return Err(Error::InvalidState);
        }
        // Only the terminal receipt may clamp; approval/expiry checks remain strict.
        let at = now.max(history.last_at);
        self.store.record(
            history,
            at,
            if succeeded {
                Event::ExecutionSucceeded
            } else {
                Event::ExecutionFailed
            },
        )
    }
}

impl ApprovalStore {
    /// Use an application-owned, trusted existing parent on a local filesystem.
    /// Creates only the final component; rejects an insecure pre-existing root.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = resolved(root.as_ref())?;
        let mut name = root.file_name().ok_or(Error::UnsafeStore)?.to_owned();
        name.push(".audit-trust");
        let trust = root.with_file_name(name);
        Self::open_inner(root, trust, None)
    }
    /// Dedicated trusted directory outside the ledger; its parent must already exist.
    pub fn open_with_trust(root: impl AsRef<Path>, trust: impl AsRef<Path>) -> Result<Self> {
        Self::open_inner(resolved(root.as_ref())?, resolved(trust.as_ref())?, None)
    }
    /// Caller manages the signing key; it is never written to disk by this method.
    pub fn open_with_key(
        root: impl AsRef<Path>,
        trust: impl AsRef<Path>,
        key: SigningKey,
    ) -> Result<Self> {
        Self::open_inner(
            resolved(root.as_ref())?,
            resolved(trust.as_ref())?,
            Some(key),
        )
    }
    fn open_inner(root: PathBuf, trust: PathBuf, key: Option<SigningKey>) -> Result<Self> {
        if root.starts_with(&trust) || trust.starts_with(&root) {
            return Err(Error::UnsafeStore);
        }
        private::ensure(&root)?;
        let _lock = Self::lock_root(&root)?;
        private::ensure(&trust)?;
        let root = root.canonicalize()?;
        let trust = trust.canonicalize()?;
        if root.starts_with(&trust) || trust.starts_with(&root) {
            return Err(Error::UnsafeStore);
        }
        let audit = Audit::open(root.clone(), trust, key)?;
        audit.verify_except(None)?;
        Ok(Self { root, audit })
    }
    /// Verify all streams (including denied requests) against the separately stored heads.
    pub fn verify_ledger(&self) -> Result<()> {
        let _lock = self.lock()?;
        self.audit.verify_except(None)
    }
    fn lock(&self) -> Result<File> {
        Self::lock_root(&self.root)
    }
    fn lock_root(root: &Path) -> Result<File> {
        let path = root.join(".lock");
        check_file(&path)?;
        let file = private_options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path)?;
        file.lock()?;
        Ok(file)
    }
    pub fn create(&self, p: ActionProposal) -> Result<Snapshot> {
        p.validate()?;
        let _lock = self.lock()?;
        let stream = p.proposal_id.to_string();
        let verified = self.audit.read(&stream)?;
        let now = Utc::now();
        if p.created_at > now {
            return Err(Error::InvalidProposal);
        }
        if now >= p.expires_at {
            return Err(Error::Expired);
        }
        if !verified.rows.is_empty() {
            return Err(Error::AlreadyExists);
        }
        let entry = Entry {
            proposal_id: p.proposal_id,
            at: now,
            event: Event::ProposalCreated {
                proposal: p.clone(),
            },
        };
        self.audit.append(&stream, verified, entry)?;
        Ok(Snapshot {
            proposal: p,
            status: ProposalStatus::Pending,
            execution_started: false,
        })
    }
    fn load(&self, id: Uuid) -> Result<History> {
        let name = id.to_string();
        let mut verified = self.audit.read(&name)?;
        let mut lines = std::mem::take(&mut verified.rows).into_iter();
        let first = parse(lines.next().ok_or(Error::NotFound)?, id)?;
        let Event::ProposalCreated { proposal } = first.event else {
            return Err(Error::InvalidProposal);
        };
        proposal.validate()?;
        if proposal.proposal_id != id
            || first.at < proposal.created_at
            || first.at >= proposal.expires_at
        {
            return Err(Error::InvalidProposal);
        }
        let mut snapshot = Snapshot {
            proposal,
            status: ProposalStatus::Pending,
            execution_started: false,
        };
        let mut last_at = first.at;

        for line in lines {
            let next = parse(line, id)?;
            if next.at < last_at {
                return Err(Error::InvalidProposal);
            }
            snapshot.apply(&next.event, next.at)?;
            last_at = next.at;
        }
        Ok(History {
            verified,
            snapshot,
            last_at,
        })
    }
    fn record(&self, mut h: History, now: DateTime<Utc>, event: Event) -> Result<Snapshot> {
        if now < h.last_at {
            return Err(Error::InvalidState);
        }
        h.snapshot.apply(&event, now)?;
        let id = h.snapshot.proposal.proposal_id;
        self.audit.append(
            &id.to_string(),
            h.verified,
            &Entry {
                proposal_id: id,
                at: now,
                event,
            },
        )?;
        Ok(h.snapshot)
    }
    // This log contains failed state-machine requests, not authorization state.
    fn denied(&self, id: Uuid, err: Error) -> Error {
        let append = || {
            let verified = self.audit.read("denied")?;
            self.audit.append(
                "denied",
                verified,
                serde_json::json!({"proposal_id":id,"at":Utc::now(),"code":err.code()}),
            )
        };
        append().err().unwrap_or(err)
    }
    fn access(&self, id: Uuid, command: Command<'_>) -> Result<Snapshot> {
        let _lock = self.lock()?;
        self.access_locked(id, command, Utc::now)
    }
    // The caller holds the store lock, including while sampling wall time.
    fn access_locked(
        &self,
        id: Uuid,
        command: Command<'_>,
        clock: impl FnOnce() -> DateTime<Utc>,
    ) -> Result<Snapshot> {
        use ProposalStatus::*;
        let h = self.load(id)?;
        let now = clock();
        if now < h.last_at {
            return Err(self.denied(id, Error::InvalidState));
        }
        let s = h.snapshot.status;
        if matches!(s, Pending | Approved)
            && !h.snapshot.execution_started
            && now >= h.snapshot.proposal.expires_at
        {
            let out = self.record(h, now, Event::ProposalExpired)?;
            return if matches!(command, Command::Read) {
                Ok(out)
            } else {
                Err(Error::Expired)
            };
        }
        if matches!(command, Command::Read) {
            return Ok(h.snapshot);
        }
        if s == Expired {
            return Err(self.denied(id, Error::Expired));
        }
        let event = match command {
            Command::Reject(reason) if s == Pending => {
                if !description(reason) {
                    return Err(self.denied(id, Error::InvalidProposal));
                }
                Event::ProposalRejected {
                    reason: reason.to_owned(),
                }
            }
            Command::Approve(hash) if s == Pending => {
                if hash != h.snapshot.proposal.expected_state_hash {
                    self.record(h, now, Event::TargetDrift)?;
                    return Err(Error::TargetDrift);
                }
                Event::ProposalApproved
            }
            Command::Begin(hash) if s == Approved && !h.snapshot.execution_started => {
                if hash != h.snapshot.proposal.expected_state_hash {
                    self.record(h, now, Event::TargetDrift)?;
                    return Err(Error::TargetDrift);
                }
                Event::ExecutionStarted
            }
            _ => return Err(self.denied(id, Error::InvalidState)),
        };
        self.record(h, now, event)
    }
    /// Materializes expiry even when the only operation is a read.
    pub fn get(&self, id: Uuid) -> Result<Snapshot> {
        self.access(id, Command::Read)
    }
    /// Verify just the requested streams under one lock. Use verify_ledger for a full sweep.
    pub fn get_many(&self, ids: impl IntoIterator<Item = Uuid>) -> Result<Vec<Snapshot>> {
        let _lock = self.lock()?;
        ids.into_iter()
            .map(|id| self.access_locked(id, Command::Read, Utc::now))
            .collect()
    }
    pub fn approve(&self, id: Uuid, current_state_hash: &str) -> Result<Snapshot> {
        self.access(id, Command::Approve(current_state_hash))
    }
    pub fn reject(&self, id: Uuid, reason: &str) -> Result<Snapshot> {
        self.access(id, Command::Reject(reason))
    }
    /// Consume approval after a fresh hash check. The host must compute this hash
    /// itself and bind the subsequent action to the same checked object.
    pub fn begin_execution(
        &self,
        id: Uuid,
        current_state_hash: &str,
    ) -> Result<ExecutionClaim<'_>> {
        self.access(id, Command::Begin(current_state_hash))?;
        Ok(ExecutionClaim { store: self, id })
    }
}
enum Command<'a> {
    Read,
    Approve(&'a str),
    Reject(&'a str),
    Begin(&'a str),
}
fn parse(line: serde_json::Map<String, serde_json::Value>, id: Uuid) -> Result<Entry> {
    let e: Entry = serde_json::from_value(serde_json::Value::Object(line))
        .map_err(|_| Error::AuditTamperDetected)?;
    if e.proposal_id != id {
        return Err(Error::InvalidProposal);
    }
    Ok(e)
}
fn resolved(path: &Path) -> Result<PathBuf> {
    let name = path.file_name().ok_or(Error::UnsafeStore)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    Ok(parent.canonicalize()?.join(name))
}
fn check_file(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(m) if private::regular(&m) => Ok(true),
        Ok(_) => Err(Error::UnsafeStore),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
fn private_options() -> OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = OpenOptions::new();
        options.mode(0o600);
        options
    }
    #[cfg(not(unix))]
    {
        OpenOptions::new()
    }
}
#[cfg(test)]
mod tests;
