#![forbid(unsafe_code)]
//! Local, fail-closed approval ledger. This crate never touches a proposal target.
mod private;
mod store;

use chrono::{DateTime, TimeDelta, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Create or validate an owner-private service data directory.
pub fn private_directory(path: &std::path::Path) -> Result<()> {
    private::ensure(path)
}
#[cfg(feature = "simulation-fixture")]
pub use store::audit_fixture;
pub use store::{ApprovalStore, ExecutionClaim, Snapshot};

pub const DEFAULT_TTL_SECONDS: i64 = 300;
pub const MAX_RECORD_BYTES: usize = 32 * 1024;

#[derive(Debug, PartialEq, Eq, Clone, Copy, Serialize, Deserialize)]
pub enum ActionType {
    ReviewIncident,
    AddAllowlistRule,
    IsolateHostNetwork,
    RestoreHostNetwork,
    QuarantineFile,
    ModifyOsFile,
    ModifyRegistryKey,
    RestoreRegistryValue,
}
#[derive(Debug, PartialEq, Eq, Clone, Copy, Serialize, Deserialize)]
pub enum ProposalStatus {
    Pending,
    Approved,
    Rejected,
    Expired,
    Executed,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionProposal {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_source: Option<ScanSource>,
    pub proposal_id: Uuid,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub action_type: ActionType,
    pub target: String,
    pub expected_state_hash: String,
    pub reason_code: String,
    pub summary_en: String,
    pub reversible: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanSource {
    ManualScan,
    ScheduledScan,
}

impl ActionProposal {
    pub fn new(
        action_type: ActionType,
        target: String,
        expected_state_hash: String,
        reason_code: String,
        summary_en: String,
        reversible: bool,
    ) -> Result<Self> {
        let created_at = Utc::now();
        let p = Self {
            scan_source: None,
            proposal_id: Uuid::new_v4(),
            created_at,
            expires_at: created_at + TimeDelta::seconds(DEFAULT_TTL_SECONDS),
            action_type,
            target,
            expected_state_hash,
            reason_code,
            summary_en,
            reversible,
        };
        p.validate()?;
        Ok(p)
    }

    fn validate(&self) -> Result<()> {
        if self.proposal_id.is_nil()
            || self.expires_at <= self.created_at
            || self.target.trim().is_empty()
            || self.target.len() > 4096
            || self.target.chars().any(char::is_control)
            || !valid_hash(&self.expected_state_hash)
            || !code(&self.reason_code)
            || !description(&self.summary_en)
        {
            return Err(Error::InvalidProposal);
        }
        Ok(())
    }
}
fn description(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 1024 && s.bytes().all(|c| c.is_ascii_graphic() || c == b' ')
}
fn code(s: &str) -> bool {
    s.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
        && s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}
fn valid_hash(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Error {
    Expired,
    TargetDrift,
    InvalidState,
    InvalidProposal,
    RecordTooLarge,
    NotFound,
    AlreadyExists,
    UnsafeStore,
    AuditTamperDetected,
    Io,
}
impl Error {
    pub const fn code(self) -> &'static str {
        match self {
            Self::Expired => "PROPOSAL_EXPIRED",
            Self::TargetDrift => "TARGET_DRIFT",
            Self::InvalidState => "INVALID_PROPOSAL_STATE",
            Self::InvalidProposal => "INVALID_PROPOSAL",
            Self::RecordTooLarge => "PROPOSAL_TOO_LARGE",
            Self::NotFound => "PROPOSAL_NOT_FOUND",
            Self::AlreadyExists => "PROPOSAL_EXISTS",
            Self::AuditTamperDetected => "AUDIT_TAMPER_DETECTED",
            Self::UnsafeStore => "UNSAFE_STORE",
            Self::Io => "STORE_IO_ERROR",
        }
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}
impl std::error::Error for Error {}
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}
pub type Result<T> = std::result::Result<T, Error>;
