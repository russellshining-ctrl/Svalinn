use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use uuid::Uuid;

pub const MAX_ITEMS: u16 = 100;

#[derive(Debug, Copy, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Code {
    IpcMalformedJson,
    IpcInvalidRequest,
    IpcUnknownMethod,
    IpcInvalidParams,
    IpcMessageTooLarge,
    IpcTimeout,
    IpcUnauthorized,
    IpcUnavailable,
    ExecutionFailed,
    InternalError,
    NetworkBusy,
    IpcUnsafeEndpoint,
    IpcInvalidResponse,
    ProposalExpired,
    TargetDrift,
    InvalidProposalState,
    ProposalNotFound,
    AuditTamperDetected,
    ScanBusy,
    ScanNotRunning,
    UpdateBusy,
}
impl Code {
    pub const fn message(self) -> &'static str {
        match self {
            Self::ExecutionFailed => "The requested action failed.",
            Self::InternalError => "The service could not complete the operation.",
            Self::NetworkBusy => "A network policy operation is already running.",
            Self::ScanBusy => "A scan is already running.",
            Self::ScanNotRunning => "This scan is not running.",
            Self::UpdateBusy => "A threat-intelligence update is already running.",
            Self::IpcMalformedJson => "Malformed JSON.",
            Self::IpcInvalidRequest => "Invalid request.",
            Self::IpcUnknownMethod => "Unknown method.",
            Self::IpcInvalidParams => "Invalid parameters.",
            Self::IpcMessageTooLarge => "Message exceeds the size limit.",
            Self::IpcTimeout => "IPC deadline exceeded.",
            Self::IpcUnauthorized => "Access denied.",
            Self::IpcUnavailable => "Local transport unavailable.",
            Self::IpcUnsafeEndpoint => "Unsafe local endpoint.",
            Self::IpcInvalidResponse => "Invalid response.",
            Self::ProposalExpired => "Proposal expired.",
            Self::TargetDrift => "Target state changed.",
            Self::InvalidProposalState => "Invalid proposal state.",
            Self::AuditTamperDetected => "Audit history failed verification.",
            Self::ProposalNotFound => "Proposal not found.",
        }
    }
    pub(crate) const fn number(self) -> i32 {
        match self {
            Self::IpcMalformedJson => -32700,
            Self::IpcInvalidRequest => -32600,
            Self::IpcUnknownMethod => -32601,
            Self::IpcInvalidParams => -32602,
            Self::IpcInvalidResponse => -32603,
            _ => -32000,
        }
    }
}
impl std::fmt::Display for Code {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message())
    }
}
impl std::error::Error for Code {}
impl From<std::io::Error> for Code {
    fn from(e: std::io::Error) -> Self {
        match e.kind() {
            std::io::ErrorKind::PermissionDenied => Self::IpcUnauthorized,
            std::io::ErrorKind::TimedOut => Self::IpcTimeout,
            _ => Self::IpcUnavailable,
        }
    }
}
pub type Result<T> = std::result::Result<T, Code>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Category {
    YaraMatch,
    IocHit,
    Vulnerability,
    Behavior,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DaemonState {
    Starting,
    Running,
    Degraded,
    Stopping,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    Pending,
    Approved,
    Rejected,
    Expired,
    Executed,
    Failed,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proposal {
    pub proposal_id: Uuid,
    pub status: State,
    pub reason_code: String,
    pub summary_en: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AlertEvidence {
    pub unix_seconds: i64,
    pub severity: String,
    pub subject: String,
    pub proposal_id: Option<Uuid>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Alert {
    pub alert_id: Uuid,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<AlertEvidence>,
    pub category: Category,
    pub reason_code: String,
    pub summary_en: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuarantineItem {
    pub quarantine_id: Uuid,
    pub summary_en: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scope {
    Quick,
    CustomPaths,
    Full,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MissedRun {
    Skip,
    DelayedRun,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ScanState {
    Running,
    Complete,
    Cancelled,
    Failed,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanProgressEvent {
    pub scan_id: Uuid,
    pub state: ScanState,
    pub scanned_count: u64,
    pub findings_count: u64,
    pub skipped_count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub total_count: Option<u64>,
    pub current_path_hint: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    pub schedule_id: Uuid,
    pub enabled: bool,
    pub scope: Scope,
    pub target_paths: Vec<std::path::PathBuf>,
    /// ISO weekday (Monday=1); None means daily. Times are UTC.
    pub weekday: Option<u8>,
    pub hour: u8,
    pub minute: u8,
    pub missed_run: MissedRun,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleInfo {
    pub schedule: Schedule,
    pub next_due: i64,
    pub last_run: Option<i64>,
    pub last_summary: Option<ScanProgressEvent>,
}
pub fn valid_scope(scope: &Scope, paths: &[std::path::PathBuf]) -> bool {
    if *scope != Scope::CustomPaths {
        return paths.is_empty();
    }
    (1..=16).contains(&paths.len())
        && paths.iter().all(|p| {
            p.is_absolute()
                && p.to_str()
                    .is_some_and(|s| s.len() <= 4096 && !s.chars().any(char::is_control))
                && !p
                    .components()
                    .any(|c| matches!(c, std::path::Component::ParentDir))
        })
        && paths.iter().map(|p| p.as_os_str().len()).sum::<usize>() <= 8192
}
impl Schedule {
    pub fn valid(&self) -> bool {
        !self.schedule_id.is_nil()
            && self.weekday.is_none_or(|w| (1..=7).contains(&w))
            && self.hour < 24
            && self.minute < 60
            && valid_scope(&self.scope, &self.target_paths)
    }
}
impl ScanProgressEvent {
    pub fn valid(&self) -> bool {
        !self.scan_id.is_nil()
            && self.findings_count <= self.scanned_count
            && self.current_path_hint.len() <= 512
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryRow {
    pub seq: i64,
    pub incident_id: Uuid,
    pub observation: edr_behavior::chain::Observation,
    pub tactic: String,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Incident {
    pub incident_id: Uuid,
    pub first: i64,
    pub last: i64,
    pub dwell_secs: i64,
    pub count: u64,
    pub risk: String,
}
impl Incident {
    fn valid(&self) -> bool {
        !self.incident_id.is_nil()
            && self.first >= 0
            && self.last >= self.first
            && (0..=self.last - self.first).contains(&self.dwell_secs)
            && self.count > 0
            && matches!(self.risk.as_str(), "Low" | "Medium" | "High-Critical")
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatKind {
    All,
    Virus,
    Behavior,
    Cve,
    Ioc,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ThreatItem {
    pub kind: ThreatKind,
    pub id: String,
    pub score: String,
    pub severity: String,
    pub summary: String,
    pub source: String,
    pub updated_at: String,
}
impl ThreatItem {
    fn valid(&self) -> bool {
        self.kind != ThreatKind::All
            && !self.id.is_empty()
            && self.id.len() <= 160
            && self.score.len() <= 80
            && matches!(
                self.severity.as_str(),
                "Critical" | "High" | "Medium" | "Low" | "Info"
            )
            && self.summary.len() <= 256
            && self.source.len() <= 80
            && self.updated_at.len() <= 40
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntelStatus {
    pub sequence: u64,
    pub built_at: String,
    pub expires_at: String,
    pub yara_count: u64,
    pub ioc_count: u64,
    pub behavior_count: u64,
    pub cve_count: u64,
    pub kev_count: u64,
    pub critical_cve_count: u64,
    pub auto_enabled: bool,
    pub interval_hours: u16,
    pub feed: String,
    pub public_key_path: String,
    pub state: String,
    pub last_check_at: Option<i64>,
    pub last_update_at: Option<i64>,
    pub next_check_at: Option<i64>,
    pub last_error: String,
}
impl IntelStatus {
    fn valid(&self) -> bool {
        matches!(
            self.state.as_str(),
            "NeverRun" | "Running" | "Updated" | "UpToDate" | "Failed"
        ) && (1..=168).contains(&self.interval_hours)
            && self.feed.len() <= 2048
            && self.public_key_path.len() <= 2048
            && self.last_error.len() <= 256
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "code", rename_all = "SCREAMING_SNAKE_CASE", deny_unknown_fields)]
pub enum Reply {
    SensorHealth {
        dropped: u64,
        session: Uuid,
        etw_active: Option<bool>,
    },
    Telemetry {
        rows: Vec<TelemetryRow>,
        dropped: u64,
    },
    Incidents {
        items: Vec<Incident>,
    },
    AttackChainTimeline {
        incident: Incident,
        rows: Vec<TelemetryRow>,
    },
    RuleFeedback {
        rules: Vec<(String, u64, u64)>,
    },
    HostControl {
        state: String,
        lease_until: i64,
        detail: String,
    },
    HostProposal {
        proposal_id: Uuid,
    },
    HostActionAccepted {
        proposal_id: Uuid,
    },
    RestoreDrill {
        checked: u32,
        failed: u32,
        state: String,
    },

    ScanStarted {
        scan_id: Uuid,
    },
    ScanCancelRequested {
        scan_id: Uuid,
    },
    ScanProgress {
        event: Option<ScanProgressEvent>,
    },
    Schedules {
        items: Vec<ScheduleInfo>,
    },
    ScheduleSaved {
        schedule_id: Uuid,
    },
    ScheduleDeleted {
        schedule_id: Uuid,
    },
    Status {
        daemon_state: DaemonState,
        intel_sequence: u64,
        pending_proposals: u64,
        resident_bytes: u64,
    },
    Proposals {
        items: Vec<Proposal>,
    },
    ProposalApproved {
        proposal_id: Uuid,
    },
    ProposalRejected {
        proposal_id: Uuid,
    },
    RecentAlerts {
        items: Vec<Alert>,
    },
    Quarantine {
        items: Vec<QuarantineItem>,
    },
    RestoreRequested {
        proposal_id: Uuid,
    },
    IntelStatus(Box<IntelStatus>),
    ThreatList {
        items: Vec<ThreatItem>,
    },
    IntelConfigSaved {},
    IntelUpdateStarted {},
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", deny_unknown_fields)]
pub enum Command {
    GetSensorHealth {},
    GetProcessEvidenceHealth {},
    QueryTelemetry {
        before: i64,
        limit: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_ts: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_ts: Option<i64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        keyword: Option<String>,
    },
    ProposeAllowlist {
        source: String,
        image: String,
        parent: String,
        rule: String,
    },
    ListIncidents {
        limit: u16,
    },
    GetAttackChain {
        incident_id: Uuid,
        before: i64,
        limit: u16,
    },
    SetIncidentFeedback {
        incident_id: Uuid,
        false_positive: bool,
    },
    GetRuleStats {},
    GetHostIsolation {},
    IsolateHostNetwork {
        auto_rollback_secs: u32,
    },
    RestoreHostNetwork {},
    ConfirmHostAction {
        proposal_id: Uuid,
    },
    RunRestoreIntegrityDrill {},
    GetRestoreDrill {},

    StartScan {
        scope: Scope,
        target_paths: Vec<std::path::PathBuf>,
    },
    CancelScan {
        scan_id: Uuid,
    },
    GetScanProgress {},
    GetSchedules {},
    UpsertSchedule {
        schedule: Schedule,
    },
    DeleteSchedule {
        schedule_id: Uuid,
    },
    GetStatus {},
    ListProposals {
        limit: u16,
    },
    ApproveProposal {
        proposal_id: Uuid,
    },
    RejectProposal {
        proposal_id: Uuid,
        reason: String,
    },
    RejectProposalWithFeedback {
        proposal_id: Uuid,
        reason: String,
        mark_as_false_positive: bool,
    },
    ListRecentAlerts {
        limit: u16,
        category: Option<Category>,
    },
    ListQuarantine {
        limit: u16,
    },
    RequestRestore {
        quarantine_id: Uuid,
    },
    GetIntelStatus {},
    ListThreats {
        kind: ThreatKind,
        limit: u16,
    },
    SaveIntelConfig {
        auto_enabled: bool,
        interval_hours: u16,
        feed: String,
        public_key_path: String,
    },
    RunIntelUpdate {},
}
fn english(s: &str) -> bool {
    !s.trim().is_empty() && s.len() <= 1024 && s.bytes().all(|c| c == b' ' || c.is_ascii_graphic())
}
fn stable(s: &str) -> bool {
    s.len() <= 64
        && s.as_bytes().first().is_some_and(u8::is_ascii_uppercase)
        && s.bytes()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
}
impl Command {
    pub fn is_intel(&self) -> bool {
        matches!(
            self,
            Self::GetIntelStatus {}
                | Self::ListThreats { .. }
                | Self::SaveIntelConfig { .. }
                | Self::RunIntelUpdate {}
        )
    }
    pub fn is_forensics(&self) -> bool {
        matches!(
            self,
            Self::QueryTelemetry { .. }
                | Self::ProposeAllowlist { .. }
                | Self::ListIncidents { .. }
                | Self::GetAttackChain { .. }
                | Self::SetIncidentFeedback { .. }
                | Self::GetSensorHealth {}
                | Self::GetProcessEvidenceHealth {}
                | Self::GetRuleStats {}
                | Self::GetHostIsolation {}
                | Self::IsolateHostNetwork { .. }
                | Self::RestoreHostNetwork {}
                | Self::ConfirmHostAction { .. }
                | Self::RunRestoreIntegrityDrill {}
                | Self::GetRestoreDrill {}
        )
    }
    pub(crate) fn valid(&self) -> bool {
        match self {
            Self::QueryTelemetry {
                before,
                limit,
                from_ts,
                to_ts,
                keyword,
                ..
            } => {
                *before > 0
                    && (1..=100).contains(limit)
                    && from_ts.is_none_or(|t| (0..=253402300799).contains(&t))
                    && to_ts.is_none_or(|t| (0..=253402300799).contains(&t))
                    && match (from_ts, to_ts) {
                        (Some(f), Some(t)) => f <= t,
                        _ => true,
                    }
                    && keyword
                        .as_deref()
                        .is_none_or(|k| k.len() <= 128 && !k.chars().any(char::is_control))
            }
            Self::ProposeAllowlist {
                source,
                image,
                parent,
                rule,
            } => edr_behavior::chain::AllowContext {
                source: source.clone(),
                image: image.clone(),
                parent: parent.clone(),
                rule: rule.clone(),
            }
            .valid(),
            Self::GetAttackChain {
                before,
                limit,
                incident_id,
            } => *before > 0 && (1..=100).contains(limit) && !incident_id.is_nil(),
            Self::ListIncidents { limit } => (1..=100).contains(limit),
            Self::SetIncidentFeedback { incident_id, .. } => !incident_id.is_nil(),
            Self::ConfirmHostAction { proposal_id } => !proposal_id.is_nil(),
            Self::IsolateHostNetwork { auto_rollback_secs } => {
                (60..=3600).contains(auto_rollback_secs)
            }
            Self::GetSensorHealth {}
            | Self::GetProcessEvidenceHealth {}
            | Self::GetRuleStats {}
            | Self::GetHostIsolation {}
            | Self::RestoreHostNetwork {}
            | Self::GetRestoreDrill {}
            | Self::RunRestoreIntegrityDrill {} => true,
            Self::GetStatus {} | Self::GetSchedules {} | Self::GetScanProgress {} => true,
            Self::StartScan {
                scope,
                target_paths,
            } => valid_scope(scope, target_paths),
            Self::CancelScan { scan_id } => !scan_id.is_nil(),
            Self::UpsertSchedule { schedule } => schedule.valid(),
            Self::DeleteSchedule { schedule_id } => !schedule_id.is_nil(),
            Self::ListRecentAlerts { limit, .. }
            | Self::ListProposals { limit }
            | Self::ListQuarantine { limit } => (1..=MAX_ITEMS).contains(limit),
            Self::ApproveProposal { proposal_id } => !proposal_id.is_nil(),
            Self::RejectProposal {
                proposal_id,
                reason,
            }
            | Self::RejectProposalWithFeedback {
                proposal_id,
                reason,
                ..
            } => !proposal_id.is_nil() && english(reason),
            Self::RequestRestore { quarantine_id } => !quarantine_id.is_nil(),
            Self::GetIntelStatus {} | Self::RunIntelUpdate {} => true,
            Self::ListThreats { limit, .. } => (1..=MAX_ITEMS).contains(limit),
            Self::SaveIntelConfig {
                interval_hours,
                feed,
                public_key_path,
                ..
            } => {
                (1..=168).contains(interval_hours)
                    && feed.len() <= 2048
                    && !feed.chars().any(char::is_control)
                    && public_key_path.len() <= 2048
                    && !public_key_path.chars().any(char::is_control)
            }
        }
    }
    pub(crate) fn accepts(&self, r: &Reply) -> bool {
        let rows_ok = |rows: &[TelemetryRow], before: i64, limit: u16| {
            rows.len() <= usize::from(limit)
                && rows.iter().all(|r| {
                    r.seq > 0
                        && r.seq < before
                        && !r.incident_id.is_nil()
                        && r.observation.valid()
                        && r.tactic.len() <= 6
                })
        };
        match (self, r) {
            (
                Self::GetSensorHealth {} | Self::GetProcessEvidenceHealth {},
                Reply::SensorHealth { session, .. },
            ) => !session.is_nil(),
            (Self::QueryTelemetry { before, limit, .. }, Reply::Telemetry { rows, .. }) => {
                rows_ok(rows, *before, *limit)
            }
            (Self::ListIncidents { limit }, Reply::Incidents { items }) => {
                items.len() <= usize::from(*limit) && items.iter().all(Incident::valid)
            }
            (
                Self::GetAttackChain {
                    incident_id,
                    before,
                    limit,
                },
                Reply::AttackChainTimeline { incident, rows },
            ) => {
                incident.incident_id == *incident_id
                    && incident.valid()
                    && rows_ok(rows, *before, *limit)
                    && rows.iter().all(|r| r.incident_id == *incident_id)
            }
            (
                Self::SetIncidentFeedback { .. } | Self::GetRuleStats {},
                Reply::RuleFeedback { rules },
            ) => rules.len() <= 100 && rules.iter().all(|(s, n, f)| stable(s) && f <= n),
            (
                Self::GetHostIsolation {},
                Reply::HostControl {
                    state,
                    detail,
                    lease_until,
                },
            ) => {
                matches!(
                    state.as_str(),
                    "Unverified"
                        | "Unavailable"
                        | "Ready"
                        | "Applying"
                        | "Isolated"
                        | "Restoring"
                        | "RecoveryRequired"
                ) && detail.len() <= 256
                    && *lease_until >= 0
            }
            (
                Self::IsolateHostNetwork { .. }
                | Self::RestoreHostNetwork {}
                | Self::ProposeAllowlist { .. },
                Reply::HostProposal { proposal_id },
            ) => !proposal_id.is_nil(),
            (
                Self::ConfirmHostAction { proposal_id },
                Reply::HostActionAccepted { proposal_id: id },
            ) => proposal_id == id,
            (
                Self::GetRestoreDrill {} | Self::RunRestoreIntegrityDrill {},
                Reply::RestoreDrill {
                    state,
                    failed,
                    checked,
                },
            ) => {
                matches!(
                    state.as_str(),
                    "NotRun" | "Running" | "Complete" | "Failed" | "Unavailable"
                ) && failed <= checked
            }

            (Self::StartScan { .. }, Reply::ScanStarted { scan_id }) => !scan_id.is_nil(),
            (Self::CancelScan { scan_id }, Reply::ScanCancelRequested { scan_id: id }) => {
                id == scan_id
            }
            (Self::GetScanProgress {}, Reply::ScanProgress { event }) => {
                event.as_ref().is_none_or(ScanProgressEvent::valid)
            }
            (Self::GetSchedules {}, Reply::Schedules { items }) => {
                items.len() <= 8
                    && items.iter().all(|i| {
                        i.schedule.valid()
                            && i.last_summary.as_ref().is_none_or(ScanProgressEvent::valid)
                    })
            }
            (Self::UpsertSchedule { schedule }, Reply::ScheduleSaved { schedule_id }) => {
                schedule.schedule_id == *schedule_id
            }
            (Self::DeleteSchedule { schedule_id }, Reply::ScheduleDeleted { schedule_id: id }) => {
                schedule_id == id
            }
            (Self::GetStatus {}, Reply::Status { .. }) => true,
            (Self::ListProposals { limit }, Reply::Proposals { items }) => {
                items.len() <= usize::from(*limit)
                    && items.iter().all(|v| {
                        !v.proposal_id.is_nil() && stable(&v.reason_code) && english(&v.summary_en)
                    })
            }
            (
                Self::ApproveProposal { proposal_id },
                Reply::ProposalApproved { proposal_id: id },
            )
            | (
                Self::RejectProposal { proposal_id, .. }
                | Self::RejectProposalWithFeedback { proposal_id, .. },
                Reply::ProposalRejected { proposal_id: id },
            ) => proposal_id == id,
            (Self::ListRecentAlerts { limit, category }, Reply::RecentAlerts { items }) => {
                items.len() <= usize::from(*limit)
                    && items.iter().all(|v| {
                        category.is_none_or(|c| c == v.category)
                            && !v.alert_id.is_nil()
                            && v.evidence.as_ref().is_none_or(|e| {
                                e.subject.len() <= 512
                                    && matches!(
                                        e.severity.as_str(),
                                        "Critical" | "High" | "Medium" | "Low" | "Info" | "Unknown"
                                    )
                                    && (0..=253402300799).contains(&e.unix_seconds)
                                    && e.proposal_id.is_none_or(|id| !id.is_nil())
                            })
                            && stable(&v.reason_code)
                            && english(&v.summary_en)
                    })
            }
            (Self::ListQuarantine { limit }, Reply::Quarantine { items }) => {
                items.len() <= usize::from(*limit)
                    && items
                        .iter()
                        .all(|v| !v.quarantine_id.is_nil() && english(&v.summary_en))
            }
            (Self::RequestRestore { .. }, Reply::RestoreRequested { proposal_id }) => {
                !proposal_id.is_nil()
            }
            (Self::GetIntelStatus {}, Reply::IntelStatus(status)) => status.valid(),
            (Self::ListThreats { kind, limit }, Reply::ThreatList { items }) => {
                items.len() <= usize::from(*limit)
                    && items
                        .iter()
                        .all(|it| it.valid() && (*kind == ThreatKind::All || it.kind == *kind))
            }
            (Self::SaveIntelConfig { .. }, Reply::IntelConfigSaved {})
            | (Self::RunIntelUpdate {}, Reply::IntelUpdateStarted {}) => true,
            _ => false,
        }
    }
}

#[derive(Serialize)]
pub(crate) struct Outgoing<'a> {
    pub jsonrpc: &'static str,
    pub id: u64,
    #[serde(flatten)]
    pub command: &'a Command,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<'a> {
    jsonrpc: &'a str,
    id: u64,
    method: String,
    #[serde(borrow)]
    params: &'a RawValue,
}

pub(crate) fn decode(bytes: &[u8]) -> std::result::Result<(u64, Command), (Option<u64>, Code)> {
    let wire: Envelope<'_> = serde_json::from_slice(bytes).map_err(|e| {
        (
            None,
            if e.is_data() && serde_json::from_slice::<&RawValue>(bytes).is_ok() {
                Code::IpcInvalidRequest
            } else {
                Code::IpcMalformedJson
            },
        )
    })?;
    if !bytes.trim_ascii_start().starts_with(b"{") {
        return Err((None, Code::IpcInvalidRequest));
    }
    let id = Some(wire.id);
    if wire.jsonrpc != "2.0" {
        return Err((id, Code::IpcInvalidRequest));
    }
    if !matches!(
        wire.method.as_str(),
        "QueryTelemetry"
            | "ProposeAllowlist"
            | "ListIncidents"
            | "GetAttackChain"
            | "SetIncidentFeedback"
            | "GetSensorHealth"
            | "GetProcessEvidenceHealth"
            | "GetRuleStats"
            | "GetHostIsolation"
            | "IsolateHostNetwork"
            | "RestoreHostNetwork"
            | "ConfirmHostAction"
            | "RunRestoreIntegrityDrill"
            | "GetRestoreDrill"
            | "StartScan"
            | "CancelScan"
            | "GetScanProgress"
            | "GetSchedules"
            | "UpsertSchedule"
            | "DeleteSchedule"
            | "GetStatus"
            | "ListProposals"
            | "ApproveProposal"
            | "RejectProposal"
            | "RejectProposalWithFeedback"
            | "ListRecentAlerts"
            | "ListQuarantine"
            | "RequestRestore"
            | "GetIntelStatus"
            | "ListThreats"
            | "SaveIntelConfig"
            | "RunIntelUpdate"
    ) {
        return Err((id, Code::IpcUnknownMethod));
    }
    if !wire.params.get().starts_with('{') {
        return Err((id, Code::IpcInvalidParams));
    }
    // Preserve duplicate fields in params for Serde's strict typed decoder.
    let inner = format!(
        r#"{{"method":"{}","params":{}}}"#,
        wire.method,
        wire.params.get()
    );
    let cmd: Command = serde_json::from_str(&inner).map_err(|_| (id, Code::IpcInvalidParams))?;
    if !cmd.valid() {
        return Err((id, Code::IpcInvalidParams));
    }
    Ok((wire.id, cmd))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Fault {
    pub code: i32,
    pub message: String,
    pub data: Code,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(crate) enum Response {
    Ok {
        jsonrpc: String,
        id: u64,
        result: Reply,
    },
    Err {
        jsonrpc: String,
        id: Option<u64>,
        error: Fault,
    },
}
impl Response {
    pub fn error(id: Option<u64>, c: Code) -> Self {
        Self::Err {
            jsonrpc: "2.0".into(),
            id,
            error: Fault {
                code: c.number(),
                message: c.message().into(),
                data: c,
            },
        }
    }
}

#[cfg(test)]
mod scan_tests {
    use super::*;
    #[test]
    fn reject_invalid_scope_and_mismatched_cancel() {
        let c = Command::StartScan {
            scope: Scope::Quick,
            target_paths: vec!["unexpected".into()],
        };
        assert!(!c.valid());
        assert!(!valid_scope(&Scope::CustomPaths, &[]));
        assert!(!valid_scope(&Scope::CustomPaths, &["relative".into()]));
        assert!(valid_scope(&Scope::Quick, &[]));
        assert!(valid_scope(&Scope::Full, &[]));
        let id = Uuid::new_v4();
        assert!(
            !Command::CancelScan { scan_id: id }.accepts(&Reply::ScanCancelRequested {
                scan_id: Uuid::new_v4()
            })
        );
        let raw=br#"{"jsonrpc":"2.0","id":1,"method":"StartScan","params":{"scope":"Quick","target_paths":[],"arbitrary":true}}"#;
        assert_eq!(decode(raw), Err((Some(1), Code::IpcInvalidParams)));

        let legacy = format!(
            r#"{{"scan_id":"{id}","state":"Complete","scanned_count":3,"findings_count":1,"skipped_count":0,"current_path_hint":""}}"#
        );
        let parsed: ScanProgressEvent = serde_json::from_str(&legacy).unwrap();
        assert_eq!(parsed.total_count, None);
        assert!(parsed.valid());
    }
}
