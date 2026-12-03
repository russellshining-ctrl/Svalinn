//! Only scanner-created quarantine proposals can reach the executor.
use super::vault;
use anyhow::{Context, Result};
use edr_approval::{ActionProposal, ActionType, ApprovalStore, Error, ProposalStatus};
use edr_ipc::{Code, Command, Endpoint, Listener, Reply};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Mutex,
};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{Arc, mpsc},
    thread,
};
use tokio::{runtime, sync::oneshot};
use uuid::Uuid;

fn endpoint(store: &Path) -> Result<Endpoint> {
    let store = vault::dir(store)?;
    #[cfg(windows)]
    {
        Ok(Endpoint::new(&format!(
            "{:x}",
            Sha256::digest(store.as_os_str().as_encoded_bytes())
        ))?)
    }
    #[cfg(unix)]
    {
        Ok(Endpoint::new(store.join("ipc"))?)
    }
}
fn runtime() -> Result<runtime::Runtime> {
    Ok(runtime::Builder::new_current_thread()
        .enable_all()
        .build()?)
}
pub fn client(store: &Path, command: Command) -> Result<serde_json::Value> {
    let reply = runtime()?
        .block_on(edr_ipc::call(&endpoint(store)?, 1, &command))
        .map_err(|code| {
            anyhow::anyhow!(
                "{}",
                serde_json::json!({"code":code,"message":code.message()})
            )
        })?;
    Ok(serde_json::to_value(reply)?)
}
fn map(e: Error) -> Code {
    match e {
        Error::Expired => Code::ProposalExpired,
        Error::TargetDrift => Code::TargetDrift,
        Error::AuditTamperDetected => Code::AuditTamperDetected,
        Error::NotFound => Code::ProposalNotFound,
        Error::InvalidState => Code::InvalidProposalState,
        Error::InvalidProposal => Code::IpcInvalidParams,
        Error::AlreadyExists => Code::InvalidProposalState,
        Error::RecordTooLarge | Error::UnsafeStore | Error::Io => Code::InternalError,
    }
}
#[derive(Default)]
struct Recent(VecDeque<edr_ipc::Alert>);
impl Recent {
    fn push(&mut self, alert: edr_ipc::Alert) {
        if self.0.len() >= usize::from(edr_ipc::MAX_ITEMS) {
            self.0.pop_back();
        }
        self.0.push_front(alert);
    }
    fn list(&self, limit: u16, category: Option<edr_ipc::Category>) -> Vec<edr_ipc::Alert> {
        self.0
            .iter()
            .filter(|a| category.is_none_or(|c| c == a.category))
            .take(limit.into())
            .cloned()
            .collect()
    }
}
type Worker = Mutex<Option<thread::JoinHandle<()>>>;

fn reap(slot: &mut Option<thread::JoinHandle<()>>) {
    if slot.as_ref().is_some_and(thread::JoinHandle::is_finished)
        && slot.take().unwrap().join().is_err()
    {
        eprintln!("maintenance worker panicked");
    }
}
fn join_worker(worker: &Worker) {
    let handle = worker.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(t) = handle
        && t.join().is_err()
    {
        eprintln!("maintenance worker panicked during shutdown");
    }
}
pub(super) struct Host {
    pub(super) forensics: Option<crate::forensics::Forensics>,
    ledger: PathBuf,
    manager: crate::scans::Manager,
    schedules: Option<Mutex<crate::schedules::Scheduler>>,
    telemetry_thread: Mutex<Option<thread::JoinHandle<()>>>,
    scan_thread: Mutex<Option<thread::JoinHandle<()>>>,
    network_thread: Worker,
    drill_thread: Worker,
    intel_thread: Worker,
    intel_mgr: Mutex<crate::intel::IntelManager>,
    intel: PathBuf,
    excluded: Vec<PathBuf>,
    recent: Mutex<Recent>,
    store: ApprovalStore,
    active: Mutex<BTreeMap<Uuid, chrono::DateTime<chrono::Utc>>>,
    ttl: u16,
    root: PathBuf,
    vault: Option<PathBuf>,
}
impl Host {
    fn propose(
        &self,
        p: &Path,
        hash: &str,
        source: Option<edr_approval::ScanSource>,
    ) -> Result<Uuid> {
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .context("unsupported filename")?;
        let desc = format!(
            "Quarantine file {} (SHA-256 {hash}).",
            name.escape_default().take(400).collect::<String>()
        );
        let mut a =
            ActionProposal::new(
                ActionType::QuarantineFile,
                p.to_str().context("unsupported path")?.into(),
                hash.into(),
                if source.is_some()
                    && (p.parent() != Some(self.root.as_path()) || self.vault.is_none())
                {
                    "SCAN_REVIEW_ONLY"
                } else {
                    "FILE_DETECTION"
                }
                .into(),
                desc,
                true,
            )?;
        a.scan_source = source;
        a.expires_at = a.created_at + std::time::Duration::from_secs(self.ttl.into());
        let mut active = self
            .active
            .lock()
            .map_err(|_| anyhow::anyhow!("approval index unavailable"))?;
        anyhow::ensure!(active.len() < 4096, "LIMIT: pending proposals");
        let p = self.store.create(a)?.proposal;
        let id = p.proposal_id;
        active.insert(id, p.expires_at);
        Ok(id)
    }
    pub(super) fn incident_proposal(
        &self,
        id: Uuid,
        e: &edr_behavior::chain::Observation,
    ) -> Result<()> {
        let mut p = ActionProposal::new(
            ActionType::ReviewIncident,
            format!("incident:{id}"),
            format!("{:x}", Sha256::digest(id.as_bytes())),
            "INCIDENT_REVIEW".into(),
            format!(
                "Review related activity: {} (PID {}, rule {}, technique {}). Open the timeline for evidence. No file or network change will be made.",
                e.image.escape_default().take(128).collect::<String>(),
                e.pid,
                e.rule,
                e.technique
            ),
            true,
        )?;
        p.proposal_id = id;
        let mut active = self
            .active
            .lock()
            .map_err(|_| anyhow::anyhow!("index unavailable"))?;
        anyhow::ensure!(active.len() < 4096, "pending index full");
        match self.store.create(p) {
            Ok(s) => {
                active.insert(id, s.proposal.expires_at);
            }
            Err(Error::AlreadyExists) => {
                self.store.get(id)?;
                return Ok(());
            }
            Err(err) => return Err(err.into()),
        }
        self.recent
            .lock()
            .map_err(|_| anyhow::anyhow!("history unavailable"))?
            .push(edr_ipc::Alert {
                alert_id: id,
                category: edr_ipc::Category::Behavior,
                reason_code: "INCIDENT_REVIEW".into(),
                summary_en: format!("Review related activity [{}].", e.rule),
                evidence: Some(edr_ipc::AlertEvidence {
                    unix_seconds: e.at,
                    severity: match e.weight {
                        0..=39 => "Low",
                        40..=74 => "Medium",
                        _ => "High",
                    }
                    .into(),
                    subject: e.image.clone(),
                    proposal_id: Some(id),
                }),
            });
        Ok(())
    }
    pub(super) fn has_vault(&self) -> bool {
        self.vault.is_some()
    }
    pub(super) fn verify_ledger(&self) -> Result<()> {
        Ok(self.store.verify_ledger()?)
    }
    pub(super) fn drill_all(&self) -> Result<(u32, u32)> {
        let v = self.vault.as_ref().context("no quarantine vault")?;
        let f = self
            .forensics
            .as_ref()
            .context("no protected scratch space")?;
        self.store.verify_ledger()?;
        let mut ids = BTreeSet::new();
        for entry in fs::read_dir(&self.ledger)? {
            let p = entry?.path();
            if p.extension().is_some_and(|x| x == "jsonl")
                && let Some(id) = p
                    .file_stem()
                    .and_then(|x| x.to_str())
                    .and_then(|x| Uuid::parse_str(x).ok())
            {
                ids.insert(id);
            }
        }
        anyhow::ensure!(ids.len() <= 16384, "drill index exceeds safety budget");
        let mut expected = BTreeSet::new();
        let (mut n, mut failed) = (0, 0);
        for s in self.store.get_many(ids)? {
            if s.status == ProposalStatus::Executed
                && s.proposal.action_type == ActionType::QuarantineFile
            {
                let p = s.proposal;
                anyhow::ensure!(expected.len() < 256, "drill exceeds 256-case work limit");
                expected.insert(p.proposal_id);
                n += 1;
                if vault::drill(
                    &self.root,
                    v,
                    p.proposal_id,
                    Path::new(&p.target),
                    &p.expected_state_hash,
                    &f.dir,
                )
                .is_err()
                {
                    failed += 1
                }
            }
        }
        for entry in fs::read_dir(v)? {
            let p = entry?.path();
            if !p
                .file_name()
                .and_then(|x| x.to_str())
                .and_then(|x| Uuid::parse_str(x).ok())
                .is_some_and(|id| expected.contains(&id))
            {
                n += 1;
                failed += 1
            }
        }
        Ok((n, failed))
    }
    pub(super) fn dispatch_reconcile(self: &Arc<Self>, now: i64) -> edr_ipc::Result<()> {
        let Some(f) = &self.forensics else {
            return Ok(());
        };
        match f.net.try_lock() {
            Ok(n) if !n.needs_reconcile(now) => return Ok(()),
            Ok(_) => (),
            Err(std::sync::TryLockError::WouldBlock) => return Ok(()),
            Err(_) => return Err(Code::IpcUnavailable),
        }
        let mut slot = match self.network_thread.try_lock() {
            Ok(s) => s,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(()),
            Err(_) => return Err(Code::IpcUnavailable),
        };
        reap(&mut slot);
        if slot.is_none() {
            let h = Arc::clone(self);
            *slot = Some(
                thread::Builder::new()
                    .name("network-lease-recovery".into())
                    .spawn(move || {
                        if let Some(f) = &h.forensics {
                            // Recheck under the lock; the lease may have changed since dispatch.
                            let result = f
                                .net
                                .lock()
                                .map_err(|_| anyhow::anyhow!("network lock"))
                                .and_then(|mut n| n.reconcile());
                            if let Err(e) = result {
                                eprintln!("network recovery: {e}");
                            }
                        }
                    })
                    .map_err(|_| Code::InternalError)?,
            );
        }
        Ok(())
    }

    pub(super) fn start_drill(self: &Arc<Self>) -> edr_ipc::Result<Reply> {
        let f = self.forensics.as_ref().ok_or(Code::IpcUnknownMethod)?;
        let mut slot = self.drill_thread.lock().map_err(|_| Code::IpcUnavailable)?;
        reap(&mut slot);
        let mut d = f.drill.lock().map_err(|_| Code::IpcUnavailable)?;
        if slot.is_none() {
            let h = Arc::clone(self);
            *slot = Some(
                thread::Builder::new()
                    .name("restore-integrity-drill".into())
                    .spawn(move || {
                        let result = h.drill_all();
                        if let Some(f) = &h.forensics
                            && let Ok(mut state) = f.drill.lock()
                        {
                            *state = match result {
                                Ok((n, b)) => {
                                    ((if b == 0 { "Complete" } else { "Failed" }).into(), n, b)
                                }
                                Err(e) => {
                                    eprintln!("restore integrity drill: {e}");
                                    ("Failed".into(), 0, 0)
                                }
                            }
                        }
                    })
                    .map_err(|_| Code::InternalError)?,
            );
            *d = ("Running".into(), 0, 0);
        }
        Ok(Reply::RestoreDrill {
            state: d.0.clone(),
            checked: d.1,
            failed: d.2,
        })
    }

    fn forensic_command(self: &Arc<Self>, c: &Command) -> edr_ipc::Result<Reply> {
        let f = self.forensics.as_ref().ok_or(Code::IpcUnknownMethod)?;
        match c {
            Command::GetHostIsolation {} => match f.net.try_lock() {
                Ok(n) => Ok(Reply::HostControl {
                    state: n.state.into(),
                    lease_until: n.until(),
                    detail: "Daemon lease state; not a general firewall health check.".into(),
                }),
                Err(std::sync::TryLockError::WouldBlock) => Ok(Reply::HostControl {
                    state: "Applying".into(),
                    lease_until: 0,
                    detail: "Local network policy operation in progress.".into(),
                }),
                Err(_) => Err(Code::IpcUnavailable),
            },
            Command::IsolateHostNetwork { .. } | Command::RestoreHostNetwork {} => {
                let secs = if let Command::IsolateHostNetwork { auto_rollback_secs } = c {
                    Some(*auto_rollback_secs)
                } else {
                    None
                };
                let n = match f.net.try_lock() {
                    Ok(n) => n,
                    Err(std::sync::TryLockError::WouldBlock) => return Err(Code::NetworkBusy),
                    Err(_) => return Err(Code::InternalError),
                };
                let target = n.target(secs).map_err(|_| Code::InvalidProposalState)?;
                let (action, reason, msg) = if let Some(s) = secs {
                    (
                        ActionType::IsolateHostNetwork,
                        "HOST_ISOLATION",
                        format!(
                            "Disconnect remote peers, including remote administration. Local IPC remains available. Automatic rollback after {s} seconds."
                        ),
                    )
                } else {
                    (ActionType::RestoreHostNetwork,"HOST_RESTORE","Remove only Svalinn isolation rules; other firewall policy remains unchanged.".into())
                };
                let p = ActionProposal::new(
                    action,
                    target.clone(),
                    n.binding(&target),
                    reason.into(),
                    msg,
                    true,
                )
                .map_err(map)?;
                let mut active = self.active.lock().map_err(|_| Code::IpcUnavailable)?;
                if active.len() >= 4096 {
                    return Err(Code::InternalError);
                }
                let p = self.store.create(p).map_err(map)?.proposal;
                let id = p.proposal_id;
                active.insert(id, p.expires_at);
                Ok(Reply::HostProposal { proposal_id: id })
            }
            Command::ProposeAllowlist {
                source,
                image,
                parent,
                rule,
            } => {
                let ctx = edr_behavior::chain::AllowContext {
                    source: source.clone(),
                    image: image.clone(),
                    parent: parent.clone(),
                    rule: rule.clone(),
                };
                if !ctx.valid() {
                    return Err(Code::IpcInvalidParams);
                }
                let target = serde_json::to_string(&ctx).map_err(|_| Code::InternalError)?;
                let binding = f.allow_binding(&target).map_err(|_| Code::InternalError)?;
                let msg = format!(
                    "Suppress scoring for rule {} when image {} is spawned by {} (source {}). Capture continues.",
                    ctx.rule, ctx.image, ctx.parent, ctx.source
                );
                let p = ActionProposal::new(
                    ActionType::AddAllowlistRule,
                    target,
                    binding,
                    "ALLOWLIST_RULE".into(),
                    msg,
                    true,
                )
                .map_err(map)?;
                let mut active = self.active.lock().map_err(|_| Code::IpcUnavailable)?;
                if active.len() >= 4096 {
                    return Err(Code::InternalError);
                }
                let p = self.store.create(p).map_err(map)?.proposal;
                let id = p.proposal_id;
                active.insert(id, p.expires_at);
                Ok(Reply::HostProposal { proposal_id: id })
            }
            Command::ConfirmHostAction { proposal_id: id } => {
                let s = self.store.get(*id).map_err(map)?;
                if s.proposal.action_type == ActionType::AddAllowlistRule {
                    if s.status != ProposalStatus::Pending {
                        return Err(Code::InvalidProposalState);
                    }
                    let ctx: edr_behavior::chain::AllowContext =
                        serde_json::from_str(&s.proposal.target).map_err(|_| Code::TargetDrift)?;
                    let binding = f
                        .allow_binding(&s.proposal.target)
                        .map_err(|_| Code::InternalError)?;
                    self.store
                        .approve(*id, &binding)
                        .map_err(|e| self.decision_error(*id, e))?;
                    let claim = self
                        .store
                        .begin_execution(*id, &binding)
                        .map_err(|e| self.decision_error(*id, e))?;
                    let outcome = f.apply_allow(ctx);
                    claim.finish(outcome.is_ok()).map_err(map)?;
                    self.forget(*id)?;
                    outcome.map_err(|_| Code::ExecutionFailed)?;
                    return Ok(Reply::HostActionAccepted { proposal_id: *id });
                }
                let mut worker = self
                    .network_thread
                    .lock()
                    .map_err(|_| Code::IpcUnavailable)?;
                reap(&mut worker);
                if worker.is_some() {
                    return Err(Code::NetworkBusy);
                }
                let p = s.proposal;
                let n = match f.net.try_lock() {
                    Ok(n) => n,
                    Err(std::sync::TryLockError::WouldBlock) => return Err(Code::NetworkBusy),
                    Err(_) => return Err(Code::InternalError),
                };
                let secs = match p.action_type {
                    ActionType::IsolateHostNetwork => Some(
                        p.target
                            .strip_prefix("isolate:")
                            .and_then(|x| x.parse().ok())
                            .ok_or(Code::TargetDrift)?,
                    ),
                    ActionType::RestoreHostNetwork => None,
                    _ => return Err(Code::InvalidProposalState),
                };
                if s.status != ProposalStatus::Pending
                    || n.target(secs).ok().as_deref() != Some(&p.target)
                {
                    return Err(Code::InvalidProposalState);
                }
                // A spawn failure cannot strand an approval. The worker will
                // only attempt a claim when the signed approval is durable.
                let binding = n.binding(&p.target);
                drop(n);
                let (go, approved) = mpsc::channel::<()>();
                let h = self.clone();
                let id = *id;
                let handle = thread::Builder::new()
                    .name("approved-network-change".into())
                    .spawn(move || {
                        if approved.recv().is_err() {
                            return;
                        }
                        let result = (|| -> Result<()> {
                            let f = h.forensics.as_ref().context("no forensics")?;
                            let mut n =
                                f.net.lock().map_err(|_| anyhow::anyhow!("network lock"))?;
                            let claim = h
                                .store
                                .begin_execution(id, &n.binding(&p.target))
                                .map_err(|e| h.decision_error(id, e))?;
                            let outcome = n.execute(&p.target, id);
                            claim.finish(outcome.is_ok())?;
                            h.forget(id)?;
                            outcome
                        })();
                        if let Err(e) = result {
                            eprintln!("host action {id}: {e}")
                        }
                    })
                    .map_err(|_| Code::InternalError)?;
                if let Err(e) = self.store.approve(id, &binding) {
                    drop(go);
                    if handle.join().is_err() {
                        eprintln!("maintenance worker panicked during rollback");
                    }
                    return Err(self.decision_error(id, e));
                }
                *worker = Some(handle);
                go.send(()).map_err(|_| Code::InternalError)?;
                Ok(Reply::HostActionAccepted { proposal_id: id })
            }
            Command::RunRestoreIntegrityDrill {} => self.start_drill(),
            Command::GetRestoreDrill {} => {
                let d = f.drill.lock().map_err(|_| Code::IpcUnavailable)?;
                Ok(Reply::RestoreDrill {
                    state: d.0.clone(),
                    checked: d.1,
                    failed: d.2,
                })
            }
            _ => f.query(c),
        }
    }
    fn schedules(&self) -> edr_ipc::Result<std::sync::MutexGuard<'_, crate::schedules::Scheduler>> {
        self.schedules
            .as_ref()
            .ok_or(Code::IpcUnknownMethod)?
            .lock()
            .map_err(|_| Code::IpcUnavailable)
    }
    fn launch(
        self: &Arc<Self>,
        mut event: edr_ipc::ScanProgressEvent,
        job: crate::scans::Job,
    ) -> edr_ipc::Result<()> {
        let h = self.clone();
        let mut handle = self.scan_thread.lock().map_err(|_| Code::IpcUnavailable)?;
        let mut failed = event.clone();
        let spawned = thread::Builder::new()
            .name("daemon-scan".into())
            .spawn(move || {
                let origin = if job.background {
                    edr_approval::ScanSource::ScheduledScan
                } else {
                    edr_approval::ScanSource::ManualScan
                };
                let outcome = job.run(&h.intel, &h.excluded, &mut event, &h.manager, |p, hash| {
                    h.propose(p, hash, Some(origin)).map(|_| ())
                });
                event.state = match outcome {
                    Err(err) => {
                        eprintln!("scan {} failed: {err}", event.scan_id);
                        edr_ipc::ScanState::Failed
                    }
                    Ok(()) if job.token.cancelled() => edr_ipc::ScanState::Cancelled,
                    Ok(()) => edr_ipc::ScanState::Complete,
                };
                event.current_path_hint.clear();
                if job.background
                    && let Err(err) = h
                        .schedules()
                        .map_err(anyhow::Error::from)
                        .and_then(|mut db| db.finish(&event))
                {
                    eprintln!("scan summary not saved: {err}");
                    event.state = edr_ipc::ScanState::Failed;
                }
                h.manager.publish(&event);
            });
        match spawned {
            Ok(t) => {
                *handle = Some(t);
                Ok(())
            }
            Err(_) => {
                failed.state = edr_ipc::ScanState::Failed;
                self.manager.publish(&failed);
                Err(Code::IpcUnavailable)
            }
        }
    }
    fn tick(self: &Arc<Self>) -> Result<()> {
        if self.schedules.is_none() {
            return Ok(());
        }
        let mut db = self.schedules()?;
        let now = chrono::Utc::now().timestamp();
        for i in 0..db.rows.len() {
            let r = &db.rows[i];
            if !r.schedule.enabled || now < r.next_due {
                continue;
            }
            if !crate::schedules::should_run(r, now) {
                db.advance(i, now, None)?;
                continue;
            }
            let s = r.schedule.clone();
            let (mut event, token) = match self.manager.reserve() {
                Ok(v) => v,
                Err(Code::ScanBusy) => continue,
                Err(e) => return Err(e.into()),
            };
            if let Err(err) = db.advance(i, now, Some(event.clone())) {
                event.state = edr_ipc::ScanState::Failed;
                self.manager.publish(&event);
                return Err(err);
            }
            let result = self.launch(
                event.clone(),
                crate::scans::Job {
                    scope: s.scope,
                    paths: s.target_paths,
                    background: true,
                    token,
                },
            );
            if result.is_err() {
                event.state = edr_ipc::ScanState::Failed;
                db.finish(&event)?;
            }
            result?;
            break;
        }
        Ok(())
    }

    fn expire_due(&self, now: chrono::DateTime<chrono::Utc>) -> edr_ipc::Result<()> {
        // A producer may be persisting a new proposal while holding the index.
        // Defer to the next tick rather than waiting behind that disk operation.
        let mut active = match self.active.try_lock() {
            Ok(index) => index,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(()),
            Err(_) => return Err(Code::IpcUnavailable),
        };
        let due: Vec<Uuid> = active
            .iter()
            .filter_map(|(id, expires)| (*expires <= now).then_some(*id))
            .collect();
        if due.is_empty() {
            return Ok(());
        }
        for s in self.store.get_many(due).map_err(map)? {
            let id = s.proposal.proposal_id;
            if !matches!(s.status, ProposalStatus::Pending | ProposalStatus::Approved)
                || s.execution_started
            {
                active.remove(&id);
            }
        }
        Ok(())
    }
    fn forget(&self, id: Uuid) -> edr_ipc::Result<()> {
        self.active
            .lock()
            .map_err(|_| Code::IpcUnavailable)?
            .remove(&id);
        Ok(())
    }
    fn decision_error(&self, id: Uuid, err: Error) -> Code {
        // Both errors denote terminal transitions already recorded by the store.
        if matches!(err, Error::Expired | Error::TargetDrift)
            && let Err(code) = self.forget(id)
        {
            return code;
        }
        map(err)
    }
    fn list(&self, limit: u16) -> edr_ipc::Result<Reply> {
        let mut items = vec![];
        let mut active = self.active.lock().map_err(|_| Code::IpcUnavailable)?;
        for s in self.store.get_many(active.keys().copied()).map_err(map)? {
            let id = s.proposal.proposal_id;
            if !matches!(s.status, ProposalStatus::Pending | ProposalStatus::Approved)
                || s.execution_started
            {
                active.remove(&id);
            }
            if s.status == ProposalStatus::Pending && items.len() < usize::from(limit) {
                items.push(edr_ipc::Proposal {
                    proposal_id: id,
                    status: edr_ipc::State::Pending,
                    reason_code: s.proposal.reason_code,
                    summary_en: s.proposal.summary_en,
                });
            }
        }
        Ok(Reply::Proposals { items })
    }
    fn spawn_intel_update(self: &Arc<Self>) -> edr_ipc::Result<()> {
        let mut slot = self.intel_thread.lock().map_err(|_| Code::IpcUnavailable)?;
        reap(&mut slot);
        if slot.is_some() {
            return Err(Code::UpdateBusy);
        }
        let (feed, key_path) = self
            .intel_mgr
            .lock()
            .map_err(|_| Code::IpcUnavailable)?
            .begin_update()?;
        let h = self.clone();
        match thread::Builder::new()
            .name("intel-update".into())
            .spawn(move || {
                let outcome = crate::worker("svalinn-validate").and_then(|validator| {
                    crate::intel::execute_update(&h.intel, &feed, &key_path, &validator)
                });
                if let Ok(mut mgr) = h.intel_mgr.lock() {
                    mgr.finish_update(outcome, crate::intel::now_unix());
                }
            }) {
            Ok(t) => {
                *slot = Some(t);
                Ok(())
            }
            Err(err) => {
                if let Ok(mut mgr) = self.intel_mgr.lock() {
                    mgr.finish_update(Err(err.into()), crate::intel::now_unix());
                }
                Err(Code::InternalError)
            }
        }
    }
    fn intel_tick(self: &Arc<Self>) {
        let due = self
            .intel_mgr
            .lock()
            .ok()
            .is_some_and(|m| m.due(crate::intel::now_unix()));
        if due && let Err(e) = self.spawn_intel_update() {
            eprintln!("Intel auto-update: {e}");
        }
    }
    fn intel_command(self: &Arc<Self>, c: &Command) -> edr_ipc::Result<Reply> {
        match c {
            Command::GetIntelStatus {} => Ok(self
                .intel_mgr
                .lock()
                .map_err(|_| Code::IpcUnavailable)?
                .status()),
            Command::ListThreats { kind, limit } => Ok(Reply::ThreatList {
                items: crate::intel::list_threats(&self.intel, *kind, *limit),
            }),
            Command::SaveIntelConfig {
                auto_enabled,
                interval_hours,
                feed,
                public_key_path,
            } => {
                self.intel_mgr
                    .lock()
                    .map_err(|_| Code::IpcUnavailable)?
                    .save_config(
                        *auto_enabled,
                        *interval_hours,
                        feed.clone(),
                        public_key_path.clone(),
                        crate::intel::now_unix(),
                    )?;
                Ok(Reply::IntelConfigSaved {})
            }
            Command::RunIntelUpdate {} => {
                self.spawn_intel_update()?;
                Ok(Reply::IntelUpdateStarted {})
            }
            _ => Err(Code::IpcUnknownMethod),
        }
    }
    fn handle(self: &Arc<Self>, c: &Command) -> edr_ipc::Result<Reply> {
        match c {
            Command::StartScan {
                scope,
                target_paths,
            } if self.schedules.is_some() => {
                let (e, token) = self.manager.reserve()?;
                let scan_id = e.scan_id;
                self.launch(
                    e,
                    crate::scans::Job {
                        scope: scope.clone(),
                        paths: target_paths.clone(),
                        background: false,
                        token,
                    },
                )?;
                Ok(Reply::ScanStarted { scan_id })
            }
            Command::CancelScan { scan_id } => {
                self.manager.cancel(*scan_id)?;
                Ok(Reply::ScanCancelRequested { scan_id: *scan_id })
            }
            Command::GetScanProgress {} => Ok(Reply::ScanProgress {
                event: self.manager.current()?,
            }),
            Command::GetSchedules {} => Ok(Reply::Schedules {
                items: self.schedules()?.rows.clone(),
            }),
            Command::UpsertSchedule { schedule } => {
                let mut db = self.schedules()?;
                if db.rows.len() >= 8
                    && !db
                        .rows
                        .iter()
                        .any(|r| r.schedule.schedule_id == schedule.schedule_id)
                {
                    return Err(Code::IpcInvalidParams);
                }
                db.upsert(schedule.clone(), chrono::Utc::now().timestamp())
                    .map_err(|_| Code::InternalError)?;
                Ok(Reply::ScheduleSaved {
                    schedule_id: schedule.schedule_id,
                })
            }
            Command::DeleteSchedule { schedule_id } => {
                let mut db = self.schedules()?;
                if !db
                    .rows
                    .iter()
                    .any(|r| r.schedule.schedule_id == *schedule_id)
                {
                    return Err(Code::IpcInvalidParams);
                }
                db.delete(*schedule_id).map_err(|_| Code::InternalError)?;
                Ok(Reply::ScheduleDeleted {
                    schedule_id: *schedule_id,
                })
            }

            Command::ListRecentAlerts { limit, category } => Ok(Reply::RecentAlerts {
                items: self
                    .recent
                    .lock()
                    .map_err(|_| Code::IpcUnavailable)?
                    .list(*limit, *category),
            }),
            Command::ListQuarantine { limit } => {
                let vault = self.vault.as_deref().ok_or(Code::InvalidProposalState)?;
                let ids =
                    vault::case_ids(vault, usize::from(*limit)).map_err(|_| Code::InternalError)?;
                Ok(Reply::Quarantine {
                    items: ids
                        .into_iter()
                        .map(|quarantine_id| edr_ipc::QuarantineItem {
                            quarantine_id,
                            summary_en: "Quarantine case directory.".into(),
                        })
                        .collect(),
                })
            }
            Command::ListProposals { limit } => self.list(*limit),
            Command::RejectProposal {
                proposal_id: id,
                reason,
            } => {
                self.store
                    .reject(*id, reason)
                    .map_err(|e| self.decision_error(*id, e))?;
                self.forget(*id)?;
                Ok(Reply::ProposalRejected { proposal_id: *id })
            }
            Command::RejectProposalWithFeedback {
                proposal_id: id,
                reason,
                mark_as_false_positive,
            } => {
                let snap = self.store.get(*id).map_err(map)?;
                self.store
                    .reject(*id, reason)
                    .map_err(|e| self.decision_error(*id, e))?;
                self.forget(*id)?;
                if *mark_as_false_positive
                    && snap.proposal.action_type == ActionType::ReviewIncident
                    && let Some(inc_id) = snap
                        .proposal
                        .target
                        .strip_prefix("incident:")
                        .and_then(|s| Uuid::parse_str(s).ok())
                    && let Some(f) = &self.forensics
                    && let Ok(mut db) = f.db.lock()
                {
                    let _ = db.feedback(inc_id, true);
                }
                Ok(Reply::ProposalRejected { proposal_id: *id })
            }
            Command::ApproveProposal { proposal_id: id } => {
                let s = self.store.get(*id).map_err(map)?;
                let target = Path::new(&s.proposal.target);
                let v = self.vault.as_deref().ok_or(Code::InvalidProposalState)?;
                if s.proposal.action_type != ActionType::QuarantineFile
                    || target.parent() != Some(self.root.as_path())
                {
                    return Err(Code::InvalidProposalState);
                }
                // Empty string cannot match a valid expected SHA-256. An unreadable or
                // redirected target is treated as drift, never as authorization.
                let fresh = || {
                    vault::dir(&self.root)
                        .ok()
                        .filter(|p| p == &self.root)
                        .and_then(|_| vault::digest(target).ok())
                        .unwrap_or_default()
                };
                self.store
                    .approve(
                        *id,
                        &if s.status == ProposalStatus::Pending {
                            fresh()
                        } else {
                            String::new()
                        },
                    )
                    .map_err(|e| self.decision_error(*id, e))?;
                let claim = self
                    .store
                    .begin_execution(*id, &fresh())
                    .map_err(|e| self.decision_error(*id, e))?;
                let outcome =
                    vault::isolate(&self.root, v, target, &s.proposal.expected_state_hash, *id);
                claim.finish(outcome.is_ok()).map_err(map)?;
                self.forget(*id)?;
                outcome.map_err(|_| Code::ExecutionFailed)?;
                Ok(Reply::ProposalApproved { proposal_id: *id })
            }
            _ if c.is_forensics() => self.forensic_command(c),
            _ if c.is_intel() => self.intel_command(c),
            _ => Err(Code::IpcUnknownMethod),
        }
    }
}
pub struct Service {
    host: Arc<Host>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<thread::JoinHandle<()>>,
}
impl Service {
    pub fn start(
        store: &Path,
        root: &Path,
        vault: Option<&Path>,
        ttl: u16,
        daemon: bool,
    ) -> Result<Self> {
        let ep = endpoint(store)?;
        // A restarted daemon cannot redirect an old approval into a new vault.
        let mut namespace = Sha256::new();
        namespace.update(root.as_os_str().as_encoded_bytes());
        namespace.update([0]);
        if let Some(v) = vault {
            namespace.update(v.as_os_str().as_encoded_bytes());
        }
        let store = vault::dir(store)?;
        let ledger = store.join(format!("proposals-{:x}", namespace.finalize()));
        // Read only from trusted service configuration, never IPC parameters.
        let journal = if let Some(parent) = std::env::var_os("SVALINN_AUDIT_TRUST_ROOT") {
            let parent = Path::new(&parent);
            anyhow::ensure!(parent.is_absolute(), "audit trust root must be absolute");
            let parent = vault::dir(parent)?;
            vault::disjoint(&parent, &store)?;
            vault::disjoint(&parent, root)?;
            if let Some(v) = vault {
                vault::disjoint(&parent, v)?;
            }
            let binding = Sha256::digest(ledger.as_os_str().as_encoded_bytes());
            ApprovalStore::open_with_trust(&ledger, parent.join(format!("audit-{binding:x}")))?
        } else {
            ApprovalStore::open(&ledger)?
        };
        let mut ids = Vec::new();
        for entry in fs::read_dir(&ledger)? {
            let path = entry?.path();
            if path.extension().is_some_and(|ext| ext == "jsonl")
                && let Some(id) = path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .and_then(|s| Uuid::parse_str(s).ok())
            {
                ids.push(id);
            }
        }
        let mut active = BTreeMap::new();
        for s in journal.get_many(ids)? {
            if matches!(s.status, ProposalStatus::Pending | ProposalStatus::Approved)
                && !s.execution_started
            {
                active.insert(s.proposal.proposal_id, s.proposal.expires_at);
            }
        }
        let mut excluded = vec![store.clone()];
        if let Some(v) = vault {
            excluded.push(v.into())
        }
        if let Some(p) = std::env::var_os("SVALINN_AUDIT_TRUST_ROOT") {
            excluded.push(vault::dir(Path::new(&p))?)
        }
        let (forensics, events) = if daemon {
            let (f, rx) = crate::forensics::Forensics::open(&store)?;
            (Some(f), Some(rx))
        } else {
            (None, None)
        };
        let host = Arc::new(Host {
            forensics,
            ledger,
            manager: Default::default(),
            telemetry_thread: Default::default(),
            scan_thread: Default::default(),
            network_thread: Default::default(),
            drill_thread: Default::default(),
            intel_thread: Default::default(),
            intel_mgr: Mutex::new(crate::intel::IntelManager::open(&store)),
            schedules: if daemon {
                Some(Mutex::new(crate::schedules::Scheduler::open(&store)?))
            } else {
                None
            },
            intel: store,
            excluded,
            recent: Mutex::default(),
            store: journal,
            active: Mutex::new(active),
            ttl,
            root: root.into(),
            vault: vault.map(Path::to_owned),
        });
        let (ready, rx) = mpsc::sync_channel(1);
        let (stop, mut shutdown) = oneshot::channel();
        let h = host.clone();
        let rt = runtime()?;
        let thread = thread::spawn(move || {
            rt.block_on(async move {
                let listener = match Listener::bind(&ep) {
                    Ok(l) => l,
                    Err(e) => {
                        let _ = ready.send(Err(e));
                        return;
                    }
                };
                // Only the daemon which acquired the endpoint may persist recovery.
                if daemon && let Err(e)=h.schedules().and_then(|mut s|s.recover().map_err(|_|Code::InternalError)){
                    let _=ready.send(Err(e));return;
                }
                if let Some(rx)=events { let weak=Arc::downgrade(&h); if let Ok(mut handle)=h.telemetry_thread.lock(){*handle=Some(thread::spawn(move||crate::forensics::consume(weak,rx)));} }
                if ready.send(Ok(())).is_err() {
                    return;
                }
                let mut tick = tokio::time::interval(std::time::Duration::from_secs(2));
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    let request = edr_ipc::serve_one(&listener, |cmd| h.handle(cmd));
                    tokio::pin!(request);
                    // Maintenance must not cancel an in-flight client request.
                    loop {
                        tokio::select! {
                            _ = &mut shutdown => return,
                            result = &mut request => {
                                if let Err(e)=result { eprintln!("IPC: {e}"); }
                                break;
                            },
                            _ = tick.tick() => {
                                if let Err(e)=h.tick(){eprintln!("Scan scheduler: {e}")}
                                h.intel_tick();
                                if let Err(e)=h.expire_due(chrono::Utc::now()) { eprintln!("Approval expiry: {e}"); }
                            }
                        }
                    }
                }
            })
        });
        rx.recv()??;
        Ok(Self {
            host,
            stop: Some(stop),
            thread: Some(thread),
        })
    }
    pub fn observe(&self, e: edr_behavior::chain::Observation) {
        if let Some(f) = &self.host.forensics {
            f.submit(e)
        }
    }
    pub fn source_gap(&self, n: u64) {
        if let Some(f) = &self.host.forensics {
            f.drops.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
        }
    }
    #[cfg(windows)]
    pub fn sensor_counter(&self) -> Option<Arc<std::sync::atomic::AtomicU64>> {
        self.host.forensics.as_ref().map(|f| f.drops.clone())
    }
    #[cfg(windows)]
    pub fn registry_gap_counter(&self) -> Option<Arc<std::sync::atomic::AtomicU64>> {
        self.host
            .forensics
            .as_ref()
            .map(|f| f.unnamed_registry.clone())
    }
    #[cfg(windows)]
    pub fn set_etw_active(&self, value: bool) {
        if let Some(f) = &self.host.forensics {
            f.etw_active
                .store(value, std::sync::atomic::Ordering::Relaxed);
        }
    }
    pub fn forensic_enabled(&self) -> bool {
        self.host.forensics.is_some()
    }
    pub fn record(&self, alert: edr_ipc::Alert) -> Result<()> {
        self.host
            .recent
            .lock()
            .map_err(|_| anyhow::anyhow!("Alert history unavailable"))?
            .push(alert);
        Ok(())
    }
    pub fn propose(&self, p: &Path, hash: &str) -> Result<Uuid> {
        self.host.propose(p, hash, None)
    }
}
impl Drop for Service {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
        if let Some(f) = &self.host.forensics {
            f.stop();
        }
        if let Ok(mut handle) = self.host.telemetry_thread.lock()
            && let Some(t) = handle.take()
        {
            let _ = t.join();
        }
        // IPC and telemetry have both stopped: no new workers can be dispatched.
        join_worker(&self.host.network_thread);
        join_worker(&self.host.drill_thread);
        join_worker(&self.host.intel_thread);
        if let Ok(Some(e)) = self.host.manager.current() {
            let _ = self.host.manager.cancel(e.scan_id);
        }
        if let Ok(mut handle) = self.host.scan_thread.lock()
            && let Some(t) = handle.take()
        {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod recent_tests {
    use super::*;
    use edr_ipc::{Alert, Category::*};
    #[test]
    fn recent_is_bounded_newest_first_and_filters_before_limiting() {
        let mut r = Recent::default();
        for n in 1..=105 {
            r.push(Alert {
                alert_id: Uuid::from_u128(n),
                category: if n % 2 == 0 { IocHit } else { YaraMatch },
                evidence: None,
                reason_code: "TEST".into(),
                summary_en: "Fixture".into(),
            });
        }
        let all = r.list(100, None);
        assert_eq!(all.len(), 100);
        assert_eq!(all[0].alert_id.as_u128(), 105);
        assert_eq!(all[99].alert_id.as_u128(), 6);
        assert_eq!(r.list(1, Some(IocHit))[0].alert_id.as_u128(), 104);
        assert!(r.list(100, Some(Behavior)).is_empty());
    }
}

#[cfg(test)]
mod forensics_tests;
