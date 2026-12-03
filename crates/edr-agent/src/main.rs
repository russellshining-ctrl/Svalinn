#![forbid(unsafe_code)]
mod contain;
#[cfg(windows)]
mod etw;
mod forensics;
mod intel;
#[cfg(any(target_os = "macos", target_os = "linux"))]
mod posix_sensor;
mod scan_path;
mod scans;
mod schedules;
mod service;
mod vault;
use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
use edr_behavior::{BehaviorEvent, RuleSet};
use edr_sensor_generic as sensor;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
#[derive(Parser)]
#[command(
    name = "svalinn",
    version,
    about = "User-mode post-write detection (not execution prevention)"
)]
struct Cli {
    #[arg(long, global = true, default_value = ".svalinn")]
    store: PathBuf,
    /// Create a NEW event log (never append to an unrelated file).
    #[arg(long, global = true)]
    jsonl: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}
#[derive(Subcommand)]
enum Cmd {
    Update {
        /// Signed local directory, HTTPS directory, or github-release:svalinn-staging-N.
        #[arg(long)]
        feed: String,
        #[arg(long)]
        public_key: PathBuf,
    },
    ScanFile {
        path: PathBuf,
    },
    /// Stream scan results for one directory tree (or one regular file with --file).
    ScanPath {
        path: PathBuf,
        #[arg(long)]
        file: bool,
    },
    ScanVuln {
        #[arg(default_value = ".")]
        dir: PathBuf,
        #[arg(long)]
        host: bool,
    },
    /// Monitor direct children of one dedicated, trusted directory.
    Watch {
        dir: PathBuf,
        #[arg(long)]
        quarantine: Option<PathBuf>,
        #[arg(long)]
        seconds: Option<u64>,
    },
    /// Run the sensor and private approval endpoint in the foreground.
    Daemon {
        /// Shorten (never extend) the default five-minute approval window.
        #[arg(long,default_value_t=300,value_parser=clap::value_parser!(u16).range(1..=300))]
        proposal_ttl: u16,
        dir: PathBuf,
        #[arg(long)]
        quarantine: Option<PathBuf>,
        #[arg(long)]
        seconds: Option<u64>,
    },
    /// Read up to 100 alerts recorded in this monitoring session, newest first.
    RecentAlerts {},
    Proposals {},
    /// Read one bounded scan-control JSON command from stdin; never perform the scan here.
    ScanControl {},
    ForensicsControl {},
    IntelControl {},
    Approve {
        id: uuid::Uuid,
    },
    Reject {
        id: uuid::Uuid,
        #[arg(long)]
        false_positive: bool,
    },
    /// Stop the watcher before restoring; existing destinations are never overwritten.
    Restore {
        dir: PathBuf,
        #[arg(long)]
        vault: PathBuf,
        id: uuid::Uuid,
    },
}
struct Log(Option<fs::File>);
impl Log {
    fn emit(&mut self, v: Value) -> Result<()> {
        let line = serde_json::to_string(&v)?;
        if let Some(f) = &mut self.0 {
            writeln!(f, "{line}")?;
            f.flush()?;
        }
        println!("{line}");
        Ok(())
    }
}
fn worker(name: &str) -> Result<PathBuf> {
    Ok(std::env::current_exe()?.with_file_name(format!("{name}{}", std::env::consts::EXE_SUFFIX)))
}
fn scan(store: &Path, p: &Path) -> Result<Vec<edr_core::Alert>> {
    edr_scanner::scan_file(
        store,
        p,
        &worker("svalinn-scan-worker")?,
        edr_scanner::DEFAULT_TIMEOUT,
    )
}
fn run() -> Result<()> {
    let cli = Cli::parse();
    if let Cmd::Daemon {
        dir, quarantine, ..
    }
    | Cmd::Watch {
        dir, quarantine, ..
    } = &cli.cmd
    {
        let root = vault::dir(dir)?;
        let store = vault::dir(&cli.store)?;
        vault::disjoint(&root, &store)?;
        let mut denied = vec![root.clone(), store.clone()];
        if let Some(q) = quarantine {
            let v = vault::dir(q)?;
            vault::disjoint(&root, &v)?;
            vault::disjoint(&store, &v)?;
            denied.push(v);
        }
        if let Some(p) = &cli.jsonl {
            let abs = std::path::absolute(p)?;
            let parent = vault::dir(abs.parent().context("no parent")?)?;
            ensure!(
                !denied.iter().any(|d| parent.starts_with(d)),
                "log must be outside watch, store and vault"
            );
        }
    }
    let daemon_ttl = match &cli.cmd {
        Cmd::Daemon { proposal_ttl, .. } => Some(*proposal_ttl),
        _ => None,
    };
    let ipc = matches!(
        &cli.cmd,
        Cmd::Daemon { .. }
            | Cmd::Watch {
                quarantine: Some(_),
                ..
            }
    );
    let mut log = Log(cli.jsonl.map(fs::File::create_new).transpose()?);
    match cli.cmd {
        Cmd::Update { feed, public_key } => {
            let k: [u8; 32] = fs::read(public_key)?
                .try_into()
                .map_err(|_| anyhow::anyhow!("expected raw 32-byte public key"))?;
            let src = if let Some(tag) = feed.strip_prefix("github-release:") {
                edr_updater::Feed::github_staging(tag)?
            } else if feed.starts_with("https://") {
                edr_updater::Feed::https(&feed)?
            } else {
                edr_updater::Feed::directory(feed)?
            };
            let snap = edr_updater::install(
                &cli.store,
                &src,
                &ed25519_dalek::VerifyingKey::from_bytes(&k)?,
                &worker("svalinn-validate")?,
            )?;
            log.emit(json!({"event":"updated","sequence":snap.sequence}))?;
        }
        Cmd::ScanFile { path } => {
            let hits = scan(&cli.store, &path)?;
            log.emit(json!({"event":"scan","path":path,"alerts":hits}))?;
        }
        Cmd::ScanPath { path, file } => scan_path::run(&cli.store, &path, file, &mut log)?,
        Cmd::ScanVuln { dir, host } => {
            let mut pkgs = sensor::inventory(&dir)?;
            if host {
                pkgs.extend(sensor::host_inventory()?);
            }
            log.emit(json!({"event":"inventory","packages":pkgs.len()}))?;
            if !pkgs.is_empty() {
                let session = edr_scanner::vulnerability::InventoryAssessment::open(&cli.store)?;
                for p in pkgs {
                    let a = session.assess(&p)?;
                    log.emit(json!({"event":"assessment","package":p,"assessment":a}))?;
                }
            }
        }
        Cmd::RecentAlerts {} => log.emit(service::client(
            &cli.store,
            edr_ipc::Command::ListRecentAlerts {
                limit: edr_ipc::MAX_ITEMS,
                category: None,
            },
        )?)?,
        Cmd::ForensicsControl {} => {
            use std::io::Read;
            let mut b = vec![];
            std::io::stdin().lock().take(65537).read_to_end(&mut b)?;
            ensure!(b.len() <= 65536, "LIMIT: forensics");
            let c: edr_ipc::Command = serde_json::from_slice(&b)?;
            ensure!(c.is_forensics(), "not a forensics command");
            log.emit(service::client(&cli.store, c)?)?;
        }
        Cmd::IntelControl {} => {
            use std::io::Read;
            let mut b = vec![];
            std::io::stdin().lock().take(65537).read_to_end(&mut b)?;
            ensure!(b.len() <= 65536, "LIMIT: intel");
            let c: edr_ipc::Command = serde_json::from_slice(&b)?;
            ensure!(c.is_intel(), "not an intel command");
            log.emit(service::client(&cli.store, c)?)?;
        }
        Cmd::ScanControl {} => {
            use std::io::Read;
            let mut buf = Vec::new();
            std::io::stdin().lock().take(65537).read_to_end(&mut buf)?;
            ensure!(buf.len() <= 65536, "LIMIT: scan control");
            let c = serde_json::from_slice(&buf)?;
            ensure!(
                matches!(
                    c,
                    edr_ipc::Command::StartScan { .. }
                        | edr_ipc::Command::CancelScan { .. }
                        | edr_ipc::Command::GetScanProgress {}
                        | edr_ipc::Command::GetSchedules {}
                        | edr_ipc::Command::UpsertSchedule { .. }
                        | edr_ipc::Command::DeleteSchedule { .. }
                ),
                "not a scan command"
            );
            log.emit(service::client(&cli.store, c)?)?;
        }
        Cmd::Proposals {} => log.emit(service::client(
            &cli.store,
            edr_ipc::Command::ListProposals { limit: 100 },
        )?)?,
        Cmd::Approve { id } => log.emit(service::client(
            &cli.store,
            edr_ipc::Command::ApproveProposal { proposal_id: id },
        )?)?,
        Cmd::Reject { id, false_positive } => log.emit(service::client(
            &cli.store,
            if false_positive {
                edr_ipc::Command::RejectProposalWithFeedback {
                    proposal_id: id,
                    reason: "Operator rejected (marked as false positive).".into(),
                    mark_as_false_positive: true,
                }
            } else {
                edr_ipc::Command::RejectProposal {
                    proposal_id: id,
                    reason: "Operator rejected.".into(),
                }
            },
        )?)?,
        Cmd::Daemon {
            dir,
            quarantine,
            seconds,
            ..
        }
        | Cmd::Watch {
            dir,
            quarantine,
            seconds,
        } => watch(
            &cli.store,
            &vault::dir(&dir)?,
            quarantine
                .as_deref()
                .map(vault::dir)
                .transpose()?
                .as_deref(),
            seconds,
            (ipc, daemon_ttl),
            &mut log,
        )?,
        Cmd::Restore { dir, vault, id } => {
            let p = vault::restore(&dir, &vault, id)?;
            log.emit(json!({"event":"restored","id":id,"path":p}))?;
        }
    }
    Ok(())
}
fn watch(
    store: &Path,
    root: &Path,
    vault: Option<&Path>,
    seconds: Option<u64>,
    (ipc, daemon_ttl): (bool, Option<u16>),
    log: &mut Log,
) -> Result<()> {
    let deep = daemon_ttl.is_some();
    let service = ipc
        .then(|| service::Service::start(store, root, vault, daemon_ttl.unwrap_or(300), deep))
        .transpose()?;
    let mut pool = edr_scanner::pool::Pool::new(
        worker("svalinn-scan-worker")?,
        store.into(),
        edr_scanner::DEFAULT_TIMEOUT,
    )?;
    let rules = RuleSet::builtin()?;
    #[cfg(windows)]
    let mut etw = if deep {
        match etw::Sensor::start(
            service.as_ref().and_then(|s| s.sensor_counter()),
            service.as_ref().and_then(|s| s.registry_gap_counter()),
        ) {
            Ok(sensor) => {
                if let Some(s) = &service {
                    s.set_etw_active(true);
                }
                log.emit(json!({"event":"sensor_started","source":"etw"}))?;
                Some(sensor)
            }
            Err(e) => {
                if let Some(s) = &service {
                    s.source_gap(1);
                }
                log.emit(json!({"event":"sensor_degraded","source":"etw","code":"ETW_REGISTRATION_FAILED","error":e.to_string(),"fallback":"process_poll_and_file_notifications","registry_coverage":false}))?;
                None
            }
        }
    } else {
        None
    };
    #[cfg(target_os = "linux")]
    let aya = if deep {
        sensor::attach_aya(None).unwrap_or_else(|e| {
            eprintln!("Aya unavailable: {e}");
            None
        })
    } else {
        None
    };
    #[cfg(not(windows))]
    if deep {
        log.emit(json!({"event":"sensor_started","source":if cfg!(target_os="linux"){"procfs_inotify"}else{"process_poll_and_file_notifications"}}))?;
    }
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    let mut posix = deep.then(posix_sensor::Sensor::start);
    let changes = sensor::Changes::start(root)?;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    ctrlc::set_handler(move || flag.store(true, Ordering::Relaxed))?;
    let mut system = sensor::System::new();
    let mut processes = sensor::processes(&mut system);
    #[cfg(windows)]
    let mut exits = etw::Exits::default();
    let mut poll = Instant::now();
    let start = Instant::now();
    let mut pending = BTreeMap::new();
    let mut overflow = 0u64;
    let mut last = 0;
    log.emit(json!({"event":"ready","root":root,"quarantine":vault.is_some(),"recursive":false}))?;
    while !stop.load(Ordering::Relaxed)
        && seconds.is_none_or(|s| start.elapsed() < Duration::from_secs(s))
    {
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(s) = &mut posix {
            s.drain(&rules, log, service.as_ref())?;
        }
        #[cfg(windows)]
        if let Some(s) = &mut etw {
            s.drain(&rules, log, service.as_ref())?;
        }
        #[cfg(target_os = "linux")]
        if let Some(source) = &aya {
            for event in source.events.try_iter().take(128) {
                behavior(&rules, &event, "aya", log, service.as_ref())?;
            }
        }
        match changes.receiver.recv_timeout(Duration::from_millis(20)) {
            Ok(Ok(e)) => {
                if e.need_rescan() {
                    overflow += 1;
                }
                for p in e.paths {
                    if p.parent() != Some(root) {
                        continue;
                    }
                    if pending.len() >= 512 && !pending.contains_key(&p) {
                        overflow += 1;
                    } else {
                        pending.insert(p, Instant::now());
                    }
                }
            }
            Ok(Err(e)) => {
                overflow += 1;
                log.emit(json!({"event":"sensor_error","error":e.to_string()}))?
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => anyhow::bail!("sensor disconnected"),
        }
        let dropped = overflow + changes.dropped.load(Ordering::Relaxed);
        if dropped != last {
            if let Some(s) = &service {
                s.source_gap(dropped.saturating_sub(last));
            }
            log.emit(json!({"event":"coverage_gap","drops_or_rescans":dropped}))?;
            last = dropped;
        }
        let due: Vec<_> = pending
            .iter()
            .filter(|(_, t)| t.elapsed() >= Duration::from_millis(125))
            .map(|(p, _)| p.clone())
            .collect();
        let mut regular = Vec::new();
        for p in due {
            pending.remove(&p);
            if matches!(fs::symlink_metadata(&p),Err(ref e) if e.kind()==std::io::ErrorKind::NotFound)
            {
                continue;
            }
            match vault::plain(&p) {
                Ok(m) if m.is_file() => regular.push(p),
                Ok(_) => (),
                Err(e) => log.emit(json!({"event":"file_error","path":p,"error":e.to_string()}))?,
            }
        }
        for pair in regular.chunks(2) {
            for (p, res) in pair.iter().zip(pool.scan_pair(pair)) {
                let attempt = (|| -> Result<()> {
                    behavior(
                        &rules,
                        &BehaviorEvent::FileWritten {
                            pid: 0,
                            process_name: String::new(),
                            path: p.display().to_string(),
                        },
                        "file_notify",
                        log,
                        service.as_ref(),
                    )?;
                    let alerts = res?;
                    let hash = alerts
                        .iter()
                        .find_map(|a| a.details_json["sha256"].as_str());
                    log.emit(json!({"event":"scan","path":p,"alerts":alerts}))?;
                    if let Some(s) = &service {
                        let proposed = vault.and(hash).map(|h| s.propose(p, h)).transpose();
                        let proposal_id = proposed.as_ref().ok().copied().flatten();
                        for a in &alerts {
                            let (category, reason) = match a.category {
                                edr_core::Category::YaraMatch => {
                                    (edr_ipc::Category::YaraMatch, "YARA_MATCH")
                                }
                                edr_core::Category::IocHit => {
                                    (edr_ipc::Category::IocHit, "IOC_HIT")
                                }
                                edr_core::Category::Vulnerability => {
                                    (edr_ipc::Category::Vulnerability, "VULNERABILITY")
                                }
                            };
                            s.record(edr_ipc::Alert {
                                alert_id: a.alert_id,
                                category,
                                reason_code: reason.into(),
                                summary_en: summary(&a.title),
                                evidence: Some(edr_ipc::AlertEvidence {
                                    unix_seconds: a.timestamp.timestamp(),
                                    severity: format!("{:?}", a.severity),
                                    subject: subject(
                                        &p.file_name().unwrap_or_default().to_string_lossy(),
                                    ),
                                    proposal_id,
                                }),
                            })?;
                        }
                        if let Some(id) = proposed? {
                            log.emit(
                                json!({"event":"proposal_pending","id":id,"path":p,"sha256":hash}),
                            )?;
                        }
                    }
                    Ok(())
                })();
                if let Err(e) = attempt {
                    log.emit(json!({"event":"file_error","path":p,"error":format!("{e:#}")}))?;
                }
            }
        }
        if poll.elapsed() >= Duration::from_secs(2) {
            #[cfg(windows)]
            if let Some(s) = service.as_ref().filter(|s| s.forensic_enabled()) {
                exits.drain(s);
            }
            let now = sensor::processes(&mut system);
            for ((pid, start), (ppid, name)) in now
                .iter()
                .filter(|(identity, _)| !processes.contains_key(*identity))
            {
                let parent = ppid
                    .and_then(|v| now.range((v, 0)..=(v, u64::MAX)).next())
                    .map(|(_, (_, n))| n.clone())
                    .unwrap_or_default();
                #[cfg(windows)]
                let actor = etw::poll_actor(*pid, *ppid, *start, name);
                #[cfg(windows)]
                if let Some(s) = service.as_ref().filter(|s| s.forensic_enabled()) {
                    exits.track(*pid, actor.birth, name, s);
                }
                #[cfg(not(windows))]
                let actor = Actor {
                    birth: Some(*start),
                    parent_birth: ppid
                        .and_then(|p| {
                            now.range((p, 0)..=(p, u64::MAX))
                                .next()
                                .map(|((_, b), _)| *b)
                        })
                        .filter(|b| *b <= *start),
                    ..Actor::default()
                };
                behavior_pid(
                    &rules,
                    &BehaviorEvent::ProcessSpawn {
                        pid: *pid,
                        ppid: ppid.unwrap_or(0),
                        parent_name: parent,
                        child_name: name.clone(),
                        exe_path: String::new(),
                    },
                    "process_poll",
                    log,
                    service.as_ref(),
                    actor,
                )?;
                log.emit(json!({"event":"process_observed","pid":pid,"ppid":ppid,"start":start,"name":name}))?;
            }
            processes = now;
            poll = Instant::now();
        }
    }
    log.emit(json!({"event":"stopped","pending":pending.len(),"drops_or_rescans":overflow+changes.dropped.load(Ordering::Relaxed)}))
}
fn summary(s: &str) -> String {
    s.escape_default().take(768).collect()
}
fn subject(s: &str) -> String {
    s.chars().take(128).collect()
}
fn behavior(
    rules: &RuleSet,
    event: &BehaviorEvent,
    source: &str,
    log: &mut Log,
    service: Option<&service::Service>,
) -> Result<()> {
    behavior_pid(rules, event, source, log, service, Actor::default())
}
#[derive(Default)]
struct Actor {
    pid: u32,
    birth: Option<u64>,
    parent_birth: Option<u64>,
    image: String,
    at: Option<i64>,
}
fn behavior_pid(
    rules: &RuleSet,
    event: &BehaviorEvent,
    source: &str,
    log: &mut Log,
    service: Option<&service::Service>,
    actor: Actor,
) -> Result<()> {
    use edr_behavior::chain::{Kind, Observation};
    let findings = rules.evaluate(event);
    if let Some(s) = service.filter(|s| s.forensic_enabled()) {
        let (kind, pid, ppid, image, parent) = match event {
            BehaviorEvent::ProcessSpawn {
                pid,
                ppid,
                child_name,
                parent_name,
                ..
            } => (
                Kind::Process,
                *pid,
                *ppid,
                child_name.as_str(),
                parent_name.as_str(),
            ),
            BehaviorEvent::PersistenceChange { .. } => {
                (Kind::Config, actor.pid, 0, actor.image.as_str(), "")
            }
            BehaviorEvent::FileWritten {
                pid, process_name, ..
            }
            | BehaviorEvent::SensitivePathAccess {
                pid, process_name, ..
            } => (Kind::File, *pid, 0, process_name.as_str(), ""),
            BehaviorEvent::DnsQuery {
                pid, process_name, ..
            }
            | BehaviorEvent::NetworkConnect {
                pid, process_name, ..
            } => (Kind::Network, *pid, 0, process_name.as_str(), ""),
            BehaviorEvent::ImageLoad {
                pid, process_name, ..
            } => (Kind::Process, *pid, 0, process_name.as_str(), ""),
        };
        // Do not truncate process identity into an allowlisted basename.
        let clean = |s: &str| {
            if s.len() <= 128 && !s.chars().any(char::is_control) {
                s.to_owned()
            } else {
                String::new()
            }
        };
        let mut o = Observation {
            at: actor.at.unwrap_or_else(|| chrono::Utc::now().timestamp()),
            instance: actor.birth,
            parent_instance: actor.parent_birth,
            kind,
            pid,
            ppid,
            image: clean(image),
            parent: clean(parent),
            source: source.into(),
            context: match event {
                BehaviorEvent::PersistenceChange { target, detail, .. } => {
                    format!("{} {}", detail, target).chars().take(115).collect()
                }
                BehaviorEvent::DnsQuery { query_name, .. } => {
                    format!("dns {}", query_name).chars().take(115).collect()
                }
                BehaviorEvent::ImageLoad { image_loaded, .. } => {
                    format!("dll {}", image_loaded).chars().take(115).collect()
                }
                BehaviorEvent::NetworkConnect {
                    dest_ip, dest_port, ..
                } => format!("{dest_ip}:{dest_port}").chars().take(115).collect(),
                _ => String::new(),
            },
            rule: String::new(),
            technique: String::new(),
            weight: 0,
        };
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        let script = if source == "process_poll" && kind == Kind::Process {
            let technique = match image {
                "sh" | "dash" | "bash" | "zsh" | "ksh" => Some("T1059.004"),
                "pwsh" => Some("T1059.001"),
                "osascript" if cfg!(target_os = "macos") => Some("T1059.002"),
                _ => None,
            };
            technique.map(|t| Observation {
                kind: Kind::Script,
                source: "posix_interpreter_start".into(),
                context: "Interpreter observed; script execution unconfirmed".into(),
                technique: t.into(),
                ..o.clone()
            })
        } else {
            None
        };
        if findings.is_empty() {
            s.observe(o)
        } else {
            for f in &findings {
                o.rule = f.reason_code.into();
                o.technique = f.attack_id.into();
                o.weight = f.weight;
                s.observe(o.clone());
            }
        }
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        if let Some(script) = script {
            s.observe(script);
        }
    }
    for f in findings {
        if let Some(s) = service.filter(|s| !s.forensic_enabled()) {
            use BehaviorEvent::*;
            let label = match event {
                ProcessSpawn { child_name, .. } => child_name.as_str(),
                PersistenceChange { target, .. } => target.as_str(),
                FileWritten { path, .. } | SensitivePathAccess { path, .. } => Path::new(path)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(""),
                DnsQuery { query_name, .. } => query_name.as_str(),
                ImageLoad { image_loaded, .. } => Path::new(image_loaded)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or(image_loaded.as_str()),
                NetworkConnect { dest_ip, .. } => dest_ip.as_str(),
            };
            s.record(edr_ipc::Alert {
                alert_id: uuid::Uuid::new_v4(),
                category: edr_ipc::Category::Behavior,
                reason_code: f.reason_code.into(),
                summary_en: summary(&format!("{} [{} / {}]", f.summary, source, f.attack_id)),
                evidence: Some(edr_ipc::AlertEvidence {
                    unix_seconds: std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)?
                        .as_secs() as i64,
                    severity: "Unknown".into(),
                    subject: subject(label),
                    proposal_id: None,
                }),
            })?;
        }
        log.emit(json!({"event":"behavior_alert","source":source,"reason_code":f.reason_code,"summary_en":f.summary,"attack_id":f.attack_id,"weight":f.weight}))?;
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e:#}");
        std::process::exit(1);
    }
}
