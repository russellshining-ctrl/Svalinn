#![forbid(unsafe_code)]
mod vault;
use anyhow::{Context, Result, ensure};
use clap::{Parser, Subcommand};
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
    if let Cmd::Watch {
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
        Cmd::Watch {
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
    log: &mut Log,
) -> Result<()> {
    let changes = sensor::Changes::start(root)?;
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    ctrlc::set_handler(move || flag.store(true, Ordering::Relaxed))?;
    let mut system = sensor::System::new();
    let mut processes = sensor::processes(&mut system);
    let mut poll = Instant::now();
    let start = Instant::now();
    let mut pending = BTreeMap::new();
    let mut overflow = 0u64;
    let mut last = 0;
    log.emit(json!({"event":"ready","root":root,"quarantine":vault.is_some(),"recursive":false}))?;
    while !stop.load(Ordering::Relaxed)
        && seconds.is_none_or(|s| start.elapsed() < Duration::from_secs(s))
    {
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
            Ok(Err(e)) => log.emit(json!({"event":"sensor_error","error":e.to_string()}))?,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(_) => anyhow::bail!("sensor disconnected"),
        }
        let dropped = overflow + changes.dropped.load(Ordering::Relaxed);
        if dropped != last {
            log.emit(json!({"event":"coverage_gap","drops_or_rescans":dropped}))?;
            last = dropped;
        }
        let due: Vec<_> = pending
            .iter()
            .filter(|(_, t)| t.elapsed() >= Duration::from_millis(125))
            .map(|(p, _)| p.clone())
            .collect();
        for p in due {
            pending.remove(&p);
            if matches!(fs::symlink_metadata(&p),Err(ref e) if e.kind()==std::io::ErrorKind::NotFound)
            {
                continue;
            }
            let attempt = (|| -> Result<()> {
                if !vault::plain(&p)?.is_file() {
                    return Ok(());
                }
                let alerts = scan(store, &p)?;
                let hash = alerts
                    .first()
                    .and_then(|a| a.details_json["sha256"].as_str());
                log.emit(json!({"event":"scan","path":p,"alerts":alerts}))?;
                if let (Some(v), Some(h)) = (vault, hash) {
                    let id = vault::isolate(root, v, &p, h)?;
                    log.emit(json!({"event":"quarantined","id":id,"path":p,"sha256":h}))?;
                }
                Ok(())
            })();
            if let Err(e) = attempt {
                log.emit(json!({"event":"file_error","path":p,"error":format!("{e:#}")}))?;
            }
        }
        if poll.elapsed() >= Duration::from_secs(2) {
            let now = sensor::processes(&mut system);
            for ((pid, start), (ppid, name)) in now
                .iter()
                .filter(|(identity, _)| !processes.contains_key(*identity))
            {
                log.emit(json!({"event":"process_observed","pid":pid,"ppid":ppid,"start":start,"name":name}))?;
            }
            processes = now;
            poll = Instant::now();
        }
    }
    log.emit(json!({"event":"stopped","pending":pending.len(),"drops_or_rescans":overflow+changes.dropped.load(Ordering::Relaxed)}))
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e:#}");
        std::process::exit(1);
    }
}
