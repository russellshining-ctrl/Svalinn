#![forbid(unsafe_code)]
use crate::{vault, worker};
use anyhow::{Context, Result, ensure};
use edr_ipc::{Code, ScanProgressEvent as Event, ScanState, Scope};
use std::{
    env,
    path::{Path, PathBuf},
    sync::Mutex,
    time::{Duration, Instant},
};
use uuid::Uuid;
use walkdir::WalkDir;

#[derive(Clone)]
pub struct CancellationToken(tokio::sync::watch::Sender<bool>);
impl Default for CancellationToken {
    fn default() -> Self {
        Self(tokio::sync::watch::channel(false).0)
    }
}
impl CancellationToken {
    pub fn cancelled(&self) -> bool {
        *self.0.borrow()
    }
    async fn wait(&self) {
        let mut rx = self.0.subscribe();
        let _ = rx.wait_for(|stop| *stop).await;
    }
    fn cancel(&self) {
        self.0.send_replace(true);
    }
}
#[derive(Default)]
pub struct Manager(Mutex<Option<(Event, CancellationToken)>>);
impl Manager {
    pub fn reserve(&self) -> edr_ipc::Result<(Event, CancellationToken)> {
        let mut slot = self.0.lock().map_err(|_| Code::IpcUnavailable)?;
        if slot
            .as_ref()
            .is_some_and(|(e, _)| e.state == ScanState::Running)
        {
            return Err(Code::ScanBusy);
        }
        let e = Event {
            scan_id: Uuid::new_v4(),
            state: ScanState::Running,
            scanned_count: 0,
            findings_count: 0,
            skipped_count: 0,
            total_count: None,
            current_path_hint: String::new(),
        };
        let t = CancellationToken::default();
        *slot = Some((e.clone(), t.clone()));
        Ok((e, t))
    }
    pub fn publish(&self, e: &Event) {
        if let Ok(mut slot) = self.0.lock()
            && let Some((cur, _)) = slot.as_mut()
            && cur.scan_id == e.scan_id
        {
            cur.clone_from(e)
        }
    }
    pub fn current(&self) -> edr_ipc::Result<Option<Event>> {
        Ok(self
            .0
            .lock()
            .map_err(|_| Code::IpcUnavailable)?
            .as_ref()
            .map(|(e, _)| e.clone()))
    }
    pub fn cancel(&self, id: Uuid) -> edr_ipc::Result<()> {
        if let Some((e, t)) = self.0.lock().map_err(|_| Code::IpcUnavailable)?.as_ref()
            && e.scan_id == id
            && e.state == ScanState::Running
        {
            t.cancel();
            Ok(())
        } else {
            Err(Code::ScanNotRunning)
        }
    }
}
pub struct Job {
    pub scope: Scope,
    pub paths: Vec<PathBuf>,
    pub background: bool,
    pub token: CancellationToken,
}
fn roots(scope: &Scope, paths: &[PathBuf]) -> Vec<PathBuf> {
    match scope {
        Scope::CustomPaths => paths.into(),
        Scope::Quick => {
            let mut r = vec![env::temp_dir()];
            if let Some(home) = env::home_dir() {
                r.push(home.join("Downloads"));
                #[cfg(target_os = "linux")]
                r.push(home.join(".config/autostart"));
                #[cfg(target_os = "macos")]
                r.push(home.join("Library/LaunchAgents"));
            }
            #[cfg(windows)]
            if let Some(p) = env::var_os("APPDATA") {
                r.push(PathBuf::from(p).join("Microsoft/Windows/Start Menu/Programs/Startup"))
            }
            r
        }
        Scope::Full => {
            let d = sysinfo::Disks::new_with_refreshed_list();
            let mut r: Vec<_> = d
                .list()
                .iter()
                .filter(|d| {
                    !d.is_removable()
                        && !matches!(
                            d.file_system().to_str(),
                            Some("nfs" | "nfs4" | "cifs" | "smbfs" | "fuse.sshfs" | "9p")
                        )
                })
                .map(|d| d.mount_point().to_owned())
                .collect();
            #[cfg(unix)]
            r.push(PathBuf::from("/"));
            r.sort();
            r.dedup();
            r
        }
    }
}
fn safe_root(p: &Path) -> Result<PathBuf> {
    ensure!(p.is_absolute(), "relative root");
    #[cfg(windows)]
    {
        use std::path::{Component, Prefix};
        ensure!(
            matches!(p.components().next(),Some(Component::Prefix(pre)) if matches!(pre.kind(),Prefix::Disk(_)|Prefix::VerbatimDisk(_))),
            "not a drive path"
        );
    }
    for a in p.ancestors().skip(1) {
        ensure!(vault::plain(a)?.is_dir(), "unsafe ancestor")
    }
    vault::plain(p)?;
    Ok(p.canonicalize()?)
}
fn skip(e: &mut Event, reason: &str) {
    e.skipped_count += 1;
    if e.skipped_count <= 4 || e.skipped_count.is_power_of_two() {
        eprintln!(
            "scan {} skipped {} item(s): {}",
            e.scan_id, e.skipped_count, reason
        )
    }
}
const PRECOUNT_BUDGET: Duration = Duration::from_millis(1200);
const PRECOUNT_ENTRY_CAP: u64 = 100_000;

fn count_candidates(
    targets: &[PathBuf],
    excluded: &[PathBuf],
    token: &CancellationToken,
) -> Option<u64> {
    let deadline = Instant::now() + PRECOUNT_BUDGET;
    let mut visited = 0u64;
    let mut files = 0u64;
    for root in targets {
        if token.cancelled() || Instant::now() >= deadline {
            return None;
        }
        let Ok(root) = safe_root(root) else {
            continue;
        };
        let mut entries = WalkDir::new(root)
            .follow_links(false)
            .follow_root_links(false)
            .same_file_system(true)
            .into_iter();
        while let Some(entry) = entries.next() {
            visited += 1;
            if visited.is_multiple_of(256)
                && (token.cancelled() || Instant::now() >= deadline || visited > PRECOUNT_ENTRY_CAP)
            {
                return None;
            }
            let Ok(entry) = entry else {
                continue;
            };
            let p = entry.path();
            let metadata = vault::plain(p);
            if excluded.iter().any(|x| p.starts_with(x)) || metadata.is_err() {
                if entry.file_type().is_dir() {
                    entries.skip_current_dir();
                }
                continue;
            }
            let Ok(m) = metadata else {
                continue;
            };
            if m.is_file() && m.len() <= edr_scanner::MAX_FILE_BYTES {
                files += 1;
            }
        }
    }
    Some(files)
}

impl Job {
    pub fn run(
        &self,
        store: &Path,
        excluded: &[PathBuf],
        e: &mut Event,
        manager: &Manager,
        mut propose: impl FnMut(&Path, &str) -> Result<()>,
    ) -> Result<()> {
        ensure!(edr_updater::snapshot(store)?.is_some(), "no intelligence");
        let mut pool = edr_scanner::pool::Pool::new(
            worker("svalinn-scan-worker")?,
            store.into(),
            edr_scanner::DEFAULT_TIMEOUT,
        )?;
        let targets = roots(&self.scope, &self.paths);
        ensure!(!targets.is_empty(), "no disks");
        e.total_count = count_candidates(&targets, excluded, &self.token);
        manager.publish(e);
        for root in targets {
            if self.token.cancelled() {
                break;
            }
            let Ok(root) = safe_root(&root) else {
                skip(e, "unavailable or redirected root");
                continue;
            };
            let mut entries = WalkDir::new(root)
                .follow_links(false)
                .follow_root_links(false)
                .same_file_system(true)
                .into_iter();
            while let Some(entry) = entries.next() {
                if self.token.cancelled() {
                    break;
                }
                let Ok(entry) = entry else {
                    skip(e, "directory access");
                    continue;
                };
                let p = entry.path();
                let metadata = vault::plain(p);
                if excluded.iter().any(|x| p.starts_with(x)) || metadata.is_err() {
                    if entry.file_type().is_dir() {
                        entries.skip_current_dir()
                    }
                    skip(e, "excluded or inaccessible");
                    continue;
                }
                let Ok(m) = metadata else {
                    skip(e, "metadata changed");
                    continue;
                };
                if m.is_dir() {
                    continue;
                }
                if !m.is_file() || m.len() > edr_scanner::MAX_FILE_BYTES {
                    skip(e, "not regular or oversized");
                    continue;
                }
                e.current_path_hint = p
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(120)
                    .collect();
                manager.publish(e);
                let Some(result) = pool.scan_interruptible(p, self.token.wait()) else {
                    break;
                };
                match result {
                    Ok(h) => {
                        e.scanned_count += 1;
                        if let Some(total) = e.total_count.as_mut()
                            && e.scanned_count > *total
                        {
                            *total = e.scanned_count;
                        }
                        if let Some(hit) = h.first() {
                            propose(
                                p,
                                hit.details_json["sha256"]
                                    .as_str()
                                    .context("missing detection digest")?,
                            )?;
                            e.findings_count += 1
                        }
                    }
                    Err(err) if err.to_string().starts_with("STORE:") => return Err(err),
                    Err(_) => skip(e, "worker could not scan file"),
                }
                if self.background {
                    std::thread::sleep(Duration::from_millis(20))
                }
                manager.publish(e);
            }
        }
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exclusive_cancel_and_reuse() {
        let m = Manager::default();
        let (mut e, t) = m.reserve().unwrap();
        assert!(matches!(m.reserve(), Err(Code::ScanBusy)));
        assert_eq!(m.cancel(Uuid::new_v4()), Err(Code::ScanNotRunning));
        m.cancel(e.scan_id).unwrap();
        assert!(t.cancelled());
        assert!(matches!(m.reserve(), Err(Code::ScanBusy)));
        e.state = ScanState::Cancelled;
        m.publish(&e);
        assert!(m.reserve().is_ok());
    }
}
