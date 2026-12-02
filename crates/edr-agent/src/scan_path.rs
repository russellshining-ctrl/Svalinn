//! Read-only, streaming traversal. Never follow links or descend into the intel store.
use super::{Log, vault, worker};
use anyhow::{Context, Result, ensure};
use serde_json::json;
use std::{path::Path, time::Instant};
use walkdir::WalkDir;

pub fn run(store: &Path, root: &Path, file: bool, log: &mut Log) -> Result<()> {
    ensure!(
        edr_updater::snapshot(store)?.is_some(),
        "STORE: no installed intelligence snapshot"
    );
    let store = store.canonicalize()?;
    let absolute = std::path::absolute(root)?;
    for parent in absolute.ancestors().skip(1) {
        ensure!(vault::plain(parent)?.is_dir(), "unsafe ancestor");
    }
    let meta = vault::plain(&absolute)?;
    ensure!(
        if file { meta.is_file() } else { meta.is_dir() },
        "target type changed"
    );
    let root = absolute.canonicalize()?;
    ensure!(!root.starts_with(&store), "refusing intelligence store");
    let worker = worker("svalinn-scan-worker")?;
    ensure!(worker.is_file(), "missing scan worker");
    let mut pool =
        edr_scanner::pool::Pool::new(worker, store.clone(), edr_scanner::DEFAULT_TIMEOUT)?;
    let mut entries = WalkDir::new(&root)
        .follow_links(false)
        .follow_root_links(false)
        .same_file_system(true)
        .into_iter();
    let (mut scanned, mut skipped, mut flagged) = (0u64, 0u64, 0u64);
    let mut tick = Instant::now();
    while let Some(entry) = entries.next() {
        if tick.elapsed().as_millis() >= 500 {
            log.emit(
                json!({"event":"progress","scanned":scanned,"skipped":skipped,"flagged":flagged}),
            )?;
            tick = Instant::now();
        }
        let Ok(entry) = entry else {
            skipped += 1;
            continue;
        };
        let p = entry.path();
        let metadata = vault::plain(p);
        if p == store || metadata.is_err() {
            if entry.file_type().is_dir() {
                entries.skip_current_dir();
            }
            skipped += 1;
            continue;
        }
        let m = metadata?;
        if m.is_dir() {
            continue;
        }
        if !m.is_file() || m.len() > edr_scanner::MAX_FILE_BYTES {
            skipped += 1;
            continue;
        }
        match pool
            .scan_pair(&[p.to_owned()])
            .pop()
            .context("missing worker reply")?
        {
            Ok(hits) => {
                scanned += 1;
                if !hits.is_empty() {
                    flagged += 1;
                    log.emit(json!({"event":"finding","path":p.to_string_lossy(),"rules":hits.iter().take(8).map(|h| &h.title).collect::<Vec<_>>() }))?;
                }
            }
            Err(e) if file || e.to_string().starts_with("STORE:") => return Err(e),
            Err(_) => skipped += 1,
        }
    }
    log.emit(json!({"event":"complete","scanned":scanned,"skipped":skipped,"flagged":flagged}))
}
