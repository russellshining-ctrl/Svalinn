#![forbid(unsafe_code)]
//! Detection only. The store and installed worker are trusted configuration,
//! never paths derived from the file under examination.
use anyhow::{Context, Result, bail, ensure};
use edr_core::Alert;
use std::{
    fs::File,
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
pub const MAX_FILE_BYTES: u64 = 50_000_000;
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(10);

/// End-to-end watchdog covers file I/O, rule compilation and matching.
/// No partial results are returned on failure.
pub fn scan_file(
    store: &Path,
    file: &Path,
    worker: &Path,
    timeout: Duration,
) -> Result<Vec<Alert>> {
    ensure!(
        worker.is_absolute() && !timeout.is_zero() && timeout <= Duration::from_secs(60),
        "CONFIG: invalid worker or deadline"
    );
    let start = Instant::now();
    let out = tempfile::tempfile()?;
    let mut command = Command::new(worker);
    command.env_clear();
    #[cfg(windows)]
    command.env(
        "SystemRoot",
        std::env::var_os("SystemRoot").context("missing SystemRoot")?,
    );
    let mut child = command
        .arg(store)
        .arg(file)
        .arg(timeout.as_secs().max(1).to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::from(out.try_clone()?))
        .stderr(Stdio::null())
        .spawn()
        .context("WORKER: spawn")?;
    let result = loop {
        if start.elapsed() >= timeout {
            break Err(anyhow::anyhow!("TIMEOUT: file scan"));
        }
        match child.try_wait() {
            Ok(Some(s)) => break Ok(s),
            Ok(None) => std::thread::sleep(Duration::from_millis(2)),
            Err(e) => break Err(e.into()),
        }
    };
    let status = match result {
        Ok(s) => s,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
    };
    ensure!(status.success(), "WORKER: unexpected exit {status}");
    use std::io::{Seek, SeekFrom};
    let mut out: File = out;
    ensure!(out.metadata()?.len() <= 4_194_304, "LIMIT: response");
    out.seek(SeekFrom::Start(0))?;
    match serde_json::from_reader::<_, Result<Vec<Alert>, String>>(out)? {
        Ok(alerts) => Ok(alerts),
        Err(e) => bail!("{e}"),
    }
}
mod intel;
pub mod pool;
pub use intel::lookup_domain;
mod engine;
#[doc(hidden)]
pub fn worker_main() -> Result<()> {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--serve")) {
        return pool::serve();
    }
    let res = engine::run().map_err(|e| format!("{e:#}"));
    serde_json::to_writer(std::io::stdout().lock(), &res)?;
    Ok(())
}
pub mod vulnerability;
