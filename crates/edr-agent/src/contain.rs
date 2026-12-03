#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Lease {
    id: Uuid,
    until: i64,
}
pub struct Network {
    path: PathBuf,
    lease: Option<Lease>,
    pub state: &'static str,
    enabled: bool,
}
impl Network {
    pub fn open(dir: &Path) -> Result<Self> {
        let path = dir.join("network-lease.json");
        let lease = match std::fs::symlink_metadata(&path) {
            Ok(_) => {
                ensure!(crate::vault::plain(&path)?.is_file(), "invalid lease");
                let mut b = Vec::new();
                std::fs::File::open(&path)?.take(1025).read_to_end(&mut b)?;
                ensure!(b.len() <= 1024, "invalid lease");
                Some(serde_json::from_slice(&b)?)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let enabled = std::env::var("SVALINN_ENABLE_HOST_ISOLATION").as_deref() == Ok("1")
            && platform_available();
        Ok(Self {
            state: if lease.is_some() {
                "RecoveryRequired"
            } else if enabled {
                "Ready"
            } else {
                "Unavailable"
            },
            path,
            lease,
            enabled,
        })
    }
    #[cfg(test)]
    pub(super) fn enable_fixture(&mut self) {
        assert!(self.lease.is_none());
        self.enabled = true;
        self.state = "Ready";
    }
    pub fn until(&self) -> i64 {
        self.lease.as_ref().map_or(0, |x| x.until)
    }
    pub fn target(&self, secs: Option<u32>) -> Result<String> {
        match secs {
            Some(s) => {
                ensure!(
                    self.enabled
                        && self.state == "Ready"
                        && self.lease.is_none()
                        && (60..=3600).contains(&s),
                    "isolation unavailable"
                );
                Ok(format!("isolate:{s}"))
            }
            None => Ok(format!(
                "restore:{}",
                self.lease.as_ref().context("no lease")?.id
            )),
        }
    }
    pub fn binding(&self, target: &str) -> String {
        let mut hash = Sha256::new();
        hash.update(self.path.as_os_str().as_encoded_bytes());
        hash.update([0]);
        hash.update(self.lease.as_ref().map_or(Uuid::nil(), |l| l.id).as_bytes());
        hash.update(target);
        format!("{:x}", hash.finalize())
    }
    pub fn execute(&mut self, target: &str, id: Uuid) -> Result<()> {
        self.execute_with(target, id, native)
    }
    fn execute_with(
        &mut self,
        target: &str,
        id: Uuid,
        mut run: impl FnMut(&str, Uuid, i64) -> Result<()>,
    ) -> Result<()> {
        if let Some(s) = target.strip_prefix("isolate:") {
            let secs = s.parse::<u32>()?;
            ensure!(self.target(Some(secs))? == target, "stale target");
            let until = chrono::Utc::now().timestamp() + i64::from(secs);
            let l = Lease { id, until };
            let mut f = tempfile::NamedTempFile::new_in(self.path.parent().context("no parent")?)?;
            f.write_all(&serde_json::to_vec(&l)?)?;
            f.as_file().sync_all()?;
            f.persist_noclobber(&self.path)?;
            self.lease = Some(l);
            self.state = "RecoveryRequired";
            run("arm", id, until)?;
            if let Err(e) = run("apply", id, until) {
                if let Err(clear_err) = self.clear(&mut run) {
                    anyhow::bail!("apply failed: {e:#}; rollback also failed: {clear_err:#}");
                }
                return Err(e);
            }
            self.state = "Isolated";
            Ok(())
        } else {
            ensure!(self.target(None)? == target, "stale lease");
            self.clear(&mut run)
        }
    }
    fn clear(&mut self, run: &mut impl FnMut(&str, Uuid, i64) -> Result<()>) -> Result<()> {
        let l = self.lease.as_ref().context("no lease")?;
        self.state = "RecoveryRequired";
        run("clear", l.id, l.until)?;
        std::fs::remove_file(&self.path)?;
        self.lease = None;
        self.state = if self.enabled { "Ready" } else { "Unavailable" };
        Ok(())
    }
    pub fn needs_reconcile(&self, now: i64) -> bool {
        self.lease.as_ref().is_some_and(|l| l.until <= now)
    }
    pub fn reconcile(&mut self) -> Result<()> {
        if self.needs_reconcile(chrono::Utc::now().timestamp()) {
            self.clear(&mut native)?;
        }
        Ok(())
    }
}
fn platform_available() -> bool {
    // PF is an administrator-managed profile, not a public macOS product API.
    if cfg!(target_os = "macos")
        && std::env::var("SVALINN_MANAGED_PF_PROFILE").as_deref() != Ok("1")
    {
        return false;
    }
    match native("probe", Uuid::new_v4(), 0) {
        Ok(()) => true,
        Err(e) => {
            eprintln!("host isolation probe unavailable: {e:#}");
            false
        }
    }
}
#[cfg(any(test, not(any(windows, target_os = "linux", target_os = "macos"))))]
fn native(_: &str, _: Uuid, _: i64) -> Result<()> {
    anyhow::bail!("unsupported host")
}
#[cfg(all(any(target_os = "linux", target_os = "macos"), not(test)))]
fn native(mode: &str, id: Uuid, until: i64) -> Result<()> {
    let mut cmd = std::process::Command::new("/usr/bin/python3");
    cmd.env_clear().current_dir("/").args([
        "-I",
        "-c",
        include_str!("contain_posix.py"),
        mode,
        &id.to_string(),
        &until.to_string(),
    ]);
    run_helper(cmd, "POSIX", mode, std::time::Duration::from_secs(35))
}
#[cfg(all(windows, not(test)))]
fn native(mode: &str, id: Uuid, until: i64) -> Result<()> {
    use std::{os::windows::process::CommandExt, process::Command};
    let exe = PathBuf::from(std::env::var_os("SystemRoot").context("no Windows system root")?)
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let mut cmd = Command::new(exe);
    cmd.args([
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        include_str!("contain.ps1"),
    ])
    .env("SVALINN_LEASE", id.to_string())
    .env("SVALINN_LEASE_MODE", mode)
    .env("SVALINN_LEASE_UNTIL", until.to_string())
    .creation_flags(0x08000000);
    run_helper(cmd, "Windows", mode, std::time::Duration::from_secs(22))
}

#[cfg(any(test, windows, target_os = "linux", target_os = "macos"))]
fn run_helper(
    cmd: std::process::Command,
    platform: &str,
    mode: &str,
    budget: std::time::Duration,
) -> Result<()> {
    use std::process::Stdio;
    use tokio::{
        io::AsyncReadExt,
        time::{Duration, timeout},
    };
    const CAP: usize = 4096;
    // The sync entry point can be called from a Tokio service. Give this child
    // and both its I/O and timeout a private reactor; never nest block_on.
    let result = std::thread::scope(|scope| {
        scope
            .spawn(move || -> Result<()> {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let outcome = rt.block_on(async move {
                    let mut child = tokio::process::Command::from(cmd)
                        .stdin(Stdio::null())
                        .stdout(Stdio::null())
                        .stderr(Stdio::piped())
                        .kill_on_drop(true)
                        .spawn()
                        .context("starting helper")?;
                    let mut pipe = child.stderr.take().context("missing stderr")?;
                    let mut buf = [0; CAP];
                    let mut prefix = Vec::with_capacity(CAP);
                    let mut eof = false;
                    let status = {
                        let wait = timeout(budget, child.wait());
                        tokio::pin!(wait);
                        loop {
                            tokio::select! {
                                biased;
                                s = &mut wait => break s,
                                n = pipe.read(&mut buf), if !eof => {
                                    match n {
                                        Ok(0) | Err(_) => eof = true,
                                        Ok(n) => {
                                            prefix.extend_from_slice(&buf[..n.min(CAP-prefix.len())]);
                                        }
                                    }
                                }
                            }
                        }
                    };
                    if matches!(status, Ok(Ok(s)) if s.success()) {
                        return Ok(());
                    }
                    if status.is_err() {
                        let _ = child.start_kill();
                        let _ = timeout(Duration::from_secs(1), child.wait()).await;
                    }
                    // Collect buffered bytes even if wait won the race. A descendant
                    // holding stderr open cannot extend the operation indefinitely.
                    let _ = timeout(Duration::from_millis(250), async {
                        while !eof && prefix.len() < CAP {
                            match pipe.read(&mut buf).await {
                                Ok(0) | Err(_) => eof = true,
                                Ok(n) => {
                                    prefix.extend_from_slice(&buf[..n.min(CAP - prefix.len())]);
                                }
                            }
                        }
                    })
                    .await;
                    let reason = match status {
                        Ok(Ok(s)) => s.to_string(),
                        Ok(Err(e)) => format!("wait: {e}"),
                        Err(_) => "timed out".to_owned(),
                    };
                    let summary = stderr_summary(&prefix);
                    anyhow::bail!("{reason}: {}", summary.trim())
                });
                // Windows implements reads from anonymous child pipes with a blocking
                // adapter. An inherited write end must not stall destruction of the reactor.
                rt.shutdown_background();
                outcome
            })
            .join()
            .map_err(|_| anyhow::anyhow!("helper monitor panicked"))?
    });
    result.map_err(|e| anyhow::anyhow!("{platform} containment {mode} failed: {e:#}"))
}

#[cfg(any(test, windows, target_os = "linux", target_os = "macos"))]
fn stderr_summary(prefix: &[u8]) -> String {
    let mut result = String::new();
    for c in String::from_utf8_lossy(prefix).chars() {
        let c = if c.is_control() || c.is_whitespace() {
            ' '
        } else {
            c
        };
        if result.len() + c.len_utf8() > 4096 {
            break;
        }
        result.push(c);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn apply_and_clear_failure_preserves_both_causes_and_recovery_lease() -> Result<()> {
        let t = tempfile::tempdir()?;
        let mut n = Network::open(t.path())?;
        n.enable_fixture();
        let mut calls = Vec::new();
        let id = Uuid::new_v4();
        let e = n
            .execute_with("isolate:60", id, |mode, _, _| {
                calls.push(mode.to_owned());
                match mode {
                    "arm" => Ok(()),
                    "apply" => anyhow::bail!("policy rejected"),
                    "clear" => anyhow::bail!("watchdog unavailable"),
                    _ => unreachable!(),
                }
            })
            .unwrap_err()
            .to_string();
        assert_eq!(calls, ["arm", "apply", "clear"]);
        assert!(
            e.contains("apply failed: policy rejected")
                && e.contains("rollback also failed: watchdog unavailable"),
            "{e}"
        );
        for net in [&n, &Network::open(t.path())?] {
            assert_eq!(net.state, "RecoveryRequired");
            assert_eq!(net.target(None)?, format!("restore:{id}"));
        }
        Ok(())
    }
    #[test]
    fn stderr_flood_is_bounded_single_line_and_drained_before_exit() {
        #[cfg(windows)]
        let cmd = {
            let mut c = std::process::Command::new("powershell.exe");
            c.args(["-NoProfile", "-NonInteractive", "-Command", "[Console]::Error.WriteLine('first');[Console]::Error.Write(('x'*131072));[Console]::Error.Write('OMITTED');exit 7"]);
            c
        };
        #[cfg(not(windows))]
        let cmd = {
            let mut c = std::process::Command::new("/bin/sh");
            c.args([
                "-c",
                "printf 'first\n' >&2; head -c 131072 /dev/zero >&2; printf OMITTED >&2; exit 7",
            ]);
            c
        };
        let msg = run_helper(cmd, "test", "probe", std::time::Duration::from_secs(12))
            .unwrap_err()
            .to_string();
        assert!(
            msg.contains("test containment probe failed:")
                && msg.contains("first")
                && !msg.contains("timed out"),
            "{msg}"
        );
        assert!(msg.len() < 4200 && !msg.contains("OMITTED") && !msg.chars().any(char::is_control));
    }
    #[test]
    fn malformed_stderr_stays_within_the_utf8_output_cap() {
        let s = stderr_summary(&[0xff; 4096]);
        assert!(s.starts_with(char::REPLACEMENT_CHARACTER) && s.len() <= 4096);
    }
    #[test]
    fn timeout_retains_already_written_stderr() {
        // Start the tiny test executable rather than racing cold PowerShell startup
        // against the deadline. No grandchild inherits the stderr pipe.
        const CHILD: &str = "SVALINN_TEST_TIMEOUT_HELPER";
        if std::env::var_os(CHILD).is_some() {
            eprintln!("before-timeout");
            std::thread::sleep(std::time::Duration::from_secs(20));
            return;
        }
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "contain::tests::timeout_retains_already_written_stderr",
            "--nocapture",
        ])
        .env(CHILD, "1");
        let e = run_helper(cmd, "test", "probe", std::time::Duration::from_secs(4))
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("timed out") && e.contains("before-timeout"),
            "{e}"
        );
    }
    #[test]
    fn missing_watchdog_never_applies_and_stale_restore_is_refused() -> Result<()> {
        let t = tempfile::tempdir()?;
        let mut n = Network::open(t.path())?;
        n.enabled = true;
        n.state = "Ready";
        let mut calls = vec![];
        assert!(
            n.execute_with("isolate:60", Uuid::new_v4(), |m, _, _| {
                calls.push(m.to_owned());
                anyhow::bail!("scheduler down")
            })
            .is_err()
        );
        assert_eq!(calls, ["arm"]);
        assert_eq!(n.state, "RecoveryRequired");
        assert!(
            n.execute_with("restore:wrong", Uuid::new_v4(), |_, _, _| panic!(
                "must not run"
            ))
            .is_err()
        );
        let target = n.target(None)?;
        n.execute_with(&target, Uuid::new_v4(), |m, _, _| {
            assert_eq!(m, "clear");
            Ok(())
        })?;
        assert_eq!(n.state, "Ready");
        Ok(())
    }
}
