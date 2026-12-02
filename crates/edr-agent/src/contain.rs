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
                let _ = self.clear(&mut run);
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
    pub fn reconcile(&mut self) -> Result<()> {
        if self.lease.is_some() && self.until() <= chrono::Utc::now().timestamp() {
            self.clear(&mut native)?;
        }
        Ok(())
    }
}
fn platform_available() -> bool {
    if cfg!(windows) {
        return true;
    }
    // PF is an administrator-managed profile, not a public macOS product API.
    if cfg!(target_os = "macos")
        && std::env::var("SVALINN_MANAGED_PF_PROFILE").as_deref() != Ok("1")
    {
        return false;
    }
    native("probe", Uuid::new_v4(), 0).is_ok()
}
#[cfg(any(test, not(any(windows, target_os = "linux", target_os = "macos"))))]
fn native(_: &str, _: Uuid, _: i64) -> Result<()> {
    anyhow::bail!("unsupported host")
}
#[cfg(all(any(target_os = "linux", target_os = "macos"), not(test)))]
fn native(mode: &str, id: Uuid, until: i64) -> Result<()> {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};
    let mut child = Command::new("/usr/bin/python3")
        .env_clear()
        .current_dir("/")
        .args([
            "-I",
            "-c",
            include_str!("contain_posix.py"),
            mode,
            &id.to_string(),
            &until.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            ensure!(status.success(), "POSIX containment {mode} failed");
            return Ok(());
        }
        if start.elapsed() >= Duration::from_secs(35) {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("POSIX containment {mode} timed out")
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}
#[cfg(all(windows, not(test)))]
fn native(mode: &str, id: Uuid, until: i64) -> Result<()> {
    use std::{
        os::windows::process::CommandExt,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    let exe = PathBuf::from(std::env::var_os("SystemRoot").context("no Windows system root")?)
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
    let mut child = Command::new(exe)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("contain.ps1"),
        ])
        .env("SVALINN_LEASE", id.to_string())
        .env("SVALINN_LEASE_MODE", mode)
        .env("SVALINN_LEASE_UNTIL", until.to_string())
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait()? {
            ensure!(status.success(), "Windows containment {mode} failed");
            return Ok(());
        }
        if start.elapsed() > Duration::from_secs(22) {
            let _ = child.kill();
            let _ = child.wait();
            anyhow::bail!("Windows containment {mode} timed out")
        }
        std::thread::sleep(Duration::from_millis(50))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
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
