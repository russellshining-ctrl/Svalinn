use crate::Feed;
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use edr_core::{ArtifactEntry, Manifest};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    active: u64,
    last_sequence: u64,
}
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub sequence: u64,
    pub directory: PathBuf,
}
fn state(root: &Path) -> Result<Option<State>> {
    let f = match File::open(root.join("state.json")) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    ensure!(f.metadata()?.len() <= 1024, "COMMIT: invalid state size");
    let s: State = serde_json::from_reader(f)?;
    ensure!(
        s.active == s.last_sequence && s.active <= 9007199254740991,
        "COMMIT: inconsistent state"
    );
    Ok(Some(s))
}
pub fn snapshot(root: &Path) -> Result<Option<Snapshot>> {
    let seq = state(root)?.map(|s| s.active).unwrap_or(0);
    if seq == 0 {
        return Ok(None);
    }
    let dir = root.join("versions").join(seq.to_string());
    ensure!(
        dir.is_dir()
            && dir.join("threat_intel.sqlite").is_file()
            && dir.join("rules.cache").is_file(),
        "COMMIT: active snapshot incomplete"
    );
    Ok(Some(Snapshot {
        sequence: seq,
        directory: dir,
    }))
}
fn sync_dir(p: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(p)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = p;
    Ok(())
}
fn save_state(root: &Path, seq: u64) -> Result<()> {
    let mut f = tempfile::NamedTempFile::new_in(root)?;
    serde_json::to_writer(
        &mut f,
        &State {
            active: seq,
            last_sequence: seq,
        },
    )?;
    f.as_file().sync_all()?;
    f.persist(root.join("state.json"))?;
    sync_dir(root).context("COMMIT: state replaced, durability uncertain; re-read before retry")
}
fn remaining(end: Instant) -> Result<Duration> {
    end.checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .context("LIMIT: update deadline")
}
fn small(feed: &Feed, n: &str, max: u64, end: Instant) -> Result<Vec<u8>> {
    let mut b = Vec::new();
    feed.open(n, remaining(end)?)?
        .take(max + 1)
        .read_to_end(&mut b)?;
    ensure!(b.len() as u64 <= max, "LIMIT: {n}");
    Ok(b)
}
fn fetch(feed: &Feed, dir: &Path, a: &ArtifactEntry, end: Instant) -> Result<()> {
    let mut reader = feed.open(&a.name, remaining(end)?)?.take(a.bytes + 1);
    let mut f = File::create_new(dir.join(&a.name))?;
    let mut hash = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0; 32768];
    loop {
        remaining(end)?;
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        ensure!(total <= a.bytes, "LIMIT: artifact");
        hash.update(&buf[..n]);
        f.write_all(&buf[..n])?;
    }
    ensure!(
        total == a.bytes && format!("{:x}", hash.finalize()) == a.sha256,
        "INTEGRITY: artifact"
    );
    Ok(())
}
// Keep the lock through the last state write. Explicit unlock avoids depending
// on the lifetime of a duplicate file description across a concurrent spawn.
struct UpdateLock(File);

impl UpdateLock {
    fn acquire(root: &Path) -> Result<Self> {
        let lock = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(root.join("update.lock"))?;
        lock.try_lock().context("COMMIT: update busy")?;
        Ok(Self(lock))
    }
}

impl Drop for UpdateLock {
    fn drop(&mut self) {
        // Closing the handle remains the fallback if the OS rejects unlock.
        let _ = self.0.unlock();
    }
}

/// root is private to the agent. worker is an absolute trusted installed helper, never supplied by the feed.
pub fn install(root: &Path, feed: &Feed, key: &VerifyingKey, worker: &Path) -> Result<Snapshot> {
    let end = Instant::now() + Duration::from_secs(60);
    ensure!(
        worker.is_absolute() && worker.is_file(),
        "FORMAT: trusted validator binary required"
    );
    fs::create_dir_all(root)?;
    let _lock = UpdateLock::acquire(root)?;
    let versions = root.join("versions");
    fs::create_dir_all(&versions)?;
    let old = match state(root)? {
        Some(s) => {
            if s.active > 0 {
                snapshot(root)?;
            }
            s.active
        }
        None => {
            ensure!(
                versions.read_dir()?.next().is_none(),
                "COMMIT: missing state; recovery required"
            );
            0
        }
    };
    let raw = small(feed, "manifest.json", 65536, end)?;
    let sig = small(feed, "manifest.json.sig", 64, end)?;
    key.verify_strict(
        &raw,
        &Signature::from_slice(&sig).context("SIGNATURE: invalid length")?,
    )
    .context("SIGNATURE: verification failed")?;
    let m = Manifest::parse_contract(&raw).context("FORMAT: manifest")?;
    feed.bind_sequence(m.sequence)?;
    ensure!(m.sequence != old, "ROLLBACK: already at sequence");
    ensure!(m.sequence > old, "ROLLBACK: older sequence");
    let now = Utc::now();
    let expires = DateTime::parse_from_rfc3339(&m.expires_at)?;
    ensure!(
        DateTime::parse_from_rfc3339(&m.built_at)? <= now && now < expires,
        "EXPIRED: outside validity"
    );
    // A surviving helper cannot write into another update's staging directory.
    let staging = tempfile::Builder::new()
        .prefix(".staging-")
        .tempdir_in(root)?;
    let path = staging.path().to_owned();
    for a in [
        Some(&m.artifacts.database),
        Some(&m.artifacts.rules),
        m.artifacts.compiled.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        fetch(feed, &path, a, end)?;
    }
    fs::write(path.join("manifest.json"), &raw)?;
    fs::write(path.join("manifest.json.sig"), sig)?;
    let mut command = Command::new(worker);
    command.env_clear();
    #[cfg(windows)]
    command.env(
        "SystemRoot",
        std::env::var_os("SystemRoot").context("missing SystemRoot")?,
    );
    let mut child = command
        .arg(&path)
        .arg(m.sequence.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .spawn()?;
    loop {
        if let Some(status) = child.try_wait()? {
            ensure!(
                status.success(),
                "INTEGRITY/RULES: validator rejected package ({status})"
            );
            break;
        }
        if remaining(end).is_err() {
            let _ = child.kill();
            let _ = child.wait();
            bail!("LIMIT: validator deadline");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    // Keep validated outputs only. Remote compiled bytes are deliberately never deserialized.
    for a in [
        Some(&m.artifacts.database),
        Some(&m.artifacts.rules),
        m.artifacts.compiled.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        fs::remove_file(path.join(&a.name))?;
    }
    for f in path.read_dir()? {
        let p = f?.path();
        File::options().read(true).write(true).open(p)?.sync_all()?;
    }
    sync_dir(&path)?;
    remaining(end)?;
    ensure!(Utc::now() < expires, "EXPIRED: before activation");
    if old == 0 && state(root)?.is_none() {
        save_state(root, 0)?;
    }
    publish(
        root,
        &path,
        m.sequence,
        || {
            remaining(end)?;
            ensure!(Utc::now() < expires, "EXPIRED: before commit");
            Ok(())
        },
        |_| {},
    )
}

fn publish(
    root: &Path,
    path: &Path,
    sequence: u64,
    before_commit: impl FnOnce() -> Result<()>,
    checkpoint: impl Fn(&str),
) -> Result<Snapshot> {
    let versions = root.join("versions");
    let target = versions.join(sequence.to_string());
    if target.exists() {
        fs::remove_dir_all(&target)?;
    } // caller holds update lock; sequence is strictly newer than committed state
    checkpoint("before_rename");
    fs::rename(path, &target)?;
    sync_dir(&versions)?;
    checkpoint("after_rename");
    before_commit()?;
    save_state(root, sequence)?;
    checkpoint("after_commit");
    Ok(Snapshot {
        sequence,
        directory: target,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn files(dir: &Path, value: &[u8]) -> Result<()> {
        fs::create_dir_all(dir)?;
        for name in ["threat_intel.sqlite", "rules.cache"] {
            fs::write(dir.join(name), value)?;
        }
        Ok(())
    }
    #[test]
    fn releases_update_lock_at_scope_exit() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let held = UpdateLock::acquire(dir.path())?;
        #[cfg(unix)]
        let duplicate = held.0.try_clone()?;
        assert!(UpdateLock::acquire(dir.path()).is_err());
        drop(held);
        let next = UpdateLock::acquire(dir.path())?;
        #[cfg(unix)]
        drop(duplicate);
        assert!(UpdateLock::acquire(dir.path()).is_err());
        drop(next);
        Ok(())
    }

    #[test]
    fn interrupted_publish() -> Result<()> {
        if let (Some(dir), Ok(point)) = (
            std::env::var_os("SVALINN_TEST_CRASH_ROOT"),
            std::env::var("SVALINN_TEST_CRASH_POINT"),
        ) {
            let root = Path::new(&dir);
            publish(
                root,
                &root.join("stage"),
                2,
                || Ok(()),
                |at| {
                    if at == point {
                        std::process::exit(73)
                    }
                },
            )?;
            bail!("test checkpoint not reached");
        }
        for at in ["before_rename", "after_rename", "after_commit"] {
            let dir = tempfile::tempdir()?;
            let root = dir.path();
            files(&root.join("versions/1"), b"old")?;
            save_state(root, 1)?;
            files(&root.join("stage"), b"new")?;
            let status = Command::new(std::env::current_exe()?)
                .args(["--exact", "install::tests::interrupted_publish"])
                .env("SVALINN_TEST_CRASH_ROOT", root)
                .env("SVALINN_TEST_CRASH_POINT", at)
                .status()?;
            assert_eq!(status.code(), Some(73));
            let snap = snapshot(root)?.unwrap();
            let committed = at == "after_commit";
            assert_eq!(snap.sequence, if committed { 2 } else { 1 });
            for name in ["threat_intel.sqlite", "rules.cache"] {
                assert_eq!(
                    fs::read(snap.directory.join(name))?,
                    if committed { b"new" } else { b"old" }
                );
                assert_eq!(fs::read(root.join("versions/1").join(name))?, b"old");
            }
        }
        Ok(())
    }
}
