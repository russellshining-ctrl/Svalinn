//! Fresh, flat, private labs only. No recursive traversal or overwriting API.
use anyhow::{Result, bail, ensure};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
};
pub const OWNER: &str = "lab-owner.txt";
pub const OWNER_BODY: &[u8] = b"Svalinn development lab v1";
pub const MAGIC: &[u8] = b"SVALINN_DUMMY_CANARY_V1\n";
const MAX_ENTRIES: usize = 2048;
const LIMIT: u64 = 32 * 1024;
pub fn default_root() -> PathBuf {
    std::env::temp_dir().join("svalinn_canary_lab")
}
fn violation() -> anyhow::Error {
    anyhow::anyhow!("SandboxViolation")
}
fn allowed_name(s: &str) -> bool {
    s == "svalinn_canary_lab"
        || s.strip_prefix("svalinn_canary_lab-").is_some_and(|t| {
            !t.is_empty()
                && t.len() <= 64
                && t.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
fn physical(p: &Path) -> Result<PathBuf> {
    ensure!(
        p.is_absolute() && !p.components().any(|c| c == Component::ParentDir),
        "SandboxViolation"
    );
    let temp = std::env::temp_dir();
    let base = fs::canonicalize(&temp)?;
    ensure!(
        p.parent() == Some(temp.as_path()) || p.parent() == Some(base.as_path()),
        "SandboxViolation"
    );
    let name = p
        .file_name()
        .and_then(|s| s.to_str())
        .filter(|s| allowed_name(s))
        .ok_or_else(violation)?;
    Ok(base.join(name))
}
fn plain(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 == 0
    }
    #[cfg(unix)]
    {
        !meta.file_type().is_symlink()
    }
}
// Explicitly end the lock on scope exit. On Unix a concurrent fork can hold
// another reference to the same open file description until exec/exit.
pub(crate) struct LabGuard(File);
impl Drop for LabGuard {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}
pub struct Lab {
    path: PathBuf,
    dir: File,
}
impl Lab {
    pub fn open(p: &Path, fresh: bool) -> Result<Self> {
        Self::open_mode(p, fresh, false)
    }
    pub fn for_cleanup(p: &Path) -> Result<Self> {
        Self::open_mode(p, false, true)
    }
    fn open_mode(p: &Path, fresh: bool, cleanup: bool) -> Result<Self> {
        #[cfg(unix)]
        let _ = cleanup;
        let path = physical(p)?;
        if fresh {
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&path)
                    .map_err(|e| {
                        if e.kind() == std::io::ErrorKind::AlreadyExists {
                            violation()
                        } else {
                            e.into()
                        }
                    })?;
            }
            #[cfg(windows)]
            Self::create_private(&path)?;
        }
        let m = fs::symlink_metadata(&path)?;
        ensure!(
            plain(&m) && m.is_dir() && fs::canonicalize(&path)? == path,
            "SandboxViolation"
        );
        #[cfg(windows)]
        let dir = {
            use std::os::windows::fs::OpenOptionsExt;
            let f = fs::OpenOptions::new()
                .access_mode(0x80000000 | if cleanup { 0x10000 } else { 0 })
                .share_mode(3)
                .custom_flags(0x02000000 | 0x00200000)
                .open(&path)?;
            ensure!(
                plain(&f.metadata()?) && f.metadata()?.is_dir(),
                "SandboxViolation"
            );
            // Validate existing roots too, after pinning them against replacement.
            if !fresh {
                edr_approval::private_directory(
                    &std::env::temp_dir().join(path.file_name().ok_or_else(violation)?),
                )
                .map_err(|e| anyhow::anyhow!("SandboxViolation: directory ACL: {e}"))?;
            }
            f
        };
        #[cfg(unix)]
        let dir = {
            use rustix::fs::{Mode, OFlags, open};
            use std::os::unix::fs::MetadataExt;
            let f = File::from(open(
                &path,
                OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::RDONLY | OFlags::CLOEXEC,
                Mode::empty(),
            )?);
            let m = f.metadata()?;
            ensure!(
                m.uid() == rustix::process::geteuid().as_raw() && m.mode() & 0o077 == 0,
                "SandboxViolation"
            );
            f
        };
        Ok(Self { path, dir })
    }
    #[cfg(windows)]
    fn create_private(path: &Path) -> Result<()> {
        // private_directory may accept an existing private directory. Publish a fresh
        // private sibling with MoveFile (no replacement), never adopt the destination.
        ensure!(Self::absent(path)?, "SandboxViolation: lab exists");
        let stage = physical(
            &std::env::temp_dir().join(format!("svalinn_canary_lab-{}", uuid::Uuid::new_v4())),
        )?;
        ensure!(Self::absent(&stage)?, "SandboxViolation");
        let src = stage.to_str().ok_or_else(violation)?;
        let dst = path.to_str().ok_or_else(violation)?;
        // Windows PowerShell 5.1's DirectoryInfo needs the ordinary temp path;
        // physical() above has already resolved and restricted its parent.
        let ordinary = std::env::temp_dir().join(stage.file_name().ok_or_else(violation)?);
        if let Err(error) = edr_approval::private_directory(&ordinary) {
            let _ = fs::remove_dir(&stage); // empty, never recursive
            return Err(error.into());
        }
        if let Err(error) = winsafe::MoveFile(src, dst) {
            let _ = fs::remove_dir(&stage); // empty, never recursive
            bail!("SandboxViolation: private lab publication failed: {error}");
        }
        Ok(())
    }
    fn leaf(&self, name: &str) -> Result<PathBuf> {
        ensure!(
            !name.is_empty()
                && name.len() < 100
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
                && !name.starts_with('.'),
            "SandboxViolation"
        );
        ensure!(
            fs::canonicalize(&self.path)? == self.path,
            "SandboxViolation"
        );
        let p = self.path.join(name);
        match fs::symlink_metadata(&p) {
            Ok(m) => ensure!(
                plain(&m) && m.is_file() && fs::canonicalize(&p)?.parent() == Some(&self.path),
                "SandboxViolation"
            ),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        Ok(p)
    }
    fn file(&self, name: &str, create: bool) -> Result<File> {
        let p = self.leaf(name)?;
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            let _pin = &self.dir;
            let f = fs::OpenOptions::new()
                .read(true)
                .write(create)
                .create_new(create)
                .custom_flags(0x00200000)
                .share_mode(1)
                .open(p)?;
            ensure!(
                plain(&f.metadata()?) && f.metadata()?.is_file(),
                "SandboxViolation"
            );
            Ok(f)
        }
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags, openat};
            let _ = p;
            let flags = if create {
                OFlags::RDWR | OFlags::CREATE | OFlags::EXCL
            } else {
                OFlags::RDONLY
            };
            let f = File::from(openat(
                &self.dir,
                name,
                flags | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::from_bits_truncate(0o600),
            )?);
            ensure!(f.metadata()?.is_file(), "SandboxViolation");
            Ok(f)
        }
    }
    /// Idempotent cleanup may skip an absent root only after the full path policy check.
    pub fn absent(path: &Path) -> Result<bool> {
        match fs::symlink_metadata(physical(path)?) {
            Ok(_) => Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(e.into()),
        }
    }
    pub fn prepare(path: &Path) -> Result<Self> {
        let lab = Self::open(path, true)?;
        lab.create(OWNER, OWNER_BODY)?;
        Ok(lab)
    }
    pub(crate) fn acquire(&self) -> Result<LabGuard> {
        let f = self.file(OWNER, false).map_err(|_| violation())?;
        f.try_lock()
            .map_err(|_| anyhow::anyhow!("SandboxViolation: lab busy"))?;
        let guard = LabGuard(f);
        let mut actual = Vec::new();
        (&guard.0).take(128).read_to_end(&mut actual)?;
        ensure!(
            actual.strip_prefix(MAGIC) == Some(OWNER_BODY),
            "SandboxViolation: invalid owner marker"
        );
        Ok(guard)
    }
    pub fn create(&self, name: &str, body: &[u8]) -> Result<()> {
        ensure!(
            body.len() as u64 + MAGIC.len() as u64 <= LIMIT,
            "fixture too large"
        );
        let mut f = self.file(name, true)?;
        f.write_all(MAGIC)?;
        f.write_all(body)?;
        Ok(())
    }
    pub fn read(&self, name: &str) -> Result<Vec<u8>> {
        let f = self.file(name, false)?;
        Self::read_handle(&f)
    }
    fn read_handle(f: &File) -> Result<Vec<u8>> {
        let mut v = Vec::new();
        f.take(LIMIT + 1).read_to_end(&mut v)?;
        ensure!(
            v.len() as u64 <= LIMIT && v.starts_with(MAGIC),
            "SandboxViolation: missing magic or oversized"
        );
        Ok(v.split_off(MAGIC.len()))
    }
    /// Read only the specified public fixture, not just any file bearing the magic.
    pub fn read_expected(&self, name: &str, expected: &[u8]) -> Result<Vec<u8>> {
        let data = self.read(name)?;
        ensure!(
            data == expected,
            "SandboxViolation: unexpected fixture contents"
        );
        Ok(data)
    }
    pub fn names(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for e in fs::read_dir(&self.path)? {
            ensure!(names.len() < MAX_ENTRIES, "SandboxViolation");
            let n = e?.file_name().into_string().map_err(|_| violation())?;
            self.leaf(&n)?;
            names.push(n);
        }
        Ok(names)
    }
    pub fn remove(&self, name: &str, expected: &[u8]) -> Result<()> {
        #[cfg(windows)]
        {
            use fs_at::os::windows::FileExt;
            use std::os::windows::fs::OpenOptionsExt;
            // Request DELETE at open, but do not mark for deletion until verification.
            // Denying share-write and share-delete pins both identity and contents.
            let f = fs::OpenOptions::new()
                .access_mode(0x80010000)
                .share_mode(1)
                .custom_flags(0x00200000)
                .open(self.leaf(name)?)?;
            let m = f.metadata()?;
            ensure!(
                plain(&m) && m.is_file() && Self::read_handle(&f)? == expected,
                "SandboxViolation: foreign contents"
            );
            f.delete_by_handle().map_err(|(_, e)| e)?;
        }
        #[cfg(unix)]
        {
            ensure!(
                self.read(name)? == expected,
                "SandboxViolation: foreign contents"
            );
            rustix::fs::unlinkat(&self.dir, name, rustix::fs::AtFlags::empty())?;
        }
        Ok(())
    }

    // A directory-bound receipt survives removal of the last visible file and
    // disappears with the directory itself. Never adopt an unmarked empty directory.
    #[cfg(windows)]
    fn cleanup_stream(&self) -> PathBuf {
        let mut stream = self.path.as_os_str().to_owned();
        stream.push(":svalinn-cleanup-v1");
        stream.into()
    }
    pub fn retiring(&self) -> Result<bool> {
        #[cfg(windows)]
        let bytes = match File::open(self.cleanup_stream()) {
            Ok(f) => {
                let mut b = Vec::new();
                f.take(128).read_to_end(&mut b)?;
                Some(b)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        #[cfg(unix)]
        let bytes = xattr::FileExt::get_xattr(&self.dir, "user.svalinn.cleanup-v1")?;
        match bytes {
            None => Ok(false),
            Some(v) if v == MAGIC => Ok(true),
            _ => Err(violation()),
        }
    }
    pub fn retire(&self) -> Result<()> {
        if !self.retiring()? {
            #[cfg(windows)]
            {
                let mut f = fs::OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(self.cleanup_stream())?;
                f.write_all(MAGIC)?;
                f.sync_all()?;
            }
            #[cfg(unix)]
            {
                xattr::FileExt::set_xattr(&self.dir, "user.svalinn.cleanup-v1", MAGIC)?;
                self.dir.sync_all()?;
            }
        }
        Ok(())
    }
    pub fn finish(self) -> Result<()> {
        if !self.retiring()? || !self.names()?.is_empty() {
            bail!("SandboxViolation: directory not ready for retirement");
        }
        #[cfg(windows)]
        {
            use fs_at::os::windows::FileExt;
            self.dir.delete_by_handle().map_err(|(_, e)| e)?;
        }
        #[cfg(unix)]
        fs::remove_dir(physical(&self.path)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn live_read_refuses_unmarked_or_substituted_fixture_without_mutation() -> Result<()> {
        let path =
            std::env::temp_dir().join(format!("svalinn_canary_lab-{}", uuid::Uuid::new_v4()));
        let l = Lab::prepare(&path)?;
        let p = path.join("inventory.txt");
        fs::write(&p, b"foreign")?;
        assert!(
            l.read_expected("inventory.txt", b"foreign")
                .unwrap_err()
                .to_string()
                .contains("SandboxViolation")
        );
        assert!(l.create("inventory.txt", b"replacement").is_err());
        assert_eq!(fs::read(&p)?, b"foreign");
        fs::remove_file(&p)?;
        l.create("inventory.txt", b"substituted")?;
        assert!(l.read_expected("inventory.txt", b"expected").is_err());
        drop(l);
        let l = Lab::for_cleanup(&path)?;
        l.remove("inventory.txt", b"substituted")?;
        l.retire()?;
        l.remove(OWNER, OWNER_BODY)?;
        l.finish()
    }
    #[cfg(windows)]
    #[test]
    fn cleanup_refuses_a_concurrent_writer_without_unlinking() -> Result<()> {
        let path =
            std::env::temp_dir().join(format!("svalinn_canary_lab-{}", uuid::Uuid::new_v4()));
        drop(Lab::prepare(&path)?);
        let l = Lab::for_cleanup(&path)?;
        l.create("sample.txt", b"expected")?;
        let writer = fs::OpenOptions::new()
            .write(true)
            .open(path.join("sample.txt"))?;
        assert!(l.remove("sample.txt", b"expected").is_err());
        drop(writer);
        assert_eq!(l.read("sample.txt")?, b"expected");
        assert!(l.remove("sample.txt", b"other").is_err());
        l.remove("sample.txt", b"expected")?;
        l.retire()?;
        l.remove(OWNER, OWNER_BODY)?;
        l.finish()
    }
    #[test]
    fn resume_only_previously_marked_directory() -> Result<()> {
        let path =
            std::env::temp_dir().join(format!("svalinn_canary_lab-{}", uuid::Uuid::new_v4()));
        drop(Lab::prepare(&path)?);
        let l = Lab::for_cleanup(&path)?;
        assert!(l.finish().is_err());
        let l = Lab::for_cleanup(&path)?;
        l.retire()?;
        l.remove(OWNER, OWNER_BODY)?;
        drop(l); // interruption before removing root
        Lab::for_cleanup(&path)?.finish()?;
        assert!(Lab::absent(&path)?);
        drop(Lab::open(&path, true)?); // private but unowned, even on Unix
        assert!(Lab::for_cleanup(&path)?.finish().is_err());
        fs::remove_dir(path)?;
        Ok(())
    }
}
