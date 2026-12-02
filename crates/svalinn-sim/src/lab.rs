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
pub struct Lab {
    path: PathBuf,
    dir: File,
}
impl Lab {
    pub fn open(p: &Path, fresh: bool) -> Result<Self> {
        let path = physical(p)?;
        if fresh {
            let mut builder = fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            #[cfg(windows)]
            let _ = &mut builder;
            builder.create(&path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    violation()
                } else {
                    e.into()
                }
            })?;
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
                .read(true)
                .share_mode(3)
                .custom_flags(0x02000000 | 0x00200000)
                .open(&path)?;
            ensure!(
                plain(&f.metadata()?) && f.metadata()?.is_dir(),
                "SandboxViolation"
            );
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
    pub fn acquire(&self) -> Result<File> {
        let f = self.file(OWNER, false).map_err(|_| violation())?;
        f.try_lock()
            .map_err(|_| anyhow::anyhow!("SandboxViolation: lab busy"))?;
        let mut actual = Vec::new();
        (&f).take(128).read_to_end(&mut actual)?;
        ensure!(
            actual.strip_prefix(MAGIC) == Some(OWNER_BODY),
            "SandboxViolation: invalid owner marker"
        );
        Ok(f)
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
        let mut v = Vec::new();
        f.take(LIMIT + 1).read_to_end(&mut v)?;
        ensure!(
            v.len() as u64 <= LIMIT && v.starts_with(MAGIC),
            "SandboxViolation: missing magic or oversized"
        );
        Ok(v.split_off(MAGIC.len()))
    }
    pub fn names(&self) -> Result<Vec<String>> {
        let mut names = Vec::new();
        for e in fs::read_dir(&self.path)? {
            ensure!(names.len() < 520, "SandboxViolation");
            let n = e?.file_name().into_string().map_err(|_| violation())?;
            self.leaf(&n)?;
            names.push(n);
        }
        Ok(names)
    }
    pub fn remove(&self, name: &str, expected: &[u8]) -> Result<()> {
        ensure!(
            self.read(name)? == expected,
            "SandboxViolation: foreign contents"
        );
        #[cfg(unix)]
        rustix::fs::unlinkat(&self.dir, name, rustix::fs::AtFlags::empty())?;
        #[cfg(windows)]
        fs::remove_file(self.leaf(name)?)?;
        Ok(())
    }
    pub fn finish(self) -> Result<()> {
        if !self.names()?.is_empty() {
            bail!("SandboxViolation: nonempty directory");
        }
        let p = self.path.clone();
        drop(self);
        fs::remove_dir(physical(&p)?)?;
        Ok(())
    }
}
