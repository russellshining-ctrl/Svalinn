use crate::{Code, Result};
use std::{
    fs, io,
    os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt},
    path::{Component, Path, PathBuf},
};
use tokio::net::{UnixListener, UnixStream};

#[derive(Debug, Clone)]
pub struct Endpoint(PathBuf);
fn uid() -> u32 {
    rustix::process::geteuid().as_raw()
}
impl Endpoint {
    /// Use an absolute physical path. Only the last directory may be created.
    pub fn new(directory: impl AsRef<Path>) -> Result<Self> {
        let p = directory.as_ref();
        if !p.is_absolute()
            || p.file_name().is_none()
            || p.components().any(|c| matches!(c, Component::ParentDir))
        {
            return Err(Code::IpcUnsafeEndpoint);
        }
        Ok(Self(p.join("ipc.sock")))
    }
    pub fn path(&self) -> &Path {
        &self.0
    }
    fn verify(&self, create: bool) -> Result<()> {
        let dir = self.0.parent().ok_or(Code::IpcUnsafeEndpoint)?;
        let mut prefix = PathBuf::new();
        for component in dir.components() {
            prefix.push(component);
            let last = prefix == dir;
            if last && create {
                match fs::DirBuilder::new().mode(0o700).create(&prefix) {
                    Ok(()) => (),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
                    Err(e) => return Err(e.into()),
                }
            }
            let m = fs::symlink_metadata(&prefix)?;
            let owner = m.uid();
            let mode = m.mode() & 0o7777;
            // Shared root-owned sticky parents (e.g. /tmp) are safe only when
            // the next component is itself verified and owned by root/us.
            if !m.is_dir()
                || (last && (owner != uid() || mode != 0o700))
                || (!last
                    && ((owner != 0 && owner != uid())
                        || (mode & 0o022 != 0 && !(owner == 0 && mode & 0o1000 != 0))))
            {
                return Err(Code::IpcUnsafeEndpoint);
            }
        }
        Ok(())
    }
    pub async fn connect(&self) -> Result<UnixStream> {
        self.verify(false)?;
        let m = fs::symlink_metadata(&self.0)?;
        if !m.file_type().is_socket() || m.mode() & 0o7777 != 0o600 || m.uid() != uid() {
            return Err(Code::IpcUnsafeEndpoint);
        }
        Ok(UnixStream::connect(&self.0).await?)
    }
}
pub struct Listener {
    inner: UnixListener,
    path: PathBuf,
    identity: (u64, u64),
}
impl Listener {
    pub fn bind(endpoint: &Endpoint) -> Result<Self> {
        endpoint.verify(true)?;
        let path = endpoint.path();
        match fs::symlink_metadata(path) {
            Ok(_) => return Err(Code::IpcUnsafeEndpoint),
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        let inner = UnixListener::bind(path)?;
        let m = fs::symlink_metadata(path)?;
        let listener = Self {
            inner,
            path: path.into(),
            identity: (m.dev(), m.ino()),
        };
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        Ok(listener)
    }
    pub(crate) async fn accept(&self) -> Result<UnixStream> {
        Ok(self.inner.accept().await?.0)
    }
}
impl Drop for Listener {
    fn drop(&mut self) {
        if fs::symlink_metadata(&self.path)
            .is_ok_and(|m| m.file_type().is_socket() && (m.dev(), m.ino()) == self.identity)
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}
