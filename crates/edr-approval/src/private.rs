use crate::{Error, Result};
use std::{fs, path::Path};

// Parent is chosen by the trusted host, never by the proposer.
pub(crate) fn ensure(root: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        match fs::DirBuilder::new().mode(0o700).create(root) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
            Err(e) => return Err(e.into()),
        }
        let m = fs::symlink_metadata(root)?;
        if !m.is_dir() || m.mode() & 0o077 != 0 || m.uid() != rustix::process::geteuid().as_raw() {
            return Err(Error::UnsafeStore);
        }
    }
    #[cfg(windows)]
    {
        // Use the in-box Windows PowerShell/.NET ACL API to create with a protected
        // owner-only DACL in one operation. No path is interpolated into a script.
        use std::{
            os::windows::process::CommandExt,
            process::{Command, Stdio},
        };
        let system = std::env::var_os("SystemRoot").ok_or(Error::UnsafeStore)?;
        let status = Command::new(
            Path::new(&system).join(r"System32\WindowsPowerShell\v1.0\powershell.exe"),
        )
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("private-dir.ps1"),
        ])
        .env("SVALINN_APPROVAL_ROOT", root)
        .creation_flags(0x08000000)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
        if !status.success() {
            return Err(Error::UnsafeStore);
        }
    }
    Ok(())
}

pub(crate) fn regular(m: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return false;
        }
    }
    m.is_file()
}
