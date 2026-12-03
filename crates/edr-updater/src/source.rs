mod github;
use anyhow::{Result, ensure};
use reqwest::{Url, blocking::Client, redirect::Policy};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

/// Configuration, never obtained from an unverified manifest.
pub struct Feed(Kind);
enum Kind {
    Directory(PathBuf),
    Https(Client, Url),
    Github(github::Release),
}
impl Feed {
    pub fn directory(path: impl AsRef<Path>) -> Result<Self> {
        let root = path.as_ref().canonicalize()?;
        ensure!(root.is_dir(), "FORMAT: fixture directory");
        Ok(Self(Kind::Directory(root)))
    }
    /// Resolve a staging tag (or "latest") of the configured Svalinn repository, never a caller-supplied API host.
    pub fn github_staging(tag: &str) -> Result<Self> {
        let release = if tag == "latest" {
            github::Release::resolve_latest()?
        } else {
            github::Release::resolve(tag)?
        };
        Ok(Self(Kind::Github(release)))
    }
    pub(crate) fn bind_sequence(&self, sequence: u64) -> Result<()> {
        if let Kind::Github(release) = &self.0 {
            ensure!(
                release.seq == sequence,
                "FORMAT: signed sequence does not match staging tag"
            );
        }
        Ok(())
    }
    pub fn https(base: &str) -> Result<Self> {
        let u = Url::parse(base)?;
        ensure!(
            u.scheme() == "https"
                && u.host().is_some()
                && u.username().is_empty()
                && u.password().is_none()
                && u.query().is_none()
                && u.fragment().is_none()
                && u.path().ends_with('/'),
            "FORMAT: expected HTTPS directory URL"
        );
        Ok(Self(Kind::Https(
            Client::builder()
                .https_only(true)
                .redirect(Policy::none())
                .build()?,
            u,
        )))
    }
    pub(crate) fn open(&self, name: &str, remaining: Duration) -> Result<Box<dyn Read>> {
        ensure!(
            matches!(
                name,
                "manifest.json"
                    | "manifest.json.sig"
                    | "threat_intel.sqlite.zst"
                    | "yara_rules.tar.zst"
                    | "yara_compiled"
            ),
            "FORMAT: unknown artifact"
        );
        match &self.0 {
            Kind::Directory(root) => {
                let p = root.join(name);
                ensure!(
                    fs::symlink_metadata(&p)?.is_file()
                        && p.canonicalize()?.parent() == Some(root.as_path()),
                    "FORMAT: not a local regular file"
                );
                Ok(Box::new(fs::File::open(p)?))
            }
            Kind::Github(release) => Ok(Box::new(release.open(name, remaining)?)),
            Kind::Https(c, u) => {
                let r = c.get(u.join(name)?).timeout(remaining).send()?;
                ensure!(
                    r.status() == reqwest::StatusCode::OK,
                    "transport: HTTP {}",
                    r.status()
                );
                Ok(Box::new(r))
            }
        }
    }
}
