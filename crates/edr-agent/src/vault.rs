use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;
pub fn plain(path: &Path) -> Result<fs::Metadata> {
    let m = fs::symlink_metadata(path)?;
    ensure!(!m.is_symlink(), "symlink refused");
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        ensure!(m.file_attributes() & 1024 == 0, "reparse point refused");
    }
    Ok(m)
}
pub fn dir(path: &Path) -> Result<PathBuf> {
    let p = std::path::absolute(path)?;
    ensure!(
        !p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir)),
        "parent traversal refused"
    );
    for a in p.ancestors() {
        ensure!(plain(a)?.is_dir(), "expected directory");
    }
    Ok(p.canonicalize()?)
}
pub fn disjoint(a: &Path, b: &Path) -> Result<()> {
    ensure!(
        !a.starts_with(b) && !b.starts_with(a),
        "paths must be disjoint"
    );
    Ok(())
}
pub(super) fn digest(p: &Path) -> Result<String> {
    ensure!(plain(p)?.is_file(), "not regular");
    let mut h = Sha256::new();
    let handle = fs::File::open(p)?;
    #[cfg(windows)]
    ensure!(
        winapi_util::file::information(&handle)?.number_of_links() == 1,
        "hard-linked file refused"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        ensure!(handle.metadata()?.nlink() == 1, "hard-linked file refused");
    }
    let mut f = handle.take(64 * 1024 * 1024 + 1);
    let n = std::io::copy(&mut f, &mut h)?;
    ensure!(n <= 64 * 1024 * 1024, "file too large");
    Ok(format!("{:x}", h.finalize()))
}
fn valid_name(n: &str) -> Result<()> {
    ensure!(
        !n.is_empty()
            && !n.ends_with([' ', '.'])
            && !n.contains(['/', '\\', ':'])
            && Path::new(n).file_name().and_then(|s| s.to_str()) == Some(n),
        "invalid basename"
    );
    // Win32 interprets the first component as a device even with extensions.
    let stem = n
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    let port = stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"));
    ensure!(
        !matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            && !port.is_some_and(
                |p| matches!(p.as_bytes(), [b'0'..=b'9']) || matches!(p, "¹" | "²" | "³")
            ),
        "reserved device name"
    );
    Ok(())
}
pub fn isolate(root: &Path, vault: &Path, path: &Path, expected: &str, id: Uuid) -> Result<Uuid> {
    ensure!(
        dir(root)? == root && dir(vault)? == vault,
        "directory changed"
    );
    disjoint(root, vault)?;
    ensure!(path.parent() == Some(root), "not direct child");
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .context("non-UTF8 filename unsupported")?;
    valid_name(name)?;
    ensure!(digest(path)? == expected, "file changed after scan");
    let case = vault.join(id.to_string());

    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&case)?;
    }
    #[cfg(not(unix))]
    fs::create_dir(&case)?;
    let record = json!({"root":root,"name":name,"sha256":expected});
    let mut f = fs::File::create_new(case.join("record.json"))?;
    f.write_all(&serde_json::to_vec(&record)?)?;
    f.sync_all()?;
    let blob = case.join("payload.blob");
    fs::rename(path, &blob).with_context(|| format!("move failed: case {id}"))?;
    if !digest(&blob).is_ok_and(|h| h == expected) {
        // Never overwrite a newly created file at the prior name.
        if plain(&blob).is_ok_and(|m| m.is_file()) && fs::hard_link(&blob, path).is_ok() {
            fs::remove_file(&blob)?;
        }
        anyhow::bail!("raced write: inspect case {id}; not a confirmed quarantine");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&blob, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("payload moved but chmod failed: inspect case {id}"))?;
    }
    Ok(id)
}
/// Bounded, read-only case inventory. Never open a payload or reveal original paths.
pub(super) fn case_ids(vault: &Path, limit: usize) -> Result<Vec<Uuid>> {
    let mut ids = Vec::new();
    for entry in fs::read_dir(dir(vault)?)? {
        ensure!(ids.len() < 4096, "vault inventory exceeds safety budget");
        let e = entry?;
        let name = e.file_name();
        let name = name.to_str().context("non-UTF8 vault entry")?;
        let id = Uuid::parse_str(name)?;
        ensure!(
            !id.is_nil() && id.to_string() == name && plain(&e.path())?.is_dir(),
            "unexpected vault entry"
        );
        ids.push(id);
    }
    ids.sort_unstable();
    ids.truncate(limit);
    Ok(ids)
}
const RECORD_LIMIT: u64 = 64 * 1024; // exclusive, including any trailing whitespace

fn read_record(reader: impl Read) -> Result<Value> {
    let mut bytes = Vec::new();
    reader.take(RECORD_LIMIT).read_to_end(&mut bytes)?;
    ensure!((bytes.len() as u64) < RECORD_LIMIT, "invalid record size");
    Ok(serde_json::from_slice(&bytes)?)
}

pub fn restore(root: &Path, vault: &Path, id: Uuid) -> Result<PathBuf> {
    let root = dir(root)?;
    let vault = dir(vault)?;
    disjoint(&root, &vault)?;
    let case = dir(&vault.join(id.to_string()))?;
    let rp = case.join("record.json");
    ensure!(plain(&rp)?.is_file(), "invalid record");
    let file = fs::File::open(rp)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() < RECORD_LIMIT,
        "invalid record"
    );
    // Metadata is a snapshot; also enforce the budget on the actual read.
    let r = read_record(file)?;
    ensure!(
        r["root"].as_str().map(Path::new) == Some(root.as_path()),
        "wrong watch directory"
    );
    let n = r["name"].as_str().context("invalid name")?;
    valid_name(n)?;
    let dest = root.join(n);
    let blob = case.join("payload.blob");
    ensure!(
        Some(digest(&blob)?.as_str()) == r["sha256"].as_str(),
        "payload integrity mismatch"
    );
    fs::hard_link(&blob, &dest)
        .context("restore requires vacant destination and hard-link support")?;
    fs::remove_file(blob).context("restored, but vault cleanup failed")?;
    Ok(dest)
}
/// Exercise the actual restore primitive only on scratch copies bound to signed evidence.
pub(super) fn drill(
    root: &Path,
    vault: &Path,
    id: Uuid,
    target: &Path,
    hash: &str,
    scratch: &Path,
) -> Result<()> {
    ensure!(target.parent() == Some(root), "wrong signed directory");
    let case = dir(&vault.join(id.to_string()))?;
    let rp = case.join("record.json");
    ensure!(plain(&rp)?.is_file(), "invalid record");
    let r = read_record(fs::File::open(rp)?)?;
    let name = r["name"].as_str().context("invalid name")?;
    valid_name(name)?;
    ensure!(
        root.join(name) == target
            && r["sha256"].as_str() == Some(hash)
            && r["root"].as_str().map(Path::new) == Some(root),
        "record differs from signed proposal"
    );
    let blob = case.join("payload.blob");
    ensure!(
        digest(&blob)? == hash,
        "backup differs from signed proposal"
    );
    let tmp = tempfile::tempdir_in(dir(scratch)?)?;
    let dest = tmp.path().join("restore");
    let copy = tmp.path().join("vault");
    fs::create_dir(&dest)?;
    let dest = dir(&dest)?;
    let c = copy.join(id.to_string());
    fs::create_dir_all(&c)?;
    let mut output = fs::File::create_new(c.join("payload.blob"))?;
    let n = std::io::copy(
        &mut fs::File::open(blob)?.take(64 * 1024 * 1024 + 1),
        &mut output,
    )?;
    ensure!(n <= 64 * 1024 * 1024, "oversize");
    drop(output);
    fs::write(
        c.join("record.json"),
        serde_json::to_vec(&json!({"root":dest,"name":name,"sha256":hash}))?,
    )?;
    let restored = restore(&dest, &copy, id)?;
    ensure!(
        restored == dest.join(name) && digest(&restored)? == hash,
        "restored bytes differ"
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn record_byte_budget_is_enforced_while_reading() -> Result<()> {
        let mut bytes = b"{}".to_vec();
        bytes.resize(RECORD_LIMIT as usize - 1, b' ');
        assert_eq!(read_record(bytes.as_slice())?, json!({}));
        bytes.push(b' ');
        assert!(read_record(bytes.as_slice()).is_err());
        bytes.push(b' ');
        let mut reader = std::io::Cursor::new(bytes);
        assert!(read_record(&mut reader).is_err());
        assert_eq!(reader.position(), RECORD_LIMIT);
        Ok(())
    }
    #[test]
    fn reversibility_and_fail_closed() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let root = tmp.path().canonicalize()?.join("inbox");
        let vault = tmp.path().canonicalize()?.join("vault");
        fs::create_dir(&root)?;
        fs::create_dir(&vault)?;
        let root = dir(&root)?;
        let vault = dir(&vault)?;
        let p = root.join("benign");
        fs::write(&p, b"one")?;
        let hash = digest(&p)?;
        fs::write(&p, b"changed")?;
        assert!(isolate(&root, &vault, &p, &hash, Uuid::new_v4()).is_err());
        assert!(p.exists());
        fs::write(&p, b"one")?;
        let alias = root.join("alias");
        fs::hard_link(&p, &alias)?;
        assert!(isolate(&root, &vault, &p, &hash, Uuid::new_v4()).is_err());
        fs::remove_file(alias)?;
        let id = isolate(&root, &vault, &p, &hash, Uuid::new_v4())?;
        assert!(!p.exists());
        let blob = vault.join(id.to_string()).join("payload.blob");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&blob)?.permissions().mode() & 0o7777, 0o600);
        }
        fs::write(&blob, b"corrupted")?;
        assert!(restore(&root, &vault, id).is_err());
        assert!(!p.exists());
        fs::write(&blob, b"one")?;
        fs::write(&p, b"replacement")?;
        assert!(restore(&root, &vault, id).is_err());
        assert_eq!(fs::read(&p)?, b"replacement");
        fs::remove_file(&p)?;
        restore(&root, &vault, id)?;
        assert_eq!(fs::read(&p)?, b"one");
        assert!(restore(&root, &vault, id).is_err());
        Ok(())
    }
    #[test]
    fn names_reject_windows_aliases_on_every_platform() {
        for name in [
            "CON",
            "con.txt",
            "pRn.log.gz",
            "AuX",
            "NUL .txt",
            "a ",
            "a.",
            "COM¹.txt",
            "lpt³",
        ] {
            assert!(valid_name(name).is_err(), "{name}");
        }
        for digit in 0..=9 {
            for name in [format!("com{digit}"), format!("LpT{digit}.log")] {
                assert!(valid_name(&name).is_err(), "{name}");
            }
        }
        for name in [
            ".config",
            "console.txt",
            "com10",
            "lpt",
            "sample name.txt",
            "x.con",
        ] {
            assert!(valid_name(name).is_ok(), "{name}");
        }
    }
    #[test]
    fn names_are_single_components() {
        for n in ["..", ".", "../escape", r"a\b", "a:b", "/etc/passwd", ""] {
            assert!(valid_name(n).is_err(), "{n}")
        }
    }
}
