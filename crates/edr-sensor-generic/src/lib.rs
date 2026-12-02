#![forbid(unsafe_code)]
use anyhow::{Result, ensure};
use edr_core::InstalledPackage;
use notify::{EventKind, RecursiveMode, Watcher};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::path::PathBuf;
use std::{
    fs,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, sync_channel},
    },
};
/// An optional user-supplied Aya collector. No bundled BPF program, kernel
/// attachment, or extra privileges are needed for the default procfs/inotify path.
#[cfg(target_os = "linux")]
pub trait AyaSource: Send {
    fn start(
        &mut self,
        sink: std::sync::mpsc::SyncSender<edr_behavior::BehaviorEvent>,
    ) -> Result<()>;
}
#[cfg(target_os = "linux")]
pub struct AyaAttachment {
    pub events: Receiver<edr_behavior::BehaviorEvent>,
    _source: Box<dyn AyaSource>,
}
#[cfg(target_os = "linux")]
pub fn attach_aya(source: Option<Box<dyn AyaSource>>) -> Result<Option<AyaAttachment>> {
    let Some(mut source) = source else {
        return Ok(None);
    };
    let (sink, events) = sync_channel(256);
    source.start(sink)?;
    Ok(Some(AyaAttachment {
        events,
        _source: source,
    }))
}
pub struct Changes {
    _watch: notify::RecommendedWatcher,
    pub receiver: Receiver<notify::Result<notify::Event>>,
    pub dropped: Arc<AtomicU64>,
}
impl Changes {
    pub fn start(dir: &Path) -> Result<Self> {
        let (tx, receiver) = sync_channel(256);
        let dropped = Arc::new(AtomicU64::new(0));
        let d = dropped.clone();
        let mut w = notify::recommended_watcher(move |e: notify::Result<notify::Event>| {
            if e.as_ref().is_ok_and(|v| {
                !v.need_rescan() && !matches!(v.kind, EventKind::Create(_) | EventKind::Modify(_))
            }) {
                return;
            }
            if tx.try_send(e).is_err() {
                d.fetch_add(1, Ordering::Relaxed);
            }
        })?;
        w.watch(dir, RecursiveMode::NonRecursive)?;
        Ok(Self {
            _watch: w,
            receiver,
            dropped,
        })
    }
}
/// Snapshot identity excludes mutable metadata. Start time has OS-dependent resolution.
pub type ProcessSnapshot = std::collections::BTreeMap<(u32, u64), (Option<u32>, String)>;
pub fn processes(sys: &mut sysinfo::System) -> ProcessSnapshot {
    sys.refresh_processes_specifics(
        sysinfo::ProcessesToUpdate::All,
        true,
        sysinfo::ProcessRefreshKind::nothing(),
    );
    sys.processes()
        .iter()
        .map(|(pid, p)| {
            (
                (pid.as_u32(), p.start_time()),
                (
                    p.parent().map(|pid| pid.as_u32()),
                    p.name().to_string_lossy().into_owned(),
                ),
            )
        })
        .collect()
}
pub use sysinfo::System;
fn pkg(src: &Path, eco: &str, n: &str, v: &str, scheme: &str) -> InstalledPackage {
    InstalledPackage {
        target_os: std::env::consts::OS.into(),
        ecosystem: Some(eco.into()),
        package_name: n.into(),
        vendor: None,
        product: None,
        version: v.into(),
        version_scheme: scheme.into(),
        source_path: src.into(),
    }
}
fn read(p: &Path) -> Result<String> {
    use std::io::Read;
    ensure!(
        fs::symlink_metadata(p)?.is_file(),
        "not a regular inventory file"
    );
    let mut data = String::new();
    fs::File::open(p)?
        .take(16_777_217)
        .read_to_string(&mut data)?;
    ensure!(data.len() <= 16_777_216, "inventory file too large");
    Ok(data)
}
pub fn inventory(dir: &Path) -> Result<Vec<InstalledPackage>> {
    ensure!(dir.is_dir(), "expected inventory directory");
    let mut out = vec![];
    let p = dir.join("Cargo.lock");
    if p.try_exists()? {
        let d: toml::Value = toml::from_str(&read(&p)?)?;
        for item in d
            .get("package")
            .and_then(|v| v.as_array())
            .ok_or_else(|| anyhow::anyhow!("missing Cargo package array"))?
        {
            let get = |k: &str| {
                item.get(k)
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow::anyhow!("missing {k}"))
            };
            out.push(pkg(&p, "Cargo", get("name")?, get("version")?, "SEMVER"));
        }
    }
    let p = dir.join("package-lock.json");
    if p.try_exists()? {
        let d: serde_json::Value = serde_json::from_str(&read(&p)?)?;
        for (k, v) in d["packages"]
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("npm packages index missing; need lock v2/v3"))?
        {
            if let Some((_, name)) = k.rsplit_once("node_modules/") {
                if let Some(ver) = v["version"].as_str() {
                    out.push(pkg(
                        &p,
                        "npm",
                        v["name"].as_str().unwrap_or(name),
                        ver,
                        "SEMVER",
                    ));
                } else {
                    anyhow::bail!("npm entry without version: {k}")
                }
            }
        }
    }
    Ok(out)
}
#[cfg(windows)]
mod windows_inventory {
    use super::*;
    use anyhow::Context;
    use std::io::ErrorKind;
    use winreg::{RegKey, RegValue, enums::*};

    // No expansion of environment references or access to uninstall commands.
    fn text(result: std::io::Result<RegValue>) -> Result<Option<String>> {
        let raw = match result {
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            other => other.context("unable to read uninstall display metadata")?,
        };
        if !matches!(raw.vtype, REG_SZ | REG_EXPAND_SZ) {
            return Ok(None);
        }
        ensure!(
            raw.bytes.len().is_multiple_of(2),
            "invalid registry UTF-16 byte length"
        );
        let words: Vec<_> = raw
            .bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u16::from_le_bytes(*p))
            .collect();
        let decoded = String::from_utf16(&words).context("invalid registry UTF-16")?;
        let trimmed = decoded.trim_end_matches(char::from(0)).trim();
        ensure!(
            !trimmed.contains(char::from(0)),
            "embedded NUL in registry display metadata"
        );
        Ok((!trimmed.is_empty()).then(|| trimmed.to_owned()))
    }
    pub fn collect() -> Result<Vec<InstalledPackage>> {
        let mut out = vec![];
        let path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
        for (label, hive) in [("HKLM", HKEY_LOCAL_MACHINE), ("HKCU", HKEY_CURRENT_USER)] {
            for (bits, view) in [(32, KEY_WOW64_32KEY), (64, KEY_WOW64_64KEY)] {
                let access = KEY_READ | view;
                let root = match RegKey::predef(hive).open_subkey_with_flags(path, access) {
                    Ok(k) => k,
                    Err(e) if e.kind() == ErrorKind::NotFound => continue,
                    Err(e) => {
                        return Err(e).with_context(|| {
                            format!("cannot inspect {label}[{bits}] uninstall registry")
                        });
                    }
                };
                for sub in root.enum_keys() {
                    let sub = sub.context("unable to enumerate uninstall keys")?;
                    let entry = root
                        .open_subkey_with_flags(&sub, access)
                        .context("unable to open uninstall entry; inventory incomplete")?;
                    let Some(name) = text(entry.get_raw_value("DisplayName"))? else {
                        continue;
                    };
                    let ver = text(entry.get_raw_value("DisplayVersion"))?.unwrap_or_default();
                    let source = format!(r"{label}[{bits}]\{path}\{sub}");
                    out.push(pkg(
                        Path::new(&source),
                        "Windows",
                        &name,
                        &ver,
                        "UNSUPPORTED",
                    ));
                }
            }
        }
        Ok(out)
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn missing_and_denied_are_distinct() {
            assert_eq!(text(Err(ErrorKind::NotFound.into())).unwrap(), None);
            assert!(text(Err(ErrorKind::PermissionDenied.into())).is_err());
            assert_eq!(
                text(Ok(RegValue {
                    vtype: REG_DWORD,
                    bytes: vec![1, 0, 0, 0]
                }))
                .unwrap(),
                None
            );
            assert!(
                text(Ok(RegValue {
                    vtype: REG_SZ,
                    bytes: vec![1]
                }))
                .is_err()
            );
        }
        #[test]
        fn literal_not_expanded() {
            let raw = RegValue {
                vtype: REG_EXPAND_SZ,
                bytes: " %USERNAME% \0"
                    .encode_utf16()
                    .flat_map(u16::to_le_bytes)
                    .collect(),
            };
            assert_eq!(text(Ok(raw)).unwrap().as_deref(), Some("%USERNAME%"));
        }
    }
}
#[cfg(windows)]
pub use windows_inventory::collect as host_inventory;
#[cfg(target_os = "linux")]
pub fn host_inventory() -> Result<Vec<InstalledPackage>> {
    let p = PathBuf::from("/var/lib/dpkg/status");
    debian::parse(&p, &read(&p)?)
}
#[cfg(any(target_os = "linux", test))]
mod debian;
#[cfg(target_os = "macos")]
pub fn host_inventory() -> Result<Vec<InstalledPackage>> {
    mac_inventory_at(Path::new("/Applications"))
}
#[cfg(target_os = "macos")]
fn mac_inventory_at(root: &Path) -> Result<Vec<InstalledPackage>> {
    let mut out = vec![];
    for e in fs::read_dir(root)? {
        let entry = e?.path();
        // /Applications may also contain ordinary files (e.g. .localized).
        match fs::metadata(&entry) {
            Ok(m) if m.is_dir() => (),
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e.into()),
        }
        let p: PathBuf = entry.join("Contents/Info.plist");
        if !p.try_exists()? {
            continue;
        }
        let r = std::process::Command::new("/usr/bin/plutil")
            .args(["-convert", "json", "-o", "-"])
            .arg(&p)
            .output()?;
        ensure!(
            r.status.success(),
            "plist conversion failed: {}",
            p.display()
        );
        let d: serde_json::Value = serde_json::from_slice(&r.stdout)?;
        if let Some(row) = mac_package(&p, &d) {
            out.push(row);
        }
    }
    Ok(out)
}
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn host_inventory() -> Result<Vec<InstalledPackage>> {
    anyhow::bail!("unsupported platform")
}

#[cfg(any(target_os = "macos", test))]
fn mac_package(p: &Path, d: &serde_json::Value) -> Option<InstalledPackage> {
    let n = d["CFBundleIdentifier"].as_str()?.trim();
    if n.is_empty() {
        return None;
    }
    let v = d["CFBundleShortVersionString"].as_str().unwrap_or("");
    Some(pkg(p, "macOS", n, v, "UNSUPPORTED"))
}

#[cfg(test)]
mod mac_inventory_tests {
    use super::*;
    #[cfg(target_os = "macos")]
    #[test]
    fn native_bundle_version_and_denied_read() {
        use std::os::unix::fs::PermissionsExt;
        let tmp = std::process::Command::new("mktemp")
            .args(["-d", "-t", "svalinn-inventory"])
            .output()
            .unwrap();
        assert!(tmp.status.success());
        let root = PathBuf::from(std::str::from_utf8(&tmp.stdout).unwrap().trim());
        let contents = root.join("Fixture.app/Contents");
        fs::create_dir_all(&contents).unwrap();
        let p = contents.join("Info.plist");
        fs::write(&p, br#"<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleIdentifier</key><string>org.svalinn.test</string><key>CFBundleShortVersionString</key><string>7.3</string></dict></plist>"#).unwrap();
        let rows = mac_inventory_at(&root).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].version, "7.3");
        assert_eq!(rows[0].package_name, "org.svalinn.test");
        let perms = fs::metadata(&p).unwrap().permissions();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
        let denied = fs::File::open(&p).unwrap_err().kind();
        let result = mac_inventory_at(&root);
        fs::set_permissions(&p, perms).unwrap();
        fs::remove_dir_all(&root).unwrap();
        assert_eq!(denied, std::io::ErrorKind::PermissionDenied);
        assert!(
            result.is_err(),
            "incomplete inventory must not look complete"
        );
    }

    #[test]
    fn identified_bundle_survives_unknown_version() {
        for d in [
            serde_json::json!({"CFBundleIdentifier":"org.example.demo"}),
            serde_json::json!({"CFBundleIdentifier":"org.example.demo","CFBundleShortVersionString":7}),
        ] {
            let row = mac_package(Path::new("Info.plist"), &d)
                .expect("identified bundle must not disappear");
            assert_eq!(row.version, "");
            assert_eq!(row.version_scheme, "UNSUPPORTED");
        }
    }
    #[test]
    fn preserve_raw_version_and_require_identity() {
        let p = Path::new("Example.app/Contents/Info.plist");
        let d = serde_json::json!({"CFBundleIdentifier":"org.example.demo","CFBundleShortVersionString":"2.0 beta"});
        let row = mac_package(p, &d).unwrap();
        assert_eq!(row.package_name, "org.example.demo");
        assert_eq!(row.version, "2.0 beta");
        assert_eq!(row.source_path, p);
        for v in [
            serde_json::json!({}),
            serde_json::json!({"CFBundleIdentifier":"  ","CFBundleShortVersionString":"2"}),
        ] {
            assert!(mac_package(p, &v).is_none());
        }
    }
}
