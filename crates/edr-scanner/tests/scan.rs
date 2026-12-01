use anyhow::Result;
use chrono::Utc;
use edr_core::{Category, Severity};
use edr_scanner::{DEFAULT_TIMEOUT, MAX_FILE_BYTES, lookup_domain, scan_file};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
struct Lab {
    root: tempfile::TempDir,
    dir: PathBuf,
    file: PathBuf,
    db: rusqlite::Connection,
}
impl Lab {
    fn new() -> Result<Self> {
        let root = tempfile::tempdir()?;
        let dir = root.path().join("versions/1");
        fs::create_dir_all(&dir)?;
        fs::write(
            root.path().join("state.json"),
            br#"{"active":1,"last_sequence":1}"#,
        )?;
        let art = |name: &str| json!({"name":name,"bytes":1,"sha256":"0".repeat(64)});
        fs::write(
            dir.join("manifest.json"),
            serde_json::to_vec(
                &json!({"manifest_version":1,"schema_version":1,"built_at":"2020-01-01T00:00:00Z","expires_at":"2099-01-01T00:00:00Z","sequence":1,"yara_x_version":"1.25.0","artifacts":{"database":art("threat_intel.sqlite.zst"),"rules":art("yara_rules.tar.zst")}}),
            )?,
        )?;
        let file = root.path().join("normal.dat");
        fs::write(&file, b"harmless SVALINN-MARKER")?;
        fs::write(
            dir.join("source-demo.yar"),
            r#"rule demo { strings: $m = "SVALINN-MARKER" condition: $m }"#,
        )?;
        let db = rusqlite::Connection::open(dir.join("threat_intel.sqlite"))?;
        db.execute_batch(include_str!("../../../schema/threat_intel.sql"))?;
        db.execute_batch("INSERT INTO db_meta VALUES ('sequence','1'); INSERT INTO yara_rules_meta VALUES ('default','demo','high','test','T-fixture',1,'fixture','1','now','test'); INSERT INTO yara_rules_meta VALUES ('other','demo','low',NULL,NULL,0,'fixture','2','now','test');")?;
        let hash = format!("{:x}", Sha256::digest(fs::read(&file)?));
        db.execute(
            "INSERT INTO iocs VALUES ('sha256',?,99,NULL,'fixture','1','now','test')",
            [hash],
        )?;
        Ok(Self {
            root,
            dir,
            file,
            db,
        })
    }
    fn run(&self) -> Result<Vec<edr_core::Alert>> {
        scan_file(
            self.root.path(),
            &self.file,
            Path::new(env!("CARGO_BIN_EXE_svalinn-scan-worker")),
            DEFAULT_TIMEOUT,
        )
    }
}
#[test]
fn cache_requires_matching_local_version_and_digest() -> Result<()> {
    let l = Lab::new()?;
    let source = l.dir.join("source-demo.yar");
    let text = fs::read_to_string(&source)?;
    let bytes = yara_x::compile(text.as_str())?.serialize()?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let meta = l.dir.join("rules.cache.meta");
    fs::write(l.dir.join("rules.cache"), &bytes)?;
    fs::write(&meta, format!("{} {digest}", yara_x::VERSION))?;
    fs::remove_file(&source)?;
    assert_eq!(l.run()?.len(), 2); // cache hit, no sources available
    fs::write(&meta, format!("0.0.0 {digest}"))?;
    assert!(l.run().is_err());
    fs::write(&source, &text)?;
    assert_eq!(l.run()?.len(), 2); // incompatible cache, recompile
    fs::write(&meta, format!("{} {digest}", yara_x::VERSION))?;
    fs::write(l.dir.join("rules.cache"), b"corrupted")?;
    assert_eq!(l.run()?.len(), 2); // damaged cache, recompile
    Ok(())
}
#[test]
fn dual_detection_and_clean_control() -> Result<()> {
    let l = Lab::new()?;
    let a = l.run()?;
    assert_eq!(a.len(), 2);
    assert_eq!(a[0].category, Category::IocHit);
    assert_eq!(a[1].category, Category::YaraMatch);
    assert_eq!(a[1].severity, Severity::High);
    assert_eq!(a[1].details_json["namespace"], "default");
    assert_eq!(a[1].details_json["sequence"], 1);
    assert_ne!(a[0].alert_id, a[1].alert_id);
    fs::write(&l.file, b"ordinary file")?;
    assert!(l.run()?.is_empty());
    Ok(())
}
#[test]
fn expiration_and_disabled_metadata() -> Result<()> {
    let l = Lab::new()?;
    l.db.execute("UPDATE iocs SET expires_at=?", [Utc::now().to_rfc3339()])?;
    l.db.execute_batch("UPDATE yara_rules_meta SET enabled=0")?;
    assert!(l.run()?.is_empty());
    l.db.execute_batch("UPDATE iocs SET expires_at='nonsense'")?;
    assert!(format!("{:#}", l.run().unwrap_err()).contains("IOC: invalid expiry"));
    Ok(())
}
#[test]
fn fail_closed_on_metadata_rule_or_state_errors() -> Result<()> {
    let l = Lab::new()?;
    l.db.execute_batch("DELETE FROM yara_rules_meta WHERE namespace='default'")?;
    assert!(format!("{:#}", l.run().unwrap_err()).contains("METADATA: default:demo"));
    fs::write(l.dir.join("source-demo.yar"), b"not a rule")?;
    assert!(format!("{:#}", l.run().unwrap_err()).contains("RULES"));
    fs::write(
        l.root.path().join("state.json"),
        br#"{"active":2,"last_sequence":1}"#,
    )?;
    assert!(format!("{:#}", l.run().unwrap_err()).contains("STORE"));
    Ok(())
}
#[test]
fn oversized_and_deadline_are_not_clean() -> Result<()> {
    let l = Lab::new()?;
    fs::File::create(&l.file)?.set_len(MAX_FILE_BYTES + 1)?;
    assert!(format!("{:#}", l.run().unwrap_err()).contains("LIMIT"));
    let e = scan_file(
        l.root.path(),
        &l.file,
        Path::new(env!("CARGO_BIN_EXE_svalinn-scan-worker")),
        Duration::from_nanos(1),
    )
    .unwrap_err();
    assert!(format!("{e:#}").contains("TIMEOUT"));
    Ok(())
}
#[test]
fn domain_lookup_is_exact_and_expiry_aware() -> Result<()> {
    let l = Lab::new()?;
    l.db.execute_batch(
        "INSERT INTO iocs VALUES ('domain','fixture.invalid',80,NULL,'fixture','1','now','test')",
    )?;
    let get = |s: &str| lookup_domain(l.root.path(), s);
    assert_eq!(get("Fixture.Invalid.")?.as_deref(), Some("fixture"));
    assert_eq!(get("sub.fixture.invalid")?, None);
    l.db.execute_batch(
        "UPDATE iocs SET expires_at='2020-01-01T00:00:00Z' WHERE ioc_type='domain'",
    )?;
    assert_eq!(get("fixture.invalid")?, None);
    Ok(())
}
#[path = "cases/vulnerability.rs"]
mod vuln_cases;
