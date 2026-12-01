use anyhow::Result;
use ed25519_dalek::{Signer, SigningKey};
use edr_updater::{Feed, install, snapshot};
use rusqlite::Connection;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
};
use tempfile::TempDir;

fn worker() -> &'static Path {
    Path::new(env!("CARGO_BIN_EXE_svalinn-validate"))
}
struct Lab {
    feed: TempDir,
    root: TempDir,
    key: SigningKey,
}
impl Lab {
    fn new() -> Result<Self> {
        let mut seed = [0u8; 32];
        getrandom::fill(&mut seed).expect("OS random");
        Ok(Self {
            feed: tempfile::tempdir()?,
            root: tempfile::tempdir()?,
            key: SigningKey::from_bytes(&seed),
        })
    }
    fn package(&self, seq: u64, db_seq: u64, entries: &[(&str, &[u8])]) -> Result<Value> {
        let f = self.feed.path();
        let scratch = tempfile::tempdir()?;
        let db = scratch.path().join("intel.db");
        let c = Connection::open(&db)?;
        c.execute_batch(include_str!("../../../schema/threat_intel.sql"))?;
        c.execute("INSERT INTO db_meta VALUES('schema_version','1'),('sequence',?1),('built_at','2020-01-01T00:00:00Z')",[db_seq.to_string()])?;
        drop(c);
        let mut t = tar::Builder::new(Vec::new());
        for (name, bytes) in entries {
            let mut h = tar::Header::new_ustar();
            h.set_mode(0o600);
            h.set_size(bytes.len() as u64);
            h.set_cksum();
            t.append_data(&mut h, *name, *bytes)?;
        }
        let tar = t.into_inner()?;
        let write = |name: &str, bytes: &[u8]| -> Result<Value> {
            let z = zstd::encode_all(bytes, 1)?;
            fs::write(f.join(name), &z)?;
            Ok(json!({"name":name,"bytes":z.len(),"sha256":format!("{:x}",Sha256::digest(&z))}))
        };
        let db = write("threat_intel.sqlite.zst", &fs::read(db)?)?;
        let rules = write("yara_rules.tar.zst", &tar)?;
        Ok(
            json!({"manifest_version":1,"schema_version":1,"sequence":seq,"built_at":"2020-01-01T00:00:00Z","expires_at":"2099-01-01T00:00:00Z","yara_x_version":"1.25.0","artifacts":{"database":db,"rules":rules}}),
        )
    }
    fn good(&self, n: u64) -> Result<Value> {
        self.package(n, n, &[("ok.yar", b"rule harmless { condition: true }")])
    }
    fn sign(&self, m: &Value) -> Result<()> {
        let raw = serde_json::to_vec(m)?;
        fs::write(
            self.feed.path().join("manifest.json.sig"),
            self.key.sign(&raw).to_bytes(),
        )?;
        fs::write(self.feed.path().join("manifest.json"), raw)?;
        Ok(())
    }
    fn update(&self) -> Result<PathBuf> {
        Ok(install(
            self.root.path(),
            &Feed::directory(self.feed.path())?,
            &self.key.verifying_key(),
            worker(),
        )?
        .directory)
    }
    fn reject(&self, expected: &str, seq: u64) -> Result<()> {
        let before = fs::read(self.root.path().join("state.json"))?;
        let e = self.update().unwrap_err();
        assert!(format!("{e:#}").contains(expected), "{e:#}");
        assert_eq!(before, fs::read(self.root.path().join("state.json"))?);
        assert_eq!(snapshot(self.root.path())?.unwrap().sequence, seq);
        Ok(())
    }
}
#[test]
fn authenticated_snapshot_and_rollback() -> Result<()> {
    let l = Lab::new()?;
    l.sign(&l.good(1)?)?;
    let old = l.update()?;
    let cache = fs::read(old.join("rules.cache"))?;
    assert!(!cache.is_empty());
    let mut m = l.good(2)?;
    let opaque = b"not compiled rules";
    fs::write(l.feed.path().join("yara_compiled"), opaque)?;
    m["yara_x_version"] = json!("0.0.1");
    m["artifacts"]["compiled"] = json!({"name":"yara_compiled","bytes":opaque.len(),"sha256":format!("{:x}",Sha256::digest(opaque))});
    l.sign(&m)?;
    let new = l.update()?;
    assert_ne!(new, old);
    assert_eq!(cache, fs::read(old.join("rules.cache"))?);
    assert!(!new.join("yara_compiled").exists());
    l.sign(&l.good(1)?)?;
    l.reject("ROLLBACK", 2)
}
#[test]
fn signed_and_unsigned_negative_cases_preserve_old_state() -> Result<()> {
    let l = Lab::new()?;
    l.sign(&l.good(1)?)?;
    l.update()?;
    let m = l.good(2)?;
    l.sign(&m)?;
    fs::write(l.feed.path().join("manifest.json.sig"), [0; 64])?;
    l.reject("SIGNATURE", 1)?;
    for (key, val, expect) in [
        ("schema_version", json!(9), "FORMAT"),
        ("expires_at", json!("2021-01-01T00:00:00Z"), "EXPIRED"),
        ("built_at", json!("2090-01-01T00:00:00Z"), "EXPIRED"),
    ] {
        let mut x = m.clone();
        x[key] = val;
        l.sign(&x)?;
        l.reject(expect, 1)?;
    }
    let mut x = m.clone();
    x["artifacts"]["rules"]["sha256"] = json!("0".repeat(64));
    l.sign(&x)?;
    l.reject("INTEGRITY", 1)?;
    let mut x = m;
    x["artifacts"]["rules"]["bytes"] = json!(1);
    l.sign(&x)?;
    l.reject("LIMIT", 1)?;
    l.sign(&l.package(2, 8, &[("ok.yar", b"rule harmless { condition:true }")])?)?;
    l.reject("validator rejected", 1)
}
#[test]
fn invalid_rules_unsafe_archive_and_limits() -> Result<()> {
    let l = Lab::new()?;
    l.sign(&l.good(1)?)?;
    l.update()?;
    for entries in [
        vec![("bad.yar", &b"not valid yara"[..])],
        vec![("sub/ok.yar", &b"rule ok { condition:true }"[..])],
        vec![("con.yar", b"x")],
        vec![("AA.yar", b"x"), ("aa.yar", b"x")],
        vec![("inc.yar", b"include \"local.yar\"")],
    ] {
        l.sign(&l.package(2, 2, &entries)?)?;
        l.reject("validator rejected", 1)?;
    }
    let large = vec![b' '; 1048577];
    l.sign(&l.package(2, 2, &[("big.yar", &large)])?)?;
    l.reject("validator rejected", 1)
}
#[test]
fn state_loss_or_orphan_never_activates_itself() -> Result<()> {
    let l = Lab::new()?;
    l.sign(&l.good(1)?)?;
    l.update()?;
    let bad = l.root.path().join("versions/2");
    fs::create_dir(&bad)?;
    fs::write(bad.join("orphan"), "not trusted")?;
    assert_eq!(snapshot(l.root.path())?.unwrap().sequence, 1);
    l.sign(&l.good(2)?)?;
    let new = l.update()?;
    assert!(!new.join("orphan").exists());
    fs::remove_file(l.root.path().join("state.json"))?;
    l.sign(&l.good(3)?)?;
    assert!(format!("{:#}", l.update().unwrap_err()).contains("missing state"));
    assert!(!l.root.path().join("state.json").exists());
    Ok(())
}
#[test]
fn concurrent_writers_only_one_commits() -> Result<()> {
    let l = Lab::new()?;
    l.sign(&l.good(1)?)?;
    let barrier = std::sync::Barrier::new(2);
    let (a, b) = std::thread::scope(|s| {
        let run = || {
            barrier.wait();
            l.update()
        };
        let h = s.spawn(run);
        let a = run();
        (a, h.join().unwrap())
    });
    assert_ne!(a.is_ok(), b.is_ok());
    assert_eq!(snapshot(l.root.path())?.unwrap().sequence, 1);
    Ok(())
}
#[test]
fn https_configuration_is_closed_by_default() {
    for bad in [
        "http://example.invalid/",
        "https://user@example.invalid/",
        "https://example.invalid/?q=1",
        "https://example.invalid/feed",
    ] {
        assert!(Feed::https(bad).is_err());
    }
    assert!(Feed::https("https://example.invalid/feed/").is_ok());
}
