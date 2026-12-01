//! Offline integration probe. Pass trusted validator and scanner worker executable paths.
use anyhow::{Result, ensure};
use ed25519_dalek::{Signer, SigningKey};
use edr_core::Category;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{fs, path::PathBuf};
fn main() -> Result<()> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(PathBuf::from).collect();
    ensure!(
        args.len() == 2,
        "expected validator and scanner worker paths"
    );
    let feed = tempfile::tempdir()?;
    let store = tempfile::tempdir()?;
    let scratch = tempfile::tempdir()?;
    let f = feed.path();
    let sample = scratch.path().join("sample.txt");
    let marker = b"benign Svalinn fixture";
    fs::write(&sample, marker)?;
    let db = scratch.path().join("fixture.sqlite");
    let c = rusqlite::Connection::open(&db)?;
    c.execute_batch(include_str!("../../../schema/threat_intel.sql"))?;
    c.execute_batch("INSERT INTO db_meta VALUES('sequence','1'),('schema_version','1'),('built_at','2020-01-01T00:00:00Z'); INSERT INTO yara_rules_meta VALUES('default','smoke','low',NULL,NULL,1,'fixture','1','now','test');")?;
    c.execute(
        "INSERT INTO iocs VALUES ('sha256',?,100,NULL,'fixture','1','now','test')",
        [format!("{:x}", Sha256::digest(marker))],
    )?;
    drop(c);
    let rule = br#"rule smoke { strings: $s = "benign Svalinn fixture" condition: $s }"#;
    let mut tar = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_ustar();
    h.set_mode(0o600);
    h.set_size(rule.len() as u64);
    h.set_cksum();
    tar.append_data(&mut h, "smoke.yar", &rule[..])?;
    let artifact = |name: &str, bytes: &[u8]| -> Result<_> {
        let compressed = zstd::encode_all(bytes, 1)?;
        fs::write(f.join(name), &compressed)?;
        Ok(
            json!({"name":name,"bytes":compressed.len(),"sha256":format!("{:x}",Sha256::digest(&compressed))}),
        )
    };
    let raw = serde_json::to_vec(
        &json!({"manifest_version":1,"schema_version":1,"sequence":1,"built_at":"2020-01-01T00:00:00Z","expires_at":"2099-01-01T00:00:00Z","yara_x_version":"1.25.0","artifacts":{"database":artifact("threat_intel.sqlite.zst",&fs::read(db)?)?,"rules":artifact("yara_rules.tar.zst",&tar.into_inner()?)?}}),
    )?;
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).expect("OS RNG");
    let key = SigningKey::from_bytes(&seed);
    fs::write(f.join("manifest.json"), &raw)?;
    fs::write(f.join("manifest.json.sig"), key.sign(&raw).to_bytes())?;
    let installed = edr_updater::install(
        store.path(),
        &edr_updater::Feed::directory(f)?,
        &key.verifying_key(),
        &args[0],
    )?;
    let scan = || {
        edr_scanner::scan_file(
            store.path(),
            &sample,
            &args[1],
            edr_scanner::DEFAULT_TIMEOUT,
        )
    };
    let positive = scan()?;
    ensure!(
        positive.len() == 2
            && positive[0].category == Category::IocHit
            && positive[1].category == Category::YaraMatch,
        "dual alert missing"
    );
    fs::write(&sample, b"ordinary control")?;
    ensure!(scan()?.is_empty(), "false positive");
    println!(
        "PASS sequence={} signed_install=ok positive=IocHit,YaraMatch clean_control=0",
        installed.sequence
    );
    Ok(())
}
