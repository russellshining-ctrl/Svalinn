//! Run with absolute paths to the real builder CLI, validator and scan worker.
use anyhow::{Result, ensure};
use edr_core::{Category, InstalledPackage};
use edr_scanner::vulnerability::{Verdict, assess};
use edr_updater::{Feed, install};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};
fn main() -> Result<()> {
    let args: Vec<PathBuf> = std::env::args_os().skip(1).map(Into::into).collect();
    ensure!(
        (3..=4).contains(&args.len()),
        "expected builder, validator, scanner worker"
    );
    let t = tempfile::tempdir()?;
    let keys = t.path().join("keys");
    let out = t.path().join("feed");
    let store = t.path().join("store");
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/offline-v1");
    ensure!(
        Command::new(&args[0])
            .arg("keygen")
            .arg("--out-dir")
            .arg(&keys)
            .status()?
            .success(),
        "keygen failed"
    );
    ensure!(
        Command::new(&args[0])
            .arg("build")
            .arg("--fixture-dir")
            .arg(fixtures)
            .arg("--out-dir")
            .arg(&out)
            .arg("--key-file")
            .arg(keys.join("fixture.seed"))
            .args([
                "--sequence",
                "42",
                "--built-at",
                "2020-01-01T00:00:00Z",
                "--expires-at",
                "2099-01-01T00:00:00Z"
            ])
            .status()?
            .success(),
        "build failed"
    );
    let public: [u8; 32] = fs::read(keys.join("fixture.pub"))?
        .try_into()
        .map_err(|_| anyhow::anyhow!("public key length"))?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&public)?;
    let feed = Feed::directory(&out)?;
    ensure!(
        install(&store, &feed, &key, &args[1])?.sequence == 42,
        "sequence"
    );
    let sample = t.path().join("sample.txt");
    fs::write(&sample, b"SVALINN-OFFLINE-DEMO-14A")?;
    let scan = || edr_scanner::scan_file(&store, &sample, &args[2], edr_scanner::DEFAULT_TIMEOUT);
    let hits = scan()?;
    ensure!(
        hits.len() == 2
            && hits[0].category == Category::IocHit
            && hits[1].category == Category::YaraMatch,
        "dual hit"
    );
    fs::write(&sample, b"clean fixture")?;
    ensure!(scan()?.is_empty(), "false positive");
    ensure!(
        edr_scanner::lookup_domain(&store, "Svalinn-Demo.Invalid")?.as_deref()
            == Some("mock:ThreatFox"),
        "domain provenance"
    );
    let mut p = InstalledPackage {
        target_os: "windows".into(),
        ecosystem: Some("Cargo".into()),
        package_name: "demo-widget".into(),
        version: "1.9.0".into(),
        version_scheme: "SEMVER".into(),
        vendor: None,
        product: None,
        source_path: "Cargo.lock".into(),
    };
    let a = assess(&store, &p)?;
    ensure!(
        a.findings.len() == 1
            && a.findings[0].verdict == Verdict::Affected
            && a.findings[0].is_kev
            && a.findings[0].cvss_v3.is_none(),
        "OSV/KEV join"
    );
    p.version = "2.0.0".into();
    ensure!(
        assess(&store, &p)?.findings[0].verdict == Verdict::OutsideAffectedSet,
        "fixed boundary"
    );
    p.ecosystem = None;
    p.vendor = Some("demo".into());
    p.product = Some("widget".into());
    p.version = "1.0".into();
    let a = assess(&store, &p)?;
    ensure!(
        a.findings.len() == 1
            && a.findings[0].verdict == Verdict::Affected
            && a.findings[0].cvss_v3 == Some(7.5)
            && a.findings[0].cvss_v4.is_none()
            && a.findings[0].is_kev,
        "NVD/KEV"
    );
    if let Some(destination) = args.get(3) {
        fs::create_dir(destination)?;
        let public_feed = destination.join("feed");
        fs::create_dir(&public_feed)?;
        for name in [
            "manifest.json",
            "manifest.json.sig",
            "threat_intel.sqlite.zst",
            "yara_rules.tar.zst",
        ] {
            fs::copy(out.join(name), public_feed.join(name))?;
        }
        fs::write(destination.join("fixture.pub"), public)?;
    }
    println!(
        "PASS offline CLI keygen -> build -> install sequence 42; marker=IocHit+YaraMatch clean=0 domain=ThreatFox OSV=affected/fixed NVD=v3:7.5/v4:null KEV=linked"
    );
    Ok(())
}
