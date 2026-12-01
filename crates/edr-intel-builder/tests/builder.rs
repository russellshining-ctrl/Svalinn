use anyhow::Result;
use edr_intel_builder::{build, keygen};
use std::{
    fs,
    path::{Path, PathBuf},
};
fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/offline-v1")
}
fn pack(f: &Path, out: &Path, key: &Path, n: u64) -> Result<()> {
    build(
        f,
        out,
        key,
        n,
        "2020-01-01T00:00:00Z",
        "2099-01-01T00:00:00Z",
    )
}
#[test]
fn bundle_has_only_four_public_files_and_signature() -> Result<()> {
    let t = tempfile::tempdir()?;
    let keys = t.path().join("keys");
    keygen(&keys)?;
    let old = fs::read(keys.join("fixture.pub"))?;
    assert!(keygen(&keys).is_err());
    assert_eq!(fs::read(keys.join("fixture.pub"))?, old);
    let seed = keys.join("fixture.seed");
    let out = t.path().join("feed");
    pack(&fixture(), &out, &seed, 99)?;
    let mut files: Vec<_> = fs::read_dir(&out)?
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    files.sort();
    assert_eq!(
        files,
        [
            "manifest.json",
            "manifest.json.sig",
            "threat_intel.sqlite.zst",
            "yara_rules.tar.zst"
        ]
    );
    let raw = fs::read(out.join("manifest.json"))?;
    let key = ed25519_dalek::VerifyingKey::from_bytes(&old.try_into().unwrap())?;
    key.verify_strict(
        &raw,
        &ed25519_dalek::Signature::from_slice(&fs::read(out.join("manifest.json.sig"))?)?,
    )?;
    let m = edr_core::Manifest::parse_contract(&raw)?;
    assert_eq!(m.sequence, 99);
    assert!(pack(&fixture(), &out, &seed, 100).is_err());
    assert_eq!(fs::read(out.join("manifest.json"))?, raw);
    Ok(())
}
#[test]
fn failed_build_does_not_publish() -> Result<()> {
    let t = tempfile::tempdir()?;
    let keys = t.path().join("keys");
    keygen(&keys)?;
    let seed = keys.join("fixture.seed");
    let out = t.path().join("feed");
    assert!(pack(&fixture(), &out, &seed, 0).is_err());
    assert!(!out.exists());
    let f = t.path().join("fixture");
    fs::create_dir(&f)?;
    for e in fs::read_dir(fixture())? {
        let e = e?;
        fs::copy(e.path(), f.join(e.file_name()))?;
    }
    for (name, bad) in [
        ("fixture.yar", "broken rule"),
        (
            "kev.json",
            r#"{"vulnerabilities":[{"cveID":"CVE-2099-1111","dueDate":"2099-01-01"}]}"#,
        ),
        ("osv.json", "not json"),
        ("provenance.json", "{}"),
    ] {
        let p = f.join(name);
        let old = fs::read(&p)?;
        fs::write(&p, bad)?;
        assert!(pack(&f, &out, &seed, 2).is_err(), "{name}");
        assert!(!out.exists());
        fs::write(p, old)?;
    }
    Ok(())
}
#[test]
fn offline_cli_rejects_online_and_unknown_options() -> Result<()> {
    let cli = env!("CARGO_BIN_EXE_edr-intel-builder");
    for args in [
        vec!["build", "--online"],
        vec!["keygen", "--out-dir", "never-created", "--extra", "1"],
    ] {
        assert!(
            !std::process::Command::new(cli)
                .args(args)
                .output()?
                .status
                .success()
        );
    }
    Ok(())
}
