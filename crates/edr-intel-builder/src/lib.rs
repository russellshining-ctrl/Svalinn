#![forbid(unsafe_code)]
//! Signed offline fixture builder and separate unsigned online intake.
use anyhow::{Context, Result, ensure};
use ed25519_dalek::{Signer, SigningKey};
use edr_core::{ArtifactEntry, Artifacts, Manifest};
use rusqlite::{Connection, params};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};
mod feeds;
pub mod online;
fn read_small(path: &Path, limit: u64) -> Result<Vec<u8>> {
    ensure!(
        fs::symlink_metadata(path)?.is_file(),
        "expected regular input file"
    );
    let mut out = vec![];
    File::open(path)?.take(limit + 1).read_to_end(&mut out)?;
    ensure!(out.len() as u64 <= limit, "input too large");
    Ok(out)
}
fn staged(out: &Path, write: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
    let parent = out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    ensure!(!out.try_exists()?, "destination exists; refusing overwrite");
    let stage = tempfile::Builder::new()
        .prefix(".svalinn-build-")
        .tempdir_in(parent)?;
    write(stage.path())?;
    fs::rename(stage.path(), out).context("commit staging directory")?;
    Ok(())
}
/// Generate a disposable test keypair in a fresh directory under a private parent.
pub fn keygen(out: &Path) -> Result<()> {
    staged(out, |dir| {
        let mut seed = [0; 32];
        getrandom::fill(&mut seed).map_err(|_| anyhow::anyhow!("OS random unavailable"))?;
        let key = SigningKey::from_bytes(&seed);
        let mut opt = File::options();
        opt.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opt.mode(0o600);
        }
        opt.open(dir.join("fixture.seed"))?.write_all(&seed)?;
        fs::write(dir.join("fixture.pub"), key.verifying_key().as_bytes())?;
        Ok(())
    })
}
fn artifact(dir: &Path, name: &str, data: &[u8]) -> Result<ArtifactEntry> {
    let z = zstd::encode_all(data, 3)?;
    fs::write(dir.join(name), &z)?;
    Ok(ArtifactEntry {
        name: name.into(),
        bytes: z.len() as u64,
        sha256: format!("{:x}", Sha256::digest(&z)),
    })
}
pub fn build(
    fixtures: &Path,
    out: &Path,
    seed_path: &Path,
    seq: u64,
    built_at: &str,
    expires_at: &str,
) -> Result<()> {
    build_staging(
        fixtures,
        out,
        seed_path,
        seq,
        built_at,
        expires_at,
        Staging::Offline,
    )
}
/// Local staging ONLY: retain the synthetic detection baseline and add real CISA KEV metadata.
pub fn build_kev_staging(
    fixtures: &Path,
    out: &Path,
    seed_path: &Path,
    seq: u64,
    built_at: &str,
    expires_at: &str,
) -> Result<()> {
    build_staging(
        fixtures,
        out,
        seed_path,
        seq,
        built_at,
        expires_at,
        Staging::Kev,
    )
}
pub enum Staging<'a> {
    Online {
        osv: &'a str,
        nvd: &'a str,
        all: bool,
    },
    Offline,
    Kev,
    Osv(&'a str),
    Nvd(&'a str),
}
pub fn build_staging(
    fixtures: &Path,
    out: &Path,
    seed_path: &Path,
    seq: u64,
    built_at: &str,
    expires_at: &str,
    profile: Staging<'_>,
) -> Result<()> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Provenance {
        kind: String,
        license: String,
    }
    let prov: Provenance =
        serde_json::from_slice(&read_small(&fixtures.join("provenance.json"), 1024)?)?;
    ensure!(
        prov.kind == "synthetic-offline-fixture" && prov.license == "CC0-1.0",
        "fixture provenance declaration required"
    );
    let seed: [u8; 32] = read_small(seed_path, 32)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("expected 32-byte test seed"))?;
    staged(out, |dir| {
        let db = dir.join("scratch.sqlite");
        let mut c = Connection::open(&db)?;
        c.execute_batch(include_str!("../../../schema/threat_intel.sql"))?;
        let tx = c.transaction()?;
        tx.execute(
            "INSERT INTO db_meta VALUES ('schema_version','1'),('sequence',?),('built_at',?)",
            params![seq.to_string(), built_at],
        )?;
        feeds::populate(&tx, fixtures, built_at)?;
        let live = match profile {
            Staging::Offline => None,
            Staging::Online { osv, nvd, all } => Some(online::combined::add(&tx, osv, nvd, all)?),
            Staging::Nvd(id) => Some((
                "staging-fixture-plus-live-nvd",
                online::nvd_stage::add(&tx, id)?,
            )),
            Staging::Kev => Some(("staging-fixture-plus-live-kev", online::add_live_kev(&tx)?)),
            Staging::Osv(id) => Some((
                "staging-fixture-plus-live-osv",
                online::add_live_osv(&tx, id)?,
            )),
        };
        if let Some((profile, summary)) = live {
            tx.execute("INSERT INTO db_meta VALUES ('feed_profile',?)", [profile])?;
            fs::write(dir.join("FEED_SUMMARY.md"), summary)?;
        }
        let source = read_small(&fixtures.join("fixture.yar"), 1048576)?;
        let mut comp = yara_x::Compiler::new();
        comp.enable_includes(false);
        comp.add_source(std::str::from_utf8(&source)?)
            .map_err(|_| anyhow::anyhow!("invalid fixture YARA source"))?;
        let rules = comp.build();
        ensure!(rules.iter().next().is_some(), "no fixture rules");
        for rule in rules.iter() {
            tx.execute("INSERT INTO yara_rules_meta VALUES(?,?,'info',NULL,NULL,1,'mock:YARA',?,?,'CC0-1.0')",params![rule.namespace(),rule.identifier(),rule.identifier(),built_at])?;
        }
        tx.commit()?;
        drop(c);
        let db_entry = artifact(
            dir,
            "threat_intel.sqlite.zst",
            &read_small(&db, 64 * 1024 * 1024)?,
        )?;
        fs::remove_file(db)?;
        let mut t = tar::Builder::new(Vec::new());
        let mut h = tar::Header::new_ustar();
        h.set_mode(0o600);
        h.set_size(source.len() as u64);
        h.set_cksum();
        t.append_data(&mut h, "fixture.yar", source.as_slice())?;
        let rule_entry = artifact(dir, "yara_rules.tar.zst", &t.into_inner()?)?;
        let m = Manifest {
            manifest_version: 1,
            schema_version: 1,
            sequence: seq,
            built_at: built_at.into(),
            expires_at: expires_at.into(),
            yara_x_version: "1.25.0".into(),
            artifacts: Artifacts {
                database: db_entry,
                rules: rule_entry,
                compiled: None,
            },
        };
        let raw = serde_json::to_vec(&m)?;
        Manifest::parse_contract(&raw).context("invalid manifest inputs")?;
        let sig = SigningKey::from_bytes(&seed).sign(&raw);
        fs::write(dir.join("manifest.json"), raw)?;
        fs::write(dir.join("manifest.json.sig"), sig.to_bytes())?;
        Ok(())
    })
}
