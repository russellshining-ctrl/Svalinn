#![forbid(unsafe_code)]
//! Internal helper. Invoked only on already authenticated artifacts in private staging.
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, OpenFlags};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{Read, Write},
    path::Path,
};

const MAX: u64 = 512 * 1024 * 1024;
fn decode(p: &Path) -> Result<impl Read> {
    let mut d = zstd::Decoder::new(File::open(p)?)?;
    d.window_log_max(26)?;
    Ok(d)
}
fn schema(c: &Connection) -> Result<Vec<(String, String, String)>> {
    let mut q = c.prepare(
        "SELECT type,name,sql FROM sqlite_schema WHERE sql IS NOT NULL ORDER BY type,name",
    )?;
    Ok(q.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
        .collect::<rusqlite::Result<_>>()?)
}
fn database(dir: &Path, seq: u64) -> Result<u64> {
    let path = dir.join("threat_intel.sqlite");
    let mut out = File::create_new(&path)?;
    let n = std::io::copy(
        &mut decode(&dir.join("threat_intel.sqlite.zst"))?.take(MAX + 1),
        &mut out,
    )?;
    ensure!(n > 0 && n <= MAX, "LIMIT: expanded database");
    drop(out);
    let c = Connection::open_with_flags(
        &path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    c.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;")?;
    let reference = Connection::open_in_memory()?;
    reference.execute_batch(include_str!("../../../../schema/threat_intel.sql"))?;
    ensure!(
        schema(&c)? == schema(&reference)?,
        "INTEGRITY: schema objects differ"
    );
    let version: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0))?;
    ensure!(version == 1, "INTEGRITY: schema version");
    for (key, expected) in [
        ("schema_version", "1".to_string()),
        ("sequence", seq.to_string()),
    ] {
        let v: String = c.query_row("SELECT value FROM db_meta WHERE key=?1", [key], |r| {
            r.get(0)
        })?;
        ensure!(v == expected, "INTEGRITY: db_meta {key}");
    }
    let ok: String = c.query_row("PRAGMA integrity_check(1)", [], |r| r.get(0))?;
    ensure!(ok == "ok", "INTEGRITY: sqlite");
    ensure!(
        !c.prepare("PRAGMA foreign_key_check")?.exists([])?,
        "INTEGRITY: foreign keys"
    );
    Ok(n)
}
// Deliberately narrow dialect: flat, ASCII, regular USTAR entries; never extract paths from the archive.
fn rules(dir: &Path, budget: u64) -> Result<()> {
    let archive = dir.join("yara_rules.tar.zst");
    let mut r = decode(&archive)?.take(budget + 1);
    let mut names = BTreeSet::new();
    let mut paths = Vec::new();
    let mut h = [0u8; 512];
    loop {
        r.read_exact(&mut h)?;
        ensure!(r.limit() > 0, "LIMIT: tar expansion");
        if h.iter().all(|&b| b == 0) {
            r.read_exact(&mut h)?;
            ensure!(h.iter().all(|&b| b == 0), "FORMAT: tar end");
            let mut b = [0; 8192];
            loop {
                let n = r.read(&mut b)?;
                if n == 0 {
                    break;
                }
                ensure!(
                    r.limit() > 0 && b[..n].iter().all(|&x| x == 0),
                    "FORMAT/LIMIT: tar trailer"
                );
            }
            ensure!(r.limit() > 0, "LIMIT: tar");
            break;
        }
        let head = tar::Header::from_byte_slice(&h);
        ensure!(
            head.as_ustar().is_some()
                && matches!(h[156], 0 | b'0')
                && h[157..257].iter().all(|&b| b == 0)
                && h[345..500].iter().all(|&b| b == 0),
            "FORMAT: regular flat USTAR required"
        );
        let sum: u32 = h
            .iter()
            .enumerate()
            .map(|(i, &b)| {
                if (148..156).contains(&i) {
                    32
                } else {
                    u32::from(b)
                }
            })
            .sum();
        ensure!(head.cksum()? == sum, "INTEGRITY: tar checksum");
        let end = h[..100].iter().position(|&b| b == 0).unwrap_or(100);
        ensure!(h[end..100].iter().all(|&b| b == 0), "FORMAT: embedded NUL");
        let name = std::str::from_utf8(&h[..end])?.to_owned();
        let stem = name.strip_suffix(".yar").context("FORMAT: source suffix")?;
        ensure!(
            !stem.is_empty()
                && stem.len() <= 80
                && stem
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_')),
            "FORMAT: source name"
        );
        let lower = stem.to_ascii_lowercase();
        ensure!(
            !matches!(lower.as_str(), "con" | "prn" | "aux" | "nul")
                && !(lower.len() == 4
                    && (lower.starts_with("com") || lower.starts_with("lpt"))
                    && lower.as_bytes()[3].is_ascii_digit()),
            "FORMAT: reserved device"
        );
        ensure!(
            names.len() < 1024 && names.insert(lower),
            "FORMAT/LIMIT: duplicate or excessive rules"
        );
        let size = head.size()?;
        ensure!(size <= 1048576 && size < r.limit(), "LIMIT: rule size");
        let mut data = vec![0; size as usize];
        r.read_exact(&mut data)?;
        let padding = (512 - size % 512) % 512;
        r.read_exact(&mut h[..padding as usize])?;
        ensure!(
            h[..padding as usize].iter().all(|&b| b == 0),
            "FORMAT: padding"
        );
        let p = dir.join(format!("source-{name}"));
        File::create_new(&p)?.write_all(&data)?;
        paths.push(p);
    }
    ensure!(!paths.is_empty(), "RULES: empty archive");
    paths.sort();
    let mut compiler = yara_x::Compiler::new();
    compiler.enable_includes(false);
    for p in paths {
        let data = fs::read_to_string(p)?;
        compiler
            .add_source(data.as_str())
            .map_err(|_| anyhow::anyhow!("RULES: YARA-X compilation failed"))?;
    }
    let compiled = compiler.build();
    ensure!(compiled.iter().next().is_some(), "RULES: no usable rules");
    let bytes = compiled.serialize()?;
    File::create_new(dir.join("rules.cache"))?.write_all(&bytes)?;
    write!(
        File::create_new(dir.join("rules.cache.meta"))?,
        "{} {:x}",
        yara_x::VERSION,
        Sha256::digest(&bytes)
    )?;
    Ok(())
}
fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let dir = args.next().context("need staging directory")?;
    let seq = args
        .next()
        .and_then(|a| a.to_str()?.parse::<u64>().ok())
        .context("need sequence")?;
    ensure!(args.next().is_none(), "unexpected arguments");
    let dir = Path::new(&dir);
    let bytes = database(dir, seq)?;
    rules(dir, MAX - bytes)
}
