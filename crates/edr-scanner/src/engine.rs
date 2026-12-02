use anyhow::{Context, Result, ensure};
use chrono::Utc;
use edr_core::{Alert, Category, Severity};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::Read,
    path::Path,
    time::Duration,
};
pub(crate) fn run() -> Result<Vec<Alert>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    ensure!(args.len() == 3, "CONFIG: expected store, file, timeout");
    let file = Path::new(&args[1]);
    let seconds: u64 = args[2].to_str().context("CONFIG")?.parse()?;
    scan(Path::new(&args[0]), file, seconds)
}
pub(super) fn scan(store: &Path, file: &Path, seconds: u64) -> Result<Vec<Alert>> {
    ensure!((1..=60).contains(&seconds), "CONFIG: timeout");
    ensure!(
        fs::symlink_metadata(file)?.is_file(),
        "INPUT: regular file required"
    );
    let f = File::open(file)?;
    let md = f.metadata()?;
    ensure!(
        md.is_file() && md.len() <= crate::MAX_FILE_BYTES,
        "LIMIT: file size"
    );
    let mut bytes = Vec::new();
    f.take(crate::MAX_FILE_BYTES + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= crate::MAX_FILE_BYTES,
        "LIMIT: file grew"
    );
    let i = crate::intel::Intel::open(store)?;
    let hash = format!("{:x}", Sha256::digest(&bytes));
    let make = |category, severity, title: String, details_json| Alert {
        alert_id: uuid::Uuid::new_v4(),
        timestamp: Utc::now(),
        category,
        severity,
        title,
        details_json,
        references: vec![],
    };
    let mut alerts = vec![];
    if let Some(source) = i.ioc("sha256", &hash)? {
        alerts.push(make(
            Category::IocHit,
            Severity::Unknown,
            "SHA-256 IOC match".into(),
            json!({"source":source,"path":file.to_string_lossy(),"sha256":hash,"sequence":i.seq}),
        ));
    }
    let rules = load_rules(&i.dir)?;
    let mut s = yara_x::Scanner::new(&rules);
    s.set_timeout(Duration::from_secs(seconds));
    let matches = s.scan(&bytes).context("YARA: scan failed")?;
    for rule in matches.matching_rules() {
        let ns = rule.namespace();
        let name = rule.identifier();
        let meta=i.db.query_row("SELECT enabled,severity,malware_family,mitre_attack,source FROM yara_rules_meta WHERE namespace=? AND rule_name=?",[ns,name],|r|Ok((r.get::<_,bool>(0)?,r.get::<_,Option<String>>(1)?,r.get::<_,Option<String>>(2)?,r.get::<_,Option<String>>(3)?,r.get::<_,String>(4)?))).with_context(||format!("METADATA: {ns}:{name}"))?;
        if !meta.0 {
            continue;
        }
        let sev = match meta
            .1
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str()
        {
            "info" => Severity::Info,
            "low" => Severity::Low,
            "medium" => Severity::Medium,
            "high" => Severity::High,
            "critical" => Severity::Critical,
            _ => Severity::Unknown,
        };
        ensure!(alerts.len() < 256, "LIMIT: alerts");
        alerts.push(make(Category::YaraMatch,sev,format!("YARA {ns}:{name}"),json!({"namespace":ns,"rule_name":name,"source":meta.4,"malware_family":meta.2,"mitre_attack":meta.3,"sha256":hash,"sequence":i.seq,"path":file.to_string_lossy()})));
    }
    Ok(alerts)
}

// Only read validator-created files from the committed, trusted local store.
// Older installations have no producer metadata; use their verified sources.
fn bounded_file(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    ensure!(meta.is_file() && meta.len() <= limit, "invalid cache file");
    let mut bytes = Vec::new();
    File::open(path)?.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= limit, "cache grew");
    Ok(bytes)
}
fn cached_rules(dir: &Path) -> Result<yara_x::Rules> {
    let meta = bounded_file(&dir.join("rules.cache.meta"), 128)?;
    let (version, digest) = std::str::from_utf8(&meta)?
        .split_once(' ')
        .context("invalid cache metadata")?;
    ensure!(
        version == yara_x::VERSION,
        "cache producer version mismatch"
    );
    let bytes = bounded_file(&dir.join("rules.cache"), 64 * 1024 * 1024)?;
    ensure!(
        format!("{:x}", Sha256::digest(&bytes)) == digest,
        "cache digest mismatch"
    );
    Ok(yara_x::Rules::deserialize(bytes)?)
}

fn load_rules(dir: &Path) -> Result<yara_x::Rules> {
    if let Ok(rules) = cached_rules(dir) {
        return Ok(rules);
    }
    let mut files = vec![];
    for e in fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name();
        let name = name.to_string_lossy();
        if name.starts_with("source-") && name.ends_with(".yar") {
            ensure!(e.file_type()?.is_file(), "RULES: invalid source");
            files.push(e.path());
        }
    }
    ensure!(
        !files.is_empty() && files.len() <= 1024,
        "RULES: invalid source count"
    );
    files.sort();
    let mut c = yara_x::Compiler::new();
    c.enable_includes(false);
    for p in files {
        ensure!(fs::metadata(&p)?.len() <= 1048576, "LIMIT: rule size");
        c.add_source(fs::read_to_string(p)?.as_str())
            .map_err(|_| anyhow::anyhow!("RULES: compilation failed"))?;
    }
    let rules = c.build();
    ensure!(rules.iter().next().is_some(), "RULES: empty");
    Ok(rules)
}
