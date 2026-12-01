//! Fixed upstreams only; all imports share the caller's single staging transaction.
use super::*;
use rusqlite::{Transaction, params};

pub(crate) fn add(
    tx: &Transaction<'_>,
    osv: &str,
    nvd: &str,
    all: bool,
) -> Result<(&'static str, String)> {
    url("osv", Some(osv))?;
    url("nvd", Some(nvd))?;
    if all {
        for source in ["malwarebazaar", "threatfox"] {
            let raw =
                get(&url(source, None)?).with_context(|| format!("retrieve {source} metadata"))?;
            store(tx, source, &raw, Utc::now())?;
        }
    }
    add_live_osv(tx, osv)?;
    nvd_stage::add(tx, nvd)?;
    // KEV annotates advisories already present, never infers an affected version.
    add_live_kev(tx)?;
    let profile = if all {
        "staging-fixture-plus-live-five"
    } else {
        "staging-fixture-plus-live-public-three"
    };
    Ok((
        profile,
        format!(
            "# Private staging only\n\nProfile: {profile}. Includes synthetic detection rules and fixtures. OSV: {osv}; NVD: {nvd}; KEV: current catalog. abuse.ch recent metadata requested: {all}. Per-source upstream digests are in signed db_meta. Not cleared for distribution.\n"
        ),
    ))
}

fn store(tx: &Transaction<'_>, source: &str, raw: &[u8], now: DateTime<Utc>) -> Result<()> {
    let (mut projection, _) = abuse::indicators(source, &serde_json::from_slice(raw)?, now)?;
    let records = projection["records"].take();
    let (mut ports, mut shadowed) = (0, 0);
    for r in records.as_array().context("missing projected records")? {
        let kind = field(r, "type")?;
        let value = field(r, "value")?;
        if kind == "ip:port" {
            ports += 1;
            continue;
        }
        let inserted=tx.execute("INSERT INTO iocs(ioc_type,value,confidence,expires_at,source,source_id,fetched_at,source_license) VALUES(?,?,?,?,?,?,?, 'private staging; redistribution not cleared') ON CONFLICT(ioc_type,value) DO NOTHING",
            params![kind,value,r["confidence"].as_i64(),field(r,"expires_at")?,source,field(r,"source_id")?,now.to_rfc3339()])?;
        // Keep the first active rule's TTL/confidence unchanged, retain the alternate
        // observation as evidence only. The next build reevaluates expiry from upstream.
        if inserted == 0 {
            tx.execute(
                "INSERT INTO db_meta VALUES(?,?)",
                params![format!("alternate:{source}:{kind}:{value}"), r.to_string()],
            )?;
            shadowed += 1;
        }
    }
    projection
        .as_object_mut()
        .context("missing projection")?
        .remove("records");
    projection["port_specific_not_indexed"] = json!(ports);
    projection["overlap_not_indexed"] = json!(shadowed);
    for (k, v) in [
        ("upstream_sha256", format!("{:x}", Sha256::digest(raw))),
        ("source_url", url(source, None)?),
        ("fetched_at", now.to_rfc3339()),
        ("counts", projection.to_string()),
    ] {
        tx.execute(
            "INSERT INTO db_meta VALUES(?,?)",
            params![format!("{source}_{k}"), v],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn provider_overlap_and_port_scope() -> Result<()> {
        let mut c = rusqlite::Connection::open_in_memory()?;
        c.execute_batch(include_str!("../../../../schema/threat_intel.sql"))?;
        let tx = c.transaction()?;
        let now = "2025-01-02T00:00:00Z".parse()?;
        let h = "a".repeat(64);
        let row = json!({"first_seen":"2025-01-01 00:00:00","id":"42","confidence_level":80,"ioc_type":"sha256_hash","ioc":h});
        let mut port = row.clone();
        port["ioc_type"] = json!("ip:port");
        port["ioc"] = json!("192.0.2.1:443");
        store(
            &tx,
            "malwarebazaar",
            &serde_json::to_vec(
                &json!({"query_status":"ok","data":[{"first_seen":"2025-01-01 00:00:00","sha256_hash":h}]}),
            )?,
            now,
        )?;
        store(
            &tx,
            "threatfox",
            &serde_json::to_vec(&json!({"query_status":"ok","data":[row,port]}))?,
            now,
        )?;
        let count: i64 = tx.query_row("SELECT COUNT(*) FROM iocs", [], |r| r.get(0))?;
        assert_eq!(count, 1);
        let primary: String = tx.query_row("SELECT source FROM iocs", [], |r| r.get(0))?;
        assert_eq!(primary, "malwarebazaar");
        let alt: String = tx.query_row(
            "SELECT value FROM db_meta WHERE key LIKE 'alternate:%'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(serde_json::from_str::<Value>(&alt)?["source_id"], "42");
        let counts: String = tx.query_row(
            "SELECT value FROM db_meta WHERE key='threatfox_counts'",
            [],
            |r| r.get(0),
        )?;
        assert_eq!(
            serde_json::from_str::<Value>(&counts)?["port_specific_not_indexed"],
            1
        );
        Ok(())
    }
}
