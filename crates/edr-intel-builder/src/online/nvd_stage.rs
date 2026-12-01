//! Explicitly local, single-advisory staging; never flatten unknown Boolean predicates.
use super::*;
use rusqlite::{Transaction, params};
fn keys(v: &Value, allowed: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|o| o.keys().all(|k| allowed.contains(&k.as_str())))
}
type Triple<'a> = (&'a str, &'a str, &'a str);
fn exact(configs: &Value) -> Option<Vec<Triple<'_>>> {
    let mut out = Vec::new();
    for cfg in configs.as_array()? {
        if !keys(cfg, &["operator", "negate", "nodes"])
            || cfg.get("negate").is_some_and(|v| v != false)
            || cfg.get("operator").is_some_and(|v| v != "OR")
        {
            return None;
        }
        let nodes = cfg["nodes"].as_array()?;
        if nodes.is_empty() || nodes.len() > 1 && cfg["operator"] != "OR" {
            return None;
        }
        for n in nodes {
            if !keys(n, &["operator", "negate", "cpeMatch"])
                || n["operator"] != "OR"
                || n.get("negate").is_some_and(|v| v != false)
            {
                return None;
            }
            let terms = n["cpeMatch"].as_array()?;
            if terms.is_empty() {
                return None;
            }
            for t in terms {
                if out.len() >= 2048
                    || !keys(t, &["criteria", "matchCriteriaId", "vulnerable"])
                    || t["vulnerable"] != true
                {
                    return None;
                }
                let p: Vec<_> = t["criteria"].as_str()?.split(':').collect();
                if p.len() != 13
                    || p[..3] != ["cpe", "2.3", "a"]
                    || !p[3..6].iter().all(|s| {
                        !s.is_empty()
                            && *s != "-"
                            && s.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
                    })
                    || p[6..].iter().any(|s| *s != "*")
                {
                    return None;
                }
                out.push((p[3], p[4], p[5]));
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    (!out.is_empty()).then_some(out)
}
fn score<'a>(metrics: &'a Value, key: &str, version: &str) -> Option<(f64, &'a str, &'a str)> {
    let mut candidates = metrics[key]
        .as_array()?
        .iter()
        .filter(|m| m["type"] == "Primary");
    let m = candidates.next()?;
    if candidates.next().is_some() {
        return None;
    }
    let d = &m["cvssData"];
    if d["version"] != version {
        return None;
    }
    let n = d["baseScore"].as_f64()?;
    let severity = d["baseSeverity"].as_str()?;
    let valid = match severity {
        "NONE" => n == 0.0,
        "LOW" => (0.1..=3.9).contains(&n),
        "MEDIUM" => (4.0..=6.9).contains(&n),
        "HIGH" => (7.0..=8.9).contains(&n),
        "CRITICAL" => (9.0..=10.0).contains(&n),
        _ => false,
    };
    let source = m["source"].as_str()?.trim();
    (valid && !source.is_empty()).then_some((n, severity, source))
}
pub(crate) fn add(tx: &Transaction<'_>, id: &str) -> Result<String> {
    let endpoint = url("nvd", Some(id))?;
    let raw = get(&endpoint)?;
    let (v, _) = project("nvd", Some(id), &serde_json::from_slice(&raw)?)?;
    let status = field(&v, "status")?;
    ensure!(
        matches!(status, "Analyzed" | "Modified"),
        "NVD status not enabled for staging"
    );
    let modified = field(&v, "modified")?;
    let pk = format!("NVD:{id}");
    let fetched = Utc::now().to_rfc3339();
    let digest = format!("{:x}", Sha256::digest(&raw));
    let v3 = score(&v["metrics"], "cvssMetricV31", "3.1");
    let v4 = score(&v["metrics"], "cvssMetricV40", "4.0");
    tx.execute("INSERT INTO vulnerabilities(vuln_id,cve_id,cvss_v3_score,cvss_v4_score,severity,source,source_id,fetched_at,source_license) VALUES(?,?,?,?,?,'NVD',?,?,'local staging only; redistribution not cleared')",params![pk,id,v3.map(|s|s.0),v4.map(|s|s.0),v4.or(v3).map(|s|s.1),id,fetched])?;
    let terms = exact(&v["configurations"]);
    let count = terms.as_ref().map_or(0, Vec::len);
    if let Some(ts) = terms {
        for (vendor, product, version) in ts {
            tx.execute("INSERT INTO vuln_affected(vuln_id,cpe_vendor,cpe_product,version_scheme,exact_version) VALUES(?,?,?,'CPE_EXACT',?)",params![pk,vendor,product,version])?;
        }
    } else {
        tx.execute("INSERT INTO vuln_affected(vuln_id,version_scheme,unsupported_reason) VALUES(?,'CPE','NVD configuration outside complete supported exact application disjunction')",[&pk])?;
    }
    for (k, s) in [
        ("nvd_source_url", endpoint.as_str()),
        ("nvd_upstream_sha256", &digest),
        ("nvd_modified", modified),
        ("nvd_status", status),
        ("nvd_fetched_at", &fetched),
    ] {
        tx.execute("INSERT INTO db_meta VALUES(?,?)", [k, s])?;
    }
    for (k, metric) in [("nvd_cvss31_source", v3), ("nvd_cvss40_source", v4)] {
        if let Some((_, _, s)) = metric {
            tx.execute("INSERT INTO db_meta VALUES(?,?)", [k, s])?;
        }
    }
    Ok(format!(
        "Local staging only. {id}: {count} exact CPE predicates (zero = unknown); upstream SHA256 {digest}. Not for redistribution.\n"
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn never_drop_boolean_or_version_constraints() {
        let t = json!({"vulnerable":true,"criteria":"cpe:2.3:a:acme:thing:1.0:*:*:*:*:*:*:*"});
        let base = json!([{"nodes":[{"operator":"OR","cpeMatch":[t.clone(),t]}]}]);
        assert_eq!(exact(&base), Some(vec![("acme", "thing", "1.0")]));
        for (ptr, val) in [
            ("/0/negate", json!(true)),
            ("/0/operator", json!("AND")),
            ("/0/nodes/0/negate", json!(true)),
            ("/0/nodes/0/operator", json!("AND")),
            ("/0/nodes/0/cpeMatch/1/versionEndExcluding", json!("2")),
            ("/0/nodes/0/cpeMatch/1/vulnerable", json!(false)),
            (
                "/0/nodes/0/cpeMatch/1/criteria",
                json!("cpe:2.3:a:acme:thing:*:*:*:*:*:*:*:*"),
            ),
        ] {
            let mut b = base.clone();
            let (parent, key) = ptr.rsplit_once('/').unwrap();
            b.pointer_mut(parent).unwrap()[key] = val;
            assert!(exact(&b).is_none(), "{ptr}");
        }
    }
    #[test]
    fn missing_or_ambiguous_metric_is_not_zero() {
        let m = json!({"type":"Primary","source":"nvd","cvssData":{"version":"3.1","baseScore":0,"baseSeverity":"NONE"}});
        assert_eq!(
            score(&json!({"k":[m.clone()]}), "k", "3.1"),
            Some((0., "NONE", "nvd"))
        );
        assert_eq!(score(&json!({"k":[m.clone(),m]}), "k", "3.1"), None);
        assert_eq!(score(&json!({}), "k", "3.1"), None);
    }
}
