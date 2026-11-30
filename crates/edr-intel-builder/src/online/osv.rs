//! Single-advisory staging. Anything outside the supported grammar stays unknown.
use super::*;
use rusqlite::{Transaction, params};

struct Interval<'a> {
    start: &'a str,
    fixed: Option<&'a str>,
    last: Option<&'a str>,
}
fn interval(a: &Value) -> Option<Interval<'_>> {
    let eco = a["package"]["ecosystem"].as_str()?;
    if !matches!(eco, "npm" | "crates.io")
        || a.as_object()?.keys().any(|k| {
            !matches!(
                k.as_str(),
                "package" | "ranges" | "database_specific" | "severity" | "versions"
            )
        })
    {
        return None;
    }
    if let Some(d) = a.get("database_specific")
        && d.as_object()?.keys().any(|k| k != "source")
    {
        return None;
    }
    // Nonempty explicit versions form a union with ranges; never silently omit them.
    if let Some(v) = a.get("versions")
        && !v.as_array()?.is_empty()
    {
        return None;
    }
    let [r] = a["ranges"].as_array()?.as_slice() else {
        return None;
    };
    if r.as_object()?.len() != 2 || r["type"] != "SEMVER" {
        return None;
    }
    let [first, end] = r["events"].as_array()?.as_slice() else {
        return None;
    };
    if first.as_object()?.len() != 1 || end.as_object()?.len() != 1 {
        return None;
    }
    let start = first["introduced"].as_str()?;
    let fixed = end["fixed"].as_str();
    let last = end["last_affected"].as_str();
    if start.is_empty() || fixed.or(last)?.is_empty() {
        return None;
    }
    Some(Interval { start, fixed, last })
}
pub(crate) fn add_live_osv(tx: &Transaction<'_>, id: &str) -> Result<String> {
    let endpoint = url("osv", Some(id))?;
    let raw = get(&endpoint)?;
    import(tx, id, &endpoint, &raw)
}
fn import(tx: &Transaction<'_>, id: &str, endpoint: &str, raw: &[u8]) -> Result<String> {
    let v: Value = serde_json::from_slice(raw)?;
    ensure!(field(&v, "id")? == id, "OSV identity mismatch");
    ensure!(v.get("withdrawn").is_none(), "withdrawn advisory");
    let modified = field(&v, "modified")?;
    DateTime::parse_from_rfc3339(modified)?;
    let packages = array(&v, "affected")?;
    ensure!(
        (1..=2048).contains(&packages.len()),
        "invalid affected count"
    );
    let aliases: std::collections::BTreeSet<String> = match v.get("aliases") {
        None => Default::default(),
        Some(a) => serde_json::from_value(a.clone())?,
    };
    let mut cves = aliases
        .iter()
        .map(String::as_str)
        .chain(std::iter::once(id))
        .filter(|x| cve(x))
        .collect::<Vec<_>>();
    cves.sort_unstable();
    cves.dedup();
    let cve = match cves.as_slice() {
        [one] => Some(*one),
        _ => None,
    };
    let pk = format!("OSV:{id}");
    let fetched = Utc::now().to_rfc3339();
    tx.execute("INSERT INTO vulnerabilities(vuln_id,cve_id,source,source_id,fetched_at,source_license) VALUES (?,?,'OSV',?,?,'local staging only; redistribution not cleared')",params![pk,cve,id,fetched])?;
    let mut usable = 0;
    for a in packages {
        let name = field(&a["package"], "name")?;
        let eco = field(&a["package"], "ecosystem")?;
        let i = interval(a);
        usable += usize::from(i.is_some());
        tx.execute("INSERT INTO vuln_affected(vuln_id,ecosystem,package_name,version_scheme,introduced,fixed,last_affected,unsupported_reason) VALUES(?,?,?,'SEMVER',?,?,?,?)",
            params![pk,eco,name,i.as_ref().map(|x|x.start),i.as_ref().and_then(|x|x.fixed),i.as_ref().and_then(|x|x.last),i.is_none().then_some("OSV condition outside supported single bounded SemVer interval")])?;
    }
    let digest = format!("{:x}", Sha256::digest(raw));
    let aliases = serde_json::to_string(&aliases)?;
    for (k, value) in [
        ("osv_source_url", endpoint),
        ("osv_upstream_sha256", &digest),
        ("osv_modified", modified),
        ("osv_aliases", &aliases),
        ("osv_fetched_at", &fetched),
    ] {
        tx.execute("INSERT INTO db_meta VALUES (?,?)", [k, value])?;
    }
    Ok(format!(
        "Local staging only, not for redistribution. OSV {id}: {usable}/{} affected entries mapped to bounded SemVer intervals; other predicates marked unsupported. Upstream SHA256 {digest}.\n",
        packages.len()
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn never_drop_a_condition() {
        let a = json!({"package":{"name":"x","ecosystem":"npm"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.0.0"}]}]});
        assert!(interval(&a).is_some());
        for (key, val) in [
            ("versions", json!(["2.0.0"])),
            ("ecosystem_specific", json!({"os":"linux"})),
            ("database_specific", json!({"platform":"x"})),
        ] {
            let mut b = a.clone();
            b[key] = val;
            assert!(interval(&b).is_none());
        }
        for event in [
            json!({"limit":"1.0.0"}),
            json!({"fixed":"1.0.0","extra":true}),
            json!({"introduced":"2.0.0"}),
        ] {
            let mut b = a.clone();
            b["ranges"][0]["events"][1] = event;
            assert!(interval(&b).is_none());
        }
    }
    #[test]
    fn reject_inactive_or_wrong_record() {
        let mut c = rusqlite::Connection::open_in_memory().unwrap();
        let tx = c.transaction().unwrap();
        for (raw, msg) in [
            (
                json!({"id":"x","withdrawn":"2020-01-01T00:00:00Z"}),
                "withdrawn",
            ),
            (json!({"id":"wrong"}), "identity"),
        ] {
            assert!(
                import(&tx, "x", "unused", &serde_json::to_vec(&raw).unwrap())
                    .unwrap_err()
                    .to_string()
                    .contains(msg)
            );
        }
    }
}
