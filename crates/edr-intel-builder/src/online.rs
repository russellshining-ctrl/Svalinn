//! Local intake only. A receipt is not a signed endpoint feed.
mod abuse;
pub(crate) mod combined;
mod nvd;
pub(crate) mod nvd_stage;
mod osv;
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, NaiveDate, Utc};
pub use nvd::intake_day;
pub(crate) use osv::add_live_osv;
use reqwest::{blocking::Client, header::RETRY_AFTER, redirect::Policy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fs, io::Read, path::Path, time::Duration};
const KEV: &str = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json";
fn cve(id: &str) -> bool {
    let v: Vec<_> = id.split('-').collect();
    v.len() == 3
        && v[0] == "CVE"
        && v[1].len() == 4
        && (4..=19).contains(&v[2].len())
        && v[1..].iter().all(|x| x.bytes().all(|b| b.is_ascii_digit()))
}
fn url(source: &str, id: Option<&str>) -> Result<String> {
    Ok(match (source, id) {
        ("malwarebazaar", None) => abuse::MB.into(),
        ("threatfox", None) => abuse::TF.into(),
        ("kev", None) => KEV.into(),
        ("nvd", Some(k)) if cve(k) => {
            format!("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={k}")
        }
        ("osv", Some(k))
            if (5..=128).contains(&k.len())
                && k.contains('-')
                && k.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') =>
        {
            format!("https://api.osv.dev/v1/vulns/{k}")
        }
        _ => bail!("use malwarebazaar/threatfox/kev (no ID), nvd (CVE ID), or osv (advisory ID)"),
    })
}
fn field<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str()
        .filter(|s| !s.is_empty())
        .with_context(|| format!("missing {k}"))
}
fn array<'a>(v: &'a Value, k: &str) -> Result<&'a Vec<Value>> {
    v[k].as_array()
        .with_context(|| format!("expected array {k}"))
}
fn project(source: &str, id: Option<&str>, v: &Value) -> Result<(Value, usize)> {
    match source {
        "kev" => {
            let entries = array(v, "vulnerabilities")?;
            ensure!(
                !entries.is_empty() && v["count"].as_u64() == Some(entries.len() as u64),
                "catalog count mismatch"
            );
            let version = field(v, "catalogVersion")?;
            let released = field(v, "dateReleased")?;
            DateTime::parse_from_rfc3339(released)?;
            let mut index = BTreeMap::new();
            for e in entries {
                let k = field(e, "cveID")?;
                let due = field(e, "dueDate")?;
                NaiveDate::parse_from_str(due, "%Y-%m-%d")?;
                ensure!(
                    cve(k) && index.insert(k, due).is_none(),
                    "invalid or duplicate CVE"
                );
            }
            Ok((
                json!({"catalog_version":version,"released_at":released,"due_by_cve":index}),
                index.len(),
            ))
        }
        "osv" => {
            let k = field(v, "id")?;
            ensure!(Some(k) == id, "OSV identity mismatch");
            DateTime::parse_from_rfc3339(field(v, "modified")?)?;
            let mut out = vec![];
            for a in array(v, "affected")? {
                let p = &a["package"];
                let name = field(p, "name")?;
                let eco = field(p, "ecosystem")?;
                out.push(json!({"name":name,"ecosystem":eco,"versions":a.get("versions"),"ranges":a.get("ranges")}));
            }
            Ok((
                json!({"id":k,"aliases":v.get("aliases"),"modified":v["modified"],"withdrawn":v.get("withdrawn"),"affected":out}),
                1,
            ))
        }
        "nvd" => {
            let entries = array(v, "vulnerabilities")?;
            ensure!(
                v["totalResults"].as_u64() == Some(1)
                    && v["startIndex"].as_u64() == Some(0)
                    && entries.len() == 1,
                "expected exactly one NVD result"
            );
            let c = &entries[0]["cve"];
            let k = field(c, "id")?;
            ensure!(Some(k) == id, "NVD identity mismatch");
            Ok((nvd::record(c)?, 1))
        }
        _ => bail!("unsupported source"),
    }
}
fn get(url: &str) -> Result<Vec<u8>> {
    let client = Client::builder()
        .https_only(true)
        .redirect(Policy::none())
        .connect_timeout(Duration::from_secs(8))
        .timeout(Duration::from_secs(35))
        .user_agent("Svalinn-M1-local-intake/0.1")
        .build()?;
    let request = match url {
        abuse::MB | abuse::TF => abuse::request(
            &client,
            url,
            &std::env::var("ABUSECH_AUTH_KEY").context("ABUSECH_AUTH_KEY required")?,
        )?,
        u if u.starts_with(nvd::BASE) => {
            let key = match std::env::var("NVD_API_KEY") {
                Ok(k) => Some(k),
                Err(std::env::VarError::NotPresent) => None,
                Err(_) => bail!("invalid NVD credential"),
            };
            nvd::request(&client, u, key.as_deref())?
        }
        _ => client.get(url),
    };
    for i in 0..3 {
        let r = request
            .try_clone()
            .context("cannot repeat metadata request")?
            .send()?;
        let status = r.status();
        if status.is_success() {
            let mut b = vec![];
            r.take(8_388_609).read_to_end(&mut b)?;
            ensure!(b.len() <= 8_388_608, "response too large");
            return Ok(b);
        }
        if i == 2 || !(status.as_u16() == 429 || status.is_server_error()) {
            bail!("source HTTP {status}")
        }
        let wait = match r.headers().get(RETRY_AFTER) {
            None => 2u64 << i,
            Some(v) => v
                .to_str()?
                .parse::<u64>()
                .context("defer retry until provider Retry-After time")?,
        };
        ensure!(wait <= 15, "retry later per provider Retry-After");
        std::thread::sleep(Duration::from_secs(if url.starts_with(nvd::BASE) {
            wait.max(7)
        } else {
            wait
        }));
    }
    unreachable!()
}
pub fn intake(out: &Path, source: &str, id: Option<&str>) -> Result<()> {
    let endpoint = url(source, id)?;
    super::staged(out, |dir| {
        let raw = get(&endpoint).context("retrieve source")?;
        let now = Utc::now();
        let parsed = serde_json::from_slice(&raw)?;
        let (data, count) = match source {
            "threatfox" | "malwarebazaar" => abuse::indicators(source, &parsed, now)?,
            _ => project(source, id, &parsed)?,
        };
        let projected = serde_json::to_vec(&data)?;
        let receipt = json!({"schema":1,"stage":"local-unsigned-intake","source":source,"url":endpoint,"requested_id":id,"records":count,"fetched_at":now.to_rfc3339(),"upstream_sha256":format!("{:x}",Sha256::digest(&raw)),"data_sha256":format!("{:x}",Sha256::digest(&projected)),"redistribution":if source=="kev"{"CISA catalog CC0"}else{"not cleared for distribution"}});
        fs::write(dir.join("data.json"), projected).context("write local data")?;
        fs::write(
            dir.join("receipt.json"),
            serde_json::to_vec_pretty(&receipt)?,
        )?;
        Ok(())
    })
}
/// Fetch from the fixed upstream, not an untrusted unsigned local receipt.
pub(crate) fn add_live_kev(tx: &rusqlite::Transaction<'_>) -> Result<String> {
    let raw = get(KEV).context("retrieve official KEV snapshot")?;
    let digest = format!("{:x}", Sha256::digest(&raw));
    let fetched = Utc::now().to_rfc3339();
    let (data, count) = project("kev", None, &serde_json::from_slice(&raw)?)?;
    let ver = field(&data, "catalog_version")?;
    ensure!(
        ver.len() <= 64
            && ver
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')),
        "invalid catalog version"
    );
    let mut insert=tx.prepare("INSERT INTO vulnerabilities(vuln_id,cve_id,is_kev,kev_due_date,source,source_id,fetched_at,source_license) VALUES(?,?,1,?,'CISA:KEV',?,?,'CC0-1.0')")?;
    for (cve, due) in data["due_by_cve"]
        .as_object()
        .context("missing KEV index")?
    {
        let due = due.as_str().context("missing due date")?;
        insert.execute(rusqlite::params![
            format!("CISA:KEV:{cve}"),
            cve,
            due,
            cve,
            fetched
        ])?;
        tx.execute("UPDATE vulnerabilities SET is_kev=1,kev_due_date=? WHERE cve_id=? AND source!='CISA:KEV'",rusqlite::params![due,cve])?;
    }
    for (k, v) in [
        ("kev_upstream_sha256", digest.as_str()),
        ("kev_catalog_version", ver),
        ("kev_source_url", KEV),
        ("kev_fetched_at", &fetched),
    ] {
        tx.execute("INSERT INTO db_meta VALUES (?,?)", [k, v])?;
    }
    Ok(format!(
        "# Local staging only — not a production feed\n\nSigned database profile: synthetic detection fixtures plus live CISA KEV.\nKEV version {ver}; {count} records; fetched {fetched}; upstream SHA-256: {digest}.\nOnly KEV membership and due dates are imported; membership alone is not proof a host is affected.\n"
    ))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identifiers_and_destinations() {
        assert!(url("kev", Some("x")).is_err());
        assert!(url("osv", Some("../x")).is_err());
        assert!(url("nvd", Some("CVE-2000-0001&x=y")).is_err());
        assert!(url("other", None).is_err());
    }
    #[test]
    fn kev_counts_dates_duplicates() {
        let e = json!({"cveID":"CVE-2099-1000","dueDate":"2099-01-01"});
        let mut v = json!({"catalogVersion":"test","dateReleased":"2020-01-01T00:00:00Z","count":1,"vulnerabilities":[e]});
        assert!(project("kev", None, &v).is_ok());
        v["count"] = json!(2);
        assert!(project("kev", None, &v).is_err());
        v["vulnerabilities"] = json!([e, e]);
        assert!(project("kev", None, &v).is_err());
        v["vulnerabilities"][1]["dueDate"] = json!("not-date");
        assert!(project("kev", None, &v).is_err());
    }
    #[test]
    fn advisory_identity_and_predicates() {
        let v = json!({"id":"TEST-12345","modified":"2020-01-01T00:00:00Z","withdrawn":"2020-02-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"demo"},"ranges":[{"type":"GIT","events":[]}]}]});
        assert!(project("osv", Some("OTHER"), &v).is_err());
        let (r, _) = project("osv", Some("TEST-12345"), &v).unwrap();
        assert_eq!(r["affected"][0]["ranges"][0]["type"], "GIT");
        assert_eq!(r["withdrawn"], v["withdrawn"]);
        let n = json!({"startIndex":0,"totalResults":2,"vulnerabilities":[]});
        assert!(project("nvd", Some("CVE-2099-1000"), &n).is_err());
    }
}
