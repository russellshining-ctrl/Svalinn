//! Closed UTC day of last-modified NVD metadata; local staging only.
use super::*;
use chrono::NaiveDateTime;
use reqwest::header::HeaderValue;
use std::io::{BufWriter, Write};

pub(super) const BASE: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0?";
const PAGE: usize = 100;
const MAX: usize = 10_000;
const PAUSE: Duration = Duration::from_millis(6200);

pub(super) fn request(
    c: &Client,
    url: &str,
    key: Option<&str>,
) -> Result<reqwest::blocking::RequestBuilder> {
    ensure!(url.starts_with(BASE), "invalid NVD destination");
    let mut r = c.get(url);
    if let Some(k) = key {
        ensure!(
            !k.is_empty() && k.bytes().all(|b| b.is_ascii_graphic()),
            "invalid NVD credential"
        );
        let mut h = HeaderValue::from_str(k).context("invalid NVD credential")?;
        h.set_sensitive(true);
        r = r.header("apiKey", h);
    }
    Ok(r)
}
fn window(day: &str) -> Result<NaiveDate> {
    let d = NaiveDate::parse_from_str(day, "%Y-%m-%d")?;
    ensure!(
        day.len() == 10 && d.to_string() == day && d < Utc::now().date_naive(),
        "expected a completed UTC day"
    );
    Ok(d)
}
fn endpoint(d: NaiveDate, index: usize) -> String {
    format!(
        "{BASE}lastModStartDate={d}T00:00:00.000Z&lastModEndDate={d}T23:59:59.999Z&resultsPerPage={PAGE}&startIndex={index}"
    )
}
pub(super) fn record(c: &Value) -> Result<Value> {
    let id = field(c, "id")?;
    ensure!(cve(id), "invalid NVD identifier");
    Ok(
        json!({"id":id,"status":field(c,"vulnStatus")?,"modified":field(c,"lastModified")?,"metrics":c.get("metrics"),"configurations":c.get("configurations")}),
    )
}
fn snapshot(
    dir: &Path,
    d: NaiveDate,
    mut fetch: impl FnMut(usize) -> Result<Vec<u8>>,
) -> Result<()> {
    let mut ids = std::collections::BTreeSet::new();
    let mut total = None;
    let mut pages = Vec::new();
    let mut bytes = 0usize;
    let mut digest = Sha256::new();
    let mut writer = BufWriter::new(fs::File::create_new(dir.join("data.jsonl"))?);
    loop {
        let start = ids.len();
        let raw = fetch(start)?;
        bytes = bytes.checked_add(raw.len()).context("size overflow")?;
        ensure!(
            bytes <= 128 * 1024 * 1024 && pages.len() < 100,
            "window exceeds staging limits"
        );
        let v: Value = serde_json::from_slice(&raw)?;
        let n = v["totalResults"]
            .as_u64()
            .filter(|x| *x <= MAX as u64)
            .context("invalid totalResults")? as usize;
        ensure!(
            total.get_or_insert(n) == &n,
            "NVD result count changed; retry full day"
        );
        let rows = array(&v, "vulnerabilities")?;
        ensure!(
            v["startIndex"].as_u64() == Some(start as u64)
                && start <= n
                && rows.len() == PAGE.min(n - start)
                && v["resultsPerPage"].as_u64() == Some(rows.len() as u64),
            "incomplete or misaligned NVD page"
        );
        for row in rows {
            let r = record(&row["cve"])?;
            let ts = field(&r, "modified")?;
            let date = match DateTime::parse_from_rfc3339(ts) {
                Ok(dt) => dt.with_timezone(&Utc).date_naive(),
                Err(_) => NaiveDateTime::parse_from_str(ts, "%Y-%m-%dT%H:%M:%S%.f")?.date(),
            };
            ensure!(date == d, "NVD result outside window");
            ensure!(
                ids.insert(field(&r, "id")?.to_owned()),
                "duplicate NVD result; retry full day"
            );
            let mut line = serde_json::to_vec(&r)?;
            line.push(b'\n');
            writer.write_all(&line)?;
            digest.update(&line);
        }
        pages.push(json!({"start_index":start,"rows":rows.len(),"url":endpoint(d,start),"upstream_sha256":format!("{:x}",Sha256::digest(raw))}));
        if ids.len() == n {
            break;
        }
    }
    writer.flush()?;
    drop(writer);
    let receipt = json!({"schema":1,"stage":"local-unsigned-intake","source":"nvd","day_utc":d,"records":ids.len(),"pages":pages,"data_sha256":format!("{:x}",digest.finalize()),"fetched_at":Utc::now(),"redistribution":"not cleared for distribution"});
    fs::write(
        dir.join("receipt.json"),
        serde_json::to_vec_pretty(&receipt)?,
    )?;
    Ok(())
}
pub fn intake_day(out: &Path, day: &str) -> Result<()> {
    let d = window(day)?;
    super::super::staged(out, |dir| {
        snapshot(dir, d, |start| {
            if start > 0 {
                std::thread::sleep(PAUSE)
            }
            get(&endpoint(d, start))
        })
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    fn page(start: usize, total: usize, count: usize) -> Value {
        let rows:Vec<_>=(start..start+count).map(|i|json!({"cve":{"id":format!("CVE-2024-{:04}",i),"lastModified":"2024-01-01T01:34:00.123","vulnStatus":"Rejected"}})).collect();
        json!({"startIndex":start,"totalResults":total,"resultsPerPage":rows.len(),"vulnerabilities":rows})
    }
    fn run(v: Vec<Value>) -> Result<Value> {
        let t = tempfile::tempdir()?;
        let out = t.path().join("out");
        let mut it = v.into_iter();
        let res = super::super::super::staged(&out, |dir| {
            snapshot(dir, window("2024-01-01")?, |_| {
                Ok(serde_json::to_vec(&it.next().context("no page")?)?)
            })
        });
        if res.is_err() {
            assert!(!out.exists());
            assert_eq!(fs::read_dir(t.path())?.count(), 0);
        }
        res?;
        Ok(serde_json::from_slice(&fs::read(
            out.join("receipt.json"),
        )?)?)
    }
    #[test]
    fn complete_or_empty() {
        let r = run(vec![page(0, 101, 100), page(100, 101, 1)]).unwrap();
        assert_eq!(r["records"], 101);
        assert_eq!(r["pages"][1]["start_index"], 100);
        assert_eq!(run(vec![page(0, 0, 0)]).unwrap()["records"], 0);
    }
    #[test]
    fn reject_drift_gaps_and_outside_day() {
        let p = page(0, 101, 100);
        let mut dup = page(100, 101, 1);
        dup["vulnerabilities"][0]["cve"]["id"] = json!("CVE-2024-0000");
        for q in [dup, page(99, 101, 1), page(100, 102, 2), page(100, 101, 0)] {
            assert!(run(vec![p.clone(), q]).is_err());
        }
        let mut q = page(0, 1, 1);
        q["vulnerabilities"][0]["cve"]["lastModified"] = json!("2024-01-02T00:00:00.000");
        assert!(run(vec![q]).is_err());
        assert!(window("2099-01-01").is_err());
        assert!(window("2024-1-1").is_err());
    }
    #[test]
    fn credentials_scoped() {
        let c = Client::new();
        let u = endpoint(window("2024-01-01").unwrap(), 0);
        assert!(request(&c, KEV, Some("test")).is_err());
        let r = request(&c, &u, Some("test")).unwrap().build().unwrap();
        assert!(r.headers()["apikey"].is_sensitive());
        assert!(!r.url().as_str().contains("test"));
    }
}
