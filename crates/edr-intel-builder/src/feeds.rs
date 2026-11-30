use crate::read_small;
use anyhow::{Context, Result, ensure};
use rusqlite::{Connection, params};
use serde::{Deserialize, de::DeserializeOwned};
use std::path::Path;
macro_rules! record { ($name:ident { $($(#[$attr:meta])* $k:ident : $ty:ty),* $(,)? })=>{
 #[derive(Deserialize)] #[serde(deny_unknown_fields)] struct $name { $($(#[$attr])* $k:$ty),* }
}}
record!(Osv{id:String,aliases:Vec<String>,affected:Vec<Affected>});
record!(Affected{package:Package,versions:Vec<String>,ranges:Vec<Range>});
record!(Package {
    ecosystem: String,
    name: String
});
record!(Range{#[serde(rename="type")] kind:String,events:Vec<Event>});
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Event {
    Introduced(String),
    Fixed(String),
    LastAffected(String),
}
record!(Nvd{vulnerabilities:Vec<NvdEntry>});
record!(NvdEntry { cve: Cve });
record!(Cve{id:String,metrics:Metrics,configurations:Vec<Config>});
record!(Metrics{#[serde(rename="cvssMetricV31",default)] v3:Vec<Metric>,#[serde(rename="cvssMetricV40",default)] v4:Vec<Metric>});
record!(Metric {
    #[serde(rename = "cvssData")]
    data: Score
});
record!(Score {
    #[serde(rename = "baseScore")]
    score: f64,
    #[serde(rename = "baseSeverity")]
    severity: String
});
record!(Config{nodes:Vec<Node>});
record!(Node{operator:String,negate:bool,#[serde(rename="cpeMatch")] terms:Vec<Term>});
record!(Term {
    vulnerable: bool,
    criteria: String
});
record!(Kev{vulnerabilities:Vec<KevEntry>});
record!(KevEntry {
    #[serde(rename = "cveID")]
    id: String,
    #[serde(rename = "dueDate")]
    due: String
});
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Abuse<T> {
    query_status: String,
    data: Vec<T>,
}
record!(Hash {
    sha256_hash: String
});
record!(Domain {
    id: String,
    ioc_type: String,
    ioc: String,
    confidence_level: u8,
    expires_at: String
});
fn json<T: DeserializeOwned>(d: &Path, n: &str) -> Result<T> {
    serde_json::from_slice(&read_small(&d.join(n), 1_048_576)?)
        .with_context(|| format!("invalid offline fixture {n}"))
}
fn cve(s: &str) -> bool {
    let v: Vec<_> = s.split('-').collect();
    v.len() == 3
        && v[0] == "CVE"
        && v[1].len() == 4
        && v[2].len() >= 4
        && v[1..].iter().all(|s| s.bytes().all(|b| b.is_ascii_digit()))
}
pub(crate) fn populate(c: &Connection, d: &Path, at: &str) -> Result<()> {
    for o in json::<Vec<Osv>>(d, "osv.json")? {
        let aliases: Vec<_> = o.aliases.iter().filter(|s| cve(s)).collect();
        ensure!(
            aliases.len() <= 1 && !o.id.is_empty() && !o.affected.is_empty(),
            "ambiguous or empty OSV fixture"
        );
        c.execute("INSERT INTO vulnerabilities(vuln_id,cve_id,source,source_id,fetched_at,source_license)VALUES(?1,?2,'mock:OSV',?1,?3,'CC0-1.0')",params![o.id,aliases.first().copied(),at])?;
        for a in o.affected {
            ensure!(
                !a.package.name.is_empty()
                    && !a.package.ecosystem.is_empty()
                    && (!a.versions.is_empty() || !a.ranges.is_empty()),
                "missing OSV predicate"
            );
            for v in a.versions {
                c.execute("INSERT INTO vuln_affected(vuln_id,ecosystem,package_name,version_scheme,exact_version)VALUES(?,?,?,'EXACT',?)",params![o.id,a.package.ecosystem,a.package.name,v])?;
            }
            for r in a.ranges {
                let put = |lo: Option<&str>,
                           fix: Option<&str>,
                           last: Option<&str>,
                           reason: Option<&str>|
                 -> Result<()> {
                    c.execute("INSERT INTO vuln_affected(vuln_id,ecosystem,package_name,version_scheme,introduced,fixed,last_affected,unsupported_reason)VALUES(?,?,?,?,?,?,?,?)",params![o.id,a.package.ecosystem,a.package.name,r.kind,lo,fix,last,reason])?;
                    Ok(())
                };
                if r.kind != "SEMVER" {
                    put(None, None, None, Some("unsupported OSV range type"))?;
                    continue;
                }
                ensure!(!r.events.is_empty(), "empty SEMVER range");
                let mut start = None;
                for ev in r.events {
                    match ev {
                        Event::Introduced(v) => {
                            ensure!(start.is_none(), "overlapping introduced events");
                            start = Some(v)
                        }
                        Event::Fixed(v) => {
                            let lo = start.take().context("fixed without introduced")?;
                            put(Some(&lo), Some(&v), None, None)?
                        }
                        Event::LastAffected(v) => {
                            let lo = start.take().context("last_affected without introduced")?;
                            put(Some(&lo), None, Some(&v), None)?
                        }
                    }
                }
                if let Some(lo) = start {
                    put(Some(&lo), None, None, None)?
                }
            }
        }
    }
    for n in json::<Nvd>(d, "nvd.json")?.vulnerabilities {
        let v = n.cve;
        ensure!(
            cve(&v.id) && v.metrics.v3.len() <= 1 && v.metrics.v4.len() <= 1,
            "invalid NVD id or ambiguous metrics"
        );
        let s3 = v.metrics.v3.first();
        let s4 = v.metrics.v4.first();
        c.execute("INSERT INTO vulnerabilities(vuln_id,cve_id,cvss_v3_score,cvss_v4_score,severity,source,source_id,fetched_at,source_license)VALUES(?1,?1,?2,?3,?4,'mock:NVD',?1,?5,'CC0-1.0')",params![v.id,s3.map(|m|m.data.score),s4.map(|m|m.data.score),s4.or(s3).map(|m|&m.data.severity),at])?;
        ensure!(!v.configurations.is_empty(), "empty NVD configuration");
        for cfg in v.configurations {
            let unsupported = || -> Result<()> {
                c.execute("INSERT INTO vuln_affected(vuln_id,version_scheme,unsupported_reason)VALUES(?,'CPE','unsupported NVD configuration')",[&v.id])?;
                Ok(())
            };
            if cfg.nodes.len() != 1 {
                unsupported()?;
                continue;
            }
            let node = &cfg.nodes[0];
            if node.negate || node.operator != "OR" || node.terms.is_empty() {
                unsupported()?;
                continue;
            }
            for t in &node.terms {
                let p: Vec<_> = t.criteria.split(':').collect();
                if !t.vulnerable
                    || p.len() != 13
                    || p[..3] != ["cpe", "2.3", "a"]
                    || !p[3..6].iter().all(|s| {
                        !s.is_empty()
                            && *s != "-"
                            && s.bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
                    })
                    || !p[6..].iter().all(|s| *s == "*")
                {
                    unsupported()?;
                    continue;
                }
                c.execute("INSERT INTO vuln_affected(vuln_id,cpe_vendor,cpe_product,version_scheme,exact_version)VALUES(?,?,?,'CPE_EXACT',?)",params![v.id,p[3],p[4],p[5]])?;
            }
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    for k in json::<Kev>(d, "kev.json")?.vulnerabilities {
        ensure!(
            cve(&k.id) && seen.insert(k.id.clone()),
            "invalid/duplicate KEV id"
        );
        chrono::NaiveDate::parse_from_str(&k.due, "%Y-%m-%d")?;
        ensure!(
            c.execute(
                "UPDATE vulnerabilities SET is_kev=1,kev_due_date=? WHERE cve_id=?",
                params![k.due, k.id]
            )? > 0,
            "unlinked mock KEV"
        );
    }
    let hashes: Abuse<Hash> = json(d, "malwarebazaar.json")?;
    ensure!(hashes.query_status == "ok", "mock MalwareBazaar status");
    for h in hashes.data {
        c.execute(
            "INSERT INTO iocs VALUES('sha256',?1,NULL,NULL,'mock:MalwareBazaar',?1,?2,'CC0-1.0')",
            params![h.sha256_hash.to_ascii_lowercase(), at],
        )?;
    }
    let domains: Abuse<Domain> = json(d, "threatfox.json")?;
    ensure!(domains.query_status == "ok", "mock ThreatFox status");
    for i in domains.data {
        ensure!(
            i.ioc_type == "domain"
                && i.ioc.len() <= 253
                && i.ioc.split('.').all(|l| !l.is_empty()
                    && l.len() <= 63
                    && !l.starts_with('-')
                    && !l.ends_with('-')
                    && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')),
            "invalid mock domain"
        );
        chrono::DateTime::parse_from_rfc3339(&i.expires_at)?;
        c.execute(
            "INSERT INTO iocs VALUES('domain',?,?,?,'mock:ThreatFox',?,?,'CC0-1.0')",
            params![
                i.ioc.to_ascii_lowercase(),
                i.confidence_level,
                i.expires_at,
                i.id,
                at
            ],
        )?;
    }
    Ok(())
}
