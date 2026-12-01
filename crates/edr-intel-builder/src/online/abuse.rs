//! Fixed metadata queries. No sample downloads or IOC dereferencing.
use super::*;
use chrono::{Days, NaiveDateTime};
use reqwest::{
    blocking::RequestBuilder,
    header::{CONTENT_TYPE, HeaderValue},
};
use std::net::{IpAddr, SocketAddr};

pub(super) const MB: &str = "https://mb-api.abuse.ch/api/v1/";
pub(super) const TF: &str = "https://threatfox-api.abuse.ch/api/v1/";

pub(super) fn request(client: &Client, endpoint: &str, key: &str) -> Result<RequestBuilder> {
    ensure!(
        !key.is_empty() && key.bytes().all(|b| b.is_ascii_graphic()),
        "invalid abuse.ch credential"
    );
    let mut key = HeaderValue::from_str(key).context("invalid abuse.ch credential")?;
    key.set_sensitive(true);
    let r = match endpoint {
        MB => client
            .post(MB)
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body("query=get_recent&selector=100"),
        TF => client
            .post(TF)
            .header(CONTENT_TYPE, "application/json")
            .body(r#"{"query":"get_iocs","days":1}"#),
        _ => bail!("not an abuse.ch metadata endpoint"),
    };
    Ok(r.header("Auth-Key", key))
}

fn stamp(s: &str) -> Result<DateTime<Utc>> {
    Ok(
        NaiveDateTime::parse_from_str(s.strip_suffix(" UTC").unwrap_or(s), "%Y-%m-%d %H:%M:%S")?
            .and_utc(),
    )
}
fn hash(s: &str) -> Result<String> {
    ensure!(
        s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid SHA-256"
    );
    Ok(s.to_ascii_lowercase())
}
fn domain(s: &str) -> Result<String> {
    let s = s.strip_suffix('.').unwrap_or(s);
    ensure!(
        s.len() <= 253
            && s.contains('.')
            && s.split('.').all(|p| !p.is_empty()
                && p.len() <= 63
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
            && s.rsplit('.')
                .next()
                .is_some_and(|p| p.bytes().any(|b| b.is_ascii_alphabetic())),
        "invalid DNS name"
    );
    Ok(s.to_ascii_lowercase())
}
pub(super) fn indicators(source: &str, v: &Value, now: DateTime<Utc>) -> Result<(Value, usize)> {
    let rows: &[Value] = match field(v, "query_status")? {
        "ok" => array(v, "data")?,
        "no_results"
            if source == "malwarebazaar"
                && (v["data"].is_null() || v["data"].as_array().is_some_and(Vec::is_empty)) =>
        {
            &[]
        }
        _ => bail!("provider did not return a successful metadata response"),
    };
    let ttl = if source == "malwarebazaar" { 90 } else { 30 };
    let (mut expired, mut unsupported, mut duplicates) = (0, 0, 0);
    let mut items = BTreeMap::new();
    for r in rows {
        let (kind, value, id, confidence) = if source == "malwarebazaar" {
            let h = hash(field(r, "sha256_hash")?)?;
            ("sha256", h.clone(), h, None)
        } else {
            let (kind, value) = match field(r, "ioc_type")? {
                "sha256_hash" => ("sha256", hash(field(r, "ioc")?)?),
                "domain" => ("domain", domain(field(r, "ioc")?)?),
                "ip" => (
                    "ip",
                    field(r, "ioc")?
                        .parse::<IpAddr>()
                        .context("invalid IP")?
                        .to_string(),
                ),
                // Preserve the port: never broaden a port-specific IOC to a host-wide match.
                "ip:port" => (
                    "ip:port",
                    field(r, "ioc")?
                        .parse::<SocketAddr>()
                        .context("invalid IP:port")?
                        .to_string(),
                ),
                _ => {
                    unsupported += 1;
                    continue;
                }
            };
            let id = field(r, "id")?;
            ensure!(
                id.len() <= 20 && id.bytes().all(|b| b.is_ascii_digit()),
                "invalid ThreatFox ID"
            );
            let confidence = r["confidence_level"]
                .as_u64()
                .filter(|c| *c <= 100)
                .context("invalid confidence")?;
            (kind, value, id.to_owned(), Some(confidence))
        };
        let first = stamp(field(r, "first_seen")?)?;
        let seen = if r["last_seen"].is_null() {
            first
        } else {
            stamp(field(r, "last_seen")?)?
        };
        ensure!(
            first <= seen && seen <= now,
            "invalid observation chronology"
        );
        let expires = seen
            .checked_add_days(Days::new(ttl))
            .context("invalid expiry")?;
        if now >= expires {
            expired += 1;
            continue;
        }
        let candidate = (seen, confidence, id, expires);
        items
            .entry((kind, value))
            .and_modify(|old| {
                duplicates += 1;
                if candidate > *old {
                    *old = candidate.clone();
                }
            })
            .or_insert(candidate);
    }
    let records:Vec<_>=items.into_iter().map(|((kind,value),(seen,confidence,id,expires))|json!({"source":source,"source_id":id,"type":kind,"value":value,"last_observed":seen,"confidence":confidence,"expires_at":expires})).collect();
    let count = records.len();
    Ok((
        json!({"local_ttl_days":ttl,"input_rows":rows.len(),"expired":expired,"unsupported":unsupported,"duplicates":duplicates,"records":records}),
        count,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn at(s: &str) -> DateTime<Utc> {
        stamp(s).unwrap()
    }
    #[test]
    fn credentials_are_scoped() {
        let c = Client::new();
        for e in [TF, MB] {
            let r = request(&c, e, "test-only").unwrap().build().unwrap();
            assert_eq!(r.method(), "POST");
            assert_eq!(r.url().as_str(), e);
            assert!(r.headers()["auth-key"].is_sensitive());
            assert!(
                !String::from_utf8_lossy(r.body().unwrap().as_bytes().unwrap())
                    .contains("test-only")
            );
        }
        assert!(request(&c, KEV, "test").is_err());
        assert!(request(&c, TF, "bad\nkey").is_err());
    }
    #[test]
    fn expiry_and_empty() {
        let h = "A".repeat(64);
        let m = json!({"query_status":"ok","data":[{"sha256_hash":h,"first_seen":"2024-01-01 00:00:00"}]});
        let n = at("2024-03-31 00:00:00");
        assert_eq!(indicators("malwarebazaar", &m, n).unwrap().0["expired"], 1);
        let prev = n - chrono::Duration::seconds(1);
        assert_eq!(
            indicators("malwarebazaar", &m, prev).unwrap().0["records"][0]["value"],
            h.to_ascii_lowercase()
        );
        for v in [
            json!({"query_status":"unauthorized"}),
            json!({"query_status":"no_results","data":[1]}),
        ] {
            assert!(indicators("malwarebazaar", &v, n).is_err());
        }
        assert_eq!(
            indicators("malwarebazaar", &json!({"query_status":"no_results"}), n)
                .unwrap()
                .1,
            0
        );
    }
    #[test]
    fn deterministic_and_narrow() {
        let d = json!({"id":"1","ioc_type":"domain","ioc":"EXAMPLE.invalid.","confidence_level":50,"first_seen":"2024-01-01 00:00:00 UTC","last_seen":null});
        let mut d2 = d.clone();
        d2["id"] = json!("2");
        d2["confidence_level"] = json!(80);
        let mut ip = d.clone();
        ip["ioc_type"] = json!("ip:port");
        ip["ioc"] = json!("192.0.2.1:80");
        let n = at("2024-01-02 00:00:00");
        let run =
            |rows: Value| indicators("threatfox", &json!({"query_status":"ok","data":rows}), n);
        let (v, k) = run(json!([d,d2,ip,{"ioc_type":"url"}])).unwrap();
        assert_eq!(k, 2);
        assert_eq!(v["duplicates"], 1);
        assert_eq!(v["unsupported"], 1);
        assert_eq!(v["records"][0]["source_id"], "2");
        assert_eq!(v["records"][1]["value"], "192.0.2.1:80");
        assert_eq!(v, run(json!([ip,d2,d,{"ioc_type":"url"}])).unwrap().0);
        for (key, val) in [
            ("id", "../1"),
            ("ioc", "bad/name"),
            ("first_seen", "2025-01-01 00:00:00"),
        ] {
            let mut r = d.clone();
            r[key] = json!(val);
            assert!(run(json!([r])).is_err());
        }
        ip["ioc"] = json!("999.0.0.1:80");
        assert!(run(json!([ip])).is_err());
        assert!(hash("not-a-hash").is_err());
    }
}
