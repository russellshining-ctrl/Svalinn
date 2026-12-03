//! Read-only private/public staging releases. Never follow upstream-supplied API or browser URLs.
use anyhow::{Context, Result, ensure};
use reqwest::{
    StatusCode, Url,
    blocking::{Client, RequestBuilder, Response},
    header::{ACCEPT, AUTHORIZATION, HeaderValue, LOCATION},
    redirect::Policy,
};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::{Duration, Instant},
};

const REPO: &str = "https://api.github.com/repos/russellshining-ctrl/Svalinn";
pub(super) struct Release {
    client: Client,
    index: BTreeMap<String, u64>,
    auth: Option<HeaderValue>,
    pub(super) seq: u64,
}
#[derive(Deserialize)]
struct Metadata {
    tag_name: String,
    draft: bool,
    prerelease: bool,
    assets: Vec<Asset>,
}
#[derive(Deserialize)]
struct Asset {
    name: String,
    id: u64,
    state: String,
}
fn sequence(tag: &str) -> Result<u64> {
    let n = tag
        .strip_prefix("svalinn-staging-")
        .context("FORMAT: expected svalinn-staging-N")?;
    ensure!(
        n.len() <= 19 && !n.starts_with('0') && n.bytes().all(|b| b.is_ascii_digit()),
        "FORMAT: invalid staging tag"
    );
    let seq = n.parse::<u64>()?;
    ensure!(seq <= i64::MAX as u64, "FORMAT: invalid staging sequence");
    Ok(seq)
}
fn index(raw: &[u8], tag: &str) -> Result<BTreeMap<String, u64>> {
    let m: Metadata = serde_json::from_slice(raw)?;
    ensure!(
        !m.draft && m.prerelease && m.tag_name == tag && m.assets.len() <= 32,
        "FORMAT: unexpected staging release"
    );
    let mut map = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for a in m.assets {
        ensure!(
            a.state == "uploaded"
                && a.id > 0
                && ids.insert(a.id)
                && map.insert(a.name, a.id).is_none(),
            "FORMAT: duplicate or incomplete release asset"
        );
    }
    for n in [
        "manifest.json",
        "manifest.json.sig",
        "threat_intel.sqlite.zst",
        "yara_rules.tar.zst",
    ] {
        ensure!(map.contains_key(n), "FORMAT: missing release asset {n}");
    }
    Ok(map)
}
fn client() -> Result<Client> {
    Ok(Client::builder()
        .https_only(true)
        .redirect(Policy::none())
        .user_agent("Svalinn-staging-updater")
        .connect_timeout(Duration::from_secs(8))
        .build()?)
}
fn request(c: &Client, url: &str, accept: &str, auth: Option<&HeaderValue>) -> RequestBuilder {
    let r = c
        .get(url)
        .header(ACCEPT, accept)
        .header("X-GitHub-Api-Version", "2022-11-28");
    if let Some(h) = auth {
        r.header(AUTHORIZATION, h)
    } else {
        r
    }
}
fn cdn(location: &str) -> Result<Url> {
    let u = Url::parse(location).context("transport: malformed redirect")?;
    ensure!(
        u.scheme() == "https"
            && u.host_str() == Some("release-assets.githubusercontent.com")
            && u.port().is_none()
            && u.username().is_empty()
            && u.password().is_none()
            && u.fragment().is_none()
            && u.path().starts_with("/github-production-release-asset/"),
        "transport: disallowed release asset redirect"
    );
    Ok(u)
}
// Construct the CDN request from scratch (no API headers, cookies or Referer).
fn cdn_request(c: &Client, location: &str, remaining: Duration) -> Result<RequestBuilder> {
    Ok(c.get(cdn(location)?).timeout(remaining))
}
fn send(r: RequestBuilder) -> Result<Response> {
    r.send()
        .map_err(|e| anyhow::anyhow!("transport: {}", e.without_url()))
}
fn asset(
    c: &Client,
    api_url: &str,
    auth: Option<&HeaderValue>,
    remaining: Duration,
) -> Result<Response> {
    let end = Instant::now() + remaining;
    let first = send(request(c, api_url, "application/octet-stream", auth).timeout(remaining))?;
    let response = if first.status() == StatusCode::FOUND {
        let location = first
            .headers()
            .get(LOCATION)
            .context("transport: missing asset redirect")?
            .to_str()?;
        let left = end
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .context("transport: deadline")?;
        send(cdn_request(c, location, left)?)?
    } else {
        first
    };
    ensure!(
        response.status() == StatusCode::OK,
        "transport: asset HTTP {}",
        response.status()
    );
    Ok(response)
}
fn auth_header() -> Result<Option<HeaderValue>> {
    match std::env::var("SVALINN_GITHUB_TOKEN") {
        Ok(s) => {
            ensure!(
                !s.is_empty() && s.len() <= 4096 && s.bytes().all(|b| b.is_ascii_graphic()),
                "invalid staging credential"
            );
            let mut h = HeaderValue::from_str(&format!("Bearer {s}"))?;
            h.set_sensitive(true);
            Ok(Some(h))
        }
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(_) => anyhow::bail!("invalid staging credential"),
    }
}
fn index_metadata(m: Metadata, tag: &str) -> Result<BTreeMap<String, u64>> {
    ensure!(
        !m.draft && m.prerelease && m.tag_name == tag && m.assets.len() <= 32,
        "FORMAT: unexpected staging release"
    );
    let mut map = BTreeMap::new();
    let mut ids = BTreeSet::new();
    for a in m.assets {
        ensure!(
            a.state == "uploaded"
                && a.id > 0
                && ids.insert(a.id)
                && map.insert(a.name, a.id).is_none(),
            "FORMAT: duplicate or incomplete release asset"
        );
    }
    for n in [
        "manifest.json",
        "manifest.json.sig",
        "threat_intel.sqlite.zst",
        "yara_rules.tar.zst",
    ] {
        ensure!(map.contains_key(n), "FORMAT: missing release asset {n}");
    }
    Ok(map)
}
impl Release {
    pub(super) fn resolve(tag: &str) -> Result<Self> {
        let seq = sequence(tag)?;
        let auth = auth_header()?;
        let client = client()?;
        let u = format!("{REPO}/releases/tags/{tag}");
        let r = send(
            request(&client, &u, "application/vnd.github+json", auth.as_ref())
                .timeout(Duration::from_secs(12)),
        )?;
        ensure!(
            r.status() == StatusCode::OK,
            "transport: release lookup HTTP {}",
            r.status()
        );
        let mut raw = vec![];
        r.take(262145).read_to_end(&mut raw)?;
        ensure!(raw.len() <= 262144, "LIMIT: release metadata");
        Ok(Self {
            client,
            index: index(&raw, tag)?,
            seq,
            auth,
        })
    }
    pub(super) fn resolve_latest() -> Result<Self> {
        let auth = auth_header()?;
        let client = client()?;
        let u = format!("{REPO}/releases?per_page=10");
        let r = send(
            request(&client, &u, "application/vnd.github+json", auth.as_ref())
                .timeout(Duration::from_secs(12)),
        )?;
        ensure!(
            r.status() == StatusCode::OK,
            "transport: release list HTTP {}",
            r.status()
        );
        let mut raw = vec![];
        r.take(524289).read_to_end(&mut raw)?;
        ensure!(raw.len() <= 524288, "LIMIT: release list metadata");
        let releases: Vec<Metadata> = serde_json::from_slice(&raw)?;
        let mut best: Option<(u64, BTreeMap<String, u64>)> = None;
        for m in releases {
            let Ok(seq) = sequence(&m.tag_name) else {
                continue;
            };
            let tag = m.tag_name.clone();
            let Ok(idx) = index_metadata(m, &tag) else {
                continue;
            };
            if best.as_ref().is_none_or(|(b, _)| seq > *b) {
                best = Some((seq, idx));
            }
        }
        let (seq, index) = best.context("FORMAT: no signed staging release available")?;
        Ok(Self {
            client,
            index,
            seq,
            auth,
        })
    }
    pub(super) fn open(&self, name: &str, remaining: Duration) -> Result<Response> {
        let id = self
            .index
            .get(name)
            .context("FORMAT: missing release asset")?;
        asset(
            &self.client,
            &format!("{REPO}/releases/assets/{id}"),
            self.auth.as_ref(),
            remaining,
        )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn scoped_credentials_and_signed_sequence() -> Result<()> {
        let c = client()?;
        let auth = HeaderValue::from_static("Bearer test-only");
        let api = request(&c, REPO, "application/octet-stream", Some(&auth)).build()?;
        assert_eq!(api.headers()[AUTHORIZATION], auth);
        let cdn=cdn_request(&c,"https://release-assets.githubusercontent.com/github-production-release-asset/1/x?sig=test",Duration::from_secs(2))?.build()?;
        assert!(!cdn.headers().contains_key(AUTHORIZATION));
        assert!(!cdn.headers().contains_key("referer"));
        let feed = super::super::Feed(super::super::Kind::Github(Release {
            client: c,
            index: BTreeMap::new(),
            auth: None,
            seq: 52,
        }));
        assert!(feed.bind_sequence(52).is_ok());
        assert!(feed.bind_sequence(51).is_err());
        Ok(())
    }
    #[test]
    fn closed_tags_and_redirects() {
        assert_eq!(sequence("svalinn-staging-42").unwrap(), 42);
        for t in [
            "latest",
            "svalinn-staging-01",
            "svalinn-staging-0",
            "svalinn-staging-../x",
            "svalinn-staging-9223372036854775808",
        ] {
            assert!(sequence(t).is_err())
        }
        let ok = "https://release-assets.githubusercontent.com/github-production-release-asset/123/abc?sig=dummy";
        assert!(cdn(ok).is_ok());
        for bad in [
            ok.replace("https:", "http:"),
            ok.replace(".com/", ".com.evil/"),
            ok.replace(".com/", ".com:444/"),
            ok.replace("https://", "https://user@"),
            ok.replace("github-production-release-asset", "other"),
            format!("{ok}#x"),
        ] {
            assert!(cdn(&bad).is_err())
        }
    }
    #[test]
    fn release_identity_and_completeness() {
        let tag = "svalinn-staging-52";
        let assets: Vec<_> = [
            "manifest.json",
            "manifest.json.sig",
            "threat_intel.sqlite.zst",
            "yara_rules.tar.zst",
        ]
        .iter()
        .enumerate()
        .map(
            |(i, n)| json!({"name":n,"id":i+1,"state":"uploaded","url":"https://ignored.invalid/"}),
        )
        .collect();
        let v = json!({"tag_name":tag,"draft":false,"prerelease":true,"assets":assets});
        let check = |v: &serde_json::Value| index(&serde_json::to_vec(v).unwrap(), tag).is_ok();
        assert!(check(&v));
        for (k, bad) in [
            ("tag_name", json!("other")),
            ("draft", json!(true)),
            ("prerelease", json!(false)),
            ("assets", json!([])),
        ] {
            let mut w = v.clone();
            w[k] = bad;
            assert!(!check(&w))
        }
        for (k, bad) in [
            ("name", json!("manifest.json")),
            ("id", json!(1)),
            ("state", json!("new")),
        ] {
            let mut w = v.clone();
            w["assets"][1][k] = bad;
            assert!(!check(&w))
        }
    }
    #[test]
    #[ignore = "opt-in read-only GitHub HTTPS transport; no token or executable assets"]
    fn public_checksum_transport() -> Result<()> {
        use sha2::{Digest, Sha256};
        let c = client()?;
        let r = asset(
            &c,
            "https://api.github.com/repos/rhysd/actionlint/releases/assets/384924918",
            None,
            Duration::from_secs(20),
        )?;
        let mut raw = vec![];
        r.take(65537).read_to_end(&mut raw)?;
        ensure!(raw.len() <= 65536, "size limit");
        assert_eq!(
            format!("{:x}", Sha256::digest(&raw)),
            "433028cf0ba3c42163ea1a668dedce30fcdbe84fe912b1a5e288c006eab8a4f5"
        );
        Ok(())
    }
}
