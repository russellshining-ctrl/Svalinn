#![forbid(unsafe_code)]
use anyhow::{Context, Result, bail, ensure};
use std::{collections::BTreeMap, ffi::OsString, path::Path};
fn main() -> Result<()> {
    let mut args = std::env::args_os().skip(1);
    let cmd = args.next().context("expected keygen or build")?;
    if cmd == "--help" {
        println!(
            "edr-intel-builder build --online --osv-id ADVISORY --nvd-id CVE [--sources public|all] (private staging; requires usual build options)\nedr-intel-builder fetch-nvd-window --day YYYY-MM-DD --out-dir NEW_DIR\nedr-intel-builder fetch-online --source kev|osv|nvd|malwarebazaar|threatfox [--id ADVISORY_ID] --out-dir NEW_DIR\nedr-intel-builder keygen --out-dir NEW_PRIVATE_DIRECTORY\nedr-intel-builder build|build-kev-staging|build-osv-staging|build-nvd-staging [--id ADVISORY_ID] --fixture-dir DIR --out-dir NEW_DIR --key-file TEST_SEED --sequence N --built-at UTC_Z --expires-at UTC_Z"
        );
        return Ok(());
    }
    let mut opts = BTreeMap::new();
    while let Some(flag) = args.next() {
        let key = flag
            .into_string()
            .map_err(|_| anyhow::anyhow!("invalid option"))?;
        ensure!(
            key.starts_with("--") && !opts.contains_key(&key),
            "invalid or duplicate option"
        );
        let value = if key == "--online" && cmd == "build" {
            OsString::from("true")
        } else {
            args.next().context("missing option value")?
        };
        opts.insert(key, value);
    }
    let mut take = |k: &str| opts.remove(k).with_context(|| format!("missing {k}"));
    let out = take("--out-dir")?;
    if cmd == "keygen" {
        ensure!(opts.is_empty(), "unknown keygen option");
        edr_intel_builder::keygen(Path::new(&out))
    } else if cmd == "fetch-nvd-window" {
        let d = take("--day")?;
        ensure!(opts.is_empty(), "unknown NVD window option");
        edr_intel_builder::online::intake_day(Path::new(&out), d.to_str().context("invalid day")?)
    } else if cmd == "fetch-online" {
        let source = take("--source")?;
        let id = opts.remove("--id");
        ensure!(opts.is_empty(), "unknown intake option");
        let id = id
            .as_deref()
            .map(|v| v.to_str().context("invalid id"))
            .transpose()?;
        edr_intel_builder::online::intake(
            Path::new(&out),
            source.to_str().context("invalid source")?,
            id,
        )
    } else if cmd == "build"
        || cmd == "build-kev-staging"
        || cmd == "build-osv-staging"
        || cmd == "build-nvd-staging"
    {
        let d = take("--fixture-dir")?;
        let k = take("--key-file")?;
        let s = take("--sequence")?;
        let b = take("--built-at")?;
        let e = take("--expires-at")?;
        let id = if cmd == "build-osv-staging" || cmd == "build-nvd-staging" {
            Some(take("--id")?)
        } else {
            None
        };
        let combined = if opts.remove("--online").is_some() {
            let osv = opts.remove("--osv-id").context("missing --osv-id")?;
            let nvd = opts.remove("--nvd-id").context("missing --nvd-id")?;
            let sources = opts
                .remove("--sources")
                .unwrap_or_else(|| OsString::from("all"));
            ensure!(
                sources == "all" || sources == "public",
                "expected --sources public or all"
            );
            Some((osv, nvd, sources == "all"))
        } else {
            None
        };
        ensure!(opts.is_empty(), "unknown build option");
        let string = |s: OsString| {
            s.into_string()
                .map_err(|_| anyhow::anyhow!("expected text option"))
        };
        use edr_intel_builder::Staging;
        let profile = if let Some((ref osv, ref nvd, all)) = combined {
            Staging::Online {
                osv: osv.to_str().context("invalid OSV id")?,
                nvd: nvd.to_str().context("invalid NVD id")?,
                all,
            }
        } else if let Some(ref id) = id {
            let id = id.to_str().context("invalid advisory id")?;
            if cmd == "build-nvd-staging" {
                Staging::Nvd(id)
            } else {
                Staging::Osv(id)
            }
        } else if cmd == "build-kev-staging" {
            Staging::Kev
        } else {
            Staging::Offline
        };
        edr_intel_builder::build_staging(
            Path::new(&d),
            Path::new(&out),
            Path::new(&k),
            string(s)?.parse()?,
            &string(b)?,
            &string(e)?,
            profile,
        )
    } else {
        bail!("unsupported command; see --help")
    }
}
