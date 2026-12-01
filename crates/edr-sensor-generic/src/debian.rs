use super::*;

/// Only the current dpkg state decides membership; selection is a future action.
pub(super) fn parse(p: &Path, input: &str) -> Result<Vec<InstalledPackage>> {
    let mut out = Vec::new();
    let mut fields = [None; 3]; // Package, Status, Version
    let mut previous = None;
    for line in input.lines().chain(std::iter::once("")) {
        if line.is_empty() {
            if previous.take().is_none() {
                continue;
            }
            let [name, status, version] = std::mem::take(&mut fields);
            let mut words = status.unwrap_or("").split_ascii_whitespace();
            let (want, flag, state) = (words.next(), words.next(), words.next());
            ensure!(
                matches!(
                    want,
                    Some("unknown" | "install" | "hold" | "deinstall" | "purge")
                ) && matches!(flag, Some("ok" | "reinstreq"))
                    && words.next().is_none(),
                "invalid dpkg status"
            );
            let name = name
                .filter(|n: &&str| !n.is_empty())
                .ok_or_else(|| anyhow::anyhow!("missing dpkg package"))?;
            match state {
                Some("installed") => {
                    let version = version
                        .filter(|v| !v.is_empty())
                        .ok_or_else(|| anyhow::anyhow!("missing installed version"))?;
                    out.push(pkg(p, "Debian", name, version, "UNSUPPORTED"));
                }
                Some(
                    "not-installed" | "config-files" | "half-installed" | "unpacked"
                    | "half-configured" | "triggers-awaited" | "triggers-pending",
                ) => (),
                _ => anyhow::bail!("invalid current dpkg state"),
            }
        } else if line.starts_with([' ', '\t']) {
            ensure!(
                previous == Some(false),
                "unexpected dpkg field continuation"
            );
        } else {
            let (key, value) = line
                .split_once(':')
                .ok_or_else(|| anyhow::anyhow!("invalid dpkg field"))?;
            ensure!(
                !key.is_empty() && key.bytes().all(|c| c.is_ascii_graphic()),
                "invalid dpkg field name"
            );
            let index = ["Package", "Status", "Version"]
                .iter()
                .position(|k| key.eq_ignore_ascii_case(k));
            previous = Some(index.is_some());
            if let Some(i) = index {
                ensure!(
                    fields[i].replace(value.trim_matches([' ', '\t'])).is_none(),
                    "duplicate dpkg inventory field"
                );
            }
        }
    }
    Ok(out)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn scan(s: &str) -> Result<Vec<InstalledPackage>> {
        parse(Path::new("/var/lib/dpkg/status"), s)
    }
    #[test]
    fn current_state_not_requested_action() {
        for status in [
            "install ok installed",
            "hold ok installed",
            "deinstall ok installed",
            "install reinstreq installed",
        ] {
            let rows = scan(&format!(
                "Package: alpha\nStatus: {status}\nVersion: 1:2.0~rc1-3\n"
            ))
            .unwrap();
            assert_eq!(rows.len(), 1, "{status}");
            assert_eq!(rows[0].version, "1:2.0~rc1-3");
        }
        for state in [
            "config-files",
            "unpacked",
            "half-installed",
            "half-configured",
            "triggers-awaited",
            "triggers-pending",
            "not-installed",
        ] {
            assert!(
                scan(&format!("Package: alpha\nStatus: deinstall ok {state}\n"))
                    .unwrap()
                    .is_empty()
            );
        }
    }
    #[test]
    fn paragraphs_continuations_and_multiarch() {
        let row = "package:\talpha\r\nDescription: benign\r\n Status: deinstall ok config-files\r\nSTATUS: hold   ok installed\r\nversion: 2\r\nArchitecture: ";
        let rows = scan(&format!("{row}amd64\r\n\r\n{row}i386\r\n")).unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|p| p.package_name == "alpha"
            && p.version == "2"
            && p.version_scheme == "UNSUPPORTED"));
    }
    #[test]
    fn broken_records_are_not_empty_success() {
        for s in [
            "Package: alpha\n",
            "Package: alpha\nStatus: install ok installed",
            "Package: alpha\nStatus: install ok future",
            "Package: alpha\nStatus: install ok installed\nVersion: 1\nVERSION: 2",
            "Package: alpha\nStatus: installed\nVersion: 1",
        ] {
            assert!(scan(s).is_err());
        }
    }
}
