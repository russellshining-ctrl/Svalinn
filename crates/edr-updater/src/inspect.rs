//! Read-only inspection of the active verified threat-intelligence snapshot.
use crate::snapshot;
use anyhow::Result;
use edr_core::Manifest;
use rusqlite::{Connection, OpenFlags};
use std::{fs, path::Path};

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SnapshotStats {
    pub sequence: u64,
    pub built_at: String,
    pub expires_at: String,
    pub yara_count: u64,
    pub ioc_count: u64,
    pub cve_count: u64,
    pub kev_count: u64,
    pub critical_cve_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatRow {
    pub kind: String,
    pub id: String,
    pub score: String,
    pub severity: String,
    pub summary: String,
    pub source: String,
    pub updated_at: String,
}

fn open_ro(db: &Path) -> Result<Connection> {
    let c = Connection::open_with_flags(
        db,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    c.execute_batch("PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; PRAGMA temp_store=MEMORY;")?;
    Ok(c)
}

fn clean(s: &str, max: usize) -> String {
    s.chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
}

fn norm_severity(raw: Option<String>, cvss: Option<f64>, is_kev: bool) -> String {
    if let Some(s) = raw {
        let lower = s.trim().to_ascii_lowercase();
        match lower.as_str() {
            "critical" => return "Critical".into(),
            "high" => return "High".into(),
            "medium" | "moderate" => return "Medium".into(),
            "low" => return "Low".into(),
            "info" | "informational" => return "Info".into(),
            _ => {}
        }
    }
    if let Some(score) = cvss {
        if score >= 9.0 {
            return "Critical".into();
        }
        if score >= 7.0 {
            return "High".into();
        }
        if score >= 4.0 {
            return "Medium".into();
        }
        if score > 0.0 {
            return "Low".into();
        }
    }
    if is_kev { "High".into() } else { "Info".into() }
}

pub fn inspect(root: &Path) -> Result<Option<SnapshotStats>> {
    let Some(snap) = snapshot(root)? else {
        return Ok(None);
    };
    let (built_at, expires_at) = fs::read(snap.directory.join("manifest.json"))
        .ok()
        .and_then(|raw| Manifest::parse_contract(&raw).ok())
        .map(|m| (clean(&m.built_at, 64), clean(&m.expires_at, 64)))
        .unwrap_or_default();
    let c = open_ro(&snap.directory.join("threat_intel.sqlite"))?;
    let count = |sql: &str| -> Result<u64> {
        let n: i64 = c.query_row(sql, [], |r| r.get(0))?;
        Ok(u64::try_from(n).unwrap_or(0))
    };
    Ok(Some(SnapshotStats {
        sequence: snap.sequence,
        built_at,
        expires_at,
        yara_count: count("SELECT COUNT(*) FROM yara_rules_meta WHERE enabled = 1")?,
        ioc_count: count("SELECT COUNT(*) FROM iocs")?,
        cve_count: count("SELECT COUNT(*) FROM vulnerabilities")?,
        kev_count: count("SELECT COUNT(*) FROM vulnerabilities WHERE is_kev = 1")?,
        critical_cve_count: count(
            "SELECT COUNT(*) FROM vulnerabilities WHERE COALESCE(cvss_v4_score, cvss_v3_score, 0) >= 9.0",
        )?,
    }))
}

fn query_cves(c: &Connection, limit: usize) -> Result<Vec<ThreatRow>> {
    let mut stmt = c.prepare(
        "SELECT COALESCE(cve_id, vuln_id), vuln_id, cvss_v4_score, cvss_v3_score, severity, is_kev, kev_due_date, source, fetched_at
         FROM vulnerabilities
         ORDER BY is_kev DESC, COALESCE(cvss_v4_score, cvss_v3_score, 0) DESC, fetched_at DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([limit as i64], |r| {
        let primary: String = r.get(0)?;
        let vuln_id: String = r.get(1)?;
        let v4: Option<f64> = r.get(2)?;
        let v3: Option<f64> = r.get(3)?;
        let sev: Option<String> = r.get(4)?;
        let is_kev: i64 = r.get(5)?;
        let due: Option<String> = r.get(6)?;
        let source: String = r.get(7)?;
        let fetched: String = r.get(8)?;
        let cvss = v4.or(v3);
        let kev = is_kev != 0;
        let mut score = match (v4, v3) {
            (Some(s), _) => format!("CVSS v4 {s:.1}"),
            (None, Some(s)) => format!("CVSS v3 {s:.1}"),
            (None, None) => "CVSS —".into(),
        };
        if kev {
            score.push_str(" · KEV");
        }
        let mut summary = if primary != vuln_id {
            vuln_id
        } else {
            "Known vulnerability advisory".into()
        };
        if let Some(d) = due.filter(|d| !d.trim().is_empty()) {
            summary.push_str(&format!(" · KEV due {}", clean(&d, 24)));
        }
        Ok(ThreatRow {
            kind: "Cve".into(),
            id: clean(&primary, 128),
            score: clean(&score, 64),
            severity: norm_severity(sev, cvss, kev),
            summary: clean(&summary, 240),
            source: clean(&source, 64),
            updated_at: clean(&fetched, 32),
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn query_yara(c: &Connection, limit: usize) -> Result<Vec<ThreatRow>> {
    let mut stmt = c.prepare(
        "SELECT namespace, rule_name, severity, malware_family, mitre_attack, source, fetched_at
         FROM yara_rules_meta
         WHERE enabled = 1
         ORDER BY fetched_at DESC, rule_name ASC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([limit as i64], |r| {
        let ns: String = r.get(0)?;
        let name: String = r.get(1)?;
        let sev: Option<String> = r.get(2)?;
        let family: Option<String> = r.get(3)?;
        let mitre: Option<String> = r.get(4)?;
        let source: String = r.get(5)?;
        let fetched: String = r.get(6)?;
        let sev_norm = norm_severity(sev, None, false);
        let score = match mitre.filter(|m| !m.trim().is_empty()) {
            Some(m) => format!("{sev_norm} · {}", clean(&m, 24)),
            None => sev_norm.clone(),
        };
        let summary = match family.filter(|f| !f.trim().is_empty()) {
            Some(f) => format!("YARA signature · {f}"),
            None => "YARA virus signature rule".into(),
        };
        Ok(ThreatRow {
            kind: "Virus".into(),
            id: clean(&format!("{ns}:{name}"), 128),
            score: clean(&score, 64),
            severity: sev_norm,
            summary: clean(&summary, 240),
            source: clean(&source, 64),
            updated_at: clean(&fetched, 32),
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

fn query_iocs(c: &Connection, limit: usize) -> Result<Vec<ThreatRow>> {
    let mut stmt = c.prepare(
        "SELECT ioc_type, value, confidence, source, fetched_at
         FROM iocs
         ORDER BY fetched_at DESC, COALESCE(confidence, 0) DESC
         LIMIT ?1",
    )?;
    let rows = stmt.query_map([limit as i64], |r| {
        let kind: String = r.get(0)?;
        let val: String = r.get(1)?;
        let conf: Option<i64> = r.get(2)?;
        let source: String = r.get(3)?;
        let fetched: String = r.get(4)?;
        let score = match conf {
            Some(v) => format!("Conf {v}%"),
            None => kind.to_ascii_uppercase(),
        };
        let severity = match conf {
            Some(v) if v >= 85 => "High",
            Some(v) if v >= 50 => "Medium",
            _ => "Low",
        };
        let mut chars = val.chars();
        let head: String = chars.by_ref().take(28).collect();
        let short_val = if chars.next().is_some() {
            format!("{head}…")
        } else {
            head
        };
        Ok(ThreatRow {
            kind: "Ioc".into(),
            id: clean(&format!("{kind}:{short_val}"), 128),
            score: clean(&score, 64),
            severity: severity.into(),
            summary: clean(&val, 240),
            source: clean(&source, 64),
            updated_at: clean(&fetched, 32),
        })
    })?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

pub fn list_threats(root: &Path, kind: &str, limit: usize) -> Result<Vec<ThreatRow>> {
    let Some(snap) = snapshot(root)? else {
        return Ok(Vec::new());
    };
    let cap = limit.clamp(1, 100);
    let c = open_ro(&snap.directory.join("threat_intel.sqlite"))?;
    match kind {
        "Cve" => query_cves(&c, cap),
        "Virus" => query_yara(&c, cap),
        "Ioc" => query_iocs(&c, cap),
        _ => {
            let share = (cap / 3).max(1);
            let mut out = Vec::with_capacity(cap);
            out.extend(query_cves(&c, share)?);
            out.extend(query_yara(&c, share)?);
            out.extend(query_iocs(&c, cap.saturating_sub(out.len()))?);
            out.truncate(cap);
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf8_multibyte_ioc_url_truncates_safely() -> Result<()> {
        let c = Connection::open_in_memory()?;
        c.execute_batch(include_str!("../../../schema/threat_intel.sql"))?;
        let url = "https://惡意測試網域.example/下載路徑/病毒樣本檔案名稱.exe";
        c.execute(
            "INSERT INTO iocs(ioc_type,value,confidence,expires_at,source,source_id,fetched_at,source_license)
             VALUES('url',?1,90,NULL,'test','1','2026-12-03T00:00:00Z','test')",
            [url],
        )?;
        let rows = query_iocs(&c, 10)?;
        assert_eq!(rows.len(), 1);
        assert!(rows[0].id.starts_with("url:https://"));
        assert!(rows[0].id.ends_with('…'));
        assert_eq!(rows[0].summary, url);
        Ok(())
    }
}
