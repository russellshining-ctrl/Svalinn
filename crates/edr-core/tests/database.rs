use rusqlite::{Connection, Error, ErrorCode, Result};
fn build() -> Result<Connection> {
    let c = Connection::open_in_memory()?;
    c.execute_batch(include_str!("../../../schema/threat_intel.sql"))?;
    Ok(c)
}
#[test]
fn tables_keys_and_indexes() -> Result<()> {
    let c = build()?;
    let names = |query: &str| -> Result<Vec<String>> {
        c.prepare(query)?.query_map([], |r| r.get(0))?.collect()
    };
    assert_eq!(
        names("SELECT name FROM sqlite_schema WHERE type='table' ORDER BY name")?,
        [
            "db_meta",
            "iocs",
            "vuln_affected",
            "vulnerabilities",
            "yara_rules_meta"
        ]
    );
    for (idx, cols) in [
        ("idx_vuln_cve", "cve_id"),
        ("idx_vuln_kev", "is_kev"),
        ("idx_affected_purl", "ecosystem,package_name"),
        ("idx_affected_cpe", "cpe_vendor,cpe_product"),
    ] {
        assert_eq!(
            names(&format!(
                "SELECT name FROM pragma_index_info('{idx}') ORDER BY seqno"
            ))?
            .join(","),
            cols
        );
    }
    assert_eq!(
        names("SELECT name FROM pragma_table_list WHERE wr=1 ORDER BY name")?,
        ["db_meta", "iocs", "yara_rules_meta"]
    );
    assert_eq!(names("PRAGMA integrity_check")?, ["ok"]);
    Ok(())
}
#[test]
fn constraints_and_unknown_scores() -> Result<()> {
    let c = build()?;
    let insertion = "INSERT INTO vulnerabilities(vuln_id,source,source_id,fetched_at,source_license) VALUES('TEST','fixture','TEST','2026-01-01','MIT')";
    c.execute(insertion, [])?;
    assert!(
        c.query_row("SELECT cvss_v4_score FROM vulnerabilities", [], |r| r
            .get::<_, Option<f64>>(0))?
            .is_none()
    );
    for sql in [
        insertion,
        "UPDATE vulnerabilities SET cvss_v4_score=11",
        "INSERT INTO vuln_affected(vuln_id,version_scheme,unsupported_reason) VALUES('absent','unknown','fixture')",
        "INSERT INTO iocs VALUES('sha256','abc',100,NULL,'fixture','id','now','MIT')",
        "INSERT INTO yara_rules_meta VALUES('ns','rule',NULL,NULL,NULL,2,'fixture','id','now','MIT')",
    ] {
        let e = c.execute(sql, []).unwrap_err();
        assert!(
            matches!(e,Error::SqliteFailure(ref info,_) if info.code==ErrorCode::ConstraintViolation),
            "{sql}: {e}"
        );
    }
    c.execute("INSERT INTO iocs VALUES('url','https://example.invalid/A',100,NULL,'fixture','id','now','MIT')",[])?;
    assert_eq!(
        c.query_row("SELECT value FROM iocs", [], |r| r.get::<_, String>(0))?,
        "https://example.invalid/A"
    );
    Ok(())
}
