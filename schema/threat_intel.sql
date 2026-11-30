PRAGMA foreign_keys = ON;
BEGIN;
CREATE TABLE db_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) STRICT, WITHOUT ROWID;
CREATE TABLE vulnerabilities (
 vuln_id TEXT PRIMARY KEY, cve_id TEXT,
 cvss_v4_score REAL CHECK(cvss_v4_score BETWEEN 0 AND 10),
 cvss_v3_score REAL CHECK(cvss_v3_score BETWEEN 0 AND 10),
 severity TEXT, is_kev INTEGER NOT NULL DEFAULT 0 CHECK(is_kev IN (0,1)), kev_due_date TEXT,
 source TEXT NOT NULL, source_id TEXT NOT NULL, fetched_at TEXT NOT NULL, source_license TEXT NOT NULL
) STRICT;
CREATE INDEX idx_vuln_cve ON vulnerabilities(cve_id);
CREATE INDEX idx_vuln_kev ON vulnerabilities(is_kev);
CREATE TABLE vuln_affected (
 id INTEGER PRIMARY KEY, vuln_id TEXT NOT NULL REFERENCES vulnerabilities(vuln_id),
 ecosystem TEXT, package_name TEXT, cpe_vendor TEXT, cpe_product TEXT, version_scheme TEXT NOT NULL,
 introduced TEXT, fixed TEXT, last_affected TEXT, exact_version TEXT, unsupported_reason TEXT,
 CHECK ((ecosystem IS NOT NULL AND package_name IS NOT NULL) OR
        (cpe_vendor IS NOT NULL AND cpe_product IS NOT NULL) OR unsupported_reason IS NOT NULL),
 CHECK (fixed IS NULL OR last_affected IS NULL)
) STRICT;
CREATE INDEX idx_affected_purl ON vuln_affected(ecosystem,package_name);
CREATE INDEX idx_affected_cpe ON vuln_affected(cpe_vendor,cpe_product);
CREATE TABLE iocs (
 ioc_type TEXT NOT NULL CHECK(ioc_type IN ('sha256','imphash','domain','ip','url')),
 value TEXT NOT NULL CHECK(length(value)>0), confidence INTEGER CHECK(confidence BETWEEN 0 AND 100),
 expires_at TEXT, source TEXT NOT NULL, source_id TEXT NOT NULL, fetched_at TEXT NOT NULL, source_license TEXT NOT NULL,
 PRIMARY KEY(ioc_type,value),
 CHECK (ioc_type NOT IN ('sha256','imphash') OR
   (value NOT GLOB '*[^a-f0-9]*' AND length(value)=CASE ioc_type WHEN 'sha256' THEN 64 ELSE 32 END))
) STRICT, WITHOUT ROWID;
CREATE TABLE yara_rules_meta (
 namespace TEXT NOT NULL, rule_name TEXT NOT NULL, severity TEXT, malware_family TEXT,
 mitre_attack TEXT, enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
 source TEXT NOT NULL, source_id TEXT NOT NULL, fetched_at TEXT NOT NULL, source_license TEXT NOT NULL,
 PRIMARY KEY(namespace,rule_name)
) STRICT, WITHOUT ROWID;
PRAGMA user_version=1;
COMMIT;
