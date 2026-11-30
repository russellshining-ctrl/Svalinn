use anyhow::{Result, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactEntry {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Artifacts {
    pub database: ArtifactEntry,
    pub rules: ArtifactEntry,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present_artifact"
    )]
    pub compiled: Option<ArtifactEntry>,
}
fn present_artifact<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<ArtifactEntry>, D::Error> {
    ArtifactEntry::deserialize(d).map(Some)
}
/// Wire format only. Parsing does not verify a signature or confer trust.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub manifest_version: u32,
    pub schema_version: u32,
    pub sequence: u64,
    pub built_at: String,
    pub expires_at: String,
    pub yara_x_version: String,
    pub artifacts: Artifacts,
}
impl Manifest {
    /// Updater must authenticate these exact bytes first, then check clock and rollback state separately.
    pub fn parse_contract(raw: &[u8]) -> Result<Self> {
        ensure!(raw.len() <= 65536, "manifest too large");
        let m: Self = serde_json::from_slice(raw)?;
        ensure!(
            m.manifest_version == 1 && m.schema_version == 1,
            "incompatible format"
        );
        ensure!(
            (1..=9007199254740991).contains(&m.sequence),
            "invalid sequence"
        );
        let utc = |s: &str| -> Result<DateTime<Utc>> {
            ensure!(
                s.len() <= 32 && s.ends_with('Z'),
                "UTC Z timestamp required"
            );
            Ok(DateTime::parse_from_rfc3339(s)?.to_utc())
        };
        ensure!(
            utc(&m.built_at)? < utc(&m.expires_at)?,
            "invalid validity period"
        );
        let v = &m.yara_x_version;
        ensure!(
            v.len() <= 32
                && v.split('.').count() == 3
                && v.split('.')
                    .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())),
            "invalid engine version"
        );
        let check = |a: &ArtifactEntry, n: &str| -> Result<()> {
            ensure!(
                a.name == n && (1..=67108864).contains(&a.bytes),
                "invalid artifact"
            );
            ensure!(
                a.sha256.len() == 64
                    && a.sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid hash"
            );
            Ok(())
        };
        check(&m.artifacts.database, "threat_intel.sqlite.zst")?;
        check(&m.artifacts.rules, "yara_rules.tar.zst")?;
        if let Some(a) = &m.artifacts.compiled {
            check(a, "yara_compiled")?;
        }
        Ok(m)
    }
}
