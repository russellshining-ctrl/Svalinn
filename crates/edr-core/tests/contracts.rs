use edr_core::*;
use serde_json::{Value, json};

fn fixture() -> Value {
    let artifact = |n: &str| json!({"name":n,"bytes":1,"sha256":"0".repeat(64)});
    json!({"manifest_version":1,"schema_version":1,"sequence":1,"built_at":"2026-01-01T00:00:00Z",
    "expires_at":"2027-01-01T00:00:00Z","yara_x_version":"1.25.0","artifacts":{
    "database":artifact("threat_intel.sqlite.zst"),"rules":artifact("yara_rules.tar.zst")}})
}
#[test]
fn valid_manifest_roundtrip() {
    let v = fixture();
    let m = Manifest::parse_contract(v.to_string().as_bytes()).unwrap();
    assert_eq!(serde_json::to_value(m).unwrap(), v);
}
#[test]
fn rejects_invalid_manifest_fields() {
    for (pointer, value) in [
        ("/sequence", json!(0)),
        ("/sequence", json!(9007199254740992u64)),
        ("/manifest_version", json!(2)),
        ("/schema_version", json!(0)),
        ("/artifacts/database/name", json!("../db")),
        ("/artifacts/rules/bytes", json!(67108865)),
        ("/artifacts/database/sha256", json!("A".repeat(64))),
        ("/expires_at", json!("2020-01-01T00:00:00Z")),
        ("/built_at", json!("2026-01-01T00:00:00+00:00")),
        ("/yara_x_version", json!("1.x.0")),
    ] {
        let mut v = fixture();
        *v.pointer_mut(pointer).unwrap() = value;
        assert!(
            Manifest::parse_contract(v.to_string().as_bytes()).is_err(),
            "{pointer}"
        );
    }
    let mut v = fixture();
    v["artifacts"]["compiled"] = Value::Null;
    assert!(Manifest::parse_contract(v.to_string().as_bytes()).is_err());
}
#[test]
fn rejects_duplicate_missing_unknown_and_oversized() {
    let raw = fixture().to_string();
    for v in [
        raw.replacen("\"sequence\":1", "\"sequence\":1,\"sequence\":2", 1),
        raw.replacen("\"bytes\":1", "\"bytes\":1,\"bytes\":2", 1),
        raw.replacen("\"sequence\":1", "\"other\":1", 1),
        format!("{}{}", " ".repeat(65536), raw),
    ] {
        assert!(Manifest::parse_contract(v.as_bytes()).is_err());
    }
}
#[test]
fn event_privacy_and_roundtrips() {
    let e = TelemetryEvent::ProcessStarted {
        pid: 12,
        ppid: None,
        name: "fixture".into(),
        exe_path: None,
        cmdline: Some("secret".into()),
    };
    let v = serde_json::to_value(e).unwrap();
    assert!(v.get("cmdline").is_none());
    let a:Alert=serde_json::from_value(json!({"category":"IocHit","severity":"Unknown","title":"fixture","alert_id":"00000000-0000-0000-0000-000000000001","timestamp":"2026-01-01T00:00:00Z","details_json":{},"references":[]})).unwrap();
    assert_eq!(
        a,
        serde_json::from_value(serde_json::to_value(&a).unwrap()).unwrap()
    );
    let p = InstalledPackage {
        target_os: "linux".into(),
        ecosystem: Some("cargo".into()),
        package_name: "fixture".into(),
        vendor: None,
        product: None,
        version: "1.0.0".into(),
        version_scheme: "semver".into(),
        source_path: "Cargo.lock".into(),
    };
    assert_eq!(
        p,
        serde_json::from_value(serde_json::to_value(&p).unwrap()).unwrap()
    );
}
#[test]
fn published_schema_matches_approved_contract() {
    let schema: Value =
        serde_json::from_str(include_str!("../../../schema/manifest-v1.json")).unwrap();
    let mut approved: Value =
        serde_json::from_str(include_str!("../../../docs/MANIFEST_V1_PROPOSAL.json")).unwrap();
    approved["title"] = schema["title"].clone();
    assert_eq!(schema, approved);
}
