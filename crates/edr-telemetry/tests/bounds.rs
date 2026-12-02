#![forbid(unsafe_code)]
use anyhow::Result;
use edr_behavior::chain::{AllowContext, Kind, Observation};
use edr_telemetry::{DEFAULT_BYTES, DEFAULT_DAYS, Store};
fn obs(at: i64) -> Observation {
    Observation {
        at,
        pid: 24,
        ppid: 12,
        instance: None,
        parent_instance: None,
        kind: Kind::Script,
        image: "pwsh".into(),
        parent: "console".into(),
        source: "fixture".into(),
        rule: "TEST_RULE".into(),
        technique: "T1059.001".into(),
        context: String::new(),
        weight: 65,
    }
}
#[test]
fn retention_boundary_quota_restart_and_feedback() -> Result<()> {
    let t = tempfile::tempdir()?;
    let p = t.path().join("events.sqlite");
    let now = 40_000_000;
    assert_eq!(DEFAULT_DAYS, 90);
    assert!(Store::open(&p, 366, DEFAULT_BYTES, vec![]).is_err());
    let mut db = Store::open(&p, 90, 262144, vec![])?;
    let cutoff = now - 90 * 86400;
    assert!(db.append(&obs(cutoff - 1), now).is_err());
    let (old, _) = db.append(&obs(cutoff), now)?;
    assert_eq!(db.clean(now)?, 0);
    assert_eq!(db.clean(now + 1)?, 1);
    assert!(db.summary(old).is_err());
    for i in 0..850 {
        let mut e = obs(now);
        e.context = "x".repeat(128);
        e.pid = i + 1;
        db.append(&e, now)?;
    }
    let rows = db.query(None, i64::MAX, 100)?;
    let newest = rows[0].1;
    assert_eq!(rows[0].2.pid, 850);
    assert!(
        db.query(None, 120, 100)?.is_empty(),
        "old records reclaimed before crossing quota"
    );
    db.feedback(newest, true)?;
    db.feedback(newest, true)?;
    assert_eq!(db.stats()?, vec![("TEST_RULE".to_owned(), 1, 1)]);
    drop(db);
    assert!(std::fs::metadata(&p)?.len() <= 262144 / 3);
    let mut db = Store::open(&p, 365, 262144, vec![])?;
    assert_eq!(db.summary(newest)?.2, 1);
    assert!(db.append(&obs(now - 365 * 86400), now).is_ok());
    assert!(db.append(&obs(now - 365 * 86400 - 1), now).is_err());
    Ok(())
}
#[test]
fn exception_needs_all_context_and_preserves_raw_evidence() -> Result<()> {
    let t = tempfile::tempdir()?;
    let mut e = obs(100);
    let allow = AllowContext {
        source: e.source.clone(),
        rule: e.rule.clone(),
        image: e.image.clone(),
        parent: e.parent.clone(),
    };
    let mut db = Store::open(&t.path().join("data"), 90, DEFAULT_BYTES, vec![allow])?;
    assert!(!db.append(&e, 100)?.1);
    assert!(db.incidents(5)?.is_empty());
    assert_eq!(db.query(None, i64::MAX, 5)?[0].2.weight, 65);
    e.parent = "unexpected".into();
    assert!(db.append(&e, 100)?.1);
    Ok(())
}
