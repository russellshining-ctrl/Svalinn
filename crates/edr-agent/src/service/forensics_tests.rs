#![forbid(unsafe_code)]
use super::*;
use edr_behavior::chain::{Kind, Observation};
use std::time::{Duration, Instant};
#[test]
fn fileless_lineage_and_500_alert_storm_through_real_ipc() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let base = tmp.path().canonicalize()?;
    let store = base.join("store");
    let root = base.join("root");
    let vault = base.join("vault");
    for p in [&store, &root, &vault] {
        fs::create_dir(p)?
    }
    let svc = Service::start(&store, &root, Some(&vault), 300, true)?;
    // Only exercise the proposal/reject paths on this host; the OS adapter must not be called.
    svc.host
        .forensics
        .as_ref()
        .unwrap()
        .net
        .lock()
        .unwrap()
        .enable_fixture();
    assert!(
        client(
            &store,
            Command::IsolateHostNetwork {
                auto_rollback_secs: 0
            }
        )
        .is_err()
    );
    let offered = client(
        &store,
        Command::IsolateHostNetwork {
            auto_rollback_secs: 300,
        },
    )?;
    let isolation_id = Uuid::parse_str(offered["proposal_id"].as_str().unwrap())?;
    assert_eq!(
        svc.host.store.get(isolation_id)?.status,
        ProposalStatus::Pending
    );
    assert_eq!(
        client(&store, Command::GetHostIsolation {})?["state"],
        "Ready"
    );
    assert!(
        client(
            &store,
            Command::ApproveProposal {
                proposal_id: isolation_id
            }
        )
        .is_err()
    );
    client(
        &store,
        Command::RejectProposal {
            proposal_id: isolation_id,
            reason: "Fixture declined".into(),
        },
    )?;
    assert!(
        client(
            &store,
            Command::ConfirmHostAction {
                proposal_id: isolation_id
            }
        )
        .is_err()
    );
    assert_eq!(
        client(&store, Command::GetHostIsolation {})?["lease_until"],
        0
    );
    let now = chrono::Utc::now().timestamp();
    let origin = Observation {
        at: now - 30,
        pid: 1001,
        ppid: 0,
        kind: Kind::Process,
        image: "winword.exe".into(),
        parent: String::new(),
        context: String::new(),
        source: "fixture".into(),
        rule: String::new(),
        technique: String::new(),
        weight: 0,
    };
    svc.observe(origin.clone());
    let rules = edr_behavior::RuleSet::builtin()?;
    let mut log = crate::Log(None);
    crate::behavior(
        &rules,
        &edr_behavior::BehaviorEvent::ProcessSpawn {
            pid: 1002,
            ppid: 1001,
            child_name: "powershell.exe".into(),
            parent_name: "winword.exe".into(),
            exe_path: String::new(),
        },
        "fixture",
        &mut log,
        Some(&svc),
    )?;
    let at = chrono::Utc::now().timestamp();
    let mut e = Observation {
        at,
        pid: 1002,
        ppid: 1001,
        kind: Kind::Script,
        image: "powershell.exe".into(),
        technique: "T1059.001".into(),
        ..origin
    };
    svc.observe(e.clone());
    e.kind = Kind::Network;
    e.technique.clear();
    e.context = "192.0.2.5:443".into();
    svc.observe(e.clone());
    e.kind = Kind::Config;
    e.context = "Run key change (fixture)".into();
    e.rule = "AUTOSTART_CHANGE".into();
    e.technique = "T1547.001".into();
    e.weight = 70;
    for _ in 0..500 {
        svc.observe(e.clone())
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    let incident = loop {
        let v = client(&store, Command::ListIncidents { limit: 10 })?;
        if v["items"][0]["count"] == 504 {
            assert_eq!(v["items"].as_array().unwrap().len(), 1);
            break v["items"][0].clone();
        }
        anyhow::ensure!(Instant::now() < deadline, "did not drain storm: {v}");
        thread::sleep(Duration::from_millis(60))
    };
    assert_eq!(incident["risk"], "High-Critical");
    assert!(incident["dwell_secs"].as_i64().unwrap() >= 30);
    let id = Uuid::parse_str(incident["incident_id"].as_str().unwrap())?;
    let mut seq = i64::MAX;
    let mut rows = vec![];
    loop {
        let v = client(
            &store,
            Command::GetAttackChain {
                incident_id: id,
                before: seq,
                limit: 100,
            },
        )?;
        let page = v["rows"].as_array().unwrap();
        if page.is_empty() {
            break;
        }
        seq = page[0]["seq"].as_i64().unwrap();
        rows.extend(page.iter().cloned())
    }
    rows.sort_by_key(|r| r["seq"].as_i64());
    assert_eq!(rows.len(), 504);
    assert_eq!(rows[0]["observation"]["pid"], 1001);
    assert_eq!(rows[1]["tactic"], "TA0002");
    assert_eq!(rows[2]["observation"]["technique"], "T1059.001");
    assert_eq!(rows[3]["observation"]["kind"], "Network");
    assert_eq!(rows[4]["tactic"], "TA0003");
    let pending = client(&store, Command::ListProposals { limit: 100 })?;
    assert_eq!(pending["items"].as_array().unwrap().len(), 1);
    assert_eq!(pending["items"][0]["proposal_id"], id.to_string());
    let s = svc.host.store.get(id)?;
    assert_eq!(s.status, ProposalStatus::Pending);
    assert_eq!(s.proposal.action_type, ActionType::ReviewIncident);
    svc.host.store.verify_ledger()?;
    assert!(client(&store, Command::ConfirmHostAction { proposal_id: id }).is_err());
    assert!(client(&store, Command::ApproveProposal { proposal_id: id }).is_err());
    let feedback = client(
        &store,
        Command::SetIncidentFeedback {
            incident_id: id,
            false_positive: true,
        },
    )?;
    assert_eq!(
        feedback["rules"],
        serde_json::json!([["AUTOSTART_CHANGE", 1, 1], ["OFFICE_BROWSER_SHELL", 1, 1]])
    );
    assert_eq!(
        client(
            &store,
            Command::QueryTelemetry {
                before: i64::MAX,
                limit: 1
            }
        )?["dropped"],
        0
    );
    assert_eq!(
        client(&store, Command::ListQuarantine { limit: 100 })?["items"],
        serde_json::json!([])
    );
    // Real approved quarantine fixture; drill a scratch copy, then flip exactly one byte in the test vault.
    let path = root.join("fixture.txt");
    fs::write(&path, b"benign fixture")?;
    let q = svc.propose(&path, &vault::digest(&path)?)?;
    client(&store, Command::ApproveProposal { proposal_id: q })?;
    let wait_drill = || -> Result<serde_json::Value> {
        client(&store, Command::RunRestoreIntegrityDrill {})?;
        let t = Instant::now();
        loop {
            let v = client(&store, Command::GetRestoreDrill {})?;
            if v["state"] != "Running" {
                return Ok(v);
            }
            anyhow::ensure!(t.elapsed() < Duration::from_secs(30), "drill timeout");
            thread::sleep(Duration::from_millis(80))
        }
    };
    let inventory = client(&store, Command::ListQuarantine { limit: 100 })?;
    assert_eq!(inventory["items"].as_array().unwrap().len(), 1);
    assert_eq!(inventory["items"][0]["quarantine_id"], q.to_string());
    let good = wait_drill()?;
    assert_eq!(good["checked"], 1);
    assert_eq!(good["state"], "Complete");
    let backup = vault.join(q.to_string()).join("payload.blob");
    assert_eq!(fs::read(&backup)?, b"benign fixture");
    assert!(!path.exists());
    let mut b = fs::read(&backup)?;
    b[2] ^= 1;
    fs::write(&backup, &b)?;
    let bad = wait_drill()?;
    assert_eq!(bad["state"], "Failed");
    assert_eq!(bad["failed"], 1);
    assert_eq!(fs::read(backup)?, b);
    assert!(!path.exists());
    Ok(())
}
