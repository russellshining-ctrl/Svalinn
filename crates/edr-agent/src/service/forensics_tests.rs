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
    assert!(!svc.host.active.lock().unwrap().contains_key(&isolation_id));
    let now = chrono::Utc::now().timestamp();
    let origin = Observation {
        at: now - 30,
        pid: 1001,
        instance: Some(1),
        parent_instance: None,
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
    crate::behavior_pid(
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
        crate::Actor {
            birth: Some(2),
            parent_birth: Some(1),
            ..Default::default()
        },
    )?;
    let at = chrono::Utc::now().timestamp();
    let mut e = Observation {
        at,
        instance: Some(2),
        parent_instance: Some(1),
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
    assert_eq!(
        svc.host.active.lock().unwrap().get(&id),
        Some(&s.proposal.expires_at)
    );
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
                limit: 1,
                from_ts: None,
                to_ts: None,
                pid: None,
                keyword: None,
            }
        )?["dropped"],
        0
    );
    let health = client(&store, Command::GetSensorHealth {})?;
    assert!(Uuid::parse_str(health["session"].as_str().unwrap()).is_ok());
    let before = health["dropped"].as_u64().unwrap();
    svc.source_gap(2);
    assert_eq!(
        client(&store, Command::GetSensorHealth {})?["dropped"],
        before + 2
    );
    assert_eq!(
        client(
            &store,
            Command::QueryTelemetry {
                before: i64::MAX,
                limit: 1,
                from_ts: None,
                to_ts: None,
                pid: None,
                keyword: None,
            }
        )?["dropped"],
        before + 2
    );
    assert_eq!(
        client(&store, Command::ListQuarantine { limit: 100 })?["items"],
        serde_json::json!([])
    );
    #[cfg(windows)]
    {
        svc.registry_gap_counter()
            .unwrap()
            .fetch_add(3, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(
            client(&store, Command::GetSensorHealth {})?["dropped"],
            before + 5
        );
        assert_eq!(
            client(
                &store,
                Command::QueryTelemetry {
                    before: i64::MAX,
                    limit: 1,
                    from_ts: None,
                    to_ts: None,
                    pid: None,
                    keyword: None,
                }
            )?["dropped"],
            before + 5
        );
        assert_eq!(
            client(&store, Command::GetProcessEvidenceHealth {})?["dropped"],
            before + 2
        );
    }
    // Real approved quarantine fixture; drill a scratch copy, then flip exactly one byte in the test vault.
    let path = root.join("fixture.txt");
    fs::write(&path, b"benign fixture")?;
    let q = svc.propose(&path, &vault::digest(&path)?)?;
    client(&store, Command::ApproveProposal { proposal_id: q })?;
    assert!(!svc.host.active.lock().unwrap().contains_key(&q));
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

fn fixture(ttl: u16, daemon: bool) -> Result<(tempfile::TempDir, Service)> {
    let temp = tempfile::tempdir()?;
    let base = temp.path().canonicalize()?;
    for name in ["store", "root", "vault"] {
        fs::create_dir(base.join(name))?;
    }
    let svc = Service::start(
        &base.join("store"),
        &base.join("root"),
        Some(&base.join("vault")),
        ttl,
        daemon,
    )?;
    Ok((temp, svc))
}

#[test]
fn cached_expiry_skips_ledger_until_due_then_persists_expired() -> Result<()> {
    let (_tmp, mut svc) = fixture(2, false)?;
    // Drive the production tick handler explicitly; there must be no competing timer.
    svc.stop.take().unwrap().send(()).unwrap();
    svc.thread.take().unwrap().join().unwrap();
    let h = &svc.host;
    let id = svc.propose(&h.root.join("fixture"), &"a".repeat(64))?;
    let expires = h.active.lock().unwrap()[&id];
    let ledger = h.ledger.join(format!("{id}.jsonl"));
    let saved = ledger.with_extension("held");
    fs::rename(&ledger, &saved)?;
    // A direct list detects the absent signed stream. A non-due tick must not read it.
    h.expire_due(expires - chrono::TimeDelta::nanoseconds(1))?;
    assert_eq!(h.list(0), Err(Code::AuditTamperDetected));
    fs::rename(saved, &ledger)?;
    let before = fs::read(&ledger)?;
    if let Ok(wait) = (expires - chrono::Utc::now()).to_std() {
        thread::sleep(wait);
    }
    h.expire_due(expires)?;
    // Verify physical append before get(): get() itself is able to expire a record.
    let after = fs::read(&ledger)?;
    assert!(after.starts_with(&before) && after.len() > before.len());
    assert!(!h.active.lock().unwrap().contains_key(&id));
    assert_eq!(h.store.get(id)?.status, ProposalStatus::Expired);
    h.store.verify_ledger()?;
    Ok(())
}

#[test]
fn shutdown_joins_network_then_drill_before_returning() -> Result<()> {
    let (_tmp, svc) = fixture(300, false)?;
    let h = svc.host.clone();
    let gated = |slot: &Worker| {
        let (release, wait) = mpsc::channel::<()>();
        *slot.lock().unwrap() = Some(thread::spawn(move || {
            let _ = wait.recv();
        }));
        release
    };
    let net = gated(&h.network_thread);
    let drill = gated(&h.drill_thread);
    let (done, stopped) = mpsc::channel();
    let shutdown = thread::spawn(move || {
        drop(svc);
        done.send(()).unwrap();
    });
    let wait_for_join = |slot: &Worker| -> Result<()> {
        let start = Instant::now();
        while slot.lock().unwrap().is_some() {
            anyhow::ensure!(
                start.elapsed() < Duration::from_secs(10),
                "worker never taken for join"
            );
            thread::yield_now();
        }
        Ok(())
    };
    wait_for_join(&h.network_thread)?;
    assert!(h.drill_thread.lock().unwrap().is_some());
    assert!(matches!(stopped.try_recv(), Err(mpsc::TryRecvError::Empty)));
    net.send(())?;
    wait_for_join(&h.drill_thread)?;
    // If the final join is missing, shutdown returns while drill is still blocked.
    assert!(matches!(
        stopped.recv_timeout(Duration::from_millis(100)),
        Err(mpsc::RecvTimeoutError::Timeout)
    ));
    drill.send(())?;
    stopped.recv_timeout(Duration::from_secs(10))?;
    shutdown.join().unwrap();
    Ok(())
}

#[test]
fn ipc_distinguishes_failed_execution_and_invalid_queries_from_disconnect() -> Result<()> {
    let (_tmp, svc) = fixture(300, true)?;
    let h = &svc.host;
    let call = |c| {
        runtime()
            .unwrap()
            .block_on(edr_ipc::call(&endpoint(&h.intel).unwrap(), 1, &c))
    };
    let path = h.root.join("canary.txt");
    fs::write(&path, b"keep this fixture")?;
    let id = svc.propose(&path, &vault::digest(&path)?)?;
    // Existing case directory makes isolate fail before it can move the target.
    fs::create_dir(h.vault.as_ref().unwrap().join(id.to_string()))?;
    assert_eq!(
        call(Command::ApproveProposal { proposal_id: id }),
        Err(Code::ExecutionFailed)
    );
    assert_eq!(h.store.get(id)?.status, ProposalStatus::Failed);
    assert!(!h.active.lock().unwrap().contains_key(&id));
    assert_eq!(fs::read(path)?, b"keep this fixture");
    for c in [
        Command::QueryTelemetry {
            before: 0,
            limit: 1,
            from_ts: None,
            to_ts: None,
            pid: None,
            keyword: None,
        },
        Command::GetAttackChain {
            incident_id: id,
            before: i64::MAX,
            limit: 1,
        },
        Command::SetIncidentFeedback {
            incident_id: id,
            false_positive: true,
        },
    ] {
        assert_eq!(call(c), Err(Code::IpcInvalidParams));
    }
    // A storage/inventory error is distinct from an invalid query and a disconnect.
    fs::rename(
        h.vault.as_ref().unwrap(),
        h.intel.join("offline-fixture-vault"),
    )?;
    assert_eq!(
        call(Command::ListQuarantine { limit: 1 }),
        Err(Code::InternalError)
    );
    assert!(matches!(
        call(Command::GetSensorHealth {}),
        Ok(Reply::SensorHealth { .. })
    ));
    h.store.verify_ledger()?;
    Ok(())
}

#[test]
fn network_slot_rejects_overlap_without_approving_then_reaps_finished_worker() -> Result<()> {
    let (_tmp, svc) = fixture(300, true)?;
    let h = &svc.host;
    let net = &h.forensics.as_ref().unwrap().net;
    net.lock().unwrap().enable_fixture();
    let Reply::HostProposal { proposal_id } = h.handle(&Command::IsolateHostNetwork {
        auto_rollback_secs: 300,
    })?
    else {
        panic!("missing proposal");
    };
    let (release, wait) = mpsc::channel::<()>();
    *h.network_thread.lock().unwrap() = Some(thread::spawn(move || {
        let _ = wait.recv();
    }));
    let confirm = Command::ConfirmHostAction { proposal_id };
    assert_eq!(h.handle(&confirm), Err(Code::NetworkBusy));
    assert_eq!(h.store.get(proposal_id)?.status, ProposalStatus::Pending);
    assert!(!net.lock().unwrap().needs_reconcile(i64::MAX));
    release.send(())?;
    let start = Instant::now();
    while !h
        .network_thread
        .lock()
        .unwrap()
        .as_ref()
        .unwrap()
        .is_finished()
    {
        anyhow::ensure!(
            start.elapsed() < Duration::from_secs(10),
            "fixture worker did not finish"
        );
        thread::yield_now();
    }
    h.handle(&confirm)?;
    join_worker(&h.network_thread);
    // Unit-test native adapter always fails: approval/claim must still be durable,
    // but no real firewall rule or scheduled task can be created.
    assert_eq!(h.store.get(proposal_id)?.status, ProposalStatus::Failed);
    let until = net.lock().unwrap().until();
    assert!(until > 0);
    assert!(!net.lock().unwrap().needs_reconcile(until - 1));
    assert!(net.lock().unwrap().needs_reconcile(until));
    h.dispatch_reconcile(until - 1)?;
    assert!(h.network_thread.lock().unwrap().is_none());
    h.dispatch_reconcile(until)?;
    assert!(h.network_thread.lock().unwrap().is_some());
    Ok(())
}

#[test]
fn confirm_host_action_clears_slot_on_approve_failure_and_reports_network_busy() -> Result<()> {
    let (_tmp, svc) = fixture(300, true)?;
    let h = &svc.host;
    let net = &h.forensics.as_ref().unwrap().net;
    net.lock().unwrap().enable_fixture();

    // Holding f.net lock returns NetworkBusy (not IpcUnavailable) on proposal creation.
    let guard = net.lock().unwrap();
    assert_eq!(
        h.handle(&Command::IsolateHostNetwork {
            auto_rollback_secs: 300,
        }),
        Err(Code::NetworkBusy)
    );
    drop(guard);

    // A proposal whose binding drifts fails inside store.approve() after spawning the worker;
    // the worker must be joined and the slot cleared immediately.
    let stale = ActionProposal::new(
        ActionType::IsolateHostNetwork,
        "isolate:300".into(),
        "0".repeat(64),
        "HOST_ISOLATION".into(),
        "Stale binding fixture.".into(),
        true,
    )?;
    let stale_id = h.store.create(stale)?.proposal.proposal_id;
    h.active
        .lock()
        .unwrap()
        .insert(stale_id, h.store.get(stale_id)?.proposal.expires_at);
    assert_eq!(
        h.handle(&Command::ConfirmHostAction {
            proposal_id: stale_id
        }),
        Err(Code::TargetDrift)
    );
    assert!(h.network_thread.lock().unwrap().is_none());
    assert!(!h.active.lock().unwrap().contains_key(&stale_id));
    Ok(())
}

#[test]
fn expire_due_only_verifies_due_proposals() -> Result<()> {
    let (_tmp, mut svc) = fixture(2, false)?;
    svc.stop.take().unwrap().send(()).unwrap();
    svc.thread.take().unwrap().join().unwrap();
    let h = &svc.host;
    let due_id = svc.propose(&h.root.join("due"), &"a".repeat(64))?;
    let due_at = h.active.lock().unwrap()[&due_id];
    let later = ActionProposal::new(
        ActionType::QuarantineFile,
        h.root.join("later").to_str().unwrap().into(),
        "b".repeat(64),
        "FILE_DETECTION".into(),
        "Later expiry fixture.".into(),
        true,
    )?;
    let later_id = h.store.create(later)?.proposal.proposal_id;
    let later_at = h.store.get(later_id)?.proposal.expires_at;
    h.active.lock().unwrap().insert(later_id, later_at);
    assert!(later_at > due_at);

    // Hide the non-due proposal stream: expiring due_id must not read later_id.
    let later_ledger = h.ledger.join(format!("{later_id}.jsonl"));
    let saved = later_ledger.with_extension("held");
    fs::rename(&later_ledger, &saved)?;
    if let Ok(wait) = (due_at - chrono::Utc::now()).to_std() {
        thread::sleep(wait);
    }
    h.expire_due(due_at)?;
    assert!(!h.active.lock().unwrap().contains_key(&due_id));
    assert!(h.active.lock().unwrap().contains_key(&later_id));
    fs::rename(saved, &later_ledger)?;
    assert_eq!(h.store.get(due_id)?.status, ProposalStatus::Expired);
    assert_eq!(h.store.get(later_id)?.status, ProposalStatus::Pending);
    h.store.verify_ledger()?;
    Ok(())
}

#[test]
fn filtered_telemetry_approval_allowlist_and_reject_with_feedback() -> Result<()> {
    let (_tmp, mut svc) = fixture(300, true)?;
    svc.stop.take().unwrap().send(()).unwrap();
    svc.thread.take().unwrap().join().unwrap();
    let h = &svc.host;
    let f = h.forensics.as_ref().unwrap();
    let now = chrono::Utc::now().timestamp();

    // 1. Append two distinct observations and verify filtered telemetry queries.
    let obs_a = edr_behavior::chain::Observation {
        at: now - 30,
        kind: edr_behavior::chain::Kind::Process,
        pid: 4100,
        ppid: 1200,
        instance: Some(11),
        parent_instance: Some(10),
        image: "powershell.exe".into(),
        parent: "winword.exe".into(),
        source: "etw".into(),
        context: "encoded script launch".into(),
        rule: "OFFICE_BROWSER_SHELL".into(),
        technique: "T1059.001".into(),
        weight: 80,
    };
    let obs_b = edr_behavior::chain::Observation {
        at: now - 5,
        kind: edr_behavior::chain::Kind::Config,
        pid: 5200,
        ppid: 1200,
        instance: Some(12),
        parent_instance: Some(10),
        image: "reg.exe".into(),
        parent: "cmd.exe".into(),
        source: "etw".into(),
        context: "RunOnce startup key".into(),
        rule: "AUTOSTART_CHANGE".into(),
        technique: "T1547.001".into(),
        weight: 60,
    };
    let (inc_a, _) = f.db.lock().unwrap().append(&obs_a, now)?;
    let _ = f.db.lock().unwrap().append(&obs_b, now)?;

    let Reply::Telemetry { rows: by_kw, .. } = h
        .handle(&Command::QueryTelemetry {
            before: i64::MAX,
            limit: 10,
            from_ts: Some(now - 60),
            to_ts: Some(now - 10),
            pid: Some(4100),
            keyword: Some("powershell".into()),
        })
        .unwrap()
    else {
        panic!("expected telemetry");
    };
    assert_eq!(by_kw.len(), 1);
    assert_eq!(by_kw[0].observation.pid, 4100);

    // 2. Precision context allowlist: wildcards/single-name rejected; valid proposal requires ConfirmHostAction.
    assert_eq!(
        h.handle(&Command::ProposeAllowlist {
            source: "etw".into(),
            image: "*.exe".into(),
            parent: "winword.exe".into(),
            rule: "OFFICE_BROWSER_SHELL".into(),
        }),
        Err(Code::IpcInvalidParams)
    );
    let Reply::HostProposal { proposal_id } = h
        .handle(&Command::ProposeAllowlist {
            source: "etw".into(),
            image: "powershell.exe".into(),
            parent: "winword.exe".into(),
            rule: "OFFICE_BROWSER_SHELL".into(),
        })
        .unwrap()
    else {
        panic!("expected host proposal");
    };
    // Zero-silent mutation: allow.json does not exist before ConfirmHostAction.
    assert!(!f.dir.join("allow.json").exists());
    assert_eq!(h.store.get(proposal_id)?.status, ProposalStatus::Pending);

    // Confirm applies allowlist atomically and suppresses scoring on matching future observation.
    let Reply::HostActionAccepted { proposal_id: done } = h
        .handle(&Command::ConfirmHostAction { proposal_id })
        .unwrap()
    else {
        panic!("expected accepted");
    };
    assert_eq!(done, proposal_id);
    assert!(f.dir.join("allow.json").is_file());
    assert_eq!(h.store.get(proposal_id)?.status, ProposalStatus::Executed);
    let (_, scored) = f.db.lock().unwrap().append(&obs_a, now)?;
    assert!(!scored, "confirmed allowlist must suppress scoring");

    // 3. RejectProposalWithFeedback rejects an incident proposal and records false-positive feedback.
    h.incident_proposal(inc_a, &obs_a)?;
    let inc_prop = inc_a;
    assert_eq!(h.store.get(inc_prop)?.status, ProposalStatus::Pending);
    let Reply::ProposalRejected { proposal_id: rej } = h
        .handle(&Command::RejectProposalWithFeedback {
            proposal_id: inc_prop,
            reason: "Benign macro workflow.".into(),
            mark_as_false_positive: true,
        })
        .unwrap()
    else {
        panic!("expected rejected");
    };
    assert_eq!(rej, inc_prop);
    assert_eq!(h.store.get(inc_prop)?.status, ProposalStatus::Rejected);
    let Reply::RuleFeedback { rules } = h.handle(&Command::GetRuleStats {}).unwrap() else {
        panic!("expected rule feedback");
    };
    assert!(
        rules
            .iter()
            .any(|(r, n, fp)| r == "OFFICE_BROWSER_SHELL" && *n == 1 && *fp == 1)
    );
    h.store.verify_ledger()?;
    Ok(())
}
