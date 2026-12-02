use super::*;
use crate::{ActionType, DEFAULT_TTL_SECONDS, MAX_RECORD_BYTES};
use tempfile::{TempDir, tempdir};

fn proposal() -> ActionProposal {
    ActionProposal::new(
        ActionType::QuarantineFile,
        "fixture/benign.txt".into(),
        "a".repeat(64),
        "FIXTURE_MATCH".into(),
        "Review the benign fixture.".into(),
        true,
    )
    .unwrap()
}
fn setup() -> (TempDir, ApprovalStore, ActionProposal) {
    let dir = tempdir().unwrap();
    let store = ApprovalStore::open(dir.path().join("private")).unwrap();
    let p = proposal();
    assert_eq!(
        store.create(p.clone()).unwrap().status,
        ProposalStatus::Pending
    );
    (dir, store, p)
}
fn codes(s: &ApprovalStore, id: Uuid) -> Vec<String> {
    fs::read_to_string(s.root.join(format!("{id}.jsonl")))
        .unwrap()
        .lines()
        .map(|line| {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            v["event"]["code"].as_str().unwrap().to_owned()
        })
        .collect()
}

#[test]
fn approval_and_outcomes_are_durable_and_audited() {
    let (_d, s, first) = setup();
    assert_eq!(
        (first.expires_at - first.created_at).num_seconds(),
        DEFAULT_TTL_SECONDS
    );
    for succeeded in [true, false] {
        let p = if succeeded {
            first.clone()
        } else {
            let p = proposal();
            s.create(p.clone()).unwrap();
            p
        };
        let id = p.proposal_id;
        assert!(matches!(
            s.begin_execution(id, &p.expected_state_hash),
            Err(Error::InvalidState)
        ));
        assert_eq!(
            s.approve(id, &p.expected_state_hash).unwrap().status,
            ProposalStatus::Approved
        );
        let token = s.begin_execution(id, &p.expected_state_hash).unwrap();
        assert!(matches!(
            s.begin_execution(id, &p.expected_state_hash),
            Err(Error::InvalidState)
        ));
        let out = token.finish(succeeded).unwrap();
        assert_eq!(
            out.status,
            if succeeded {
                ProposalStatus::Executed
            } else {
                ProposalStatus::Failed
            }
        );
        assert_eq!(ApprovalStore::open(&s.root).unwrap().get(id).unwrap(), out);
        assert_eq!(
            codes(&s, id),
            [
                "PROPOSAL_CREATED",
                "PROPOSAL_APPROVED",
                "EXECUTION_STARTED",
                if succeeded {
                    "EXECUTION_SUCCEEDED"
                } else {
                    "EXECUTION_FAILED"
                }
            ]
        );
    }
}

#[test]
fn rejection_is_final_and_cannot_be_overwritten() {
    let (_d, s, p) = setup();
    let id = p.proposal_id;
    assert_eq!(
        s.reject(id, "User declined.").unwrap().status,
        ProposalStatus::Rejected
    );
    assert_eq!(s.reject(id, "Again."), Err(Error::InvalidState));
    assert_eq!(
        s.approve(id, &p.expected_state_hash),
        Err(Error::InvalidState)
    );
    assert_eq!(s.create(p), Err(Error::AlreadyExists));
    assert_eq!(codes(&s, id), ["PROPOSAL_CREATED", "PROPOSAL_REJECTED"]);
    assert!(
        fs::read_to_string(s.root.join(format!("{id}.jsonl")))
            .unwrap()
            .contains("User declined.")
    );
}
#[test]
fn exact_deadline_expires_pending_and_unclaimed_approval() {
    let (_d, s, _) = setup();
    for command in [
        Command::Read,
        Command::Approve(""),
        Command::Reject("No."),
        Command::Begin(""),
    ] {
        let p = proposal();
        let id = p.proposal_id;
        s.create(p.clone()).unwrap();
        if matches!(command, Command::Begin(_)) {
            s.approve(id, &p.expected_state_hash).unwrap();
        }
        let read = matches!(command, Command::Read);
        let _lock = s.lock().unwrap();
        let r = s.access_locked(id, command, || p.expires_at);
        if read {
            assert_eq!(r.unwrap().status, ProposalStatus::Expired)
        } else {
            assert_eq!(r, Err(Error::Expired));
        }
        assert_eq!(
            s.access_locked(id, Command::Approve(&p.expected_state_hash), || p
                .expires_at),
            Err(Error::Expired)
        );
        assert_eq!(s.load(id).unwrap().snapshot.status, ProposalStatus::Expired);
        assert_eq!(codes(&s, id).last().unwrap(), "PROPOSAL_EXPIRED");
    }
}
#[test]
fn drift_at_either_check_is_terminal() {
    let (_d, s, _) = setup();
    for approved in [true, false] {
        let p = proposal();
        let id = p.proposal_id;
        s.create(p.clone()).unwrap();
        if approved {
            s.approve(id, &p.expected_state_hash).unwrap();
            assert!(matches!(
                s.begin_execution(id, &"b".repeat(64)),
                Err(Error::TargetDrift)
            ));
        } else {
            assert_eq!(s.approve(id, &"b".repeat(64)), Err(Error::TargetDrift));
        }
        assert_eq!(s.get(id).unwrap().status, ProposalStatus::Rejected);
        assert_eq!(
            s.approve(id, &p.expected_state_hash),
            Err(Error::InvalidState)
        );
        assert_eq!(codes(&s, id).last().unwrap(), "TARGET_DRIFT");
    }
}
#[test]
fn independent_handles_racing_have_exactly_one_winner() {
    let (_d, s, p) = setup();
    let other = ApprovalStore::open(&s.root).unwrap();
    let barrier = std::sync::Barrier::new(2);
    let run = |store: &ApprovalStore| {
        barrier.wait();
        store.approve(p.proposal_id, &p.expected_state_hash)
    };
    let results = std::thread::scope(|scope| {
        let t = scope.spawn(|| run(&other));
        [run(&s), t.join().unwrap()]
    });
    assert_eq!(results.iter().filter(|r| r.is_ok()).count(), 1);
    assert!(results.contains(&Err(Error::InvalidState)));
    let denied = fs::read_to_string(s.root.join("denied.jsonl")).unwrap();
    assert!(denied.contains("INVALID_PROPOSAL_STATE"));
}
#[test]
fn lost_execution_claim_stays_consumed_on_reopen() {
    let (_d, s, p) = setup();
    s.approve(p.proposal_id, &p.expected_state_hash).unwrap();
    {
        let _unused = s
            .begin_execution(p.proposal_id, &p.expected_state_hash)
            .unwrap();
    }
    let reopened = ApprovalStore::open(&s.root).unwrap();
    assert!(reopened.get(p.proposal_id).unwrap().execution_started);
    assert!(matches!(
        reopened.begin_execution(p.proposal_id, &p.expected_state_hash),
        Err(Error::InvalidState)
    ));
}
#[test]
fn corrupted_or_oversized_records_fail_closed_without_rewrite() {
    let (_d, s, p) = setup();
    let id = p.proposal_id;
    let path = s.root.join(format!("{id}.jsonl"));
    let good = fs::read(&path).unwrap();
    let mut invalid_transition = good.clone();
    let event = Entry {
        proposal_id: id,
        at: Utc::now(),
        event: Event::ExecutionSucceeded,
    };
    invalid_transition.extend(serde_json::to_vec(&event).unwrap());
    invalid_transition.push(b'\n');
    for (bytes, err) in [
        (b"{}\n".to_vec(), Error::AuditTamperDetected),
        (good[..good.len() - 1].to_vec(), Error::AuditTamperDetected),
        (invalid_transition, Error::AuditTamperDetected),
        (vec![0; MAX_RECORD_BYTES + 1], Error::AuditTamperDetected),
    ] {
        fs::write(&path, &bytes).unwrap();
        assert_eq!(s.approve(id, &p.expected_state_hash), Err(err));
        assert_eq!(fs::read(&path).unwrap(), bytes);
    }
    let other = Uuid::new_v4();
    fs::write(s.root.join(format!("{other}.jsonl")), good).unwrap();
    assert_eq!(s.get(other), Err(Error::AuditTamperDetected));
}
#[test]
fn invalid_fields_never_create_a_record() {
    let (_d, s, _) = setup();
    for change in [
        |p: &mut ActionProposal| p.reason_code = "not a code".into(),
        |p: &mut ActionProposal| p.expected_state_hash = "short".into(),
        |p: &mut ActionProposal| p.summary_en = "bad\nline".into(),
        |p: &mut ActionProposal| p.target = "x".repeat(4097),
        |p: &mut ActionProposal| p.expires_at = p.created_at,
    ] {
        let mut p = proposal();
        change(&mut p);
        let id = p.proposal_id;
        assert_eq!(s.create(p), Err(Error::InvalidProposal));
        assert_eq!(s.get(id), Err(Error::NotFound));
    }
}
#[cfg(unix)]
#[test]
fn unsafe_permissions_and_links_are_rejected() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let (d, s, p) = setup();
    let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&s.root), 0o700);
    assert_eq!(
        mode(&s.root.join(format!("{}.jsonl", p.proposal_id))),
        0o600
    );
    let other = Uuid::new_v4();
    symlink(
        s.root.join(format!("{}.jsonl", p.proposal_id)),
        s.root.join(format!("{other}.jsonl")),
    )
    .unwrap();
    assert_eq!(s.get(other), Err(Error::UnsafeStore));
    let alias = d.path().join("alias");
    symlink(&s.root, &alias).unwrap();
    assert!(matches!(
        ApprovalStore::open(alias),
        Err(Error::UnsafeStore)
    ));
    fs::set_permissions(&s.root, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        ApprovalStore::open(&s.root),
        Err(Error::UnsafeStore)
    ));
}
#[cfg(windows)]
#[test]
fn inherited_directory_acl_is_not_accepted_or_repaired() {
    let d = tempdir().unwrap();
    let path = d.path().join("inherited");
    fs::create_dir(&path).unwrap();
    assert!(matches!(ApprovalStore::open(path), Err(Error::UnsafeStore)));
}

#[test]
fn finishing_claim_tolerates_only_bounded_clock_rollback() {
    for (success, millis) in [(true, 4000), (false, 60000), (true, 60001)] {
        let (_d, s, p) = setup();
        let id = p.proposal_id;
        s.approve(id, &p.expected_state_hash).unwrap();
        let claim = s.begin_execution(id, &p.expected_state_hash).unwrap();
        let start = s.load(id).unwrap().last_at;
        let out =
            claim.finish_with_clock(success, || start - chrono::TimeDelta::milliseconds(millis));
        if millis > 60000 {
            assert_eq!(out, Err(Error::InvalidState));
            assert_eq!(codes(&s, id).last().unwrap(), "EXECUTION_STARTED");
        } else {
            let want = if success {
                ProposalStatus::Executed
            } else {
                ProposalStatus::Failed
            };
            assert_eq!(out.unwrap().status, want);
            assert_eq!(s.load(id).unwrap().last_at, start);
            assert_eq!(
                ApprovalStore::open(&s.root)
                    .unwrap()
                    .get(id)
                    .unwrap()
                    .status,
                want
            );
        }
        s.verify_ledger().unwrap();
    }
}

#[test]
fn hot_paths_check_only_touched_streams() {
    let (_d, s, bad) = setup();
    fs::write(
        s.root.join(format!("{}.jsonl", bad.proposal_id)),
        b"changed",
    )
    .unwrap();
    let p = proposal();
    let id = p.proposal_id;
    s.create(p.clone()).unwrap();
    s.get_many([id]).unwrap();
    s.approve(id, &p.expected_state_hash).unwrap();
    s.begin_execution(id, &p.expected_state_hash)
        .unwrap()
        .finish(true)
        .unwrap();
    assert_eq!(
        s.get_many([id, bad.proposal_id]),
        Err(Error::AuditTamperDetected)
    );
    assert_eq!(s.verify_ledger(), Err(Error::AuditTamperDetected));
}
