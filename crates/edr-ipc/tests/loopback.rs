#![forbid(unsafe_code)]

use edr_ipc::*;
use serde_json::{Value, json};
use tempfile::{TempDir, tempdir};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use uuid::Uuid;

fn endpoint() -> (TempDir, Endpoint) {
    let d = tempdir().unwrap();
    #[cfg(unix)]
    let ep = Endpoint::new(d.path().canonicalize().unwrap().join("private")).unwrap();
    #[cfg(windows)]
    let ep = Endpoint::new(&Uuid::new_v4().to_string()).unwrap();
    (d, ep)
}
fn status() -> Reply {
    Reply::Status {
        daemon_state: DaemonState::Running,
        intel_sequence: 7,
        pending_proposals: 1,
        resident_bytes: 4096,
    }
}
#[tokio::test]
async fn all_seven_methods_roundtrip_without_system_actions() {
    let (_d, e) = endpoint();
    let l = Listener::bind(&e).unwrap();
    let id = Uuid::new_v4();
    let q = Uuid::new_v4();
    let cases = [
        (Command::GetStatus {}, status()),
        (
            Command::ListProposals { limit: 1 },
            Reply::Proposals {
                items: vec![Proposal {
                    proposal_id: id,
                    status: State::Pending,
                    reason_code: "FIXTURE_MATCH".into(),
                    summary_en: "Fixture proposal.".into(),
                }],
            },
        ),
        (
            Command::ApproveProposal { proposal_id: id },
            Reply::ProposalApproved { proposal_id: id },
        ),
        (
            Command::RejectProposal {
                proposal_id: id,
                reason: "Not needed.".into(),
            },
            Reply::ProposalRejected { proposal_id: id },
        ),
        (
            Command::ListRecentAlerts {
                limit: 1,
                category: Some(Category::IocHit),
            },
            Reply::RecentAlerts {
                items: vec![Alert {
                    evidence: None,
                    alert_id: id,
                    category: Category::IocHit,
                    reason_code: "FIXTURE_MATCH".into(),
                    summary_en: "Fixture alert.".into(),
                }],
            },
        ),
        (
            Command::ListQuarantine { limit: 1 },
            Reply::Quarantine {
                items: vec![QuarantineItem {
                    quarantine_id: q,
                    summary_en: "Benign fixture.".into(),
                }],
            },
        ),
        (
            Command::RequestRestore { quarantine_id: q },
            Reply::RestoreRequested { proposal_id: id },
        ),
    ];
    for (i, (cmd, expected)) in cases.into_iter().enumerate() {
        let (server, client) = tokio::join!(
            serve_one(&l, |got| {
                assert_eq!(got, &cmd);
                Ok(expected.clone())
            }),
            call(&e, i as u64, &cmd)
        );
        server.unwrap();
        assert_eq!(client.unwrap(), expected);
    }
}
async fn bad_frame(l: &Listener, e: &Endpoint, len: u32, data: &[u8], c: Code, id: Value) {
    let client = async {
        let mut s = e.connect().await.unwrap();
        s.write_u32(len).await.unwrap();
        s.write_all(data).await.unwrap();
        let size = s.read_u32().await.unwrap();
        assert!(size < 1024);
        let mut out = vec![0; size as usize];
        s.read_exact(&mut out).await.unwrap();
        s.write_u8(6).await.unwrap();
        let v: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(v["jsonrpc"], "2.0");
        assert_eq!(v["id"], id);
        assert_eq!(v["error"]["data"], json!(c));
        assert_eq!(v["error"]["message"], c.message());
        assert!(v["error"]["code"].is_number());
    };
    let (r, ()) = tokio::join!(
        serve_one(l, |_| panic!("untrusted packet reached handler")),
        client
    );
    r.unwrap();
}
#[tokio::test]
async fn oversized_prefix_and_malformed_requests_never_reach_handler() {
    let (_d, e) = endpoint();
    let l = Listener::bind(&e).unwrap();
    bad_frame(
        &l,
        &e,
        MAX_MESSAGE_BYTES as u32 + 1,
        &[],
        Code::IpcMessageTooLarge,
        Value::Null,
    )
    .await;
    let cases = [
        ("{", Code::IpcMalformedJson, Value::Null),
        ("[]", Code::IpcInvalidRequest, Value::Null),
        (
            r#"["2.0",1,"GetStatus",{}]"#,
            Code::IpcInvalidRequest,
            Value::Null,
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"Typo","params":{}}"#,
            Code::IpcUnknownMethod,
            json!(1),
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"ListRecentAlerts","params":{"limit":101}}"#,
            Code::IpcInvalidParams,
            json!(1),
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"ListRecentAlerts","params":{"limit":0}}"#,
            Code::IpcInvalidParams,
            json!(1),
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"ListRecentAlerts","params":{"limit":1,"limit":2}}"#,
            Code::IpcInvalidParams,
            json!(1),
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"GetStatus","params":{"extra":1}}"#,
            Code::IpcInvalidParams,
            json!(1),
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"method":"ApproveProposal","params":{"proposal_id":"bad"}}"#,
            Code::IpcInvalidParams,
            json!(1),
        ),
        (
            r#"{"jsonrpc":"2.0","id":1,"id":2,"method":"GetStatus","params":{}}"#,
            Code::IpcInvalidRequest,
            Value::Null,
        ),
    ];
    for (input, c, id) in cases {
        bad_frame(&l, &e, input.len() as u32, input.as_bytes(), c, id).await;
    }
}
#[tokio::test]
async fn stalled_partial_frame_times_out_and_listener_remains_usable() {
    let (_d, e) = endpoint();
    let l = Listener::bind(&e).unwrap();
    bad_frame(&l, &e, 50, b"{", Code::IpcTimeout, Value::Null).await;
    let (r, c) = tokio::join!(
        serve_one(&l, |_| Ok(status())),
        call(&e, 9, &Command::GetStatus {})
    );
    r.unwrap();
    assert_eq!(c.unwrap(), status());
}
#[tokio::test]
async fn semantic_failures_are_not_reported_as_success() {
    let (_d, e) = endpoint();
    let l = Listener::bind(&e).unwrap();
    let cmd = Command::ListRecentAlerts {
        limit: 1,
        category: Some(Category::Behavior),
    };
    let bad = Alert {
        evidence: None,
        alert_id: Uuid::new_v4(),
        category: Category::IocHit,
        reason_code: "MATCH".into(),
        summary_en: "Fixture.".into(),
    };
    for (reply, expected) in [
        (
            Ok(Reply::RecentAlerts { items: vec![bad] }),
            Code::IpcInvalidResponse,
        ),
        (Ok(status()), Code::IpcInvalidResponse),
        (Err(Code::IpcUnauthorized), Code::IpcUnauthorized),
    ] {
        let (r, c) = tokio::join!(serve_one(&l, |_| reply), call(&e, 1, &cmd));
        r.unwrap();
        assert_eq!(c, Err(expected));
    }
}
#[cfg(windows)]
#[tokio::test]
async fn rejects_unc_paths_and_duplicate_pipe_listeners() {
    for n in [
        r"\\server\pipe\remote",
        r"\\.\pipe\raw",
        "dir/name",
        "a:b",
        "",
    ] {
        assert!(matches!(Endpoint::new(n), Err(Code::IpcUnsafeEndpoint)));
    }
    let (_d, e) = endpoint();
    let _first = Listener::bind(&e).unwrap();
    assert!(Listener::bind(&e).is_err());
}
#[cfg(unix)]
#[tokio::test]
async fn private_modes_no_symlink_traversal_and_no_unlink_of_other_objects() {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    let (d, e) = endpoint();
    let l = Listener::bind(&e).unwrap();
    let dir = e.path().parent().unwrap();
    let mode = |p: &std::path::Path| fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(dir), 0o700);
    assert_eq!(mode(e.path()), 0o600);
    assert!(Listener::bind(&e).is_err());
    let alias = d.path().canonicalize().unwrap().join("alias");
    symlink(dir, &alias).unwrap();
    assert!(matches!(
        Listener::bind(&Endpoint::new(&alias).unwrap()),
        Err(Code::IpcUnsafeEndpoint)
    ));
    assert!(matches!(
        Listener::bind(&Endpoint::new(alias.join("nested")).unwrap()),
        Err(Code::IpcUnsafeEndpoint)
    ));
    fs::remove_file(e.path()).unwrap();
    let marker = dir.join("marker");
    fs::write(&marker, b"safe").unwrap();
    symlink(&marker, e.path()).unwrap();
    assert!(matches!(e.connect().await, Err(Code::IpcUnsafeEndpoint)));
    drop(l);
    assert!(e.path().is_symlink());
    assert_eq!(fs::read(marker).unwrap(), b"safe");
    fs::remove_file(e.path()).unwrap();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(Listener::bind(&e), Err(Code::IpcUnsafeEndpoint)));
}

// Hold the sole waiting instance before accept installs its replacement.
// A concurrent decision must wait to connect, not fail or be replayed.
#[cfg(windows)]
#[tokio::test]
async fn busy_pipe_does_not_lose_or_replay_a_rejection() {
    let (_dir, endpoint) = endpoint();
    let listener = Listener::bind(&endpoint).unwrap();

    let id = Uuid::new_v4();
    let command = Command::RejectProposal {
        proposal_id: id,
        reason: "Operator rejected.".into(),
    };
    let first = call(&endpoint, 1, &Command::GetStatus {});
    let client = async {
        assert_eq!(
            call(&endpoint, 2, &command).await,
            Ok(Reply::ProposalRejected { proposal_id: id })
        );
    };
    let server = async {
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;
        serve_one(&listener, |got| {
            assert_eq!(got, &Command::GetStatus {});
            Ok(status())
        })
        .await
        .unwrap();
        serve_one(&listener, |got| {
            assert_eq!(got, &command);
            Ok(Reply::ProposalRejected { proposal_id: id })
        })
        .await
        .unwrap();
    };
    // Explicit poll order: status occupies the pipe before reject attempts to open.
    let (result, (), ()) = tokio::join!(biased; first, client, server);
    assert_eq!(result, Ok(status()));
}
