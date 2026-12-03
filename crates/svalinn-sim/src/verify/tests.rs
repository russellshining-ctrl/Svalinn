use super::*;
use edr_ipc::{Incident, Listener, TelemetryRow};
use serde_json::json;

// This is a protocol contract peer, not a claim about the sensor.
#[tokio::test]
async fn private_ipc_requires_attributed_rows_and_real_tags() {
    #[cfg(windows)]
    let path = Uuid::new_v4().to_string();
    #[cfg(unix)]
    let parent = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("sim-{}", Uuid::new_v4().simple()));
    #[cfg(unix)]
    let path = parent.join("ipc.sock").to_str().unwrap().to_owned();
    let listener = Listener::bind(&endpoint(&path).unwrap()).unwrap();
    let id = Uuid::new_v4();
    use std::sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    };
    let phase = Arc::new(AtomicU8::new(0));
    let peer_phase = phase.clone();
    let peer = tokio::spawn(async move {
        loop {
            edr_ipc::serve_one(&listener,|cmd|{
                let phase=peer_phase.load(Ordering::Relaxed);
                let native=phase>=3;
                let global=if native { 9 } else { 0 };
                let scoped=u64::from(phase==4);
                let row=|seq,tag|serde_json::from_value::<TelemetryRow>(json!({"seq":seq,"incident_id":id,"tactic":"","observation":{"at":22,"instance":777,"pid":17,"ppid":0,"kind":if native { "ProcessExit" } else { "File" },"image":"svalinn-sim","parent":"","source":if native { "win32_process_exit" } else { "contract-test" },"rule":"","technique":tag,"weight":70}})).unwrap();
                let n=if phase==0 || native{2i64}else{500};
                let pending=|proposal_id|edr_ipc::Proposal{proposal_id,status:State::Pending,reason_code:"INCIDENT_REVIEW".into(),summary_en:"Review this incident.".into()};
                Ok(match cmd {
                    Command::GetProcessEvidenceHealth{}=>Reply::SensorHealth{dropped:scoped,session:id,etw_active:Some(true)},
                    Command::GetSensorHealth{}=>Reply::SensorHealth{dropped:global,session:id,etw_active:Some(true)},
                    Command::QueryTelemetry{before,limit,..}=>Reply::Telemetry{rows:(1..=n.min(*before-1)).rev().take(*limit as usize).map(|i|row(i,if i==1{"T1059.001"}else{"T1027"})).collect(),dropped:global},
                    Command::GetHostIsolation{}=>Reply::HostControl{state:"Ready".into(),lease_until:0,detail:String::new()},
                    Command::ListQuarantine{..}=>Reply::Quarantine{items:vec![]},
                    Command::ListProposals{..}=>Reply::Proposals{items:match phase{0=>vec![],1=>vec![pending(id)],_=>vec![pending(id),pending(Uuid::new_v4())]}},
                    Command::GetAttackChain{..}=>Reply::AttackChainTimeline{incident:Incident{incident_id:id,first:22,last:22,dwell_secs:0,count:2,risk:"Medium".into()},rows:vec![row(2,"T1027")]},
                    _=>panic!("verifier issued unauthorized command: {cmd:?}"),
                })
            }).await.unwrap();
        }
    });
    let mut base = snapshot(&path, false).await.unwrap();
    base.watermark = 0;
    let mut r = Receipt {
        version: 1,
        scenario: Scenario::FilelessLolbin,
        start: 21,
        pid: 17,
        instance: Some(777),
        baseline: Some(base),
    };
    assert!(verify(&path, 1, true, &r, 23).await.is_ok());
    r.instance = Some(778);
    assert!(
        verify(&path, 1, true, &r, 23)
            .await
            .unwrap_err()
            .to_string()
            .contains("observed 0")
    );
    r.instance = Some(777);
    r.scenario = Scenario::NativeProcess;
    assert!(
        verify(&path, 1, true, &r, 23)
            .await
            .unwrap_err()
            .to_string()
            .contains("observed 0")
    );
    r.scenario = Scenario::FilelessLolbin;
    r.pid = 18;
    assert!(
        verify(&path, 1, true, &r, 23)
            .await
            .unwrap_err()
            .to_string()
            .contains("observed 0")
    );
    r.pid = 17;
    r.scenario = Scenario::AiStagedScript;
    assert!(
        verify(&path, 1, true, &r, 23)
            .await
            .unwrap_err()
            .to_string()
            .contains("missing daemon-observed technique")
    );
    r.scenario = Scenario::AlertStorm;
    assert!(
        verify(&path, 1, true, &r, 23)
            .await
            .unwrap_err()
            .to_string()
            .contains("insufficient sensor coverage")
    );
    phase.store(1, Ordering::Relaxed);
    let pass = verify(&path, 1, true, &r, 23).await.unwrap();
    assert_eq!(pass["matched_observations"], 500);
    phase.store(2, Ordering::Relaxed);
    assert!(
        verify(&path, 1, true, &r, 23)
            .await
            .unwrap_err()
            .to_string()
            .contains("one-to-one")
    );
    r.baseline.as_mut().unwrap().host.0 = "Isolated".into();
    assert!(
        verify(&path, 1, true, &r, 23)
            .await
            .unwrap_err()
            .to_string()
            .contains("isolation or quarantine changed")
    );
    let baseline = r.baseline.as_mut().unwrap();
    baseline.drops = 1;
    assert!(
        verify(&path, 1, true, &r, 23)
            .await
            .unwrap_err()
            .to_string()
            .contains("telemetry loss")
    );
    let baseline = r.baseline.as_mut().unwrap();
    baseline.drops = 0;
    baseline.session = Some(Uuid::new_v4());
    assert!(
        verify(&path, 1, true, &r, 23)
            .await
            .unwrap_err()
            .to_string()
            .contains("session changed")
    );
    #[cfg(windows)]
    {
        phase.store(0, Ordering::Relaxed);
        let mut scoped = snapshot(&path, true).await.unwrap();
        scoped.watermark = 0;
        r.baseline = Some(scoped);
        r.scenario = Scenario::NativeProcess;
        phase.store(3, Ordering::Relaxed); // global registry loss only
        assert!(verify(&path, 1, true, &r, 23).await.is_ok());
        r.instance = Some(999);
        assert!(
            verify(&path, 1, true, &r, 23)
                .await
                .unwrap_err()
                .to_string()
                .contains("observed 0")
        );
        r.instance = Some(777);
        phase.store(4, Ordering::Relaxed); // actual process or shared ingest loss
        assert!(
            verify(&path, 1, true, &r, 23)
                .await
                .unwrap_err()
                .to_string()
                .contains("telemetry loss")
        );
    }
    peer.abort();
    let _ = peer.await;
    #[cfg(unix)]
    {
        let sock = parent.join("ipc.sock");
        if sock.exists() {
            std::fs::remove_file(sock).unwrap();
        }
        std::fs::remove_dir(parent).unwrap();
    }
}
