use edr_behavior::{BehaviorEvent, OperatingSystem, RuleSet};

#[test]
fn builtin_sigma_rules_cover_dns_imageload_taskscheduler_and_network() {
    let rules = RuleSet::builtin().expect("builtin native + sigma rules");
    let summaries = rules.summaries();
    assert!(summaries.len() >= 9, "expected 5 native + 4 sigma rules");

    // 1. LOLBin DNS query to staging domain triggers SIGMA_DNS_LOLBIN_STAGING (T1071.004)
    let dns_hit = rules.evaluate(&BehaviorEvent::DnsQuery {
        pid: 4000,
        process_name: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe".into(),
        query_name: "payload.trycloudflare.com".into(),
    });
    assert!(
        dns_hit
            .iter()
            .any(|f| f.reason_code == "SIGMA_DNS_LOLBIN_STAGING" && f.attack_id == "T1071.004"),
        "{dns_hit:?}"
    );
    // Benign browser DNS query must not trigger
    assert!(
        rules
            .evaluate(&BehaviorEvent::DnsQuery {
                pid: 4001,
                process_name: "chrome.exe".into(),
                query_name: "payload.trycloudflare.com".into(),
            })
            .is_empty()
    );

    // 2. Office loading unmanaged CLR/PowerShell DLL triggers SIGMA_IMAGE_LOAD_SCRIPT_DLL
    let dll_hit = rules.evaluate(&BehaviorEvent::ImageLoad {
        pid: 4100,
        process_name: "WINWORD.EXE".into(),
        image_loaded: "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\clr.dll".into(),
    });
    assert!(
        dll_hit
            .iter()
            .any(|f| f.reason_code == "SIGMA_IMAGE_LOAD_SCRIPT_DLL" && f.attack_id == "T1059.001"),
        "{dll_hit:?}"
    );

    // 3. TaskScheduler registration triggers SIGMA_TASKSCHEDULER_PERSISTENCE, filters Microsoft/Windows/*
    let task_hit = rules.evaluate(&BehaviorEvent::PersistenceChange {
        os: OperatingSystem::Windows,
        target: "taskscheduler/UpdaterCheck".into(),
        detail: "task_registered".into(),
    });
    assert!(
        task_hit
            .iter()
            .any(|f| f.reason_code == "SIGMA_TASKSCHEDULER_PERSISTENCE"
                && f.attack_id == "T1053.005"),
        "{task_hit:?}"
    );
    let ms_task = rules.evaluate(&BehaviorEvent::PersistenceChange {
        os: OperatingSystem::Windows,
        target: "taskscheduler/microsoft/windows/WindowsUpdate/Scheduled Start".into(),
        detail: "task_registered".into(),
    });
    assert!(
        !ms_task
            .iter()
            .any(|f| f.reason_code == "SIGMA_TASKSCHEDULER_PERSISTENCE")
    );

    // 4. LOLBin outbound network connect triggers SIGMA_LOLBIN_NETWORK_CONNECT, excludes loopback
    let net_hit = rules.evaluate(&BehaviorEvent::NetworkConnect {
        pid: 4200,
        process_name: "certutil.exe".into(),
        dest_ip: "198.51.100.10".into(),
        dest_port: 443,
    });
    assert!(
        net_hit
            .iter()
            .any(|f| f.reason_code == "SIGMA_LOLBIN_NETWORK_CONNECT" && f.attack_id == "T1105"),
        "{net_hit:?}"
    );
    assert!(
        rules
            .evaluate(&BehaviorEvent::NetworkConnect {
                pid: 4200,
                process_name: "certutil.exe".into(),
                dest_ip: "127.0.0.1".into(),
                dest_port: 8080,
            })
            .is_empty()
    );
}

#[test]
fn sigma_boolean_conditions_quantifiers_modifiers_and_safety() {
    let custom = r#"
title: Custom Multi-Selection Quantifier Rule
id: custom-quant-01
description: Verifies 1 of selection*, |contains|all, wildcards, and not filter.
level: critical
tags:
  - attack.execution
  - attack.t1218.005
logsource:
  category: process_creation
detection:
  selection_a:
    Image|endswith:
      - /mshta.exe
    ParentImage|contains|all:
      - win
      - word
  selection_b:
    OriginalFileName: wscript*.exe
  filter_benign:
    Image|startswith: /trusted/
  condition: (1 of selection_*) and not filter_benign
"#;
    let mut set = RuleSet::from_yaml(&[]).unwrap();
    set.add_sigma_yaml(&[custom]).unwrap();

    let hit = set.evaluate(&BehaviorEvent::ProcessSpawn {
        pid: 99,
        ppid: 10,
        parent_name: "WINWORD.EXE".into(),
        child_name: "mshta.exe".into(),
        exe_path: "C:\\Windows\\System32\\mshta.exe".into(),
    });
    assert_eq!(hit.len(), 1);
    assert_eq!(hit[0].reason_code, "SIGMA_CUSTOM_QUANT_01");
    assert_eq!(hit[0].attack_id, "T1218.005");
    assert_eq!(hit[0].weight, 95);

    // Wildcard selection_b match
    let hit2 = set.evaluate(&BehaviorEvent::ProcessSpawn {
        pid: 100,
        ppid: 10,
        parent_name: "explorer.exe".into(),
        child_name: "wscript32.exe".into(),
        exe_path: "C:\\Windows\\System32\\wscript32.exe".into(),
    });
    assert_eq!(hit2.len(), 1);

    // Filtered out by filter_benign
    assert!(
        set.evaluate(&BehaviorEvent::ProcessSpawn {
            pid: 101,
            ppid: 10,
            parent_name: "WINWORD.EXE".into(),
            child_name: "mshta.exe".into(),
            exe_path: "/trusted/mshta.exe".into(),
        })
        .is_empty()
    );

    // Reject YAML anchors/aliases (anti-YAML-bomb) and unknown condition references
    let bomb = "title: Bomb\nlogsource:\n  category: dns_query\ndetection:\n  a: &a\n    QueryName: x\n  b: *a\n  condition: a\n";
    assert!(set.add_sigma_yaml(&[bomb]).is_err());

    let bad_cond = "title: Bad\nlogsource:\n  category: dns_query\ndetection:\n  sel:\n    QueryName: x\n  condition: missing_sel\n";
    assert!(set.add_sigma_yaml(&[bad_cond]).is_err());
}
