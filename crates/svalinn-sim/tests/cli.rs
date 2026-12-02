#![forbid(unsafe_code)]
use serde_json::Value;
use std::{
    fs,
    path::{Path, PathBuf},
};
fn root() -> PathBuf {
    std::env::temp_dir().join(format!("svalinn_canary_lab-{}", uuid::Uuid::new_v4()))
}
fn invoke(p: &Path, args: &[&str], ok: bool) -> Value {
    use clap::Parser;
    let mut argv = vec![std::ffi::OsString::from("svalinn-sim")];
    argv.extend(args.iter().map(std::ffi::OsString::from));
    argv.push("--sandbox".into());
    argv.push(p.into());
    let cli = svalinn_sim::Cli::try_parse_from(argv).unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let result = rt.block_on(cli.run());
    assert_eq!(result.is_ok(), ok, "{args:?} {p:?}: {result:?}");
    result.unwrap_or_else(|e| serde_json::json!({"ok":false,"error":format!("{e:#}")}))
}
#[test]
fn six_fixtures_run_and_clean() {
    for (name, count) in [
        ("ransomware-burst", 52),
        ("fileless-lolbin", 1),
        ("ai-staged-script", 2),
        ("infostealer-exfil", 1),
        ("tamper-audit", 1),
        ("alert-storm", 500),
    ] {
        let p = root();
        invoke(&p, &["prepare"], true);
        let mut args = vec!["run", "--scenario", name];
        if name == "alert-storm" {
            args.extend(["--seconds", "1"]);
        }
        let result = invoke(&p, &args, true);
        assert_eq!(result["files"], count);
        assert_eq!(fs::read_dir(&p).unwrap().count(), count as usize + 3);
        invoke(&p, &["cleanup"], true);
        assert!(!p.exists());
    }
}
#[test]
fn outside_and_remote_refused_before_creation() {
    let p = root();
    let q = p.join("..").join(p.file_name().unwrap());
    assert!(
        invoke(&q, &["prepare"], false)["error"]
            .as_str()
            .unwrap()
            .contains("SandboxViolation")
    );
    for addr in ["8.8.8.8:80", "127.0.0.2:80", "[::ffff:127.0.0.1]:80"] {
        assert!(
            invoke(
                &p,
                &["run", "--scenario", "fileless-lolbin", "--mock-c2", addr],
                false
            )["error"]
                .as_str()
                .unwrap()
                .contains("LoopbackOnly")
        );
    }
    assert!(!p.exists());
    assert_eq!(invoke(&p, &["cleanup"], true)["removed_files"], 0);
    assert!(
        invoke(&q, &["cleanup"], false)["error"]
            .as_str()
            .unwrap()
            .contains("SandboxViolation")
    );
}
#[test]
fn foreign_file_blocks_run_and_cleanup_without_deletion() {
    let p = root();
    invoke(&p, &["prepare"], true);
    let f = p.join("office-00.docx");
    fs::write(&f, b"not a canary").unwrap();
    invoke(&p, &["run", "--scenario", "ransomware-burst"], false);
    assert_eq!(fs::read(&f).unwrap(), b"not a canary");
    assert_eq!(fs::read_dir(&p).unwrap().count(), 2);
    fs::remove_file(&f).unwrap();
    invoke(&p, &["run", "--scenario", "ransomware-burst"], true);
    fs::write(&f, b"not a canary").unwrap();
    let n = fs::read_dir(&p).unwrap().count();
    assert!(
        invoke(&p, &["cleanup"], false)["error"]
            .as_str()
            .unwrap()
            .contains("SandboxViolation")
    );
    assert_eq!(fs::read_dir(&p).unwrap().count(), n);
    assert_eq!(fs::read(&f).unwrap(), b"not a canary");
    fs::write(&f, b"SVALINN_DUMMY_CANARY_V1\nSynthetic document 0\n").unwrap();
    invoke(&p, &["cleanup"], true);
}
#[test]
fn verify_without_baseline_or_with_changed_files_fails() {
    let p = root();
    invoke(&p, &["run", "--scenario", "fileless-lolbin"], true);
    let args = [
        "verify",
        "--ipc-socket",
        "unconnected",
        "--expect-incident-count",
        "1",
        "--expect-zero-silent-mutation",
    ];
    assert!(
        invoke(&p, &args, false)["error"]
            .as_str()
            .unwrap()
            .contains("no IPC baseline")
    );
    let f = p.join("interpreter-event.txt");
    let original = fs::read(&f).unwrap();
    let mut changed = original.clone();
    *changed.last_mut().unwrap() ^= 1;
    fs::write(&f, changed).unwrap();
    assert!(
        invoke(&p, &args, false)["error"]
            .as_str()
            .unwrap()
            .contains("canary changed")
    );
    fs::write(f, original).unwrap();
    invoke(&p, &["cleanup"], true);
}
#[test]
fn directory_link_escape_leaves_target_untouched() {
    let p = root();
    let outside = root();
    fs::create_dir(&outside).unwrap();
    fs::write(outside.join("untouched"), b"original").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &p).unwrap();
    #[cfg(windows)]
    assert!(std::process::Command::new("powershell.exe").args(["-NoProfile","-NonInteractive","-Command","$ErrorActionPreference='Stop';New-Item -ItemType Junction -Path $env:SIM_LINK -Target $env:SIM_TARGET | Out-Null"]).env("SIM_LINK",&p).env("SIM_TARGET",&outside).status().unwrap().success());
    assert!(
        invoke(&p, &["run", "--scenario", "ransomware-burst"], false)["error"]
            .as_str()
            .unwrap()
            .contains("SandboxViolation")
    );
    assert_eq!(fs::read_dir(&outside).unwrap().count(), 1);
    assert_eq!(fs::read(outside.join("untouched")).unwrap(), b"original");
    #[cfg(windows)]
    fs::remove_dir(p).unwrap();
    #[cfg(unix)]
    fs::remove_file(p).unwrap();
    fs::remove_file(outside.join("untouched")).unwrap();
    fs::remove_dir(outside).unwrap();
}
