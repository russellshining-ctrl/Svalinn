use edr_behavior::{BehaviorEvent, OperatingSystem::*, RuleSet};

fn spawn(parent: &str, child: &str) -> BehaviorEvent {
    BehaviorEvent::ProcessSpawn {
        pid: 11,
        ppid: 10,
        parent_name: parent.into(),
        child_name: child.into(),
        exe_path: format!("/fixture/bin/{child}"),
    }
}
fn access(process: &str, path: &str) -> BehaviorEvent {
    BehaviorEvent::SensitivePathAccess {
        pid: 11,
        process_name: process.into(),
        path: path.into(),
        category: "credentials".into(),
    }
}
fn change(os: edr_behavior::OperatingSystem, target: &str) -> BehaviorEvent {
    BehaviorEvent::PersistenceChange {
        os,
        target: target.into(),
        detail: "changed in fixture".into(),
    }
}
fn write(path: &str) -> BehaviorEvent {
    BehaviorEvent::FileWritten {
        pid: 11,
        process_name: "fixture".into(),
        path: path.into(),
    }
}
fn check(r: &RuleSet, event: BehaviorEvent, code: &str, attack: &str, weight: u8) {
    let hits = r.evaluate(&event);
    assert_eq!(hits.len(), 1, "{event:?}");
    assert_eq!(
        (hits[0].reason_code, hits[0].attack_id, hits[0].weight),
        (code, attack, weight)
    );
    assert!(!hits[0].summary.is_empty());
}
fn quiet(r: &RuleSet, events: impl IntoIterator<Item = BehaviorEvent>) {
    for e in events {
        assert!(r.evaluate(&e).is_empty(), "{e:?}");
    }
}

#[test]
fn process_parent_and_child_are_both_required() {
    let r = RuleSet::builtin().unwrap();
    for (p, c) in [
        ("WINWORD.EXE", "PowerShell.EXE"),
        ("firefox", "sh"),
        ("Safari", "zsh"),
    ] {
        check(&r, spawn(p, c), "OFFICE_BROWSER_SHELL", "T1059", 65);
    }
    quiet(
        &r,
        [
            spawn("terminal", "sh"),
            spawn("excel.exe", "print.exe"),
            spawn("notfirefox", "bash"),
        ],
    );
}
#[test]
fn credential_exceptions_are_scoped_to_the_path_family() {
    let r = RuleSet::builtin().unwrap();
    for (p, path, id) in [
        ("fixture", r"C:\Users\Test\.ssh\id_test", "T1552.004"),
        ("chrome", "/home/test/.aws/credentials", "T1552"),
        (
            "ssh",
            "/home/test/.config/google-chrome/Default/Login Data",
            "T1555.003",
        ),
    ] {
        check(&r, access(p, path), "UNUSUAL_CREDENTIAL_ACCESS", id, 60);
    }
    quiet(
        &r,
        [
            access("ssh", "~/.ssh/config"),
            access("aws.exe", r"C:\Users\Test\.aws\config"),
            access(
                "chrome",
                "/home/test/.config/google-chrome/Default/Login Data",
            ),
            access("fixture", "/home/test/.ssh-backup/file"),
            access("fixture", "/docs/Login Data"),
        ],
    );
}
#[test]
fn persistence_checks_platform_and_location_together() {
    let r = RuleSet::builtin().unwrap();
    for (os, path, id) in [
        (
            Windows,
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
            "T1547.001",
        ),
        (
            Windows,
            r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce\Fixture",
            "T1547.001",
        ),
        (Linux, "/etc/crontab", "T1053.003"),
        (Linux, "/etc/cron.d/fixture", "T1053.003"),
        (
            Linux,
            "/home/test/.config/systemd/user/fixture.service",
            "T1543.002",
        ),
        (
            MacOs,
            "/Users/test/Library/LaunchAgents/org.test.plist",
            "T1543.001",
        ),
    ] {
        check(&r, change(os, path), "AUTOSTART_CHANGE", id, 70);
    }
    quiet(
        &r,
        [
            change(
                Windows,
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnceExtra",
            ),
            change(Windows, "/etc/cron.d/fixture"),
            change(Linux, "/backup/etc/cron.d/fixture"),
            change(
                Windows,
                r"HKCU\Archive\Software\Microsoft\Windows\CurrentVersion\Run",
            ),
            change(Linux, "/etc/cron.docs/test"),
            change(Linux, "/Users/test/Library/LaunchAgents/org.test.plist"),
            change(MacOs, "/Users/test/Library/LaunchAgents/notes.txt"),
        ],
    );
}
#[test]
fn file_drop_is_lower_weight_and_does_not_assert_execution() {
    let r = RuleSet::builtin().unwrap();
    for path in [
        r"C:\Users\Test\Downloads\fixture.PS1",
        "/tmp/test.sh",
        "/Users/test/Downloads/test.pkg",
    ] {
        check(&r, write(path), "RISKY_STAGED_FILE", "T1204.002", 25);
    }
    quiet(
        &r,
        [
            write("/tmp/readme.txt"),
            write("/opt/test.sh"),
            write("/downloads/test.exe.txt"),
            write("/notdownloads/test.exe"),
            access("fixture", "/tmp/test.sh"),
        ],
    );
}
