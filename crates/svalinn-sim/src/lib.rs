#![forbid(unsafe_code)]
mod lab;
mod scenario;
mod verify;
use anyhow::{Result, ensure};
use clap::{Parser, Subcommand};
use lab::Lab;
use scenario::Scenario;
use serde::{Deserialize, Serialize};
use std::{
    net::SocketAddr,
    path::PathBuf,
    time::{SystemTime, UNIX_EPOCH},
};

#[derive(Parser)]
#[command(about = "Development-only benign telemetry acceptance fixtures")]
pub struct Cli {
    #[command(subcommand)]
    command: Cmd,
}
#[derive(Subcommand)]
enum Cmd {
    Prepare {
        #[arg(long,default_value_os_t=lab::default_root())]
        sandbox: PathBuf,
    },
    Run {
        #[arg(long, value_enum)]
        scenario: Scenario,
        #[arg(long,default_value_os_t=lab::default_root())]
        sandbox: PathBuf,
        #[arg(long)]
        mock_c2: Option<SocketAddr>,
        #[arg(long,value_parser=clap::value_parser!(u8).range(1..=30))]
        seconds: Option<u8>,
        #[arg(long)]
        ipc_socket: Option<String>,
    },
    Verify {
        #[arg(long)]
        ipc_socket: String,
        #[arg(long)]
        expect_incident_count: usize,
        #[arg(long)]
        expect_zero_silent_mutation: bool,
        #[arg(long,default_value_os_t=lab::default_root())]
        sandbox: PathBuf,
    },
    Cleanup {
        #[arg(long,default_value_os_t=lab::default_root())]
        sandbox: PathBuf,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt {
    version: u8,
    scenario: Scenario,
    pid: u32,
    start: i64,
    baseline: Option<verify::Base>,
}
fn now() -> Result<i64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}
fn receipt(l: &Lab) -> Result<(Receipt, Vec<u8>)> {
    let bytes = l.read("run.json")?;
    let r: Receipt = serde_json::from_slice(&bytes)?;
    ensure!(
        r.version == 1 && r.pid > 0 && r.start >= 0 && serde_json::to_vec(&r)? == bytes,
        "SandboxViolation: invalid receipt"
    );
    Ok((r, bytes))
}
fn completed(l: &Lab, r: &Receipt) -> Result<i64> {
    let raw = l.read("complete.txt")?;
    let end: i64 = std::str::from_utf8(&raw)?.parse()?;
    ensure!(
        end >= r.start && end.to_string().as_bytes() == raw,
        "SandboxViolation: invalid end time"
    );
    Ok(end)
}
async fn execute(cmd: Cmd) -> Result<serde_json::Value> {
    match cmd {
        Cmd::Prepare { sandbox } => {
            Lab::prepare(&sandbox)?;
            Ok(serde_json::json!({"ok":true,"sandbox":sandbox}))
        }
        Cmd::Run {
            scenario,
            sandbox,
            mock_c2,
            seconds,
            ipc_socket,
        } => {
            if let Some(p) = mock_c2 {
                scenario::checked_peer(p)?;
                ensure!(
                    scenario.http().is_some(),
                    "scenario has no network operation"
                );
            }
            ensure!(
                seconds.is_none() || scenario == Scenario::AlertStorm,
                "--seconds is for alert-storm only"
            );
            let baseline = match ipc_socket {
                Some(s) => Some(verify::snapshot(&s).await?),
                None => None,
            };
            let lab = match std::fs::symlink_metadata(&sandbox) {
                Ok(_) => Lab::open(&sandbox, false)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Lab::prepare(&sandbox)?,
                Err(e) => return Err(e.into()),
            };
            let _guard = lab.acquire()?;
            ensure!(
                lab.names()? == [lab::OWNER],
                "SandboxViolation: not an empty, prepared lab"
            );
            let r = Receipt {
                version: 1,
                scenario,
                pid: std::process::id(),
                start: now()?,
                baseline,
            };
            lab.create("run.json", &serde_json::to_vec(&r)?)?;
            if scenario == Scenario::TamperAudit {
                edr_approval::audit_fixture::run()?;
            }
            let files = scenario.fixtures();
            let started = std::time::Instant::now();
            for (index, (n, v)) in files.iter().enumerate() {
                if scenario == Scenario::AlertStorm {
                    let due = std::time::Duration::from_millis(
                        u64::from(seconds.unwrap_or(5)) * 1000 * index as u64 / 500,
                    );
                    std::thread::sleep(due.saturating_sub(started.elapsed()));
                }
                lab.create(n, v)?;
            }
            if let Some(post) = scenario.http() {
                scenario::heartbeat(post, mock_c2)?;
            }
            lab.create("complete.txt", now()?.to_string().as_bytes())?;
            Ok(
                serde_json::json!({"ok":true,"mode":"benign-fixtures","scenario":scenario,"files":files.len(),"sandbox":sandbox,"ipc_baseline":r.baseline.is_some()}),
            )
        }
        Cmd::Verify {
            ipc_socket,
            expect_incident_count,
            expect_zero_silent_mutation,
            sandbox,
        } => {
            let l = Lab::open(&sandbox, false)?;
            let _guard = l.acquire()?;
            let (r, _) = receipt(&l)?;
            let end = completed(&l, &r)?;
            let files = r.scenario.fixtures();
            ensure!(
                l.names()?.len() == files.len() + 3,
                "unexpected lab inventory"
            );
            for (n, v) in files {
                ensure!(l.read(&n)? == v, "canary changed: {n}");
            }
            verify::verify(
                &ipc_socket,
                expect_incident_count,
                expect_zero_silent_mutation,
                &r,
                end,
            )
            .await
        }
        Cmd::Cleanup { sandbox } => {
            if Lab::absent(&sandbox)? {
                return Ok(serde_json::json!({"ok":true,"removed_files":0,"already_absent":true}));
            }

            let l = Lab::open(&sandbox, false)?;
            let guard = l.acquire()?;
            if l.names()? == [lab::OWNER] {
                drop(guard);
                l.remove(lab::OWNER, lab::OWNER_BODY)?;
                l.finish()?;
                return Ok(serde_json::json!({"ok":true,"removed_files":1}));
            }
            let (r, raw) = receipt(&l)?;
            let mut expected = r.scenario.fixtures();
            let names = l.names()?;
            if names.iter().any(|n| n == "complete.txt") {
                expected.insert(
                    "complete.txt".into(),
                    completed(&l, &r)?.to_string().into_bytes(),
                );
            }
            expected.insert("run.json".into(), raw.clone());
            // Preflight the entire directory before the first unlink. Unknown files block cleanup.
            for n in names.iter().filter(|n| *n != lab::OWNER) {
                ensure!(
                    expected.get(n) == Some(&l.read(n)?),
                    "SandboxViolation: unknown or changed file"
                );
            }
            for n in names
                .iter()
                .filter(|n| n.as_str() != "run.json" && n.as_str() != lab::OWNER)
            {
                l.remove(n, &expected[n])?;
            }
            l.remove("run.json", &raw)?;
            drop(guard);
            l.remove(lab::OWNER, lab::OWNER_BODY)?;
            l.finish()?;
            Ok(serde_json::json!({"ok":true,"removed_files":names.len()}))
        }
    }
}

impl Cli {
    pub async fn run(self) -> Result<serde_json::Value> {
        execute(self.command).await
    }
}
