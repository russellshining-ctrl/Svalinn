//! Read-only IPC. A fixture label is never treated as a sensor observation.
use crate::{Receipt, scenario::Scenario};
use anyhow::{Result, bail, ensure};
use edr_ipc::{Command, Endpoint, Reply, State};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

fn endpoint(path: &str) -> Result<Endpoint> {
    #[cfg(windows)]
    {
        Ok(Endpoint::new(
            path.strip_prefix(r"\\.\pipe\svalinn-").unwrap_or(path),
        )?)
    }
    #[cfg(unix)]
    {
        let p = std::path::Path::new(path);
        ensure!(
            p.file_name() == Some("ipc.sock".as_ref()),
            "expected ipc.sock"
        );
        Ok(Endpoint::new(p.parent().ok_or_else(|| {
            anyhow::anyhow!("missing socket directory")
        })?)?)
    }
}
#[derive(Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Base {
    socket: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    etw_active: Option<bool>,
    #[serde(default)]
    process_scope: bool,
    watermark: i64,
    drops: u64,
    quarantine: BTreeSet<Uuid>,
    host: (String, i64),
    pending: BTreeSet<Uuid>,
    reviews: BTreeSet<Uuid>,
}
async fn ask(e: &Endpoint, cmd: Command) -> Result<Reply> {
    Ok(edr_ipc::call(e, 1, &cmd).await?)
}
pub fn process_scope(scenario: Scenario) -> bool {
    cfg!(windows) && matches!(scenario, Scenario::NativeProcess | Scenario::FilelessLolbin)
}
fn health(scoped: bool) -> Command {
    if scoped {
        Command::GetProcessEvidenceHealth {}
    } else {
        Command::GetSensorHealth {}
    }
}
pub async fn snapshot(socket: &str, scoped: bool) -> Result<Base> {
    let e = endpoint(socket)?;
    let Reply::SensorHealth {
        dropped: health_drops,
        session,
        etw_active,
    } = ask(&e, health(scoped)).await?
    else {
        bail!("inconclusive: missing daemon health")
    };
    let Reply::Telemetry { rows, dropped } = ask(
        &e,
        Command::QueryTelemetry {
            before: i64::MAX,
            limit: 1,
            from_ts: None,
            to_ts: None,
            pid: None,
            keyword: None,
        },
    )
    .await?
    else {
        bail!("unexpected telemetry reply")
    };
    ensure!(
        if scoped {
            health_drops <= dropped
        } else {
            health_drops == dropped
        },
        "inconclusive: telemetry loss during snapshot"
    );
    let Reply::Quarantine { items: q } = ask(&e, Command::ListQuarantine { limit: 100 }).await?
    else {
        bail!("unexpected vault reply")
    };
    let Reply::HostControl {
        state, lease_until, ..
    } = ask(&e, Command::GetHostIsolation {}).await?
    else {
        bail!("unexpected host reply")
    };
    let Reply::Proposals { items: p } = ask(&e, Command::ListProposals { limit: 100 }).await?
    else {
        bail!("unexpected proposal reply")
    };
    ensure!(
        p.len() < 100 && q.len() < 100,
        "inconclusive: IPC list may be truncated"
    );
    ensure!(
        p.iter().all(|p| p.status == State::Pending),
        "unexpected non-pending item"
    );
    Ok(Base {
        socket: socket.to_owned(),
        session: Some(session),
        etw_active,
        watermark: rows.first().map_or(0, |r| r.seq),
        process_scope: scoped,
        drops: health_drops,
        quarantine: q.into_iter().map(|i| i.quarantine_id).collect(),
        host: (state, lease_until),
        reviews: p
            .iter()
            .filter(|p| p.reason_code == "INCIDENT_REVIEW")
            .map(|p| p.proposal_id)
            .collect(),
        pending: p.into_iter().map(|p| p.proposal_id).collect(),
    })
}

async fn stable_health(e: &Endpoint, before: &Base, active: Option<bool>) -> Result<()> {
    let Reply::SensorHealth {
        dropped: health_drops,
        session,
        etw_active,
    } = ask(e, health(before.process_scope)).await?
    else {
        bail!("missing sensor health")
    };
    ensure!(
        health_drops == before.drops && Some(session) == before.session && etw_active == active,
        "inconclusive: sensor session or coverage changed"
    );
    Ok(())
}

pub async fn verify(
    socket: &str,
    expected: usize,
    zero: bool,
    r: &Receipt,
    end: i64,
) -> Result<serde_json::Value> {
    let before = r
        .baseline
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("inconclusive: run had no IPC baseline"))?;
    ensure!(
        before.socket == socket && expected > 0 && expected < 100,
        "endpoint mismatch or expected count outside 1..99"
    );
    let scoped = before.process_scope;
    ensure!(
        !scoped || process_scope(r.scenario),
        "invalid evidence scope for scenario"
    );
    let after = snapshot(socket, scoped).await?;
    ensure!(
        before.drops == after.drops && after.watermark >= before.watermark,
        "inconclusive: telemetry loss or reset (drops {} -> {}, watermark {} -> {})",
        before.drops,
        after.drops,
        before.watermark,
        after.watermark
    );
    ensure!(
        before.session.is_some() && before.session == after.session,
        "inconclusive: daemon session changed"
    );
    if cfg!(windows) && !matches!(r.scenario, Scenario::NativeProcess) {
        ensure!(
            before.etw_active == Some(true) && after.etw_active == Some(true),
            "inconclusive: ETW unavailable"
        );
    }
    let birth = r
        .instance
        .filter(|b| *b != 0)
        .ok_or_else(|| anyhow::anyhow!("inconclusive: receipt lacks process birth"))?;
    if zero {
        ensure!(
            before.host == after.host && before.quarantine == after.quarantine,
            "host isolation or quarantine changed"
        );
    }
    let e = endpoint(socket)?;
    let mut cursor = i64::MAX;
    let mut observed: BTreeMap<Uuid, BTreeSet<String>> = BTreeMap::new();
    use edr_behavior::chain::Kind;
    let mut candidates = Vec::new();
    let mut children: BTreeMap<(u32, u64), Vec<(u32, u64)>> = BTreeMap::new();
    let mut sources = BTreeSet::new();
    let mut samples = 0;
    let mut drained = false;
    for _ in 0..32 {
        let Reply::Telemetry { rows, dropped } = ask(
            &e,
            Command::QueryTelemetry {
                before: cursor,
                limit: 100,
                from_ts: None,
                to_ts: None,
                pid: None,
                keyword: None,
            },
        )
        .await?
        else {
            bail!("unexpected telemetry reply")
        };
        ensure!(
            // Pages expose the global total. For a process-only receipt the
            // final same-session scoped health check brackets every page read.
            if scoped {
                dropped >= before.drops
            } else {
                dropped == before.drops
            },
            "telemetry lost during verification"
        );
        if rows.is_empty() {
            drained = before.watermark == 0;
            break;
        }
        for row in rows {
            ensure!(row.seq < cursor, "invalid telemetry cursor");
            cursor = row.seq;
            if row.seq <= before.watermark {
                ensure!(
                    row.seq == before.watermark,
                    "inconclusive: baseline aged out"
                );
                drained = true;
                break;
            }
            let o = row.observation;
            if scoped && o.kind == Kind::Config {
                continue;
            }
            let upper = if r.scenario == Scenario::NativeProcess {
                end.saturating_add(5)
            } else {
                end
            };
            if row.seq <= after.watermark
                && (r.start..=upper).contains(&o.at)
                && o.pid != 0
                && let Some(child) = o.instance.filter(|b| *b != 0)
            {
                if o.kind == Kind::Process
                    && let Some(parent) = o.parent_instance.filter(|p| *p > 0 && *p <= child)
                {
                    children
                        .entry((o.ppid, parent))
                        .or_default()
                        .push((o.pid, child));
                }
                candidates.push((row.incident_id, o, child));
            }
        }
        if drained {
            break;
        }
    }
    ensure!(
        drained,
        "inconclusive: query budget or retention boundary reached"
    );
    // Do not report absence as a clean refusal if coverage changed while paging.
    stable_health(&e, before, after.etw_active).await?;
    let root = (r.pid, birth);
    let mut lineage = BTreeSet::from([root]);
    let mut queue = vec![root];
    while let Some(key) = queue.pop() {
        for child in children.remove(&key).unwrap_or_default() {
            if lineage.insert(child) {
                queue.push(child);
            }
        }
    }
    for (id, o, token) in candidates {
        let key = (o.pid, token);
        if !lineage.contains(&key)
            || key == root
                && !["svalinn-sim", "svalinn-sim.exe"]
                    .iter()
                    .any(|s| o.image.eq_ignore_ascii_case(s))
        {
            continue;
        }
        if r.scenario == Scenario::NativeProcess
            && (key != root || o.kind != Kind::ProcessExit || o.source != "win32_process_exit")
        {
            continue;
        }
        sources.insert(o.source);
        observed.entry(id).or_default().insert(o.technique);
        samples += 1;
    }
    let ids: BTreeSet<_> = observed.keys().copied().collect();
    ensure!(
        ids.len() == expected,
        "expected {expected} run-attributed incidents, observed {}",
        ids.len()
    );
    for (id, tags) in &observed {
        let Reply::AttackChainTimeline { rows, .. } = ask(
            &e,
            Command::GetAttackChain {
                incident_id: *id,
                before: i64::MAX,
                limit: 1,
            },
        )
        .await?
        else {
            bail!("missing incident timeline")
        };
        ensure!(!rows.is_empty(), "empty incident timeline");
        for t in r.scenario.tags() {
            ensure!(tags.contains(*t), "missing daemon-observed technique {t}");
        }
    }
    if r.scenario.burst() {
        ensure!(
            samples
                >= if r.scenario == Scenario::AlertStorm {
                    500
                } else {
                    50
                },
            "insufficient sensor coverage for burst"
        );
        let delta: BTreeSet<_> = after.pending.difference(&before.pending).copied().collect();
        ensure!(
            delta == ids && ids.is_subset(&after.reviews),
            "new Pending proposals do not correspond one-to-one with incidents"
        );
    }
    stable_health(&e, before, after.etw_active).await?;
    Ok(
        serde_json::json!({"ok":true,"coverage_scope":if scoped { "process-evidence" } else { "all" },"matched_observations":samples,"sources":sources,"pid":r.pid,"instance":birth,"etw_active":after.etw_active,"incidents":observed,"canary_contents":"unchanged","host_and_vault_snapshots_checked":zero,"coalescing_checked":r.scenario.burst()}),
    )
}

#[cfg(test)]
mod tests;
