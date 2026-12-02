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
pub async fn snapshot(socket: &str) -> Result<Base> {
    let e = endpoint(socket)?;
    let Reply::Telemetry { rows, dropped } = ask(
        &e,
        Command::QueryTelemetry {
            before: i64::MAX,
            limit: 1,
        },
    )
    .await?
    else {
        bail!("unexpected telemetry reply")
    };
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
        watermark: rows.first().map_or(0, |r| r.seq),
        drops: dropped,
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
    let after = snapshot(socket).await?;
    ensure!(
        before.drops == after.drops && after.watermark >= before.watermark,
        "inconclusive: telemetry loss or reset"
    );
    if zero {
        ensure!(
            before.host == after.host && before.quarantine == after.quarantine,
            "host isolation or quarantine changed"
        );
    }
    let e = endpoint(socket)?;
    let mut cursor = i64::MAX;
    let mut observed: BTreeMap<Uuid, BTreeSet<String>> = BTreeMap::new();
    let mut samples = 0;
    let mut drained = false;
    for _ in 0..32 {
        let Reply::Telemetry { rows, dropped } = ask(
            &e,
            Command::QueryTelemetry {
                before: cursor,
                limit: 100,
            },
        )
        .await?
        else {
            bail!("unexpected telemetry reply")
        };
        ensure!(
            dropped == before.drops,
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
            if row.seq <= after.watermark
                && o.pid == r.pid
                && (r.start..=end).contains(&o.at)
                && ["svalinn-sim", "svalinn-sim.exe"]
                    .iter()
                    .any(|n| o.image.eq_ignore_ascii_case(n))
            {
                observed
                    .entry(row.incident_id)
                    .or_default()
                    .insert(o.technique);
                samples += 1;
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
    Ok(
        serde_json::json!({"ok":true,"matched_observations":samples,"incidents":observed,"canary_contents":"unchanged","host_and_vault_snapshots_checked":zero,"coalescing_checked":r.scenario.burst()}),
    )
}

#[cfg(test)]
mod tests;
