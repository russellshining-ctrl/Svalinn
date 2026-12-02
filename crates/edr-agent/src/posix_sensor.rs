#![forbid(unsafe_code)]
use super::{Log, behavior, service::Service};
use anyhow::Result;
use edr_behavior::{
    BehaviorEvent, OperatingSystem, RuleSet,
    chain::{Kind, Observation},
};
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    process::{Command, Stdio},
    sync::mpsc::{self, Receiver},
    time::Duration,
};
type Config = BTreeMap<String, String>;
type Network = BTreeSet<(u32, String)>;
#[derive(Default, Deserialize)]
struct Snapshot {
    config: Option<Config>,
    network: Option<Network>,
}
pub struct Sensor {
    rx: Receiver<Snapshot>,
    _stop: mpsc::Sender<()>,
    config: Option<Config>,
    network: Network,
    status: Option<(bool, bool)>,
}
impl Sensor {
    pub fn start() -> Self {
        let (tx, rx) = mpsc::sync_channel(1);
        let (stop, shutdown) = mpsc::channel();
        std::thread::spawn(move || {
            loop {
                let r = Command::new("/usr/bin/python3")
                    .args(["-I", "-c", include_str!("posix_snapshot.py")])
                    .env_clear()
                    .current_dir("/")
                    .stdin(Stdio::null())
                    .stderr(Stdio::null())
                    .output();
                let s = r
                    .ok()
                    .filter(|r| r.status.success() && r.stdout.len() <= 262144)
                    .and_then(|r| serde_json::from_slice(&r.stdout).ok())
                    .unwrap_or_default();
                if tx.send(s).is_err()
                    || !matches!(
                        shutdown.recv_timeout(Duration::from_secs(5)),
                        Err(mpsc::RecvTimeoutError::Timeout)
                    )
                {
                    break;
                }
            }
        });
        Self {
            rx,
            _stop: stop,
            config: None,
            network: Network::new(),
            status: None,
        }
    }
    pub fn drain(&mut self, rules: &RuleSet, log: &mut Log, svc: Option<&Service>) -> Result<()> {
        let Ok(s) = self.rx.try_recv() else {
            return Ok(());
        };
        let health = (s.config.is_some(), s.network.is_some());
        if self.status != Some(health) {
            log.emit(json!({"event":if health==(true,true) {"sensor_started"} else {"sensor_degraded"},
                  "source":"posix_snapshot","config_available":health.0,"tcp_snapshot_available":health.1,
                  "scope":"visible established TCP and configured persistence paths; polling is not an event stream"}))?;
            self.status = Some(health);
        }
        if let Some(config) = s.config {
            if let Some(old) = self.config.as_ref() {
                let paths: BTreeSet<_> = old.keys().chain(config.keys()).collect();
                for p in paths {
                    if old.get(p) != config.get(p) {
                        let op = if !config.contains_key(p) {
                            "removed"
                        } else if !old.contains_key(p) {
                            "created"
                        } else {
                            "changed"
                        };
                        let os = if cfg!(target_os = "macos") {
                            OperatingSystem::MacOs
                        } else {
                            OperatingSystem::Linux
                        };
                        behavior(
                            rules,
                            &BehaviorEvent::PersistenceChange {
                                os,
                                target: p.clone(),
                                detail: op.into(),
                            },
                            "posix_config_snapshot",
                            log,
                            svc,
                        )?;
                    }
                }
            }
            self.config = Some(config);
        }
        if let Some(network) = s.network {
            if let Some(svc) = svc {
                for (pid, peer) in network.difference(&self.network) {
                    if *pid != 0 && peer.parse::<std::net::SocketAddr>().is_ok() {
                        svc.observe(Observation {
                            at: chrono::Utc::now().timestamp(),
                            kind: Kind::Network,
                            pid: *pid,
                            ppid: 0,
                            instance: None,
                            parent_instance: None,
                            image: String::new(),
                            parent: String::new(),
                            source: "posix_tcp_snapshot".into(),
                            context: peer.clone(),
                            rule: String::new(),
                            technique: String::new(),
                            weight: 0,
                        });
                    }
                }
            }
            self.network = network;
        }
        Ok(())
    }
}
