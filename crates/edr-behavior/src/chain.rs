#![forbid(unsafe_code)]
//! Live, daemon-session scoped lineage. Never join by executable name alone.
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;
pub const WINDOW: i64 = 900;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    Process,
    Network,
    Config,
    Script,
    File,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub at: i64,
    pub kind: Kind,
    pub pid: u32,
    pub ppid: u32,
    pub image: String,
    pub parent: String,
    pub source: String,
    #[serde(default)]
    pub context: String,
    pub rule: String,
    pub technique: String,
    pub weight: u8,
}
impl Observation {
    pub fn valid(&self) -> bool {
        (0..=253402300799).contains(&self.at)
            && self.weight <= 100
            && [
                &self.image,
                &self.parent,
                &self.source,
                &self.context,
                &self.rule,
                &self.technique,
            ]
            .iter()
            .all(|s| s.len() <= 128 && !s.chars().any(char::is_control))
            && (!self.source.is_empty())
            && (self.technique.is_empty() || super::attack_id(&self.technique))
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AllowContext {
    pub source: String,
    pub image: String,
    pub parent: String,
    pub rule: String,
}
impl AllowContext {
    pub fn matches(&self, e: &Observation) -> bool {
        !self.rule.is_empty()
            && !self.parent.is_empty()
            && !self.image.is_empty()
            && self.rule == e.rule
            && self.image.eq_ignore_ascii_case(&e.image)
            && self.parent.eq_ignore_ascii_case(&e.parent)
            && self.source == e.source
    }
}
pub fn risk(weight: u8) -> &'static str {
    match weight {
        0..=39 => "Low",
        40..=74 => "Medium",
        _ => "High-Critical",
    }
}
pub fn tactic(t: &str) -> &'static str {
    match t.split('.').next().unwrap_or("") {
        "T1059" | "T1047" | "T1204" => "TA0002",
        "T1547" | "T1053" | "T1543" => "TA0003",
        "T1003" | "T1555" | "T1552" => "TA0006",
        "T1218" => "TA0005",
        _ => "",
    }
}
#[derive(Default)]
pub struct Correlator {
    nodes: HashMap<u32, (i64, Uuid, String)>,
}
impl Correlator {
    pub fn observe(&mut self, e: &Observation) -> Uuid {
        self.nodes
            .retain(|_, (at, _, _)| e.at >= *at && e.at - *at <= WINDOW);
        if self.nodes.len() >= 16384 {
            self.nodes.clear()
        }
        let same = |pid| self.nodes.get(&pid).map(|(_, id, _)| *id);
        let id = if e.kind == Kind::Process {
            let parent = self.nodes.get(&e.ppid);
            // A desktop shell/service manager spawning unrelated applications is not an incident.
            let broker = |s: &str| {
                matches!(
                    s.to_ascii_lowercase().as_str(),
                    "explorer.exe"
                        | "services.exe"
                        | "wininit.exe"
                        | "launchd"
                        | "systemd"
                        | "init"
                )
            };
            same(e.ppid)
                .filter(|_| {
                    e.pid != e.ppid
                        && !broker(&e.parent)
                        && !parent.is_some_and(|(_, _, p)| broker(p))
                        && parent.is_none_or(|(_, _, p)| {
                            p.is_empty() || e.parent.is_empty() || p.eq_ignore_ascii_case(&e.parent)
                        })
                })
                .or_else(|| {
                    self.nodes
                        .get(&e.pid)
                        .filter(|(at, _, image)| e.at == *at && *image == e.image)
                        .map(|(_, id, _)| *id)
                })
        } else {
            same(e.pid)
        }
        .unwrap_or_else(Uuid::new_v4);
        if e.pid != 0 {
            if e.kind != Kind::Process
                && let Some(n) = self.nodes.get_mut(&e.pid)
            {
                n.0 = e.at;
            } else {
                self.nodes.insert(e.pid, (e.at, id, e.image.clone()));
            }
        }
        id
    }
}
