#![forbid(unsafe_code)]
//! Live, daemon-session scoped lineage. Never join by executable name alone.
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;
pub const WINDOW: i64 = 900;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    Process,
    ProcessExit,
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
    /// OS process birth token, scoped to this host and daemon session. None means unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_instance: Option<u64>,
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
    nodes: HashMap<(u32, u64), (i64, Uuid, String)>,
}
impl Correlator {
    pub fn observe(&mut self, e: &Observation) -> Uuid {
        // A path notification or a bare PID is evidence, not a process identity.
        let Some(key) = e
            .instance
            .filter(|v| *v != 0 && e.pid != 0)
            .map(|v| (e.pid, v))
        else {
            return Uuid::new_v4();
        };
        self.nodes
            .retain(|_, (at, _, _)| e.at.saturating_sub(*at) <= WINDOW);
        if let Some((at, id, _)) = self.nodes.get_mut(&key) {
            // A very late record must not extend or join a newer time window.
            if at.saturating_sub(e.at) > WINDOW {
                return Uuid::new_v4();
            }
            *at = (*at).max(e.at);
            return *id;
        }
        let parent = e
            .parent_instance
            .and_then(|birth| self.nodes.get(&(e.ppid, birth)));
        let id = parent
            .filter(|(at, _, image)| {
                e.kind == Kind::Process
                    && e.pid != e.ppid
                    && *at <= e.at
                    && !image.is_empty()
                    && image.eq_ignore_ascii_case(&e.parent)
                    && !matches!(
                        image.to_ascii_lowercase().as_str(),
                        "explorer.exe"
                            | "services.exe"
                            | "wininit.exe"
                            | "launchd"
                            | "systemd"
                            | "init"
                    )
            })
            .map_or_else(Uuid::new_v4, |(_, id, _)| *id);
        if self.nodes.len() >= 16384 {
            self.nodes.clear();
        }
        self.nodes.insert(key, (e.at, id, e.image.clone()));
        id
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pid_reuse_and_unknown_birth_never_inherit_old_chain() {
        let mut c = Correlator::default();
        let mut e = Observation {
            at: 12,
            kind: Kind::Process,
            pid: 31,
            ppid: 0,
            instance: Some(1),
            parent_instance: None,
            image: "same.exe".into(),
            parent: String::new(),
            source: "test".into(),
            context: String::new(),
            rule: String::new(),
            technique: String::new(),
            weight: 0,
        };
        let first = c.observe(&e);
        e.kind = Kind::Network;
        assert_eq!(first, c.observe(&e));
        e.instance = Some(2);
        let second = c.observe(&e);
        assert_ne!(first, second);
        e.instance = None;
        assert_ne!(second, c.observe(&e));
        e.instance = Some(1); // delayed event with the actual old birth token
        assert_eq!(first, c.observe(&e));
    }
}
