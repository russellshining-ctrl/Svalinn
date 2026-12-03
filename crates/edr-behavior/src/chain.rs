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
    /// Strict multi-dimensional context: no wildcards, no single-filename exceptions.
    pub fn valid(&self) -> bool {
        let ok_field = |s: &str| {
            !s.trim().is_empty()
                && s.len() <= 128
                && !s.chars().any(|c| c.is_control() || matches!(c, '*' | '?'))
        };
        let ok_rule = !self.rule.is_empty()
            && self.rule.len() <= 64
            && self.rule.as_bytes()[0].is_ascii_uppercase()
            && self
                .rule
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_');
        ok_field(&self.source) && ok_field(&self.image) && ok_field(&self.parent) && ok_rule
    }
    pub fn matches(&self, e: &Observation) -> bool {
        self.valid()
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
        "T1071" | "T1105" => "TA0011",
        _ => "",
    }
}
struct Node {
    first_at: i64,
    last_at: i64,
    id: Uuid,
    image: String,
    process_seen: bool,
}
#[derive(Default)]
pub struct Correlator {
    nodes: HashMap<(u32, u64), Node>,
}
impl Correlator {
    fn parent_chain(&self, e: &Observation) -> Option<Uuid> {
        if e.kind != Kind::Process || e.pid == e.ppid {
            return None;
        }
        let birth = e.parent_instance.filter(|b| *b != 0)?;
        let parent = self.nodes.get(&(e.ppid, birth))?;
        (parent.first_at <= e.at
            && parent.last_at.saturating_sub(e.at) <= WINDOW
            && !parent.image.is_empty()
            && parent.image.eq_ignore_ascii_case(&e.parent)
            && !matches!(
                parent.image.to_ascii_lowercase().as_str(),
                "explorer.exe" | "services.exe" | "wininit.exe" | "launchd" | "systemd" | "init"
            ))
        .then_some(parent.id)
    }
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
            .retain(|_, n| e.at.saturating_sub(n.last_at) <= WINDOW);
        let parent_id = self.parent_chain(e);
        if let Some(n) = self.nodes.get_mut(&key) {
            // A very late record must not extend or join a newer time window.
            if n.last_at.saturating_sub(e.at) > WINDOW {
                return Uuid::new_v4();
            }
            n.first_at = n.first_at.min(e.at);
            n.last_at = n.last_at.max(e.at);
            if n.image.is_empty() && !e.image.is_empty() {
                n.image.clone_from(&e.image);
            }
            if e.kind == Kind::Process && !n.process_seen {
                n.process_seen = true;
                if let Some(id) = parent_id {
                    n.id = id;
                }
            }
            return n.id;
        }
        let id = parent_id.unwrap_or_else(Uuid::new_v4);
        if self.nodes.len() >= 16384 {
            self.nodes.clear();
        }
        self.nodes.insert(
            key,
            Node {
                first_at: e.at,
                last_at: e.at,
                id,
                image: e.image.clone(),
                process_seen: e.kind == Kind::Process,
            },
        );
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
    #[test]
    fn out_of_order_parent_activity_and_early_non_process_events_stay_correlated() {
        let mut c = Correlator::default();
        let base = |at, kind, pid, ppid, instance, parent_instance, image: &str, parent: &str| {
            Observation {
                at,
                kind,
                pid,
                ppid,
                instance,
                parent_instance,
                image: image.into(),
                parent: parent.into(),
                source: "test".into(),
                context: String::new(),
                rule: String::new(),
                technique: String::new(),
                weight: 0,
            }
        };
        // Parent starts with a non-Process event lacking image, then Process backfills image,
        // then parent logs a newer event at t=106 before child spawn at t=105 arrives.
        let p_net = c.observe(&base(100, Kind::Network, 10, 0, Some(1), None, "", ""));
        let p_proc = c.observe(&base(
            100,
            Kind::Process,
            10,
            0,
            Some(1),
            None,
            "winword.exe",
            "",
        ));
        assert_eq!(p_net, p_proc);
        assert_eq!(
            p_proc,
            c.observe(&base(
                106,
                Kind::Network,
                10,
                0,
                Some(1),
                None,
                "winword.exe",
                "",
            ))
        );
        // Child's Network arrives before child's Process; Process links child to parent chain,
        // and subsequent Script inherits the parent chain.
        let early_child = c.observe(&base(
            105,
            Kind::Network,
            20,
            0,
            Some(2),
            None,
            "powershell.exe",
            "",
        ));
        assert_ne!(early_child, p_proc);
        let child_proc = c.observe(&base(
            105,
            Kind::Process,
            20,
            10,
            Some(2),
            Some(1),
            "powershell.exe",
            "winword.exe",
        ));
        assert_eq!(child_proc, p_proc);
        let child_script = c.observe(&base(
            107,
            Kind::Script,
            20,
            0,
            Some(2),
            None,
            "powershell.exe",
            "",
        ));
        assert_eq!(child_script, p_proc);
    }
}
