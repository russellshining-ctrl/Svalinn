#![forbid(unsafe_code)]
//! In-memory, detection-only behavior rules. This crate never collects telemetry
//! or executes actions. External rule documents must already be authenticated.

pub mod chain;
mod event;
pub mod sigma;
pub use event::{BehaviorEvent, OperatingSystem};
use event::{Field, Kind, Record};
use serde::Deserialize;
use std::{error::Error, fmt};

pub const MAX_RULES: usize = 64;
pub const MAX_RULE_BYTES: usize = 16 * 1024;

const BUILTINS: &[&str] = &[
    include_str!("../rules/process.yaml"),
    include_str!("../rules/proxy.yaml"),
    include_str!("../rules/credentials.yaml"),
    include_str!("../rules/persistence.yaml"),
    include_str!("../rules/drop.yaml"),
];

const BUILTIN_SIGMA: &[&str] = &[
    include_str!("../rules/sigma/dns_lolbin_staging.yml"),
    include_str!("../rules/sigma/image_load_unmanaged_script.yml"),
    include_str!("../rules/sigma/taskscheduler_persistence.yml"),
    include_str!("../rules/sigma/lolbin_network_connect.yml"),
];

#[derive(Debug, PartialEq, Eq)]
pub struct Finding<'a> {
    pub reason_code: &'a str,
    pub summary: &'a str,
    pub attack_id: &'a str,
    /// Relative triage priority (1..=100), not a probability.
    pub weight: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleSummary {
    pub reason_code: String,
    pub summary: String,
    pub attack_id: String,
    pub weight: u8,
}

#[derive(Debug)]
pub struct RuleError {
    pub document: usize,
    pub message: String,
}
impl fmt::Display for RuleError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "rule document {}: {}", self.document, self.message)
    }
}
impl Error for RuleError {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    reason_code: String,
    summary: String,
    attack_id: String,
    weight: u8,
    event: Kind,
    any_of: Vec<Clause>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Clause {
    attack_id: Option<String>,
    all_of: Vec<Test>,
    #[serde(default)]
    unless: Vec<Test>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Op {
    Equals,
    Contains,
    Startswith,
    Endswith,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Test {
    field: Field,
    op: Op,
    values: Vec<String>,
}

impl Test {
    fn matches(&self, row: &Record) -> bool {
        row.get(self.field).is_some_and(|s| {
            self.values.iter().any(|v| match self.op {
                Op::Equals => s == v,
                Op::Contains => s.contains(v),
                Op::Startswith => s.starts_with(v),
                Op::Endswith => s.ends_with(v),
            })
        })
    }
}

fn attack_id(s: &str) -> bool {
    let (base, sub) = s.split_once('.').map_or((s, None), |(b, n)| (b, Some(n)));
    base.len() == 5
        && base
            .strip_prefix('T')
            .is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit()))
        && sub.is_none_or(|n| n.len() == 3 && n.bytes().all(|b| b.is_ascii_digit()))
}

impl Rule {
    fn validate(&mut self) -> Result<(), &'static str> {
        if !(1..=64).contains(&self.reason_code.len())
            || !self
                .reason_code
                .starts_with(|c: char| c.is_ascii_uppercase())
            || !self
                .reason_code
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
            || self.summary.trim().is_empty()
            || self.summary.len() > 256
            || !attack_id(&self.attack_id)
            || !(1..=100).contains(&self.weight)
        {
            return Err("invalid rule metadata");
        }
        if !(1..=16).contains(&self.any_of.len()) {
            return Err("expected 1..=16 clauses");
        }
        for c in &mut self.any_of {
            if c.attack_id.as_deref().is_some_and(|s| !attack_id(s)) {
                return Err("invalid clause ATT&CK ID");
            }
            if c.all_of.is_empty() || c.all_of.len() + c.unless.len() > 16 {
                return Err("expected a required predicate and at most 16 predicates per clause");
            }
            for t in c.all_of.iter_mut().chain(&mut c.unless) {
                if !self.event.fields().contains(&t.field) {
                    return Err("field does not belong to event");
                }
                if !(1..=32).contains(&t.values.len()) {
                    return Err("expected 1..=32 literals");
                }
                for v in &mut t.values {
                    if v.trim().is_empty() || v.len() > 256 || v.chars().any(char::is_control) {
                        return Err("invalid literal");
                    }
                    *v = t.field.normalize(v);
                }
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct RuleSet {
    native: Vec<Rule>,
    sigma: Vec<sigma::SigmaRule>,
}
impl RuleSet {
    pub fn builtin() -> Result<Self, RuleError> {
        let mut set = Self::from_yaml(BUILTINS)?;
        set.add_sigma_yaml(BUILTIN_SIGMA)?;
        Ok(set)
    }

    /// One document per input, one rule per document. Indices in errors are one-based.
    /// Failure rejects the entire set. This parser does not establish provenance.
    pub fn from_yaml(documents: &[&str]) -> Result<Self, RuleError> {
        if documents.len() > MAX_RULES {
            return Err(RuleError {
                document: MAX_RULES + 1,
                message: "too many rules".into(),
            });
        }
        let mut rules = Vec::<Rule>::with_capacity(documents.len());
        for (i, doc) in documents.iter().enumerate() {
            let err = |msg: &str| RuleError {
                document: i + 1,
                message: msg.into(),
            };
            if doc.len() > MAX_RULE_BYTES {
                return Err(err("document exceeds 16 KiB"));
            }
            let options = serde_saphyr::options! {
                budget: serde_saphyr::budget!{max_anchors:0,max_aliases:0,max_events:2048,max_depth:16,flow_nesting_limit:16},
                merge_keys: serde_saphyr::MergeKeyPolicy::Error,
                duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
                reject_unsupported_tags:true, strict_indentation:true, with_snippet:false,
            };
            let mut rule: Rule = serde_saphyr::from_str_with_options(doc, options)
                .map_err(|e| err(&e.to_string()))?;
            rule.validate().map_err(err)?;
            if rules.iter().any(|r| r.reason_code == rule.reason_code) {
                return Err(err("duplicate reason_code"));
            }
            rules.push(rule);
        }
        Ok(Self {
            native: rules,
            sigma: Vec::new(),
        })
    }

    /// Compile and attach authenticated Sigma YAML rules to this RuleSet.
    pub fn add_sigma_yaml(&mut self, documents: &[&str]) -> Result<(), RuleError> {
        let compiled = sigma::compile_sigma(documents)?;
        if self.sigma.len() + compiled.len() > sigma::MAX_SIGMA_RULES {
            return Err(RuleError {
                document: 1,
                message: "sigma rule capacity exceeded".into(),
            });
        }
        for r in &compiled {
            if self.native.iter().any(|n| n.reason_code == r.reason_code)
                || self.sigma.iter().any(|s| s.reason_code == r.reason_code)
            {
                return Err(RuleError {
                    document: 1,
                    message: "duplicate reason_code across native and sigma rules".into(),
                });
            }
        }
        self.sigma.extend(compiled);
        Ok(())
    }

    /// At most one finding per rule in declaration order, even if several clauses match.
    pub fn evaluate(&self, event: &BehaviorEvent) -> Vec<Finding<'_>> {
        let row = event.record();
        let mut out: Vec<Finding<'_>> = self
            .native
            .iter()
            .filter(|r| r.event == row.kind)
            .filter_map(|r| {
                let c = r.any_of.iter().find(|c| {
                    c.all_of.iter().all(|t| t.matches(&row))
                        && !c.unless.iter().any(|t| t.matches(&row))
                })?;
                Some(Finding {
                    reason_code: &r.reason_code,
                    summary: &r.summary,
                    attack_id: c.attack_id.as_deref().unwrap_or(&r.attack_id),
                    weight: r.weight,
                })
            })
            .collect();
        if !self.sigma.is_empty() {
            let srec = event.sigma_record();
            for rule in &self.sigma {
                if rule.matches(&srec) {
                    out.push(rule.finding());
                }
            }
        }
        out
    }

    /// Read-only metadata for all loaded behavioral detection rules (native + Sigma).
    pub fn summaries(&self) -> Vec<RuleSummary> {
        self.native
            .iter()
            .map(|r| RuleSummary {
                reason_code: r.reason_code.clone(),
                summary: r.summary.clone(),
                attack_id: r.attack_id.clone(),
                weight: r.weight,
            })
            .chain(self.sigma.iter().map(sigma::SigmaRule::summary))
            .collect()
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn attack_ids_use_ascii_technique_or_subtechnique_format() {
        for s in ["T1059", "T1053.003"] {
            assert!(attack_id(s));
        }
        for s in [
            "T",
            "T100",
            "T1000.",
            "T1000.12",
            "T1000.003.4",
            "T10A0",
            "t1059",
        ] {
            assert!(!attack_id(s));
        }
    }
}
