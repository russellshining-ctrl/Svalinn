//! Standard Sigma YAML rule compiler and linear-time evaluator.
//! Pure safe Rust (`#![forbid(unsafe_code)]`), no backtracking regex / ReDoS.
use crate::{Finding, MAX_RULE_BYTES, RuleError, RuleSummary, attack_id, event::SigmaRecord};
use serde::Deserialize;
use std::collections::BTreeMap;

pub const MAX_SIGMA_RULES: usize = 128;
const MAX_SELECTIONS: usize = 16;
const MAX_VALUES: usize = 64;
const MAX_EXPR_DEPTH: usize = 16;

#[derive(Debug, Deserialize)]
struct RawSigma {
    title: String,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    svalinn_code: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    tags: Vec<String>,
    logsource: RawLogSource,
    detection: BTreeMap<String, serde_yaml_val::Val>,
}

/// Minimal strict YAML value representation deserialized through serde-saphyr
/// without requiring extra crates.
mod serde_yaml_val {
    use serde::{Deserialize, Deserializer, de};
    use std::collections::BTreeMap;
    use std::fmt;

    #[derive(Debug, Clone)]
    pub enum Val {
        Str(String),
        List(Vec<Val>),
        Map(BTreeMap<String, Val>),
    }

    impl<'de> Deserialize<'de> for Val {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct V;
            impl<'de> de::Visitor<'de> for V {
                type Value = Val;
                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("string, integer, bool, sequence, or mapping")
                }
                fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                    Ok(Val::Str(v.to_owned()))
                }
                fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                    Ok(Val::Str(v))
                }
                fn visit_i64<E: de::Error>(self, v: i64) -> Result<Self::Value, E> {
                    Ok(Val::Str(v.to_string()))
                }
                fn visit_u64<E: de::Error>(self, v: u64) -> Result<Self::Value, E> {
                    Ok(Val::Str(v.to_string()))
                }
                fn visit_bool<E: de::Error>(self, v: bool) -> Result<Self::Value, E> {
                    Ok(Val::Str(v.to_string()))
                }
                fn visit_seq<A: de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut out = Vec::new();
                    while let Some(v) = seq.next_element()? {
                        out.push(v);
                    }
                    Ok(Val::List(out))
                }
                fn visit_map<A: de::MapAccess<'de>>(
                    self,
                    mut map: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut out = BTreeMap::new();
                    while let Some((k, v)) = map.next_entry::<String, Val>()? {
                        out.insert(k, v);
                    }
                    Ok(Val::Map(out))
                }
            }
            deserializer.deserialize_any(V)
        }
    }
}

#[derive(Debug, Deserialize)]
struct RawLogSource {
    #[serde(default)]
    category: Option<String>,
    #[serde(default)]
    product: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchOp {
    Glob,
    Contains,
    StartsWith,
    EndsWith,
}

#[derive(Debug, Clone)]
struct FieldMatcher {
    field: String,
    op: MatchOp,
    require_all: bool,
    values: Vec<String>,
}

impl FieldMatcher {
    fn matches(&self, rec: &SigmaRecord) -> bool {
        let Some(actual) = rec.get(&self.field) else {
            return false;
        };
        let test = |needle: &str| match self.op {
            MatchOp::Glob => glob_match(needle, actual),
            MatchOp::Contains => actual.contains(needle),
            MatchOp::StartsWith => actual.starts_with(needle),
            MatchOp::EndsWith => actual.ends_with(needle),
        };
        if self.require_all {
            self.values.iter().all(|v| test(v))
        } else {
            self.values.iter().any(|v| test(v))
        }
    }
}

/// Linear-time wildcard matcher supporting `*` and `?` with zero exponential backtracking.
fn glob_match(pattern: &str, text: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// A named Sigma selection: OR over one or more AND-groups of FieldMatchers.
#[derive(Debug, Clone)]
struct Selection(Vec<Vec<FieldMatcher>>);

impl Selection {
    fn matches(&self, rec: &SigmaRecord) -> bool {
        self.0
            .iter()
            .any(|group| group.iter().all(|m| m.matches(rec)))
    }
}

#[derive(Debug, Clone)]
enum Expr {
    Ident(String),
    Not(Box<Expr>),
    And(Box<Expr>, Box<Expr>),
    Or(Box<Expr>, Box<Expr>),
    AnyOf(String),
    AllOf(String),
}

impl Expr {
    fn eval(&self, sels: &BTreeMap<String, Selection>, rec: &SigmaRecord) -> bool {
        match self {
            Self::Ident(name) => sels.get(name).is_some_and(|s| s.matches(rec)),
            Self::Not(inner) => !inner.eval(sels, rec),
            Self::And(a, b) => a.eval(sels, rec) && b.eval(sels, rec),
            Self::Or(a, b) => a.eval(sels, rec) || b.eval(sels, rec),
            Self::AnyOf(pat) => matching_selections(sels, pat).any(|s| s.matches(rec)),
            Self::AllOf(pat) => {
                let mut iter = matching_selections(sels, pat).peekable();
                iter.peek().is_some() && iter.all(|s| s.matches(rec))
            }
        }
    }
}

fn matching_selections<'a>(
    sels: &'a BTreeMap<String, Selection>,
    pat: &'a str,
) -> impl Iterator<Item = &'a Selection> {
    sels.iter().filter_map(move |(k, v)| {
        if pat == "them" || glob_match(pat, k) {
            Some(v)
        } else {
            None
        }
    })
}

#[derive(Debug, Clone)]
pub struct SigmaRule {
    pub reason_code: String,
    pub summary: String,
    pub attack_id: String,
    pub weight: u8,
    category: String,
    product: Option<String>,
    selections: BTreeMap<String, Selection>,
    condition: Expr,
}

impl SigmaRule {
    pub(crate) fn matches(&self, rec: &SigmaRecord) -> bool {
        if !self.category.eq_ignore_ascii_case(rec.category) {
            return false;
        }
        if let (Some(want), Some(got)) = (&self.product, rec.product)
            && !want.eq_ignore_ascii_case(got)
        {
            return false;
        }
        self.condition.eval(&self.selections, rec)
    }

    pub(crate) fn finding(&self) -> Finding<'_> {
        Finding {
            reason_code: &self.reason_code,
            summary: &self.summary,
            attack_id: &self.attack_id,
            weight: self.weight,
        }
    }

    pub(crate) fn summary(&self) -> RuleSummary {
        RuleSummary {
            reason_code: self.reason_code.clone(),
            summary: self.summary.clone(),
            attack_id: self.attack_id.clone(),
            weight: self.weight,
        }
    }
}

fn parse_reason_code(raw: &RawSigma) -> Result<String, &'static str> {
    if let Some(code) = &raw.svalinn_code {
        if (1..=64).contains(&code.len())
            && code.starts_with(|c: char| c.is_ascii_uppercase())
            && code
                .bytes()
                .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
        {
            return Ok(code.clone());
        }
        return Err("invalid svalinn_code");
    }
    let seed = raw.id.as_deref().unwrap_or(&raw.title);
    let mut out = String::from("SIGMA_");
    for ch in seed.chars() {
        if out.len() >= 60 {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
        } else if !out.ends_with('_') {
            out.push('_');
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.len() <= 6 {
        return Err("unable to derive stable reason_code");
    }
    Ok(out)
}

fn extract_attack_id(tags: &[String]) -> String {
    for tag in tags {
        let lower = tag.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("attack.") {
            let cand = rest.to_ascii_uppercase();
            if attack_id(&cand) {
                return cand;
            }
        }
    }
    "T1059".into()
}

fn level_weight(level: Option<&str>) -> Result<u8, &'static str> {
    match level
        .unwrap_or("medium")
        .trim()
        .to_ascii_lowercase()
        .as_str()
    {
        "informational" | "info" => Ok(15),
        "low" => Ok(25),
        "medium" => Ok(55),
        "high" => Ok(80),
        "critical" => Ok(95),
        _ => Err("unsupported sigma level"),
    }
}

fn parse_field_key(key: &str) -> Result<(String, MatchOp, bool), &'static str> {
    let mut parts = key.split('|');
    let field = parts.next().unwrap_or("").trim();
    if field.is_empty()
        || field.len() > 64
        || !field
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return Err("invalid sigma field name");
    }
    let mut op = MatchOp::Glob;
    let mut require_all = false;
    for m in parts {
        match m.trim().to_ascii_lowercase().as_str() {
            "contains" => op = MatchOp::Contains,
            "startswith" => op = MatchOp::StartsWith,
            "endswith" => op = MatchOp::EndsWith,
            "all" => require_all = true,
            "cased" => {}
            _ => return Err("unsupported sigma modifier"),
        }
    }
    Ok((field.to_owned(), op, require_all))
}

fn normalize_value(field: &str, raw: &str) -> Result<String, &'static str> {
    if raw.is_empty() || raw.len() > 256 || raw.chars().any(char::is_control) {
        return Err("invalid sigma matcher literal");
    }
    let lower = raw.to_ascii_lowercase();
    if field.eq_ignore_ascii_case("Image")
        || field.eq_ignore_ascii_case("ParentImage")
        || field.eq_ignore_ascii_case("ImageLoaded")
        || field.eq_ignore_ascii_case("TargetFilename")
        || field.eq_ignore_ascii_case("TargetObject")
    {
        Ok(lower.replace('\\', "/"))
    } else {
        Ok(lower)
    }
}

fn parse_map_group(
    map: &BTreeMap<String, serde_yaml_val::Val>,
) -> Result<Vec<FieldMatcher>, &'static str> {
    if map.is_empty() || map.len() > 16 {
        return Err("invalid selection map size");
    }
    let mut out = Vec::with_capacity(map.len());
    for (k, v) in map {
        let (field, op, require_all) = parse_field_key(k)?;
        let raw_vals: Vec<&str> = match v {
            serde_yaml_val::Val::Str(s) => vec![s.as_str()],
            serde_yaml_val::Val::List(items) => {
                if items.is_empty() || items.len() > MAX_VALUES {
                    return Err("invalid sigma value list length");
                }
                let mut acc = Vec::with_capacity(items.len());
                for item in items {
                    let serde_yaml_val::Val::Str(s) = item else {
                        return Err("nested value not supported in field list");
                    };
                    acc.push(s.as_str());
                }
                acc
            }
            serde_yaml_val::Val::Map(_) => return Err("unexpected map under field"),
        };
        let mut values = Vec::with_capacity(raw_vals.len());
        for r in raw_vals {
            values.push(normalize_value(&field, r)?);
        }
        out.push(FieldMatcher {
            field,
            op,
            require_all,
            values,
        });
    }
    Ok(out)
}

fn parse_selection(val: &serde_yaml_val::Val) -> Result<Selection, &'static str> {
    match val {
        serde_yaml_val::Val::Map(m) => Ok(Selection(vec![parse_map_group(m)?])),
        serde_yaml_val::Val::List(items) => {
            if items.is_empty() || items.len() > 16 {
                return Err("invalid sigma selection list");
            }
            let mut groups = Vec::with_capacity(items.len());
            for item in items {
                let serde_yaml_val::Val::Map(m) = item else {
                    return Err("expected mapping inside selection list");
                };
                groups.push(parse_map_group(m)?);
            }
            Ok(Selection(groups))
        }
        serde_yaml_val::Val::Str(_) => Err("selection must be mapping or list of mappings"),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    LParen,
    RParen,
    And,
    Or,
    Not,
    OneOf,
    AllOf,
    Ident(String),
}

fn tokenize(cond: &str) -> Result<Vec<Tok>, &'static str> {
    let mut raw = Vec::new();
    let mut cur = String::new();
    for ch in cond.chars() {
        if ch.is_control() {
            return Err("control character in condition");
        }
        match ch {
            '(' => {
                if !cur.is_empty() {
                    raw.push(std::mem::take(&mut cur));
                }
                raw.push("(".into());
            }
            ')' => {
                if !cur.is_empty() {
                    raw.push(std::mem::take(&mut cur));
                }
                raw.push(")".into());
            }
            c if c.is_whitespace() => {
                if !cur.is_empty() {
                    raw.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        raw.push(cur);
    }
    let mut toks = Vec::new();
    let mut i = 0;
    while i < raw.len() {
        match raw[i].as_str() {
            "(" => toks.push(Tok::LParen),
            ")" => toks.push(Tok::RParen),
            s if s.eq_ignore_ascii_case("and") => toks.push(Tok::And),
            s if s.eq_ignore_ascii_case("or") => toks.push(Tok::Or),
            s if s.eq_ignore_ascii_case("not") => toks.push(Tok::Not),
            "1" if raw.get(i + 1).is_some_and(|w| w.eq_ignore_ascii_case("of")) => {
                toks.push(Tok::OneOf);
                i += 1;
            }
            s if s.eq_ignore_ascii_case("all")
                && raw.get(i + 1).is_some_and(|w| w.eq_ignore_ascii_case("of")) =>
            {
                toks.push(Tok::AllOf);
                i += 1;
            }
            other => {
                if other.len() > 64
                    || !other
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'*' | b'-'))
                {
                    return Err("invalid condition token");
                }
                toks.push(Tok::Ident(other.to_owned()));
            }
        }
        i += 1;
    }
    if toks.is_empty() || toks.len() > 128 {
        return Err("invalid condition length");
    }
    Ok(toks)
}

struct CondParser<'a> {
    toks: &'a [Tok],
    pos: usize,
    sels: &'a BTreeMap<String, Selection>,
}

impl<'a> CondParser<'a> {
    fn peek(&self) -> Option<&'a Tok> {
        self.toks.get(self.pos)
    }
    fn parse_or(&mut self, depth: usize) -> Result<Expr, &'static str> {
        if depth > MAX_EXPR_DEPTH {
            return Err("condition nesting too deep");
        }
        let mut left = self.parse_and(depth + 1)?;
        while matches!(self.peek(), Some(Tok::Or)) {
            self.pos += 1;
            let right = self.parse_and(depth + 1)?;
            left = Expr::Or(Box::new(left), Box::new(right));
        }
        Ok(left)
    }
    fn parse_and(&mut self, depth: usize) -> Result<Expr, &'static str> {
        if depth > MAX_EXPR_DEPTH {
            return Err("condition nesting too deep");
        }
        let mut left = self.parse_not(depth + 1)?;
        while matches!(self.peek(), Some(Tok::And)) {
            self.pos += 1;
            let right = self.parse_not(depth + 1)?;
            left = Expr::And(Box::new(left), Box::new(right));
        }
        Ok(left)
    }
    fn parse_not(&mut self, depth: usize) -> Result<Expr, &'static str> {
        if depth > MAX_EXPR_DEPTH {
            return Err("condition nesting too deep");
        }
        if matches!(self.peek(), Some(Tok::Not)) {
            self.pos += 1;
            return Ok(Expr::Not(Box::new(self.parse_not(depth + 1)?)));
        }
        self.parse_primary(depth + 1)
    }
    fn parse_primary(&mut self, depth: usize) -> Result<Expr, &'static str> {
        if depth > MAX_EXPR_DEPTH {
            return Err("condition nesting too deep");
        }
        match self.peek() {
            Some(Tok::LParen) => {
                self.pos += 1;
                let expr = self.parse_or(depth + 1)?;
                if !matches!(self.peek(), Some(Tok::RParen)) {
                    return Err("unclosed parenthesis in condition");
                }
                self.pos += 1;
                Ok(expr)
            }
            Some(Tok::OneOf) => {
                self.pos += 1;
                let Some(Tok::Ident(pat)) = self.peek() else {
                    return Err("expected pattern after '1 of'");
                };
                self.pos += 1;
                if matching_selections(self.sels, pat).next().is_none() {
                    return Err("quantifier matches no selection");
                }
                Ok(Expr::AnyOf(pat.clone()))
            }
            Some(Tok::AllOf) => {
                self.pos += 1;
                let Some(Tok::Ident(pat)) = self.peek() else {
                    return Err("expected pattern after 'all of'");
                };
                self.pos += 1;
                if matching_selections(self.sels, pat).next().is_none() {
                    return Err("quantifier matches no selection");
                }
                Ok(Expr::AllOf(pat.clone()))
            }
            Some(Tok::Ident(name)) => {
                self.pos += 1;
                if !self.sels.contains_key(name) {
                    return Err("condition references unknown selection");
                }
                Ok(Expr::Ident(name.clone()))
            }
            _ => Err("unexpected token in condition"),
        }
    }
}

pub fn compile_sigma(documents: &[&str]) -> Result<Vec<SigmaRule>, RuleError> {
    if documents.len() > MAX_SIGMA_RULES {
        return Err(RuleError {
            document: MAX_SIGMA_RULES + 1,
            message: "too many sigma rules".into(),
        });
    }
    let mut compiled = Vec::with_capacity(documents.len());
    for (idx, doc) in documents.iter().enumerate() {
        let err = |msg: &str| RuleError {
            document: idx + 1,
            message: msg.into(),
        };
        if doc.len() > MAX_RULE_BYTES {
            return Err(err("sigma document exceeds 16 KiB"));
        }
        let options = serde_saphyr::options! {
            budget: serde_saphyr::budget!{max_anchors:0,max_aliases:0,max_events:4096,max_depth:16,flow_nesting_limit:16},
            merge_keys: serde_saphyr::MergeKeyPolicy::Error,
            duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
            reject_unsupported_tags:true, strict_indentation:true, with_snippet:false,
        };
        let raw: RawSigma =
            serde_saphyr::from_str_with_options(doc, options).map_err(|e| err(&e.to_string()))?;
        if raw.title.trim().is_empty() || raw.title.len() > 128 {
            return Err(err("invalid sigma title"));
        }
        let category = raw
            .logsource
            .category
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 64)
            .ok_or_else(|| err("missing logsource.category"))?
            .to_ascii_lowercase();
        let product = raw
            .logsource
            .product
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.len() <= 32)
            .map(str::to_ascii_lowercase);
        let reason_code = parse_reason_code(&raw).map_err(err)?;
        if compiled
            .iter()
            .any(|r: &SigmaRule| r.reason_code == reason_code)
        {
            return Err(err("duplicate sigma reason_code"));
        }
        let summary_src = raw.description.as_deref().unwrap_or(&raw.title).trim();
        if summary_src.is_empty() || summary_src.len() > 256 {
            return Err(err("invalid sigma description"));
        }
        let weight = level_weight(raw.level.as_deref()).map_err(err)?;
        let attack = extract_attack_id(&raw.tags);

        let mut cond_str: Option<String> = None;
        let mut selections = BTreeMap::new();
        for (k, v) in &raw.detection {
            if k == "condition" {
                let serde_yaml_val::Val::Str(s) = v else {
                    return Err(err("condition must be a string"));
                };
                cond_str = Some(s.clone());
            } else {
                if selections.len() >= MAX_SELECTIONS {
                    return Err(err("too many selections in sigma rule"));
                }
                selections.insert(k.clone(), parse_selection(v).map_err(err)?);
            }
        }
        let cond_raw = cond_str.ok_or_else(|| err("missing detection.condition"))?;
        let toks = tokenize(&cond_raw).map_err(err)?;
        let mut parser = CondParser {
            toks: &toks,
            pos: 0,
            sels: &selections,
        };
        let condition = parser.parse_or(0).map_err(err)?;
        if parser.pos != toks.len() {
            return Err(err("trailing tokens in condition"));
        }
        compiled.push(SigmaRule {
            reason_code,
            summary: summary_src.to_owned(),
            attack_id: attack,
            weight,
            category,
            product,
            selections,
            condition,
        });
    }
    Ok(compiled)
}
