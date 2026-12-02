use edr_behavior::{BehaviorEvent, MAX_RULE_BYTES, MAX_RULES, RuleSet};

const DOC: &str = "reason_code: FIXTURE\nsummary: Fixture only\nattack_id: T1059\nweight: 1\nevent: process_spawn\nany_of:\n  - all_of:\n      - {field: child_name, op: equals, values: [fixture]}\n";

#[test]
fn rejects_malformed_ambiguous_and_unsupported_input() {
    for bad in [
        "[".into(),
        format!("{DOC}---\n{DOC}"),
        format!("{DOC}weight: 99\n"),
        format!("{DOC}typo: yes\n"),
        DOC.replace("op: equals", "op: regex"),
        DOC.replace("op: equals", "op: contains, op: equals"),
        DOC.replace("child_name", "path"),
        DOC.replace("op: equals", "typo: equals"),
        DOC.replace("values: [fixture]", "values: []"),
        DOC.replace("[fixture]", "['']"),
        DOC.replace("T1059", "T1"),
        DOC.replace("weight: 1", "weight: 0"),
        DOC.replace("[fixture]", "[&x fixture, *x]"),
        DOC.replace("[fixture]", "!include local"),
        DOC.replace("  - all_of:", "  - all_off:"),
        DOC.replace(
            "[fixture]",
            &format!("{}x{}", "[".repeat(500), "]".repeat(500)),
        ),
    ] {
        assert!(RuleSet::from_yaml(&[&bad]).is_err(), "accepted {bad}");
    }
}

#[test]
fn enforces_file_rule_and_predicate_limits() {
    let at_limit = format!("{DOC}#{}", "x".repeat(MAX_RULE_BYTES - DOC.len() - 1));
    assert!(RuleSet::from_yaml(&[&at_limit]).is_ok());
    assert!(RuleSet::from_yaml(&[&(at_limit + "x")]).is_err());
    let docs: Vec<_> = (0..MAX_RULES)
        .map(|i| DOC.replace("FIXTURE", &format!("FX_{i}")))
        .collect();
    let mut refs: Vec<_> = docs.iter().map(String::as_str).collect();
    assert!(RuleSet::from_yaml(&refs).is_ok());
    refs.push(DOC);
    assert_eq!(
        RuleSet::from_yaml(&refs).unwrap_err().document,
        MAX_RULES + 1
    );
    assert_eq!(RuleSet::from_yaml(&[DOC, DOC]).unwrap_err().document, 2);
    assert!(
        RuleSet::from_yaml(&[&DOC.replace("fixture]", &("abc,".repeat(32) + "xyz]"))]).is_err()
    );
    let predicate = DOC.lines().last().unwrap();
    assert!(
        RuleSet::from_yaml(&[&format!("{DOC}{}", format!("{predicate}\n").repeat(16))]).is_err()
    );
}
#[test]
fn evaluates_literals_without_regex_or_shell_and_emits_once_per_rule() {
    let clause = DOC.split_once("any_of:\n").unwrap().1;
    let doc = format!("{DOC}{clause}").replace("[fixture]", "['.*', '$(fixture)']");
    let r = RuleSet::from_yaml(&[&doc]).unwrap();
    for (name, n) in [("benign", 0), (".*", 1), ("$(fixture)", 1)] {
        let e = BehaviorEvent::ProcessSpawn {
            pid: 1,
            ppid: 0,
            parent_name: "fixture".into(),
            child_name: name.into(),
            exe_path: "fixture".into(),
        };
        assert_eq!(r.evaluate(&e).len(), n);
    }
}
