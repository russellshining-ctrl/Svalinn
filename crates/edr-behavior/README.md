# edr-behavior

In-memory triage only: construct a `RuleSet::builtin()` once, then call
`evaluate(&BehaviorEvent)` per event. No filesystem or registry reads, command
execution, telemetry subscription, or response actions. A finding reports a
reason code, short summary, ATT&CK triage context and relative weight, not a
verdict. For example, a downloaded script is not evidence it was executed.

## Rule format

See the four files under `rules/`. Each YAML document declares one event kind.
At least one `any_of` clause must match; within a clause every `all_of`
predicate must match and no `unless` predicate may match. Each predicate has
one event-specific field, one literal operator (equals, contains, startswith,
endswith), and a nonempty list of alternative strings. No regex or shell.
If clauses overlap, the first matching clause chooses the ATT&CK ID; at most
one finding per rule. Weights are independent, not probabilities or action
thresholds.

Provide process *basenames* and paths/registry targets as strings. Matching
folds ASCII case and treats backslash as slash for path, exe_path and target;
it does not resolve symlinks, expand environment variables, or authenticate
process identity. This approximation can overmatch case-sensitive filesystems.
Known-client exceptions reduce fixture noise; names are not proof of trust.
The supplied lists are examples, not exhaustive OS coverage.

External callers must authenticate rule bytes before calling `from_yaml`.
Limits per set: 64 documents; per document: 16 KiB, 2,048 parser events,
nesting 16, 16 clauses, 16 predicates per clause and 32 literals of up to 256
bytes per predicate. Duplicate keys/codes, aliases, anchors and merge keys
are rejected. Invalid input rejects the whole set rather than silently
disabling individual rules. Fixtures exercise the matcher only, without
touching the host locations named in the rules.
