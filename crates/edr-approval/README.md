# edr-approval — Svalinn M2 Task 2.1

This standalone library records decisions. **It does not quarantine a file, edit a
registry key, invoke an action, or add a daemon, IPC endpoint or console.**

1. Open a store under a trusted local parent, then create an `ActionProposal`.
   The constructor generates a UUID and a five-minute UTC deadline. The host
   supplies the exact target, its lowercase SHA-256 digest, a stable machine
   reason code, an English summary and the reversibility flag.
2. Only an explicitly authorized user decision should call `approve` or
   `reject`. Approval requires the current digest; drift permanently rejects
   the proposal. A terminal proposal cannot be reopened by submitting its ID again.
3. Before any future executor acts, it must reacquire the correct target,
   hash its current state and call `begin_execution`. The single-use claim
   is recorded before it is returned. The executor is responsible for binding
   its operation to the **same checked object**: a digest of a pathname is
   not protection against replacement or subsequent modification.
4. Consume the claim with `finish(true/false)` to record the outcome. A
   crash after claiming leaves an unknown outcome (`Approved` with
   `execution_started = true`); the store refuses to issue another claim.
   Human reconciliation is required. No actual action is performed in tests.

## Signed, append-only storage (v1)

A proposal UUID identifies one JSONL stream. Its first event contains the proposal; subsequent events record its decisions, expiry and execution. A separate signed stream, `denied.jsonl`, records denied requests. There is no second mutable authorization database. Each stream starts at sequence 1, not at a global sequence shared with other proposals.

The store holds its cross-process file lock from verification through commit. It appends one LF-terminated UTF-8 JSON record with `OpenOptions::append(true)`, then calls `sync_data()`. **It never replaces or truncates a journal.** Each line retains its existing application fields and adds `seq`, `prev_hash`, `entry_hash` and `signature`. The genesis predecessor is 64 zeroes. The SHA-256 input is a versioned JSON tuple containing a domain tag, the namespace bound to the canonical store path, the stream name, sequence, predecessor and event payload. Ed25519 signs the raw digest. Verification requires the exact serialized line, a canonical lowercase hash and a strict signature match.

Each stream has a separately stored signed checkpoint `<stream>.head` covering its sequence and head hash, with a distinct signature domain. Only this small checkpoint is atomically replaced, **after** the journal is synced. Unix additionally syncs the affected directories. There is no two-file atomicity guarantee: if power fails between those commits, a valid but uncheckpointed suffix blocks operation. Never re-sign the suffix, discard it automatically or infer that an execution may be retried.

`ApprovalStore::verify_ledger()` verifies the union of journal names and checkpoint names: deleting a *whole journal* does not make it disappear from verification. Opening the store performs that same full sweep. Ordinary reads, transitions and claim completion verify the complete touched stream and its signed head under the lock, not unrelated history. A batch verifies only its requested IDs; a denied request additionally verifies the denied stream before appending. Replaying a valid signed prefix with the latest checkpoint still present fails with `AUDIT_TAMPER_DETECTED`; so does editing/re-hashing a history without valid signatures. An empty pending list is not evidence that the entire store is healthy: use explicit full verification or reopen to check unrelated history. An I/O or ACL error also blocks the operation, but is not reported as proof of tampering.

### Deployment and trust boundary

| Mode | What it protects | What it cannot guarantee |
| --- | --- | --- |
| Local, same account (**tamper-evident**) | A process editing only the journal cannot forge Ed25519 signatures or silently truncate it against an intact current checkpoint. The signing seed and heads are outside the journal directory. | A sibling directory is **not** a separate identity. A process with the same OS privileges can often read the seed or rewrite trust files. Replaying a complete older set of signed heads **and** matching journals can defeat freshness even without the seed. |
| Dedicated service identity and ACLs (**tamper-resistant against other accounts**) | Use a trusted service configuration and trusted local parents. Give only the service identity ownership of the trust directory, seed and heads; also protect the parent against rename/delete. Run the Console as an ordinary user and restrict who may invoke local IPC. | This is not WORM and does not resist a compromised signing service, an administrator or whole-machine rollback. For that threat, anchor/publish heads to an independently controlled monotonic service or immutable storage. That service is not provided here. |

By default `ApprovalStore::open(root)` uses the private sibling `<root-name>.audit-trust`. It generates an OS-random 32-byte seed **only if neither journals nor checkpoints exist**. To place trust outside the intelligence store, set **SVALINN_AUDIT_TRUST_ROOT** in the daemon's service environment to an existing absolute, private, local parent outside the watch, vault and store. The daemon opens a dedicated child per ledger. Provision parent permissions independently; the daemon verifies/creates the owner-only child, not the administrator's policy for its ancestors. The library also exposes `open_with_trust(root, trust)` and `open_with_key(root, trust, SigningKey)`; the latter never writes the caller's private key to disk. Never supply these paths or keys from proposals, IPC requests or untrusted user configuration.

### Upgrade, recovery and limits

- **Unsigned legacy JSONL is refused, not silently blessed.** Stop the old daemon, preserve its complete ledger read-only, inventory pending/claimed actions, and have an operator reconcile them before enrolling a new empty namespace. Never import an old approval as authority for execution. There is no in-place migration or automatic key rotation.
- Treat a mismatch as an incident: stop mutations, preserve a copy of journals and trust evidence, compare against a known-good independently held checkpoint and reconcile any execution with the real target. Restore only a complete, independently validated matching set at the original canonical location. Do not regenerate a key or delete a head to silence the error. Signing keys are secrets: back them up separately and never attach them to a bug report.
- Per-proposal journal limit: 32 KiB. The denied-request stream is capped at 8 MiB; a new record that cannot fit fails rather than overwriting history. Full verification cost grows with retained history. Plan monitoring, retention and controlled archives; there is no transparent pruning. A trusted clock and a local filesystem with reliable advisory locks are required.
- Expiry is evaluated on reads and mutations (`now >= expires_at`); it blocks unclaimed work, not reporting the outcome of a consumed claim. A terminal outcome after a wall-clock rollback of at most 60 seconds is recorded at the last verified timestamp. A larger rollback fails closed and requires reconciliation, never automatic re-execution. This crate never edits a proposal target.

