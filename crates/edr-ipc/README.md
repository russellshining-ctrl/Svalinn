# Svalinn local IPC (Task 2.2)

`edr-ipc` defines a per-user local endpoint, typed JSON requests/replies and a
single-request dispatcher. It does **not** start a daemon, bind TCP/UDP, make an
approval decision, or perform a restore. Run listeners inside a Tokio I/O runtime.

## Wire contract

One request per connection. Each message is a four-byte unsigned big-endian
body length followed by exactly that many UTF-8 JSON bytes (at most 1 MiB).
After reading the response body, the client sends one transport receipt byte
(`0x06`); this is **not** action approval. Each complete frame read, frame write,
and receipt has a five-second deadline, not a fresh timeout per byte. Failure
after dispatch is an unknown outcome: do not automatically retry a mutation.

JSON-RPC 2.0 subset: one object, unsigned integer ID, required object params,
no batches, notifications or positional arguments. Responses echo the ID
(null for an unidentified request) and contain exactly one of result/error.
For example:

    {"jsonrpc":"2.0","id":1,"method":"GetStatus","params":{}}
    {"jsonrpc":"2.0","id":1,"result":{"code":"STATUS","daemon_state":"Running","intel_sequence":7,"pending_proposals":1,"resident_bytes":4096}}

| Method | Parameters | Success result code |
|---|---|---|
| GetStatus | empty | STATUS |
| ListProposals | limit | PROPOSALS |
| ApproveProposal | proposal_id | PROPOSAL_APPROVED |
| RejectProposal | proposal_id, reason (English text) | PROPOSAL_REJECTED |
| ListRecentAlerts | limit, optional category | RECENT_ALERTS |
| ListQuarantine | limit | QUARANTINE |
| RequestRestore | quarantine_id | RESTORE_REQUESTED (new proposal ID, not execution) |

IDs in params are non-nil UUIDs. List limits are 1..100. Categories are
YaraMatch, IocHit, Vulnerability, Behavior. The handler must implement selection
and authorization; the dispatcher refuses to emit a result for the wrong
method, ID, category, or limit. Errors use a numeric JSON-RPC code, a fixed
English message and a stable string in `error.data`, e.g. IPC_MALFORMED_JSON,
IPC_MESSAGE_TOO_LARGE, IPC_TIMEOUT, IPC_UNAUTHORIZED, TARGET_DRIFT.

## Endpoint ownership and integration boundaries

* Unix: give `Endpoint::new` an absolute, physical directory path. Only its
  final directory may be created (0700); ancestors are verified for ownership,
  link traversal and unsafe write access. A root-owned sticky ancestor is
  allowed. The socket is 0600. Existing sockets and links are never replaced.
  After an unclean stop an operator must verify a stale socket before removal.
* Windows: pass a basename, not a host or path. The pipe uses a protected
  object-owner-only DACL, first-instance exclusivity and kernel rejection of
  remote clients. The client opens only the local namespace with identification
  QoS. This is a same-owner transport, not authentication of the server binary;
  use a trusted endpoint delivered by the launcher. A future privileged or
  cross-account service requires a separate identity/authorization design.
* The trusted host must authorize each mutation, obtain a fresh target hash
  itself, and invoke the approval engine. Never treat a receipt, successful
  connection, caller-supplied hash, or restore request as authority to act.
  The host owns concurrency limits and handler execution budgets; transport
  timeouts are not a sandbox for application code.

Run `cargo test --locked -p edr-ipc` on each OS for actual native loopback tests.
