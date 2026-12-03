# Svalinn development telemetry fixtures

Not a threat emulator for deployment. The six scenario fixtures and the separate Windows process-lifecycle probe are benign, not runnable attack techniques. No script decoding, downloaded code, encryption of existing files, system recovery commands, credential discovery, archive creation, or live-ledger edits. No simulator → daemon telemetry injection. The release packagers explicitly select endpoint binaries. No endpoint depends on this package; publish is disabled. The signed audit drill is an opt-in development feature of edr-approval.

## Run in a disposable dev session

PowerShell (one new lab per run; all six names shown):

```powershell
foreach ($s in 'ransomware-burst','fileless-lolbin','ai-staged-script','infostealer-exfil','tamper-audit','alert-storm') {
  $lab = Join-Path ([IO.Path]::GetTempPath()) ("svalinn_canary_lab-" + [guid]::NewGuid())
  cargo run --locked -p svalinn-sim -- run --sandbox $lab --scenario $s
  if ($LASTEXITCODE) { throw "Run failed: $lab" }
  cargo run --locked -p svalinn-sim -- cleanup --sandbox $lab
  if ($LASTEXITCODE) { throw "Inspect: $lab" }
}
```

| Name | Default OS activity / validation |
|---|---|
| native-process (Windows only) | Waits for six seconds and exits normally. Requires the daemon to observe its kernel-signalled process handle and OS exit timestamp. No ATT&CK claim. |
| ransomware-burst | Creates 50 fresh marked document fixtures, one separate deterministic noise preview, and one explanatory note. No overwrite or rename. |
| fileless-lolbin | Inert observation marker plus one fixed HTTP GET. No shell. |
| ai-staged-script | Two inert text markers plus one fixed GET. Never consumes a response as a second stage. |
| infostealer-exfil | One invented inventory and a POST of the literal CANARY, not file contents. |
| tamper-audit | Production ledger verifier accepts a signed, two-record in-memory history, then must reject a byte edit and an otherwise valid truncated prefix. Never opens a real ledger or backup. The separate daemon restore drill is covered in the workspace tests. |
| alert-storm | Creates 500 individually named, low-risk canaries. Default 5-second target window; --seconds accepts 1–30. Filesystem delays may extend it. Not a claim that the sensor observed all 500. |

Default network fixture binds 127.0.0.1:0 and accepts only the connection created by the caller. Optional --mock-c2 takes a numeric 127.0.0.1 or [::1] address with a nonzero port. No DNS, redirects, host data, or received code. External fixtures must acknowledge with the exact HTTP/1.0 204 No Content status line followed by a blank line.

## Optional native telemetry fixtures

Add `--live-telemetry` to `run` for the four fixtures below. No flag means the
existing fixtures and their fixed local GET/POST behavior are unchanged. This
switch exercises the OS; it neither injects daemon events nor proves detection.

| Live fixture | Observable operation | Deliberate boundary |
|---|---|---|
| ransomware-burst | 50 additional exclusive creates of 4096-byte deterministic noise previews with a MAGIC prefix and a .svalinn_locked suffix | Originals remain byte-for-byte intact; no general transform, encryption, or rename API. |
| fileless-lolbin | Fixed PowerShell (Windows) or sh (Unix) child prints a literal marker, then one loopback GET | Plain command only; no encoded command or user-supplied arguments. |
| ai-staged-script | Fixed marker GET, the same independent print-only child, and stage-2-observed.txt | The only accepted body is SVALINN_STAGE_MARKER; it is data, never a program. |
| infostealer-exfil | Open and validate the single public inventory canary, POST its 32-byte SHA-256 digest | No traversal, actual credentials, archives or file-content upload. |

Example: `cargo run -p svalinn-sim -- run --scenario fileless-lolbin --live-telemetry --sandbox $lab`.
Use the usual cleanup command afterward. The built-in sink needs no setup. For
external loopback sinks the marker GET expects HTTP/1.0 200 OK, Content-Length: 20
and the exact marker; other modes require the existing 204 acknowledgement.
Live receipts use version 2 and deterministic expected inventories for verify
and partial-run cleanup. Existing version 1 receipts retain their original
inventory. On Windows, a lab with inherited or non-owner-only permissions will
be refused, not silently chmodded or cleaned.

## Read-only IPC acceptance

Prepare a lab **before** starting a dedicated daemon that watches it. Use the same lab and socket for both run and verify. Windows accepts the daemon's pipe basename or its full local pipe path. Unix requires an absolute path ending in ipc.sock in the daemon's private IPC directory.

```powershell
cargo run -p svalinn-sim -- prepare --sandbox $lab
# Start the development daemon on this directory; wait for ready.
cargo run -p svalinn-sim -- run --scenario alert-storm --sandbox $lab --ipc-socket $socket
# Allow the daemon's ingest queue to drain before taking the final snapshot.
cargo run -p svalinn-sim -- verify --sandbox $lab --ipc-socket $socket --expect-incident-count 1 --expect-zero-silent-mutation
cargo run -p svalinn-sim -- cleanup --sandbox $lab
```

verify queries telemetry, attack-chain timelines, pending proposals, host isolation and quarantine; it has no confirmation or mutation command. It checks daemon session, source-loss counter, sequence watermark, PID, OS process birth, simulator image and execution interval. Child rows require a chain of observed parent birth tokens. File notifications without an actor do not count. ETW-dependent Windows fixtures fail inconclusive when ETW is unavailable; process exit evidence is independent of ETW. Old receipts without a birth token or session cannot verify, but can still be cleaned up. It compares scenario-specific technique IDs from observations, never from the fixture files. Run-scoped attribution is deliberately conservative: sensors that omit the image or cannot collect the event may yield a nonzero result. Bursts require at least 50/500 attributable observations and exactly one new pending review per matching incident. A full/truncated IPC list, dropped telemetry, missing baseline or missing tags fails. Run once per fresh dedicated daemon/session; no concurrent operator activity. After a standalone run, verify cannot retroactively establish a baseline.

Zero-silent-mutation here checks original canary paths and exact expected contents, vault IDs and daemon-reported isolation state at observation boundaries. It is not proof against a transient change later reversed, arbitrary system state changes, a compromised daemon, or another process able to alter the receipt. Host-side sensor detections are not guaranteed for inert fixtures. JSON success exits 0; validation failure exits nonzero. Clap syntax errors print conventional CLI diagnostics.

## Filesystem boundary

Only a direct child of the physical system temp directory named svalinn_canary_lab or svalinn_canary_lab-<ASCII suffix> is accepted. New fixtures use exclusive create, canonical physical parent checks (a nonexistent leaf cannot itself be canonicalized), fixed leaf names and bounded, magic-prefixed bytes. No recursive operations. Existing roots must be prepared, empty except for their marker, and exclusively locked. Unix uses a private mode-0700 root and descriptor-relative no-follow opens. The inventory cap is 2048 entries (including metadata). Windows creates a protected owner-only DACL, rejects reparse points and holds a directory handle that denies deletion. Cleanup preflights all entries, then rechecks the header and expected content before each unlink. On unexpected contents it leaves the directory for inspection, including on partial runs. A partial or corrupted owner/receipt cannot authorize cleanup. Keep the temp directory under a trusted account: a hostile same-user process or admin racing file replacement is outside the isolation boundary. Use a separate OS account or VM when stronger isolation is needed.

Windows deletion validates bytes and sets deletion disposition on the same no-follow handle with write/delete sharing denied. Before removing ownership records, cleanup writes a directory-bound retirement marker (NTFS named stream or Unix xattr); only an already-marked empty directory is eligible for recovery. A filesystem without marker support fails closed. This is not isolation from another administrator or account able to forge the entire lab.

### Two independent Windows E2E gates

After building the workspace, run these separately against the real binaries:

```powershell
python -B tests/sim_daemon_smoke.py target/debug/svalinn.exe target/debug/svalinn-sim.exe --native-positive
python -B tests/sim_daemon_smoke.py target/debug/svalinn.exe target/debug/svalinn-sim.exe
```

The positive gate requires an observed kernel-signalled process exit matching the launched PID and birth token in a daemon timeline. A process snapshot alone, a refusal or a missing event fails. The second gate requires a nonzero verifier result for the inert fileless fixture. Neither gate certifies PowerShell script-block or TCP ETW coverage.

### Windows verifier coverage

Global sensor health and telemetry queries count unnamed registry writes as a coverage gap: without a key name the daemon cannot determine whether a startup key changed. For the native-process and fileless-lolbin checks only, `GetProcessEvidenceHealth` excludes exactly those delivered-but-unnamed registry events. Registry observations cannot supply evidence to these checks. Session changes, shared queue/storage loss and other sensor gaps still invalidate the result. A native positive must match `win32_process_exit`, the runner PID, its OS birth token, image and time window; a fixture or unrelated process cannot satisfy it.
