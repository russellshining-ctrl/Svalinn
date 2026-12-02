# Svalinn development telemetry fixtures

Not a threat emulator for deployment. All six CLI names are benign test fixtures, not runnable attack techniques. No process launching, script decoding, downloaded code, encryption of existing files, system recovery commands, credential discovery, archive creation, or live-ledger edits. No simulator → daemon telemetry injection. The release packagers explicitly select endpoint binaries. No endpoint depends on this package; publish is disabled. The signed audit drill is an opt-in development feature of edr-approval.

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

| Name | OS activity / validation |
|---|---|
| ransomware-burst | Creates 50 fresh marked document fixtures, one separate deterministic noise preview, and one explanatory note. No overwrite or rename. |
| fileless-lolbin | Inert observation marker plus one fixed HTTP GET. No shell. |
| ai-staged-script | Two inert text markers plus one fixed GET. Never consumes a response as a second stage. |
| infostealer-exfil | One invented inventory and a POST of the literal CANARY, not file contents. |
| tamper-audit | Production ledger verifier accepts a signed, two-record in-memory history, then must reject a byte edit and an otherwise valid truncated prefix. Never opens a real ledger or backup. The separate daemon restore drill is covered in the workspace tests. |
| alert-storm | Creates 500 individually named, low-risk canaries. Default 5-second target window; --seconds accepts 1–30. Filesystem delays may extend it. Not a claim that the sensor observed all 500. |

Default network fixture binds 127.0.0.1:0 and accepts only the connection created by the caller. Optional --mock-c2 takes a numeric 127.0.0.1 or [::1] address with a nonzero port. No DNS, redirects, host data, or received code. External fixtures must acknowledge with the exact HTTP/1.0 204 No Content status line followed by a blank line.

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

verify queries telemetry, attack-chain timelines, pending proposals, host isolation and quarantine; it has no confirmation or mutation command. It uses a pre-run sequence watermark, PID, simulator image and execution interval. It compares scenario-specific technique IDs from observations, never from the fixture files. Run-scoped attribution is deliberately conservative: sensors that omit the image or cannot collect the event may yield a nonzero result. Bursts require at least 50/500 attributable observations and exactly one new pending review per matching incident. A full/truncated IPC list, dropped telemetry, missing baseline or missing tags fails. Run once per fresh dedicated daemon/session; no concurrent operator activity. After a standalone run, verify cannot retroactively establish a baseline.

Zero-silent-mutation here checks original canary paths and exact expected contents, vault IDs and daemon-reported isolation state at observation boundaries. It is not proof against a transient change later reversed, arbitrary system state changes, a compromised daemon, or another process able to alter the receipt. Host-side sensor detections are not guaranteed for inert fixtures. JSON success exits 0; validation failure exits nonzero. Clap syntax errors print conventional CLI diagnostics.

## Filesystem boundary

Only a direct child of the physical system temp directory named svalinn_canary_lab or svalinn_canary_lab-<ASCII suffix> is accepted. New fixtures use exclusive create, canonical physical parent checks (a nonexistent leaf cannot itself be canonicalized), fixed leaf names and bounded, magic-prefixed bytes. No recursive operations. Existing roots must be prepared, empty except for their marker, and exclusively locked. Unix uses a private mode-0700 root and descriptor-relative no-follow opens; Windows rejects reparse points and holds a directory handle that denies deletion. Cleanup preflights all entries, then rechecks the header and expected content before each unlink. On unexpected contents it leaves the directory for inspection, including on partial runs. A partial or corrupted owner/receipt cannot authorize cleanup. Keep the temp directory under a trusted account: a hostile same-user process or admin racing file replacement is outside the isolation boundary. Use a separate OS account or VM when stronger isolation is needed.
