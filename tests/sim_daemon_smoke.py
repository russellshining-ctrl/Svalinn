"""Offline IPC smoke with a real, disposable daemon. No Confirm or host actions.
Usage: python tests/sim_daemon_smoke.py <svalinn> <svalinn-sim> [--native-positive]
Default: rejection only. --native-positive: requires a real Windows kernel exit signal.
"""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import uuid

positive = sys.argv[3:] == ["--native-positive"]
if sys.argv[3:] and not positive:
    raise ValueError("unknown mode")
if positive and os.name != "nt":
    raise RuntimeError("positive test requires Windows, not skipped")
daemon, sim = (Path(p).resolve(strict=True) for p in sys.argv[1:3])
feed = Path(__file__).resolve().parents[1] / "docs/TASK_1_4A_DEMO"
lab = Path(tempfile.gettempdir()) / ("svalinn_canary_lab-" + str(uuid.uuid4()))


def command(*argv, expect=None):
    with subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as process:
        try:
            out, err = process.communicate(timeout=90)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()
            raise
        p = subprocess.CompletedProcess(argv, process.returncode, out, err)
        p.pid = process.pid
    print([str(x) for x in argv], p.returncode, p.stdout.decode(errors="replace"),
          p.stderr.decode(errors="replace"), flush=True)
    if expect is not None and p.returncode != expect:
        raise RuntimeError("unexpected exit status")
    return p


with tempfile.TemporaryDirectory() as d:
    base = Path(d).resolve()
    store, vault, trust, log = (base / s for s in ("store", "vault", "trust", "events"))
    vault.mkdir(mode=0o700)
    trust.mkdir(mode=0o700)
    cmd = [daemon, "--store", store]
    command(*cmd, "update", "--feed", feed / "feed", "--public-key", feed / "fixture.pub", expect=0)
    if os.name == "nt":
        # Rust vault::dir returns the extended, physical Windows path; OsStr uses WTF-8.
        canonical = str(store.resolve())
        if not canonical.startswith("\\\\?\\"):
            canonical = "\\\\?\\" + canonical
        endpoint = hashlib.sha256(canonical.encode("utf8", "surrogatepass")).hexdigest()
    else:
        endpoint = str(store / "ipc" / "ipc.sock")
    command(sim, "prepare", "--sandbox", lab, expect=0)
    with subprocess.Popen([*cmd, "--jsonl", log, "daemon", lab, "--quarantine", vault],
                          env=dict(os.environ, SVALINN_AUDIT_TRUST_ROOT=str(trust)),
                          stdout=subprocess.DEVNULL) as child:
        try:
            deadline = time.monotonic() + 60
            while not (log.exists() and any(json.loads(line)["event"] == "ready"
                       for line in log.read_bytes().split(b"\n")[:-1])):
                if child.poll() is not None or time.monotonic() >= deadline:
                    raise RuntimeError("daemon not ready")
                time.sleep(.1)
            run = command(sim, "run", "--scenario", "native-process" if positive else "fileless-lolbin", "--sandbox", lab,
                    "--ipc-socket", endpoint, expect=0)
            saved = {p.name: p.read_bytes() for p in lab.iterdir()}
            deadline = time.monotonic() + 25
            while True:
                result = command(sim, "verify", "--sandbox", lab, "--ipc-socket", endpoint,
                                 "--expect-incident-count", "1", "--expect-zero-silent-mutation")
                report = json.loads(result.stdout)
                if not positive:
                    assert result.returncode != 0 and not report["ok"], report
                    assert any(reason in report["error"] for reason in
                               ("run-attributed incidents", "missing daemon-observed technique",
                                "ETW unavailable")), report
                    print("PASS refusal only: no native fileless coverage claimed")
                    break
                if result.returncode == 0:
                    assert report["ok"] and report["sources"] == ["win32_process_exit"], report
                    assert report["pid"] == run.pid and report["instance"] > 0, report
                    assert report["matched_observations"] >= 1 and len(report["incidents"]) == 1
                    print("PASS positive: kernel-signalled exit independently matched run PID", run.pid)
                    break
                if "observed 0" not in report["error"] or time.monotonic() >= deadline:
                    raise RuntimeError(f"positive native evidence missing: {report}")
                time.sleep(.5)
            assert {p.name: p.read_bytes() for p in lab.iterdir()} == saved
            assert not list(vault.iterdir())
        finally:
            child.terminate()
            child.wait(timeout=30)
            # Preserve bounded, non-payload sensor evidence even on a hosted runner.
            if log.is_file():
                from collections import deque
                with log.open("rb") as events:
                    gaps = deque(maxlen=12)
                    for line in events:
                        if line.endswith(b"\n"):
                            try:
                                event = json.loads(line)
                            except ValueError:
                                continue
                            if event.get("event") in {"coverage_gap", "sensor_degraded", "sensor_started"}:
                                gaps.append(event)
                    print("sensor coverage:", list(gaps), flush=True)
            command(sim, "cleanup", "--sandbox", lab, expect=0)
    assert not lab.exists()
