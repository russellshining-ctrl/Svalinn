"""Offline IPC smoke with a real, disposable daemon. No Confirm or host actions.
Usage: python tests/sim_daemon_smoke.py <svalinn> <svalinn-sim>
This checks verifier honesty, not native fileless attack coverage.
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

daemon, sim = (Path(p).resolve(strict=True) for p in sys.argv[1:])
feed = Path(__file__).resolve().parents[1] / "docs/TASK_1_4A_DEMO"
lab = Path(tempfile.gettempdir()) / ("svalinn_canary_lab-" + str(uuid.uuid4()))


def command(*argv, expect=None):
    p = subprocess.run(argv, capture_output=True, timeout=90)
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
            command(sim, "run", "--scenario", "fileless-lolbin", "--sandbox", lab,
                    "--ipc-socket", endpoint, expect=0)
            saved = {p.name: p.read_bytes() for p in lab.iterdir()}
            time.sleep(2)
            result = command(sim, "verify", "--sandbox", lab, "--ipc-socket", endpoint,
                             "--expect-incident-count", "1", "--expect-zero-silent-mutation")
            report = json.loads(result.stdout)
            if result.returncode == 0:
                assert report["ok"] and report["matched_observations"] >= 2
                print("native tagged detection observed")
            else:
                assert not report["ok"] and ("run-attributed incidents" in report["error"] or
                                              "missing daemon-observed technique" in report["error"]), report
                print("native coverage NOT demonstrated; verifier correctly refused")
            assert {p.name: p.read_bytes() for p in lab.iterdir()} == saved
            assert not list(vault.iterdir())
        finally:
            child.terminate()
            child.wait(timeout=30)
            command(sim, "cleanup", "--sandbox", lab, expect=0)
    assert not lab.exists()
