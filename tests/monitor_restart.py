"""Kill only a disposable test watcher after its quarantine acknowledgement; restart in audit mode."""
import os
import hashlib
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from uuid import UUID

exe = Path(sys.argv[1]).resolve(strict=True)
fixture = Path(__file__).resolve().parents[1] / "docs/TASK_1_4A_DEMO"
marker = b"SVALINN-OFFLINE-DEMO-14A"
expected = hashlib.sha256(marker).hexdigest()


def rows(log):
    if not log.exists():
        return []
    return [json.loads(s) for s in log.read_bytes().split(b"\n")[:-1]]


def wait(log, child, predicate):
    until = time.monotonic() + 12
    while time.monotonic() < until and child.poll() is None:
        for r in rows(log):
            if predicate(r):
                return r
        time.sleep(.01)
    raise AssertionError("expected event not observed before deadline")


def kill_test_child(child):
    if child.poll() is None:
        child.kill()
    return child.wait(timeout=10)


with tempfile.TemporaryDirectory(prefix="svalinn-restart-", dir=None if os.name=="nt" else "/tmp") as tmp:
    base = Path(tmp).resolve()
    store, vault, root = (base / n for n in ("store", "vault", "watch"))
    root.mkdir()
    vault.mkdir()
    log, log2 = base/"first.jsonl", base/"second.jsonl"
    p = root/"harmless.txt"
    args = [exe, "--store", store]

    def run(*tail, expected_exit=0):
        r = subprocess.run([*args, *tail], capture_output=True, text=True,
                           encoding="utf8", errors="replace", timeout=20)
        print("CLI", *tail, "exit", r.returncode, r.stdout.strip(), r.stderr.strip(), flush=True)
        assert r.returncode == expected_exit
        return r

    run("update", "--feed", fixture/"feed", "--public-key", fixture/"fixture.pub")
    state = (store/"state.json").read_bytes()
    cmd = [*args, "--jsonl", log, "watch", root, "--quarantine", vault]
    print("spawn", *cmd, flush=True)
    with subprocess.Popen(cmd, stdout=subprocess.DEVNULL) as w:
        try:
            wait(log, w, lambda r: r["event"] == "ready")
            p.write_bytes(marker)
            event = wait(log, w, lambda r: r["event"] == "proposal_pending" and Path(r["path"]).name == p.name)
            assert p.read_bytes() == marker and not list(vault.iterdir())
            run("approve", event["id"])
            assert event["sha256"] == expected
            assert w.poll() is None
            code = kill_test_child(w)
            assert code != 0
            print("forced child exit", code)
        finally:
            kill_test_child(w)
    first = log.read_bytes()
    assert first.endswith(b"\n") and not any(r["event"] == "stopped" for r in rows(log))
    assert any(r["event"] == "scan" and len(r["alerts"]) == 2 for r in rows(log))
    case_id = str(UUID(event["id"]))
    case = vault/case_id
    assert not p.exists() and (case/"payload.blob").read_bytes() == marker
    rec = (case/"record.json").read_bytes()
    assert json.loads(rec)["sha256"] == expected
    # Existing log must not be truncated when a service reuses the old arguments.
    run("--jsonl", log, "watch", root, "--seconds", "1", expected_exit=1)
    assert log.read_bytes() == first
    cmd = [*args, "--jsonl", log2, "watch", root, "--seconds", "4"]
    print("spawn", *cmd, flush=True)
    with subprocess.Popen(cmd, stdout=subprocess.DEVNULL) as w2:
        try:
            wait(log2, w2, lambda r: r["event"] == "ready")
            run("restore", root, "--vault", vault, case_id)
            hit = wait(log2, w2, lambda r: r["event"] == "scan" and Path(r["path"]).name == p.name)
            assert len(hit["alerts"]) == 2
            assert w2.wait(timeout=12) == 0
        finally:
            kill_test_child(w2)
    assert rows(log2)[-1]["event"] == "stopped"
    assert p.read_bytes() == marker and not (case/"payload.blob").exists()
    assert (case/"record.json").read_bytes() == rec and (store/"state.json").read_bytes() == state
    assert log.read_bytes() == first
    print("PASS: acknowledged log unchanged; case restored and detected after restart;",
          "active state unchanged; restored SHA256", expected)
