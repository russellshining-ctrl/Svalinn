"""Native offline daemon + private IPC; all writes stay in a disposable fixture."""
import hashlib
import json
import os
import signal
from pathlib import Path
import subprocess
import sys
import tempfile
import time

exe = Path(sys.argv[1]).resolve(strict=True)
feed = Path(__file__).resolve().parents[1] / "docs/TASK_1_4A_DEMO"
marker = b"SVALINN-OFFLINE-DEMO-14A"

def until(read):
    end = time.monotonic() + 15
    while time.monotonic() < end:
        if result := read():
            return result
        time.sleep(.025)
    raise AssertionError("fixture deadline exceeded")

# Short physical paths keep the AF_UNIX socket below platform limits.
with tempfile.TemporaryDirectory(dir=None if os.name == "nt" else "/tmp") as tmp:
    base = Path(tmp).resolve()
    root, vault, store, log = (base / s for s in ("watch", "vault", "store", "events"))
    root.mkdir()
    vault.mkdir()
    cli = [str(exe), "--store", str(store)]

    def run(*args, error=None):
        r = subprocess.run([*cli, *args], capture_output=True, text=True, encoding="utf8", timeout=15)
        print(*args, "exit", r.returncode, r.stdout.strip(), r.stderr.strip(), flush=True)
        if error:
            assert r.returncode and json.loads(r.stderr)["code"] == error, r
            return
        assert r.returncode == 0, r
        return json.loads(r.stdout)

    run("update", "--feed", feed / "feed", "--public-key", feed / "fixture.pub")
    args = [*cli, "--jsonl", str(log), "daemon", str(root), "--quarantine", str(vault), "--proposal-ttl", "3"]
    trust = base / "audit-trust"
    trust.mkdir()
    daemon_env = dict(os.environ, SVALINN_AUDIT_TRUST_ROOT=str(trust))
    with subprocess.Popen(args, stdout=subprocess.DEVNULL, env=daemon_env) as child:
        try:
            def rows():
                assert child.poll() is None
                return [json.loads(x) for x in log.read_bytes().split(b"\n")[:-1]] if log.exists() else []

            until(lambda: any(r["event"] == "ready" for r in rows()))
            print("sensor", [r for r in rows() if r["event"].startswith("sensor_")], flush=True)
            def create(name):
                p = root / name
                p.write_bytes(marker)
                event = until(lambda: next((r for r in rows() if r["event"] == "proposal_pending" and Path(r["path"]).name == name), None))
                assert p.read_bytes() == marker and not (vault / event["id"]).exists()
                assert any(i["proposal_id"] == event["id"] for i in run("proposals")["items"])
                return p, event["id"]
            p, expired = create("expire.txt")
            journal = next(store.glob("proposals-*/" + expired + ".jsonl"))
            until(lambda: b"PROPOSAL_EXPIRED" in journal.read_bytes())
            run("approve", expired, error="PROPOSAL_EXPIRED")
            assert p.read_bytes() == marker and not list(vault.iterdir())
            p, drift = create("drift.txt")
            p.write_bytes(b"new harmless content")
            run("approve", drift, error="TARGET_DRIFT")
            assert p.read_bytes() == b"new harmless content" and not list(vault.iterdir())
            p, rejected = create("reject.txt")
            run("reject", rejected)
            run("approve", rejected, error="INVALID_PROPOSAL_STATE")
            assert p.read_bytes() == marker and not list(vault.iterdir())
            p, approved = create("approve.txt")
            assert run("approve", approved)["code"] == "PROPOSAL_APPROVED"
            assert not p.exists() and (vault / approved / "payload.blob").read_bytes() == marker
            run("approve", approved, error="INVALID_PROPOSAL_STATE")
            assert not run("proposals")["items"]
            history = lambda key: [json.loads(line)["event"]["code"] for line in (journal.parent / (key + ".jsonl")).read_bytes().splitlines()]
            assert history(approved) == ["PROPOSAL_CREATED", "PROPOSAL_APPROVED", "EXECUTION_STARTED", "EXECUTION_SUCCEEDED"]
            assert history(drift)[-1] == "TARGET_DRIFT"
            denied = [json.loads(s) for s in (journal.parent / "denied.jsonl").read_bytes().splitlines()]
            assert any(d["proposal_id"] == approved and d["code"] == "INVALID_PROPOSAL_STATE" for d in denied)
            # Deliberately damage only a disposable ledger, after every active proposal is terminal.
            assert list(trust.glob(f"audit-*/{rejected}.head"))
            rejected_journal = journal.parent / f"{rejected}.jsonl"
            prefix = rejected_journal.read_bytes().splitlines(keepends=True)[0]
            rejected_journal.write_bytes(prefix)
            # Listing touches only active streams; directly accessing the truncated
            # terminal stream must still fail closed, as must startup verification.
            assert not run("proposals")["items"]
            run("approve", rejected, error="AUDIT_TAMPER_DETECTED")
            assert rejected_journal.read_bytes() == prefix
            assert (root / "reject.txt").read_bytes() == marker and not (vault / rejected).exists()
        except BaseException:
            if log.exists():
                print("daemon events:", log.read_text(encoding="utf8"), flush=True)
            raise
        finally:
            if child.poll() is None:
                if os.name == "nt":
                    child.kill()
                else:
                    child.send_signal(signal.SIGINT)
                child.wait(timeout=30)
    restart = subprocess.run([*cli, "daemon", root, "--quarantine", vault, "--seconds", "2"],
                             capture_output=True, env=daemon_env, timeout=15)
    assert restart.returncode and b"AUDIT_TAMPER_DETECTED" in restart.stderr, restart
    assert rejected_journal.read_bytes() == prefix
    assert (root / "reject.txt").read_bytes() == marker and not (vault / rejected).exists()
    print("PASS: terminal stream not listed; direct approval and daemon restart detect truncation")
    run("restore", root, "--vault", vault, approved)
    assert p.read_bytes() == marker
    print("PASS: expiry without client, drift, rejection, approved execution, replay denial, restore", hashlib.sha256(marker).hexdigest())
