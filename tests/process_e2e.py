"""Exercise actual watch polling using harmless child processes. No external requests."""
import json
import os
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path

exe = Path(sys.argv[1]).resolve(strict=True)
fixture = Path(__file__).resolve().parents[1] / "docs/TASK_1_4A_DEMO"
canary = "svalinn-private-argv-" + uuid.uuid4().hex


def stop(p):
    if p.poll() is None:
        p.terminate()
    p.wait(timeout=10)


def rows(path):
    if not path.exists():
        return []
    # A live writer may not have committed the final line yet.
    return [json.loads(s) for s in path.read_bytes().split(b"\n")[:-1] if s.strip()]


with tempfile.TemporaryDirectory(prefix="svalinn-process-") as tmp:
    base = Path(tmp).resolve(strict=True)
    root, store, log = base/"watch", base/"store", base/"events.jsonl"
    root.mkdir()
    subprocess.run([exe, "--store", store, "update", "--feed", fixture/"feed",
                    "--public-key", fixture/"fixture.pub"], check=True, timeout=30,
                   stdout=subprocess.DEVNULL)
    # Baseline is already alive when the monitor takes its initial snapshot.
    sleeper = [sys.executable, "-c", "import time; time.sleep(60)", canary]
    baseline = subprocess.Popen(sleeper)
    try:
        watcher = subprocess.Popen([exe, "--store", store, "--jsonl", log, "watch", root,
                                    "--seconds", "8"], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 15
            while not any(r["event"] == "ready" for r in rows(log)):
                if watcher.poll() is not None:
                    _, err = watcher.communicate(timeout=5)
                    raise RuntimeError(f"watch exited before ready (exit {watcher.returncode}): "
                                       + err.decode("utf8", errors="replace").replace(canary, "[redacted]")[:300])
                if time.monotonic() >= deadline:
                    raise RuntimeError("watcher did not become ready")
                time.sleep(.02)
            start = time.monotonic()
            persistent = subprocess.Popen(sleeper)
            try:
                short = []
                for _ in range(5):
                    p = subprocess.Popen([sys.executable, "-c", "pass", canary])
                    assert p.wait(timeout=5) == 0
                    short.append(p.pid)
                observed_ms = None
                while watcher.poll() is None and time.monotonic() < start + 12:
                    if observed_ms is None and any(r.get("pid") == persistent.pid for r in rows(log)):
                        observed_ms = round((time.monotonic()-start)*1000)
                    time.sleep(.02)
                stdout, stderr = watcher.communicate(timeout=5)
                assert watcher.returncode == 0, "watcher failed"
                final = rows(log)
                assert final[-1]["event"] == "stopped"
                assert all(canary.encode() not in b for b in (log.read_bytes(), stdout, stderr))
                events = [r for r in final if r["event"] == "process_observed"]
                hits = [r for r in events if r["pid"] == persistent.pid]
                assert len(hits) == 1 and observed_ms is not None
                assert not any(r["pid"] == baseline.pid for r in events)
                short_hits = len(set(short) & {r["pid"] for r in events})
                print(f"long-lived new child=1/1; latency_ms={observed_ms}; baseline=0; "
                      f"short-lived children={short_hits}/5; argv canary absent", flush=True)
                assert hits[0].get("ppid") == os.getpid(), "missing or incorrect parent PID"
                assert hits[0]["start"] > 0 and hits[0]["name"]
                assert set(hits[0]) == {"event","pid","ppid","start","name"}
                print("PASS: verified parent PID, process identity and privacy field allowlist")
            finally:
                stop(persistent)
        finally:
            stop(watcher)
    finally:
        stop(baseline)
