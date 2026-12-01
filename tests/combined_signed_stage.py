"""Opt-in live public metadata rehearsal. No vulnerable software or samples downloaded."""
import os, re, sqlite3, subprocess, sys, tempfile
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

if not __debug__:
    raise RuntimeError("enable assertions")
bins = Path(sys.argv[1]).resolve(strict=True)
ext = ".exe" if os.name == "nt" else ""
builder, agent = [bins / (name + ext) for name in ("edr-intel-builder", "svalinn")]
fixtures = Path(__file__).resolve().parents[1] / "fixtures/offline-v1"

def run(args, *, missing_key=False):
    env = os.environ.copy()
    if missing_key:
        env.pop("ABUSECH_AUTH_KEY", None)
    p = subprocess.run(args, env=env, capture_output=True, text=True, timeout=240)
    print(subprocess.list2cmdline(list(map(str,args))), "exit", p.returncode, p.stdout, p.stderr, flush=True)
    if missing_key:
        assert p.returncode != 0 and "ABUSECH_AUTH_KEY required" in p.stderr
    else:
        p.check_returncode()

with tempfile.TemporaryDirectory(prefix="svalinn-combined-") as tmp:
    root = Path(tmp)
    keys, feed, store = [root / k for k in ("keys", "feed", "store")]
    run([builder, "keygen", "--out-dir", keys])
    now = datetime.now(timezone.utc)
    stamp = lambda t: t.strftime("%Y-%m-%dT%H:%M:%SZ")
    args = [builder, "build", "--online", "--osv-id", "GHSA-jfh8-c2jp-5v3q",
            "--nvd-id", "CVE-2021-44228", "--fixture-dir", fixtures, "--key-file",
            keys/"fixture.seed", "--out-dir", feed, "--built-at", stamp(now-timedelta(minutes=1)),
            "--expires-at", stamp(now+timedelta(days=1)), "--sequence", "81"]
    run(args, missing_key=True)
    assert not feed.exists() and not list(root.glob(".svalinn-build-*"))
    run(args + ["--sources", "public"])
    run([agent, "--store", store, "update", "--feed", feed, "--public-key", keys/"fixture.pub"])
    uri = (store/"versions/81/threat_intel.sqlite").as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        meta = dict(db.execute("SELECT key,value FROM db_meta"))
        assert meta["feed_profile"] == "staging-fixture-plus-live-public-three"
        assert all(re.fullmatch("[a-f0-9]{64}", meta[k+"_upstream_sha256"]) for k in ("kev","osv","nvd"))
        rows = list(db.execute("SELECT source,is_kev,kev_due_date FROM vulnerabilities WHERE cve_id=? AND source NOT LIKE 'mock:%'", ("CVE-2021-44228",)))
        print("Cross-source KEV annotations:", rows)
        assert len(rows) == 3 and len(set(r[0] for r in rows)) == 3 and all(r[1] == 1 and r[2] for r in rows)
        assert len(set(r[2] for r in rows)) == 1
    print("PASS: missing-key rollback and signed public-three KEV correlation; not a release.")
