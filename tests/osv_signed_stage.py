"""Opt-in OSV signed staging test; creates lockfiles but installs no npm packages."""
import hashlib, json, re, sqlite3, subprocess, sys, tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

bins = Path(sys.argv[1]).resolve(strict=True)
exe = ".exe" if sys.platform == "win32" else ""
builder, agent = [bins/(n+exe) for n in ("edr-intel-builder","svalinn")]
fixture = Path(__file__).resolve().parents[1]/"fixtures/offline-v1"
advisory = "GHSA-35jh-r3h4-6jhm"

def run(*args):
    p = subprocess.run(args, capture_output=True, encoding="utf-8",timeout=180)
    print(subprocess.list2cmdline(list(map(str,args))), "exit",p.returncode,p.stdout,p.stderr,flush=True)
    p.check_returncode()
    return p.stdout

with tempfile.TemporaryDirectory(prefix="svalinn-osv-stage-") as tmp:
    root=Path(tmp); keys=root/"keys"; feed=root/"feed"; store=root/"store"; inv=root/"inventory"
    run(builder,"keygen","--out-dir",keys)
    now=datetime.now(timezone.utc)
    stamp=lambda t:t.strftime("%Y-%m-%dT%H:%M:%SZ")
    run(builder,"build-osv-staging","--id",advisory,"--fixture-dir",fixture,"--out-dir",feed,
        "--key-file",keys/"fixture.seed","--sequence","52","--built-at",stamp(now-timedelta(minutes=1)),
        "--expires-at",stamp(now+timedelta(days=1)))
    run(agent,"--store",store,"update","--feed",feed,"--public-key",keys/"fixture.pub")
    db=sqlite3.connect((store/"versions/52/threat_intel.sqlite").as_uri()+"?mode=ro",uri=True)
    try:
        meta=dict(db.execute("select key,value from db_meta"))
        assert meta["feed_profile"]=="staging-fixture-plus-live-osv"
        assert re.fullmatch("[a-f0-9]{64}",meta["osv_upstream_sha256"])
        assert meta["osv_source_url"]=="https://api.osv.dev/v1/vulns/"+advisory
        assert "CVE-2021-23337" in json.loads(meta["osv_aliases"])
        print("signed provenance",json.dumps({k:v for k,v in meta.items() if k.startswith("osv_")}))
    finally:
        db.close()
    inv.mkdir()
    for name,version,expected in [("lodash","4.17.20","Affected"),("lodash","4.17.21","OutsideAffectedSet"),("lodash.template","4.5.0","Affected"),("lodash.template","4.5.1","OutsideAffectedSet")]:
        lock={"lockfileVersion":3,"packages":{"node_modules/"+name:{"version":version}}}
        (inv/"package-lock.json").write_text(json.dumps(lock),encoding="utf-8")
        rows=list(map(json.loads,run(agent,"--store",store,"scan-vuln",inv).splitlines()))
        findings=[f for r in rows if r["event"]=="assessment" for f in r["assessment"]["findings"] if f["source_id"]==advisory]
        assert len(findings)==1 and findings[0]["verdict"]==expected and findings[0]["cve_id"]=="CVE-2021-23337"
    print("PASS signed OSV advisory: four boundary checks; no vulnerable package installed.")
