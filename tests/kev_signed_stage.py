"""Opt-in live integration; one live fetch, private temp keys, no GitHub writes."""
import json, sqlite3, subprocess, sys, tempfile, shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path
bin_dir = Path(sys.argv[1]).resolve(strict=True)
ext = ".exe" if sys.platform=="win32" else ""
builder = bin_dir/("edr-intel-builder"+ext)
agent = bin_dir/("svalinn"+ext)
fixture = Path(__file__).resolve().parents[1]/"fixtures/offline-v1"
def run(*args, fail=None):
    p = subprocess.run(args, capture_output=True, encoding="utf-8", timeout=175)
    print(subprocess.list2cmdline([str(a) for a in args]),"exit",p.returncode,p.stdout,p.stderr,flush=True)
    if fail is None: assert p.returncode==0
    else: assert p.returncode!=0 and fail.lower() in p.stderr.lower(),p.stderr
def utc(t): return t.strftime("%Y-%m-%dT%H:%M:%SZ")
with tempfile.TemporaryDirectory(prefix="svalinn-live-stage-") as temp:
    base=Path(temp);keys=base/"keys"; store=base/"store"; online=base/"online"
    run(builder,"keygen","--out-dir",keys)
    now=datetime.now(timezone.utc)
    def build(cmd, dest, seq):
        run(builder,cmd,"--fixture-dir",fixture,"--key-file",keys/"fixture.seed","--out-dir",dest,"--sequence",str(seq),"--built-at",utc(now-timedelta(minutes=1)),"--expires-at",utc(now+timedelta(days=1)))
    def update(feed,fail=None):
        run(agent,"--store",store,"update","--feed",feed,"--public-key",keys/"fixture.pub",fail=fail)
    build("build",base/"old",50);update(base/"old")
    old=(store/"state.json").read_bytes()
    build("build-kev-staging",online,51)
    for name,error in [("manifest.json.sig","signature"),("threat_intel.sqlite.zst","INTEGRITY: artifact")]:
        bad=base/("bad-"+name);shutil.copytree(online,bad);p=bad/name;b=bytearray(p.read_bytes());b[-1]^=1;p.write_bytes(b)
        update(bad,error)
        assert (store/"state.json").read_bytes()==old
        assert not (store/"versions/51").exists()
    update(online)
    db=store/"versions/51/threat_intel.sqlite"
    with sqlite3.connect(db.as_uri()+"?mode=ro",uri=True) as conn:
        meta=dict(conn.execute("select key,value from db_meta"))
        count=conn.execute("select count(*) from vulnerabilities where source='CISA:KEV' and source_license='CC0-1.0' and is_kev=1").fetchone()[0]
        assert count>0 and meta["feed_profile"]=="staging-fixture-plus-live-kev"
        assert conn.execute("select kev_due_date from vulnerabilities where source='CISA:KEV' and cve_id='CVE-2021-44228'").fetchone()
        assert str(count)+" records" in (online/"FEED_SUMMARY.md").read_text(encoding="utf-8")
        print("verified installed rows",count,"catalog",meta["kev_catalog_version"],"upstream SHA256",meta["kev_upstream_sha256"])
    conn.close()
    marker=base/"demo.txt";marker.write_bytes(b"SVALINN-OFFLINE-DEMO-14A")
    out=subprocess.check_output([agent,"--store",store,"scan-file",marker],encoding="utf-8")
    assert {a["category"] for a in json.loads(out)["alerts"]}=={"IocHit","YaraMatch"}
    print("PASS: baseline 50 retained on both rejections; signed 51 installed; fixture dual detection retained.")

