"""Opt-in live test. Never installs advisory software or opens referenced URLs."""
import json, re, sqlite3, subprocess, sys, tempfile, time
from datetime import datetime, timedelta, timezone
from pathlib import Path
if not __debug__: raise RuntimeError("enable assertions")
bins=Path(sys.argv[1]).resolve(strict=True)
ext=".exe" if sys.platform=="win32" else ""
builder,agent=[bins/(n+ext) for n in ("edr-intel-builder","svalinn")]
fixture=Path(__file__).resolve().parents[1]/"fixtures/offline-v1"
def run(*args,fail=False):
    p=subprocess.run(args,capture_output=True,encoding="utf-8",timeout=180)
    print(subprocess.list2cmdline(list(map(str,args))),"exit",p.returncode,p.stdout,p.stderr,flush=True)
    if fail: assert p.returncode!=0 and "SIGNATURE" in p.stderr
    else: p.check_returncode()
    return p.stdout
with tempfile.TemporaryDirectory(prefix="svalinn-nvd-stage-") as tmp:
    root=Path(tmp);keys=root/"keys";store=root/"store"; marker=root/"sample"
    marker.write_bytes(b"SVALINN-OFFLINE-DEMO-14A")
    run(builder,"keygen","--out-dir",keys)
    now=datetime.now(timezone.utc)
    for seq,id in [(71,"CVE-2019-20205"),(72,"CVE-1999-0003")]:
        if seq==72: time.sleep(7)
        feed=root/str(seq)
        run(builder,"build-nvd-staging","--id",id,"--fixture-dir",fixture,"--out-dir",feed,
            "--key-file",keys/"fixture.seed","--sequence",str(seq),"--built-at",(now-timedelta(minutes=1)).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "--expires-at",(now+timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ"))
        install=[agent,"--store",store,"update","--feed",feed,"--public-key",keys/"fixture.pub"]
        if seq==72:
            old=(store/"state.json").read_bytes()
            sig=feed/"manifest.json.sig";original=sig.read_bytes();sig.write_bytes(original[:-1]+bytes([original[-1]^1]))
            run(*install,fail=True);assert (store/"state.json").read_bytes()==old and not (store/"versions/72").exists()
            sig.write_bytes(original)
        run(*install)
        db=sqlite3.connect((store/f"versions/{seq}/threat_intel.sqlite").as_uri()+"?mode=ro",uri=True)
        try:
            meta=dict(db.execute("select key,value from db_meta"));assert meta["feed_profile"]=="staging-fixture-plus-live-nvd"
            assert meta["nvd_source_url"].endswith("cveId="+id) and re.fullmatch("[0-9a-f]{64}",meta["nvd_upstream_sha256"])
            source,license,v3,v4=db.execute("select source,source_license,cvss_v3_score,cvss_v4_score from vulnerabilities where source_id=?",(id,)).fetchone()
            assert source=="NVD" and "not cleared" in license
            terms=db.execute("select cpe_vendor,cpe_product,exact_version,unsupported_reason from vuln_affected where vuln_id=?",("NVD:"+id,)).fetchall()
            if seq==71:
                assert ("saitoha","libsixel","1.8.4",None) in terms and all(not row[3] for row in terms)
                assert v3 is not None and meta["nvd_cvss31_source"]
            else:
                assert len(terms)==1 and terms[0][:3]==(None,None,None) and terms[0][3]
                assert v3 is None and v4 is None
            print("installed:",id,"terms",len(terms),"CVSS3.1",v3,"CVSS4",v4,"source digest",meta["nvd_upstream_sha256"])
        finally: db.close()
        alerts=json.loads(run(agent,"--store",store,"scan-file",marker))["alerts"]
        assert {a["category"] for a in alerts}=={"IocHit","YaraMatch"}
    print("PASS: signed NVD exact mapping, unknown fallback, nullable scores, signature rejection and intact detection baseline.")
