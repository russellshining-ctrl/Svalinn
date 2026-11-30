"""A read-only lockfile scan must never mix two signed, atomically activated snapshots."""
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib, json, os, shutil, subprocess, sys, tempfile, time
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
bins=Path(sys.argv[1]).resolve(strict=True)
ext=".exe" if os.name=="nt" else ""
builder,agent=[bins/(n+ext) for n in ("edr-intel-builder","svalinn")]
count=1800
expire=sys.argv[2:]==["--expire"]
if sys.argv[2:] and not expire: raise ValueError("unknown option")

def run(*args):
    p=subprocess.run(args,capture_output=True,encoding="utf-8",timeout=120)
    print(subprocess.list2cmdline(list(map(str,args))),"exit",p.returncode,p.stdout,p.stderr,flush=True)
    p.check_returncode()
    return p.stdout

def observe(line):
    row=json.loads(line)
    if row["event"]!="assessment" or row["package"]["package_name"]!="demo-widget":
        raise RuntimeError("unexpected assessment")
    a=row["assessment"]
    matches=[f for f in a["findings"] if f["vuln_id"]=="OSV-FIXTURE-WIDGET"]
    if len(matches)!=1:
        raise RuntimeError("missing or duplicate test finding")
    return a["sequence"],matches[0]["verdict"]

with tempfile.TemporaryDirectory(prefix="svalinn-snapshot-scan-") as t:
    base=Path(t);keys=base/"keys";store=base/"store";inv=base/"inventory";inv.mkdir()
    run(builder,"keygen","--out-dir",keys)
    now=datetime.now(timezone.utc); stamp=lambda d:d.strftime("%Y-%m-%dT%H:%M:%SZ")
    def activate(n):
        run(agent,"--store",store,"update","--public-key",keys/"fixture.pub","--feed",base/str(n))
    cutoff=now+timedelta(seconds=25)
    for n,fixed in [(60,"2.0.0"),(61,"1.0.0")]:
        f=base/("source-"+str(n));shutil.copytree(ROOT/"fixtures/offline-v1",f)
        osv=f/"osv.json"; a=json.loads(osv.read_bytes())
        p=a[0]["affected"][0];p["package"]["ecosystem"]="npm";p["ranges"][0]["events"][-1]["fixed"]=fixed
        osv.write_text(json.dumps(a),encoding="utf-8")
        run(builder,"build","--fixture-dir",f,"--key-file",keys/"fixture.seed","--out-dir",base/str(n),
            "--sequence",str(n),"--built-at",stamp(now-timedelta(minutes=1)),"--expires-at",stamp(cutoff if expire and n==60 else now+timedelta(days=1)))
    activate(60)
    def lock(n):
        data={"lockfileVersion":3,"packages":{
            f"node_modules/parent-{i}/node_modules/demo-widget":{"version":"1.5.0"} for i in range(n)}}
        raw=json.dumps(data).encode()
        (inv/"package-lock.json").write_bytes(raw)
        print("input entries",n,"lockfile SHA256",hashlib.sha256(raw).hexdigest())
    lock(count)
    args=[agent,"--store",store,"scan-vuln",inv]
    with subprocess.Popen(args,bufsize=0,stdout=subprocess.PIPE,stderr=subprocess.PIPE) as proc:
        try:
            header=json.loads(proc.stdout.readline())
            if header.get("packages")!=count: raise RuntimeError("incomplete inventory")
            first=observe(proc.stdout.readline())
            if first!=(60,"Affected"): raise RuntimeError("unexpected initial snapshot")
            # Pause draining stdout so the current scan cannot finish before activation.
            activate(61)
            if expire:
                time.sleep(max(0,(cutoff-datetime.now(timezone.utc)).total_seconds())+0.2)
            rest,err=proc.communicate(timeout=60)
            if expire:
                print("expected expiry refusal:",err.decode().strip(),flush=True)
                if proc.returncode==0 or b"inventory snapshot no longer valid" not in err:
                    raise RuntimeError("scan did not stop on old snapshot expiration")
            elif proc.returncode: raise RuntimeError(err.decode())
            seen=Counter([first]+[observe(x) for x in rest.splitlines()])
            print(subprocess.list2cmdline(list(map(str,args))),"exit",proc.returncode,"observed",sorted(seen.items()))
        finally:
            if proc.poll() is None: proc.kill();proc.wait()
    lock(1)
    second=run(*args)
    if observe(second.splitlines()[1])!=(61,"OutsideAffectedSet"):
        raise RuntimeError("new scan did not observe new signed predicate")
    if expire:
        if set(seen)!={(60,"Affected")} or not 0<sum(seen.values())<count:
            raise RuntimeError("unexpected partial result on expiry")
        print("PASS: expired in-flight assessment stopped; next scan used valid replacement")
    elif seen!={(60,"Affected"):count}:
        raise RuntimeError("mixed sequences or verdicts within one inventory scan")
    else: print("PASS: in-flight inventory kept old sequence and predicate; subsequent inventory saw new sequence and predicate")
