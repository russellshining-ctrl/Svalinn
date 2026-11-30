"""Opt-in anonymous reads; make sure an unavailable private staging feed cannot replace an installed version."""
import hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path

exe=Path(sys.argv[1]).resolve(strict=True)
fixture=Path(__file__).resolve().parents[1]/"docs/TASK_1_4A_DEMO"
env=dict(os.environ)
env.pop("SVALINN_GITHUB_TOKEN",None)

def run(*args):
    cmd=[exe,"--store",store,*args]
    p=subprocess.run(cmd,env=env,capture_output=True,encoding="utf-8",timeout=90)
    print(subprocess.list2cmdline(list(map(str,cmd))),"exit",p.returncode,p.stdout,p.stderr,flush=True)
    return p

with tempfile.TemporaryDirectory(prefix="svalinn-remote-negative-") as t:
    store=Path(t)/"store"; key=fixture/"fixture.pub"
    run("update","--feed",fixture/"feed","--public-key",key).check_returncode()
    def hashes():
        return {str(p.relative_to(store)):hashlib.sha256(p.read_bytes()).hexdigest()
                for p in store.rglob("*") if p.is_file()}
    baseline=hashes()
    for tag,error in [("latest","FORMAT:"),("svalinn-staging-9223372036854775807","lookup HTTP 404")]:
        p=run("update","--feed","github-release:"+tag,"--public-key",key)
        if p.returncode==0 or error not in p.stderr or hashes()!=baseline:
            raise RuntimeError("negative case or preservation check failed")
    sample=Path(t)/"sample.txt";sample.write_bytes(b"SVALINN-OFFLINE-DEMO-14A")
    out=run("scan-file",sample);out.check_returncode()
    if {a["category"] for a in json.loads(out.stdout)["alerts"]}!={"IocHit","YaraMatch"}:
        raise RuntimeError("previous feed did not detect fixture")
    print("PASS: anonymous 404 and invalid tag preserved all installed bytes and dual detection")
