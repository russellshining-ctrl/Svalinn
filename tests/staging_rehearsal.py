"""Local-only rehearsal, no GitHub token or release. Uses only ephemeral fixture keys."""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"tools"))
from staging_gate import ENV, PREFIX, newer, reviewed
from staging_candidate import ASSETS

def require(condition):
    if not condition:
        raise RuntimeError("staging rehearsal failed")

r={"state":"approved","environments":[{"name":ENV}],"user":{"type":"User","login":"reviewer"}}
require(reviewed([r],"operator"))
for v in ([],[dict(r,state="rejected")],[dict(r,environments=[])],[dict(r,user={"type":"Bot","login":"bot"})],[dict(r,user={"type":"User","login":"OPERATOR"})]):
    require(not reviewed(v,"operator"))
require(newer([],2) and newer([{"ref":PREFIX+"1"}],2))
for v in ("2","3","02","x"):
    require(not newer([{"ref":PREFIX+v}],2))

bins=Path(sys.argv[1]).resolve(strict=True)
with tempfile.TemporaryDirectory(prefix="svalinn-release-rehearsal-") as t:
    root=Path(t)
    builder=bins/("edr-intel-builder.exe" if os.name=="nt" else "edr-intel-builder")
    for keyname in ("a","b"):
        subprocess.run([builder,"keygen","--out-dir",root/keyname],check=True)
    def invoke(dest,pin):
        env=dict(os.environ)
        for var,key,path in [("STAGING_SEED_B64","a","fixture.seed"),("STAGING_PUBLIC_B64",pin,"fixture.pub")]:
            env[var]=base64.b64encode((root/key/path).read_bytes()).decode("ascii")
        cmd=[sys.executable,ROOT/"tools/staging_candidate.py",bins,dest,"73"]
        result=subprocess.run(cmd,capture_output=True,encoding="utf-8",env=env,timeout=180)
        # Never print secret values even if a regression writes them to stderr.
        require(all(env[v] not in result.stdout+result.stderr for v in ("STAGING_SEED_B64","STAGING_PUBLIC_B64")))
        print(subprocess.list2cmdline(list(map(str,cmd))),"exit",result.returncode,result.stdout,result.stderr,flush=True)
        return result
    bad=root/"bad"; fail=invoke(bad,"b")
    require(fail.returncode!=0 and "signature" in (fail.stdout+fail.stderr).lower() and not list(bad.iterdir()))
    dest=root/"valid"; require(invoke(dest,"a").returncode==0)
    require({p.name for p in dest.iterdir()}==set(ASSETS))
    digest=lambda: {p.name:hashlib.sha256(p.read_bytes()).hexdigest() for p in dest.iterdir()}
    before=digest()
    fail=invoke(dest,"a")
    require(fail.returncode!=0 and "existing destination" in fail.stderr and digest()==before)
    require(not list(root.glob(".svalinn-private-*")))
    print("verified", json.dumps(before,sort_keys=True))
    print("PASS: independent review and monotonic sequence guards; rejected wrong key; verified five staging assets; existing output intact.")
