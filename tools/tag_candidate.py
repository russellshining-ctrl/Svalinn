"""Package native endpoint binaries only; publishing and OS code signing are separate."""
import argparse, hashlib, io, json, os, platform, re, stat, subprocess, sys, tempfile, zipfile
from pathlib import Path
from package_candidate import BINS, ROOT, entry

def valid_tag(tag):
    return bool(re.fullmatch(r"v(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}", tag))

def verify_release_gate(tag, sha, branch, tagged, reviews, actor):
    # Data supplied by the REST API in the job, not dispatch inputs.
    return (valid_tag(tag) and re.fullmatch("[a-f0-9]{40}", sha) is not None
            and branch.get("name")=="main" and branch.get("protected") is True
            and branch.get("commit",{}).get("sha")==sha==tagged.get("sha")
            and independently_approved(reviews,actor))

def independently_approved(rows, actor):
    if not isinstance(rows,list) or not isinstance(actor,str) or not actor: return False
    found=False
    for r in rows:
        if not any(e.get("name")=="svalinn-binary-packaging" for e in r["environments"]): continue
        if r["state"]!="approved": return False
        u=r["user"];login=u.get("login")
        found |= bool(u.get("type")=="User" and isinstance(login,str) and login and login.casefold()!=actor.casefold())
    return found

def package(bin_dir, output, tag, commit):
    if not valid_tag(tag) or not re.fullmatch("[a-f0-9]{40}",commit): raise ValueError("invalid version tag or revision")
    actual=subprocess.check_output(["git","rev-parse","HEAD"],cwd=ROOT,text=True).strip()
    if actual!=commit: raise ValueError("source checkout does not match revision")
    suffix=".exe" if os.name=="nt" else ""
    files={"bin/"+n+suffix:bin_dir/(n+suffix) for n in BINS}
    files.update({n:ROOT/n for n in ("LICENSE-MIT","LICENSE-APACHE")})
    if any(p.is_symlink() or not p.is_file() for p in files.values()): raise ValueError("missing or non-regular input")
    osname=platform.system(); arch=platform.machine()
    if (osname not in ("Darwin","Linux","Windows") or not re.fullmatch(r"[A-Za-z0-9_-]+",arch)): raise ValueError("unsupported platform")
    name=f"Svalinn-{tag}-{osname}-{arch}.zip"
    output.mkdir(exist_ok=False)
    # Stage outside output: failed verification cannot leave an uploadable archive.
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        tmp=Path(tmp);archive=tmp/name;digests={}
        with zipfile.ZipFile(archive,"w") as z:
            for n,p in sorted(files.items()):
                with p.open("rb") as f: digests[n]=entry(z,n,f,0o755 if n.startswith("bin/") else 0o644)
            info=dict(tag=tag,commit=commit,system=osname,machine=arch,sha256=digests,distribution="unsigned-endpoint-candidate")
            entry(z,"BUILD.json",io.BytesIO(json.dumps(info,sort_keys=True).encode()),0o644)
        with zipfile.ZipFile(archive) as z:
            if sorted(z.namelist())!=sorted([*files,"BUILD.json"]) or json.loads(z.read("BUILD.json"))!=info: raise ValueError("archive metadata mismatch")
            for n,digest in digests.items():
                b=z.read(n)
                if hashlib.sha256(b).hexdigest()!=digest: raise ValueError("archive content changed")
                if n.startswith("bin/"):
                    if not stat.S_IMODE(z.getinfo(n).external_attr>>16)&0o111: raise ValueError("lost executable mode")
                    p=tmp/n;p.parent.mkdir(exist_ok=True);p.write_bytes(b);p.chmod(0o700)
        subprocess.run([sys.executable,"-I",str(ROOT/"tests/postwrite_e2e.py"),str(tmp/"bin"/("svalinn"+suffix))],check=True,timeout=150)
        with archive.open("rb") as f:
            h=hashlib.sha256()
            for chunk in iter(lambda:f.read(1<<20),b""):h.update(chunk)
        (output/(name+".sha256")).write_text(h.hexdigest()+"  "+name+"\n",encoding="ascii")
        os.link(archive,output/name)
        print("Verified native candidate:",name,h.hexdigest())

if __name__=="__main__":
    p=argparse.ArgumentParser();s=p.add_subparsers(dest="action",required=True)
    v=s.add_parser("check");v.add_argument("tag");v.add_argument("sha");v.add_argument("actor");v.add_argument("evidence",type=Path)
    b=s.add_parser("pack");b.add_argument("bin_dir",type=Path);b.add_argument("output",type=Path);b.add_argument("tag");b.add_argument("sha")
    a=p.parse_args()
    if a.action=="check":
        d=a.evidence
        def load(name):return json.loads((d/name).read_bytes())
        if not verify_release_gate(a.tag,a.sha,load("branch.json"),load("tag.json"),load("reviews.json"),a.actor):sys.exit("release packaging gate rejected")
    else:package(a.bin_dir,a.output,a.tag,a.sha)
