"""Embedded isolated-mode helper. No shell, caller scripts, global flush or ruleset reload."""
import json
import os
import pathlib
import plistlib
import subprocess
import sys
import tempfile
import time
import uuid

NFT = "/usr/sbin/nft"
PF = "/sbin/pfctl"
LAUNCH = "/bin/launchctl"
PYTHON = "/usr/bin/python3"
RUN = pathlib.Path("/private/var/run")
ENV = {"LC_ALL": "C", "PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}

def require(condition, message):
    if not condition:
        raise RuntimeError(message)

def run(args, *, data=None):
    # Commands that could list arbitrary host state stream to a capped temporary
    # file instead of allocating unbounded stdout. None of it is persisted.
    with tempfile.TemporaryFile() as out:
        p = subprocess.run(args, input=data, stdout=out, stderr=subprocess.DEVNULL,
                           env=ENV, timeout=5, cwd="/")
        require(p.returncode == 0, "platform operation failed")
        require(out.tell() <= 1024 * 1024, "platform reply too large")
        out.seek(0)
        return out.read().decode("utf8", "strict").strip()

def seconds(deadline):
    n = int(deadline) - int(time.time())
    require(25 <= n <= 3600, "invalid remaining lease")
    return n

def nft_policy(name, ttl):
    # Kernel timed elements and drops become active in the SAME transaction.
    # Once the elements expire, no rule can match, even if the daemon was killed.
    return (f'create table inet {name} {{ comment "svalinn:{name}"; }}\n'
            f"add set inet {name} live {{ type nf_proto; flags timeout; }}\n"
            f"add element inet {name} live {{ ipv4 timeout {ttl}s, ipv6 timeout {ttl}s }}\n" +
            "".join(f"add chain inet {name} {hook} {{ type filter hook {hook} priority -150; policy accept; }}\n"
                    f'add rule inet {name} {hook} {interface} != "lo" meta nfproto @live drop\n'
                    for hook, interface in (("input","iifname"), ("output","oifname")))).encode("ascii")

def linux(mode, uid, deadline, call):
    name = "sv_" + uid.hex
    if mode == "clear":
        # Only the named table. Failure to enumerate is NOT proof of absence.
        if f"table inet {name}" in call([NFT, "list", "tables"]).splitlines():
            table = json.loads(call([NFT,"-j","list","table","inet",name]))
            owned = [r["table"] for r in table["nftables"] if "table" in r]
            require(len(owned)==1 and owned[0].get("family")=="inet" and owned[0].get("name")==name
                    and owned[0].get("comment")=="svalinn:"+name,"unowned nft table")
            call([NFT, "delete", "table", "inet", name])
        return
    policy = nft_policy(name, seconds(deadline))
    call([NFT, "--check", "-f", "-"], data=policy)
    if mode == "apply":
        call([NFT, "-f", "-"], data=nft_policy(name, seconds(deadline)))

def mac_profile(call, own=None):
    # Dedicated managed PF profile only. Never enable PF or replace the root
    # ruleset. Refuse active states rather than kill unrelated sessions.
    require("Status: Enabled" in call([PF, "-s", "info"]), "PF not enabled")
    require(call([PF, "-sr"]) == 'anchor "svalinn/*" all', "unmanaged PF ruleset")
    # A quick-pass rule in a sibling anchor could bypass the lease filter.
    children = {line.strip() for line in call([PF,"-a","svalinn","-s","Anchors"]).splitlines() if line.strip()}
    allowed = {own, "svalinn/"+own} if own else set()
    require(children <= allowed, "foreign PF sub-anchor")
    require(not call([PF, "-ss"]), "existing PF states")
    interfaces = call([PF, "-vsI"]).splitlines()
    # Darwin pfctl formats each interface as 'name' or 'name (skip)'.
    # Fail closed on unfamiliar flags on interface headers.
    require(bool(interfaces), "cannot inspect interfaces")
    for line in interfaces:
        if "skip" in line.lower() or "(" in line:
            require(line.strip() in ("lo0 (skip)", "lo0 (skipped)"), "unsupported PF interface flags")

WATCH = """import os, pathlib, subprocess, sys, time
pf, launch, anchor, label, folder, wall, mono = sys.argv[1:]
p = pathlib.Path(folder)
def call(args):
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL, timeout=4).returncode == 0
if time.time() < float(wall) and time.monotonic() < float(mono):
    if call([pf,'-a',anchor,'-sr']): (p/'armed').touch(mode=0o600)
elif call([pf,'-a',anchor,'-F','rules']):
    call([launch,'bootout','system/'+label])
"""

def mac(mode, uid, deadline, call):
    name = "sv_" + uid.hex
    anchor, label = "svalinn/" + name, "org.svalinn." + name
    job = "system/" + label
    folder = RUN / label
    plist = folder / "lease.plist"
    armed = folder / "armed"
    if mode == "clear":
        # Root-owned runtime directory is the ownership marker. Bootstrap only
        # occurs after it exists. At reboot transient jobs/rules are not reloaded.
        if folder.exists():
            call([PF, "-a", anchor, "-F", "rules"])
            require(not call([PF,"-a",anchor,"-sr"]), "anchor not cleared")
            try:
                call([LAUNCH, "print", job])
            except RuntimeError:
                pass
            else:
                call([LAUNCH, "bootout", job])
            for p in (armed, plist):
                p.unlink(missing_ok=True)
            folder.rmdir()
        else:
            require(not call([PF,"-a",anchor,"-sr"]), "unowned anchor")
        return
    mac_profile(call)
    ttl = seconds(deadline)
    policy = f'block drop quick on ! lo0 all label "{name}"\n'.encode("ascii")
    require(not call([PF, "-a", anchor, "-sr"]), "anchor occupied")
    call([PF,"-n","-a",anchor,"-f","-"], data=policy)
    if mode == "arm":
        folder.mkdir(mode=0o700)
        args = [PYTHON,"-I","-c",WATCH,PF,LAUNCH,anchor,label,str(folder),
                str(deadline),str(time.monotonic()+ttl)]
        spec = {"Label":label, "ProgramArguments":args, "RunAtLoad":True, "StartInterval":5}
        with plist.open("xb") as f:
            plistlib.dump(spec, f)
        call([LAUNCH, "bootstrap", "system", str(plist)])
        end = time.monotonic()+8
        while not armed.is_file() and time.monotonic()<end:
            time.sleep(.1)
        require(armed.is_file(),"rollback job did not acknowledge")
        return
    require(armed.is_file(),"watchdog not armed")
    call([LAUNCH,"print",job])
    seconds(deadline)
    call([PF, "-a", anchor, "-f", "-"], data=policy)
    require(name in call([PF, "-a", anchor, "-sr"]), "anchor not effective")
    mac_profile(call, name)

def main(args):
    mode, raw_id, raw_deadline = args
    uid = uuid.UUID(raw_id)
    require(str(uid) == raw_id and mode in ("probe","arm","apply","clear"),"invalid lease")
    require(os.geteuid() == 0, "requires separately provisioned root service")
    deadline = int(raw_deadline)
    if sys.platform == "linux":
        if mode == "probe":
            linux("arm",uid,int(time.time())+60,run)
        else:
            linux(mode,uid,deadline,run)
    elif sys.platform == "darwin":
        if mode == "probe":
            mac_profile(run)
            require(os.access(LAUNCH, os.X_OK), "launchd unavailable")
        else:
            mac(mode,uid,deadline,run)
    else:
        raise RuntimeError("unsupported OS")

if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Exception as exc:
        sys.exit("host isolation unavailable: "+str(exc))
