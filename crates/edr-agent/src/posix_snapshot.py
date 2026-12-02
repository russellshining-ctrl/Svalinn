"""Read-only metadata snapshot; never reads scripts, command lines, packets or plist contents."""
import json
import os
import pathlib
import selectors
import stat
import subprocess
import sys
import time

CAP = 256
def connections(raw):
    import ipaddress
    pid = None
    result = set()
    for field in raw.splitlines():
        if field.startswith(b"p"):
            digits = field[1:]
            pid = int(digits) if digits.isdigit() and len(digits) <= 10 else None
        elif pid and 0 < pid < 2**32 and field.startswith(b"n") and b"->" in field:
            try:
                addr, port = field.split(b"->",1)[1].decode("ascii").rsplit(":",1)
                ip = ipaddress.ip_address(addr.strip("[]"))
                n = int(port)
                if 0 < n < 65536 and "%" not in str(ip):
                    result.add((pid,f"[{ip}]:{n}" if ip.version==6 else f"{ip}:{n}"))
            except (ValueError,UnicodeError):
                pass
        if len(result)>CAP:
            raise ValueError("connection cap")
    return sorted(result)

def sockets(platform):
    exe = "/usr/sbin/lsof" if platform=="darwin" else "/usr/bin/lsof"
    proc = subprocess.Popen([exe,"-nP","-a","-iTCP","-sTCP:ESTABLISHED","-Fpn"],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            env={"LC_ALL":"C","PATH":"/usr/bin:/usr/sbin:/bin:/sbin"})
    data=bytearray()
    try:
        end = time.monotonic()+2
        with selectors.DefaultSelector() as sel:
            sel.register(proc.stdout,selectors.EVENT_READ)
            while True:
                if time.monotonic()>=end or not sel.select(max(0,end-time.monotonic())):
                    raise ValueError("timeout")
                block=os.read(proc.stdout.fileno(),8192)
                if not block: break
                data.extend(block)
                if len(data)>131072:raise ValueError("output cap")
        rc=proc.wait(timeout=max(.01,end-time.monotonic()))
        if rc==1 and not data:return []
        if rc!=0:raise ValueError("provider failed")
        return connections(data)
    finally:
        if proc.poll() is None:proc.kill()
        proc.wait()
        proc.stdout.close()

def config_roots(platform):
    home=pathlib.Path.home()
    if platform=="darwin":
        return [("/Library/LaunchAgents",".plist"),("/Library/LaunchDaemons",".plist"),
                (home/"Library/LaunchAgents",".plist")]
    return [("/etc/cron.d",""),("/etc/systemd/user",""),(home/".config/systemd/user","")]

def configuration(roots, single=()):
    result={}
    def take(p):
        # Do not traverse an explicitly symlinked root or read target contents.
        m=os.stat(p,follow_symlinks=False)
        if stat.S_ISREG(m.st_mode):
            name=str(p)
            if len(name.encode())<=100 and name.isprintable():
                result[name]=f"{m.st_dev}:{m.st_ino}:{m.st_size}:{m.st_mtime_ns}:{m.st_ctime_ns}"
    for root, suffix in roots:
        try:
            if not stat.S_ISDIR(os.stat(root,follow_symlinks=False).st_mode):continue
            with os.scandir(root) as items:
                for i,entry in enumerate(items):
                    if i>=CAP:raise ValueError("configuration cap")
                    if entry.name.endswith(suffix):take(entry.path)
        except FileNotFoundError:continue
    for f in single:
        try:take(f)
        except FileNotFoundError:pass
    if len(result)>CAP:raise ValueError("configuration cap")
    return result

def snapshot(platform):
    out = {}
    for key,fn in (("network",lambda:sockets(platform)),
                   ("config",lambda:configuration(config_roots(platform),["/etc/crontab"] if platform=="linux" else []))):
        try:out[key]=fn()
        except (OSError,subprocess.SubprocessError,ValueError):out[key]=None
    return out

if __name__=="__main__":
    print(json.dumps(snapshot(sys.platform),ensure_ascii=True,separators=(",",":")))
