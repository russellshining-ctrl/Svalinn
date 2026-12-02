"""Real daemon read-only IPC and PID-attributed benign loopback traffic, no host isolation."""
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time

def main():
    exe=Path(sys.argv[1]).resolve(strict=True)
    feed=Path(__file__).resolve().parents[1]/"docs/TASK_1_4A_DEMO"
    # Resolve Darwin's /tmp symlink before the daemon validates physical paths.
    with tempfile.TemporaryDirectory(dir=Path("/tmp").resolve()) as t:
        base=Path(t)
        store,watch,vault,trust,log=(base/n for n in ("s","w","v","trust","events"))
        for d in (watch,vault,trust):d.mkdir(mode=0o700)
        env=dict(os.environ,SVALINN_ENABLE_HOST_ISOLATION="0",SVALINN_AUDIT_TRUST_ROOT=str(trust))
        cli=[exe,"--store",store]
        subprocess.run([*cli,"update","--feed",feed/"feed","--public-key",feed/"fixture.pub"],env=env,check=True)
        def query(name,**params):
            proc=subprocess.run([*cli,"forensics-control"],input=json.dumps({"method":name,"params":params}),capture_output=True,text=True,env=env,timeout=6)
            return json.loads(proc.stdout) if proc.returncode==0 else {}
        with socket.socket() as server:
            server.bind(("127.0.0.1",0));server.listen(1)
            with socket.create_connection(server.getsockname()) as peer,server.accept()[0] as conn,subprocess.Popen([*cli,"--jsonl",log,"daemon",watch,"--quarantine",vault],env=env) as daemon:
                try:
                    end=time.monotonic()+40
                    while time.monotonic()<end:
                        assert daemon.poll() is None,"daemon exited before sensor query"
                        isolation=query("GetHostIsolation")
                        if isolation:
                            assert isolation["state"]=="Unavailable"
                            result=query("QueryTelemetry",before=2**63-1,limit=100)
                            if any(x["observation"]["pid"]==os.getpid() and x["observation"]["source"]=="posix_tcp_snapshot"
                                   and x["observation"]["context"]==f"127.0.0.1:{server.getsockname()[1]}" for x in result.get("rows",[])):
                                peer.sendall(b"x");assert conn.recv(1)==b"x"
                                print("PASS: native POSIX daemon, local IPC, live TCP attribution, no isolation")
                                return
                        time.sleep(.3)
                    raise AssertionError("no PID-attributed loopback evidence")
                finally:
                    daemon.terminate()
                    try:daemon.wait(timeout=10)
                    except subprocess.TimeoutExpired:daemon.kill();daemon.wait()
if __name__=="__main__":main()

