"""CI-only destructive test restricted to a NEW empty Linux network namespace.
Run as root via unshare --net; never accepts a host, interface or table argument.
"""
import importlib.util, os, pathlib, socket, subprocess as sp, sys, time, uuid

def main():
    if sys.platform != "linux" or os.geteuid() != 0:raise SystemExit("requires disposable Linux namespace")
    if os.stat("/proc/1/ns/net").st_ino == os.stat("/proc/self/ns/net").st_ino:raise SystemExit("refuse initial network namespace")
    if {n for _,n in socket.if_nameindex()} != {"lo"}:raise SystemExit("refuse namespace with other interfaces")
    src=pathlib.Path(__file__).resolve().parents[1]/"crates/edr-agent/src/contain_posix.py"
    spec=importlib.util.spec_from_file_location("lease",src);c=importlib.util.module_from_spec(spec);spec.loader.exec_module(c)
    def ok(*cmd):sp.run(cmd,check=True,stdout=sp.DEVNULL,timeout=8)
    def ping(ip, prefix=()):return sp.run([*prefix,"ping","-n","-c","1","-W","1",ip],stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=5).returncode==0
    ok("ip","link","set","lo","up")
    with sp.Popen(["unshare","-n","--","sleep","180"]) as child:
        try:
            for _ in range(50):
                if os.stat(f"/proc/{child.pid}/ns/net").st_ino!=os.stat("/proc/self/ns/net").st_ino:break
                time.sleep(.1)
            else:raise RuntimeError("peer namespace not ready")
            peer=("nsenter","-t",str(child.pid),"-n","--")
            ok("ip","link","add","svpeer","type","veth","peer","name","sveth")
            ok("ip","link","set","svpeer","netns",str(child.pid))
            for prefix,dev,ip,ip6 in [((),"sveth","192.0.2.1/30","2001:db8::1/64"),(peer,"svpeer","192.0.2.2/30","2001:db8::2/64")]:
                ok(*prefix,"ip","addr","add",ip,"dev",dev)
                ok(*prefix,"ip","-6","addr","add",ip6,"dev",dev,"nodad")
                ok(*prefix,"ip","link","set",dev,"up")
            def remote(expected):
                for side, dest in [((),"192.0.2.2"),(peer,"192.0.2.1"),((),"2001:db8::2"),(peer,"2001:db8::1")]:
                    assert ping(dest,side) is expected,(dest,expected)
            remote(True)
            assert ping("::1")
            uid=uuid.uuid4()
            until=int(time.time())+60
            c.linux("arm",uid,until,c.run);assert ping("192.0.2.2")
            c.linux("apply",uid,until,c.run)
            remote(False)
            assert ping("127.0.0.1") and ping("::1")
            a,b=socket.socketpair(socket.AF_UNIX)
            with a,b:
                a.sendall(b"x");assert b.recv(1)==b"x"
            # No daemon tick or cleanup call. The kernel itself must release traffic.
            time.sleep(max(0,until-time.time())+1.5)
            remote(True)
            c.linux("clear",uid,until,c.run)
            print("PASS: native nft, both IP families, loopbacks and Unix IPC, remote ingress and egress blocked and automatic release without daemon")
        finally:child.terminate()
if __name__=="__main__":main()

