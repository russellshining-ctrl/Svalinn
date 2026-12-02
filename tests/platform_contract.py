"""Offline contracts for the exact embedded helpers. Never invokes firewall or scheduler."""
import importlib.util
import os
from pathlib import Path
import plistlib
import sys
from types import SimpleNamespace
import tempfile
import time
import unittest
from unittest.mock import patch
import uuid

def load(name):
    path=Path(__file__).resolve().parents[1]/"crates/edr-agent/src"/(name+".py")
    spec=importlib.util.spec_from_file_location(name,path)
    mod=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod
c=load("contain_posix")
s=load("posix_snapshot")
ID=uuid.UUID("04a34897-82fc-42ee-9ac7-89984ce810de")
D=lambda:int(time.time())+120

class Contracts(unittest.TestCase):
    def test_tcp_metadata(self):
        data=b"p31\nn127.0.0.1:40->127.0.0.1:443\nn[::1]:30->[::1]:45\np-1\nnother->1.1.1.1:99\np32\nnbad->hostname:80\n"
        self.assertEqual(s.connections(data),[(31,"127.0.0.1:443"),(31,"[::1]:45")])
        with self.assertRaises(ValueError):
            s.connections(b"".join(f"p{i}\nnmock->127.0.0.1:80\n".encode() for i in range(1,259)))
    def test_config_metadata_not_contents(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"safe.plist"
            p.write_bytes(b"never store the content")
            one=s.configuration([(tmp,".plist")])
            self.assertNotIn("never",str(one))
            p.write_bytes(b"x")
            self.assertNotEqual(one,s.configuration([(tmp,".plist")]))
            p.unlink()
            self.assertEqual(s.configuration([(tmp,".plist")]),{})
    def test_nft_atomic(self):
        calls=[]
        def run(cmd,**kw):
            calls.append((cmd,kw.get("data",b"")))
            return ""
        c.linux("arm",ID,D(),run)
        self.assertEqual(len(calls),1)
        self.assertIn("--check",calls[0][0])
        c.linux("apply",ID,D(),run)
        cmd,data=calls[-1]
        self.assertNotIn("--check",cmd)
        for t in (b'iifname != "lo"', b'oifname != "lo"', b'ipv6 timeout', b'ipv4 timeout', b'@live drop'):
            self.assertIn(t,data)
        self.assertNotIn(b"flush",data)
        calls.clear()
        with self.assertRaises(RuntimeError):c.linux("apply",ID,0,run)
        self.assertFalse(calls)
        c.linux("clear",ID,0,run)
        self.assertEqual(len(calls),1)
        self.assertIn("tables",calls[0][0])
    def test_nft_never_clears_foreign_table(self):
        name="sv_"+ID.hex
        def fake(args,**kw):
            if "tables" in args:return "table inet "+name
            if "-j" in args:return '{"nftables":[{"table":{"family":"inet","name":"foreign"}}]}'
            self.fail("unowned deletion attempted")
        with self.assertRaises(RuntimeError):c.linux("clear",ID,0,fake)
    def test_pf_reject_unmanaged_existing_states_or_skips(self):
        good={("-s","info"):"Status: Enabled",("-sr",):'anchor "svalinn/*" all',("-ss",):"",("-vsI",):"en0\nlo0 (skip)",("-a","svalinn","-s","Anchors"):""}
        for extra in ({("-sr",):"pass all"},{("-a","svalinn","-s","Anchors"):"foreign"},{("-ss",):"active connection"},{("-vsI",):"en0 (skip)"},{("-s","info"):"Disabled"}):
            with self.assertRaises(RuntimeError):
                c.mac_profile(lambda cmd:(good|extra)[tuple(cmd[1:])])
    def test_independent_pf_watchdog(self):
        with tempfile.TemporaryDirectory() as tmp:
            pf,launch,anchor,label="pf-test","launch-test","svalinn/sv_test","org.svalinn.sv_test"
            def tick(wall,mono,success=True):
                with patch.object(sys,"argv",["watch",pf,launch,anchor,label,tmp,str(wall),str(mono)]), \
                     patch.object(c.subprocess,"run",return_value=SimpleNamespace(returncode=0 if success else 1)) as run:
                    exec(compile(c.WATCH,"embedded-watchdog","exec"),{})
                return [args.args[0] for args in run.call_args_list]
            self.assertEqual(tick(time.time()+60,time.monotonic()+60),[[pf,"-a",anchor,"-sr"]])
            self.assertTrue((Path(tmp)/"armed").is_file())
            clear=[pf,"-a",anchor,"-F","rules"]
            for wall,mono in [(0,time.monotonic()+60),(time.time()+60,0)]:
                self.assertEqual(tick(wall,mono),[clear,[launch,"bootout","system/"+label]])
            self.assertEqual(tick(0,0,False),[clear])  # retry next tick, never unload on failure
    def test_mac_arm_apply_clear_scope(self):
        ops=[]
        name="sv_"+ID.hex
        anchor="svalinn/"+name
        mem={"rules":""}
        with tempfile.TemporaryDirectory() as tmp,patch.object(c,"RUN",Path(tmp)):
            folder=c.RUN/("org.svalinn."+name)
            def run(cmd,**kw):
                ops.append(cmd)
                if cmd[0]==c.LAUNCH:
                    if "bootstrap" in cmd:
                        spec=plistlib.loads((folder/"lease.plist").read_bytes())
                        self.assertTrue(spec["RunAtLoad"])
                        self.assertLessEqual(spec["StartInterval"],5)
                        self.assertIn(anchor,spec["ProgramArguments"])
                        (folder/"armed").touch()
                    return ""
                if cmd==[c.PF,"-a","svalinn","-s","Anchors"]:
                    return name if mem["rules"] else ""
                if "-a" in cmd:
                    self.assertEqual(cmd[cmd.index("-a")+1],anchor)
                    if "-n" not in cmd and "-f" in cmd:mem["rules"]=kw["data"].decode()
                    elif "-F" in cmd:mem["rules"]=""
                    return mem["rules"] if "-sr" in cmd else ""
                return {("-s","info"):"Status: Enabled",("-sr",):'anchor "svalinn/*" all',("-ss",):"",("-vsI",):"en0\nlo0"}[tuple(cmd[1:])]
            with self.assertRaises(RuntimeError):c.mac("apply",ID,D(),run)
            self.assertFalse(mem["rules"])
            c.mac("arm",ID,D(),run)
            self.assertFalse(mem["rules"])
            c.mac("apply",ID,D(),run)
            self.assertIn("quick on ! lo0",mem["rules"])
            c.mac("clear",ID,0,run)
            self.assertFalse(mem["rules"])
            self.assertFalse(folder.exists())
if __name__=="__main__":
    unittest.main()

