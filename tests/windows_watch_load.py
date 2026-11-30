"""Benign Windows load measurement, with OS counters for watcher AND its worker children."""
import ctypes as C
import hashlib
import json
import math
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

H, U, Q, Z = C.c_void_p, C.c_uint32, C.c_uint64, C.c_size_t
class BasicLimit(C.Structure):
    _fields_ = [("proc_time",Q),("job_time",Q),("flags",U),("min_ws",Z),("max_ws",Z),
                ("active",U),("affinity",Z),("priority",U),("sched",U)]
class Io(C.Structure):
    _fields_ = [(s,Q) for s in ("reads","writes","other","read_bytes","write_bytes","other_bytes")]
class Limits(C.Structure):
    _fields_ = [("basic",BasicLimit),("io",Io),("proc_limit",Z),("job_limit",Z),("peak_proc",Z),("peak_job",Z)]
class Accounting(C.Structure):
    _fields_ = [(s,Q) for s in ("user","kernel","period_user","period_kernel")]+[
        (s,U) for s in ("faults","process_count","active","terminated")]+[("io",Io)]

k = C.WinDLL("kernel32", use_last_error=True)
def api(name, ret, args):
    fn = getattr(k,name)
    fn.restype, fn.argtypes = ret, args
    def checked(*a):
        result = fn(*a)
        if not result:
            raise C.WinError(C.get_last_error())
        return result
    return checked
create = api("CreateJobObjectW",H,[H,C.c_wchar_p])
assign = api("AssignProcessToJobObject",U,[H,H])
query = api("QueryInformationJobObject",U,[H,U,H,U,H])
configure = api("SetInformationJobObject",U,[H,U,H,U])
close = api("CloseHandle",U,[H])

exe = Path(sys.argv[1]).resolve(strict=True)
fixture = Path(__file__).resolve().parents[1]/"docs/TASK_1_4A_DEMO"
marker = b'SVALINN-OFFLINE-DEMO-14A'

def measure(base, store, count, limit_mib):
    label = f"{count}-files-{limit_mib}-MiB"
    root, log = base/label, base/(label+".jsonl")
    root.mkdir()
    job = create(None,None)
    try:
        if limit_mib:
            limits=Limits()
            limits.basic.flags=0x200  # JOB_OBJECT_LIMIT_JOB_MEMORY
            limits.job_limit=limit_mib*1024**2
            configure(job,9,C.byref(limits),C.sizeof(limits))
        cmd=[exe,"--store",store,"--jsonl",log,"watch",root,"--seconds","8"]
        print(">",*cmd,flush=True)
        events=[]
        ready=threading.Event()
        starts={}
        payloads={}
        begin=time.monotonic()
        with subprocess.Popen(cmd,stdout=subprocess.PIPE) as child:
            try:
                assign(job,int(child._handle))  # the exact process just created by this test
                def reader():
                    for line in child.stdout:
                        now=time.monotonic()
                        row=json.loads(line)
                        events.append((now,row))
                        if row["event"]=="ready":
                            ready.set()
                thread=threading.Thread(target=reader,daemon=True)
                thread.start()
                assert ready.wait(8)
                for i in range(count):
                    name=f"sample-{i:04}.txt"
                    payloads[name]=marker if i%2==0 else b"ordinary text"
                    starts[name]=time.monotonic()
                    (root/name).write_bytes(payloads[name])
                code=child.wait(timeout=35)
                thread.join(timeout=4)
                assert not thread.is_alive()
            finally:
                if child.poll() is None:
                    child.kill()
                child.wait()
        elapsed=time.monotonic()-begin
        acc, lim=Accounting(), Limits()
        query(job,8,C.byref(acc),C.sizeof(acc),None)
        query(job,9,C.byref(lim),C.sizeof(lim),None)
        assert lim.job_limit==limit_mib*1024**2 and acc.active==0
    finally:
        close(job)
    assert code==0 and [r for _,r in events]==[json.loads(s) for s in log.read_bytes().splitlines()]
    assert events[-1][1]["event"]=="stopped"
    scanned, alert_names, times=set(),set(),[]
    for now,row in events:
        if row["event"]=="scan":
            name=Path(row["path"]).name
            scanned.add(name)
            if row["alerts"]:
                if name not in alert_names:
                    times.append((now-starts[name])*1000)
                alert_names.add(name)
    expected={n for n,b in payloads.items() if b==marker}
    assert all((root/n).read_bytes()==b for n,b in payloads.items())
    report=dict(workload=label,exit_code=code,input_files=count,unique_scanned=len(scanned),
          marker_files=len(expected),detected_markers=len(expected & alert_names),
          missed_markers=len(expected-alert_names),false_positives=len(alert_names-expected),
          file_errors=sum(r["event"]=="file_error" for _,r in events),
          drops_or_rescans=events[-1][1]["drops_or_rescans"],pending=events[-1][1]["pending"],
          elapsed_ms=round(elapsed*1000),job_cpu_ms=round((acc.user+acc.kernel)/10000),
          job_peak_commit_bytes=lim.peak_job,job_processes=acc.process_count,
          job_read_transfer_bytes=acc.io.read_bytes,job_write_transfer_bytes=acc.io.write_bytes,
          jsonl_bytes=log.stat().st_size,latency_p95_ms=round(sorted(times)[math.ceil(.95*len(times))-1]) if times else None)
    print(json.dumps(report,sort_keys=True),flush=True)
    assert scanned==set(starts) and alert_names==expected and not report["file_errors"]
    assert report["drops_or_rescans"]==report["pending"]==0 and lim.peak_job>0
    assert not count or acc.process_count>1

with tempfile.TemporaryDirectory(prefix="svalinn-load-") as tmp:
    base=Path(tmp)
    store=base/"store"
    print("agent SHA256",hashlib.sha256(exe.read_bytes()).hexdigest(),flush=True)
    subprocess.run([exe,"--store",store,"update","--feed",fixture/"feed","--public-key",fixture/"fixture.pub"],check=True,timeout=40)
    for count,limit in [(0,0),(24,0),(24,192)]:
        measure(base,store,count,limit)
