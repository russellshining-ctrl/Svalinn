"""Native Tk / local IPC / signed approval store. No OS scheduler or live disks."""
import datetime as dt
import json
import os
import signal
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import tkinter as tk
from unittest.mock import patch

archive,exe=(Path(x).resolve(strict=True) for x in sys.argv[1:3])
sys.path.insert(0,str(archive))
from bridge import Agent,Problem
from ui import Inbox
from scan_page import DESKTOP_ID

feed=Path(__file__).resolve().parents[1]/"docs/TASK_1_4A_DEMO"
marker=b"SVALINN-OFFLINE-DEMO-14A"

with tempfile.TemporaryDirectory() as tmp:
    base=Path(tmp).resolve()
    store,watch,vault,folder,trust=[base/n for n in ("store","watch","vault","scans","trust")]
    for d in (watch,vault,folder,trust):
        d.mkdir()
    target=folder/"無害.txt"
    target.write_bytes(marker)
    a=Agent(exe,store)
    cmd=[exe,"--store",store]
    subprocess.run([*cmd,"update","--feed",feed/"feed","--public-key",feed/"fixture.pub"],check=True)
    win=tk.Tk()
    app=Inbox(win,a,"zh-Hant")
    page=app.scans
    def wait(check,seconds=35):
        end=time.monotonic()+seconds
        while time.monotonic()<end:
            if win:
                win.update()
            if value:=check():
                return value
            time.sleep(.08)
        raise AssertionError(("timeout",page.report,page.error))
    def start():
        p=subprocess.Popen([*cmd,"daemon",watch,"--quarantine",vault],
                            env=dict(os.environ,SVALINN_AUDIT_TRUST_ROOT=str(trust)),stdout=subprocess.DEVNULL)
        def ready():
            assert p.poll() is None
            try:return a.scan("GetSchedules")
            except Problem:return None
        try:wait(ready)
        except BaseException:
            p.kill();p.wait();raise
        return p
    def scan(*paths):
        return a.scan("StartScan",scope="CustomPaths",target_paths=list(map(str,paths)))["scan_id"]
    def finished(id):
        r=a.scan("GetScanProgress")["event"]
        return r if r and r["scan_id"]==id and r["state"]!="Running" else None
    def verify(source):
        rows=a.call("proposals")
        assert len(rows)==1,rows
        id=rows[0].id
        line=json.loads(next(store.glob("proposals-*/"+id+".jsonl")).read_bytes().splitlines()[0])
        assert line["event"]["code"]=="PROPOSAL_CREATED" and line["signature"]
        assert source in json.dumps(line) and list(trust.glob("audit-*/"+id+".head"))
        assert target.read_bytes()==marker and not list(vault.iterdir())
        a.call("reject",id)
        assert not a.call("proposals") and target.read_bytes()==marker
        print("PASS:",source,"signed Pending, unchanged path/bytes, explicit reject",flush=True)
    child=start()
    try:
        app.book.select(page.frame)
        wait(lambda:page.schedule_known)
        page.mode.set("file");page.render()
        with patch("scan_page.filedialog.askopenfilename",return_value=str(target)):
            page.pick.invoke()
        page.start.invoke()
        wait(lambda:page.report and page.report["state"]=="Complete")
        assert page.report["findings_count"]==page.report["scanned_count"]==1
        page.review.invoke();wait(lambda:app.book.select()==str(app.inbox_page) and app.rows)
        app.tree.selection_set(app.rows[0].id);win.update()
        assert app.approve.instate(["disabled"]) and app.reject.instate(["!disabled"])
        verify("ManualScan")

        bad=base/"boundary";bad.mkdir()
        (bad/"plain").write_bytes(b"ok")
        with (bad/"large").open("wb") as f:f.truncate(60*1024*1024)
        loop=bad/"loop"
        denied=bad/"denied";denied.write_bytes(marker)
        if os.name=="nt":
            import _winapi
            _winapi.CreateJunction(str(bad),str(loop))
            who=subprocess.check_output(["whoami"],text=True).strip()
            subprocess.run(["icacls",str(denied),"/deny",who+":(RD)"],check=True)
        else:
            loop.symlink_to(bad,target_is_directory=True);denied.chmod(0)
        try:
            id=scan(bad,base/"missing",trust,store,vault)
            result=wait(lambda:finished(id))
            assert (result["state"],result["scanned_count"],result["findings_count"])==("Complete",1,0),result
            assert result["skipped_count"]>=6,result
        finally:
            if os.name=="nt":
                subprocess.run(["icacls",str(denied),"/remove:d",who],check=True)
                loop.rmdir()
            else:
                denied.chmod(0o600);loop.unlink()
        print("PASS: loop, no read permission, missing, large, store/trust/vault skipped",flush=True)
        many=base/"many";many.mkdir()
        for n in range(350):(many/str(n)).touch()
        id=scan(many)
        try:scan(many)
        except Problem as ex:assert ex.code=="SCAN_BUSY",ex
        else:raise AssertionError("overlap accepted")
        a.scan("CancelScan",scan_id=id)
        assert wait(lambda:finished(id))["state"]=="Cancelled"
        assert not a.call("proposals")
        print("PASS: overlapping request rejected, targeted cancellation terminal",flush=True)

        app.book.select(page.frame)
        page.week.set(True)
        future=dt.datetime.now(dt.timezone.utc)+dt.timedelta(minutes=3)
        page.weekday.set(future.isoweekday());page.clock.set(future.strftime("%H:%M"))
        page.delay.set(True);page.save.invoke()
        wait(lambda:page.spec and page.spec["schedule"]["enabled"])
        page.disable.invoke();wait(lambda:page.spec and not page.spec["schedule"]["enabled"])
        page.disable.invoke();wait(lambda:page.spec and page.spec["schedule"]["enabled"])
        win.destroy();win=None
        # SIGKILL leaves a Unix socket which a secure listener refuses to adopt.
        if os.name == "nt":
            child.kill()
            child.wait(timeout=30)
        else:
            child.send_signal(signal.SIGINT)
            assert child.wait(timeout=30) == 0
        # Simulate sleep deterministically: only the fixture daemon's persisted next due time is aged.
        cfg=store/"scan-schedules-v1.json";rows=json.loads(cfg.read_bytes())
        rows[0]["next_due"]=int(time.time())-180
        cfg.write_text(json.dumps(rows),encoding="utf8")
        child=start()
        def summary():
            r=a.scan("GetSchedules")["items"][0]
            return r if r["last_summary"] and r["last_summary"]["state"]=="Complete" else None
        done=wait(summary)
        assert done["last_summary"]["findings_count"]==1 and done["last_run"] and done["next_due"]>time.time()
        verify("ScheduledScan")
        a.scan("DeleteSchedule",schedule_id=DESKTOP_ID)
        assert not a.scan("GetSchedules")["items"]
        print("PASS: weekly schedule survives restart; missed run once with console closed; persisted summary; delete",flush=True)
    finally:
        if child.poll() is None:child.kill();child.wait()
        if win:win.destroy()

