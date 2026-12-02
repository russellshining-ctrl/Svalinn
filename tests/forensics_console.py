"""Exercise the packaged Tk page with an inert bridge. Never calls host controls."""
import queue, sys, time, tkinter as tk
from pathlib import Path
from tkinter import ttk
from unittest.mock import patch
from types import SimpleNamespace
sys.path.insert(0,str(Path(sys.argv[1]).resolve(strict=True)))
from forensics_page import ForensicsPage, TEXT
from strings import CAT
assert set(CAT)==set(TEXT) and all(len(v)==15 for v in TEXT.values())
ID="22222222-2222-4222-8222-222222222222"
class Fake:
    def __init__(self): self.ops=queue.Queue()
    def forensics(self,method,**params):
        self.ops.put((method,params))
        if method=="ListIncidents":return {"items":[{"incident_id":ID,"count":4,"risk":"Medium","last":1700000000}]}
        if method=="GetAttackChain":return {"incident":{"risk":"Medium","dwell_secs":10,"count":4},"rows":[{"observation":{"at":1700000000,"kind":"Script","pid":12,"ppid":11,"image":"pwsh","rule":"TEST","technique":"T1059.001"},"tactic":"TA0002"}]}
        if method=="IsolateHostNetwork":return {"proposal_id":ID}
        if method=="GetHostIsolation":return {"state":"Ready","lease_until":0}
        if method=="GetRestoreDrill":return {"state":"NotRun"}
        return {}
root=tk.Tk()
try:
    book=ttk.Notebook(root);book.pack()
    fake=Fake();app=SimpleNamespace(root=root,book=book,lang="zh-Hant",agent=fake,body_font="TkDefaultFont")
    f=ForensicsPage(app)
    def until(pred):
        end=time.monotonic()+5
        while time.monotonic()<end:
            root.update()
            if pred():return
            time.sleep(.01)
        raise AssertionError("Tk event timeout")
    f.refresh()
    until(lambda:"T1059.001" in f.lines.get("1.0","end"))
    for lang in CAT:
        app.lang=lang;f.render();assert book.tab(f.frame,"text")==TEXT[lang][0]
    app.lang="zh-Hant";f.render();assert "網路" in f.banner.cget("text")
    app.lang="zh-Hans";f.render();assert "网络" in f.banner.cget("text")
    f.feedback()
    until(lambda:"SetIncidentFeedback" not in f.running)
    with patch("forensics_page.messagebox.askyesno",return_value=False):
        f.propose(True);until(lambda:"IsolateHostNetwork" not in f.running and "RejectProposal" not in f.running)
    ops=list(fake.ops.queue)
    assert ("RejectProposal",{"proposal_id":ID,"reason":"Cancelled in local console"}) in ops
    assert not any(m=="ConfirmHostAction" for m,_ in ops)
    print("PASS: packaged timeline, 16 locales, feedback, and cancel without confirming isolation")
finally:root.destroy()

