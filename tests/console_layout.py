"""Render the distributed Console with deterministic read-only data; no daemon or OS schedule."""
import sys
import tempfile
import time
import tkinter as tk
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(sys.argv[1]).resolve(strict=True)))
from bridge import Alert, Proposal
from scan_strings import SCAN
from strings import CAT
from ui import Inbox

out = Path(sys.argv[2]) if len(sys.argv) > 2 else None
if out:
    out.mkdir(parents=True, exist_ok=True)

pid = "55555555-0000-4000-8000-000000000001"
name = "Downloads/review-fixture.txt"


class Fixture:
    def __init__(self, base):
        self.store = base

    def scan(self, method):
        return {"items":[]} if method=="GetSchedules" else {"event":None}

    def call(self, action, proposal=None):
        if action == "proposals":
            return [Proposal(pid, "FILE_DETECTION", "Quarantine file " + name + " (SHA-256 " + "a"*64 + ").")]
        assert action == "recent-alerts", action
        return [Alert(str(i), cat, "FIXTURE", "Svalinn UI test fixture", 1796112720-i*90,
                      level, subject, pid if i == 0 else None)
                for i, (cat, level, subject) in enumerate([
                    ("YaraMatch", "High", name), ("Behavior", "Medium", "Downloads/setup-fixture.exe"),
                    ("IocHit", "High", "Downloads/archive-fixture.zip")])]


def settle(check):
    end = time.monotonic() + 5
    while time.monotonic() < end:
        root.update()
        if check():
            return
        time.sleep(.02)
    raise AssertionError("widget did not settle")


def capture(label):
    if out and sys.platform == "win32":
        from PIL import ImageGrab
        root.lift()
        root.update()
        ImageGrab.grab(window=int(root.wm_frame(), 0)).save(out / (label + ".png"))


def within(w):
    root.update_idletasks()
    x, y = w.winfo_rootx()-root.winfo_rootx(), w.winfo_rooty()-root.winfo_rooty()
    assert w.winfo_ismapped() and x >= 0 and y >= 0, (app.lang, str(w),w.cget("text"),x,y,root.winfo_height())
    assert x+w.winfo_width() <= root.winfo_width() and y+w.winfo_height() <= root.winfo_height(), (w,x,y)


with tempfile.TemporaryDirectory() as tmp:
    root = tk.Tk()
    try:
        app = Inbox(root, Fixture(Path(tmp)), "zh-Hant")
        settle(lambda: not app.home.busy and bool(app.home.rows))
        app.home.table.selection_set("0")
        root.update()
        capture("dashboard-fixture")
        app.home.inbox.invoke()
        settle(lambda: app.selected() is not None)
        for tag, title in (("zh-Hant", "待審提案"), ("zh-Hans", "待审提案")):
            app.combo.set(CAT[tag]["name"])
            root.update()
            assert app.title.cget("text") == title and app.t["risk"] in app.paper.get("1.0", "end")
            capture("review-" + tag)
            # Compare what Tk painted, not only the untranslated code points.
            if out and sys.platform == "win32":
                from PIL import ImageChops, ImageGrab
                def ink():
                    root.update()
                    x = app.title.winfo_rootx() - root.winfo_rootx()
                    y = app.title.winfo_rooty() - root.winfo_rooty()
                    frame = ImageGrab.grab(window=int(root.wm_frame(), 0))
                    return frame.convert("RGB").crop((x, y, x+app.title.winfo_width(), y+app.title.winfo_height()))
                orig = ink()
                try:
                    app.title.configure(text="待审提案" if tag == "zh-Hant" else "待審提案")
                    assert ImageChops.difference(orig, ink()).getbbox(), tag
                finally:
                    app.title.configure(text=title)
                assert not ImageChops.difference(orig, ink()).getbbox()
            for action in (app.approve, app.reject):
                action.invoke()
                root.update()
                assert app.dialog is not None and app.t["risk"] in app.evidence.get("1.0", "end")
                app.cancel.invoke()
                root.update()
                assert app.dialog is None and app.selected().id == pid
        app.combo.set(CAT["zh-Hant"]["name"])
        app.book.select(app.scans.frame)
        settle(lambda: app.scans.schedule_known)
        capture("scans-zh-Hant")
        for size in ("740x550", "1024x720"):
            root.geometry(size)
            for lang in CAT:
                app.combo.set(CAT[lang]["name"])
                root.update()
                page = app.scans
                for mode in ("quick","file", "folder", "full"):
                    page.mode.set(mode)
                    page.render()
                    root.update_idletasks()
                    assert page.start.instate(["!disabled"]) == (mode in ("quick","full"))
                    assert page.pick.instate(["disabled"]) == (mode in ("quick","full"))
                assert page.start.cget("text") == SCAN[lang]["start"]
                for w in (page.start, page.stop, page.pick, page.save, page.disable, page.status, app.combo):
                    within(w)
        print("PASS: 16 languages, 2 window sizes, 4 scan scopes, pending review and independent Chinese titles.")
    finally:
        root.destroy()
