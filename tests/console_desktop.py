"""Exercise the distributed Tk widgets against a real isolated Svalinn daemon."""
import json
from dataclasses import replace
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import tkinter as tk
from unittest.mock import patch

sys.path.insert(0, str(Path(sys.argv[1]).resolve(strict=True)))
from bridge import Agent, Problem
from strings import CAT
from language_pref import initial_language, remember
from ui import Inbox

exe = Path(sys.argv[2]).resolve(strict=True)
feed = Path(__file__).resolve().parents[1] / "docs/TASK_1_4A_DEMO"
root = tk.Tk()
marker = b"SVALINN-OFFLINE-DEMO-14A"


def wait(check, on_timeout=None):
    end = time.monotonic() + 20
    while time.monotonic() < end:
        root.update()
        if check():
            return
        time.sleep(.02)
    raise AssertionError(on_timeout() if on_timeout else "GUI/daemon deadline exceeded")


def check_title_pixels(app, lang, expected, output):
    """Check the painted widget: distinct Unicode strings alone can render identically."""
    from PIL import ImageChops, ImageGrab

    title = app.title
    root.lift()
    root.update()
    x = title.winfo_rootx() - root.winfo_rootx()
    y = title.winfo_rooty() - root.winfo_rooty()
    box = (x, y, x + title.winfo_width(), y + title.winfo_height())

    def capture():
        root.update()
        return ImageGrab.grab(window=int(root.wm_frame(), 0)).convert("RGB")

    frame = capture()
    actual = frame.crop(box)
    assert actual.convert("L").getextrema()[0] < 140, "no title ink in window capture"
    other = "待审提案" if lang == "zh-Hant" else "待審提案"
    try:
        title.configure(text=other)
        delta = ImageChops.difference(actual, capture().crop(box))
        assert delta.getbbox(), f"{lang}: 審 and 审 were painted identically"
    finally:
        title.configure(text=expected)
    assert not ImageChops.difference(actual, capture().crop(box)).getbbox()
    actual.save(output.with_name(f"title-{lang}.png"))
    frame.save(output.with_stem(output.stem + "-" + lang))


with tempfile.TemporaryDirectory(dir=None if os.name == "nt" else "/tmp") as tmp:
    base = Path(tmp).resolve()
    watch, vault, store, log = [base / s for s in ("watch", "vault", "store", "events")]
    watch = watch / "Downloads"
    watch.mkdir(parents=True)
    vault.mkdir()
    store.mkdir(mode=0o700)
    cli = [str(exe), "--store", str(store)]
    pref = base / "settings" / "language.txt"
    app = Inbox(root, Agent(exe, store), "zh-Hant", lambda tag: remember(pref, tag))
    try:
        wait(lambda: not app.home.busy and bool(app.home.errors))
        assert app.book.select() == str(app.home_page) and app.home.rows is None
        assert app.home.cards[0][1].cget("text") == "—"
        app.open_inbox()
        root.update()
        wait(lambda: not app.busy)
        assert not app.loaded and app.code == "IPC_UNAVAILABLE" and app.approve.instate(["disabled"]), app.code
        print("PASS: offline is not an empty successful list")
        subprocess.run([*cli, "update", "--feed", feed / "feed", "--public-key", feed / "fixture.pub"], check=True, timeout=20)
        daemon = subprocess.Popen([*cli, "--jsonl", log, "daemon", watch, "--quarantine", vault, "--proposal-ttl", "120"])
        try:
            def events():
                assert daemon.poll() is None
                return [json.loads(s) for s in log.read_bytes().split(b"\n")[:-1]] if log.exists() else []

            wait(lambda: any(e["event"] == "ready" for e in events()))
            app.book.select(app.home_page)
            root.update()
            wait(lambda: not app.home.busy)
            assert app.home.timer is not None
            assert app.home.rows == [] and app.home.cards[0][1].cget("text") == "0"
            app.open_inbox()
            root.update()
            wait(lambda: app.loaded and not app.busy)
            assert app.home.timer is None
            assert not app.rows and app.t["empty"] in app.paper.get("1.0", "end")
            print("PASS: reconnect and verified empty state")
            # A file and its related incident have separate Pending decisions in 2.8+.
            def file_id(target):
                ids = {e["id"] for e in events() if e["event"]=="proposal_pending" and Path(e["path"]).name == target.name and os.path.samefile(e["path"], target)}
                assert len(ids)==1, ids
                return ids.pop()
            def file_rows(rows):
                return {x.id for x in rows if x.reason != "INCIDENT_REVIEW"}
            for action in ("reject", "approve"):
                path = watch / (action + "-fixture.ps1")
                path.write_bytes(marker)
                wait(lambda: any(e["event"] == "proposal_pending" and Path(e["path"]).name == path.name for e in events()))
                app.refresh.invoke()
                wait(lambda: app.loaded and not app.busy)
                r, = (row for row in app.rows if row.id == file_id(path))
                assert app.approve.instate(["disabled"])
                app.book.select(app.home_page)
                root.update()
                wait(lambda: not app.home.busy)
                home = app.home
                hits = [a for a in home.rows if a.subject == path.name]
                assert {"IocHit", "YaraMatch"} <= {a.category for a in hits}
                assert all(a.proposal == r.id for a in hits if a.category in ("IocHit", "YaraMatch"))
                behavioral = [a for a in home.rows if a.category == "Behavior" and a.reason == "INCIDENT_REVIEW"]
                assert behavioral and any(a.proposal in home.proposals and a.proposal != r.id for a in behavioral)
                assert str(home.cards[0][1].cget("text")) == str(len(home.rows))
                assert str(home.cards[1][1].cget("text")) == str(sum(a.severity in ("High", "Critical") for a in home.rows))
                assert str(home.cards[2][1].cget("text")) == str(len(home.proposals))
                for lang in CAT:
                    app.combo.set(CAT[lang]["name"])
                    root.update()
                    assert home.title.cget("text") == home.t["title"]
                app.combo.set(CAT["zh-Hant"]["name"])
                home.filter.current(2)
                home.filter.event_generate("<<ComboboxSelected>>")
                root.update()
                assert home.table.get_children() and all(home.table.item(i, "values")[2] == "YARA" for i in home.table.get_children())
                hit = next(a for a in hits if a.category == "YaraMatch")
                home.table.selection_set(hit.id)
                root.update()
                assert home.t["waiting"] in home.paper.get("1.0", "end")
                assert "svalinn_offline_marker" in home.paper.get("1.0", "end")
                home.filter.current(0)
                home.filter.event_generate("<<ComboboxSelected>>")
                root.update()
                if len(sys.argv) > 3 and os.name == "nt" and action == "approve":
                    from PIL import ImageGrab
                    ImageGrab.grab(window=int(root.wm_frame(), 0)).save(Path(sys.argv[3]).with_name("dashboard.png"))
                assert path.read_bytes() == marker and not (vault / r.id).exists()
                print("PASS: dashboard snapshot, separate file and incident decisions, category filter, read-only navigation", flush=True)
                home.table.selection_set(hit.id)
                root.update()
                home.inbox.invoke()
                root.update()
                wait(lambda: not app.busy and app.selected() and app.selected().id == r.id)
                app.tree.selection_set(r.id)
                wait(lambda: not app.approve.instate(["disabled"]))
                assert path.name in app.paper.get("1.0", "end")
                for i, lang in enumerate(CAT):
                    app.combo.current(i)
                    app.combo.event_generate("<<ComboboxSelected>>")
                    root.update()
                    assert app.lang == lang and app.title.cget("text") == CAT[lang]["inbox"]
                    assert app.selected().id == r.id and r.id in app.paper.get("1.0", "end")
                    copy = app.paper.get("1.0", "end")
                    assert copy.index(path.name) < copy.index(app.t["risk"]) < copy.index("SHA-256:")
                    assert app.t["move_effect"] in copy and app.t["keep_effect"] in copy
                    assert app.approve.cget("text") == app.t["move"] and app.reject.cget("text") == app.t["keep"]
                # Literal expectations, independent of catalog order or its lookup logic.
                for lang, name, inbox, risk, move, question in [
                    ("zh-Hans", "简体中文", "待审提案", "这个文件有什么风险？", "移至隔离区", "批准隔离此文件？"),
                    ("zh-Hant", "繁體中文", "待審提案", "這個檔案有什麼風險？", "移至隔離區", "核准隔離這個檔案？"),
                ]:
                    app.combo.set(name)
                    root.update()
                    assert app.combo.get() == name and app.title.cget("text") == inbox
                    assert app.tree.heading("item", "text") == inbox
                    assert ("待審提案數" if lang == "zh-Hant" else "待审提案数") in app.status.cget("text")
                    assert risk in app.paper.get("1.0", "end") and app.approve.cget("text") == move
                    assert initial_language(None, pref) == lang
                    if os.name == "nt" and len(sys.argv) > 3 and action == "approve":
                        check_title_pixels(app, lang, inbox, Path(sys.argv[3]))
                    app.approve.invoke()
                    assert app.prompt.cget("text") == question and app.confirm.cget("text") == move
                    assert risk in app.evidence.get("1.0", "end") and r.id in app.evidence.get("1.0", "end")
                    app.cancel.invoke()
                    root.update()
                # Unknown reasons must not inherit a quarantine explanation or an active button.
                saved_rows = app.rows
                app.rows = [replace(r, reason="UNKNOWN_REASON")]
                app.details()
                copy = app.paper.get("1.0", "end")
                assert app.t["unsupported"] in copy and app.t["risk"] not in copy
                assert app.approve.instate(["disabled"]) and app.reject.instate(["disabled"])
                app.rows = saved_rows
                app.details()
                if os.name == "nt" and len(sys.argv) > 3 and action == "approve":
                    from PIL import ImageGrab
                    root.lift()
                    root.update()
                    ImageGrab.grab(window=int(root.wm_frame(), 0)).save(sys.argv[3])
                button = getattr(app, action)
                button.invoke()
                assert app.dialog is not None
                key = "move" if action == "approve" else "keep"
                copy = app.evidence.get("1.0", "end")
                assert copy.index(path.name) < copy.index(app.t[key + "_effect"]) < copy.index("SHA-256:")
                assert app.t["risk"] in copy and app.confirm.cget("text") == app.t[key]
                app.cancel.invoke()
                root.update()
                assert app.dialog is None and path.read_bytes() == marker and not (vault / r.id).exists()
                assert r.id in file_rows(Agent(exe, store).call("proposals"))
                if action == "reject":
                    # A different pending proposal is not a failed refresh.
                    other = watch / "other-pending.txt"
                    other.write_bytes(marker)
                    wait(lambda: any(e["event"] == "proposal_pending" and
                                     Path(e["path"]).name == other.name for e in events()))
                    other_id = file_id(other)
                    assert file_rows(Agent(exe, store).call("proposals")) == {r.id, other_id}
                    journal, = store.glob(f"proposals-*/{r.id}.jsonl")
                    created = journal.read_bytes()
                    original = path.stat()
                button.invoke()
                app.confirm.invoke()
                assert app.approve.instate(["disabled"])
                # poll() chains the reply and reload without an idle gap. Report the
                # actual terminal state, including errors, instead of timing out.
                def decision_state():
                    return {"action": action, "id": r.id, "busy": app.busy, "loaded": app.loaded,
                            "code": app.code, "receipt": app.receipt, "rows": [row.id for row in app.rows],
                            "journal": [json.loads(line)["event"]["code"]
                                        for j in store.glob(f"proposals-*/{r.id}.jsonl")
                                        for line in j.read_bytes().splitlines()]}
                wait(lambda: not app.busy, decision_state)
                assert app.loaded and r.id not in {row.id for row in app.rows}, decision_state()
                assert not app.tree.exists(r.id)
                decision_code = app.code
                assert decision_code == {"approve": "PROPOSAL_APPROVED", "reject": "PROPOSAL_REJECTED"}[action]
                if action == "approve":
                    assert not path.exists() and (vault / r.id / "payload.blob").read_bytes() == marker
                else:
                    assert file_rows(app.rows) == {other_id} and app.tree.exists(other_id)
                    assert file_rows(Agent(exe, store).call("proposals")) == {other_id}
                    assert path.read_bytes() == marker and not (vault / r.id).exists()
                    assert os.path.samestat(original, path.stat()) and original.st_mtime_ns == path.stat().st_mtime_ns
                    after = journal.read_bytes()
                    records = [json.loads(line) for line in after.splitlines()]
                    assert after.startswith(created) and all(e["proposal_id"] == r.id for e in records)
                    assert [e["event"]["code"] for e in records] == ["PROPOSAL_CREATED", "PROPOSAL_REJECTED"]
                    assert records[-1]["event"]["reason"] == "Operator rejected."
                    print("AUDIT", r.id, records[-1]["at"], records[-1]["event"], "original intact; other pending visible", flush=True)
                    # A genuine second decision, with only its subsequent read fault-injected.
                    # Do not lose the acknowledged receipt or offer stale buttons.
                    invoke = app.agent.call
                    calls = []
                    def lose_refresh(method, pid=None):
                        calls.append((method, pid))
                        if method == "proposals":
                            raise Problem("IPC_TIMEOUT")
                        return invoke(method, pid)
                    app.tree.selection_set(other_id)
                    wait(lambda: not app.reject.instate(["disabled"]))
                    with patch.object(app.agent, "call", side_effect=lose_refresh):
                        app.reject.invoke()
                        app.confirm.invoke()
                        wait(lambda: not app.busy)
                    assert calls == [("reject", other_id), ("proposals", None)]
                    assert not app.loaded and app.reject.instate(["disabled"])
                    feedback = app.status.cget("text")
                    assert "PROPOSAL_REJECTED" in feedback and "IPC_TIMEOUT" in feedback
                    app.refresh.invoke()
                    wait(lambda: not app.busy)
                    assert app.loaded and not file_rows(app.rows) and other.read_bytes() == marker
                    print("PASS: confirmed rejection survives failed refresh; manual reload is read-only", flush=True)
                print("PASS: 16 languages; cancel then explicit", action, r.id, decision_code, flush=True)
            path = watch / "drift-fixture.txt"
            path.write_bytes(marker)
            wait(lambda: any(e["event"] == "proposal_pending" and Path(e["path"]).name == path.name for e in events()))
            app.refresh.invoke()
            wait(lambda: app.loaded and not app.busy)
            r, = (row for row in app.rows if row.id == file_id(path))
            app.tree.selection_set(r.id)
            wait(lambda: not app.approve.instate(["disabled"]))
            app.approve.invoke()
            path.write_bytes(b"changed benign fixture")
            app.confirm.invoke()
            wait(lambda: not app.busy)
            assert app.code == "TARGET_DRIFT" and app.t["stale"] in app.status.cget("text")
            assert not app.loaded and app.approve.instate(["disabled"])
            assert path.read_bytes() == b"changed benign fixture" and not (vault / r.id).exists()
            print("PASS: changed target refused with a localized error and stable code", flush=True)
        finally:
            daemon.kill()
            daemon.wait()
    finally:
        root.destroy()
