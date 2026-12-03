import queue
import re
import threading
import tkinter as tk
from tkinter import font as tkfont
from tkinter import ttk

from console_theme import apply_window_chrome, install, masthead, refresh_masthead
from forensics_page import ForensicsPage
from intel_page import IntelPage
from scan_page import ScanPage
from dashboard import Dashboard
from bridge import Problem
from strings import CAT, ERROR


_CJK_FAMILIES = {
    "zh-Hant": ("Microsoft JhengHei UI", "Microsoft JhengHei", "PingFang TC", "Noto Sans CJK TC", "Noto Sans TC"),
    "zh-Hans": ("Microsoft YaHei UI", "Microsoft YaHei", "PingFang SC", "Noto Sans CJK SC", "Noto Sans SC"),
}


def target(row):
    if row.reason in ("FILE_DETECTION","SCAN_REVIEW_ONLY"):
        return re.fullmatch(r"Quarantine file (.+) \(SHA-256 ([0-9a-f]{64})\)\.", row.summary)
    return None


class Inbox:
    def __init__(self, root, agent, lang, on_language=None):
        self.root, self.agent, self.lang = root, agent, lang
        self.on_language = on_language
        self.rows, self.events = [], queue.Queue()
        self.busy, self.dialog, self.notice, self.code = False, None, "", ""
        self.receipt = None
        self.loaded = False
        root.title("Svalinn Console")
        root.geometry("1024x720")
        root.minsize(740, 550)
        self.st = ttk.Style(root)
        self.st.theme_use("clam")
        # TkDefaultFont is a named font, not a family name to put in a font tuple.
        self.system_family = tkfont.nametofont("TkDefaultFont", root=root).actual("family")
        self.families = {f.casefold(): f for f in tkfont.families(root)}
        base = tkfont.nametofont("TkDefaultFont", root=root)
        (self.body_font, self.title_font, self.sub_font, self.brand_font,
         self.heading_font, self.small_font, self.kpi_font) = [base.copy() for _ in range(7)]
        self.title_font.configure(size=18, weight="bold")
        self.kpi_font.configure(size=20, weight="bold")
        self.sub_font.configure(size=11, weight="bold")
        self.brand_font.configure(size=10, weight="bold")
        self.heading_font.configure(weight="bold")
        base_size = abs(int(base.actual("size"))) or 9
        self.small_font.configure(size=max(8, base_size - 1))
        self.apply_language_font()
        install(self.st, self)
        top = masthead(root, self, on_toggle_theme=self.toggle_theme)
        self.book = ttk.Notebook(root)
        self.book.pack(fill="both", expand=True)
        self.home_page = ttk.Frame(self.book, padding=(18, 10))
        page = self.inbox_page = ttk.Frame(self.book, padding=(18, 10))
        self.book.add(self.home_page)
        self.book.add(page)
        self.desired = None
        page.columnconfigure(0, weight=1)
        page.rowconfigure(3, weight=1)
        self.title = ttk.Label(page, style="Title.TLabel")
        self.title.grid(row=1, column=0, sticky="w")
        chooser = ttk.Frame(top, style="Mast.TFrame")
        chooser.pack(side="right")
        self.language = ttk.Label(chooser, style="Mast.TLabel")
        self.language.pack(side="left", padx=6)
        self.language_ids = {s["name"]: code for code, s in CAT.items()}
        self.choice = tk.StringVar(root, value=CAT[lang]["name"])
        self.combo = ttk.Combobox(chooser, state="readonly", width=17, textvariable=self.choice,
                                  values=tuple(self.language_ids))
        self.combo.pack(side="left")
        self.status = ttk.Label(page, wraplength=650, style="Muted.TLabel")
        self.status.grid(row=2, columnspan=2, sticky="w", pady=(3, 10))
        body = ttk.Frame(page)
        body.grid(row=3, columnspan=2, sticky="nsew")
        body.columnconfigure(1, weight=1)
        body.rowconfigure(0, weight=1)
        left = ttk.Frame(body, padding=1, style="Card.TFrame")
        left.grid(row=0, column=0, sticky="ns")
        self.tree = ttk.Treeview(left, columns=("item",), show="headings", selectmode="browse", height=6)
        self.tree.column("item", width=236, stretch=False)
        sb = ttk.Scrollbar(left, command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="y")
        sb.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", lambda _: self.details())
        panel = ttk.Frame(body, padding=(16, 12), style="Card.TFrame")
        panel.grid(row=0, column=1, sticky="nsew", padx=(12, 0))
        self.heading = ttk.Label(panel, style="Section.TLabel")
        self.heading.pack(anchor="w", pady=(0, 8))
        ttk.Separator(panel, orient="horizontal").pack(fill="x", pady=(0, 8))
        paper_wrap = ttk.Frame(panel, style="CardInner.TFrame")
        paper_wrap.pack(fill="both", expand=True)
        self.paper = tk.Text(paper_wrap, width=18, height=4, padx=6, pady=4, wrap="word", state="disabled",
                             relief="flat", bd=0, highlightthickness=0, spacing3=3,
                             background=self.theme["paper"], foreground=self.theme["ink"],
                             selectbackground=self.theme["accent_bg"], selectforeground="#ffffff",
                             font=self.body_font)
        ps = ttk.Scrollbar(paper_wrap, command=self.paper.yview)
        self.paper.configure(yscrollcommand=ps.set)
        ps.pack(side="right", fill="y")
        self.paper.pack(fill="both", expand=True)
        bar = ttk.Frame(page)
        bar.grid(row=4, columnspan=2, sticky="ew", pady=(10, 0))
        self.refresh = ttk.Button(bar, command=self.reload)
        self.refresh.pack(side="left")
        self.approve = ttk.Button(bar, style="Decision.TButton", command=lambda: self.ask("approve"))
        self.approve.pack(side="right")
        self.reject = ttk.Button(bar, command=lambda: self.ask("reject"))
        self.reject.pack(side="right", padx=(0, 8))
        self.home = Dashboard(self.home_page, self)
        self.scans = ScanPage(self)
        self.forensics = ForensicsPage(self)
        self.intel = IntelPage(self)
        self.book.bind("<<NotebookTabChanged>>", self.changed_page)
        self.choice.trace_add("write", self.translate)
        self.render()
        root.after(40, self.poll)

    def open_inbox(self, proposal=None):
        self.desired = proposal
        self.book.select(self.inbox_page)

    def changed_page(self, _):
        if self.book.select() == str(self.home_page):
            self.home.refresh_data()
        else:
            self.home.stop_timer()
            if self.book.select() == str(self.inbox_page):
                self.reload()
            elif self.book.select() == str(self.forensics.frame):
                self.forensics.refresh()
            elif self.book.select() == str(self.intel.frame):
                self.intel.refresh()
            else:
                self.scans.change('get')

    @property
    def t(self):
        return CAT[self.lang]

    def apply_language_font(self):
        family = next((self.families[f.casefold()] for f in _CJK_FAMILIES.get(self.lang, ())
                       if f.casefold() in self.families), self.system_family)
        for face in (self.body_font, self.title_font, self.kpi_font, self.sub_font,
                     self.brand_font, self.heading_font, self.small_font):
            face.configure(family=family)

    def translate(self, *_):
        lang = self.language_ids.get(self.choice.get())
        if not lang or lang == self.lang:
            return
        self.lang = lang
        self.home.render()
        self.scans.render()
        self.forensics.render()
        self.intel.render()
        self.apply_language_font()
        self.render()
        if self.on_language:
            self.on_language(lang)

    def selected(self):
        ids = self.tree.selection()
        return next((r for r in self.rows if ids and r.id == ids[0]), None)

    def toggle_theme(self):
        next_mode = "light" if self.theme_mode == "dark" else "dark"
        install(self.st, self, mode=next_mode)
        refresh_masthead(self)
        self.apply_theme()
        self.home.apply_theme()
        self.scans.apply_theme()
        self.forensics.apply_theme()
        self.intel.apply_theme()

    def apply_theme(self):
        p = self.theme
        self.paper.configure(background=p["paper"], foreground=p["ink"],
                             selectbackground=p["accent_bg"], selectforeground="#ffffff")
        self.render()

    def write_review(self, box, row, action=None):
        """Same evidence in both views; the dialog leads with the chosen consequence."""
        t, m, p = self.t, target(row), self.theme
        box.tag_configure("heading", font=self.heading_font, foreground=p["ink"], spacing1=8, spacing3=2)
        box.tag_configure("fact", font="TkFixedFont", foreground=p["muted"], wrap="char")
        if m:
            box.insert("end", f"{t['target']}: {m[1]}\n", "heading")
            if action:
                box.insert("end", t["move_effect" if action == "approve" else "keep_effect"] + "\n")
            box.insert("end", t["risk_title"] + "\n", "heading")
            box.insert("end", t["risk"] + "\n")
            if action is None:
                box.insert("end", t["choice_title"] + "\n", "heading")
                if row.reason=="SCAN_REVIEW_ONLY":
                    from scan_strings import REVIEW_ONLY
                    box.insert("end", REVIEW_ONLY[self.lang]+"\n")
                for choice in (("keep",) if row.reason=="SCAN_REVIEW_ONLY" else ("move", "keep")):
                    box.insert("end", t[choice] + " — ", "heading")
                    box.insert("end", t[choice + "_effect"] + "\n")
            box.insert("end", f"\nSHA-256: {m[2]}\n", "fact")
        else:
            box.insert("end", t["unsupported"] + "\n\n")
            box.insert("end", row.summary + "\n", "fact")
        box.insert("end", f"ID: {row.id}\n{row.reason}", "fact")
        box.yview_moveto(0)

    def details(self):
        r = self.selected()
        hint = "loading" if self.busy else ("empty" if self.loaded and not self.rows else "select")
        self.paper.configure(state="normal")
        self.paper.delete("1.0", "end")
        if r:
            self.write_review(self.paper, r)
        else:
            self.paper.insert("1.0", self.t[hint] if self.loaded or self.busy else "—")
        self.paper.configure(state="disabled")
        for button in (self.approve, self.reject):
            button.state(["!disabled"] if r and target(r) and (button is self.reject or r.reason!="SCAN_REVIEW_ONLY") and not self.busy and self.loaded else ["disabled"])

    def render(self):
        t = self.t
        self.book.tab(self.home_page, text=self.home.t["home"])
        self.book.tab(self.inbox_page, text=t["inbox"])
        for widget, key in ((self.title, "inbox"), (self.heading, "review"), (self.language, "language"),
                            (self.refresh, "refresh"), (self.approve, "move"), (self.reject, "keep")):
            widget.configure(text=t[key])
        self.tree.heading("item", text=t["inbox"])
        self.refresh.state(["disabled"] if self.busy else ["!disabled"])
        parts = []
        if self.receipt and self.receipt[1] != self.code:
            parts.extend((t[self.receipt[0]], self.receipt[1]))
        if self.notice:
            parts.append(t[self.notice])
        if self.code:
            parts.append(self.code)
        if self.busy:
            parts.append(t["loading"])
        elif self.loaded:
            count = str(len(self.rows)) if len(self.rows) < 100 else "100+"
            parts.append(f"{t['ready']}: {count}")
        p = self.theme
        self.status.configure(text="   ·   ".join(parts), foreground=p["warn"] if self.code and not self.loaded else p["muted"])
        self.details()

    def reload(self):
        if self.busy or self.dialog is not None:
            return
        self.receipt = None
        self.notice, self.code = "", ""
        self.request("proposals")

    def request(self, action, pid=None, false_positive=False):
        if self.busy or self.dialog is not None:
            return
        self.busy = True
        if action == "proposals":
            self.loaded = False
            self.rows = []
            self.tree.delete(*self.tree.get_children())
        self.render()

        def work():
            try:
                value = (self.agent.call(action, pid, false_positive=True)
                         if action == "reject" and false_positive
                         else self.agent.call(action, pid))
                self.events.put((action, value, None))
            except Problem as exc:
                self.events.put((action, None, exc.code))
            except Exception:
                self.events.put((action, None, "CONSOLE_CLIENT_ERROR"))

        threading.Thread(target=work, daemon=True).start()

    def poll(self):
        try:
            action, value, err = self.events.get_nowait()
        except queue.Empty:
            pass
        else:
            self.busy = False
            if err:
                self.loaded, self.rows = False, []
                self.tree.delete(*self.tree.get_children())
                self.code = err
                self.notice = ERROR.get(err, "failure" if action == "proposals" else "uncertain")
            elif action == "proposals":
                self.rows, self.loaded = value, True
                if self.notice not in ("approved", "rejected"):
                    self.notice, self.code = "", ""
                for r in self.rows:
                    m = target(r)
                    self.tree.insert("", "end", iid=r.id, values=(m[1] if m else r.id,))
                if self.desired and self.tree.exists(self.desired):
                    self.tree.selection_set(self.desired)
                    self.tree.see(self.desired)
                self.desired = None
            else:
                self.notice = "approved" if action == "approve" else "rejected"
                self.code = value
                self.receipt = (self.notice, value)
                self.request("proposals")
            self.render()
        self.root.after(40, self.poll)

    def ask(self, action):
        r = self.selected()
        if action not in ("approve", "reject") or self.busy or self.dialog or not self.loaded or not r or not target(r):
            return
        if action=="approve" and r.reason=="SCAN_REVIEW_ONLY":
            return
        p = self.theme
        d = self.dialog = tk.Toplevel(self.root)
        d.title(self.t[action])
        d.transient(self.root)
        d.configure(background=p["canvas"])
        d.minsize(560, 420)
        apply_window_chrome(d, p["mode"] == "dark")
        frame = ttk.Frame(d, padding=20)
        frame.pack(fill="both", expand=True)
        self.prompt = ttk.Label(frame, text=self.t["ask_yes" if action == "approve" else "ask_no"],
                                style="Sub.TLabel", wraplength=500)
        self.prompt.pack(anchor="w")
        body = ttk.Frame(frame, padding=(12, 10), style="Card.TFrame")
        body.pack(fill="both", expand=True, pady=(12, 14))
        self.evidence = tk.Text(body, height=15, width=62, wrap="word", relief="flat", bd=0,
                                highlightthickness=0, background=p["paper"], foreground=p["ink"],
                                selectbackground=p["accent_bg"], selectforeground="#ffffff",
                                padx=6, pady=4, spacing3=3, font=self.body_font)
        scroll = ttk.Scrollbar(body, command=self.evidence.yview)
        self.evidence.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.evidence.pack(fill="both", expand=True)
        self.write_review(self.evidence, r, action)
        self.evidence.configure(state="disabled")

        self.fp_var = tk.BooleanVar(d, value=False)
        if action == "reject":
            self.fp_check = ttk.Checkbutton(frame, text=self.t["mark_fp"], variable=self.fp_var)
            self.fp_check.pack(anchor="w", pady=(0, 10))

        def close():
            self.dialog = None
            d.destroy()
            self.refresh.focus_set()

        def confirm():
            fp = bool(self.fp_var.get()) if action == "reject" else False
            close()
            self.receipt = None
            self.notice, self.code = "", ""
            self.request(action, r.id, false_positive=fp)

        footer = ttk.Frame(frame)
        footer.pack(fill="x")
        self.confirm = ttk.Button(footer, style="Decision.TButton" if action == "approve" else "TButton", text=self.t["move" if action == "approve" else "keep"], command=confirm)
        self.confirm.pack(side="right")
        self.cancel = ttk.Button(footer, text=self.t["cancel"], command=close)
        self.cancel.pack(side="right", padx=(0, 8))
        d.protocol("WM_DELETE_WINDOW", close)
        d.bind("<Escape>", lambda _: close())
        d.grab_set()
        self.cancel.focus_set()
