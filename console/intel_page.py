"""Threat Intelligence, signed manual/auto updates, and latest threat list workspace."""
from datetime import datetime, timezone
import os
import queue
import threading
import tkinter as tk
from tkinter import filedialog, ttk

from bridge import Problem, literal
from intel_strings import INTEL
from strings import ERROR

KINDS = ("All", "Virus", "Behavior", "Cve", "Ioc")
INTERVALS = (6, 12, 24, 168)


def _fmt_ts(unix_secs):
    if not unix_secs:
        return "—"
    try:
        return datetime.fromtimestamp(unix_secs, timezone.utc).astimezone().strftime("%m-%d %H:%M")
    except (ValueError, OSError, OverflowError):
        return "—"


def _short_date(raw):
    if not raw:
        return ""
    if len(raw) >= 10 and raw[4:5] == "-" and raw[7:8] == "-":
        return raw[:10]
    return raw[:16]


class IntelPage:
    def __init__(self, app):
        self.app = app
        self.frame = f = ttk.Frame(app.book, padding=(18, 10))
        app.book.add(f)
        self.status_data = None
        self.threats = []
        self.kind = "All"
        self.busy = False
        self.note_text = ""
        self.note_is_error = False
        self.policy_dirty = False
        self.events = queue.SimpleQueue()
        self._dividers = []
        self._kpi_dots = []
        self._kpis = []

        p = app.theme
        f.columnconfigure(0, weight=1)
        f.rowconfigure(4, weight=1)

        # Header row matching Dashboard / Scans / Forensics.
        head = ttk.Frame(f)
        head.grid(row=0, column=0, sticky="ew")
        self.title = ttk.Label(head, style="Title.TLabel")
        self.title.pack(side="left", anchor="w")
        self.update_btn = ttk.Button(head, style="Accent.TButton", command=self.run_update)
        self.update_btn.pack(side="right")
        self.refresh_btn = ttk.Button(head, command=self.refresh)
        self.refresh_btn.pack(side="right", padx=(0, 8))

        self.subtitle = ttk.Label(f, style="Muted.TLabel")
        self.subtitle.grid(row=1, column=0, sticky="w", pady=(2, 8))

        # Unified 4-column Coverage KPI strip.
        kpi_strip = ttk.Frame(f, padding=1, style="Card.TFrame")
        kpi_strip.grid(row=2, column=0, sticky="ew", pady=(0, 8))
        for i in range(4):
            col = i * 2
            kpi_strip.columnconfigure(col, weight=1, uniform="intel_kpi")
            if i > 0:
                div = tk.Frame(kpi_strip, width=1, background=p["line"], bd=0, highlightthickness=0)
                div.grid(row=0, column=col - 1, sticky="ns", pady=8)
                self._dividers.append(div)
            cell = ttk.Frame(kpi_strip, padding=(12, 6, 12, 7), style="CardInner.TFrame")
            cell.grid(row=0, column=col, sticky="nsew")
            top = ttk.Frame(cell, style="CardInner.TFrame")
            top.pack(anchor="w")
            dot = tk.Canvas(top, width=8, height=8, highlightthickness=0, bd=0, background=p["paper"])
            dot.pack(side="left", padx=(0, 6))
            lbl = ttk.Label(top, style="Card.TLabel")
            lbl.pack(side="left")
            val = ttk.Label(cell, style="Number.TLabel")
            val.pack(anchor="w", pady=(1, 0))
            sub = ttk.Label(cell, style="Card.TLabel", font=getattr(app, "small_font", app.body_font))
            sub.pack(anchor="w")
            self._kpi_dots.append(dot)
            self._kpis.append((lbl, val, sub))

        # Compact Manual & Auto-Update Policy Card.
        cfg = ttk.Frame(f, padding=(12, 8), style="Card.TFrame")
        cfg.grid(row=3, column=0, sticky="ew", pady=(0, 8))
        cfg.columnconfigure(1, weight=3)
        cfg.columnconfigure(4, weight=2)

        self.feed_var = tk.StringVar(f, value="github-release:latest")
        self.key_var = tk.StringVar(f, value="")
        self.auto_var = tk.BooleanVar(f, value=False)
        self.interval_var = tk.StringVar(f)
        self.search_var = tk.StringVar(f, value="")

        self.feed_lbl = ttk.Label(cfg, style="CardInk.TLabel")
        self.feed_lbl.grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.feed_entry = ttk.Combobox(
            cfg, textvariable=self.feed_var,
            values=("github-release:latest",),
        )
        self.feed_entry.grid(row=0, column=1, sticky="ew")
        self.feed_browse = ttk.Button(cfg, command=self.pick_feed)
        self.feed_browse.grid(row=0, column=2, padx=(6, 12))

        self.key_lbl = ttk.Label(cfg, style="CardInk.TLabel")
        self.key_lbl.grid(row=0, column=3, sticky="w", padx=(0, 6))
        self.key_entry = ttk.Entry(cfg, textvariable=self.key_var)
        self.key_entry.grid(row=0, column=4, sticky="ew")
        self.key_browse = ttk.Button(cfg, command=self.pick_key)
        self.key_browse.grid(row=0, column=5, padx=(6, 0))

        row2 = ttk.Frame(cfg, style="CardInner.TFrame")
        row2.grid(row=1, column=0, columnspan=6, sticky="ew", pady=(7, 0))
        self.auto_check = ttk.Checkbutton(row2, variable=self.auto_var, style="Card.TCheckbutton",
                                          command=self._mark_dirty)
        self.auto_check.pack(side="left", padx=(0, 10))
        self.interval_lbl = ttk.Label(row2, style="Card.TLabel")
        self.interval_lbl.pack(side="left", padx=(0, 6))
        self.interval_box = ttk.Combobox(row2, state="readonly", width=13, textvariable=self.interval_var)
        self.interval_box.pack(side="left", padx=(0, 10))
        self.interval_box.bind("<<ComboboxSelected>>", lambda _: self._mark_dirty())
        self.save_btn = ttk.Button(row2, command=self.save_policy)
        self.save_btn.pack(side="left", padx=(0, 12))
        self.state_lbl = ttk.Label(row2, style="Card.TLabel")
        self.state_lbl.pack(side="right", anchor="e")

        for var in (self.feed_var, self.key_var):
            var.trace_add("write", lambda *_: self._mark_dirty())

        # Latest Threat List Panel.
        panel = ttk.Frame(f)
        panel.grid(row=4, column=0, sticky="nsew")
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(1, weight=1)

        bar = ttk.Frame(panel)
        bar.grid(row=0, column=0, sticky="ew", pady=(0, 5))
        self.threats_lbl = ttk.Label(bar, style="Sub.TLabel")
        self.threats_lbl.pack(side="left")
        self.count_lbl = ttk.Label(bar, style="Muted.TLabel")
        self.count_lbl.pack(side="left", padx=(10, 0))
        self.kind_box = ttk.Combobox(bar, state="readonly", width=15)
        self.kind_box.pack(side="right")
        self.kind_box.bind("<<ComboboxSelected>>", self._on_kind)
        self.search_entry = ttk.Entry(bar, textvariable=self.search_var, width=22)
        self.search_entry.pack(side="right", padx=(0, 8))
        self.search_lbl = ttk.Label(bar, style="Muted.TLabel")
        self.search_lbl.pack(side="right", padx=(0, 5))
        self.search_var.trace_add("write", lambda *_: self._render_table())

        table_card = ttk.Frame(panel, padding=1, style="Card.TFrame")
        table_card.grid(row=1, column=0, sticky="nsew")
        table_card.columnconfigure(0, weight=1)
        table_card.rowconfigure(0, weight=1)
        self.table = ttk.Treeview(
            table_card,
            columns=("kind", "id", "score", "summary", "source"),
            show="headings",
            selectmode="browse",
            height=6,
        )
        for col, width, stretch in (
            ("kind", 92, False),
            ("id", 184, False),
            ("score", 140, False),
            ("summary", 230, True),
            ("source", 190, False),
        ):
            self.table.column(col, width=width, minwidth=64, stretch=stretch, anchor="w")
        self.table.grid(row=0, column=0, sticky="nsew")
        sb = ttk.Scrollbar(table_card, command=self.table.yview)
        self.table.configure(yscrollcommand=sb.set)
        sb.grid(row=0, column=1, sticky="ns")

        self.apply_theme()
        app.root.after(450, self._poll)

    @property
    def t(self):
        return INTEL.get(self.app.lang, INTEL["en"])

    def _mark_dirty(self):
        self.policy_dirty = True

    def _interval_values(self):
        t = self.t
        return (t["h6"], t["h12"], t["h24"], t["h168"])

    def _selected_interval_hours(self):
        idx = self.interval_box.current()
        return INTERVALS[idx] if 0 <= idx < len(INTERVALS) else 24

    def pick_feed(self):
        path = filedialog.askdirectory(parent=self.frame, title=self.t["feed"])
        if path:
            self.feed_var.set(os.path.normpath(path))
            self._mark_dirty()

    def pick_key(self):
        path = filedialog.askopenfilename(
            parent=self.frame,
            title=self.t["key"],
            filetypes=[("Ed25519 Public Key", "*.pub"), ("All files", "*.*")],
        )
        if path:
            self.key_var.set(os.path.normpath(path))
            self._mark_dirty()

    def _call_intel(self, method, **params):
        fn = getattr(self.app.agent, "intel", None)
        if fn is None:
            raise Problem("IPC_UNAVAILABLE")
        return fn(method, **params)

    def _run_async(self, op, fn):
        if self.busy:
            return
        self.busy = True
        self.render()

        def work():
            try:
                res = fn()
                self.events.put((op, res, None))
            except Problem as exc:
                self.events.put((op, None, exc.code))
            except Exception:
                self.events.put((op, None, "CONSOLE_CLIENT_ERROR"))

        threading.Thread(target=work, daemon=True).start()

    def refresh(self):
        kind = self.kind
        self._run_async(
            "refresh",
            lambda: (
                self._call_intel("GetIntelStatus"),
                self._call_intel("ListThreats", kind=kind, limit=100),
            ),
        )

    def save_policy(self):
        feed = self.feed_var.get().strip()
        key = self.key_var.get().strip()
        auto = bool(self.auto_var.get())
        hours = self._selected_interval_hours()
        if auto and (not feed or not key):
            self.note_text = self.t["need_cfg"]
            self.note_is_error = True
            self.render()
            return
        kind = self.kind

        def work():
            self._call_intel(
                "SaveIntelConfig",
                auto_enabled=auto,
                interval_hours=hours,
                feed=feed,
                public_key_path=key,
            )
            return (
                self._call_intel("GetIntelStatus"),
                self._call_intel("ListThreats", kind=kind, limit=100),
            )

        self._run_async("save", work)

    def run_update(self):
        feed = self.feed_var.get().strip()
        key = self.key_var.get().strip()
        if not feed or not key:
            self.note_text = self.t["need_cfg"]
            self.note_is_error = True
            self.render()
            return
        auto = bool(self.auto_var.get())
        hours = self._selected_interval_hours()
        kind = self.kind

        def work():
            if self.policy_dirty or not self.status_data:
                self._call_intel(
                    "SaveIntelConfig",
                    auto_enabled=auto,
                    interval_hours=hours,
                    feed=feed,
                    public_key_path=key,
                )
            self._call_intel("RunIntelUpdate")
            return (
                self._call_intel("GetIntelStatus"),
                self._call_intel("ListThreats", kind=kind, limit=100),
            )

        self._run_async("update", work)

    def _on_kind(self, _=None):
        idx = self.kind_box.current()
        if 0 <= idx < len(KINDS):
            self.kind = KINDS[idx]
            self.refresh()

    def _poll(self):
        while not self.events.empty():
            op, res, err = self.events.get()
            self.busy = False
            if err:
                self.note_is_error = True
                common = self.app.t
                self.note_text = f"{common[ERROR.get(err, 'failure')]}  {err}"
            else:
                st, tl = res
                self.status_data = st
                self.threats = tl.get("items", [])
                if not self.policy_dirty or op in ("save", "update"):
                    self.feed_var.set(st.get("feed") or "github-release:latest")
                    self.key_var.set(st.get("public_key_path") or "")
                    self.auto_var.set(bool(st.get("auto_enabled")))
                    hours = st.get("interval_hours", 24)
                    idx = INTERVALS.index(hours) if hours in INTERVALS else 2
                    self.interval_box.configure(values=self._interval_values())
                    self.interval_box.current(idx)
                    self.policy_dirty = False
                if op == "save":
                    self.note_text = self.t["saved"]
                    self.note_is_error = False
                else:
                    self.note_text = ""
                    self.note_is_error = False
            self.render()
        running = bool(self.status_data and self.status_data.get("state") == "Running")
        if running and self.app.book.select() == str(self.frame) and not self.busy:
            self.refresh()
        self.app.root.after(450 if running else 1200, self._poll)

    def apply_theme(self):
        p = self.app.theme
        for div in self._dividers:
            div.configure(background=p["line"])
        self.table.tag_configure("even", background=p["paper"], foreground=p["ink"])
        self.table.tag_configure("odd", background=p["surface_alt"], foreground=p["ink"])
        self.table.tag_configure("priority", foreground=p["warn_row_fg"], background=p["warn_row_bg"])
        self.render()

    def _kind_label(self, kind):
        t = self.t
        return {
            "Virus": t["virus"],
            "Behavior": t["behavior"],
            "Cve": t["cve"],
            "Ioc": t["ioc"],
        }.get(kind, kind)

    def _render_table(self):
        t = self.t
        query = self.search_var.get().strip().casefold()
        self.table.delete(*self.table.get_children())
        visible = 0
        for i, item in enumerate(self.threats):
            kind_txt = self._kind_label(item.get("kind", ""))
            id_txt = literal(item.get("id", ""))
            score_txt = literal(item.get("score", ""))
            summary_txt = literal(item.get("summary", ""))
            src = literal(item.get("source", ""))
            upd = _short_date(literal(item.get("updated_at", "")))
            source_txt = f"{src} · {upd}" if upd else src
            if query and query not in f"{kind_txt} {id_txt} {score_txt} {summary_txt} {source_txt}".casefold():
                continue
            sev = item.get("severity", "Info")
            is_pri = sev == "Critical" or "KEV" in score_txt
            tags = ("priority",) if is_pri else ("odd" if visible % 2 else "even",)
            self.table.insert(
                "", "end", iid=f"t{i}",
                values=(kind_txt, id_txt, score_txt, summary_txt, source_txt),
                tags=tags,
            )
            visible += 1
        self.count_lbl.configure(text=f"{visible}" if visible else t["empty"])

    def render(self):
        t, p = self.t, self.app.theme
        self.app.book.tab(self.frame, text=t["tab"])
        self.title.configure(text=t["title"])
        self.subtitle.configure(text=t["subtitle"])
        self.update_btn.configure(text=t["update_now"])
        self.refresh_btn.configure(text=t["refresh"])
        self.feed_lbl.configure(text=t["feed"])
        self.key_lbl.configure(text=t["key"])
        self.feed_browse.configure(text=t["browse"])
        self.key_browse.configure(text=t["browse"])
        self.auto_check.configure(text=t["auto"])
        self.interval_lbl.configure(text=t["interval"])
        self.save_btn.configure(text=t["save"])
        self.threats_lbl.configure(text=t["threats_title"])
        self.search_lbl.configure(text=t["search"])

        cur_interval = self._selected_interval_hours()
        self.interval_box.configure(values=self._interval_values())
        self.interval_box.current(INTERVALS.index(cur_interval) if cur_interval in INTERVALS else 2)

        kind_vals = (t["all"], t["virus"], t["behavior"], t["cve"], t["ioc"])
        self.kind_box.configure(values=kind_vals)
        self.kind_box.current(KINDS.index(self.kind))

        for col, key in (
            ("kind", "col_kind"),
            ("id", "col_id"),
            ("score", "col_score"),
            ("summary", "col_summary"),
            ("source", "col_source"),
        ):
            self.table.heading(col, text=t[key], anchor="w")

        st = self.status_data
        running = bool(st and st.get("state") == "Running")
        for b in (self.update_btn, self.refresh_btn, self.save_btn):
            b.state(["disabled"] if (self.busy or (b is self.update_btn and running)) else ["!disabled"])

        if st:
            yara = int(st.get("yara_count", 0))
            ioc = int(st.get("ioc_count", 0))
            beh = int(st.get("behavior_count", 0))
            cve = int(st.get("cve_count", 0))
            kev = int(st.get("kev_count", 0))
            crit = int(st.get("critical_cve_count", 0))
            seq = int(st.get("sequence", 0))
            state = st.get("state", "NeverRun")
            state_txt = {
                "NeverRun": t["st_never"],
                "Running": t["st_running"],
                "Updated": t["st_updated"],
                "UpToDate": t["st_uptodate"],
                "Failed": t["st_failed"],
            }.get(state, state)
            cards = (
                (t["virus_kpi"], str(yara + ioc), f"YARA {yara} · IOC {ioc}", "Pending" if (yara + ioc) else "Number", p["accent"] if (yara + ioc) else p["line_strong"]),
                (t["behavior_kpi"], str(beh), "MITRE ATT&CK", "Number", p["chart_med"] if beh else p["line_strong"]),
                (t["cve_kpi"], str(cve), f"KEV {kev} · CVSS 9+ {crit}", "Warn" if (kev or crit) else "Number", p["warn"] if (kev or crit) else p["card_neutral"]),
                (t["version_kpi"], f"#{seq}" if seq else "—", state_txt, "Warn" if state == "Failed" else ("Pending" if seq else "Number"), p["warn"] if state == "Failed" else (p["accent"] if seq else p["line_strong"])),
            )
            if self.note_text:
                status_line = self.note_text
                status_fg = p["warn"] if self.note_is_error else p["accent"]
            elif state == "Failed" and st.get("last_error"):
                status_line = f"{state_txt} · {literal(st['last_error'])}"
                status_fg = p["warn"]
            else:
                parts = [state_txt]
                if st.get("last_check_at"):
                    parts.append(f"{t['last_check']}: {_fmt_ts(st['last_check_at'])}")
                if st.get("auto_enabled") and st.get("next_check_at"):
                    parts.append(f"{t['next_check']}: {_fmt_ts(st['next_check_at'])}")
                status_line = "  ·  ".join(parts)
                status_fg = p["accent"] if state in ("Updated", "Running") else p["muted"]
            self.state_lbl.configure(text=status_line, foreground=status_fg)
        else:
            cards = (
                (t["virus_kpi"], "—", "YARA · IOC", "Number", p["line_strong"]),
                (t["behavior_kpi"], "—", "MITRE ATT&CK", "Number", p["line_strong"]),
                (t["cve_kpi"], "—", "KEV · CVSS", "Number", p["line_strong"]),
                (t["version_kpi"], "—", t["st_never"], "Number", p["line_strong"]),
            )
            self.state_lbl.configure(
                text=self.note_text or "—",
                foreground=p["warn"] if self.note_is_error else p["muted"],
            )

        for (lbl, val, sub), dot, (title, num, detail, tone, dot_col) in zip(self._kpis, self._kpi_dots, cards):
            lbl.configure(text=title)
            val.configure(text=num, style=tone + ".TLabel")
            sub.configure(text=detail)
            dot.configure(background=p["paper"])
            dot.delete("all")
            dot.create_oval(1, 1, 7, 7, fill=dot_col, outline="")

        self._render_table()
