"""Read-only, per-agent snapshot. No filesystem reads and no approval commands here."""
from datetime import datetime, timezone
import queue
import threading
import tkinter as tk
from tkinter import ttk

from bridge import Problem
from charts import ActivityChart, CategoryBars, SeverityDonut
from dashboard_strings import DASH
from strings import ERROR

CATEGORIES = ("", "IocHit", "YaraMatch", "Behavior", "Vulnerability")
REFRESH_MS = 30_000
WHY = {"IocHit": "ioc", "YaraMatch": "yara", "Behavior": "beh", "Vulnerability": "vulnerability"}


def local_time(seconds):
    try:
        return datetime.fromtimestamp(seconds, timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M:%S")
    except (ValueError, OSError, OverflowError):
        return "—"


class Dashboard:
    def __init__(self, frame, app):
        self.app, self.frame = app, frame
        self.rows, self.proposals = None, None
        self.errors, self.busy, self.stamp = [], False, ""
        self.queue = queue.Queue()
        self.timer = None
        self.category = ""
        p = app.theme
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(4, weight=1)
        self.title = ttk.Label(frame, style="Title.TLabel")
        self.title.grid(row=0, column=0, sticky="w")
        self.refresh = ttk.Button(frame, command=self.refresh_data)
        self.refresh.grid(row=0, column=1, sticky="e")
        self.scope = ttk.Label(frame, style="Muted.TLabel")
        self.scope.grid(row=1, columnspan=2, sticky="w", pady=(2, 8))

        # Unified 3-column KPI strip (replaces 3 competing boxed cards).
        kpi_strip = ttk.Frame(frame, padding=1, style="Card.TFrame")
        kpi_strip.grid(row=2, columnspan=2, sticky="ew", pady=(0, 8))
        self.cards = []
        self._card_dots = []
        self._dividers = []
        for i in range(3):
            col = i * 2
            kpi_strip.columnconfigure(col, weight=1, uniform="metric")
            if i > 0:
                div = tk.Frame(kpi_strip, width=1, background=p["line"], bd=0, highlightthickness=0)
                div.grid(row=0, column=col - 1, sticky="ns", pady=8)
                self._dividers.append(div)
            cell = ttk.Frame(kpi_strip, padding=(14, 7, 14, 8), style="CardInner.TFrame")
            cell.grid(row=0, column=col, sticky="nsew")
            top_row = ttk.Frame(cell, style="CardInner.TFrame")
            top_row.pack(anchor="w")
            dot = tk.Canvas(top_row, width=8, height=8, highlightthickness=0, bd=0, background=p["paper"])
            dot.pack(side="left", padx=(0, 6))
            label = ttk.Label(top_row, style="Card.TLabel")
            label.pack(side="left")
            value = ttk.Label(cell, style="Number.TLabel")
            value.pack(anchor="w", pady=(2, 0))
            if i == 2:
                for w in (cell, top_row, dot, label, value):
                    w.configure(cursor="hand2")
                    w.bind("<Button-1>", lambda _: self.open_inbox())
            self.cards.append((label, value))
            self._card_dots.append(dot)

        # Unified 3-pane telemetry chart strip aligned edge-to-edge with KPI & table.
        chart_strip = ttk.Frame(frame, padding=1, style="Card.TFrame")
        chart_strip.grid(row=3, columnspan=2, sticky="ew", pady=(0, 10))
        for i in range(3):
            chart_strip.columnconfigure(i * 2, weight=1, uniform="chart")
        self.severity_chart = SeverityDonut(chart_strip, app)
        self.severity_chart.grid(row=0, column=0, sticky="nsew")
        div1 = tk.Frame(chart_strip, width=1, background=p["line"], bd=0, highlightthickness=0)
        div1.grid(row=0, column=1, sticky="ns", pady=8)
        self.category_chart = CategoryBars(chart_strip, app, self.select_category)
        self.category_chart.grid(row=0, column=2, sticky="nsew")
        div2 = tk.Frame(chart_strip, width=1, background=p["line"], bd=0, highlightthickness=0)
        div2.grid(row=0, column=3, sticky="ns", pady=8)
        self.activity_chart = ActivityChart(chart_strip, app)
        self.activity_chart.grid(row=0, column=4, sticky="nsew")
        self._dividers.extend((div1, div2))

        panel = ttk.Frame(frame)
        panel.grid(row=4, columnspan=2, sticky="nsew")
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(1, weight=1)
        self.message = ttk.Label(panel, wraplength=480, style="Muted.TLabel")
        self.message.grid(row=0, column=0, sticky="w", pady=(0, 5))
        self.filter = ttk.Combobox(panel, state="readonly", width=20)
        self.filter.grid(row=0, column=1, columnspan=2, sticky="e", pady=(0, 5))
        self.filter.bind("<<ComboboxSelected>>", self.set_filter)
        table_card = ttk.Frame(panel, padding=1, style="Card.TFrame")
        table_card.grid(row=1, column=0, columnspan=3, sticky="nsew")
        table_card.columnconfigure(0, weight=1)
        table_card.rowconfigure(0, weight=1)
        self.table = ttk.Treeview(table_card, columns=("time", "level", "category", "subject"),
                                  show="headings", selectmode="browse", height=4)
        for key, width in (("time", 160), ("level", 104), ("category", 128), ("subject", 240)):
            self.table.column(key, width=width, minwidth=60, stretch=(key == "subject"), anchor="w")
        self.table.grid(row=0, column=0, sticky="nsew")
        sb = ttk.Scrollbar(table_card, command=self.table.yview)
        self.table.configure(yscrollcommand=sb.set)
        sb.grid(row=0, column=1, sticky="ns")
        self.table.bind("<<TreeviewSelect>>", lambda _: self.detail())

        detail = ttk.Frame(frame, padding=(12, 7), style="Card.TFrame")
        detail.grid(row=5, columnspan=2, sticky="ew", pady=(8, 0))
        self.paper = tk.Text(detail, height=5, width=20, wrap="word", font=app.body_font,
                             background=p["paper"], foreground=p["ink"],
                             selectbackground=p["accent_bg"], selectforeground="#ffffff",
                             relief="flat", bd=0, highlightthickness=0,
                             padx=4, pady=1, spacing3=1, state="disabled")
        scroll = ttk.Scrollbar(detail, command=self.paper.yview)
        self.paper.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.paper.pack(side="left", fill="both", expand=True)
        self.inbox = ttk.Button(frame, style="Accent.TButton", command=self.open_inbox)
        self.inbox.grid(row=6, columnspan=2, sticky="e", pady=(8, 0))
        self.apply_theme()

    @property
    def t(self):
        return DASH[self.app.lang]

    def apply_theme(self):
        p = self.app.theme
        for div in self._dividers:
            div.configure(background=p["line"])
        self.table.tag_configure("even", background=p["paper"], foreground=p["ink"])
        self.table.tag_configure("odd", background=p["surface_alt"], foreground=p["ink"])
        self.table.tag_configure("priority", foreground=p["warn_row_fg"], background=p["warn_row_bg"])
        self.paper.configure(background=p["paper"], foreground=p["ink"],
                             selectbackground=p["accent_bg"], selectforeground="#ffffff")
        self.paper.tag_configure("lead", font=self.app.heading_font, foreground=p["ink"])
        self.paper.tag_configure("state", foreground=p["accent"])
        self.paper.tag_configure("meta", font="TkFixedFont", foreground=p["muted"])
        self.render()

    def selected(self):
        ids = self.table.selection()
        return next((r for r in self.rows or () if ids and ids[0] == r.id), None)

    def open_inbox(self):
        r = self.selected()
        self.app.open_inbox(r.proposal if r else None)

    def stop_timer(self):
        if self.timer is not None:
            self.frame.after_cancel(self.timer)
            self.timer = None

    def refresh_data(self):
        self.stop_timer()
        if self.busy:
            return
        self.busy = True
        self.render()

        def work():
            values, errors = [], []
            for action in ("recent-alerts", "proposals"):
                try:
                    values.append(self.app.agent.call(action))
                except Exception as exc:
                    values.append(None)
                    errors.append(exc.code if isinstance(exc, Problem) else "CONSOLE_CLIENT_ERROR")
            self.queue.put((*values, errors))

        threading.Thread(target=work, daemon=True).start()
        self.frame.after(40, self.finish)

    def finish(self):
        try:
            self.rows, proposals, self.errors = self.queue.get_nowait()
        except queue.Empty:
            self.frame.after(40, self.finish)
            return
        self.proposals = None if proposals is None else {p.id for p in proposals}
        self.stamp = datetime.now().strftime("%H:%M:%S")
        self.busy = False
        self.render()
        if self.app.book.select() == str(self.frame):
            self.timer = self.frame.after(REFRESH_MS, self.refresh_data)

    def select_category(self, category):
        if category in CATEGORIES:
            self.category = category
            self.render()

    def set_filter(self, _):
        self.select_category(CATEGORIES[self.filter.current()])

    def render(self):
        t, common, p = self.t, self.app.t, self.app.theme
        self.title.configure(text=t["title"])
        self.scope.configure(text=t["scope"])
        self.refresh.configure(text=common["refresh"])
        self.refresh.state(["disabled"] if self.busy else ["!disabled"])
        self.inbox.configure(text=common["inbox"] + "  →")
        pending = None if self.proposals is None else len(self.proposals)
        counts = (None if self.rows is None else len(self.rows),
                  None if self.rows is None else sum(r.severity in ("High", "Critical") for r in self.rows),
                  "100+" if pending == 100 else pending)
        for (label, value), dot, key, count in zip(self.cards, self._card_dots, ("recent", "high", "pending"), counts):
            label.configure(text=t[key])
            tone = "Warn" if key == "high" and count else "Pending" if key == "pending" and count else "Number"
            dot_color = p["warn"] if tone == "Warn" else p["accent"] if tone == "Pending" else (p["card_neutral"] if count else p["line_strong"])
            dot.configure(background=p["paper"])
            dot.delete("all")
            dot.create_oval(1, 1, 7, 7, fill=dot_color, outline="")
            value.configure(text="—" if count is None else str(count), style=tone + ".TLabel")

        cat_labels = {"IocHit": "IOC", "YaraMatch": "YARA", "Behavior": t["behavior"], "Vulnerability": t["vuln"]}
        level_labels = {k: t[k] for k in ("Critical", "High", "Medium", "Low")}
        self.severity_chart.update_data(t["level"], self.rows, level_labels)
        self.category_chart.update_data(t["category"], self.rows, self.category, cat_labels)
        self.activity_chart.update_data(t["time"], self.rows)

        categories = (t["all"], "IOC", "YARA", t["behavior"], t["vuln"])
        self.filter.configure(values=categories)
        self.filter.current(CATEGORIES.index(self.category))
        for key in self.table["columns"]:
            self.table.heading(key, text=t[key], anchor="w")
        selected = self.table.selection()
        self.table.delete(*self.table.get_children())
        visible = 0
        for r in self.rows or ():
            if not self.category or self.category == r.category:
                tags = ("priority",) if r.severity in ("High", "Critical") else ("odd" if visible % 2 else "even",)
                self.table.insert("", "end", iid=r.id, values=(local_time(r.timestamp), t[r.severity],
                                  categories[CATEGORIES.index(r.category)], r.subject or "—"),
                                  tags=tags)
                visible += 1
        if selected and self.table.exists(selected[0]):
            self.table.selection_set(selected[0])
            self.table.see(selected[0])
        if self.busy:
            message = common["loading"]
        elif self.errors:
            message = " · ".join(common[ERROR.get(code, "failure")] + "  " + code for code in dict.fromkeys(self.errors))
        elif self.rows is not None and not self.rows:
            message = t["empty"]
        elif self.rows and not self.table.get_children():
            message = t["nofilter"]
        else:
            message = ""
        self.message.configure(foreground=p["warn"] if self.errors else p["muted"], text=" · ".join(x for x in [message, t["updated"] + "  " + self.stamp if self.stamp and not self.errors else ""] if x))
        self.detail()

    def detail(self):
        t, r = self.t, self.selected()
        self.paper.configure(state="normal")
        self.paper.delete("1.0", "end")
        if r:
            state = ("unlinked" if r.proposal is None else
                     "waiting" if self.proposals is not None and r.proposal in self.proposals else "check")
            self.paper.insert("end", t[WHY[r.category]] + "\n", "lead")
            self.paper.insert("end", t[state] + "\n\n", "state" if state == "waiting" else ())
            self.paper.insert("end", r.subject + "\n", "lead")
            self.paper.insert("end", r.summary + "\n")
            self.paper.insert("end", r.reason + "  ·  " + r.id, "meta")
        else:
            self.paper.insert("1.0", t["details"])
        self.paper.configure(state="disabled")
