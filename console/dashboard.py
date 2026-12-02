"""Read-only, per-agent snapshot. No filesystem reads and no approval commands here."""
from datetime import datetime, timezone
import queue
import threading
import tkinter as tk
from tkinter import ttk

from console_theme import INK, MUTED, PAPER, WARN
from bridge import Problem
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
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(3, weight=1)
        self.title = ttk.Label(frame, style="Title.TLabel")
        self.title.grid(row=0, column=0, sticky="w")
        self.refresh = ttk.Button(frame, command=self.refresh_data)
        self.refresh.grid(row=0, column=1, sticky="e")
        self.scope = ttk.Label(frame, style="Muted.TLabel")
        self.scope.grid(row=1, columnspan=2, sticky="w", pady=(0, 8))
        cards = ttk.Frame(frame)
        cards.grid(row=2, columnspan=2, sticky="ew", pady=(0, 12))
        self.cards = []
        for i in range(3):
            cards.columnconfigure(i, weight=1, uniform="metric")
            card = ttk.Frame(cards, padding=(14, 8), style="Card.TFrame")
            card.grid(row=0, column=i, sticky="ew", padx=(0 if i == 0 else 8, 0))
            label = ttk.Label(card, style="Card.TLabel")
            value = ttk.Label(card, style="Number.TLabel")
            label.pack(anchor="w")
            value.pack(anchor="w")
            self.cards.append((label, value))

        panel = ttk.Frame(frame)
        panel.grid(row=3, columnspan=2, sticky="nsew")
        panel.columnconfigure(0, weight=1)
        panel.rowconfigure(1, weight=1)
        self.message = ttk.Label(panel, wraplength=420, style="Muted.TLabel")
        self.message.grid(row=0, column=0, sticky="w", pady=(0, 5))
        self.filter = ttk.Combobox(panel, state="readonly", width=20)
        self.filter.grid(row=0, column=1, columnspan=2, sticky="e", pady=(0, 5))
        self.filter.bind("<<ComboboxSelected>>", self.set_filter)
        self.table = ttk.Treeview(panel, columns=("time", "level", "category", "subject"),
                                  show="headings", selectmode="browse", height=4)
        for key, width in (("time", 157), ("level", 108), ("category", 130), ("subject", 240)):
            self.table.column(key, width=width, minwidth=60, stretch=(key == "subject"), anchor="w")
        self.table.grid(row=1, column=0, columnspan=2, sticky="nsew")
        sb = ttk.Scrollbar(panel, command=self.table.yview)
        self.table.configure(yscrollcommand=sb.set)
        sb.grid(row=1, column=2, sticky="ns")
        self.table.tag_configure("priority", foreground=WARN)
        self.table.bind("<<TreeviewSelect>>", lambda _: self.detail())
        detail = ttk.Frame(frame, padding=(0, 8, 0, 0))
        detail.grid(row=4, columnspan=2, sticky="ew")
        self.paper = tk.Text(detail, height=6, width=20, wrap="word", font=app.body_font,
                             background=PAPER, foreground=INK, relief="flat", padx=10, pady=6, state="disabled")
        scroll = ttk.Scrollbar(detail, command=self.paper.yview)
        self.paper.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.paper.pack(side="left", fill="both", expand=True)
        self.inbox = ttk.Button(frame, style="Accent.TButton", command=self.open_inbox)
        self.inbox.grid(row=5, columnspan=2, sticky="e", pady=(8, 0))
        self.render()

    @property
    def t(self):
        return DASH[self.app.lang]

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

    def set_filter(self, _):
        self.category = CATEGORIES[self.filter.current()]
        self.render()

    def render(self):
        t, common = self.t, self.app.t
        self.title.configure(text=t["title"])
        self.scope.configure(text=t["scope"])
        self.refresh.configure(text=common["refresh"])
        self.refresh.state(["disabled"] if self.busy else ["!disabled"])
        self.inbox.configure(text=common["inbox"] + "  →")
        pending = None if self.proposals is None else len(self.proposals)
        counts = (None if self.rows is None else len(self.rows),
                  None if self.rows is None else sum(r.severity in ("High", "Critical") for r in self.rows),
                  "100+" if pending == 100 else pending)
        for (label, value), key, count in zip(self.cards, ("recent", "high", "pending"), counts):
            label.configure(text=t[key])
            tone = "Warn" if key == "high" and count else "Pending" if key == "pending" and count else "Number"
            value.configure(text="—" if count is None else str(count), style=tone + ".TLabel")
        categories = (t["all"], "IOC", "YARA", t["behavior"], t["vuln"])
        self.filter.configure(values=categories)
        self.filter.current(CATEGORIES.index(self.category))
        for key in self.table["columns"]:
            self.table.heading(key, text=t[key], anchor="w")
        selected = self.table.selection()
        self.table.delete(*self.table.get_children())
        for r in self.rows or ():
            if not self.category or self.category == r.category:
                self.table.insert("", "end", iid=r.id, values=(local_time(r.timestamp), t[r.severity],
                                  categories[CATEGORIES.index(r.category)], r.subject or "—"),
                                  tags=("priority",) if r.severity in ("High", "Critical") else ())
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
        self.message.configure(foreground=WARN if self.errors else MUTED, text=" · ".join(x for x in [message, t["updated"] + "  " + self.stamp if self.stamp and not self.errors else ""] if x))
        self.detail()

    def detail(self):
        t, r = self.t, self.selected()
        lines = [t["details"]]
        if r:
            state = ("unlinked" if r.proposal is None else
                     "waiting" if self.proposals is not None and r.proposal in self.proposals else "check")
            lines = [t[WHY[r.category]], t[state], "", r.subject, r.summary, r.reason + "  ·  " + r.id]
        self.paper.configure(state="normal")
        self.paper.delete("1.0", "end")
        self.paper.insert("1.0", "\n".join(lines))
        self.paper.configure(state="disabled")
