import os
import queue
import threading
import time
import tkinter as tk
from tkinter import filedialog, ttk

from bridge import literal
from bridge import Problem
MODES = ("quick", "file", "folder", "full")
# One desktop-managed schedule; other IPC clients may manage their own IDs.
DESKTOP_ID = "c05294ba-a07b-4ef5-94b8-48cbe5b7c402"
from scan_strings import SCAN


class ScanPage:
    def __init__(self, app):
        self.app = app
        self.frame = f = ttk.Frame(app.book, padding=(18, 10))
        app.book.add(f)
        self.reading = False
        self.spec = self.report = None
        self.messages = queue.SimpleQueue()
        self.pending = False
        self.schedule_known = False
        self.report_checked = False
        self.error = ""
        self.arranged_lang = None
        self.targets = {"quick":"", "file": "", "folder": "", "full": ""}
        self.mode = tk.StringVar(f, value="quick")
        self.clock = tk.StringVar(f, value="02:00")
        self.labels = []
        def label(parent, key, style):
            w = ttk.Label(parent, style=style, justify="left")
            w.pack(anchor="w", pady=(0, 4))
            self.labels.append((w, key))
            return w

        def button(parent, key, command, style="TButton"):
            b = ttk.Button(parent, command=command, style=style)
            b.pack(side="left", padx=(0, 6))
            self.labels.append((b, key))
            return b

        label(f, "title", "Title.TLabel")
        info = label(f, "info", "Muted.TLabel")
        controls = ttk.Frame(f)
        controls.pack(fill="x", pady=(4, 6))
        manual = ttk.Frame(controls, padding=(12, 8), style="Card.TFrame")
        daily = ttk.Frame(controls, padding=(12, 8), style="Card.TFrame")
        manual.grid(row=0, column=0, sticky="nsew")
        daily.grid(row=1, column=0, sticky="nsew", pady=(6, 0))
        controls.columnconfigure(0, weight=1)
        label(manual, "manual", "Section.TLabel")
        choices = ttk.Frame(manual, style="CardInner.TFrame")
        choices.pack(fill="x")
        for i, key in enumerate(MODES):
            radio = ttk.Radiobutton(choices, value=key, variable=self.mode, command=self.render,
                                    style="Scope.TRadiobutton")
            radio.grid(row=i//2, column=i%2, sticky="w", padx=(0, 8))
            self.labels.append((radio, key))
        self.location = ttk.Label(manual, style="Card.TLabel")
        self.location.pack(anchor="w", pady=(2, 5))
        line = ttk.Frame(manual, style="CardInner.TFrame")
        line.pack(fill="x")
        self.pick = button(line, "choose", self.choose)
        self.start = button(line, "start", self.launch, "Accent.TButton")
        self.stop = button(line, "stop", self.cancel)

        label(daily, "schedule", "Section.TLabel")
        row = ttk.Frame(daily, style="CardInner.TFrame")
        row.pack(fill="x", pady=(0, 4))
        self.week = tk.BooleanVar(f)
        self.delay = tk.BooleanVar(f)
        self.weekday = tk.IntVar(f, value=1)
        settings = ttk.Frame(daily, style="CardInner.TFrame")
        settings.pack(fill="x", pady=(0, 2))
        self.week_button = ttk.Checkbutton(settings, variable=self.week, style="Card.TCheckbutton")
        self.week_button.pack(side="left", padx=(0, 6))
        ttk.Spinbox(settings, from_=1, to=7, width=3, textvariable=self.weekday).pack(side="left")
        self.day_hint = ttk.Label(settings, style="Card.TLabel")
        self.day_hint.pack(side="left", padx=(6, 0))
        self.labels.append((self.day_hint, "monday"))
        self.policy_button = ttk.Checkbutton(daily, variable=self.delay, style="Card.TCheckbutton")
        self.policy_button.pack(anchor="w", pady=(0, 4))
        ttk.Label(row, text="UTC", style="CardInk.TLabel").pack(side="left", padx=(0, 6))
        ttk.Entry(row, textvariable=self.clock, width=7).pack(side="left", padx=(0, 8))
        actions = ttk.Frame(daily, style="CardInner.TFrame")
        actions.pack(fill="x", pady=(0, 4))
        self.save = button(actions, "save", lambda: self.change("save"))
        self.disable = button(actions, "disable", lambda: self.change("toggle"))
        self.schedule_label = ttk.Label(daily, style="Card.TLabel")
        self.schedule_label.pack(anchor="w")

        def arrange(_=None):
            width = controls.winfo_width()
            side = width >= 620
            compact = side and width<860
            if getattr(self,"_geometry",None)!=(side,compact):
                self._geometry=(side,compact)
                for i,(radio,_) in enumerate([(w,k) for w,k in self.labels if k in MODES]):
                    cols=1 if compact else 2
                    radio.grid_configure(row=i//cols,column=i%cols)
                for b in (self.pick,self.start,self.stop):
                    if b.winfo_manager()=="pack":
                        b.pack_forget()
                    elif b.winfo_manager()=="grid":
                        b.grid_forget()
                if compact:
                    self.pick.grid(row=0,column=0,sticky="w",pady=(0,4))
                    self.start.grid(row=1,column=0,sticky="w",padx=(0,6))
                    self.stop.grid(row=1,column=1,sticky="w")
                else:
                    for b in (self.pick,self.start,self.stop):
                        b.pack(side="left",padx=(0,6))
            daily.grid(row=0 if side else 1, column=1 if side else 0,
                       padx=(10 if side else 0, 0), pady=(0 if side else 8, 0))
            controls.columnconfigure(1, weight=int(side))
            info.configure(wraplength=max(180, width-8))

        self.arrange = arrange
        controls.bind("<Configure>", arrange)
        for card, widget in ((manual, self.location), (daily, self.schedule_label)):
            card.bind("<Configure>", lambda e, w=widget: w.configure(wraplength=max(160, e.width-32)))
        results = ttk.Frame(f, padding=(12, 8), style="Card.TFrame")
        results.pack(fill="both", expand=True)
        res_head = ttk.Frame(results, style="CardInner.TFrame")
        res_head.pack(fill="x", pady=(0, 2))
        res_title = ttk.Label(res_head, style="Section.TLabel", justify="left")
        res_title.pack(side="left", anchor="w")
        self.labels.append((res_title, "result"))
        self.review = ttk.Button(res_head, command=app.open_inbox)
        self.review.pack(side="right")
        self.status = ttk.Label(results, style="Card.TLabel", wraplength=680)
        self.status.pack(anchor="w", pady=(0, 4))
        box = ttk.Frame(results, style="CardInner.TFrame")
        box.pack(fill="both", expand=True)
        p = app.theme
        self.details = tk.Text(box, height=3, width=20, state="disabled", wrap="char",
                               background=p["surface_alt"], foreground=p["ink"],
                               selectbackground=p["accent_bg"], selectforeground="#ffffff",
                               font="TkFixedFont", relief="flat", bd=0,
                               highlightthickness=1, highlightbackground=p["line"],
                               padx=8, pady=6)
        scroll = ttk.Scrollbar(box, command=self.details.yview)
        self.details.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.details.pack(fill="both", expand=True)
        self.last_text = None
        app.root.after(500, self.poll)
        self.render()

    def apply_theme(self):
        p = self.app.theme
        self.details.configure(background=p["surface_alt"], foreground=p["ink"],
                               selectbackground=p["accent_bg"], selectforeground="#ffffff",
                               highlightbackground=p["line"])
        self.render()

    def choose(self):
        mode = self.mode.get()
        pick = filedialog.askopenfilename if mode == "file" else filedialog.askdirectory
        if path := pick(parent=self.frame, title=SCAN[self.app.lang][mode]):
            self.targets[mode] = os.path.normpath(path)
            self.error = ""
            self.render()


    def scope(self):
        m = self.mode.get()
        return dict(scope={"quick":"Quick","full":"Full"}.get(m,"CustomPaths"),
                    target_paths=[self.targets[m]] if m in ("file","folder") else [])

    def issue(self, method=None, **params):
        if self.pending or (method is None and self.reading):
            return
        if method:
            self.pending=True
            self.error=""
        else:
            self.reading=True
        def work():
            try:
                if method:
                    self.app.agent.scan(method, **params)
                event=self.app.agent.scan("GetScanProgress")["event"]
                schedules=self.app.agent.scan("GetSchedules")["items"]
                self.messages.put((method,event,next((s for s in schedules if s["schedule"]["schedule_id"]==DESKTOP_ID),None),None))
            except (ValueError, KeyError, Problem, OSError) as exc:
                self.messages.put((method,None,None,str(exc)))
        threading.Thread(target=work,daemon=True).start()
        self.render()

    def launch(self):
        self.issue("StartScan", **self.scope())

    def cancel(self):
        if self.report:
            self.issue("CancelScan", scan_id=self.report["scan_id"])

    def change(self, op):
        if op == "get":
            self.issue()
            return
        if op=="toggle" and self.spec:
            spec=dict(self.spec["schedule"],enabled=not self.spec["schedule"]["enabled"])
        else:
            try:
                clock=time.strptime(self.clock.get(),"%H:%M")
                weekday=self.weekday.get() if self.week.get() else None
                if weekday is not None and not 1<=weekday<=7:
                    raise ValueError
            except (ValueError,tk.TclError):
                self.error="UTC 00:00–23:59 · "+SCAN[self.app.lang]["monday"]+" (1–7)"
                self.render()
                return
            spec=dict(schedule_id=DESKTOP_ID,enabled=True,weekday=weekday,
                      hour=clock.tm_hour,minute=clock.tm_min,missed_run="DelayedRun" if self.delay.get() else "Skip",**self.scope())
        self.issue("UpsertSchedule",schedule=spec)

    def poll(self):
        while not self.messages.empty():
            method,event,spec,err=self.messages.get()
            if method:
                self.pending=False
            else:
                self.reading=False
            if err:
                self.error=err
                self.schedule_known=False
            else:
                if self.error in ("IPC_UNAVAILABLE","IPC_TIMEOUT"):
                    self.error=""
                self.report,self.spec,self.schedule_known,self.report_checked=event,spec,True,True
            self.render()
        if self.app.book.select()==str(self.frame) and not self.reading and not self.pending:
            self.issue()
        self.app.root.after(900,self.poll)

    def render(self):
        t,m,r=SCAN[self.app.lang],self.mode.get(),self.report
        self.app.book.tab(self.frame,text=t["title"])
        for w,key in self.labels:
            w.configure(text=t[key])
        if self.spec and not self.spec["schedule"]["enabled"]:
            from scan_strings import ENABLE
            self.disable.configure(text=ENABLE[self.app.lang])
        self.review.configure(text=self.app.t["inbox"])
        self.week_button.configure(text=t["week"])
        self.policy_button.configure(text=t["delay"])
        if self.app.lang!=self.arranged_lang:
            self.arranged_lang=self.app.lang
            self.frame.after_idle(self.arrange)
        ready=m in ("quick","full") or bool(self.targets[m])
        active=r and r["state"]=="Running"
        for w,ok in ((self.pick,m in ("file","folder")), (self.start,ready and not active and not self.pending),
                     (self.stop,active and not self.pending), (self.save,ready and not self.pending and self.schedule_known),
                     (self.disable,self.spec and not self.pending and self.schedule_known),
                     (self.review,r and r["findings_count"])):
            w.state(["!disabled"] if ok else ["disabled"])
        self.location.configure(text=literal(self.targets[m]) or (t[m] if m in ("quick","full") else "—"))
        schedule=t["off"] if self.schedule_known else "—"
        states={"Running":"running","Complete":"done","Failed":"failed","Cancelled":"cancelled"}
        if self.spec:
            s=self.spec["schedule"]
            mode={"Quick":"quick","Full":"full","CustomPaths":"folder"}[s["scope"]]
            target=literal(" · ".join(s["target_paths"])) or t[mode]
            schedule=(f"{t['week']} {s['weekday']}" if s['weekday'] else t['day'])+f" · {s['hour']:02}:{s['minute']:02} UTC · {target} · "+t["delay" if s["missed_run"]=="DelayedRun" else "skip"]
            if not s["enabled"]:
                schedule=t["disable"]+" · "+schedule
            if self.spec["last_run"] is not None:
                summary=self.spec["last_summary"]
                schedule+="\n"+t["last"]+": "+time.strftime("%Y-%m-%d %H:%M UTC",time.gmtime(self.spec["last_run"]))
                if summary:
                    schedule+=f" · {t[states[summary['state']]]} · {t['flagged']}: {summary['findings_count']}"
        self.schedule_label.configure(text=schedule)
        msg=t["no_result"] if self.report_checked else "—"
        if r:
            state="partial" if r["state"]=="Complete" and r["skipped_count"] else states[r["state"]]
            msg=t[state]+"   ·   "+"   ·   ".join(f"{t[k]}: {r[n]}" for k,n in (("scanned","scanned_count"),("flagged","findings_count"),("skipped","skipped_count")))
        p = self.app.theme
        self.status.configure(text=msg+(" · "+self.error if self.error else ""),foreground=p["warn"] if self.error else p["ink"])
        details=literal(r["current_path_hint"]) if r else ""
        if details!=self.last_text:
            self.details.configure(state="normal")
            self.details.delete("1.0","end")
            self.details.insert("1.0",details)
            self.details.configure(state="disabled")
            self.last_text=details
