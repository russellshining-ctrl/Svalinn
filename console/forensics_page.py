"""Forensics workspace: UI uses only bounded local IPC, never host firewall APIs."""
import queue
import threading
import tkinter as tk
from datetime import datetime
from tkinter import messagebox, ttk

from console_theme import LIGHT

TEXT = {
    "en": ("Forensics", "Network isolation", "Refresh incidents", "Mark false positive", "Request isolation", "Request restore", "Test backup restore", "Incident · risk · events", "Timeline (local time)", "A five-minute isolation will disconnect remote sessions. This computer's local console stays usable. Apply now?", "Restore networking by removing only Svalinn's isolation rules?", "No matching incidents", "Feedback saved", "Waiting for daemon", "Backup drill"),
    "zh-Hant": ("鑑識", "網路隔離", "重新整理事件", "標記為誤報", "申請隔離", "申請恢復連線", "測試備份還原", "事件 · 風險 · 筆數", "時間軸（本地時間）", "隔離五分鐘會中斷遠端連線，本機控制台仍可使用。現在執行嗎？", "要移除 Svalinn 的隔離規則，讓主機恢復原有的網路連線嗎？", "尚無符合條件的事件", "已儲存誤報回饋", "等待服務回應", "備份還原自檢"),
    "zh-Hans": ("取证", "网络隔离", "刷新事件", "标记为误报", "申请隔离", "申请恢复连接", "测试备份还原", "事件 · 风险 · 条数", "时间线（本地时间）", "隔离五分钟会中断远程连接，本机控制台仍可使用。现在执行吗？", "要移除 Svalinn 的隔离规则，让主机恢复原有的网络连接吗？", "暂无符合条件的事件", "已保存误报反馈", "等待服务响应", "备份还原自檢"),
}
from forensics_strings import EXTRA
from strings import CAT, ERROR
TEXT.update({k:tuple(v.split('|')) for k,v in EXTRA.items()})
STATE = {
    "zh-Hant": dict(Ready="可申請", Unavailable="未啟用", Unverified="未確認", Isolated="已隔離", Applying="套用中", RecoveryRequired="需要檢查恢復狀態", Running="執行中", Complete="完成", Failed="失敗", NotRun="尚未執行"),
    "zh-Hans": dict(Ready="可申请", Unavailable="未启用", Unverified="未确认", Isolated="已隔离", Applying="应用中", RecoveryRequired="需要检查恢复状态", Running="运行中", Complete="完成", Failed="失败", NotRun="尚未运行"),
}

class ForensicsPage:
    def __init__(self, inbox):
        self.a = inbox
        self.q = queue.Queue()
        self.running = set()
        self.state = "Unverified"
        self.until = 0
        self._note_is_error = False
        p = self._p
        self.frame = ttk.Frame(inbox.book, padding=(18, 12))
        inbox.book.add(self.frame)
        self.banner = ttk.Label(inbox.root, padding=(18, 4), style="Banner.TLabel")
        self.banner.pack(before=inbox.book, fill="x")
        self._banner_line = tk.Frame(inbox.root, height=1, background=p["line"], bd=0, highlightthickness=0)
        self._banner_line.pack(before=inbox.book, fill="x")
        self.controls = []
        bar = ttk.Frame(self.frame)
        bar.pack(fill="x", pady=(0, 10))
        styles = {4: "Decision.TButton", 5: "Accent.TButton"}
        for i, action in [(2,self.refresh),(3,self.feedback),(4,lambda:self.propose(True)),(5,lambda:self.propose(False)),(6,self.drill)]:
            b = ttk.Button(bar, command=action, style=styles.get(i, "TButton"))
            idx = len(self.controls)
            b.grid(row=idx//3, column=idx%3, sticky="ew", padx=(0, 8), pady=(0, 6))
            self.controls.append((i, b))
        inc_card = ttk.Frame(self.frame, padding=(14, 10), style="Card.TFrame")
        inc_card.pack(fill="x", pady=(0, 10))
        self.heading = ttk.Label(inc_card, style="Section.TLabel")
        self.heading.pack(anchor="w", pady=(0, 6))
        inc_wrap = ttk.Frame(inc_card, style="CardInner.TFrame")
        inc_wrap.pack(fill="x")
        self.items = ttk.Treeview(inc_wrap, show="tree", selectmode="browse", height=4)
        inc_sb = ttk.Scrollbar(inc_wrap, command=self.items.yview)
        self.items.configure(yscrollcommand=inc_sb.set)
        inc_sb.pack(side="right", fill="y")
        self.items.pack(side="left", fill="x", expand=True)
        self.items.bind("<<TreeviewSelect>>", self.select)

        tl_card = ttk.Frame(self.frame, padding=(14, 10), style="Card.TFrame")
        tl_card.pack(fill="both", expand=True)
        self.title = ttk.Label(tl_card, style="Section.TLabel")
        self.title.pack(anchor="w", pady=(0, 6))
        tl_wrap = ttk.Frame(tl_card, style="CardInner.TFrame")
        tl_wrap.pack(fill="both", expand=True)
        self.lines = tk.Text(tl_wrap, wrap="word", height=6, state="disabled", font="TkFixedFont",
                             background=p["surface_alt"], foreground=p["ink"],
                             selectbackground=p["accent_bg"], selectforeground="#ffffff",
                             relief="flat", bd=0, highlightthickness=1, highlightbackground=p["line"],
                             padx=10, pady=8, spacing3=2)
        self.lines.tag_configure("summary", font=getattr(inbox, "heading_font", inbox.body_font), foreground=p["ink"], spacing3=6)
        tl_sb = ttk.Scrollbar(tl_wrap, command=self.lines.yview)
        self.lines.configure(yscrollcommand=tl_sb.set)
        tl_sb.pack(side="right", fill="y")
        self.lines.pack(side="left", fill="both", expand=True)
        self.note = ttk.Label(self.frame, style="Muted.TLabel")
        self.note.pack(anchor="w", pady=(8, 0))
        self.render()
        inbox.root.after(120, self.poll)
        inbox.root.after(300, self.tick)

    @property
    def _p(self):
        return getattr(self.a, "theme", LIGHT)

    @property
    def t(self):
        return TEXT.get(self.a.lang, TEXT["en"])

    def localized(self, state):
        return STATE.get(self.a.lang, {}).get(state,state)

    def apply_theme(self):
        p = self._p
        self._banner_line.configure(background=p["line"])
        self.lines.configure(background=p["surface_alt"], foreground=p["ink"],
                             selectbackground=p["accent_bg"], selectforeground="#ffffff",
                             highlightbackground=p["line"])
        self.lines.tag_configure("summary", foreground=p["ink"])
        self.note.configure(foreground=p["warn"] if self._note_is_error else p["muted"])
        self.render()

    def render(self):
        self.a.book.tab(self.frame, text=self.t[0])
        warn_state = self.state in ("Isolated", "Applying", "RecoveryRequired")
        dot = "● " if warn_state else "○ "
        self.banner.configure(
            style="BannerWarn.TLabel" if warn_state else "Banner.TLabel",
            text=f"{dot}{self.t[1]}: {self.localized(self.state)}" + (f" · {datetime.fromtimestamp(self.until):%H:%M:%S}" if self.until else ""),
        )
        for i,b in self.controls:
            b.configure(text=self.t[i])
            if i in (4,5):
                b.state(["!disabled"] if (self.state=="Ready" if i==4 else self.state in ("Isolated","RecoveryRequired")) else ["disabled"])
        self.heading.configure(text=self.t[7])
        self.title.configure(text=self.t[8])

    def request(self, method, callback, **params):
        if method in self.running:
            return
        self.running.add(method)
        def run():
            try:
                result, err = self.a.agent.forensics(method, **params), None
            except Exception as exc:
                result, err = None, getattr(exc,"code","INTERNAL_ERROR")
            self.q.put((method,callback,result,err))
        threading.Thread(target=run, daemon=True).start()

    def poll(self):
        while not self.q.empty():
            m,cb,val,err = self.q.get()
            self.running.discard(m)
            if err:
                if m=="GetHostIsolation":
                    self.state,self.until="Unverified",0
                    self.render()
                self._note_is_error = True
                self.note.configure(text=f"{CAT[self.a.lang][ERROR.get(err, 'failure')]}  {err}", foreground=self._p["warn"])
            else:
                cb(val)
        self.a.root.after(120, self.poll)

    def tick(self):
        def status(v):
            self.state,self.until=v["state"],v["lease_until"]
            self.render()
        self.request("GetHostIsolation", status)
        if self.a.book.select()==str(self.frame):
            self.request("GetRestoreDrill", self.show_drill)
        self.a.root.after(5000, self.tick)

    def refresh(self):
        def done(v):
            selected=self.items.selection()
            self.items.delete(*self.items.get_children())
            for r in v["items"]:
                key=r["incident_id"]
                self.items.insert("", "end", iid=key, text=f"{datetime.fromtimestamp(r['last']):%m-%d %H:%M:%S}   {r['risk']}   ×{r['count']}   ·   {key}")
            rows=self.items.get_children()
            if rows:
                self.items.selection_set(selected[0] if selected and selected[0] in rows else rows[0])
            else:
                self.write(self.t[11])
        self.request("ListIncidents",done,limit=50)

    def write(self, value, summary=None):
        self.lines.configure(state="normal")
        self.lines.delete("1.0","end")
        if summary:
            self.lines.insert("1.0", summary + "\n", "summary")
            if value:
                self.lines.insert("end", value)
        else:
            self.lines.insert("1.0",value)
        self.lines.configure(state="disabled")

    def select(self,_=None):
        ids=self.items.selection()
        if not ids:
            return
        key=ids[0]
        def done(v):
            if self.items.selection()!=(key,):
                self.select()
                return
            r=v["incident"]
            summary=f"{r['risk']}  ·  Dwell: {r['dwell_secs']} s   ·   {len(v['rows'])}/{r['count']}"
            lines=[]
            for row in v["rows"]:
                e=row["observation"]
                lines.append(f"{datetime.fromtimestamp(e['at']):%H:%M:%S}  {e['kind']}   PID {e['pid']} ← {e['ppid']}  {e['image']}  {e.get('context','')}  {e['rule']}  {row['tactic']} {e['technique']}")
            self.write("\n".join(lines), summary=summary)
        self.request("GetAttackChain",done,incident_id=key,before=2**63-1,limit=100)

    def feedback(self):
        ids=self.items.selection()
        if ids:
            def done(_):
                self._note_is_error = False
                self.note.configure(text=self.t[12], foreground=self._p["muted"])
            self.request("SetIncidentFeedback", done, incident_id=ids[0], false_positive=True)

    def propose(self,isolate):
        def inspect(reply):
            key=reply["proposal_id"]
            if messagebox.askyesno(self.t[1], self.t[9 if isolate else 10]+"\n\nID: "+key, default="no", parent=self.a.root):
                def done(_):
                    self._note_is_error = False
                    self.note.configure(text=self.t[13], foreground=self._p["muted"])
                self.request("ConfirmHostAction", done, proposal_id=key)
            else:
                # A dismissal is a rejection, not an authorization to retry.
                self.request("RejectProposal",lambda _:None,proposal_id=key,reason="Cancelled in local console")
        self.request("IsolateHostNetwork" if isolate else "RestoreHostNetwork", inspect, **({"auto_rollback_secs":300} if isolate else {}))

    def show_drill(self,v):
        if v["state"]!="NotRun":
            self._note_is_error = v["state"] == "Failed"
            self.note.configure(text=f"{self.t[14]}: {self.localized(v['state'])}  ·  {v['checked']-v['failed']}/{v['checked']}", foreground=self._p["warn"] if self._note_is_error else self._p["muted"])

    def drill(self):
        self.request("RunRestoreIntegrityDrill",self.show_drill)
