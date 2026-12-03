"""Stdlib-only vector chart widgets for Svalinn Console (Dark/Light aware)."""
from datetime import datetime, timezone
import tkinter as tk
from tkinter import ttk


def _hhmm(seconds):
    try:
        return datetime.fromtimestamp(seconds, timezone.utc).astimezone().strftime("%H:%M")
    except (ValueError, OSError, OverflowError):
        return "--:--"


def severity_slices(rows):
    """Aggregate alerts into up to 4 readable severity tiers for part-to-whole display."""
    if not rows:
        return []
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for r in rows:
        sev = r.severity
        if sev in ("Critical", "High", "Medium"):
            counts[sev] += 1
        else:
            counts["Low"] += 1
    return [(k, v) for k, v in counts.items() if v > 0]


def build_buckets(rows, count=12):
    """Group alert timestamps into chronological buckets: list of (start_ts, total, high)."""
    if not rows:
        return []
    ts_list = [r.timestamp for r in rows]
    lo, hi = min(ts_list), max(ts_list)
    span = max(hi - lo, count * 60)
    origin = hi - span
    step = span / count
    buckets = [[origin + int(i * step), 0, 0] for i in range(count)]
    for r in rows:
        idx = int((r.timestamp - origin) / step)
        idx = max(0, min(count - 1, idx))
        buckets[idx][1] += 1
        if r.severity in ("High", "Critical"):
            buckets[idx][2] += 1
    return [tuple(b) for b in buckets]


class SeverityDonut(ttk.Frame):
    """Compact donut chart with direct numeric + percentage legend."""

    def __init__(self, parent, app):
        super().__init__(parent, padding=(14, 7), style="CardInner.TFrame")
        self.app = app
        self._rows = None
        self._labels = {}
        self.head = ttk.Label(self, style="Card.TLabel", font=app.heading_font)
        self.head.pack(anchor="w", pady=(0, 3))
        self.canvas = tk.Canvas(self, height=78, highlightthickness=0, bd=0,
                                background=app.theme["paper"])
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Configure>", lambda _: self._draw())

    def update_data(self, title, rows, level_labels):
        self.head.configure(text=title)
        self._rows = rows
        self._labels = level_labels
        self._draw()

    def _draw(self):
        c = self.canvas
        p = self.app.theme
        small = getattr(self.app, "small_font", self.app.body_font)
        c.configure(background=p["paper"])
        c.delete("all")
        w = c.winfo_width() if c.winfo_width() > 1 else 200
        h = c.winfo_height() if c.winfo_height() > 1 else 78
        size = min(64, h - 6)
        x0, y0 = 4, (h - size) // 2
        x1, y1 = x0 + size, y0 + size
        cx, cy = (x0 + x1) / 2, (y0 + y1) / 2
        hole = size * 0.34

        slices = severity_slices(self._rows)
        total = 0 if self._rows is None else len(self._rows)
        colors = {
            "Critical": p["chart_crit"],
            "High": p["chart_high"],
            "Medium": p["chart_med"],
            "Low": p["chart_low"],
        }

        if not slices:
            c.create_oval(x0, y0, x1, y1, fill=p["chart_track"], outline="")
            c.create_oval(cx - hole, cy - hole, cx + hole, cy + hole, fill=p["paper"], outline="")
            center = "—" if self._rows is None else "0"
            c.create_text(cx, cy, text=center, fill=p["muted"], font=self.app.sub_font)
            lx = x1 + 16
            c.create_text(lx, cy, text="—", anchor="w", fill=p["muted"], font=small)
            return

        if len(slices) == 1:
            key, _ = slices[0]
            c.create_oval(x0, y0, x1, y1, fill=colors[key], outline="")
        else:
            start = 90.0
            for key, val in slices:
                extent = -(val / total) * 360.0
                c.create_arc(x0, y0, x1, y1, start=start, extent=extent,
                             fill=colors[key], outline=p["paper"], width=2)
                start += extent
        c.create_oval(cx - hole, cy - hole, cx + hole, cy + hole, fill=p["paper"], outline="")
        c.create_text(cx, cy, text=str(total), fill=p["ink"], font=self.app.sub_font)

        # Direct labeled legend aligned cleanly without wide gaps.
        lx = x1 + 16
        right_x = min(w - 4, lx + 148)
        row_h = min(20, max(16, (h - 6) // max(1, len(slices))))
        top_y = (h - row_h * len(slices)) // 2 + row_h // 2
        for i, (key, val) in enumerate(slices):
            ry = top_y + i * row_h
            c.create_oval(lx, ry - 3.5, lx + 7, ry + 3.5, fill=colors[key], outline="")
            label = self._labels.get(key, key)
            c.create_text(lx + 12, ry, text=label, anchor="w", fill=p["ink"], font=small)
            pct = round(val * 100 / total)
            c.create_text(right_x, ry, text=f"{val} · {pct}%", anchor="e",
                          fill=p["muted"], font=small)


class CategoryBars(ttk.Frame):
    """Interactive horizontal bar breakdown; clicking a bar filters the alert table."""

    ORDER = ("IocHit", "YaraMatch", "Behavior", "Vulnerability")

    def __init__(self, parent, app, on_select):
        super().__init__(parent, padding=(14, 7), style="CardInner.TFrame")
        self.app = app
        self._on_select = on_select
        self._rows = None
        self._active = ""
        self._hover_key = None
        self._labels = {}
        self._hitboxes = []
        top = ttk.Frame(self, style="CardInner.TFrame")
        top.pack(fill="x", pady=(0, 3))
        self.head = ttk.Label(top, style="Card.TLabel", font=app.heading_font)
        self.head.pack(side="left", anchor="w")
        self.badge = ttk.Label(top, style="Card.TLabel")
        self.badge.pack(side="right", anchor="e")
        self.canvas = tk.Canvas(self, height=78, highlightthickness=0, bd=0,
                                background=app.theme["paper"], cursor="hand2")
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Configure>", lambda _: self._draw())
        self.canvas.bind("<Button-1>", self._click)
        self.canvas.bind("<Motion>", self._on_motion)
        self.canvas.bind("<Leave>", self._on_leave)

    def update_data(self, title, rows, active_category, labels):
        self.head.configure(text=title)
        self._rows = rows
        self._active = active_category
        self._labels = labels
        self.badge.configure(text=labels.get(active_category, "") if active_category else "",
                             foreground=self.app.theme["accent"] if active_category else self.app.theme["muted"])
        self._draw()

    def _click(self, event):
        for y0, y1, key in self._hitboxes:
            if y0 <= event.y <= y1:
                self._on_select("" if self._active == key else key)
                return

    def _on_motion(self, event):
        found = None
        for y0, y1, key in self._hitboxes:
            if y0 <= event.y <= y1:
                found = key
                break
        if found != self._hover_key:
            self._hover_key = found
            self._draw()

    def _on_leave(self, _):
        if self._hover_key is not None:
            self._hover_key = None
            self._draw()

    def _draw(self):
        c = self.canvas
        p = self.app.theme
        small = getattr(self.app, "small_font", self.app.body_font)
        c.configure(background=p["paper"])
        c.delete("all")
        self._hitboxes = []
        w = c.winfo_width() if c.winfo_width() > 1 else 200
        h = c.winfo_height() if c.winfo_height() > 1 else 78

        counts = {k: 0 for k in self.ORDER}
        for r in self._rows or ():
            if r.category in counts:
                counts[r.category] += 1
        peak = max(counts.values(), default=0)

        colors = {
            "IocHit": p["chart_high"],
            "YaraMatch": p["chart_low"],
            "Behavior": p["chart_med"],
            "Vulnerability": p["chart_vuln"],
        }
        row_h = h / len(self.ORDER)
        label_w = min(84, max(58, int(w * 0.34)))
        num_w = 24
        bar_x0 = label_w + 4
        bar_x1 = max(bar_x0 + 24, w - num_w - 6)
        bar_span = bar_x1 - bar_x0

        for i, key in enumerate(self.ORDER):
            y0 = i * row_h
            y1 = y0 + row_h
            cy = (y0 + y1) / 2
            self._hitboxes.append((y0, y1, key))
            val = counts[key]
            dimmed = bool(self._active) and self._active != key
            if self._active == key:
                c.create_rectangle(0, y0 + 1, w, y1 - 1, fill=p["accent_soft"], outline="")
            elif self._hover_key == key:
                c.create_rectangle(0, y0 + 1, w, y1 - 1, fill=p["surface_alt"], outline="")
            label = self._labels.get(key, key)
            if len(label) > 10:
                label = label[:9] + "…"
            c.create_text(2, cy, text=label, anchor="w",
                          fill=p["muted"] if dimmed or val == 0 else p["ink"], font=small)
            bh = 6
            c.create_rectangle(bar_x0, cy - bh / 2, bar_x1, cy + bh / 2,
                               fill=p["chart_track"], outline="")
            if peak > 0 and val > 0:
                fill_w = max(4, bar_span * (val / peak))
                bar_color = p["line_strong"] if dimmed else colors[key]
                c.create_rectangle(bar_x0, cy - bh / 2, bar_x0 + fill_w, cy + bh / 2,
                                   fill=bar_color, outline="")
            val_txt = "—" if self._rows is None else str(val)
            c.create_text(w - 2, cy, text=val_txt, anchor="e",
                          fill=p["ink"] if val > 0 and not dimmed else p["muted"], font=small)


class ActivityChart(ttk.Frame):
    """Chronological alert-activity stacked bar sparkline with hover readout."""

    def __init__(self, parent, app):
        super().__init__(parent, padding=(14, 7), style="CardInner.TFrame")
        self.app = app
        self._rows = None
        self._buckets = []
        self._bars = []
        self._hover_idx = None
        top = ttk.Frame(self, style="CardInner.TFrame")
        top.pack(fill="x", pady=(0, 3))
        self.head = ttk.Label(top, style="Card.TLabel", font=app.heading_font)
        self.head.pack(side="left", anchor="w")
        self.readout = ttk.Label(top, style="Card.TLabel", font=getattr(app, "small_font", app.body_font))
        self.readout.pack(side="right", anchor="e")
        self.canvas = tk.Canvas(self, height=78, highlightthickness=0, bd=0,
                                background=app.theme["paper"])
        self.canvas.pack(fill="both", expand=True)
        self.canvas.bind("<Configure>", lambda _: self._draw())
        self.canvas.bind("<Motion>", self._on_motion)
        self.canvas.bind("<Leave>", self._on_leave)

    def update_data(self, title, rows):
        self.head.configure(text=title)
        self._rows = rows
        self._buckets = build_buckets(rows, count=12)
        self._hover_idx = None
        self._update_readout()
        self._draw()

    def _update_readout(self):
        if not self._buckets:
            self.readout.configure(text="—" if self._rows is None else "0")
            return
        if self._hover_idx is not None and 0 <= self._hover_idx < len(self._buckets):
            ts, total, high = self._buckets[self._hover_idx]
            suffix = f" ({high}!)" if high else ""
            self.readout.configure(text=f"{_hhmm(ts)} · {total}{suffix}", foreground=self.app.theme["ink"])
        else:
            peak = max(b[1] for b in self._buckets)
            self.readout.configure(text=f"max {peak}", foreground=self.app.theme["muted"])

    def _on_motion(self, event):
        found = None
        for idx, (x0, x1) in enumerate(self._bars):
            if x0 <= event.x <= x1:
                found = idx
                break
        if found != self._hover_idx:
            self._hover_idx = found
            self._update_readout()
            self._draw()

    def _on_leave(self, _):
        if self._hover_idx is not None:
            self._hover_idx = None
            self._update_readout()
            self._draw()

    def _draw(self):
        c = self.canvas
        p = self.app.theme
        small = getattr(self.app, "small_font", self.app.body_font)
        c.configure(background=p["paper"])
        c.delete("all")
        self._bars = []
        w = c.winfo_width() if c.winfo_width() > 1 else 200
        h = c.winfo_height() if c.winfo_height() > 1 else 78
        top_pad = 5
        axis_y = h - 16
        plot_h = max(24, axis_y - top_pad)

        # Subtle horizontal mid-line + crisp baseline.
        mid_y = top_pad + plot_h / 2
        c.create_line(2, mid_y, w - 2, mid_y, fill=p["line"], dash=(2, 3))
        c.create_line(2, axis_y, w - 2, axis_y, fill=p["line_strong"])

        if not self._buckets:
            c.create_text(w / 2, top_pad + plot_h / 2, text="—" if self._rows is None else "0",
                          fill=p["muted"], font=small)
            return

        peak = max(1, max(b[1] for b in self._buckets))
        n = len(self._buckets)
        slot = (w - 8) / n
        gap = max(3, min(6, slot * 0.32))

        for i, (ts, total, high) in enumerate(self._buckets):
            x0 = 4 + i * slot + gap / 2
            x1 = 4 + (i + 1) * slot - gap / 2
            self._bars.append((4 + i * slot, 4 + (i + 1) * slot))
            if self._hover_idx == i:
                c.create_rectangle(x0 - 1, top_pad, x1 + 1, axis_y, fill=p["accent_soft"], outline="")
            if total == 0:
                c.create_rectangle(x0, axis_y - 2, x1, axis_y, fill=p["chart_track"], outline="")
                continue
            bar_h = max(4, (total / peak) * (plot_h - 4))
            normal = total - high
            if normal > 0:
                norm_h = bar_h * (normal / total)
                c.create_rectangle(x0, axis_y - norm_h, x1, axis_y, fill=p["chart_low"], outline="")
                if high > 0:
                    c.create_rectangle(x0, axis_y - bar_h, x1, axis_y - norm_h - 1,
                                       fill=p["chart_high"], outline="")
            else:
                c.create_rectangle(x0, axis_y - bar_h, x1, axis_y, fill=p["chart_high"], outline="")

        c.create_text(4, h - 7, text=_hhmm(self._buckets[0][0]), anchor="w",
                      fill=p["muted"], font=small)
        c.create_text(w / 2, h - 7, text=_hhmm(self._buckets[n // 2][0]), anchor="center",
                      fill=p["muted"], font=small)
        c.create_text(w - 4, h - 7, text=_hhmm(self._buckets[-1][0]), anchor="e",
                      fill=p["muted"], font=small)
