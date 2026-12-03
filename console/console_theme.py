"""Native ttk styles with automatic OS Dark/Light theme support. Stdlib only."""
import os
import subprocess
import sys
import tkinter as tk
from tkinter import ttk

LIGHT = {
    "mode": "light",
    "mast": "#0f172a",
    "mast_text": "#ffffff",
    "mast_sub": "#94a3b8",
    "mast_badge": "#1e293b",
    "ink": "#0f172a",
    "muted": "#475569",
    "canvas": "#f6f8fb",
    "paper": "#ffffff",
    "surface_alt": "#f8fafc",
    "input_bg": "#ffffff",
    "line": "#e2e8f0",
    "line_strong": "#cbd5e1",
    "accent": "#0f766e",
    "accent_hover": "#0d5c63",
    "accent_bg": "#0f766e",
    "accent_bg_hover": "#115e59",
    "accent_soft": "#e6f4f1",
    "mint": "#5eead4",
    "warn": "#b45309",
    "warn_bg": "#fff7ed",
    "decision": "#b93815",
    "decision_hover": "#9a2c10",
    "banner_bg": "#eef2f7",
    "tab_bg": "#eef2f6",
    "btn_bg": "#ffffff",
    "btn_hover": "#f1f5f9",
    "btn_pressed": "#e2e8f0",
    "btn_disabled_bg": "#f1f5f9",
    "btn_disabled_fg": "#94a3b8",
    "heading_bg": "#f1f5f9",
    "heading_active": "#e2e8f0",
    "scroll_bg": "#cbd5e1",
    "scroll_active": "#94a3b8",
    "scroll_trough": "#f1f5f9",
    "focus": "#2563eb",
    "shield_fill": "#16243a",
    "card_neutral": "#0f172a",
    "chart_crit": "#dc2626",
    "chart_high": "#d97706",
    "chart_med": "#0284c7",
    "chart_low": "#0f766e",
    "chart_vuln": "#7c3aed",
    "chart_track": "#e9eff5",
}

DARK = {
    "mode": "dark",
    "mast": "#090d14",
    "mast_text": "#f8fafc",
    "mast_sub": "#8fa3ba",
    "mast_badge": "#151e2c",
    "ink": "#edf2f7",
    "muted": "#94a3b8",
    "canvas": "#0d121a",
    "paper": "#141b26",
    "surface_alt": "#101620",
    "input_bg": "#0f151f",
    "line": "#232f40",
    "line_strong": "#324258",
    "accent": "#2dd4bf",
    "accent_hover": "#5eead4",
    "accent_bg": "#0f766e",
    "accent_bg_hover": "#0d9488",
    "accent_soft": "#1a2836",
    "mint": "#5eead4",
    "warn": "#fb923c",
    "warn_bg": "#261914",
    "decision": "#b93815",
    "decision_hover": "#9a2c10",
    "banner_bg": "#111823",
    "tab_bg": "#121924",
    "btn_bg": "#1b2432",
    "btn_hover": "#243042",
    "btn_pressed": "#0f1722",
    "btn_disabled_bg": "#131a24",
    "btn_disabled_fg": "#55657a",
    "heading_bg": "#18212f",
    "heading_active": "#222e40",
    "scroll_bg": "#2a384c",
    "scroll_active": "#3d506b",
    "scroll_trough": "#0f151f",
    "focus": "#38bdf8",
    "shield_fill": "#132236",
    "card_neutral": "#38bdf8",
    "chart_crit": "#f87171",
    "chart_high": "#fb923c",
    "chart_med": "#38bdf8",
    "chart_low": "#2dd4bf",
    "chart_vuln": "#a78bfa",
    "chart_track": "#1b2535",
}

# Backwards-compatible default exports.
NAVY = LIGHT["mast"]
INK = LIGHT["ink"]
MUTED = LIGHT["muted"]
CANVAS = LIGHT["canvas"]
PAPER = LIGHT["paper"]
SURFACE_ALT = LIGHT["surface_alt"]
LINE = LIGHT["line"]
ACCENT = LIGHT["accent"]
MINT = LIGHT["mint"]
WARN = LIGHT["warn"]
WARN_BG = LIGHT["warn_bg"]
FOCUS = LIGHT["focus"]


def detect_system_theme():
    """Return 'dark' or 'light' based on SVALINN_CONSOLE_THEME or OS preference."""
    override = os.environ.get("SVALINN_CONSOLE_THEME", "").strip().lower()
    if override in ("dark", "light"):
        return override
    if sys.platform == "win32":
        try:
            import winreg
            key_path = r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize"
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                value, _ = winreg.QueryValueEx(key, "AppsUseLightTheme")
                return "light" if value else "dark"
        except OSError:
            return "light"
    if sys.platform == "darwin":
        try:
            r = subprocess.run(["defaults", "read", "-g", "AppleInterfaceStyle"],
                               capture_output=True, text=True, timeout=1)
            return "dark" if r.returncode == 0 and "dark" in r.stdout.lower() else "light"
        except (OSError, subprocess.SubprocessError):
            return "light"
    gtk = os.environ.get("GTK_THEME", "").lower()
    if ":dark" in gtk or gtk.endswith("-dark"):
        return "dark"
    try:
        r = subprocess.run(["gsettings", "get", "org.gnome.desktop.interface", "color-scheme"],
                           capture_output=True, text=True, timeout=1)
        if r.returncode == 0 and "dark" in r.stdout.lower():
            return "dark"
    except (OSError, subprocess.SubprocessError):
        pass
    return "light"


def palette(mode=None):
    return DARK if (mode or detect_system_theme()) == "dark" else LIGHT


def apply_window_chrome(window, dark):
    """Match the native Windows 10/11 titlebar to Dark/Light mode when available."""
    if sys.platform != "win32":
        return
    try:
        import ctypes
        window.update_idletasks()
        hwnd = ctypes.windll.user32.GetParent(window.winfo_id()) or window.winfo_id()
        value = ctypes.c_int(1 if dark else 0)
        for attr in (20, 19):
            res = ctypes.windll.dwmapi.DwmSetWindowAttribute(
                hwnd, attr, ctypes.byref(value), ctypes.sizeof(value)
            )
            if res == 0:
                break
    except Exception:
        pass


def install(st, app, mode=None):
    p = palette(mode)
    app.theme_mode = p["mode"]
    app.theme = p
    root = app.root
    root.configure(background=p["canvas"])
    # Ensure Combobox dropdown listboxes match Dark/Light mode cleanly.
    root.option_add("*TCombobox*Listbox.background", p["paper"])
    root.option_add("*TCombobox*Listbox.foreground", p["ink"])
    root.option_add("*TCombobox*Listbox.selectBackground", p["accent_bg"])
    root.option_add("*TCombobox*Listbox.selectForeground", "#ffffff")

    st.configure(".", font=app.body_font, background=p["canvas"], foreground=p["ink"],
                 bordercolor=p["line"], lightcolor=p["paper"], darkcolor=p["line"],
                 troughcolor=p["scroll_trough"], selectbackground=p["accent_bg"],
                 selectforeground="#ffffff", focuscolor=p["focus"])
    st.configure("TFrame", background=p["canvas"])
    st.configure("TLabel", background=p["canvas"], foreground=p["ink"])
    st.configure("Title.TLabel", font=app.title_font, foreground=p["ink"], background=p["canvas"])
    st.configure("Sub.TLabel", font=app.sub_font, foreground=p["ink"], background=p["canvas"])
    st.configure("Muted.TLabel", foreground=p["muted"], background=p["canvas"])

    st.configure("Mast.TFrame", background=p["mast"])
    st.configure("Brand.TLabel", background=p["mast"], foreground=p["mast_text"], font=app.sub_font)
    st.configure("Mast.TLabel", background=p["mast"], foreground=p["mast_sub"])

    st.configure("Banner.TLabel", background=p["banner_bg"], foreground=p["muted"])
    st.configure("BannerWarn.TLabel", background=p["warn_bg"], foreground=p["warn"], font=app.heading_font)

    st.configure("Card.TFrame", background=p["paper"], borderwidth=1, relief="solid",
                 bordercolor=p["line"], lightcolor=p["line"], darkcolor=p["line"])
    st.configure("CardInner.TFrame", background=p["paper"], borderwidth=0, relief="flat")
    st.configure("Card.TLabel", background=p["paper"], foreground=p["muted"])
    st.configure("CardInk.TLabel", background=p["paper"], foreground=p["ink"])
    st.configure("Section.TLabel", background=p["paper"], foreground=p["ink"], font=app.sub_font)
    for name, color in (("Number", p["ink"]), ("Warn", p["warn"]), ("Pending", p["accent"])):
        st.configure(name + ".TLabel", background=p["paper"], foreground=color, font=app.title_font)

    # Modern borderless notebook rail aligned with the 18px content grid.
    st.configure("TNotebook", background=p["canvas"], borderwidth=0,
                 bordercolor=p["canvas"], lightcolor=p["canvas"], darkcolor=p["canvas"],
                 tabmargins=(18, 6, 18, 0))
    st.configure("TNotebook.Tab", padding=(16, 6), font=app.heading_font, borderwidth=0,
                 background=p["tab_bg"], foreground=p["muted"],
                 bordercolor=p["canvas"], lightcolor=p["tab_bg"], darkcolor=p["tab_bg"])
    st.map("TNotebook.Tab",
           background=[("selected", p["accent_bg"]), ("active", p["accent_soft"])],
           foreground=[("selected", "#ffffff"), ("active", p["ink"])],
           padding=[("selected", (16, 7, 16, 7))],
           focuscolor=[("selected", "#ffffff")])

    st.configure("TButton", padding=(13, 6), background=p["btn_bg"], foreground=p["ink"],
                 borderwidth=1, bordercolor=p["line_strong"], lightcolor=p["btn_bg"],
                 darkcolor=p["btn_bg"], relief="solid")
    st.map("TButton",
           background=[("disabled", p["btn_disabled_bg"]), ("pressed", p["btn_pressed"]), ("active", p["btn_hover"])],
           foreground=[("disabled", p["btn_disabled_fg"])],
           bordercolor=[("focus", p["focus"]), ("active", p["accent"]), ("disabled", p["line"])])
    for name, normal, hover in (("Accent", p["accent_bg"], p["accent_bg_hover"]),
                                ("Decision", p["decision"], p["decision_hover"])):
        button = name + ".TButton"
        st.configure(button, background=normal, foreground="#ffffff",
                     bordercolor=normal, lightcolor=normal, darkcolor=normal, focuscolor="#ffffff")
        st.map(button,
               background=[("disabled", p["btn_disabled_bg"]), ("pressed", p["mast"]), ("active", hover)],
               foreground=[("disabled", p["btn_disabled_fg"])],
               bordercolor=[("focus", p["focus"]), ("disabled", p["line"]), ("active", hover)])

    st.configure("TCombobox", padding=(6, 4), arrowsize=12, arrowcolor=p["muted"],
                 fieldbackground=p["input_bg"], background=p["btn_bg"],
                 foreground=p["ink"], bordercolor=p["line_strong"],
                 lightcolor=p["input_bg"], darkcolor=p["input_bg"])
    st.map("TCombobox",
           fieldbackground=[("readonly", p["input_bg"]), ("disabled", p["btn_disabled_bg"])],
           foreground=[("readonly", p["ink"]), ("disabled", p["btn_disabled_fg"])],
           background=[("active", p["btn_hover"])],
           bordercolor=[("focus", p["focus"]), ("active", p["accent"])])
    st.configure("TEntry", padding=(6, 4), fieldbackground=p["input_bg"], foreground=p["ink"],
                 insertcolor=p["ink"], bordercolor=p["line_strong"],
                 lightcolor=p["input_bg"], darkcolor=p["input_bg"])
    st.map("TEntry", bordercolor=[("focus", p["focus"])])
    st.configure("TSpinbox", padding=(4, 3), fieldbackground=p["input_bg"], foreground=p["ink"],
                 background=p["btn_bg"], arrowcolor=p["muted"], arrowsize=11,
                 bordercolor=p["line_strong"], lightcolor=p["input_bg"], darkcolor=p["input_bg"])
    st.map("TSpinbox", bordercolor=[("focus", p["focus"])])

    st.configure("Scope.TRadiobutton", background=p["paper"], foreground=p["ink"],
                 indicatorbackground=p["input_bg"], indicatorforeground=p["accent"], padding=(2, 4))
    st.map("Scope.TRadiobutton",
           background=[("active", p["paper"])],
           foreground=[("disabled", p["btn_disabled_fg"])],
           indicatorbackground=[("selected", p["accent_bg"]), ("active", p["accent_soft"])],
           indicatorforeground=[("selected", "#ffffff")])
    st.configure("Card.TCheckbutton", background=p["paper"], foreground=p["ink"],
                 indicatorbackground=p["input_bg"], indicatorforeground=p["accent"], padding=(2, 3))
    st.map("Card.TCheckbutton",
           background=[("active", p["paper"])],
           foreground=[("disabled", p["btn_disabled_fg"])],
           indicatorbackground=[("selected", p["accent_bg"]), ("active", p["accent_soft"])],
           indicatorforeground=[("selected", "#ffffff")])

    st.configure("TSeparator", background=p["line"])
    st.configure("TScrollbar", background=p["scroll_bg"], troughcolor=p["scroll_trough"],
                 bordercolor=p["scroll_trough"], lightcolor=p["scroll_bg"],
                 darkcolor=p["scroll_bg"], arrowcolor=p["scroll_trough"],
                 arrowsize=0, gripcount=0, borderwidth=0, relief="flat")
    st.map("TScrollbar", background=[("active", p["scroll_active"]), ("pressed", p["accent"])])

    st.configure("Treeview", rowheight=max(32, app.body_font.metrics("linespace") + 12),
                 background=p["paper"], fieldbackground=p["paper"], foreground=p["ink"],
                 borderwidth=0, bordercolor=p["line"], lightcolor=p["paper"], darkcolor=p["paper"])
    st.configure("Treeview.Heading", background=p["heading_bg"], foreground=p["muted"],
                 relief="flat", padding=(10, 7), font=app.heading_font,
                 borderwidth=0, bordercolor=p["line"])
    st.map("Treeview.Heading", background=[("active", p["heading_active"])])
    st.map("Treeview", background=[("selected", p["accent_bg"])], foreground=[("selected", "#ffffff")])
    apply_window_chrome(root, p["mode"] == "dark")
    return p


def _draw_theme_icon(canvas, p):
    canvas.delete("all")
    canvas.configure(background=p["mast_badge"])
    if p["mode"] == "dark":
        # Crisp vector sun icon to switch to Light mode.
        cx, cy = 14, 12
        canvas.create_oval(cx - 4, cy - 4, cx + 4, cy + 4, outline=p["mint"], width=1.6)
        for dx, dy in ((0, -7), (0, 7), (-7, 0), (7, 0), (-5, -5), (5, -5), (-5, 5), (5, 5)):
            sx, sy = (dx * 0.72), (dy * 0.72)
            canvas.create_line(cx + sx, cy + sy, cx + dx, cy + dy, fill=p["mint"], width=1.5)
    else:
        # Crisp vector crescent moon icon to switch to Dark mode.
        canvas.create_oval(8, 5, 20, 17, fill=p["mint"], outline="")
        canvas.create_oval(12, 4, 22, 15, fill=p["mast_badge"], outline="")


def masthead(root, app, on_toggle_theme=None):
    p = app.theme
    top = ttk.Frame(root, padding=(18, 8), style="Mast.TFrame")
    top.pack(fill="x")
    shield = tk.Canvas(top, width=26, height=28, highlightthickness=0, background=p["mast"])
    shield.pack(side="left", padx=(0, 9))
    shield.create_polygon(13, 2, 23, 6, 22, 16, 18, 22, 13, 25, 8, 22, 4, 16, 3, 6,
                          fill=p["shield_fill"], outline=p["mint"], width=2)
    shield.create_line(8, 13, 12, 17, 19, 10, fill=p["mint"], width=2)
    ttk.Label(top, text="Svalinn", style="Brand.TLabel").pack(side="left")
    ttk.Label(top, text="  /  Console", style="Mast.TLabel").pack(side="left")

    app._mast_shield = shield
    if on_toggle_theme is not None:
        toggle = tk.Canvas(top, width=28, height=24, highlightthickness=1,
                           highlightbackground=p["line"], background=p["mast_badge"], cursor="hand2")
        toggle.pack(side="right", padx=(10, 0))
        _draw_theme_icon(toggle, p)
        toggle.bind("<Button-1>", lambda _: on_toggle_theme())
        toggle.bind("<Return>", lambda _: on_toggle_theme())
        toggle.bind("<space>", lambda _: on_toggle_theme())
        toggle.configure(takefocus=True)
        app.theme_toggle = toggle
    return top


def refresh_masthead(app):
    p = app.theme
    if hasattr(app, "_mast_shield"):
        app._mast_shield.configure(background=p["mast"])
        app._mast_shield.delete("all")
        app._mast_shield.create_polygon(13, 2, 23, 6, 22, 16, 18, 22, 13, 25, 8, 22, 4, 16, 3, 6,
                                        fill=p["shield_fill"], outline=p["mint"], width=2)
        app._mast_shield.create_line(8, 13, 12, 17, 19, 10, fill=p["mint"], width=2)
    if hasattr(app, "theme_toggle"):
        app.theme_toggle.configure(highlightbackground=p["line"])
        _draw_theme_icon(app.theme_toggle, p)
