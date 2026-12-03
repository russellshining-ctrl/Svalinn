"""Native ttk styles with automatic OS Dark/Light theme support. Stdlib only."""
import os
import subprocess
import sys
import tkinter as tk
from tkinter import ttk

LIGHT = {
    "mode": "light",
    "mast": "#ffffff",
    "mast_text": "#0f172a",
    "mast_sub": "#64748b",
    "mast_badge": "#f1f5f9",
    "mast_badge_hover": "#e2e8f0",
    "mast_line": "#e2e8f0",
    "shield_fill": "#e6f4f1",
    "shield_stroke": "#0f766e",
    "theme_icon": "#334155",
    "ink": "#0f172a",
    "muted": "#475569",
    "canvas": "#f5f7fa",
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
    "select_bg": "#dff4f1",
    "select_fg": "#0f172a",
    "mint": "#0f766e",
    "warn": "#b45309",
    "warn_bg": "#fff7ed",
    "warn_row_bg": "#fffbf5",
    "warn_row_fg": "#b45309",
    "decision": "#b93815",
    "decision_hover": "#9a2c10",
    "banner_bg": "#f1f5f9",
    "tab_bg": "#f5f7fa",
    "tab_hover": "#edf2f7",
    "btn_bg": "#ffffff",
    "btn_hover": "#f1f5f9",
    "btn_pressed": "#e2e8f0",
    "btn_disabled_bg": "#f8fafc",
    "btn_disabled_fg": "#94a3b8",
    "heading_bg": "#f8fafc",
    "heading_active": "#eef2f6",
    "scroll_bg": "#cbd5e1",
    "scroll_active": "#94a3b8",
    "scroll_trough": "#ffffff",
    "focus": "#0284c7",
    "card_neutral": "#64748b",
    "chart_crit": "#dc2626",
    "chart_high": "#d97706",
    "chart_med": "#0284c7",
    "chart_low": "#0f766e",
    "chart_vuln": "#64748b",
    "chart_track": "#e9eff5",
}

DARK = {
    "mode": "dark",
    "mast": "#0b1018",
    "mast_text": "#f8fafc",
    "mast_sub": "#7e92aa",
    "mast_badge": "#151e2c",
    "mast_badge_hover": "#1f2c3f",
    "mast_line": "#1c2636",
    "shield_fill": "#10282c",
    "shield_stroke": "#2dd4bf",
    "theme_icon": "#cbd5e1",
    "ink": "#eef2f6",
    "muted": "#8fa3ba",
    "canvas": "#0d121a",
    "paper": "#131a24",
    "surface_alt": "#101620",
    "input_bg": "#0f151f",
    "line": "#202b3b",
    "line_strong": "#304056",
    "accent": "#2dd4bf",
    "accent_hover": "#5eead4",
    "accent_bg": "#0f766e",
    "accent_bg_hover": "#0d9488",
    "accent_soft": "#162632",
    "select_bg": "#14383b",
    "select_fg": "#f8fafc",
    "mint": "#2dd4bf",
    "warn": "#fb923c",
    "warn_bg": "#241914",
    "warn_row_bg": "#1b1716",
    "warn_row_fg": "#fdba74",
    "decision": "#b93815",
    "decision_hover": "#9a2c10",
    "banner_bg": "#101620",
    "tab_bg": "#0d121a",
    "tab_hover": "#151e2b",
    "btn_bg": "#192230",
    "btn_hover": "#222e40",
    "btn_pressed": "#0f1621",
    "btn_disabled_bg": "#131923",
    "btn_disabled_fg": "#64748b",
    "heading_bg": "#161f2c",
    "heading_active": "#1f2b3c",
    "scroll_bg": "#283649",
    "scroll_active": "#3c506b",
    "scroll_trough": "#131a24",
    "focus": "#38bdf8",
    "card_neutral": "#64748b",
    "chart_crit": "#f87171",
    "chart_high": "#fb923c",
    "chart_med": "#38bdf8",
    "chart_low": "#2dd4bf",
    "chart_vuln": "#94a3b8",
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


def _install_tab_bar(st, root, app, p):
    """Install/update crisp underline tabs without boxy clam borders."""
    imgs = getattr(app, "_tab_imgs", None)
    if imgs is None:
        img_norm = tk.PhotoImage(width=16, height=3, master=root)
        img_hover = tk.PhotoImage(width=16, height=3, master=root)
        img_sel = tk.PhotoImage(width=16, height=3, master=root)
        app._tab_imgs = (img_norm, img_hover, img_sel)
        if "TabAccent" not in st.element_names():
            st.element_create(
                "TabAccent", "image", img_norm,
                ("selected", img_sel), ("active", img_hover),
                sticky="sew",
            )
        # Replace clam's bordered Notebook.tab with a flat padding + underline layout.
        st.layout("TNotebook.Tab", [
            ("Notebook.padding", {"side": "top", "sticky": "nswe", "children": [
                ("Notebook.focus", {"side": "top", "sticky": "nswe", "children": [
                    ("Notebook.label", {"side": "top", "sticky": ""}),
                ]}),
            ]}),
            ("TabAccent", {"side": "bottom", "sticky": "ew"}),
        ])
    else:
        img_norm, img_hover, img_sel = imgs

    img_norm.put(p["tab_bg"], to=(0, 0, 16, 2))
    img_norm.put(p["line"], to=(0, 2, 16, 3))
    img_hover.put(p["tab_hover"], to=(0, 0, 16, 2))
    img_hover.put(p["line_strong"], to=(0, 2, 16, 3))
    img_sel.put(p["tab_bg"], to=(0, 0, 16, 1))
    img_sel.put(p["accent"], to=(0, 1, 16, 3))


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

    st.configure("Banner.TFrame", background=p["banner_bg"])
    st.configure("BannerWarn.TFrame", background=p["warn_bg"])
    st.configure("Banner.TLabel", background=p["banner_bg"], foreground=p["muted"])
    st.configure("BannerWarn.TLabel", background=p["warn_bg"], foreground=p["warn"], font=app.heading_font)

    st.configure("Card.TFrame", background=p["paper"], borderwidth=1, relief="solid",
                 bordercolor=p["line"], lightcolor=p["line"], darkcolor=p["line"])
    st.configure("CardInner.TFrame", background=p["paper"], borderwidth=0, relief="flat")
    st.configure("Card.TLabel", background=p["paper"], foreground=p["muted"])
    st.configure("CardInk.TLabel", background=p["paper"], foreground=p["ink"])
    st.configure("Section.TLabel", background=p["paper"], foreground=p["ink"], font=app.sub_font)
    kpi_font = getattr(app, "kpi_font", app.title_font)
    for name, color in (("Number", p["ink"]), ("Warn", p["warn"]), ("Pending", p["accent"])):
        st.configure(name + ".TLabel", background=p["paper"], foreground=color, font=kpi_font)

    # Underline tab bar aligned flush with the 18px content edge.
    _install_tab_bar(st, root, app, p)
    st.configure("TNotebook", background=p["canvas"], borderwidth=0,
                 bordercolor=p["canvas"], lightcolor=p["canvas"], darkcolor=p["canvas"],
                 tabmargins=(18, 4, 18, 0))
    st.configure("TNotebook.Tab", padding=(14, 7, 14, 5), font=app.heading_font, borderwidth=0,
                 background=p["tab_bg"], foreground=p["muted"],
                 bordercolor=p["canvas"], lightcolor=p["canvas"], darkcolor=p["canvas"],
                 focuscolor=p["focus"])
    st.map("TNotebook.Tab",
           background=[("selected", p["tab_bg"]), ("active", p["tab_hover"])],
           foreground=[("selected", p["ink"]), ("active", p["ink"])],
           padding=[("selected", (14, 7, 14, 5))])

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
               background=[("disabled", p["btn_disabled_bg"]), ("pressed", p["btn_pressed"]), ("active", hover)],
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
    st.configure("TCheckbutton", background=p["canvas"], foreground=p["ink"],
                 indicatorbackground=p["input_bg"], indicatorforeground=p["accent"], padding=(2, 3))
    st.map("TCheckbutton",
           background=[("active", p["canvas"])],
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

    st.layout("Treeview", [("Treeview.treearea", {"sticky": "nswe"})])
    st.configure("Treeview", rowheight=max(31, app.body_font.metrics("linespace") + 11),
                 background=p["paper"], fieldbackground=p["paper"], foreground=p["ink"],
                 borderwidth=0, bordercolor=p["line"], lightcolor=p["paper"], darkcolor=p["paper"])
    st.configure("Treeview.Heading", background=p["heading_bg"], foreground=p["muted"],
                 relief="flat", padding=(10, 7), font=app.heading_font,
                 borderwidth=0, bordercolor=p["line"])
    st.map("Treeview.Heading", background=[("active", p["heading_active"])])
    st.map("Treeview", background=[("selected", p["select_bg"])], foreground=[("selected", p["select_fg"])])
    apply_window_chrome(root, p["mode"] == "dark")
    return p


def _draw_theme_icon(canvas, p, hovered=False):
    canvas.delete("all")
    bg = p["mast_badge_hover"] if hovered else p["mast_badge"]
    fg = p["accent"] if hovered else p["theme_icon"]
    canvas.configure(background=bg, highlightbackground=p["line_strong"] if hovered else p["line"])
    if p["mode"] == "dark":
        cx, cy = 14, 12
        canvas.create_oval(cx - 4, cy - 4, cx + 4, cy + 4, outline=fg, width=1.6)
        for dx, dy in ((0, -7), (0, 7), (-7, 0), (7, 0), (-5, -5), (5, -5), (-5, 5), (5, 5)):
            sx, sy = (dx * 0.72), (dy * 0.72)
            canvas.create_line(cx + sx, cy + sy, cx + dx, cy + dy, fill=fg, width=1.5)
    else:
        canvas.create_oval(8, 5, 20, 17, fill=fg, outline="")
        canvas.create_oval(12, 4, 22, 15, fill=bg, outline="")


def _draw_shield(shield, p):
    shield.configure(background=p["mast"])
    shield.delete("all")
    shield.create_polygon(13, 2, 23, 6, 22, 16, 18, 22, 13, 25, 8, 22, 4, 16, 3, 6,
                          fill=p["shield_fill"], outline=p["shield_stroke"], width=2)
    shield.create_line(8, 13, 12, 17, 19, 10, fill=p["shield_stroke"], width=2)


def masthead(root, app, on_toggle_theme=None):
    p = app.theme
    top = ttk.Frame(root, padding=(18, 8), style="Mast.TFrame")
    top.pack(fill="x")
    mast_line = tk.Frame(root, height=1, background=p["mast_line"], bd=0, highlightthickness=0)
    mast_line.pack(fill="x")
    shield = tk.Canvas(top, width=26, height=28, highlightthickness=0, background=p["mast"])
    shield.pack(side="left", padx=(0, 9))
    _draw_shield(shield, p)
    ttk.Label(top, text="Svalinn", style="Brand.TLabel").pack(side="left")
    ttk.Label(top, text="  /  Console", style="Mast.TLabel").pack(side="left")

    app._mast_shield = shield
    app._mast_line = mast_line
    if on_toggle_theme is not None:
        toggle = tk.Canvas(top, width=28, height=24, highlightthickness=1,
                           highlightbackground=p["line"], background=p["mast_badge"], cursor="hand2")
        toggle.pack(side="right", padx=(10, 0))
        _draw_theme_icon(toggle, p)
        toggle.bind("<Button-1>", lambda _: on_toggle_theme())
        toggle.bind("<Return>", lambda _: on_toggle_theme())
        toggle.bind("<space>", lambda _: on_toggle_theme())
        toggle.bind("<Enter>", lambda _: _draw_theme_icon(toggle, app.theme, hovered=True))
        toggle.bind("<Leave>", lambda _: _draw_theme_icon(toggle, app.theme, hovered=False))
        toggle.configure(takefocus=True)
        app.theme_toggle = toggle
    return top


def refresh_masthead(app):
    p = app.theme
    if hasattr(app, "_mast_line"):
        app._mast_line.configure(background=p["mast_line"])
    if hasattr(app, "_mast_shield"):
        _draw_shield(app._mast_shield, p)
    if hasattr(app, "theme_toggle"):
        _draw_theme_icon(app.theme_toggle, p)
