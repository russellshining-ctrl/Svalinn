"""Native ttk styles for Svalinn's operations console. No network fonts or assets."""
import tkinter as tk
from tkinter import ttk

NAVY = "#172437"
INK = "#182638"
MUTED = "#4b5d70"
CANVAS = "#f1f4f7"
PAPER = "#ffffff"
LINE = "#c5cfd9"
ACCENT = "#005a62"
MINT = "#8ce4cf"
WARN = "#984211"
FOCUS = "#105caa"


def install(st, app):
    st.configure(".", font=app.body_font, background=CANVAS, foreground=INK,
                 bordercolor=LINE, focuscolor=FOCUS)
    st.configure("Title.TLabel", font=app.title_font)
    st.configure("Sub.TLabel", font=app.sub_font)
    st.configure("Muted.TLabel", foreground=MUTED)
    st.configure("Mast.TFrame", background=NAVY)
    st.configure("Brand.TLabel", background=NAVY, foreground=PAPER, font=app.sub_font)
    st.configure("Mast.TLabel", background=NAVY, foreground="#becddc")
    st.configure("Card.TFrame", background=PAPER)
    st.configure("Card.TLabel", background=PAPER, foreground=MUTED)
    st.configure("Section.TLabel", background=PAPER, foreground=INK, font=app.sub_font)
    for name, color in (("Number", INK), ("Warn", WARN), ("Pending", ACCENT)):
        st.configure(name + ".TLabel", background=PAPER, foreground=color, font=app.title_font)
    st.configure("TNotebook", borderwidth=0, tabmargins=(0, 0, 0, 0))
    st.configure("TNotebook.Tab", padding=(18, 7), font=app.heading_font)
    st.map("TNotebook.Tab", background=[("selected", ACCENT), ("active", "#dbe8eb")],
           foreground=[("selected", PAPER)], focuscolor=[("selected", PAPER)])
    st.configure("TButton", padding=(12, 6), background=PAPER, borderwidth=1)
    st.map("TButton", background=[("disabled", "#e6ebef"), ("pressed", "#cddce0"), ("active", "#edf3f4")],
           foreground=[("disabled", "#5a6875")], bordercolor=[("focus", FOCUS)])
    for name, normal, hover in (("Accent", ACCENT, "#004950"), ("Decision", "#783c1c", "#613017")):
        button = name + ".TButton"
        st.configure(button, background=normal, foreground=PAPER, focuscolor=PAPER)
        st.map(button, background=[("disabled", "#e6ebef"), ("pressed", NAVY), ("active", hover)],
               foreground=[("disabled", "#5a6875")])
    st.configure("TCombobox", padding=4, arrowsize=12)
    st.map("TCombobox", fieldbackground=[("readonly", PAPER)], bordercolor=[("focus", FOCUS)])
    st.configure("Scope.TRadiobutton", background=PAPER, padding=(2, 4))
    st.configure("Treeview", rowheight=max(31, app.body_font.metrics("linespace")+10),
                 background=PAPER, fieldbackground=PAPER, borderwidth=1)
    st.configure("Treeview.Heading", background="#e4eaf0", foreground=INK,
                 relief="flat", padding=(6, 4), font=app.heading_font)
    st.map("Treeview", background=[("selected", ACCENT)], foreground=[("selected", PAPER)])


def masthead(root, app):
    top = ttk.Frame(root, padding=(18, 7), style="Mast.TFrame")
    top.pack(fill="x")
    shield = tk.Canvas(top, width=26, height=29, highlightthickness=0, background=NAVY)
    shield.pack(side="left", padx=(0, 8))
    shield.create_polygon(13, 2, 23, 6, 22, 16, 18, 22, 13, 26, 8, 22, 4, 16, 3, 6,
                          fill="", outline=MINT, width=2)
    shield.create_line(8, 13, 12, 17, 19, 10, fill=MINT, width=2)
    ttk.Label(top, text="Svalinn", style="Brand.TLabel").pack(side="left")
    ttk.Label(top, text=" /  Console", style="Mast.TLabel").pack(side="left")
    return top
