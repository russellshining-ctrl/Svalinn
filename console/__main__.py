import argparse
from pathlib import Path

from bridge import Agent
from strings import CAT
from language_pref import initial_language, remember, settings_file


def main():
    p = argparse.ArgumentParser(prog="svalinn-console", description="Svalinn desktop approval inbox")
    p.add_argument("--agent", required=True, type=Path, help="absolute path to the trusted Svalinn executable")
    p.add_argument("--store", required=True, type=Path, help="absolute store path used by the daemon")
    p.add_argument("--lang", choices=CAT)
    a = p.parse_args()
    try:
        agent = Agent(a.agent, a.store)
    except ValueError as exc:
        p.error(str(exc))
    try:
        import tkinter as tk
        from ui import Inbox
        root = tk.Tk()
    except (ImportError, RuntimeError) as exc:
        p.exit(1, f"Desktop unavailable (requires Python with Tk): {exc}\n")
    except tk.TclError as exc:
        p.exit(1, f"Desktop unavailable: {exc}\n")
    pref = settings_file()
    Inbox(root, agent, initial_language(a.lang, pref), lambda lang: remember(pref, lang))
    root.mainloop()


if __name__ == "__main__":
    main()
