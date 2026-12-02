"""Console-only language preference; no access to the agent's store."""
import locale
import os
from pathlib import Path
import sys
import tempfile

from strings import CAT, choose


def settings_file():
    if sys.platform == "win32":
        base = Path(os.environ.get("LOCALAPPDATA") or Path.home() / "AppData/Local")
    elif sys.platform == "darwin":
        base = Path.home() / "Library/Application Support"
    else:
        base = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config")
    return base / "Svalinn" / "console" / "language.txt"


def display_language():
    if sys.platform == "win32":
        import ctypes
        # Display language, not the region used for dates, numbers or encoding.
        lang_id = ctypes.windll.kernel32.GetUserDefaultUILanguage()
        if tag := locale.windows_locale.get(lang_id):
            return tag
    return locale.getlocale()[0]


def initial_language(override, path):
    if override in CAT:
        return override
    try:
        with path.open("rb") as f:
            stored = f.read(32).decode("ascii").strip()
        if stored in CAT:
            return stored
    except (OSError, UnicodeError):
        pass
    return choose(display_language())


def remember(path, lang):
    if lang not in CAT:
        raise ValueError("Unknown console language")
    tmp = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
            tmp = Path(f.name)
            f.write(lang.encode("ascii"))
        tmp.replace(path)
    except OSError:
        pass  # A read-only settings directory must not prevent an in-session switch.
    finally:
        if tmp is not None:
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
