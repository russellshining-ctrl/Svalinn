"""Build a deterministic, stdlib-only Python archive; never bundle local caches."""
import argparse
from pathlib import Path
from zipfile import ZipFile, ZipInfo


def build(dest):
    src = Path(__file__).resolve().parents[1] / "console"
    with ZipFile(dest, "w") as archive:
        for name in ("__main__.py", "bridge.py", "charts.py", "console_theme.py", "language_pref.py", "strings.py", "ui.py", "dashboard.py", "dashboard_strings.py",
                     "scan_page.py", "scan_strings.py", "forensics_page.py", "forensics_strings.py",
                     "intel_page.py", "intel_strings.py"):
            archive.writestr(ZipInfo(name), (src / name).read_bytes())


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("dest", type=Path)
    build(p.parse_args().dest)
