"""Local read-only registry oracle. Retains aggregate counts only, never the host software list."""
import collections
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import winreg

exe = Path(sys.argv[1]).resolve(strict=True)
demo = Path(__file__).resolve().parents[1] / "docs/TASK_1_4A_DEMO"
regpath = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"


def value(key, name):
    try:
        v, kind = winreg.QueryValueEx(key, name)
    except FileNotFoundError:
        return ""
    return v.strip() if kind in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) else ""


def oracle():
    found = collections.Counter()
    for label, hive in [("HKLM", winreg.HKEY_LOCAL_MACHINE), ("HKCU", winreg.HKEY_CURRENT_USER)]:
        for bits, flag in [(32, winreg.KEY_WOW64_32KEY), (64, winreg.KEY_WOW64_64KEY)]:
            access = winreg.KEY_READ | flag
            try:
                parent = winreg.OpenKey(hive, regpath, 0, access)
            except FileNotFoundError:
                continue
            with parent:
                for index in range(winreg.QueryInfoKey(parent)[0]):
                    sub = winreg.EnumKey(parent, index)
                    with winreg.OpenKey(parent, sub, 0, access) as k:
                        name, version = value(k, "DisplayName"), value(k, "DisplayVersion")
                    if name:
                        src = f"{label}[{bits}]\\{regpath}\\{sub}"
                        found[(src, name, version)] += 1
    return found


with tempfile.TemporaryDirectory(prefix="svalinn-registry-") as tmp:
    base = Path(tmp)
    store, root = base/"store", base/"empty-project"
    root.mkdir()
    def run(*args):
        p = subprocess.run([exe, "--store", store, *args], capture_output=True, timeout=180)
        print("CLI", args[0], "host" if "--host" in args else "no host", "exit", p.returncode)
        assert p.returncode == 0, "CLI failed (raw inventory not retained)"
        return [json.loads(s) for s in p.stdout.splitlines()]

    run("update", "--feed", demo/"feed", "--public-key", demo/"fixture.pub")
    assert run("scan-vuln", root) == [{"event":"inventory", "packages":0}]
    expected = oracle()
    rows = run("scan-vuln", root, "--host")
    assert expected and rows[0]["packages"] == len(rows)-1
    actual = collections.Counter()
    missing = 0
    for row in rows[1:]:
        p, a = row["package"], row["assessment"]
        assert row["event"] == "assessment" and p["ecosystem"] == "Windows"
        actual[(p["source_path"],p["package_name"],p["version"])] += 1
        assert any(s.startswith("unknown:") for s in a["coverage_notes"])
        if not p["version"]:
            missing += 1
            assert any("missing platform or version" in s for s in a["coverage_notes"])
    print("expected registry observations", sum(expected.values()), "reported", sum(actual.values()),
          "missing display version", missing, "exact match", actual == expected)
    assert actual == expected, "hive/view/key/name/version mismatch"
    print("PASS: opt-in, provenance, unknown coverage and read-only independent enumeration")
