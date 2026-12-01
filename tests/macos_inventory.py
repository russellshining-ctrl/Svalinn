"""Native macOS acceptance: compare the CLI to two read-only plistlib enumerations."""
import plistlib
import collections
import json
from pathlib import Path
import subprocess
import sys
import tempfile

if not __debug__ or sys.platform != "darwin":
    raise RuntimeError("requires native macOS and Python assertions")
exe = Path(sys.argv[1]).resolve(strict=True)
demo = Path(__file__).resolve().parents[1] / "docs/TASK_1_4A_DEMO"


def oracle():
    found = collections.Counter()
    for entry in Path("/Applications").iterdir():
        if not entry.is_dir():
            continue
        info = entry / "Contents/Info.plist"
        try:
            with info.open("rb") as stream:
                d = plistlib.load(stream)
        except FileNotFoundError:
            continue
        name = d.get("CFBundleIdentifier") if isinstance(d, dict) else None
        if not isinstance(name, str) or not name.strip():
            continue
        version = d.get("CFBundleShortVersionString")
        found[str(info), name.strip(), version if isinstance(version, str) else ""] += 1
    return found


with tempfile.TemporaryDirectory(prefix="svalinn-plist-") as tmp:
    base = Path(tmp)
    root = base / "empty"
    root.mkdir()

    def run(*args):
        p = subprocess.run([exe, "--store", base / "store", *args], capture_output=True, timeout=180)
        assert p.returncode == 0, "CLI failed (host inventory not logged)"
        return [json.loads(s) for s in p.stdout.splitlines()]

    run("update", "--feed", demo/"feed", "--public-key", demo/"fixture.pub")
    assert run("scan-vuln", root) == [{"event": "inventory", "packages": 0}]
    expected = oracle()
    rows = run("scan-vuln", root, "--host")
    assert expected and expected == oracle(), "empty or changing host inventory"
    assert rows[0] == {"event": "inventory", "packages": len(rows)-1}
    found = collections.Counter()
    for row in rows[1:]:
        p = row["package"]
        assert row["event"] == "assessment" and p["ecosystem"] == "macOS"
        assert p["target_os"] == "macos"
        assert p["version_scheme"] == "UNSUPPORTED" and not p.get("vendor") and not p.get("product")
        assert any(s.startswith("unknown:") for s in row["assessment"]["coverage_notes"])
        if not p["version"].strip():
            assert "unknown: missing platform or version" in row["assessment"]["coverage_notes"]
        found[p["source_path"], p["package_name"], p["version"]] += 1
    assert expected == found, "installed name/version counts differ"
    print("PASS: opt-in macOS observations match plistlib:", sum(found.values()))
