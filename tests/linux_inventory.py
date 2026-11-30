"""Debian-family native acceptance: compare two read-only dpkg-query snapshots to the CLI."""
import collections
import json
from pathlib import Path
import subprocess
import sys
import tempfile

if not __debug__ or sys.platform != "linux":
    raise RuntimeError("requires native Linux and Python assertions")
exe = Path(sys.argv[1]).resolve(strict=True)
demo = Path(__file__).resolve().parents[1] / "docs/TASK_1_4A_DEMO"


def oracle():
    fmt = r"${db:Status-Status}\t${Package}\t${Version}\n"
    p = subprocess.run(["/usr/bin/dpkg-query", "--admindir=/var/lib/dpkg", "-W", "-f", fmt],
                       capture_output=True, check=True, timeout=30)
    found = collections.Counter()
    for line in p.stdout.decode().splitlines():
        state, name, version = line.split("\t")
        if state == "installed":
            found[name, version] += 1
    return found


with tempfile.TemporaryDirectory(prefix="svalinn-dpkg-") as tmp:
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
        assert row["event"] == "assessment" and p["ecosystem"] == "Debian"
        assert p["source_path"] == "/var/lib/dpkg/status" and p["target_os"] == "linux"
        assert p["version_scheme"] == "UNSUPPORTED" and not p.get("vendor") and not p.get("product")
        assert any(s.startswith("unknown:") for s in row["assessment"]["coverage_notes"])
        found[p["package_name"], p["version"]] += 1
    assert expected == found, "installed name/version counts differ"
    print("PASS: opt-in Debian observations match dpkg-query:", sum(found.values()))
