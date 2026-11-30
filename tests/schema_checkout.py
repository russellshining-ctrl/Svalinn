"""Verify that both checkout conventions preserve every signed fixture and embedded DDL byte."""
import hashlib
import subprocess
import tempfile
from pathlib import Path

repo = Path(__file__).resolve().parents[1]


def git(*args):
    return subprocess.check_output(["git", *args], cwd=repo)


names = ["schema/threat_intel.sql", "docs/TASK_1_4A_DEMO/fixture.pub"]
names.extend("docs/TASK_1_4A_DEMO/feed/" + n for n in (
    "manifest.json", "manifest.json.sig", "threat_intel.sqlite.zst", "yara_rules.tar.zst"))
for mode in ("true", "false"):
    with tempfile.TemporaryDirectory(prefix="svalinn-schema-") as tmp:
        git("-c", "core.autocrlf=" + mode, "checkout-index", "--force",
            "--prefix=" + Path(tmp).as_posix() + "/", "--", *names)
        for name in names:
            # Both inputs are from the index, with/without Git checkout transformations.
            blob = git("show", ":" + name)
            if (Path(tmp) / name).read_bytes() != blob:
                raise RuntimeError("core.autocrlf=" + mode + " transformed " + name)
            if name.endswith(".sql") and b"\r" in blob:
                raise RuntimeError("embedded canonical SQL contains CR")
        print("PASS: core.autocrlf=" + mode, len(names), "files byte-identical; schema SHA256",
              hashlib.sha256(git("show", ":" + names[0])).hexdigest())
