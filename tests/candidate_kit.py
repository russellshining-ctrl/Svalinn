"""Verify and exercise a locally built kit. Never use this to trust a downloaded archive."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile

archive = Path(sys.argv[1]).resolve(strict=True)
suffix = ".exe" if os.name == "nt" else ""
bins = {"bin/"+s+suffix for s in ("svalinn", "svalinn-validate", "svalinn-scan-worker")}
demo = "docs/TASK_1_4A_DEMO/"
scripts = ["postwrite_e2e", "process_e2e", "monitor_restart"]
if os.name == "nt":
    scripts.append("windows_inventory")
elif sys.platform == "linux":
    scripts.append("linux_inventory")
elif sys.platform == "darwin":
    scripts.append("macos_inventory")
allowed = bins | {"START-HERE.txt", "LICENSE-MIT", "LICENSE-APACHE", demo+"fixture.pub",
                 *(demo+"feed/"+s for s in ("manifest.json", "manifest.json.sig",
                    "threat_intel.sqlite.zst", "yara_rules.tar.zst")),
                 *("tests/"+s+".py" for s in scripts)}
if not __debug__:
    raise RuntimeError("test assertions must be enabled")
with tempfile.TemporaryDirectory(prefix="svalinn-unpacked-") as tmp, ZipFile(archive) as z:
    root = Path(tmp)
    names = z.namelist()
    assert len(names) == len(set(names)) and set(names) == allowed | {"CONTENTS.json"}
    assert sum(i.file_size for i in z.infolist()) <= 512*1024*1024
    manifest = json.loads(z.read("CONTENTS.json"))
    assert manifest["profile"] == "local-unsigned-validation"
    hashes = manifest["sha256"]
    assert set(hashes) == allowed
    for n in sorted(allowed):
        p = root/n
        p.parent.mkdir(parents=True, exist_ok=True)
        data = z.read(n)
        assert hashlib.sha256(data).hexdigest() == hashes[n]
        p.write_bytes(data)
        if n in bins:
            assert (z.getinfo(n).external_attr >> 16) & 0o111 == 0o111
            p.chmod(0o700)
    print("verified exact kit contents and", len(hashes), "SHA256 digests", flush=True)
    for script in scripts:
        cmd = [sys.executable, str(root/"tests"/(script+".py")), str(root/"bin"/("svalinn"+suffix))]
        print(">", *cmd, flush=True)
        result = subprocess.run(cmd, cwd=root, timeout=240 if script.endswith("_inventory") else 100)
        print("exit=", result.returncode, flush=True)
        result.check_returncode()
    print("PASS: extracted kit runs without workspace binaries, source tree or external feed")
