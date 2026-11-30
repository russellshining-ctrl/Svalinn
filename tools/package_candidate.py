"""Build a local-only Svalinn validation kit from an already-built native workspace."""
import argparse
import hashlib
import io
import json
import os
import platform
import shutil
import stat
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BINS = ("svalinn", "svalinn-validate", "svalinn-scan-worker")
DEMO = "docs/TASK_1_4A_DEMO/"
FIXTURES = ("fixture.pub", "feed/manifest.json", "feed/manifest.json.sig",
            "feed/threat_intel.sqlite.zst", "feed/yara_rules.tar.zst")
TESTS = ("postwrite_e2e.py", "process_e2e.py", "monitor_restart.py") + {
    "win32": ("windows_inventory.py",),
    "linux": ("linux_inventory.py",),
    "darwin": ("macos_inventory.py",),
}.get(sys.platform, ())
GUIDE = b"""Svalinn M1 LOCAL VALIDATION KIT - unsigned developer build; not a release.
Use only in a disposable private test directory. No admin rights needed.
The included public key trusts only the synthetic demonstration feed.
No private key is included. Never configure this key as a production trust anchor.
Keep all three executables together. In the extracted directory run:
  python tests/postwrite_e2e.py bin/svalinn.exe
  python tests/process_e2e.py bin/svalinn.exe
  python tests/monitor_restart.py bin/svalinn.exe
Windows only: python tests/windows_inventory.py bin/svalinn.exe (opt-in read-only inventory).
Debian/Ubuntu only: python3 tests/linux_inventory.py bin/svalinn (read-only dpkg comparison).
macOS only: python3 tests/macos_inventory.py bin/svalinn (read-only plist comparison).
On Linux/macOS use bin/svalinn without .exe and an extractor preserving mode bits.
Use Python 3.8+ without -O. Tests use temporary directories and no network.
The SHA256 manifest detects corruption; it does NOT authenticate this archive.
"""


def entry(z, name, src, mode):
    info = zipfile.ZipInfo(name)
    info.create_system = 3
    info.external_attr = (stat.S_IFREG | mode) << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    h = hashlib.sha256()
    with z.open(info, "w") as w:
        while chunk := src.read(1024 * 1024):
            w.write(chunk)
            h.update(chunk)
    return h.hexdigest()


def main():
    a = argparse.ArgumentParser(description=__doc__)
    a.add_argument("--bin-dir", required=True, type=Path)
    a.add_argument("--output", required=True, type=Path)
    args = a.parse_args()
    suffix = ".exe" if os.name == "nt" else ""
    files = {"bin/" + n + suffix: args.bin_dir/(n+suffix) for n in BINS}
    for s in ["LICENSE-MIT", "LICENSE-APACHE", *(DEMO+n for n in FIXTURES),
              *("tests/"+n for n in TESTS)]:
        files[s] = ROOT/s
    for p in files.values():
        if p.is_symlink() or not p.is_file():
            raise ValueError("missing or non-regular input: " + str(p))
    with tempfile.TemporaryDirectory(dir=args.output.parent) as staging:
        tmp = Path(staging)/"candidate.zip"
        hashes = {}
        with zipfile.ZipFile(tmp, "w") as z:
            for n, p in sorted(files.items()):
                with p.open("rb") as r:
                    hashes[n] = entry(z, n, r, 0o755 if n.startswith("bin/") else 0o644)
            hashes["START-HERE.txt"] = entry(z, "START-HERE.txt", io.BytesIO(GUIDE), 0o644)
            data = {"profile":"local-unsigned-validation", "system":platform.system(),
                    "machine":platform.machine(), "sha256":hashes}
            entry(z, "CONTENTS.json", io.BytesIO(json.dumps(data, sort_keys=True,
                  indent=2).encode()), 0o644)
        # Same-volume, atomic no-overwrite publication of the fully closed file.
        os.link(tmp, args.output)
    print("local kit:", args.output, "bytes:", args.output.stat().st_size)


if __name__ == "__main__":
    main()
