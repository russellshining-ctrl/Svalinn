"""Offline CLI check; a missing credential must leave no published or staged data."""
import os
import subprocess
import sys
import tempfile
from pathlib import Path

exe = Path(sys.argv[1]).resolve(strict=True)
env = os.environ.copy()
env.pop("ABUSECH_AUTH_KEY", None)
with tempfile.TemporaryDirectory(prefix="svalinn-negative-") as tmp:
    parent = Path(tmp)
    for source in ("malwarebazaar", "threatfox"):
        for extra, expected in [([], "ABUSECH_AUTH_KEY required"), (["--id", "1"], "no ID")]:
            args = [str(exe), "fetch-online", "--source", source, "--out-dir", str(parent/"intake"), *extra]
            p = subprocess.run(args, env=env, capture_output=True, timeout=10, text=True)
            print(args, "exit", p.returncode, "stdout", repr(p.stdout), "stderr", repr(p.stderr))
            assert p.returncode == 1 and expected in p.stderr and not list(parent.iterdir())
    print("PASS: 4 closed failures; no output or staging residue")
