"""Prepare a synthetic staging release in a NEW private directory. No GitHub writes."""
import argparse
import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ("manifest.json", "manifest.json.sig", "threat_intel.sqlite.zst", "yara_rules.tar.zst", "FEED_SUMMARY.md")
PRIVATE = "STAGING_SEED_B64"
PUBLIC = "STAGING_PUBLIC_B64"


def key(name):
    value = os.environ.pop(name, "")
    try:
        result = base64.b64decode(value, validate=True)
        if len(result) == 32:
            return result
    except ValueError:
        pass
    raise ValueError("missing or invalid " + name)


def run(*args):
    p = subprocess.run(args, capture_output=True, text=True, encoding="utf-8", timeout=120)
    print(subprocess.list2cmdline(list(map(str,args))), "exit", p.returncode, p.stdout, p.stderr, flush=True)
    p.check_returncode()
    return p.stdout


def prepare(bins, dest, sequence):
    seed, pinned = key(PRIVATE), key(PUBLIC)
    if not 0 < sequence < 2**63 or dest.exists() or dest.is_symlink():
        raise ValueError("invalid sequence or existing destination")
    ext = ".exe" if os.name == "nt" else ""
    dest.mkdir(mode=0o700)  # exclusive ownership; consumers only proceed on exit 0
    with tempfile.TemporaryDirectory(dir=dest.parent, prefix=".svalinn-private-") as tmp:
        t = Path(tmp)
        seedfile, pub = t/"key", t/"pin.pub"
        with os.fdopen(os.open(seedfile, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o600), "wb") as f:
            f.write(seed)
        pub.write_bytes(pinned)
        stamp = lambda x: x.strftime("%Y-%m-%dT%H:%M:%SZ")
        now = datetime.now(timezone.utc)
        feed = t/"feed"
        try:
            run(bins/("edr-intel-builder"+ext), "build", "--fixture-dir", ROOT/"fixtures/offline-v1",
                "--out-dir", feed, "--key-file", seedfile, "--sequence", str(sequence),
                "--built-at", stamp(now), "--expires-at", stamp(now+timedelta(days=2)))
        finally:
            seedfile.unlink()
        agent = bins/("svalinn"+ext)
        state = json.loads(run(agent,"--store",t/"store","update","--feed",feed,"--public-key",pub))
        if state != {"event":"updated","sequence":sequence}:
            raise ValueError("did not install requested sequence")
        marker = t/"marker.txt"
        marker.write_bytes(b"SVALINN-OFFLINE-DEMO-14A")
        result = json.loads(run(agent,"--store",t/"store","scan-file",marker))
        if {x["category"] for x in result["alerts"]} != {"IocHit","YaraMatch"}:
            raise ValueError("staging feed did not detect fixture")
        (feed/"FEED_SUMMARY.md").write_text(
            f"# Synthetic staging only — sequence {sequence}\n\n"
            "CC0-1.0 test fixtures. No live threat data; not suitable for endpoint protection. "
            "Use a dedicated staging store and independently provisioned staging public key.\n", encoding="utf-8")
        if {x.name for x in feed.iterdir()} != set(ASSETS):
            raise ValueError("unexpected staging assets")
        for name in ASSETS:
            (feed/name).rename(dest/name)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("bin_dir", type=Path)
    p.add_argument("dest", type=Path)
    p.add_argument("sequence", type=int)
    args = p.parse_args()
    prepare(args.bin_dir.resolve(strict=True),args.dest.resolve(),args.sequence)
