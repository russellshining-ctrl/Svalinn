"""Opt-in real NVD day intake. No raw advisories or credentials are logged."""
import datetime as dt
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile

exe = Path(sys.argv[1]).resolve(strict=True)
day = sys.argv[2]
with tempfile.TemporaryDirectory(prefix="svalinn-nvd-day-") as parent:
    out = Path(parent) / "intake"
    args = [str(exe), "fetch-nvd-window", "--day", day, "--out-dir", str(out)]
    print(">", *args, flush=True)
    r = subprocess.run(args, timeout=1100)
    print("exit", r.returncode, flush=True)
    r.check_returncode()
    receipt = json.loads((out/"receipt.json").read_bytes())
    assert receipt["day_utc"] == day and receipt["source"] == "nvd"
    data = (out/"data.jsonl").read_bytes()
    assert hashlib.sha256(data).hexdigest() == receipt["data_sha256"]
    rows = [json.loads(s) for s in data.splitlines()]
    assert len(rows) == len({r["id"] for r in rows}) == receipt["records"]
    for row in rows:
        ts = dt.datetime.fromisoformat(row["modified"].replace("Z","+00:00"))
        if ts.tzinfo:
            ts = ts.astimezone(dt.timezone.utc)
        assert ts.date().isoformat() == day
    index = 0
    for p in receipt["pages"]:
        assert p["start_index"] == index
        assert len(bytes.fromhex(p["upstream_sha256"])) == 32
        index += p["rows"]
    assert index == len(rows)
    print("PASS", day, "records", len(rows), "page sizes", [p["rows"] for p in receipt["pages"]],
          "data SHA256", receipt["data_sha256"])
