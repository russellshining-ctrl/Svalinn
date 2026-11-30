"""Explicit opt-in network smoke; writes private staging data only. Not part of offline CI."""
import hashlib, json, subprocess, sys, tempfile
from pathlib import Path
binary = Path(sys.argv[1]).resolve(strict=True)
parent = Path(sys.argv[2]).resolve(strict=True)
base = Path(tempfile.mkdtemp(prefix="online-intake-", dir=parent))
success = True
for src, key in [("kev", None), ("osv", "GHSA-jfh8-c2jp-5v3q"), ("nvd", "CVE-2021-44228")]:
    dest = base / src
    args = [str(binary), "fetch-online", "--source", src, "--out-dir", str(dest)]
    if key:
        args.extend(["--id", key])
    print(subprocess.list2cmdline(args), flush=True)
    ret = subprocess.run(args, timeout=155)
    print("exit", ret.returncode, flush=True)
    if ret.returncode:
        assert not dest.exists(), "failed fetch left a committed output"
        success = False
        continue
    r = json.loads((dest/"receipt.json").read_bytes())
    raw = (dest/"data.json").read_bytes()
    assert hashlib.sha256(raw).hexdigest() == r["data_sha256"]
    d = json.loads(raw)
    assert r["source"] == src and r["stage"] == "local-unsigned-intake"
    assert r["records"] == (len(d["due_by_cve"]) if key is None else 1)
    if key:
        assert d["id"] == key
    else:
        assert "CVE-2021-44228" in d["due_by_cve"]
    print(json.dumps(r, sort_keys=True), flush=True)
sys.exit(0 if success else 1)
