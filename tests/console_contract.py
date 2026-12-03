"""No graphical display or live daemon required; tests the shipped archive."""
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from uuid import uuid4

sys.path.insert(0, str(Path(sys.argv.pop(1)).resolve(strict=True)))
from bridge import Agent, Problem
from strings import CAT, KEYS, ERROR, choose
from dashboard_strings import DASH
from language_pref import initial_language, remember


class Contract(unittest.TestCase):
    def setUp(self):
        self.pid = str(uuid4())
        self.row = dict(proposal_id=self.pid, status="Pending", reason_code="FILE_DETECTION", summary_en="a\u202eb")
        self.agent = Agent(Path(sys.executable).absolute(), Path.cwd())

    def reply(self, obj, action="proposals", rc=0):
        data = json.dumps(obj).encode()
        with patch("bridge.subprocess.run", return_value=subprocess.CompletedProcess([], rc, data, data)) as run:
            reply = self.agent.call(action, self.pid if action in ("approve", "reject") else None)
            args, kw = run.call_args
            self.assertEqual(args[0], [str(self.agent.exe), "--store", str(Path.cwd()), action] + ([self.pid] if action in ("approve", "reject") else []))
            self.assertFalse(kw.get("shell", False))
            return reply

    def test_catalog(self):
        self.assertEqual(len(CAT), 16)
        for entry in CAT.values():
            self.assertEqual(set(entry), set(KEYS))
            self.assertTrue(all(entry.values()))
        for tag, expected in [("zh_TW", "zh-Hant"), ("zh-HK", "zh-Hant"), ("zh_CN", "zh-Hans"), ("pt_BR", "pt-BR"), ("xx", "en")]:
            self.assertEqual(choose(tag), expected)

    def test_list(self):
        p, = self.reply(dict(code="PROPOSALS", items=[self.row]))
        self.assertEqual(p.id, self.pid)
        self.assertEqual(p.summary, r"a\u202eb")

    def test_dashboard_contract(self):
        self.assertEqual(set(DASH), set(CAT))
        self.assertEqual(DASH["zh-Hant"]["pending"], "待審提案")
        self.assertEqual(DASH["zh-Hans"]["pending"], "待审提案")
        e = dict(subject="one\u202etxt", unix_seconds=123, severity="Critical", proposal_id=self.pid)
        row = dict(alert_id=self.pid, category="IocHit", reason_code="IOC_HIT", summary_en="Fixture", evidence=e)
        def read(items):
            return self.reply(dict(code="RECENT_ALERTS", items=items), "recent-alerts")
        a, = read([row])
        self.assertEqual((a.proposal, a.severity, a.subject), (self.pid, "Critical", r"one\u202etxt"))
        for items in ([row]*101, [row,row], [dict(row, evidence=None)], [dict(row, category="???")],
                      [dict(row, evidence=dict(e, severity="bogus"))], [dict(row, evidence=dict(e, unix_seconds=True))]):
            with self.assertRaisesRegex(Problem, "IPC_INVALID_RESPONSE"):
                read(items)

    def test_chinese_scripts(self):
        for expected, tags in {
            "zh-Hans": ["zh-Hans", "zh-Hans-HK", "zh_CN.UTF-8", "zh_SG", "zh_CHS", "Chinese (Simplified)_China"],
            "zh-Hant": ["zh-Hant", "zh-Hant-CN", "zh_HK", "zh_TW", "zh_MO", "zh_CHT", "Chinese (Traditional)_Taiwan"],
        }.items():
            for tag in tags:
                with self.subTest(tag=tag):
                    self.assertEqual(choose(tag), expected)
        self.assertEqual(len({entry["name"] for entry in CAT.values()}), 16)

    def test_language_restart_and_override(self):
        with TemporaryDirectory() as folder, patch("language_pref.display_language", return_value="zh-Hant-HK"):
            path = Path(folder) / "console" / "language.txt"
            self.assertEqual(initial_language(None, path), "zh-Hant")
            remember(path, "zh-Hans")
            self.assertEqual(initial_language(None, path), "zh-Hans")
            self.assertEqual(initial_language("zh-Hant", path), "zh-Hant")
            self.assertEqual(initial_language(None, path), "zh-Hans")
            remember(path, "zh-Hant")
            self.assertEqual(initial_language(None, path), "zh-Hant")
            path.write_bytes(b"\xff")
            self.assertEqual(initial_language(None, path), "zh-Hant")

    def test_bad_list(self):
        for items in ([self.row, self.row], [dict(self.row, status="Approved")], [dict(self.row, proposal_id="x")],
                      [dict(self.row, summary_en=None)], [self.row] * 101, {}, None):
            with self.subTest(items=type(items)), self.assertRaisesRegex(Problem, "IPC_INVALID_RESPONSE"):
                self.reply(dict(code="PROPOSALS", items=items))

    def test_decision_reply(self):
        for action, code in [("approve", "PROPOSAL_APPROVED"), ("reject", "PROPOSAL_REJECTED")]:
            self.assertEqual(self.reply(dict(code=code, proposal_id=self.pid), action), code)
            with self.assertRaisesRegex(Problem, "IPC_INVALID_RESPONSE"):
                self.reply(dict(code=code, proposal_id=str(uuid4())), action)
        with self.assertRaisesRegex(Problem, "TARGET_DRIFT"):
            self.reply(dict(code="TARGET_DRIFT"), "approve", 1)

    def test_service_errors_are_not_connection_errors(self):
        for code in ("EXECUTION_FAILED", "INTERNAL_ERROR", "IPC_INVALID_PARAMS", "NETWORK_BUSY"):
            for catalog in CAT.values():
                self.assertNotEqual(catalog[ERROR[code]], catalog["offline"])
            with self.assertRaisesRegex(Problem, code):
                self.reply(dict(code=code), "approve", 1)
            proc = subprocess.CompletedProcess([], 1, b"", json.dumps(dict(code=code)).encode())
            with patch("bridge.subprocess.run", return_value=proc), self.assertRaisesRegex(Problem, code):
                self.agent.forensics("GetRuleStats")
        proc = subprocess.CompletedProcess([], 1, b"", b'{"code": "not-a-code"}')
        with patch("bridge.subprocess.run", return_value=proc), self.assertRaisesRegex(Problem, "IPC_INVALID_RESPONSE"):
            self.agent.forensics("GetRuleStats")
        deep = b"[" * 2000 + b"]" * 2000
        proc = subprocess.CompletedProcess([], 0, deep, b"")
        with patch("bridge.subprocess.run", return_value=proc), self.assertRaisesRegex(Problem, "IPC_INVALID_RESPONSE"):
            self.agent.forensics("GetRuleStats")

    def test_scope(self):
        with self.assertRaises(ValueError):
            Agent(Path("untrusted"), Path.cwd())
        with patch("bridge.subprocess.run") as run:
            for action, pid in [("restore", self.pid), ("approve", "../bad"), ("proposals", self.pid)]:
                with self.assertRaises((ValueError, Problem)):
                    self.agent.call(action, pid)
            run.assert_not_called()

    def test_io_errors(self):
        for failure, code in [(FileNotFoundError(), "CONSOLE_AGENT_UNAVAILABLE"), (subprocess.TimeoutExpired([], 12), "IPC_TIMEOUT")]:
            with patch("bridge.subprocess.run", side_effect=failure) as run, self.assertRaisesRegex(Problem, code):
                try:
                    self.agent.call("approve", self.pid)
                finally:
                    self.assertEqual(run.call_count, 1)

    def test_theme_detection_and_palette_parity(self):
        import console_theme
        self.assertEqual(set(console_theme.LIGHT), set(console_theme.DARK))
        with patch.dict("os.environ", {"SVALINN_CONSOLE_THEME": "dark"}):
            self.assertEqual(console_theme.detect_system_theme(), "dark")
            self.assertEqual(console_theme.palette()["mode"], "dark")
        with patch.dict("os.environ", {"SVALINN_CONSOLE_THEME": "light"}):
            self.assertEqual(console_theme.detect_system_theme(), "light")
            self.assertEqual(console_theme.palette()["mode"], "light")

    def test_dashboard_chart_aggregations(self):
        import charts
        from bridge import Alert
        self.assertEqual(charts.severity_slices(None), [])
        self.assertEqual(charts.severity_slices([]), [])
        self.assertEqual(charts.build_buckets([]), [])
        rows = [
            Alert("1", "YaraMatch", "R", "s", 1700000000, "Critical", "a", None),
            Alert("2", "IocHit", "R", "s", 1700000120, "High", "b", None),
            Alert("3", "Behavior", "R", "s", 1700000300, "Medium", "c", None),
            Alert("4", "Vulnerability", "R", "s", 1700000600, "Unknown", "d", None),
        ]
        self.assertEqual(charts.severity_slices(rows), [("Critical", 1), ("High", 1), ("Medium", 1), ("Low", 1)])
        buckets = charts.build_buckets(rows, count=12)
        self.assertEqual(len(buckets), 12)
        self.assertEqual(sum(b[1] for b in buckets), 4)
        self.assertEqual(sum(b[2] for b in buckets), 2)

    def test_scan_progress_states(self):
        from scan_page import scan_progress
        self.assertEqual(scan_progress(None), (0.0, "0%", "idle"))
        self.assertEqual(scan_progress({"state": "Running", "scanned_count": 32, "skipped_count": 0, "total_count": 100}), (0.32, "32%", "accent"))
        self.assertEqual(scan_progress({"state": "Running", "scanned_count": 100, "skipped_count": 0, "total_count": 100}), (0.99, "99%", "accent"))
        self.assertEqual(scan_progress({"state": "Running", "scanned_count": 12, "skipped_count": 0}), (None, "…", "accent"))
        self.assertEqual(scan_progress({"state": "Complete", "scanned_count": 10, "skipped_count": 0, "total_count": 10}), (1.0, "100%", "accent"))
        self.assertEqual(scan_progress({"state": "Complete", "scanned_count": 9, "skipped_count": 1, "total_count": 10}), (1.0, "100%", "warn"))
        self.assertEqual(scan_progress({"state": "Cancelled", "scanned_count": 25, "skipped_count": 0, "total_count": 100}), (0.25, "25%", "warn"))
        self.assertEqual(scan_progress({"state": "Failed", "scanned_count": 10, "skipped_count": 0, "total_count": 50}), (0.2, "20%", "decision"))

    def test_intel_catalog_and_bridge(self):
        from intel_strings import INTEL, KEYS
        self.assertEqual(set(INTEL), set(CAT))
        for lang, row in INTEL.items():
            self.assertEqual(set(row), set(KEYS), lang)
            for v in row.values():
                self.assertTrue(v.strip(), lang)
        proc = subprocess.CompletedProcess([], 0, b'{"code":"INTEL_STATUS","sequence":42}', b"")
        with patch("bridge.subprocess.run", return_value=proc):
            res = self.agent.intel("GetIntelStatus")
            self.assertEqual(res["sequence"], 42)
        with self.assertRaises(ValueError):
            self.agent.intel("UnknownMethod")

    def test_reject_with_false_positive_flag(self):
        proc = subprocess.CompletedProcess([], 0, json.dumps({"code": "PROPOSAL_REJECTED", "proposal_id": self.pid}).encode(), b"")
        with patch("bridge.subprocess.run", return_value=proc) as run:
            self.assertEqual(self.agent.call("reject", self.pid, false_positive=True), "PROPOSAL_REJECTED")
            cmd = run.call_args[0][0]
            self.assertIn("--false-positive", cmd)


if __name__ == "__main__":
    unittest.main()
