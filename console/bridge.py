"""Narrow adapter to the installed Svalinn client, not a second IPC implementation."""
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
from uuid import UUID


class Problem(Exception):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def identifier(value):
    try:
        if not isinstance(value, str) or str(UUID(value)) != value:
            raise ValueError
    except ValueError:
        raise Problem("IPC_INVALID_RESPONSE") from None
    return value


@dataclass(frozen=True)
class Proposal:
    id: str
    reason: str
    summary: str


def stable(value):
    return isinstance(value, str) and re.fullmatch(r"[A-Z][A-Z0-9_]{0,63}", value)


def literal(value):
    # Render control/bidi characters as visible escapes, never as UI instructions.
    return "".join(c if c.isprintable() else ascii(c)[1:-1] for c in value)


@dataclass(frozen=True)
class Alert:
    id: str
    category: str
    reason: str
    summary: str
    timestamp: int
    severity: str
    subject: str
    proposal: str | None


def read_alerts(obj):
    items = obj.get("items")
    if obj["code"] != "RECENT_ALERTS" or not isinstance(items, list) or len(items) > 100:
        raise ValueError
    rows = []
    for item in items:
        if not isinstance(item, dict) or not isinstance(e := item.get("evidence"), dict):
            raise ValueError
        if (item.get("category") not in ("IocHit", "YaraMatch", "Behavior", "Vulnerability")
                or not stable(item.get("reason_code"))
                or not isinstance(s := item.get("summary_en"), str) or not 1 <= len(s) <= 1024
                or not isinstance(name := e.get("subject"), str) or len(name) > 512
                or type(ts := e.get("unix_seconds")) is not int or not 0 <= ts <= 253402300799
                or e.get("severity") not in ("Unknown", "Info", "Low", "Medium", "High", "Critical")):
            raise ValueError
        pid = e.get("proposal_id")
        rows.append(Alert(identifier(item.get("alert_id")), item["category"], item["reason_code"], literal(s),
                          ts, e["severity"], literal(name), identifier(pid) if pid is not None else None))
    if len({r.id for r in rows}) != len(rows):
        raise ValueError
    return rows


class Agent:
    def __init__(self, exe, store):
        self.exe, self.store = Path(exe), Path(store)
        if not (self.exe.is_absolute() and self.store.is_absolute()):
            raise ValueError("absolute --agent and --store paths required")
        if os.name == "nt" and self.exe.suffix.lower() != ".exe":
            raise ValueError("--agent must name the trusted Svalinn .exe")

    def scan(self, method, **params):
        expected = {"StartScan":"SCAN_STARTED", "CancelScan":"SCAN_CANCEL_REQUESTED",
                    "GetScanProgress":"SCAN_PROGRESS", "GetSchedules":"SCHEDULES",
                    "UpsertSchedule":"SCHEDULE_SAVED", "DeleteSchedule":"SCHEDULE_DELETED"}
        return self._control("scan-control", expected, method, params)

    def forensics(self, method, **params):
        if method=="RejectProposal":
            return self.call("reject",params["proposal_id"])
        expected={"ListIncidents":"INCIDENTS","QueryTelemetry":"TELEMETRY","GetAttackChain":"ATTACK_CHAIN_TIMELINE","SetIncidentFeedback":"RULE_FEEDBACK","GetRuleStats":"RULE_FEEDBACK","GetHostIsolation":"HOST_CONTROL","IsolateHostNetwork":"HOST_PROPOSAL","RestoreHostNetwork":"HOST_PROPOSAL","ProposeAllowlist":"HOST_PROPOSAL","ConfirmHostAction":"HOST_ACTION_ACCEPTED","RunRestoreIntegrityDrill":"RESTORE_DRILL","GetRestoreDrill":"RESTORE_DRILL"}
        return self._control("forensics-control", expected, method, params)

    def intel(self, method, **params):
        expected = {
            "GetIntelStatus": "INTEL_STATUS",
            "ListThreats": "THREAT_LIST",
            "SaveIntelConfig": "INTEL_CONFIG_SAVED",
            "RunIntelUpdate": "INTEL_UPDATE_STARTED",
        }
        return self._control("intel-control", expected, method, params)

    def _control(self, subcommand, expected, method, params):
        if method not in expected:
            raise ValueError("unsupported control method")
        try:
            r = subprocess.run([str(self.exe), "--store", str(self.store), subcommand],
                               input=json.dumps(dict(method=method, params=params)).encode(),
                               capture_output=True, timeout=12, creationflags=getattr(subprocess,"CREATE_NO_WINDOW",0))
            obj=json.loads(r.stderr if r.returncode else r.stdout)
            if r.returncode:
                raise Problem(obj["code"] if stable(obj.get("code")) else "IPC_INVALID_RESPONSE")
            if obj.get("code") != expected[method]:
                raise ValueError
            return obj
        except subprocess.TimeoutExpired:
            raise Problem("IPC_TIMEOUT") from None
        except OSError:
            raise Problem("IPC_UNAVAILABLE") from None
        except (ValueError, KeyError, AttributeError, RecursionError):
            raise Problem("IPC_INVALID_RESPONSE") from None

    def call(self, action, pid=None, false_positive=False):
        if action not in ("proposals", "recent-alerts", "approve", "reject"):
            raise ValueError("unsupported action")
        args = [str(self.exe), "--store", str(self.store), action]
        if action in ("approve", "reject"):
            args.append(identifier(pid))
            if action == "reject" and false_positive:
                args.append("--false-positive")
        elif pid is not None:
            raise ValueError("unexpected id")
        try:
            r = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                               timeout=12, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        except subprocess.TimeoutExpired:
            raise Problem("IPC_TIMEOUT") from None
        except OSError:
            raise Problem("CONSOLE_AGENT_UNAVAILABLE") from None
        try:
            obj = json.loads((r.stderr if r.returncode else r.stdout).decode("utf-8"))
            if not isinstance(obj, dict) or not stable(obj.get("code")):
                raise ValueError
            if r.returncode:
                raise Problem(obj["code"])
            if action == "recent-alerts":
                return read_alerts(obj)
            if action in ("approve", "reject"):
                if obj["code"] != {"approve": "PROPOSAL_APPROVED", "reject": "PROPOSAL_REJECTED"}[action] or obj.get("proposal_id") != pid:
                    raise ValueError
                return obj["code"]
            if obj["code"] != "PROPOSALS" or not isinstance(obj.get("items"), list) or len(obj["items"]) > 100:
                raise ValueError
            rows = []
            for item in obj["items"]:
                if not isinstance(item, dict) or item.get("status") != "Pending" or not stable(item.get("reason_code")):
                    raise ValueError
                summary = item.get("summary_en")
                if not isinstance(summary, str) or not summary or len(summary) > 4096:
                    raise ValueError
                rows.append(Proposal(identifier(item.get("proposal_id")), item["reason_code"], literal(summary)))
            if len({p.id for p in rows}) != len(rows):
                raise ValueError
            return rows
        except (ValueError, RecursionError):
            raise Problem("IPC_INVALID_RESPONSE") from None
