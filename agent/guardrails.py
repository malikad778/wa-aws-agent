from datetime import datetime, timezone
import json
import os
import re
from typing import Dict, List, Optional, Tuple

BLOCKED_PATTERNS = [
    r"rm\s+-rf\s+/(?:\s|$|\*)",
    r"\bmkfs\b",
    r"\bdd\s+if=",
    r":\(\)\s*\{",
    r"\bshutdown\b",
    r"\bhalt\b",
    r"\bpoweroff\b",
    r">\s*/dev/sd[a-z]",
]

MUTATING_SHELL_PATTERNS = [
    r"\brm\s+",
    r"\bmv\s+",
    r"\bcp\s+",
    r"\bchmod\s+",
    r"\bchown\s+",
    r"\bsystemctl\s+(restart|stop|start|reload|enable|disable)\b",
    r"\bdocker\s+(rm|stop|restart|kill|run|compose\s+up|compose\s+down)\b",
    r"\b(apt|apt-get|yum|dnf|pip|pip3|npm)\s+(install|remove|purge|uninstall|upgrade)\b",
    r"\bsed\s+-i\b",
    r"\btee\s+",
    r"(?<![0-9])>(?!=)",
]

SECRET_PATTERNS = [
    (re.compile(r"AKIA[0-9A-Z]{16}"), "[REDACTED_AWS_KEY]"),
    (re.compile(r"(?i)(aws_secret_access_key|secret|password|passwd|api_key|token)\s*[:=]\s*['\"]?([^\s'\"]{8,})['\"]?"), r"\1=[REDACTED]"),
    (re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]+=*"), "Bearer [REDACTED_TOKEN]"),
    (re.compile(r"-----BEGIN [A-Z ]+ PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+ PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
]


def redact_secrets(text: str) -> str:
    if not text:
        return text
    out = text
    for pat, repl in SECRET_PATTERNS:
        out = pat.sub(repl, out)
    return out


def is_sender_allowed(sender: str, allowed_senders: List[str]) -> bool:
    if not allowed_senders:
        return True
    norm = sender.strip().lower()
    return any(norm == a.strip().lower() for a in allowed_senders)


def check_command_safety(command: str) -> Optional[str]:
    low = command.lower()
    for pat in BLOCKED_PATTERNS:
        if re.search(pat, low):
            return f"Blocked dangerous command matching pattern: {pat}"
    return None


def is_mutating_action(tool_name: str, tool_input: Dict) -> Tuple[bool, str]:
    if tool_name in ("write_file_on_instance", "write_file_with_rollback"):
        return True, f"Write file {tool_input.get('path', '')} on {tool_input.get('instance_id', '')}"
    if tool_name == "ec2_instance_action":
        return True, f"EC2 {tool_input.get('action', '')} on {tool_input.get('instance_id', '')}"
    if tool_name == "run_ssm_shell":
        cmd = tool_input.get("command", "")
        for pat in MUTATING_SHELL_PATTERNS:
            if re.search(pat, cmd):
                return True, f"Mutating shell command on {tool_input.get('instance_id', '')}: {cmd[:120]}"
    return False, ""


from agent.state_io import locked_update_json


class ReadOnlyState:
    def __init__(self, state_path: str):
        self.state_path = state_path

    def is_enabled(self) -> bool:
        res = locked_update_json(self.state_path, lambda: {"readonly": False}, lambda d: d)
        return bool(res.get("readonly", False))

    def set_enabled(self, enabled: bool) -> None:
        locked_update_json(self.state_path, dict, lambda _: {"readonly": bool(enabled)})


class DailyRateLimiter:
    def __init__(self, state_path: str, daily_cap: int, daily_cost_cap_usd: float = 2.0):
        self.state_path = state_path
        self.daily_cap = daily_cap
        self.daily_cost_cap_usd = daily_cost_cap_usd

    def _today(self) -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")

    def _fresh(self) -> Dict:
        return {"date": self._today(), "calls": 0, "cost_usd": 0.0, "consecutive_errors": 0}

    def can_call(self) -> Tuple[bool, str]:
        today = self._today()
        data = locked_update_json(
            self.state_path,
            self._fresh,
            lambda d: d if d.get("date") == today else self._fresh(),
        )
        if data.get("calls", 0) >= self.daily_cap:
            return False, f"Daily LLM call cap ({self.daily_cap}) reached for {today}."
        if data.get("cost_usd", 0.0) >= self.daily_cost_cap_usd:
            return False, f"Daily LLM cost cap (${self.daily_cost_cap_usd:.2f}) reached for {today}."
        return True, ""

    def record_call(self, success: bool = True, input_tokens: int = 0, output_tokens: int = 0) -> float:
        today = self._today()
        est_cost = (input_tokens * 0.0000008) + (output_tokens * 0.0000032)

        def _upd(d: Dict) -> Dict:
            cur = d if d.get("date") == today else self._fresh()
            cur["calls"] = cur.get("calls", 0) + 1
            cur["cost_usd"] = round(cur.get("cost_usd", 0.0) + est_cost, 6)
            cur["consecutive_errors"] = 0 if success else cur.get("consecutive_errors", 0) + 1
            return cur

        locked_update_json(self.state_path, self._fresh, _upd)
        return est_cost
