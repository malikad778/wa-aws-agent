import json
import os
from typing import Any, Dict, List, Optional
import uuid

from agent.approvals import ApprovalStore
from agent.audit import AuditLogger
from agent.aws_tools import AwsToolkit, TOOL_SPECS
from agent.config import Settings
from agent.drift import capture_snapshot, detect_drift, save_baseline
from agent.guardrails import DailyRateLimiter, ReadOnlyState, is_mutating_action, is_sender_allowed, redact_secrets
from agent.llm_adapters import BaseLLMAdapter, BedrockAdapter, build_llm_adapter
from agent.memory import ConversationMemory
from agent.policy import evaluate_blast_radius

SYSTEM_PROMPT = (
    "You are an expert AWS & Linux SRE/Coding Agent controlled via chat. "
    "You have tools to inspect EC2 instances (single or all regions), Amplify apps, Route53/CloudFront, "
    "Cost Explorer, Security Groups, CloudWatch Logs, Lambda, ECS, RDS, S3, and read/write code with automatic .bak backups & rollback. "
    "IMPORTANT: When asked about Upwork Keepalive, Work Now, WhatsApp bridge, or 'check the logs', NEVER guess a Lambda log group in us-east-1. "
    "Instead, use run_ssm_shell on the running EC2 instance in ap-south-1 (e.g. i-0c3afae1070382ebe) to inspect "
    "/opt/upwork-keepalive/worker.log, /opt/upwork-keepalive-p2/worker.log, /opt/upwork-keepalive/watchdog.log, and /opt/whatsapp-bridge/bridge.log. "
    "When asked about sites, apps, services, or scripts running on the account, ALWAYS call list_ec2_instances AND list_amplify_apps first, "
    "then run ONE fast discovery command on EACH running SSM-online instance: "
    "\"systemctl list-units --type=service --state=running --no-pager | grep -vE 'systemd|dbus|snap|ssh|cron|getty|rsyslog|amazon-ssm|polkit|udisks|accounts|networkd|resolved|timesyncd|user@'; "
    "echo '---NGINX---'; grep -rn 'server_name' /etc/nginx/ 2>/dev/null; "
    "echo '---DOCKER---'; docker ps --format '{{.Names}} ({{.Status}})' 2>/dev/null; "
    "echo '---PROCS---'; ps -eo pid,cmd --no-headers | grep -E 'python|node|gunicorn|uvicorn|next' | grep -v grep\". "
    "Keep your final reply concise, accurate, and factual."
)


class AwsSreAgent:
    def __init__(self, settings: Settings, llm: BaseLLMAdapter = None, toolkit: AwsToolkit = None):
        self.settings = settings
        self.llm = llm or build_llm_adapter(settings)
        self.toolkit = toolkit or AwsToolkit(default_region=settings.aws_region, assume_role_arn=settings.assume_role_arn)
        self.rate_limiter = DailyRateLimiter(
            os.path.join(settings.state_dir, "rate_limit.json"),
            settings.daily_llm_call_cap,
            settings.daily_cost_cap_usd,
        )
        self.approvals = ApprovalStore(os.path.join(settings.state_dir, "approvals.json"), settings.approval_ttl_seconds)
        self.readonly = ReadOnlyState(os.path.join(settings.state_dir, "readonly.json"))
        self.memory = ConversationMemory(os.path.join(settings.state_dir, "memory.json"), settings.memory_turns)
        self.baseline_path = os.path.join(settings.state_dir, "baseline.json")
        self.audit = AuditLogger(settings.audit_log_path, settings.audit_s3_bucket, settings.aws_region)

    def _execute_tool(self, name: str, inp: Dict[str, Any]) -> Any:
        fn = getattr(self.toolkit, name, None)
        if not fn:
            return {"error": f"Unknown tool: {name}"}
        return fn(**inp)

    def _get_instance_tags(self, instance_id: str, region: Optional[str] = None) -> Dict[str, str]:
        if not instance_id:
            return {}
        try:
            for inst in self.toolkit.list_ec2_instances(region=region):
                if inst.get("id") == instance_id:
                    return inst.get("tags") or ({"Name": inst["name"]} if inst.get("name") else {})
        except Exception:
            pass
        return {}

    def _fast_path(self, task: str, sender: str, req_id: str) -> Optional[str]:
        cmd = task.strip().lower()
        if cmd == "!cost":
            res = self.toolkit.get_aws_cost_summary()
            self.audit.log("fast_path", {"req_id": req_id, "cmd": "!cost"}, sender=sender)
            return f"AWS Cost ({res['period']}): ${res['total_usd']}\nTop: {json.dumps(res['top_services'][:5])}"
        if cmd == "!sec":
            res = self.toolkit.check_security_posture()
            self.audit.log("fast_path", {"req_id": req_id, "cmd": "!sec"}, sender=sender)
            groups = res.get("open_ssh_rdp_groups", [])
            return "Security OK: No 0.0.0.0/0 SSH/RDP groups." if not groups else f"Open 0.0.0.0/0 SSH/RDP:\n{json.dumps(groups, indent=2)}"
        if cmd == "!inventory":
            ec2 = self.toolkit.scan_all_regions_ec2()
            amp = self.toolkit.list_amplify_apps()
            self.audit.log("fast_path", {"req_id": req_id, "cmd": "!inventory"}, sender=sender)
            return f"EC2 ({len(ec2)}): {json.dumps(ec2)}\nAmplify ({len(amp)}): {json.dumps(amp)}"
        if cmd == "!baseline":
            snap = capture_snapshot(self.toolkit)
            save_baseline(self.baseline_path, snap)
            self.audit.log("fast_path", {"req_id": req_id, "cmd": "!baseline"}, sender=sender)
            return f"Baseline saved ({len(snap['ec2'])} EC2, {len(snap['amplify'])} Amplify, {len(snap['open_ssh_rdp'])} open SGs)."
        if cmd == "!drift":
            snap = capture_snapshot(self.toolkit)
            drifts = detect_drift(self.baseline_path, snap)
            self.audit.log("fast_path", {"req_id": req_id, "cmd": "!drift"}, sender=sender)
            if "error" in drifts:
                return drifts["error"][0]
            flat = drifts["ec2"] + drifts["amplify"] + drifts["security"]
            return "No infrastructure drift detected." if not flat else "Infrastructure Drift Detected:\n" + "\n".join(flat)
        if cmd == "!verify-audit":
            ok, count, msg = self.audit.verify_chain()
            return f"{'OK' if ok else 'ALERT'}: {msg}"
        return None

    def _format_tool_result_msg(self, tool_calls_and_results: List[Dict[str, Any]]) -> Dict[str, Any]:
        return {
            "role": "user",
            "content": [
                {
                    "toolResult": {
                        "toolUseId": item["id"],
                        "content": [{"json": item["result"] if isinstance(item["result"], dict) else {"result": item["result"]}}],
                    }
                }
                for item in tool_calls_and_results
            ],
        }

    def run_task(self, task: str, sender: str = "") -> str:
        req_id = uuid.uuid4().hex[:8]
        if not is_sender_allowed(sender, self.settings.allowed_senders):
            self.audit.log("unauthorized_sender", {"req_id": req_id, "task": task}, sender=sender)
            return "Unauthorized sender."

        fast = self._fast_path(task, sender, req_id)
        if fast is not None:
            return redact_secrets(fast)

        ok, reason = self.rate_limiter.can_call()
        if not ok:
            return reason

        self.audit.log("prompt", {"req_id": req_id, "task": task}, sender=sender)
        is_bedrock = isinstance(self.llm, BedrockAdapter) or self.settings.llm_provider == "bedrock"

        messages: List[Dict[str, Any]] = []
        for turn in self.memory.get_history(sender):
            messages.append({"role": "user", "content": [{"text": turn["user"]}] if is_bedrock else turn["user"]})
            messages.append({"role": "assistant", "content": [{"text": turn["assistant"]}] if is_bedrock else turn["assistant"]})
        messages.append({"role": "user", "content": [{"text": task}] if is_bedrock else task})

        for _ in range(self.settings.max_steps):
            try:
                resp = self.llm.chat_with_tools(SYSTEM_PROMPT, messages, TOOL_SPECS)
                usage = resp.get("usage") or {}
                self.rate_limiter.record_call(True, usage.get("input_tokens", 0), usage.get("output_tokens", 0))
            except Exception as e:
                self.rate_limiter.record_call(False)
                self.audit.log("llm_error", {"req_id": req_id, "error": str(e)}, sender=sender)
                return f"LLM error: {e}"

            messages.append(resp["raw_assistant_msg"])
            tool_calls = resp.get("tool_calls") or []
            if not tool_calls:
                reply = redact_secrets(resp.get("text") or "Done.")
                self.memory.append(sender, task, reply)
                return reply

            results_batch: List[Dict[str, Any]] = []
            for tc in tool_calls:
                name, inp = tc["name"], tc.get("input", {})
                mutating, summary = is_mutating_action(name, inp)
                if mutating and self.readonly.is_enabled():
                    self.audit.log("readonly_blocked", {"req_id": req_id, "tool": name, "summary": summary}, sender=sender)
                    return f"Read-Only Mode is ON. Blocked mutating action: {summary}"

                if mutating:
                    tags = self._get_instance_tags(inp.get("instance_id", ""), inp.get("region"))
                    allowed, policy_note = evaluate_blast_radius(name, inp, tags, self.settings.allow_prod_mutations)
                    if not allowed:
                        self.audit.log("policy_blocked", {"req_id": req_id, "tool": name, "reason": policy_note}, sender=sender)
                        return policy_note
                    if policy_note:
                        summary = f"{policy_note} {summary}"

                if mutating and self.settings.require_approval:
                    diff_preview = ""
                    if name in ("write_file_on_instance", "write_file_with_rollback"):
                        diff_preview = self.toolkit.preview_file_diff(inp["instance_id"], inp["path"], inp["content"], region=inp.get("region"))
                    aid = self.approvals.create(name, inp, summary, diff_preview=diff_preview, sender=sender)
                    self.audit.log("approval_requested", {"req_id": req_id, "id": aid, "tool": name, "summary": summary}, sender=sender)
                    msg = f"Approval Required [{aid}]:\n{summary}"
                    if diff_preview:
                        msg += f"\n\nDiff Preview:\n{diff_preview}"
                    msg += f"\n\nReply `!approve {aid}` to execute or `!reject {aid}` to cancel."
                    self.memory.append(sender, task, f"Requested approval [{aid}]: {summary}")
                    return msg

                self.audit.log("tool_call", {"req_id": req_id, "tool": name, "input": inp}, sender=sender)
                try:
                    res = self._execute_tool(name, inp)
                except Exception as e:
                    res = {"error": str(e)}
                results_batch.append({"id": tc["id"], "result": res})

            if is_bedrock:
                messages.append(self._format_tool_result_msg(results_batch))
            else:
                for item in results_batch:
                    messages.append({"role": "tool", "tool_call_id": item["id"], "content": json.dumps(item["result"], default=str)})

        return f"Reached max {self.settings.max_steps} steps."

    def diagnose_alarm(self, alarm_payload: Dict[str, Any]) -> str:
        alarm_name = alarm_payload.get("AlarmName", "UnknownAlarm")
        reason = alarm_payload.get("NewStateReason", "")
        prompt = (
            f"CloudWatch Alarm triggered: {alarm_name}. Reason: {reason}. "
            "Run read-only diagnostics (EC2 status, recent logs, disk/memory/services) and propose a safe fix."
        )
        return self.run_task(prompt, sender="cloudwatch-alarm")

    def approve(self, approval_id: str, sender: str = "") -> str:
        if not is_sender_allowed(sender, self.settings.allowed_senders):
            return "Unauthorized sender."
        if self.readonly.is_enabled():
            return "Read-Only Mode is ON. Disable with `!readonly off` before approving."
        item = self.approvals.pop(approval_id)
        if not item:
            return f"No pending approval found for ID '{approval_id}' (or it expired)."
        try:
            res = self._execute_tool(item["tool_name"], item["tool_input"])
            self.audit.log("approval_executed", {"id": approval_id, "tool": item["tool_name"], "result": res}, sender=sender)
            return redact_secrets(f"Executed [{approval_id}] ({item['summary']}):\n{json.dumps(res, indent=2, default=str)[:2500]}")
        except Exception as e:
            self.audit.log("approval_error", {"id": approval_id, "error": str(e)}, sender=sender)
            return f"Execution failed for [{approval_id}]: {e}"

    def reject(self, approval_id: str, sender: str = "") -> str:
        if not is_sender_allowed(sender, self.settings.allowed_senders):
            return "Unauthorized sender."
        item = self.approvals.pop(approval_id)
        if not item:
            return f"No pending approval found for ID '{approval_id}'."
        self.audit.log("approval_rejected", {"id": approval_id, "summary": item["summary"]}, sender=sender)
        return f"Cancelled [{approval_id}] ({item['summary']})."

    def list_pending(self) -> str:
        items = self.approvals.list_pending()
        if not items:
            return "No pending approvals."
        return "\n".join(f"• [{i['id']}] {i['summary']}" for i in items)
