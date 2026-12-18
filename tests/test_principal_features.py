from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import os
import tempfile
import unittest

from agent.approvals import ApprovalStore
from agent.audit import AuditLogger
from agent.config import Settings
from agent.core import AwsSreAgent
from agent.drift import detect_drift, save_baseline
from agent.llm_adapters import BaseLLMAdapter
from agent.policy import evaluate_blast_radius


class NeverCalledLLM(BaseLLMAdapter):
    def chat_with_tools(self, system_prompt, messages, tools):
        raise AssertionError("LLM should NOT be called on deterministic fast-path!")


class FakeFastPathToolkit:
    def get_aws_cost_summary(self, days=30):
        return {"period": "2026-11-18 to 2026-12-18", "total_usd": 12.34, "top_services": [("EC2", 10.0)]}

    def check_security_posture(self, region=None):
        return {"region": "ap-south-1", "open_ssh_rdp_groups": []}

    def scan_all_regions_ec2(self):
        return [{"id": "i-1", "state": "running", "region": "ap-south-1"}]

    def list_amplify_apps(self, region=None):
        return [{"app_id": "a-1", "name": "pure-korea", "custom_domains": []}]


class TestPrincipalFeatures(unittest.TestCase):
    def test_hash_chained_audit_and_tamper_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "audit.jsonl")
            audit = AuditLogger(log_path)
            audit.log("prompt", {"task": "check ec2"}, sender="owner")
            audit.log("tool_call", {"tool": "list_ec2"}, sender="owner")
            ok, count, _ = audit.verify_chain()
            self.assertTrue(ok)
            self.assertEqual(count, 2)

            # Tamper with line 1
            lines = open(log_path, "r", encoding="utf-8").read().splitlines()
            obj = json.loads(lines[0])
            obj["payload"]["task"] = "tampered"
            lines[0] = json.dumps(obj)
            open(log_path, "w", encoding="utf-8").write("\n".join(lines) + "\n")

            ok2, line_no, _ = audit.verify_chain()
            self.assertFalse(ok2)
            self.assertEqual(line_no, 1)

    def test_blast_radius_policy(self):
        biz_hour = datetime(2026, 12, 18, 12, 0, tzinfo=timezone.utc)
        allowed, reason = evaluate_blast_radius(
            "ec2_instance_action",
            {"instance_id": "i-prod", "action": "stop"},
            instance_tags={"Env": "prod"},
            allow_prod_mutations=False,
            now_utc=biz_hour,
        )
        self.assertFalse(allowed)
        self.assertIn("Policy Blocked", reason)

        allowed_dev, _ = evaluate_blast_radius(
            "ec2_instance_action",
            {"instance_id": "i-dev", "action": "stop"},
            instance_tags={"Env": "dev"},
            now_utc=biz_hour,
        )
        self.assertTrue(allowed_dev)

    def test_drift_detection(self):
        with tempfile.TemporaryDirectory() as tmp:
            bpath = os.path.join(tmp, "baseline.json")
            save_baseline(bpath, {
                "ec2": [{"id": "i-1", "state": "running", "region": "ap-south-1"}],
                "amplify": [{"app_id": "a-1", "name": "pure-korea", "domains": []}],
                "open_ssh_rdp": [],
            })
            drifts = detect_drift(bpath, {
                "ec2": [{"id": "i-1", "state": "stopped", "region": "ap-south-1"}, {"id": "i-2", "state": "running", "region": "us-east-1"}],
                "amplify": [{"app_id": "a-1", "name": "pure-korea", "domains": []}],
                "open_ssh_rdp": ["sg-999:22"],
            })
            self.assertEqual(len(drifts["ec2"]), 2)
            self.assertEqual(len(drifts["security"]), 1)

    def test_deterministic_fast_path_zero_llm_calls(self):
        with tempfile.TemporaryDirectory() as tmp:
            settings = Settings(state_dir=tmp, audit_log_path=f"{tmp}/audit.jsonl")
            agent = AwsSreAgent(settings, llm=NeverCalledLLM(), toolkit=FakeFastPathToolkit())
            self.assertIn("$12.34", agent.run_task("!cost", sender="owner"))
            self.assertIn("Security OK", agent.run_task("!sec", sender="owner"))
            self.assertIn("Baseline saved", agent.run_task("!baseline", sender="owner"))
            self.assertIn("No infrastructure drift", agent.run_task("!drift", sender="owner"))
            self.assertIn("OK: Verified", agent.run_task("!verify-audit", sender="owner"))

    def test_concurrent_approval_store_no_corruption(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ApprovalStore(os.path.join(tmp, "approvals.json"))
            with ThreadPoolExecutor(max_workers=8) as pool:
                ids = list(pool.map(lambda i: store.create("run_ssm_shell", {"i": i}, f"cmd {i}"), range(16)))
            self.assertEqual(len(set(ids)), 16)
            self.assertEqual(len(store.list_pending()), 16)


if __name__ == "__main__":
    unittest.main()
