import json
import os
import tempfile
import unittest

from agent.approvals import ApprovalStore
from agent.audit import AuditLogger, compute_unified_diff


class TestApprovalsAndAudit(unittest.TestCase):
    def test_approval_lifecycle(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = ApprovalStore(os.path.join(tmp, "approvals.json"), ttl_seconds=60)
            aid = store.create("write_file_on_instance", {"path": "/tmp/x"}, "Write /tmp/x", diff_preview="+hello")
            self.assertEqual(len(store.list_pending()), 1)
            popped = store.pop(aid)
            self.assertIsNotNone(popped)
            self.assertEqual(popped["tool_name"], "write_file_on_instance")
            self.assertEqual(len(store.list_pending()), 0)

    def test_unified_diff_and_audit_log(self):
        diff = compute_unified_diff("a=1\n", "a=2\n", "/opt/app.py")
        self.assertIn("-a=1", diff)
        self.assertIn("+a=2", diff)

        with tempfile.TemporaryDirectory() as tmp:
            log_path = os.path.join(tmp, "audit.jsonl")
            logger = AuditLogger(log_path)
            logger.log("prompt", {"task": "check ec2"}, sender="user1")
            with open(log_path, "r", encoding="utf-8") as f:
                row = json.loads(f.readline())
            self.assertEqual(row["event"], "prompt")
            self.assertEqual(row["sender"], "user1")


if __name__ == "__main__":
    unittest.main()
