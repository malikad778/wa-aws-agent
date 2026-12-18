import os
import tempfile
import unittest

from agent.guardrails import (
    DailyRateLimiter,
    ReadOnlyState,
    check_command_safety,
    is_mutating_action,
    is_sender_allowed,
    redact_secrets,
)


class TestGuardrails(unittest.TestCase):
    def test_sender_allowlist(self):
        self.assertTrue(is_sender_allowed("123@lid", []))
        self.assertTrue(is_sender_allowed("123@lid", ["123@lid", "456@lid"]))
        self.assertFalse(is_sender_allowed("999@lid", ["123@lid"]))

    def test_blocked_commands(self):
        self.assertIsNotNone(check_command_safety("rm -rf /"))
        self.assertIsNotNone(check_command_safety("mkfs.ext4 /dev/sda1"))
        self.assertIsNotNone(check_command_safety("shutdown -h now"))
        self.assertIsNone(check_command_safety("systemctl status nginx"))

    def test_mutating_classification(self):
        self.assertEqual(is_mutating_action("read_file_on_instance", {"path": "/etc/hosts"})[0], False)
        self.assertEqual(is_mutating_action("write_file_on_instance", {"path": "/tmp/a", "instance_id": "i-1"})[0], True)
        self.assertEqual(is_mutating_action("write_file_with_rollback", {"path": "/tmp/a", "instance_id": "i-1"})[0], True)
        self.assertEqual(is_mutating_action("ec2_instance_action", {"action": "reboot", "instance_id": "i-1"})[0], True)
        self.assertEqual(is_mutating_action("run_ssm_shell", {"command": "ls -la /opt"})[0], False)
        self.assertEqual(is_mutating_action("run_ssm_shell", {"command": "systemctl restart nginx"})[0], True)

    def test_secrets_redaction(self):
        raw = "key=AKIAIOSFODNN7EXAMPLE password=supersecretpass Bearer abcdef123456"
        red = redact_secrets(raw)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", red)
        self.assertNotIn("supersecretpass", red)
        self.assertNotIn("abcdef123456", red)

    def test_readonly_state(self):
        with tempfile.TemporaryDirectory() as tmp:
            ro = ReadOnlyState(os.path.join(tmp, "ro.json"))
            self.assertFalse(ro.is_enabled())
            ro.set_enabled(True)
            self.assertTrue(ro.is_enabled())

    def test_daily_rate_and_cost_limiter(self):
        with tempfile.TemporaryDirectory() as tmp:
            rl = DailyRateLimiter(os.path.join(tmp, "rl.json"), daily_cap=10, daily_cost_cap_usd=0.01)
            self.assertTrue(rl.can_call()[0])
            rl.record_call(True, input_tokens=10000, output_tokens=5000)
            self.assertFalse(rl.can_call()[0])


if __name__ == "__main__":
    unittest.main()
