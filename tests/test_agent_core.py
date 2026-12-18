import tempfile
import unittest

from agent.config import Settings
from agent.core import AwsSreAgent
from agent.llm_adapters import BaseLLMAdapter


class FakeLLM(BaseLLMAdapter):
    def __init__(self, responses):
        self.responses = list(responses)

    def chat_with_tools(self, system_prompt, messages, tools):
        return self.responses.pop(0)


class FakeToolkit:
    def __init__(self):
        self.written = []

    def list_ec2_instances(self, region=None):
        return [{"id": "i-123", "name": "web", "state": "running", "ssm_online": True}]

    def preview_file_diff(self, instance_id, path, content, region=None):
        return f"--- a{path}\n+++ b{path}\n+new_line\n"

    def write_file_on_instance(self, instance_id, path, content, region=None):
        self.written.append((instance_id, path, content))
        return {"status": "Success", "stdout": "WROTE_OK"}


class TestAgentCore(unittest.TestCase):
    def test_readonly_memory_and_approval_gate_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            settings = Settings(
                state_dir=tmp,
                audit_log_path=f"{tmp}/audit.jsonl",
                require_approval=True,
                allowed_senders=["owner@lid"],
            )
            llm = FakeLLM([
                {"text": "", "tool_calls": [{"id": "1", "name": "list_ec2_instances", "input": {}}], "raw_assistant_msg": {"role": "assistant", "content": []}, "usage": {"input_tokens": 10, "output_tokens": 5}},
                {"text": "Found 1 running instance: i-123.", "tool_calls": [], "raw_assistant_msg": {"role": "assistant", "content": [{"text": "Found 1 running instance: i-123."}]}, "usage": {"input_tokens": 10, "output_tokens": 5}},
            ])
            tk = FakeToolkit()
            agent = AwsSreAgent(settings, llm=llm, toolkit=tk)

            self.assertEqual(agent.run_task("list ec2", sender="stranger@lid"), "Unauthorized sender.")
            out = agent.run_task("list ec2", sender="owner@lid")
            self.assertIn("i-123", out)
            self.assertEqual(len(agent.memory.get_history("owner@lid")), 1)

            # Read-only mode blocks mutating actions
            agent.readonly.set_enabled(True)
            agent.llm = FakeLLM([
                {"text": "", "tool_calls": [{"id": "2", "name": "write_file_on_instance", "input": {"instance_id": "i-123", "path": "/opt/a.py", "content": "print(1)"}}], "raw_assistant_msg": {"role": "assistant", "content": []}, "usage": {}},
            ])
            ro_msg = agent.run_task("update /opt/a.py", sender="owner@lid")
            self.assertIn("Read-Only Mode is ON", ro_msg)
            agent.readonly.set_enabled(False)

            # Approval gate -> !approve
            agent.llm = FakeLLM([
                {"text": "", "tool_calls": [{"id": "3", "name": "write_file_on_instance", "input": {"instance_id": "i-123", "path": "/opt/a.py", "content": "print(1)"}}], "raw_assistant_msg": {"role": "assistant", "content": []}, "usage": {}},
            ])
            gate_msg = agent.run_task("update /opt/a.py", sender="owner@lid")
            self.assertIn("Approval Required", gate_msg)
            self.assertIn("+new_line", gate_msg)
            self.assertEqual(len(tk.written), 0)

            aid = agent.approvals.list_pending()[0]["id"]
            exec_msg = agent.approve(aid, sender="owner@lid")
            self.assertIn("WROTE_OK", exec_msg)
            self.assertEqual(len(tk.written), 1)


if __name__ == "__main__":
    unittest.main()
