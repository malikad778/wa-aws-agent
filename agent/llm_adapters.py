from abc import ABC, abstractmethod
import json
import re
from typing import Any, Dict, List
import urllib.request

from agent.config import Settings


class BaseLLMAdapter(ABC):
    @abstractmethod
    def chat_with_tools(self, system_prompt: str, messages: List[Dict[str, Any]], tools: List[Dict[str, Any]]) -> Dict[str, Any]:
        """Return {'text': str, 'tool_calls': [...], 'raw_assistant_msg': Any, 'usage': {'input_tokens': int, 'output_tokens': int}}."""


def _strip_thinking(text: str) -> str:
    return re.sub(r"<thinking>.*?</thinking>", "", text, flags=re.S).strip()


class BedrockAdapter(BaseLLMAdapter):
    def __init__(self, model_id: str, region: str):
        import boto3
        self.model_id = model_id
        self.client = boto3.client("bedrock-runtime", region_name=region)

    def chat_with_tools(self, system_prompt: str, messages: List[Dict[str, Any]], tools: List[Dict[str, Any]]) -> Dict[str, Any]:
        bedrock_tools = [
            {"toolSpec": {"name": t["name"], "description": t["description"], "inputSchema": {"json": t["parameters"]}}}
            for t in tools
        ]
        resp = self.client.converse(
            modelId=self.model_id,
            system=[{"text": system_prompt}],
            messages=messages,
            toolConfig={"tools": bedrock_tools},
            inferenceConfig={"maxTokens": 1500, "temperature": 0.1},
        )
        msg = resp["output"]["message"]
        usage = resp.get("usage", {})
        texts = [c["text"] for c in msg.get("content", []) if "text" in c]
        tool_calls = [
            {"id": c["toolUse"]["toolUseId"], "name": c["toolUse"]["name"], "input": c["toolUse"].get("input", {})}
            for c in msg.get("content", [])
            if "toolUse" in c
        ]
        return {
            "text": _strip_thinking("\n".join(texts)),
            "tool_calls": tool_calls,
            "raw_assistant_msg": msg,
            "usage": {"input_tokens": usage.get("inputTokens", 0), "output_tokens": usage.get("outputTokens", 0)},
        }


class OpenAIAdapter(BaseLLMAdapter):
    def __init__(self, api_key: str, model: str, base_url: str = "https://api.openai.com/v1"):
        self.api_key = api_key
        self.model = model
        self.base_url = base_url.rstrip("/")

    def chat_with_tools(self, system_prompt: str, messages: List[Dict[str, Any]], tools: List[Dict[str, Any]]) -> Dict[str, Any]:
        oai_tools = [{"type": "function", "function": t} for t in tools]
        payload = {
            "model": self.model,
            "messages": [{"role": "system", "content": system_prompt}] + messages,
            "tools": oai_tools,
            "temperature": 0.1,
        }
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "Authorization": f"Bearer {self.api_key}"},
        )
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.loads(r.read().decode("utf-8"))
        msg = data["choices"][0]["message"]
        usage = data.get("usage", {})
        tool_calls = [
            {"id": tc["id"], "name": tc["function"]["name"], "input": json.loads(tc["function"].get("arguments") or "{}")}
            for tc in (msg.get("tool_calls") or [])
        ]
        return {
            "text": (msg.get("content") or "").strip(),
            "tool_calls": tool_calls,
            "raw_assistant_msg": msg,
            "usage": {"input_tokens": usage.get("prompt_tokens", 0), "output_tokens": usage.get("completion_tokens", 0)},
        }


class OllamaAdapter(BaseLLMAdapter):
    def __init__(self, base_url: str, model: str):
        self.base_url = base_url.rstrip("/")
        self.model = model

    def chat_with_tools(self, system_prompt: str, messages: List[Dict[str, Any]], tools: List[Dict[str, Any]]) -> Dict[str, Any]:
        oai_tools = [{"type": "function", "function": t} for t in tools]
        payload = {
            "model": self.model,
            "messages": [{"role": "system", "content": system_prompt}] + messages,
            "tools": oai_tools,
            "stream": False,
        }
        req = urllib.request.Request(
            f"{self.base_url}/api/chat",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=90) as r:
            data = json.loads(r.read().decode("utf-8"))
        msg = data.get("message", {})
        tool_calls = [
            {"id": f"ollama_{idx}", "name": tc.get("function", {}).get("name", ""), "input": tc.get("function", {}).get("arguments") or {}}
            for idx, tc in enumerate(msg.get("tool_calls") or [])
        ]
        return {
            "text": (msg.get("content") or "").strip(),
            "tool_calls": tool_calls,
            "raw_assistant_msg": msg,
            "usage": {"input_tokens": data.get("prompt_eval_count", 0), "output_tokens": data.get("eval_count", 0)},
        }


def build_llm_adapter(settings: Settings) -> BaseLLMAdapter:
    if settings.llm_provider == "openai":
        return OpenAIAdapter(settings.openai_api_key, settings.openai_model, settings.openai_base_url)
    if settings.llm_provider == "ollama":
        return OllamaAdapter(settings.ollama_url, settings.ollama_model)
    return BedrockAdapter(settings.bedrock_model_id, settings.aws_region)
