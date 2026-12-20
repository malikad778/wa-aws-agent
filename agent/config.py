from dataclasses import dataclass, field
import os
from typing import List


def _parse_csv(val: str) -> List[str]:
    return [x.strip() for x in val.split(",") if x.strip()]


@dataclass
class Settings:
    aws_region: str = os.getenv("AWS_REGION", "ap-south-1")
    assume_role_arn: str = os.getenv("AWS_ASSUME_ROLE_ARN", "")
    llm_provider: str = os.getenv("LLM_PROVIDER", "bedrock").lower()
    bedrock_model_id: str = os.getenv("BEDROCK_MODEL_ID", "qwen.qwen3-coder-480b-a35b-v1:0")
    openai_api_key: str = os.getenv("OPENAI_API_KEY", "")
    openai_model: str = os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    openai_base_url: str = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1")
    ollama_url: str = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434")
    ollama_model: str = os.getenv("OLLAMA_MODEL", "qwen2.5-coder:14b")

    max_steps: int = int(os.getenv("MAX_STEPS", "10"))
    daily_llm_call_cap: int = int(os.getenv("DAILY_LLM_CALL_CAP", "100"))
    daily_cost_cap_usd: float = float(os.getenv("DAILY_COST_CAP_USD", "2.0"))
    require_approval: bool = os.getenv("REQUIRE_APPROVAL", "true").lower() in ("1", "true", "yes")
    allow_prod_mutations: bool = os.getenv("ALLOW_PROD_MUTATIONS", "false").lower() in ("1", "true", "yes")
    approval_ttl_seconds: int = int(os.getenv("APPROVAL_TTL_SECONDS", "600"))
    memory_turns: int = int(os.getenv("MEMORY_TURNS", "8"))

    state_dir: str = os.getenv("WA_AGENT_STATE_DIR", "/opt/wa-aws-agent/state")
    audit_log_path: str = os.getenv("AUDIT_LOG_PATH", "/opt/wa-aws-agent/state/audit.jsonl")
    audit_s3_bucket: str = os.getenv("AUDIT_S3_BUCKET", "")
    allowed_senders: List[str] = field(default_factory=lambda: _parse_csv(os.getenv("ALLOWED_SENDERS", "")))
