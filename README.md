# wa-aws-agent

Self-hosted **WhatsApp / Telegram → LLM (Amazon Bedrock Nova Pro / OpenAI / Ollama) → AWS SSM** SRE & Coding Agent with human-in-the-loop approvals, unified diff previews, and immutable audit logging.

## Architecture

```mermaid
flowchart LR
    U["User (WhatsApp / Telegram)"] -->|"!ai / !approve / !reject"| B["Chat Bridge (Baileys / Telegram)"]
    B -->|"CLI"| A["AwsSreAgent (Python)"]
    A -->|"Guardrails & Rate Limit"| G["ApprovalStore & AuditLogger"]
    A -->|"Tool-Use Loop"| L["LLM Adapter (Bedrock / OpenAI / Ollama)"]
    A -->|"Keyless SSM / Boto3"| AWS["AWS Account (EC2, SSM, CW Logs, Lambda, ECS, RDS, S3)"]
```

## Features

1. **Human-in-the-Loop Approval Gate (`!approve <id>` / `!reject <id>`)**: Read-only commands execute immediately; mutating actions (`write_file_on_instance`, `ec2_instance_action`, destructive/mutating shell commands) pause with a unified diff or command preview.
2. **Full Audit Trail & Unified Diffs**: Every prompt, tool call, approval, and `diff -u` is logged to `audit.jsonl` (with optional AES-256 S3 sync).
3. **Multi-Region & Multi-Service AWS Tools**: EC2, SSM Shell, File Read/Write (with `.bak` backups), CloudWatch Logs, Lambda, ECS, RDS, and S3.
4. **Pluggable LLM & Chat Adapters**: Swap between **Amazon Bedrock** (`apac.amazon.nova-pro-v1:0`), **OpenAI**, or **Ollama**, and **WhatsApp (Baileys)** or **Telegram**.
5. **Security & Cost Guardrails**: Sender allowlist, dangerous-command blocker, and daily LLM call cap.
6. **One-Command IaC & Docker**: Includes `Dockerfile`, `docker-compose.yml`, and `infra/terraform/` for least-privilege IAM provisioning.

## Quickstart

```bash
cp .env.example .env
# 1. Provision IAM role (optional)
cd infra/terraform && terraform init && terraform apply

# 2. Run with Docker Compose
docker compose up -d --build
```

## Chat Commands

| Command | Description |
| :--- | :--- |
| `!ai <task>` | Run an autonomous multi-step AWS/SRE/coding task |
| `!pending` | List pending mutating actions awaiting approval |
| `!approve <id>` | Execute a pending mutating action |
| `!reject <id>` | Cancel a pending mutating action |
| `!delete` / `!clear` | Delete tracked bot/command messages from WhatsApp (`deleteForMe`) |

## Running Tests

```bash
python -m unittest discover -s tests -v
```
