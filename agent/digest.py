from agent.config import Settings
from agent.core import AwsSreAgent


def generate_daily_digest() -> str:
    agent = AwsSreAgent(Settings())
    return agent.run_task(
        "Generate a concise daily AWS health & cost digest: "
        "1) EC2 instances across all regions, 2) Amplify apps, 3) Open 0.0.0.0/0 SSH/RDP security groups, "
        "4) Last 30 days AWS Cost Explorer summary.",
        sender="system-digest",
    )


if __name__ == "__main__":
    print(generate_daily_digest())
