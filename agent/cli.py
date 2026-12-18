import argparse
import sys

from agent.config import Settings
from agent.core import AwsSreAgent


def main() -> int:
    parser = argparse.ArgumentParser(description="wa-aws-agent CLI")
    parser.add_argument("--task", type=str, help="Natural language AWS/SRE task")
    parser.add_argument("--approve", type=str, help="Approve pending action ID")
    parser.add_argument("--reject", type=str, help="Reject pending action ID")
    parser.add_argument("--pending", action="store_true", help="List pending approvals")
    parser.add_argument("--readonly", choices=["on", "off"], help="Toggle read-only mode")
    parser.add_argument("--clear-memory", action="store_true", help="Clear conversation memory for sender")
    parser.add_argument("--sender", type=str, default="", help="Sender JID/ID for allowlist & audit")
    args = parser.parse_args()

    agent = AwsSreAgent(Settings())
    if args.readonly:
        agent.readonly.set_enabled(args.readonly == "on")
        print(f"Read-Only Mode is now {args.readonly.upper()}.")
        return 0
    if args.clear_memory:
        agent.memory.clear(args.sender)
        print("Conversation memory cleared.")
        return 0
    if args.pending:
        print(agent.list_pending())
        return 0
    if args.approve:
        print(agent.approve(args.approve, sender=args.sender))
        return 0
    if args.reject:
        print(agent.reject(args.reject, sender=args.sender))
        return 0
    if args.task:
        print(agent.run_task(args.task, sender=args.sender))
        return 0

    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
