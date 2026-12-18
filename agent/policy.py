from datetime import datetime, timezone
from typing import Any, Dict, Optional, Tuple


def evaluate_blast_radius(
    tool_name: str,
    tool_input: Dict[str, Any],
    instance_tags: Optional[Dict[str, str]] = None,
    allow_prod_mutations: bool = False,
    now_utc: Optional[datetime] = None,
) -> Tuple[bool, str]:
    """
    Returns (allowed, warning_or_block_reason).
    If allowed is False, the action is blocked by policy.
    If allowed is True and reason is non-empty, attach it as a blast-radius warning.
    """
    tags = {k.lower(): v.lower() for k, v in (instance_tags or {}).items()}
    env = tags.get("env") or tags.get("environment") or ""
    is_prod = env in ("prod", "production")

    if not is_prod:
        return True, ""

    if tool_name == "ec2_instance_action" and tool_input.get("action") in ("stop", "reboot"):
        dt = now_utc or datetime.now(timezone.utc)
        if not allow_prod_mutations and 6 <= dt.hour <= 20:
            return False, (
                f"Policy Blocked: `{tool_input.get('action')}` on PROD instance "
                f"`{tool_input.get('instance_id')}` is blocked during business hours (06:00-20:00 UTC). "
                "Set ALLOW_PROD_MUTATIONS=true to override."
            )
        return True, "[PROD BLAST-RADIUS WARNING: Production instance]"

    return True, "[PROD BLAST-RADIUS WARNING: Production instance]"
