import time
import uuid
from typing import Any, Dict, List, Optional

from agent.state_io import locked_update_json


class ApprovalStore:
    def __init__(self, store_path: str, ttl_seconds: int = 600):
        self.store_path = store_path
        self.ttl_seconds = ttl_seconds

    def _prune(self, data: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        now = time.time()
        return {k: v for k, v in data.items() if v.get("expires_at", 0) > now}

    def create(self, tool_name: str, tool_input: Dict[str, Any], summary: str, diff_preview: str = "", sender: str = "") -> str:
        approval_id = uuid.uuid4().hex[:6]

        def _upd(data: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
            clean = self._prune(data)
            clean[approval_id] = {
                "id": approval_id,
                "tool_name": tool_name,
                "tool_input": tool_input,
                "summary": summary,
                "diff_preview": diff_preview,
                "sender": sender,
                "created_at": time.time(),
                "expires_at": time.time() + self.ttl_seconds,
            }
            return clean

        locked_update_json(self.store_path, dict, _upd)
        return approval_id

    def pop(self, approval_id: str) -> Optional[Dict[str, Any]]:
        holder: Dict[str, Any] = {"item": None}
        key = approval_id.strip().lower()

        def _upd(data: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
            clean = self._prune(data)
            holder["item"] = clean.pop(key, None)
            return clean

        locked_update_json(self.store_path, dict, _upd)
        return holder["item"]

    def list_pending(self) -> List[Dict[str, Any]]:
        res = locked_update_json(self.store_path, dict, self._prune)
        return list(res.values())
