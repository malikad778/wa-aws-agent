from typing import Dict, List

from agent.state_io import locked_update_json


class ConversationMemory:
    def __init__(self, store_path: str, max_turns: int = 8):
        self.store_path = store_path
        self.max_turns = max_turns

    def get_history(self, sender: str) -> List[Dict[str, str]]:
        key = sender or "default"
        res = locked_update_json(self.store_path, dict, lambda d: d)
        return res.get(key, [])[-self.max_turns :]

    def append(self, sender: str, user_text: str, assistant_text: str) -> None:
        key = sender or "default"

        def _upd(data: Dict[str, List[Dict[str, str]]]) -> Dict[str, List[Dict[str, str]]]:
            hist = data.get(key, [])
            hist.append({"user": user_text[:500], "assistant": assistant_text[:800]})
            data[key] = hist[-self.max_turns :]
            return data

        locked_update_json(self.store_path, dict, _upd)

    def clear(self, sender: str) -> None:
        key = sender or "default"

        def _upd(data: Dict[str, List[Dict[str, str]]]) -> Dict[str, List[Dict[str, str]]]:
            data.pop(key, None)
            return data

        locked_update_json(self.store_path, dict, _upd)
