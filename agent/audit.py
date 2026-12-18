from datetime import datetime, timezone
import difflib
import hashlib
import json
import os
from typing import Any, Dict, Optional, Tuple

from agent.state_io import file_lock


def compute_unified_diff(old_text: str, new_text: str, path: str, max_lines: int = 40) -> str:
    old_lines = old_text.splitlines(keepends=True)
    new_lines = new_text.splitlines(keepends=True)
    diff = list(difflib.unified_diff(old_lines, new_lines, fromfile=f"a{path}", tofile=f"b{path}", n=2))
    if not diff:
        return "(no changes)"
    if len(diff) > max_lines:
        diff = diff[:max_lines] + [f"... ({len(diff) - max_lines} more diff lines)\n"]
    return "".join(diff)


class AuditLogger:
    def __init__(self, log_path: str, s3_bucket: str = "", aws_region: str = "ap-south-1"):
        self.log_path = log_path
        self.s3_bucket = s3_bucket
        self.aws_region = aws_region

    def _last_hash(self) -> str:
        if not os.path.exists(self.log_path):
            return "GENESIS"
        last = "GENESIS"
        with open(self.log_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        last = json.loads(line).get("hash", last)
                    except Exception:
                        pass
        return last

    def log(self, event_type: str, payload: Dict[str, Any], sender: str = "") -> str:
        os.makedirs(os.path.dirname(self.log_path) or ".", exist_ok=True)
        with file_lock(f"{self.log_path}.lock"):
            prev_hash = self._last_hash()
            body = {
                "ts": datetime.now(timezone.utc).isoformat(),
                "event": event_type,
                "sender": sender,
                "payload": payload,
                "prev_hash": prev_hash,
            }
            canonical = json.dumps(body, sort_keys=True, default=str)
            entry_hash = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            body["hash"] = entry_hash
            with open(self.log_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(body, default=str) + "\n")
            return entry_hash

    def verify_chain(self) -> Tuple[bool, int, str]:
        if not os.path.exists(self.log_path):
            return True, 0, "No audit log yet."
        expected_prev = "GENESIS"
        count = 0
        with open(self.log_path, "r", encoding="utf-8") as f:
            for idx, line in enumerate(f, 1):
                line = line.strip()
                if not line:
                    continue
                entry = json.loads(line)
                if entry.get("prev_hash") != expected_prev:
                    return False, idx, f"Broken prev_hash at line {idx}"
                recorded_hash = entry.pop("hash", "")
                calc = hashlib.sha256(json.dumps(entry, sort_keys=True, default=str).encode("utf-8")).hexdigest()
                if recorded_hash != calc:
                    return False, idx, f"Tampered hash at line {idx}"
                expected_prev = recorded_hash
                count += 1
        return True, count, f"Verified {count} hash-chained entries."

    def sync_to_s3(self) -> Optional[str]:
        if not self.s3_bucket or not os.path.exists(self.log_path):
            return None
        import boto3
        s3 = boto3.client("s3", region_name=self.aws_region)
        key = f"audit/{datetime.now(timezone.utc).strftime('%Y-%m-%d')}/audit.jsonl"
        s3.upload_file(self.log_path, self.s3_bucket, key, ExtraArgs={"ServerSideEncryption": "AES256"})
        return f"s3://{self.s3_bucket}/{key}"
