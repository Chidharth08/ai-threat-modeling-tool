"""Disk checkpoints for a single threat-generation attempt.

Only an explicit resume reuses a previous attempt. A fresh attempt replaces it.
"""

import hashlib
import json
import os
import threading
from pathlib import Path
from time import sleep


PROMPT_SCHEMA_VERSION = "threat-map-independent-v3"
# Format 2 (ADR 0021): one system-wide enumeration call and per-candidate stage keys.
# Format 3 (ADR 0023): gap-check stage, attack_behavior field, and saved near-duplicate decisions.
GENERATION_FORMAT = 3


def digest(value: object) -> str:
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False).encode("utf-8")).hexdigest()


class GenerationCheckpoint:
    def __init__(self, path: Path, identity: dict, *, resume: bool = False):
        self.path = path
        self.identity = identity
        # Parallel mapping/review threads share one checkpoint; every mutation and write is serialized.
        self._lock = threading.RLock()
        if resume:
            if not path.exists():
                raise ValueError("No generation checkpoint exists to resume")
            self.data = json.loads(path.read_text(encoding="utf-8"))
            if self.data.get("identity") != identity:
                previous = self.data.get("identity") or {}
                changed = sorted(key for key in set(previous) | set(identity)
                                 if previous.get(key) != identity.get(key))
                raise ValueError("Generation checkpoint does not match at: " + ", ".join(changed))
            if self.data.get("status") == "completed":
                raise ValueError("Completed generation checkpoints cannot be resumed")
        else:
            self.data = {"identity": identity, "status": "in_progress", "stages": {},
                         "retrievals": {}, "mapping_attempts": [], "enumeration_attempts": [], "model_runs": [],
                         "provider_attempts": [], "resume_mapping_overrides": [], "excluded_candidates": []}
            self._write()

    def _write(self) -> None:
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_suffix(self.path.suffix + ".tmp")
            temporary.write_text(json.dumps(self.data, ensure_ascii=False, separators=(",", ":")),
                                 encoding="utf-8")
            # On Windows the swap fails while another process (OneDrive sync, antivirus, a reader)
            # briefly holds the file open; retry for up to about 6 seconds before giving up.
            for attempt in range(10):
                try:
                    os.replace(temporary, self.path)
                    return
                except PermissionError:
                    if attempt == 9:
                        raise
                    sleep(0.05 * (2 ** min(attempt, 5)))

    def get_stage(self, key: str, request: dict):
        with self._lock:
            stored = self.data["stages"].get(key)
        if stored and stored["request_digest"] == digest(request):
            if stored.get("truncated"):
                return {"_checkpoint_truncated": True}
            return stored["output"]
        if stored:
            raise ValueError(f"Checkpoint stage {key} has different inputs")
        return None

    def save_stage(self, key: str, request: dict, output: dict) -> None:
        with self._lock:
            self.data["stages"][key] = {"request_digest": digest(request), "output": output}
            self._write()

    def save_truncated_stage(self, key: str, request: dict) -> None:
        with self._lock:
            self.data["stages"][key] = {"request_digest": digest(request), "truncated": True}
            self._write()

    def get_retrieval(self, key: str):
        return self.data["retrievals"].get(key)

    def save_retrieval(self, key: str, evidence: list[dict]) -> None:
        with self._lock:
            self.data["retrievals"][key] = evidence
            self._write()

    def append_mapping_attempt(self, attempt: dict) -> None:
        with self._lock:
            self.data.setdefault("mapping_attempts", []).append(attempt)
            self._write()

    def append_enumeration_attempt(self, attempt: dict) -> None:
        with self._lock:
            self.data.setdefault("enumeration_attempts", []).append(attempt)
            self._write()

    def append_model_run(self, run: dict) -> None:
        with self._lock:
            self.data.setdefault("model_runs", []).append(run)
            self._write()

    def append_provider_attempt(self, attempt: dict) -> None:
        with self._lock:
            self.data.setdefault("provider_attempts", []).append(attempt)
            self._write()

    def append_resume_mapping_override(self, override: dict) -> None:
        with self._lock:
            self.data.setdefault("resume_mapping_overrides", []).append(override)
            self._write()

    def save_near_duplicates(self, candidates: list[dict]) -> None:
        """Saved once per attempt; its presence means the decision is final for a resume."""
        with self._lock:
            self.data["near_duplicates"] = list(candidates)
            self._write()

    def save_excluded_candidates(self, candidates: list[dict]) -> None:
        with self._lock:
            self.data["excluded_candidates"] = list(candidates)
            self._write()

    def complete(self) -> None:
        with self._lock:
            self.data["status"] = "completed"
            self._write()
