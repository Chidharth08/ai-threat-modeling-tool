"""Deterministic DFD element diff and threat carry-forward."""

from copy import deepcopy
from dataclasses import dataclass
from datetime import datetime, timezone
from uuid import uuid4

from .threats import THREAT_SET_VALIDATOR, derive_dfd_targets


STRATEGIES = {"regenerate_all", "update_affected", "keep_existing"}


@dataclass(frozen=True)
class TargetDiff:
    added: set[str]
    changed: set[str]
    removed: set[str]
    unchanged: set[str]
    full_reason: str | None = None

    @property
    def affected(self) -> set[str]:
        return self.added | self.changed


def _elements(dfd: dict) -> dict[str, tuple[str, dict]]:
    return {
        item["id"]: (kind, item)
        for kind, collection in (
            ("node", "nodes"), ("data_flow", "data_flows"),
            ("trust_boundary", "trust_boundaries"),
        )
        for item in dfd[collection]
    }


def diff_dfd_targets(old: dict, new: dict, *, old_frameworks=None, new_frameworks=None) -> TargetDiff:
    old_items, new_items = _elements(old), _elements(new)
    old_ids, new_ids = set(old_items), set(new_items)
    added, removed = new_ids - old_ids, old_ids - new_ids
    shared = old_ids & new_ids
    old_targets, new_targets = derive_dfd_targets(old), derive_dfd_targets(new)
    changed = {
        item_id for item_id in shared
        if old_items[item_id] != new_items[item_id]
        or old_targets[item_id].is_ai_target != new_targets[item_id].is_ai_target
    }
    reason = None
    if old["dfd_id"] != new["dfd_id"]:
        reason = "DFD identity changed"
    elif any(old.get(field) != new.get(field) for field in ("title", "assumptions", "system_types", "source_documents")):
        reason = "Project-wide DFD context changed"
    elif old_frameworks is not None and new_frameworks is not None and set(old_frameworks) != set(new_frameworks):
        reason = "Selected frameworks changed"
    elif any(old_targets[item_id].target_type != new_targets[item_id].target_type for item_id in shared):
        reason = "An element changed type"
    return TargetDiff(added, changed, removed, shared - changed, reason)


def carry_forward(source_set: dict, dfd: dict, diff: TargetDiff, generated: dict | None = None) -> dict:
    """Combine only unchanged reviewed threats with scoped generated threats."""
    retained = []
    for item in source_set["threats"]:
        if item["target_id"] in diff.unchanged:
            copy = deepcopy(item)
            copy["origin"] = "retained"
            retained.append(copy)
    result = deepcopy(generated) if generated else {
        key: deepcopy(source_set[key]) for key in (
            "schema_version", "project_id", "provider", "model", "frameworks"
        )
    }
    result.update({
        "threat_set_id": str(uuid4()),
        "dfd_id": dfd["dfd_id"],
        "dfd_version": dfd["dfd_version"],
        "created_at": datetime.now(timezone.utc).isoformat(),
        "stale": False,
        "excluded_count": generated.get("excluded_count", 0) if generated else 0,
        "threats": retained + (deepcopy(generated["threats"]) if generated else []),
    })
    errors = list(THREAT_SET_VALIDATOR.iter_errors(result))
    if errors:
        raise ValueError(f"Combined threat set is invalid: {errors[0].message}")
    targets = derive_dfd_targets(dfd)
    for threat in result["threats"]:
        target = targets.get(threat["target_id"])
        if target is None or target.target_type != threat["target_type"] or target.is_ai_target != threat["is_ai_target"]:
            raise ValueError("Combined threat references an invalid current DFD target")
        risk = threat["risk"]
        if risk["score"] != risk["likelihood"] * risk["impact"]:
            raise ValueError("Combined threat has invalid risk arithmetic")
    return result
