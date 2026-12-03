"""Deterministic human review of an already validated threat set."""

from copy import deepcopy
import json
from pathlib import Path

from jsonschema import Draft202012Validator

from .knowledge.mapping import FRAMEWORK_RULES, MappingFramework
from .knowledge.models import RecordType
from .threats import THREAT_SET_VALIDATOR


class ReviewValidationError(ValueError):
    pass


class ReviewGraphUnavailable(RuntimeError):
    pass


REVIEW_SCHEMA = Draft202012Validator(
    json.loads(
        (Path(__file__).resolve().parents[2] / "specs/schemas/threat-review.schema.json").read_text(encoding="utf-8")
    )
)


def _validate_supplement(value: dict) -> None:
    supplement = value.get("risk_assessment")
    if supplement is None:
        return
    if not isinstance(supplement, dict):
        raise ReviewValidationError("Risk supplement must be an object")
    method = supplement.get("method")
    if method == "cvss":
        if set(supplement) != {"method", "score"} or not _bounded(supplement.get("score"), 0, 10):
            raise ReviewValidationError("Manual CVSS score must be between 0 and 10")
    elif method == "dread":
        supplement.pop("mean", None)
        factors = supplement.get("factors")
        names = {"damage", "reproducibility", "exploitability", "affected_users", "discoverability"}
        if set(supplement) != {"method", "factors"} or not isinstance(factors, dict) or set(factors) != names or not all(_bounded(item, 0, 10) for item in factors.values()):
            raise ReviewValidationError("DREAD requires five values from 0 to 10")
        supplement["mean"] = round(sum(factors.values()) / 5, 2)
    elif method == "custom":
        if set(supplement) != {"method", "label", "value"} or not isinstance(supplement.get("label"), str) or not supplement["label"].strip() or not _bounded(supplement.get("value"), 0, 10):
            raise ReviewValidationError("Custom risk requires a label and value from 0 to 10")
    else:
        raise ReviewValidationError("Unknown risk supplement method")


def _bounded(value, low, high) -> bool:
    return type(value) in (int, float) and low <= value <= high


def apply_review(threat_set: dict, payload: dict, graph=None) -> dict:
    errors = sorted(REVIEW_SCHEMA.iter_errors(payload), key=lambda item: list(map(str, item.path)))
    if errors:
        raise ReviewValidationError(errors[0].message)
    result = deepcopy(threat_set)
    by_id = {item["threat_id"]: item for item in result["threats"]}
    ids = payload["threat_ids"]
    if any(item not in by_id for item in ids):
        raise ReviewValidationError("Threat ID does not belong to this threat set")

    changed_mappings = {}
    for threat_id in ids:
        threat = by_id[threat_id]
        previous_mappings = deepcopy(threat["mapping_decisions"])
        threat["review_status"] = payload["decision"]
        if "notes" in payload:
            threat["review_notes"] = payload["notes"]
        if payload["decision"] == "edited":
            changes = payload["edited_threat"]
            for key, value in changes.items():
                if key == "extensions":
                    supplement = deepcopy(value)
                    _validate_supplement(supplement)
                    merged = {**threat.get("extensions", {}), **supplement}
                    if merged.get("risk_assessment") is None:
                        merged.pop("risk_assessment", None)
                    threat["extensions"] = merged
                else:
                    threat[key] = deepcopy(value)
            if "mapping_decisions" in changes and threat["mapping_decisions"] != previous_mappings:
                changed_mappings[threat_id] = previous_mappings

    schema_errors = sorted(THREAT_SET_VALIDATOR.iter_errors(result), key=lambda item: list(map(str, item.path)))
    if schema_errors:
        raise ReviewValidationError(schema_errors[0].message)
    for threat in result["threats"]:
        if threat["threat_id"] in ids and payload["decision"] == "edited":
            if any(not threat[key].strip() for key in ("title", "scenario", "impact", "rationale")) or any(not item.strip() for item in threat["mitigations"]):
                raise ReviewValidationError("Threat text and mitigations must not be blank")
        risk = threat["risk"]
        if threat["threat_id"] in ids and payload["decision"] == "edited" and not risk["rationale"].strip():
            raise ReviewValidationError("Risk rationale must not be blank")
        if risk["score"] != risk["likelihood"] * risk["impact"]:
            raise ReviewValidationError("Risk score must equal likelihood times impact")
        frameworks = [item["framework"] for item in threat["mapping_decisions"]]
        if frameworks.count("mitre_attack") != 1 or frameworks.count("mitre_atlas") != int(threat["is_ai_target"]):
            raise ReviewValidationError("Mapping decisions must match the target frameworks")
        if threat["threat_id"] in changed_mappings:
            _validate_edited_mappings(threat, changed_mappings[threat["threat_id"]], graph)
    return result


def _validate_edited_mappings(threat: dict, previous: list[dict], graph) -> None:
    allowed = {
        (item["dataset"], item["external_id"])
        for item in threat["knowledge_evidence"]
    }
    for item in previous:
        dataset = "attack" if item["framework"] == "mitre_attack" else "atlas"
        allowed.update((dataset, identifier) for identifier in item["technique_ids"])
    for item in threat["mapping_decisions"]:
        if not isinstance(item, dict) or item.get("framework") not in {"mitre_attack", "mitre_atlas"}:
            raise ReviewValidationError("Invalid mapping framework")
        framework = MappingFramework(item["framework"])
        if not item["reason"].strip():
            raise ReviewValidationError("Mapping decision requires a reason")
        dataset, pattern = FRAMEWORK_RULES[framework]
        ids = item.get("technique_ids", [])
        if not isinstance(ids, list):
            raise ReviewValidationError("Technique IDs must be a list")
        for identifier in ids:
            if not isinstance(identifier, str) or not pattern.fullmatch(identifier) or (dataset.value, identifier) not in allowed:
                raise ReviewValidationError("Mapped technique ID is not grounded in stored threat evidence")
            if graph is None:
                raise ReviewValidationError("Knowledge graph is required for mapping edits")
            try:
                resolved = graph.resolve_mapping_target(framework, identifier)
            except Exception as error:
                raise ReviewGraphUnavailable("Neo4j knowledge validation is unavailable") from error
            if resolved is None or resolved.dataset != dataset or resolved.record_type != RecordType.TECHNIQUE or not resolved.active or resolved.revoked:
                raise ReviewValidationError("Mapped technique ID is not an active current technique")
