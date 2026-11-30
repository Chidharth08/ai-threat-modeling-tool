import re
from dataclasses import dataclass
from enum import Enum
from typing import Protocol

from .models import Dataset, RecordType
from .retrieval import GraphSearchRecord, KnowledgeEvidence


class MappingValidationError(ValueError):
    pass


class MappingFramework(str, Enum):
    MITRE_ATTACK = "mitre_attack"
    MITRE_ATLAS = "mitre_atlas"


class MappingStatus(str, Enum):
    MAPPED = "mapped"
    NO_DEFENSIBLE_MAPPING = "no_defensible_mapping"


FRAMEWORK_RULES = {
    MappingFramework.MITRE_ATTACK: (
        Dataset.ATTACK,
        re.compile(r"^T\d{4}(?:\.\d{3})?$"),
    ),
    MappingFramework.MITRE_ATLAS: (
        Dataset.ATLAS,
        re.compile(r"^AML\.T\d{4}(?:\.\d{3})?$"),
    ),
}


@dataclass(frozen=True)
class MappingDecision:
    framework: MappingFramework
    status: MappingStatus
    technique_ids: tuple[str, ...]
    reason: str


class MappingLookup(Protocol):
    def resolve_mapping_target(
        self, framework: MappingFramework, external_id: str
    ) -> GraphSearchRecord | None: ...


def validate_mapping_decision(
    decision: MappingDecision,
    evidence: list[KnowledgeEvidence],
    graph: MappingLookup,
) -> None:
    if not decision.reason.strip():
        raise MappingValidationError("Mapping decision requires a reason")
    if decision.status is MappingStatus.NO_DEFENSIBLE_MAPPING:
        if decision.technique_ids:
            raise MappingValidationError("No-mapping decision cannot contain technique IDs")
        return
    if not decision.technique_ids:
        raise MappingValidationError("Mapped decision requires at least one technique ID")
    if len(set(decision.technique_ids)) != len(decision.technique_ids):
        raise MappingValidationError("Mapped technique IDs must be unique")

    expected_dataset, identifier_pattern = FRAMEWORK_RULES[decision.framework]
    evidence_targets = {
        (item.dataset, item.external_id): item
        for item in evidence
        if item.record_type is RecordType.TECHNIQUE
    }
    for technique_id in decision.technique_ids:
        if not identifier_pattern.fullmatch(technique_id):
            raise MappingValidationError(
                f"Invalid {decision.framework.value} technique ID: {technique_id}"
            )
        supplied = evidence_targets.get((expected_dataset, technique_id))
        if supplied is None:
            raise MappingValidationError(
                f"Technique {technique_id} was not supplied in the request evidence"
            )
        if not supplied.active or supplied.revoked:
            raise MappingValidationError(f"Technique {technique_id} is inactive or revoked")
        resolved = graph.resolve_mapping_target(decision.framework, technique_id)
        if (
            resolved is None
            or resolved.dataset is not expected_dataset
            or resolved.record_type is not RecordType.TECHNIQUE
            or not resolved.active
            or resolved.revoked
        ):
            raise MappingValidationError(
                f"Technique {technique_id} does not resolve as an active current mapping target"
            )
