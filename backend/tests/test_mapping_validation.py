import pytest

from app.knowledge.mapping import (
    MappingDecision,
    MappingFramework,
    MappingStatus,
    MappingValidationError,
    validate_mapping_decision,
)
from app.knowledge.models import Dataset, RecordType
from app.knowledge.retrieval import GraphSearchRecord, KnowledgeEvidence


def evidence(dataset=Dataset.ATTACK, external_id="T1190", active=True, revoked=False):
    return KnowledgeEvidence(
        logical_id=f"{dataset.value}:{external_id}",
        dataset=dataset,
        external_id=external_id,
        name="Technique",
        description="Description",
        record_type=(
            RecordType.TECHNIQUE
            if dataset in {Dataset.ATTACK, Dataset.ATLAS}
            else RecordType.WEAKNESS
        ),
        active=active,
        revoked=revoked,
        source_version="test",
        fused_score=1.0,
        retrieval_sources=("lexical",),
    )


class Lookup:
    def __init__(self, result=None):
        self.result = result
        self.calls = []

    def resolve_mapping_target(self, framework, external_id):
        self.calls.append((framework, external_id))
        return self.result


def graph_record(dataset=Dataset.ATTACK, external_id="T1190", active=True, revoked=False):
    return GraphSearchRecord(
        f"{dataset.value}:{external_id}", dataset, external_id, "Technique",
        "Description", RecordType.TECHNIQUE, active, revoked, "test", 0.0,
    )


def test_active_attack_mapping_in_same_evidence_and_snapshot_passes() -> None:
    lookup = Lookup(graph_record())
    decision = MappingDecision(
        MappingFramework.MITRE_ATTACK,
        MappingStatus.MAPPED,
        ("T1190",),
        "The scenario directly matches exploitation of a public service.",
    )

    validate_mapping_decision(decision, [evidence()], lookup)

    assert lookup.calls == [(MappingFramework.MITRE_ATTACK, "T1190")]


@pytest.mark.parametrize(
    ("technique_id", "bundle", "message"),
    [
        ("T9999", [evidence()], "not supplied"),
        ("CWE-79", [evidence(Dataset.CWE, "CWE-79")], "Invalid"),
        ("AML.T0051", [evidence(Dataset.ATLAS, "AML.T0051")], "Invalid"),
    ],
)
def test_invented_cwe_and_wrong_framework_ids_are_rejected(
    technique_id, bundle, message
) -> None:
    decision = MappingDecision(
        MappingFramework.MITRE_ATTACK,
        MappingStatus.MAPPED,
        (technique_id,),
        "reason",
    )
    with pytest.raises(MappingValidationError, match=message):
        validate_mapping_decision(decision, bundle, Lookup())


def test_revoked_or_graph_missing_target_rejects_whole_decision() -> None:
    decision = MappingDecision(
        MappingFramework.MITRE_ATTACK,
        MappingStatus.MAPPED,
        ("T1190",),
        "reason",
    )
    with pytest.raises(MappingValidationError, match="inactive"):
        validate_mapping_decision(
            decision, [evidence(active=False, revoked=True)], Lookup()
        )
    with pytest.raises(MappingValidationError, match="does not resolve"):
        validate_mapping_decision(decision, [evidence()], Lookup(None))


def test_no_defensible_mapping_needs_reason_and_never_queries_graph() -> None:
    lookup = Lookup()
    valid = MappingDecision(
        MappingFramework.MITRE_ATTACK,
        MappingStatus.NO_DEFENSIBLE_MAPPING,
        (),
        "The supplied evidence does not support a technique mapping.",
    )
    validate_mapping_decision(valid, [], lookup)
    assert lookup.calls == []

    invalid = MappingDecision(
        MappingFramework.MITRE_ATTACK,
        MappingStatus.NO_DEFENSIBLE_MAPPING,
        ("T1190",),
        "No mapping",
    )
    with pytest.raises(MappingValidationError, match="cannot contain"):
        validate_mapping_decision(invalid, [evidence()], lookup)
