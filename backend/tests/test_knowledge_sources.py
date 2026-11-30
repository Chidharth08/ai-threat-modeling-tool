import json
from pathlib import Path

import pytest

from app.knowledge.models import Dataset, KnowledgeRelationship, RecordType
from app.knowledge.sources import (
    KnowledgeSourceError,
    parse_attack_stix,
    parse_atlas_stix,
    parse_capec_xml,
    parse_cwe_xml,
)


FIXTURES = Path(__file__).parent / "fixtures" / "knowledge"


def test_attack_stix_normalizes_a_pinned_enterprise_technique() -> None:
    parsed = parse_attack_stix(FIXTURES / "enterprise-attack-20.1.json")

    assert parsed.dataset is Dataset.ATTACK
    assert parsed.source_version == "20.1"
    assert len(parsed.records) == 1
    record = parsed.records[0]
    assert record.dataset is Dataset.ATTACK
    assert record.external_id == "T1190"
    assert record.name == "Exploit Public-Facing Application"
    assert record.description.startswith("Adversaries may exploit")
    assert record.record_type is RecordType.TECHNIQUE
    assert record.active is True
    assert record.revoked is False
    assert record.source_version == "20.1"
    assert record.source_object_id.startswith("attack-pattern--")


def test_atlas_stix_normalizes_only_the_atlas_export() -> None:
    parsed = parse_atlas_stix(FIXTURES / "stix-atlas-2026.10.json")

    assert parsed.dataset is Dataset.ATLAS
    assert parsed.source_version == "2026.10"
    assert len(parsed.records) == 1
    record = parsed.records[0]
    assert record.dataset is Dataset.ATLAS
    assert record.external_id == "AML.T0051"
    assert record.name == "LLM Prompt Injection"
    assert record.record_type is RecordType.TECHNIQUE
    assert record.active is True
    assert record.revoked is False


def test_capec_xml_normalizes_an_attack_pattern_without_making_it_a_technique() -> None:
    parsed = parse_capec_xml(FIXTURES / "capec_v3.9.xml")

    assert parsed.dataset is Dataset.CAPEC
    assert parsed.source_version == "3.9"
    assert len(parsed.records) == 1
    record = parsed.records[0]
    assert record.external_id == "CAPEC-100"
    assert record.name == "Overflow Buffers"
    assert record.record_type is RecordType.ATTACK_PATTERN
    assert record.active is True
    assert record.revoked is False
    assert parsed.skipped_record_ids == []


def test_cwe_xml_normalizes_a_weakness_without_making_it_a_technique() -> None:
    parsed = parse_cwe_xml(FIXTURES / "cwec_v5.0.xml")

    assert parsed.dataset is Dataset.CWE
    assert parsed.source_version == "5.0"
    assert len(parsed.records) == 1
    record = parsed.records[0]
    assert record.external_id == "CWE-79"
    assert record.name.startswith("Improper Neutralization")
    assert record.record_type is RecordType.WEAKNESS
    assert record.active is True
    assert record.revoked is False


def test_logical_identity_is_dataset_plus_external_id() -> None:
    attack = parse_attack_stix(
        FIXTURES / "enterprise-attack-20.1.json"
    ).records[0]
    atlas = parse_atlas_stix(FIXTURES / "stix-atlas-2026.10.json").records[0]

    assert attack.logical_id == "attack:T1190"
    assert atlas.logical_id == "atlas:AML.T0051"


def test_conflicting_duplicate_external_id_is_rejected(tmp_path: Path) -> None:
    payload = json.loads(
        (FIXTURES / "enterprise-attack-20.1.json").read_text(encoding="utf-8")
    )
    duplicate = dict(payload["objects"][1])
    duplicate["id"] = "attack-pattern--00000000-0000-4000-8000-000000000999"
    duplicate["name"] = "Conflicting name for the same technique"
    payload["objects"].append(duplicate)
    path = tmp_path / "enterprise-attack-20.1.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(KnowledgeSourceError, match="duplicate.*T1190"):
        parse_attack_stix(path)


def test_combined_atlas_and_attack_stix_export_is_rejected(tmp_path: Path) -> None:
    payload = json.loads(
        (FIXTURES / "stix-atlas-2026.10.json").read_text(encoding="utf-8")
    )
    payload["objects"].append(
        {
            "type": "attack-pattern",
            "spec_version": "2.1",
            "id": "attack-pattern--00000000-0000-4000-8000-000000000119",
            "name": "Enterprise ATT&CK record accidentally included",
            "description": "This makes the input a combined export.",
            "external_references": [
                {"source_name": "mitre-attack", "external_id": "T1190"}
            ],
        }
    )
    path = tmp_path / "stix-atlas-attack-enterprise.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(KnowledgeSourceError, match="ATLAS-only"):
        parse_atlas_stix(path)


def test_source_with_no_usable_records_is_rejected(tmp_path: Path) -> None:
    payload = {
        "type": "bundle",
        "id": "bundle--00000000-0000-4000-8000-000000000003",
        "objects": [
            {
                "type": "x-mitre-collection",
                "id": "x-mitre-collection--00000000-0000-4000-8000-000000000003",
                "x_mitre_version": "20.1",
            }
        ],
    }
    path = tmp_path / "enterprise-attack-20.1.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(KnowledgeSourceError, match="no usable"):
        parse_attack_stix(path)


def test_wrong_pinned_xml_release_is_rejected(tmp_path: Path) -> None:
    source = (FIXTURES / "capec_v3.9.xml").read_text(encoding="utf-8")
    path = tmp_path / "capec_wrong.xml"
    path.write_text(source.replace('Version="3.9"', 'Version="3.8"'), encoding="utf-8")

    with pytest.raises(KnowledgeSourceError, match="expected 3.9, found 3.8"):
        parse_capec_xml(path)


def test_empty_source_description_is_skipped_and_reported(tmp_path: Path) -> None:
    source = (FIXTURES / "capec_v3.9.xml").read_text(encoding="utf-8")
    source = source.replace(
        "<Description>An adversary attempts to cause a buffer overflow.</Description>",
        "<Description />",
    )
    path = tmp_path / "capec_v3.9.xml"
    path.write_text(source, encoding="utf-8")

    parsed = parse_capec_xml(path)

    assert parsed.records == []
    assert parsed.skipped_record_ids == ["CAPEC-100"]


def test_stix_subtechnique_relationship_is_normalized(tmp_path: Path) -> None:
    payload = json.loads(
        (FIXTURES / "enterprise-attack-20.1.json").read_text(encoding="utf-8")
    )
    child = dict(payload["objects"][1])
    child["id"] = "attack-pattern--00000000-0000-4000-8000-000000000120"
    child["name"] = "Exploit Public-Facing Application: Child"
    child["external_references"] = [
        {"source_name": "mitre-attack", "external_id": "T1190.001"}
    ]
    payload["objects"].extend(
        [
            child,
            {
                "type": "relationship",
                "id": "relationship--00000000-0000-4000-8000-000000000001",
                "relationship_type": "subtechnique-of",
                "source_ref": child["id"],
                "target_ref": payload["objects"][1]["id"],
            },
        ]
    )
    path = tmp_path / "enterprise-attack-20.1.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    parsed = parse_attack_stix(path)

    assert len(parsed.relationships) == 1
    relationship = parsed.relationships[0]
    assert relationship.source_logical_id == "attack:T1190.001"
    assert relationship.target_logical_id == "attack:T1190"
    assert relationship.relationship_type == "subtechnique-of"


def test_capec_relationship_to_cwe_is_typed_across_datasets(tmp_path: Path) -> None:
    source = (FIXTURES / "capec_v3.9.xml").read_text(encoding="utf-8")
    source = source.replace(
        "</Attack_Pattern>",
        "<Related_Weaknesses><Related_Weakness CWE_ID=\"79\" /></Related_Weaknesses>"
        "</Attack_Pattern>",
    )
    path = tmp_path / "capec_v3.9.xml"
    path.write_text(source, encoding="utf-8")

    parsed = parse_capec_xml(path)

    assert parsed.relationships == [
        KnowledgeRelationship("capec:CAPEC-100", "cwe:CWE-79", "related-to")
    ]
