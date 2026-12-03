from utils.diagnose_mapping import build_query, score_case
from utils.freeze_mapping import freeze
from app.knowledge.models import Dataset, RecordType
from app.knowledge.retrieval import GraphSearchRecord


def test_score_case_separates_retrieval_presence_from_mapping_choice():
    label = {"status": "clear", "acceptable": ["T1499"], "excluded": ["T1056.003"]}
    result = score_case(label, ["T1499", "T1056.003"], ["T1056.003"])
    assert result == {
        "acceptable_retrieved": ["T1499"], "acceptable_selected": [],
        "excluded_retrieved": ["T1056.003"], "excluded_selected": ["T1056.003"],
        "retrieval_has_match": True, "mapping_missed_available_match": True,
    }


def test_unresolved_case_is_not_scored_as_failure():
    assert score_case({"status": "unresolved", "acceptable": [], "excluded": []}, ["T1"], ["T1"]) is None


def test_scenario_query_keeps_attacker_behavior_without_target_noise():
    candidate = {"stride_category": "denial_of_service", "title": "Portal outage", "scenario": "An attacker overwhelms the portal."}
    target = type("Target", (), {"name": "Developer portal", "description": "Documentation and API examples"})()
    assert build_query(candidate, target, "scenario") == "An attacker overwhelms the portal."
    assert "Documentation and API examples" in build_query(candidate, target, "baseline")


def test_frozen_shortlist_keeps_labels_order_and_catalog_description():
    report = {
        "snapshot_id": "snapshot-1", "source_threat_set_id": "set-1",
        "cases": [{
            "number": 1, "scenario": "An attacker floods a portal.",
            "label": {"status": "clear", "acceptable": ["T1499"], "excluded": []},
            "fixed_hybrid_mapping_ids": ["T1499"],
            "modes": {"candidate_attacker_vector12": {"ids": ["T1499"]}},
        }],
    }
    threats = [{
        "target_id": "process-1", "target_type": "process", "stride_category": "denial_of_service",
        "title": "Portal flood", "scenario": "An attacker floods a portal.",
        "impact": "Portal unavailable", "rationale": "Public endpoint",
    }]
    record = GraphSearchRecord(
        logical_id="attack:T1499", dataset=Dataset.ATTACK, external_id="T1499",
        name="Endpoint Denial of Service", description="Adversaries may exhaust a service.",
        record_type=RecordType.TECHNIQUE, active=True, revoked=False,
        source_version="20.1", score=1.0,
    )
    result = freeze(report, threats, "snapshot-1", lambda framework, technique_id: record)
    assert result["cases"][0]["techniques"][0]["description"] == "Adversaries may exhaust a service."
    assert result["cases"][0]["label"]["acceptable"] == ["T1499"]
