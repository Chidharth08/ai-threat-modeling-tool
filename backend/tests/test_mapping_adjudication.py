import pytest

from utils.adjudicate_mapping import prepare, evaluate


def fixture():
    frozen = {"source_threat_set_id": "set-1", "snapshot_id": "snapshot-1", "cases": [
        {"number": 1, "title": "Flood", "scenario": "An attacker floods a portal.",
         "label": {"status": "clear", "acceptable": ["T1499"], "excluded": ["T1496.004"], "rationale": "DoS, no SaaS compromise."},
         "techniques": [{"external_id": "T1499", "name": "DoS", "description": "Flood."},
                        {"external_id": "T1496.004", "name": "Hijacking", "description": "Compromised SaaS."}]},
        {"number": 2, "title": "Unknown", "scenario": "An attacker changes data.",
         "label": {"status": "unresolved", "acceptable": [], "excluded": [], "rationale": "Requires review."},
         "techniques": [{"external_id": "T1565", "name": "Manipulation", "description": "Change data."}]},
    ]}
    reports = {"openai/gpt-5.4-mini": {"model": "openai/gpt-5.4-mini", "source_threat_set_id": "set-1", "snapshot_id": "snapshot-1", "validation_error": "incomplete"},
               "openai/gpt-5.4": {"model": "openai/gpt-5.4", "source_threat_set_id": "set-1", "snapshot_id": "snapshot-1", "validation_error": None}}
    replays = {"openai/gpt-5.4-mini": [{"number": 1, "new_attack_ids": ["T1496.004"]}, {"number": 2, "new_attack_ids": []}],
               "openai/gpt-5.4": [{"number": 1, "new_attack_ids": ["T1499"]}, {"number": 2, "new_attack_ids": ["T1565"]}]}
    return frozen, reports, replays


def test_prepare_preserves_provisional_labels_and_marks_unresolved_cases():
    frozen, _, _ = fixture()
    review = prepare(frozen)
    assert review["cases"][0]["status"] == "provisional"
    assert review["cases"][0]["verdicts"] == {"T1499": "acceptable", "T1496.004": "unacceptable"}
    assert review["cases"][1]["status"] == "pending"
    assert review["cases"][1]["verdicts"] == {"T1565": "unreviewed"}


def test_score_keeps_pending_separate_and_counts_only_reviewed_cases():
    frozen, reports, replays = fixture()
    review = prepare(frozen)
    first = review["cases"][0]
    first.update(status="reviewed", reviewer="Analyst", expected_no_mapping=False)
    result = evaluate(frozen, review, reports, replays)
    assert result["reviewed_cases"] == 1
    assert result["pending_cases"] == [2]
    assert result["models"]["openai/gpt-5.4"]["acceptable_selected"] == 1
    assert result["models"]["openai/gpt-5.4-mini"]["unacceptable_selected"] == 1
    assert result["models"]["openai/gpt-5.4-mini"]["validation_error"] == "incomplete"


def test_review_rejects_unjudged_shortlist_and_tracks_retrieval_miss():
    frozen, reports, replays = fixture()
    review = prepare(frozen)
    review["cases"][1].update(status="reviewed", reviewer="Analyst", rationale="Data alteration is stated.",
                               expected_no_mapping=False, missing_acceptable_ids=["T1565.002"])
    with pytest.raises(ValueError, match="unreviewed"):
        evaluate(frozen, review, reports, replays)
    review["cases"][1]["verdicts"]["T1565"] = "unacceptable"
    result = evaluate(frozen, review, reports, replays)
    assert result["retrieval_miss_cases"] == [2]
