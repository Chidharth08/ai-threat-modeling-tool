from app.knowledge.models import Dataset, RecordType
from app.knowledge.retrieval import KnowledgeEvidence
from pathlib import Path
import subprocess
import sys

import pytest

from utils.replay_mapping import build_diagnostic, replay_paths, replay_pricing


@pytest.mark.parametrize("script", ["adjudicate_mapping.py", "replay_mapping.py"])
def test_mapping_utility_commands_start_from_repository_root(script):
    root = Path(__file__).resolve().parents[2]
    result = subprocess.run(
        [sys.executable, str(root / "backend" / "utils" / script), "--help"],
        cwd=root, capture_output=True, text=True, check=False,
    )
    assert result.returncode == 0, result.stderr
    assert "usage:" in result.stdout


def test_diagnostic_preserves_full_shortlist_and_marks_old_new_selections():
    threat = {
        "title": "Portal outage", "scenario": "An attacker floods the portal.",
        "mapping_decisions": [{"framework": "mitre_attack", "technique_ids": ["T1001"]}],
    }
    evidence = KnowledgeEvidence(
        logical_id="attack:T1001", dataset=Dataset.ATTACK, external_id="T1001",
        name="Data Obfuscation", description="Adversaries obfuscate traffic.",
        record_type=RecordType.TECHNIQUE, active=True, revoked=False,
        source_version="test", fused_score=0.01, retrieval_sources=("vector",),
    )
    mapping = {"mappings": {"candidate-1": {"mitre_attack": {
        "attacker_action": "floods the portal", "judgments": [{
            "technique_id": "T1001", "fit": "no", "scenario_quote": "",
            "technique_quote": "", "prerequisite": "not established", "reason": "No fit",
        }],
    }}}}

    result = build_diagnostic([threat], {"candidate-1": [evidence]}, mapping)

    assert result[0]["old_attack_ids"] == ["T1001"]
    assert result[0]["new_attack_ids"] == []
    assert result[0]["retrieved_techniques"][0]["selected_before"] is True
    assert result[0]["retrieved_techniques"][0]["selected_now"] is False
    assert result[0]["retrieved_techniques"][0]["description"] == "Adversaries obfuscate traffic."


def test_frozen_model_replays_have_distinct_local_reports_and_correct_prices():
    root = Path("workspace")
    mini = replay_paths(root, "openai/gpt-5.4-mini", frozen=True)
    full = replay_paths(root, "openai/gpt-5.4", frozen=True)
    assert mini[0] != full[0]
    assert mini[1] != full[1]
    assert mini[0].name == "mapping-frozen-gpt-5.4-mini-replay.json"
    assert full[1].name == "mapping-frozen-gpt-5.4-summary.json"
    assert replay_pricing("openai/gpt-5.4") == (2.5e-6, 15e-6)
    assert replay_pricing("openai/gpt-5.4-mini") == (0.75e-6, 4.5e-6)


def test_diagnostic_reports_application_selected_child_instead_of_parent():
    threat = {"title": "Flood", "scenario": "An attacker floods a portal.",
              "mapping_decisions": [{"framework": "mitre_attack", "technique_ids": []}]}
    mapping = {"mappings": {"candidate-1": {"mitre_attack": {"attacker_action": "floods a portal",
        "judgments": [{"technique_id": "T1499", "fit": "yes"},
                      {"technique_id": "T1499.002", "fit": "yes"}]}}}}
    assert build_diagnostic([threat], {}, mapping)[0]["new_attack_ids"] == ["T1499.002"]
