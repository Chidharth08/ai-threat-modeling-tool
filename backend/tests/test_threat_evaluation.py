"""Checkpoint G: scoring is deterministic and never calls a model."""

from pathlib import Path

import pytest

from app.evaluation import (
    EvaluationError,
    load_golden_system,
    score_run,
    aggregate_runs,
    propose_matches,
    build_run,
    draft_adjudication,
    render_report,
)
from app.evaluation_cli import main as evaluation_main


DATASET = Path(__file__).resolve().parents[2] / "evaluation" / "golden_dataset"


def test_real_golden_loader_keeps_mapping_labels_and_review_status():
    web = load_golden_system(DATASET / "systems" / "web_ephemeral_browser" / "golden.json")
    mobile = load_golden_system(DATASET / "systems" / "mobile_appyness" / "golden.json")
    llm = load_golden_system(DATASET / "systems" / "llm_knowledge_assistant" / "golden.json")
    assert [len(x["golden_threats"]) for x in (web, mobile, llm)] == [11, 10, 11]
    assert web["golden_threats"][0]["no_defensible_mapping_ok"] is True
    assert mobile["golden_threats"][0]["attack_techniques"]["primary"] == ["T1409"]
    assert llm["golden_threats"][0]["atlas_techniques"]["acceptable"]
    assert all(t["review_status"] == "technique_labels_need_human_review" for t in web["golden_threats"])


def fixture():
    golden = {
        "system_id": "example", "system_type": "web_application", "frameworks": ["ATT&CK Enterprise"],
        "dfd": {"actors": [], "components": [{"id": "api"}], "data_stores": [], "data_flows": [], "trust_boundaries": []},
        "golden_threats": [
            {"id": "G1", "title": "Injection", "description": "Injection changes data", "targets": ["api"],
             "attack_techniques": {"primary": ["T1111"], "acceptable": ["T1111", "T2222"]},
             "atlas_techniques": {"primary": [], "acceptable": []}, "no_defensible_mapping_ok": False,
             "review_status": "reviewed"},
            {"id": "G2", "title": "Denial", "description": "Denial blocks service", "targets": ["api"],
             "attack_techniques": {"primary": [], "acceptable": []},
             "atlas_techniques": {"primary": [], "acceptable": []}, "no_defensible_mapping_ok": True,
             "review_status": "reviewed"},
        ],
    }
    def threat(tid, ids):
        return {"threat_id": tid, "target_id": "api", "title": tid, "scenario": tid,
                "mapping_decisions": [{"framework": "mitre_attack", "status": "mapped" if ids else "no_defensible_mapping",
                                       "technique_ids": ids, "reason": "test"}]}
    run = {"run_id": "run-1", "system_id": "example", "split": "test", "provider": "openrouter",
           "model": "deepseek/deepseek-v4.1-flash", "fallback_used": False, "dfd_id": "dfd-1", "dfd_version": 1,
           "threats": [threat("P1", ["T1111"]), threat("P2", ["T1111"]), threat("P3", [])],
           "traces": [
               {"threat_id": "P1", "retrieved_shortlist": {"mitre_attack": ["T1111", "T2222"]},
                "candidate_judgments": {"mitre_attack": [{"technique_id": "T1111", "fit": "yes"}]},
                "raw_proposed_ids": {"mitre_attack": ["T1111", "T9999"]},
                "final_ids": {"mitre_attack": ["T1111"]}},
               {"threat_id": "P2", "retrieved_shortlist": {"mitre_attack": ["T1111"]},
                "candidate_judgments": {"mitre_attack": []}, "raw_proposed_ids": {"mitre_attack": ["T1111"]},
                "final_ids": {"mitre_attack": ["T1111"]}},
               {"threat_id": "P3", "retrieved_shortlist": {"mitre_attack": []},
                "candidate_judgments": {"mitre_attack": []}, "raw_proposed_ids": {"mitre_attack": []},
                "final_ids": {"mitre_attack": []}},
           ]}
    final = {"run_id": "run-1", "reviewer": "human", "matches": [
        {"threat_id": "P1", "golden_ids": ["G1"], "duplicate_of": None},
        {"threat_id": "P2", "golden_ids": ["G1"], "duplicate_of": "P1"},
        {"threat_id": "P3", "golden_ids": ["G2"], "duplicate_of": None},
    ]}
    return golden, run, final


def test_many_to_one_recall_duplicate_precision_and_raw_invalid_ids():
    gold, run, final = fixture()
    report = score_run(gold, run, final, {"mitre_attack": {"T1111", "T2222"}})
    assert report["threat_recall"] == 1
    assert report["threat_precision"] == pytest.approx(2 / 3)
    assert report["duplicate_rate"] == pytest.approx(1 / 3)
    assert report["raw_invalid_id_rate"] == pytest.approx(1 / 3)
    assert report["published_invalid_id_count"] == 0
    assert report["published_zero_invalid_gate"] is True
    assert report["mapping_accuracy"] == 1
    assert report["primary_hit_rate"] == 1
    assert report["no_mapping_correctness"] == 1
    assert report["retrieval_recall_at_12"] == 1
    assert report["threats_per_run"] == 3


def test_exclusion_reasons_are_counted_separately():
    gold, run, final = fixture()
    run["excluded_count"] = 4
    run["excluded_candidates"] = [
        {"candidate_id": "c1", "status": "mapping_incomplete", "reason": "unverifiable_quote",
         "detail": "T1531: technique quote is absent"},
        {"candidate_id": "c2", "status": "mapping_incomplete", "reason": "reasoning_budget_exhausted"},
        {"candidate_id": "c3", "status": "mapping_incomplete",
         "reason": "Candidate c3 mapping must account for every supplied technique; missing IDs: T1"},
        {"candidate_id": "c4", "status": "enumeration_incomplete", "reason": "missing target_id"},
    ]
    report = score_run(gold, run, final, {"mitre_attack": {"T1111", "T2222"}})
    assert report["exclusion_reason_counts"] == {
        "enumeration_incomplete": 1, "incomplete_verdicts": 1,
        "reasoning_budget_exhausted": 1, "unverifiable_quote": 1,
    }
    run["over_budget_count"] = 2
    run["near_duplicate_count"] = 3
    run["gap_check"] = {"max_candidates": 8, "returned": 4}
    report = score_run(gold, run, final, {"mitre_attack": {"T1111", "T2222"}})
    assert report["over_budget_count"] == 2
    assert report["near_duplicate_count"] == 3
    assert report["gap_check"] == {"max_candidates": 8, "returned": 4}
    rendered = render_report([report], aggregate_runs([report]))
    assert "unverifiable_quote 1" in rendered
    assert "over candidate ceiling 2" in rendered
    assert "near-duplicates removed 3" in rendered
    assert "gap check added 4 (ceiling 8)" in rendered


def test_one_prediction_can_cover_two_goldens_and_invalid_published_id_fails_gate():
    gold, run, final = fixture()
    run["threats"] = run["threats"][:1]
    run["traces"] = run["traces"][:1]
    final["matches"] = [{"threat_id": "P1", "golden_ids": ["G1", "G2"], "duplicate_of": None}]
    run["threats"][0]["mapping_decisions"][0]["technique_ids"] = ["T9999"]
    run["traces"][0]["final_ids"]["mitre_attack"] = ["T9999"]
    report = score_run(gold, run, final, {"mitre_attack": {"T1111", "T2222"}})
    assert report["threat_recall"] == 1
    assert report["threat_precision"] == 1
    assert report["published_zero_invalid_gate"] is False


def test_duplicate_cannot_raise_precision_but_still_covers_a_golden():
    gold, run, final = fixture()
    final["matches"][0]["golden_ids"] = ["G1"]
    final["matches"][1]["golden_ids"] = ["G2"]
    final["matches"][2]["golden_ids"] = []
    report = score_run(gold, run, final, {"mitre_attack": {"T1111", "T2222"}})
    assert report["covered_golden_count"] == 2
    assert report["threat_precision"] == pytest.approx(1 / 3)


def test_unsupported_golden_ids_are_reported_not_scored_as_model_errors():
    gold, run, final = fixture()
    gold["golden_threats"][0]["attack_techniques"] = {
        "primary": ["T-MOBILE"], "acceptable": ["T-MOBILE"]}
    report = score_run(gold, run, final, {"mitre_attack": {"T1111"}})
    assert report["unsupported_golden_ids"] == ["T-MOBILE"]
    assert report["mapping_label_gap_count"] == 1
    assert report["mapping_reviewed_count"] == 1  # G2 no-mapping only


def test_empty_generated_set_has_zero_recall_and_undefined_precision():
    gold, run, final = fixture()
    run["threats"] = []
    run["traces"] = []
    final["matches"] = []
    report = score_run(gold, run, final, {"mitre_attack": {"T1111", "T2222"}})
    assert report["threat_recall"] == 0
    assert report["threat_precision"] is None
    assert report["threats_per_run"] == 0


def test_missing_final_judgment_and_bad_duplicate_reference_are_rejected():
    gold, run, final = fixture()
    final["matches"].pop()
    with pytest.raises(EvaluationError, match="every generated threat"):
        score_run(gold, run, final, {"mitre_attack": {"T1111"}})
    final["matches"].append({"threat_id": "P3", "golden_ids": [], "duplicate_of": "missing"})
    with pytest.raises(EvaluationError, match="duplicate_of"):
        score_run(gold, run, final, {"mitre_attack": {"T1111"}})


def test_fallback_and_dev_runs_do_not_enter_test_primary_aggregate():
    gold, run, final = fixture()
    base = score_run(gold, run, final, {"mitre_attack": {"T1111", "T2222"}})
    fallback = dict(base, run_id="fallback", fallback_used=True, model="deepseek/deepseek-v4.1-flash-1017")
    dev = dict(base, run_id="dev", split="dev")
    aggregate = aggregate_runs([base, fallback, dev])
    assert aggregate["run_count"] == 1
    assert aggregate["excluded_fallback_count"] == 1
    assert aggregate["excluded_dev_count"] == 1
    assert aggregate["threats_per_run_range"] == [3, 3]


def test_aggregate_rejects_mixed_stage_effort_settings():
    gold, run, final = fixture()
    base = score_run(gold, run, final, {"mitre_attack": {"T1111", "T2222"}})
    first = dict(base, stage_settings={"enumeration": {"reasoning_effort": "low", "max_tokens": 32768}})
    second = dict(base, run_id="second", stage_settings={"enumeration": {"reasoning_effort": "medium", "max_tokens": 32768}})
    with pytest.raises(EvaluationError, match="stage settings"):
        aggregate_runs([first, second])


def test_matcher_prefilters_and_validates_top_three_judge_output():
    gold, run, _ = fixture()
    calls = []
    class FakeEmbedder:
        def embed(self, texts, task_type):
            from app.providers.base import EmbeddingResult
            return EmbeddingResult([[1.0, 0.0] for _ in texts], "fake", "fake-embedding", 2)
    class FakeJudge:
        name = "openrouter"
        model = "anthropic/claude-haiku-5.5"
        def generate_structured(self, request):
            calls.append(request)
            ids = request.response_schema["properties"]["decisions"]["items"]["properties"]["golden_id"]["enum"]
            return {"decisions": [{"golden_id": i, "match": i == "G1", "reason": "Same action and outcome."} for i in ids]}
    proposals = propose_matches(gold, run, {"api": ["api"]}, FakeEmbedder(), FakeJudge())
    assert proposals["judge_model"] == "anthropic/claude-haiku-5.5"
    assert len(proposals["proposals"]) == 3
    assert len(calls) == 3
    assert all(len(p["candidates"]) <= 3 for p in proposals["proposals"])


class FlakyJudge:
    name = "openrouter"
    model = "anthropic/claude-haiku-5.5"

    def __init__(self, invalid_answers):
        self.invalid_answers = invalid_answers
        self.calls = 0

    def generate_structured(self, request):
        self.calls += 1
        ids = request.response_schema["properties"]["decisions"]["items"]["properties"]["golden_id"]["enum"]
        if self.invalid_answers > 0:
            self.invalid_answers -= 1
            return {"decisions": [{"golden_id": ids[0], "match": True, "reason": "x\"},{"}]}  # malformed merge
        return {"decisions": [{"golden_id": i, "match": False, "reason": "Different action."} for i in ids]}


class UnitEmbedder:
    def embed(self, texts, task_type):
        from app.providers.base import EmbeddingResult
        return EmbeddingResult([[1.0, 0.0] for _ in texts], "fake", "fake-embedding", 2)


def test_matcher_retries_a_judge_answer_that_fails_its_schema():
    gold, run, _ = fixture()
    run["threats"] = run["threats"][:1]
    judge = FlakyJudge(invalid_answers=2)
    proposals = propose_matches(gold, run, {"api": ["api"]}, UnitEmbedder(), judge)
    assert judge.calls == 3
    assert all(not d["match"] for d in proposals["proposals"][0]["decisions"])


def test_matcher_fails_after_bounded_judge_retries():
    gold, run, _ = fixture()
    run["threats"] = run["threats"][:1]
    judge = FlakyJudge(invalid_answers=3)
    with pytest.raises(EvaluationError, match="schema validation"):
        propose_matches(gold, run, {"api": ["api"]}, UnitEmbedder(), judge)
    assert judge.calls == 3


def test_matcher_requires_explicit_target_alignment():
    gold, run, _ = fixture()
    with pytest.raises(EvaluationError, match="target alignment"):
        propose_matches(gold, run, {}, object(), object())


def test_judge_proposals_are_scored_against_human_overrides():
    gold, run, final = fixture()
    proposals = {"run_id": "run-1", "proposals": [
        {"threat_id": "P1", "decisions": [{"golden_id": "G1", "match": False, "reason": "wrong"}]},
        {"threat_id": "P2", "decisions": []}, {"threat_id": "P3", "decisions": []},
    ]}
    result = score_run(gold, run, final, {"mitre_attack": {"T1111", "T2222"}}, proposals)
    assert result["judge_accuracy"] == 0
    assert result["threat_recall"] == 1


def test_run_bundle_requires_same_published_identity_and_complete_traces():
    _, run, _ = fixture()
    threat_set = {"threat_set_id": "run-1", "project_id": "p", "dfd_id": "dfd-1", "dfd_version": 1,
                  "provider": "openrouter", "model": "openai/gpt-5.4", "threats": run["threats"]}
    capture = {"run_id": "run-1", "status": "published", "dfd_id": "dfd-1", "dfd_version": 1,
               "traces": run["traces"]}
    bundle = build_run(threat_set, capture, system_id="example", split="test", fallback_used=False)
    assert bundle["run_id"] == "run-1"
    assert bundle["traces"] == run["traces"]
    capture["dfd_version"] = 2
    with pytest.raises(EvaluationError, match="identity"):
        build_run(threat_set, capture, system_id="example", split="test", fallback_used=False)


def test_scoring_rejects_active_graph_snapshot_mismatch():
    gold, run, final = fixture()
    run["graph_import_id"] = "graph-A"
    with pytest.raises(EvaluationError, match="active graph snapshot"):
        score_run(gold, run, final, {"mitre_attack": {"T1111"}}, active_import_id="graph-B")


def test_draft_requires_human_reviewer_and_report_marks_provisional_labels():
    gold, run, final = fixture()
    proposals = {"run_id": "run-1", "proposals": [
        {"threat_id": "P1", "decisions": [{"golden_id": "G1", "match": True, "reason": "same"}]},
        {"threat_id": "P2", "decisions": []}, {"threat_id": "P3", "decisions": []},
    ]}
    draft = draft_adjudication(run, proposals)
    assert draft["reviewer"] == ""
    assert draft["matches"][0]["golden_ids"] == ["G1"]
    with pytest.raises(EvaluationError, match="reviewer"):
        score_run(gold, run, draft, {"mitre_attack": {"T1111"}})
    gold["golden_threats"][0]["review_status"] = "technique_labels_need_human_review"
    result = score_run(gold, run, final, {"mitre_attack": {"T1111", "T2222"}})
    report = render_report([result], aggregate_runs([result]))
    assert "provisional" in report
    assert "judge accuracy" in report
    assert "Retrieval recall@12" in report


def test_offline_cli_scores_saved_suite_without_provider(tmp_path):
    import json
    gold, run, final = fixture()
    for name, value in (("gold.json", gold), ("run.json", run), ("final.json", final),
                        ("active.json", {"mitre_attack": ["T1111", "T2222"], "mitre_atlas": []})):
        (tmp_path / name).write_text(json.dumps(value), encoding="utf-8")
    suite = {"cases": [{"golden": "gold.json", "run": "run.json", "final": "final.json"}],
             "active_ids": "active.json"}
    (tmp_path / "suite.json").write_text(json.dumps(suite), encoding="utf-8")
    assert evaluation_main(["score", "--suite", str(tmp_path / "suite.json"),
                            "--json-output", str(tmp_path / "results.json"),
                            "--markdown-output", str(tmp_path / "report.md")]) == 0
    results = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert results["aggregate"]["run_count"] == 1
    assert "Threat evaluation" in (tmp_path / "report.md").read_text(encoding="utf-8")


def test_rejected_capture_raw_ids_are_reported_separately(tmp_path):
    import json
    gold, run, final = fixture()
    files = {"gold.json": gold, "run.json": run, "final.json": final,
             "active.json": {"mitre_attack": ["T1111", "T2222"], "mitre_atlas": []},
             "rejected.json": {"status": "rejected", "traces": [{"raw_proposed_ids": {"mitre_attack": ["T9999"]}}]}}
    for name, value in files.items():
        (tmp_path / name).write_text(json.dumps(value), encoding="utf-8")
    suite = {"cases": [{"golden": "gold.json", "run": "run.json", "final": "final.json"}],
             "active_ids": "active.json", "rejected_captures": ["rejected.json"]}
    (tmp_path / "suite.json").write_text(json.dumps(suite), encoding="utf-8")
    assert evaluation_main(["score", "--suite", str(tmp_path / "suite.json"),
                            "--json-output", str(tmp_path / "results.json"),
                            "--markdown-output", str(tmp_path / "report.md")]) == 0
    results = json.loads((tmp_path / "results.json").read_text(encoding="utf-8"))
    assert results["rejected_attempts"]["raw_invalid_id_rate"] == 1


def test_snapshot_ids_exports_only_active_graph_techniques_without_live_graph(tmp_path, monkeypatch):
    import json
    from types import SimpleNamespace
    class FakeGraph:
        _catalog_key = "catalog"
        def active_snapshot_manifest(self):
            return "import-1", {"source_versions": {"attack": "20.1"}}
        def _read(self, query, **parameters):
            assert "n.active = true" in query
            assert parameters == {"catalog_key": "catalog"}
            return [{"dataset": "attack", "external_id": "T1111"},
                    {"dataset": "atlas", "external_id": "AML.T0001"}]
        def close(self):
            pass
    fake_settings = SimpleNamespace(
        neo4j_runtime_password="test", neo4j_uri="bolt://test", neo4j_runtime_username="test",
        neo4j_database="neo4j", neo4j_fulltext_index="ft", neo4j_vector_index="vec")
    monkeypatch.setattr("app.evaluation_cli.Settings", lambda: fake_settings)
    monkeypatch.setattr("app.evaluation_cli.Neo4jRuntimeGraphStore.connect", lambda **kwargs: FakeGraph())
    output = tmp_path / "active.json"
    assert evaluation_main(["snapshot-ids", "--output", str(output)]) == 0
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["import_id"] == "import-1"
    assert data["mitre_attack"] == ["T1111"]
    assert data["mitre_atlas"] == ["AML.T0001"]
