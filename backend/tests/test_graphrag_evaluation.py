import json
from pathlib import Path

import pytest

from app.knowledge.evaluation import (
    EvaluationCase,
    EvaluationError,
    EvaluationSuite,
    GoldEdge,
    evaluate_case,
    load_evaluation_suite,
    render_markdown_report,
    run_evaluation_suite,
)
from app.knowledge.evaluation_cli import CachingEmbeddingProvider
from app.knowledge.models import Dataset, RecordType
from app.knowledge.retrieval import (
    KnowledgeEvidence,
    RankedCandidateTrace,
    RelationshipContext,
    RetrievalMode,
    RetrievalResult,
    RetrievalTrace,
)


def evidence(
    logical_id: str,
    *,
    sources=("lexical",),
    contexts=(),
    import_id="import-fixed",
    source_object_id="source-object",
    active=True,
    revoked=False,
):
    dataset_name, external_id = logical_id.split(":", 1)
    dataset = Dataset(dataset_name)
    return KnowledgeEvidence(
        logical_id=logical_id,
        dataset=dataset,
        external_id=external_id,
        name=f"{external_id} name",
        description=f"{external_id} description",
        record_type=(
            RecordType.TECHNIQUE
            if dataset in {Dataset.ATTACK, Dataset.ATLAS}
            else RecordType.ATTACK_PATTERN
            if dataset is Dataset.CAPEC
            else RecordType.WEAKNESS
        ),
        active=active,
        revoked=revoked,
        source_version={
            Dataset.ATTACK: "20.1",
            Dataset.ATLAS: "2026.10",
            Dataset.CAPEC: "3.9",
            Dataset.CWE: "5.0",
        }[dataset],
        fused_score=0.1,
        retrieval_sources=tuple(sources),
        relationship_context=tuple(contexts),
        import_id=import_id,
        source_object_id=source_object_id,
    )


def case(**changes):
    values = dict(
        case_id="prompt-injection",
        system_type="llm_application",
        dfd_context={"summary": "An LLM processes retrieved documents."},
        threat_scenario="An attacker hides instructions in a retrieved document.",
        seed_type="threat_context",
        dataset_filters=("atlas", "attack"),
        mandatory_seed_ids=("atlas:AML.T0051",),
        acceptable_seed_ids=("attack:T1698",),
        required_evidence_node_ids=("atlas:AML.T0051", "atlas:AML.T0051.001"),
        required_edges=(
            GoldEdge(
                "atlas:AML.T0051.001",
                "subtechnique-of",
                "atlas:AML.T0051",
            ),
        ),
        excluded_ids=("cwe:CWE-89",),
        expected_no_mapping=False,
        rationale="Prompt injection should retrieve the ATLAS family.",
        reviewer="pending",
        status="illustrative_pending_review",
        source_dataset_versions={"atlas": "2026.10", "attack": "20.1"},
    )
    values.update(changes)
    return EvaluationCase(**values)


def test_seed_metrics_exclude_neighbor_only_records_and_accept_alternatives() -> None:
    items = [
        evidence("attack:T1698"),
        evidence("atlas:AML.T0051.001", sources=("neighbor",)),
        evidence("atlas:AML.T0051", sources=("vector",)),
    ]

    result = evaluate_case(case(), RetrievalMode.HYBRID_EXPANDED, items, "import-fixed")

    assert result.seed_ids == ("attack:T1698", "atlas:AML.T0051")
    assert result.seed_recall_at_5 == 1.0
    assert result.reciprocal_rank == 1.0  # acceptable IDs count as relevant for MRR
    assert result.required_node_coverage == 1.0


def test_edge_coverage_requires_typed_directed_endpoints() -> None:
    correct = RelationshipContext(
        "atlas:AML.T0051",
        "subtechnique-of",
        "incoming",
        source_logical_id="atlas:AML.T0051.001",
        target_logical_id="atlas:AML.T0051",
    )
    reversed_edge = RelationshipContext(
        "atlas:AML.T0051",
        "subtechnique-of",
        "outgoing",
        source_logical_id="atlas:AML.T0051",
        target_logical_id="atlas:AML.T0051.001",
    )

    passing = evaluate_case(
        case(),
        RetrievalMode.HYBRID_EXPANDED,
        [evidence("atlas:AML.T0051"), evidence("atlas:AML.T0051.001", sources=("neighbor",), contexts=(correct,))],
        "import-fixed",
    )
    failing = evaluate_case(
        case(),
        RetrievalMode.HYBRID_EXPANDED,
        [evidence("atlas:AML.T0051"), evidence("atlas:AML.T0051.001", sources=("neighbor",), contexts=(reversed_edge,))],
        "import-fixed",
    )

    assert passing.required_edge_coverage == 1.0
    assert failing.required_edge_coverage == 0.0
    assert failing.unsupported_edges == (
        "atlas:AML.T0051.001 --subtechnique-of--> atlas:AML.T0051",
    )


def test_no_mapping_case_has_no_seed_metric_denominator() -> None:
    no_mapping = case(
        mandatory_seed_ids=(),
        acceptable_seed_ids=(),
        required_evidence_node_ids=(),
        required_edges=(),
        expected_no_mapping=True,
    )

    result = evaluate_case(
        no_mapping,
        RetrievalMode.HYBRID,
        [evidence("attack:T1190")],
        "import-fixed",
    )

    assert result.seed_recall_at_5 is None
    assert result.reciprocal_rank is None
    assert result.required_node_coverage is None
    assert result.required_edge_coverage is None
    assert result.expected_no_mapping is True


def test_expected_seed_miss_contributes_zero_to_mrr() -> None:
    result = evaluate_case(
        case(),
        RetrievalMode.LEXICAL,
        [evidence("attack:T1190")],
        "import-fixed",
    )

    assert result.seed_recall_at_5 == 0.0
    assert result.reciprocal_rank == 0.0


def test_missing_provenance_and_inactive_or_wrong_generation_are_reported() -> None:
    items = [
        evidence(
            "atlas:AML.T0051",
            import_id=None,
            source_object_id=None,
            active=False,
        )
    ]

    result = evaluate_case(case(), RetrievalMode.HYBRID, items, "import-fixed")

    assert "atlas:AML.T0051: import_id" in result.missing_provenance
    assert "atlas:AML.T0051: source_object_id" in result.missing_provenance
    assert result.node_provenance_completeness == 0.0
    assert result.invalid_graph_records == ("atlas:AML.T0051: inactive",)


def test_precision_excludes_unlabeled_records_and_shows_label_coverage() -> None:
    items = [
        evidence("atlas:AML.T0051"),
        evidence("cwe:CWE-89"),
        evidence("attack:T1000"),
    ]

    result = evaluate_case(case(), RetrievalMode.HYBRID, items, "import-fixed")

    assert result.labeled_relevant_count == 1
    assert result.explicitly_irrelevant_count == 1
    assert result.unlabeled_count == 1
    assert result.adjudicated_evidence_precision == 0.5
    assert result.evidence_label_coverage == pytest.approx(2 / 3)


def test_edge_provenance_completeness_reports_missing_endpoints() -> None:
    complete = RelationshipContext(
        "atlas:AML.T0051",
        "subtechnique-of",
        "incoming",
        "atlas:AML.T0051.001",
        "atlas:AML.T0051",
    )
    incomplete = RelationshipContext(
        "atlas:AML.T0051",
        "subtechnique-of",
        "incoming",
    )

    passing = evaluate_case(
        case(),
        RetrievalMode.HYBRID_EXPANDED,
        [
            evidence("atlas:AML.T0051"),
            evidence(
                "atlas:AML.T0051.001",
                sources=("neighbor",),
                contexts=(complete,),
            ),
        ],
        "import-fixed",
    )
    failing = evaluate_case(
        case(),
        RetrievalMode.HYBRID_EXPANDED,
        [
            evidence("atlas:AML.T0051"),
            evidence(
                "atlas:AML.T0051.001",
                sources=("neighbor",),
                contexts=(incomplete,),
            ),
        ],
        "import-fixed",
    )

    assert passing.edge_provenance_completeness == 1.0
    assert failing.edge_provenance_completeness == 0.0


def test_fixture_validation_rejects_gold_derived_from_results_and_bad_no_mapping(tmp_path) -> None:
    payload = {
        "schema_version": "1",
        "suite_id": "bad",
        "cases": [
            {
                "case_id": "bad-case",
                "system_type": "web_application",
                "dfd_context": {"summary": "Static page"},
                "threat_scenario": "Nothing maps",
                "seed_type": "threat_context",
                "dataset_filters": ["attack"],
                "mandatory_seed_ids": ["attack:T1190"],
                "acceptable_seed_ids": [],
                "required_evidence_node_ids": [],
                "required_edges": [],
                "excluded_ids": [],
                "expected_no_mapping": True,
                "rationale": "No exposed behavior.",
                "reviewer": "pending",
                "status": "illustrative_pending_review",
                "source_dataset_versions": {"attack": "20.1"},
            }
        ],
    }
    path = tmp_path / "bad.json"
    path.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(EvaluationError, match="no-mapping"):
        load_evaluation_suite(path)


def test_repository_suite_contains_only_pending_illustrative_cases() -> None:
    fixture = (
        Path(__file__).parents[2] / "evaluation" / "graphrag" / "cases.v1.json"
    )
    suite = load_evaluation_suite(fixture)

    assert len(suite.cases) == 21
    assert all(case.status == "illustrative_pending_review" for case in suite.cases)
    assert all(case.reviewer == "pending human review" for case in suite.cases)


def test_evaluation_embedding_cache_reuses_identical_query_vectors() -> None:
    class Provider:
        def __init__(self):
            self.calls = []

        def embed(self, texts, task_type):
            self.calls.append((texts, task_type))
            return object()

    provider = Provider()
    cached = CachingEmbeddingProvider(provider)

    first = cached.embed(["same query"], "search_query")
    second = cached.embed(["same query"], "search_query")
    cached.embed(["different query"], "search_query")

    assert first is second
    assert provider.calls == [
        (["same query"], "search_query"),
        (["different query"], "search_query"),
    ]


def test_suite_runs_all_modes_reproducibly_and_renders_visible_denominators() -> None:
    suite = EvaluationSuite("1", "small", (case(),))
    calls = []

    def retrieve(item, mode):
        calls.append((item.case_id, mode))
        context = RelationshipContext(
            "atlas:AML.T0051",
            "subtechnique-of",
            "incoming",
            "atlas:AML.T0051.001",
            "atlas:AML.T0051",
        )
        records = [evidence("atlas:AML.T0051")]
        if mode is RetrievalMode.HYBRID_EXPANDED:
            records.append(evidence("atlas:AML.T0051.001", sources=("neighbor",), contexts=(context,)))
        return records

    settings = {
        "import_id": "import-fixed",
        "embedding_model": "openai/text-embedding-3-small",
        "embedding_dimensions": 1536,
        "seed_limit": 5,
        "evidence_limit": 12,
    }
    first = run_evaluation_suite(suite, retrieve, settings)
    second = run_evaluation_suite(suite, retrieve, settings)

    assert first.to_dict() == second.to_dict()
    assert {mode for _, mode in calls} == set(RetrievalMode)
    report = render_markdown_report(first)
    assert "Seed Recall@5" in report
    assert "1/1" in report
    assert "Unsupported edges" in report
    assert "not a single quality score" in report


def test_report_records_reproduction_settings_query_filters_and_rank_trace() -> None:
    suite = EvaluationSuite("1", "small", (case(),))

    def retrieve(item, mode):
        record = evidence("atlas:AML.T0051")
        trace = RetrievalTrace(
            query="System type: llm_application\nThreat scenario: injection",
            datasets=("attack", "atlas"),
            candidates=(
                RankedCandidateTrace(
                    logical_id="atlas:AML.T0051",
                    lexical_rank=2,
                    lexical_score=8.5,
                    vector_rank=1,
                    vector_score=0.91,
                    fused_rank=1,
                    fused_score=0.0325,
                    selected=True,
                ),
            ),
        )
        return RetrievalResult((record,), trace)

    result = run_evaluation_suite(
        suite,
        retrieve,
        {
            "import_id": "import-fixed",
            "source_dataset_versions": {"attack": "20.1", "atlas": "2026.10"},
            "embedding_model": "openai/text-embedding-3-small",
            "seed_limit": 5,
            "evidence_limit": 12,
        },
    )
    report = render_markdown_report(result)

    assert "import-fixed" in report
    assert "openai/text-embedding-3-small" in report
    assert "System type: llm_application" in report
    assert "attack, atlas" in report
    assert "8.500000" in report
    assert "0.910000" in report
    assert "0.032500" in report


def test_precision_conclusion_waits_for_review_and_expansion_adjudication() -> None:
    expanded = evidence("cwe:CWE-999", sources=("neighbor",))

    result = evaluate_case(
        case(status="illustrative_pending_review"),
        RetrievalMode.HYBRID_EXPANDED,
        [evidence("atlas:AML.T0051"), expanded],
        "import-fixed",
    )

    assert result.expansion_only_ids == ("cwe:CWE-999",)
    assert result.unadjudicated_expansion_ids == ("cwe:CWE-999",)
    assert result.evidence_precision_conclusion_ready is False
