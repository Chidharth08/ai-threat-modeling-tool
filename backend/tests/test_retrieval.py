import pytest
from dataclasses import replace

from app.knowledge.models import Dataset, RecordType
from app.knowledge.retrieval import (
    ExpandedRecord,
    GraphSearchRecord,
    RelationshipContext,
    SearchRequest,
    RetrievalMode,
    retrieve_evidence_with_trace,
    SearchSeedType,
    SearchSettings,
    retrieve_evidence,
)
from app.providers.base import EmbeddingResult


class FakeEmbeddingProvider:
    name = "fake"
    model = "unused"

    def __init__(self):
        self.calls = []

    def embed(self, texts, task_type):
        self.calls.append((texts, task_type))
        return EmbeddingResult(
            [[0.5] * 1536],
            "fake",
            "openai/text-embedding-3-small",
            1536,
        )


def record(logical_id, dataset, external_id, score):
    return GraphSearchRecord(
        logical_id,
        dataset,
        external_id,
        external_id + " name",
        external_id + " description",
        RecordType.TECHNIQUE if dataset in {Dataset.ATTACK, Dataset.ATLAS} else RecordType.WEAKNESS,
        True,
        False,
        "test-version",
        score,
    )


class FakeGraph:
    def __init__(self):
        self.lexical = [
            record("attack:T1", Dataset.ATTACK, "T1", 0.9),
            record("cwe:CWE-1", Dataset.CWE, "CWE-1", 0.8),
        ]
        self.vector = [
            record("cwe:CWE-1", Dataset.CWE, "CWE-1", 0.99),
            record("atlas:AML.T1", Dataset.ATLAS, "AML.T1", 0.7),
        ]
        self.calls = []

    def lexical_search(self, query, datasets, limit):
        self.calls.append(("lexical", query, datasets, limit))
        return [item for item in self.lexical if item.dataset in datasets][:limit]

    def vector_search(self, vector, datasets, limit):
        self.calls.append(("vector", len(vector), datasets, limit))
        return [item for item in self.vector if item.dataset in datasets][:limit]

    def expand_one_hop(self, seed_ids, relationship_types, limit, query_vector=None):
        self.calls.append(("expand", seed_ids, relationship_types, limit))
        neighbor = record("capec:CAPEC-1", Dataset.CAPEC, "CAPEC-1", 0.0)
        return [
            ExpandedRecord(
                neighbor,
                RelationshipContext(seed_ids[0], "related-to", "outgoing"),
            )
        ][:limit]

    def relationships_within(self, logical_ids, relationship_types, limit):
        self.calls.append(("edges", logical_ids, relationship_types, limit))
        if "capec:CAPEC-1" not in logical_ids or "cwe:CWE-1" not in logical_ids:
            return []
        target = record("cwe:CWE-1", Dataset.CWE, "CWE-1", 0.0)
        return [
            ExpandedRecord(
                target,
                RelationshipContext(
                    None,
                    "related-to",
                    "incoming",
                    "capec:CAPEC-1",
                    "cwe:CWE-1",
                    "evidence_induced",
                ),
            )
        ][:limit]


def test_seed_types_constrain_datasets_and_filters_cannot_widen_them() -> None:
    attack = SearchRequest("credential theft", SearchSeedType.ATTACK_TECHNIQUE)
    assert attack.effective_datasets == frozenset({Dataset.ATTACK})

    threat = SearchRequest(
        "credential theft",
        SearchSeedType.THREAT_CONTEXT,
        frozenset({Dataset.ATTACK, Dataset.CWE}),
    )
    assert threat.effective_datasets == frozenset({Dataset.ATTACK, Dataset.CWE})

    with pytest.raises(ValueError, match="incompatible"):
        SearchRequest(
            "credential theft",
            SearchSeedType.ATTACK_TECHNIQUE,
            frozenset({Dataset.CWE}),
        )


def test_hybrid_retrieval_fuses_both_lists_and_adds_one_hop_context() -> None:
    provider = FakeEmbeddingProvider()
    graph = FakeGraph()

    evidence = retrieve_evidence(
        SearchRequest("credential theft", SearchSeedType.THREAT_CONTEXT),
        provider,
        graph,
        SearchSettings(seed_limit=3, evidence_limit=4),
    )

    assert provider.calls == [(["credential theft"], "search_query")]
    assert [item.logical_id for item in evidence] == [
        "cwe:CWE-1",
        "attack:T1",
        "atlas:AML.T1",
        "capec:CAPEC-1",
    ]
    assert evidence[0].retrieval_sources == ("lexical", "vector")
    assert evidence[-1].retrieval_sources == ("neighbor",)
    assert {call[0] for call in graph.calls} == {
        "lexical", "vector", "expand", "edges"
    }
    assert any(
        context.source_logical_id == "capec:CAPEC-1"
        and context.target_logical_id == "cwe:CWE-1"
        for item in evidence
        for context in item.relationship_context
    )


def test_retrieval_is_deterministic_and_respects_final_cap() -> None:
    first = retrieve_evidence(
        SearchRequest("same query", SearchSeedType.THREAT_CONTEXT),
        FakeEmbeddingProvider(),
        FakeGraph(),
        SearchSettings(seed_limit=2, evidence_limit=2),
    )
    second = retrieve_evidence(
        SearchRequest("same query", SearchSeedType.THREAT_CONTEXT),
        FakeEmbeddingProvider(),
        FakeGraph(),
        SearchSettings(seed_limit=2, evidence_limit=2),
    )

    assert first == second
    assert len(first) == 2


@pytest.mark.parametrize(
    ("mode", "expected_calls", "expected_ids"),
    [
        (RetrievalMode.LEXICAL, {"lexical"}, ["attack:T1", "cwe:CWE-1"]),
        (RetrievalMode.VECTOR, {"vector"}, ["cwe:CWE-1", "atlas:AML.T1"]),
        (
            RetrievalMode.VECTOR_EXPANDED,
            {"vector", "expand", "edges"},
            ["cwe:CWE-1", "atlas:AML.T1", "capec:CAPEC-1"],
        ),
        (RetrievalMode.HYBRID, {"lexical", "vector"}, ["cwe:CWE-1", "attack:T1"]),
        (
            RetrievalMode.HYBRID_EXPANDED,
            {"lexical", "vector", "expand", "edges"},
            ["cwe:CWE-1", "attack:T1", "capec:CAPEC-1"],
        ),
    ],
)
def test_retrieval_modes_keep_seed_and_expansion_behavior_separate(
    mode, expected_calls, expected_ids
) -> None:
    provider = FakeEmbeddingProvider()
    graph = FakeGraph()

    result = retrieve_evidence(
        SearchRequest("credential theft", SearchSeedType.THREAT_CONTEXT),
        provider,
        graph,
        SearchSettings(seed_limit=2, evidence_limit=3),
        mode=mode,
    )

    assert {call[0] for call in graph.calls} == expected_calls
    assert [item.logical_id for item in result] == expected_ids
    assert bool(provider.calls) is (mode is not RetrievalMode.LEXICAL)


def test_induced_edges_are_capped_without_expanding_the_final_node_set() -> None:
    graph = FakeGraph()
    result = retrieve_evidence(
        SearchRequest("credential theft", SearchSeedType.THREAT_CONTEXT),
        FakeEmbeddingProvider(),
        graph,
        SearchSettings(seed_limit=2, evidence_limit=3, edge_limit=1),
        mode=RetrievalMode.HYBRID_EXPANDED,
    )

    assert [item.logical_id for item in result] == [
        "cwe:CWE-1",
        "attack:T1",
        "capec:CAPEC-1",
    ]
    edge_call = next(call for call in graph.calls if call[0] == "edges")
    assert edge_call[1] == ["cwe:CWE-1", "attack:T1", "capec:CAPEC-1"]
    assert edge_call[3] == 1


def test_inactive_and_revoked_records_are_removed_at_application_boundary() -> None:
    graph = FakeGraph()
    graph.lexical.insert(
        0,
        replace(
            record("attack:T-dead", Dataset.ATTACK, "T-dead", 1.0),
            active=False,
        ),
    )
    graph.vector.insert(
        0,
        replace(
            record("attack:T-revoked", Dataset.ATTACK, "T-revoked", 1.0),
            revoked=True,
        ),
    )

    result = retrieve_evidence(
        SearchRequest("credential theft", SearchSeedType.THREAT_CONTEXT),
        FakeEmbeddingProvider(),
        graph,
        SearchSettings(seed_limit=3, evidence_limit=4),
        mode=RetrievalMode.HYBRID,
    )

    assert all(item.active and not item.revoked for item in result)
    assert {item.logical_id for item in result}.isdisjoint(
        {"attack:T-dead", "attack:T-revoked"}
    )


def test_one_hop_selection_round_robins_across_seed_relationship_buckets() -> None:
    class DenseGraph(FakeGraph):
        def expand_one_hop(self, seed_ids, relationship_types, limit, query_vector=None):
            self.calls.append(("expand", seed_ids, relationship_types, limit))
            first, second = seed_ids
            rows = [
                ExpandedRecord(
                    record(f"capec:CAPEC-{index}", Dataset.CAPEC, f"CAPEC-{index}", 0),
                    RelationshipContext(first, "child-of", "outgoing"),
                )
                for index in (10, 11, 12)
            ]
            rows.append(
                ExpandedRecord(
                    record("cwe:CWE-79", Dataset.CWE, "CWE-79", 0),
                    RelationshipContext(second, "related-to", "outgoing"),
                )
            )
            return rows[:limit]

        def relationships_within(self, logical_ids, relationship_types, limit):
            self.calls.append(("edges", logical_ids, relationship_types, limit))
            return []

    graph = DenseGraph()
    result = retrieve_evidence(
        SearchRequest("credential theft", SearchSeedType.THREAT_CONTEXT),
        FakeEmbeddingProvider(),
        graph,
        SearchSettings(seed_limit=2, evidence_limit=4, edge_limit=8),
    )

    assert "cwe:CWE-79" in {item.logical_id for item in result}
    assert len(result) == 4


def test_one_hop_neighbors_are_ordered_by_query_similarity_not_identifier() -> None:
    class ScoredGraph(FakeGraph):
        def expand_one_hop(self, seed_ids, relationship_types, limit, query_vector=None):
            self.calls.append(("expand", seed_ids, relationship_types, limit, query_vector))
            # The graph scores each neighbor by cosine similarity to the query vector.
            return [
                ExpandedRecord(record(f"attack:T1134.00{index}", Dataset.ATTACK, f"T1134.00{index}", score),
                               RelationshipContext(seed_ids[0], "subtechnique-of", "incoming"))
                for index, score in ((1, 0.20), (2, 0.90), (3, 0.55))
            ][:limit]

        def relationships_within(self, logical_ids, relationship_types, limit):
            return []

    graph = ScoredGraph()
    result = retrieve_evidence(
        SearchRequest("credential theft", SearchSeedType.THREAT_CONTEXT),
        FakeEmbeddingProvider(), graph, SearchSettings(seed_limit=2, evidence_limit=10),
        mode=RetrievalMode.VECTOR_EXPANDED,
    )
    neighbors = [item.external_id for item in result if item.retrieval_sources == ("neighbor",)]
    assert neighbors == ["T1134.002", "T1134.003", "T1134.001"]
    expand_call = next(call for call in graph.calls if call[0] == "expand")
    assert expand_call[4] == [0.5] * 1536

    lexical_graph = ScoredGraph()
    retrieve_evidence(SearchRequest("credential theft", SearchSeedType.THREAT_CONTEXT),
                      FakeEmbeddingProvider(), lexical_graph, SearchSettings(seed_limit=2, evidence_limit=10),
                      mode=RetrievalMode.HYBRID_EXPANDED)
    assert next(call for call in lexical_graph.calls if call[0] == "expand")[4] == [0.5] * 1536


def test_retrieval_trace_keeps_raw_ranks_scores_and_fused_rank() -> None:
    result = retrieve_evidence_with_trace(
        SearchRequest("credential theft", SearchSeedType.THREAT_CONTEXT),
        FakeEmbeddingProvider(),
        FakeGraph(),
        SearchSettings(seed_limit=2, evidence_limit=3),
        mode=RetrievalMode.HYBRID,
    )

    assert result.trace.query == "credential theft"
    assert result.trace.datasets == ("atlas", "attack", "capec", "cwe")
    by_id = {item.logical_id: item for item in result.trace.candidates}
    assert by_id["attack:T1"].lexical_rank == 1
    assert by_id["attack:T1"].lexical_score == 0.9
    assert by_id["attack:T1"].vector_rank is None
    assert by_id["cwe:CWE-1"].lexical_rank == 2
    assert by_id["cwe:CWE-1"].vector_rank == 1
    assert by_id["cwe:CWE-1"].fused_rank == 1
    assert by_id["cwe:CWE-1"].selected is True
    assert by_id["atlas:AML.T1"].selected is False
