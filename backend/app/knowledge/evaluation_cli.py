"""Separately invoked local-Neo4j runner for GraphRAG retrieval evaluation."""

from __future__ import annotations

import argparse
from pathlib import Path

from app.config import Settings
from app.providers.openrouter import OpenRouterProvider

from .evaluation import (
    QUERY_TEMPLATE_VERSION,
    EvaluationError,
    build_case_query,
    load_evaluation_suite,
    run_evaluation_suite,
    write_evaluation_outputs,
)
from .importing import EMBEDDING_DIMENSIONS, EMBEDDING_MODEL
from .models import Dataset
from .retrieval import (
    SearchRequest,
    SearchSeedType,
    SearchSettings,
    retrieve_evidence_with_trace,
)
from .runtime_graph import Neo4jRuntimeGraphStore


class CachingEmbeddingProvider:
    """Reuse identical query embeddings across evaluation modes in one run."""

    def __init__(self, provider) -> None:
        self._provider = provider
        self._cache = {}

    def embed(self, texts, task_type):
        key = (tuple(texts), task_type)
        if key not in self._cache:
            self._cache[key] = self._provider.embed(texts, task_type)
        return self._cache[key]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Evaluate retrieval against a fixed local Neo4j knowledge snapshot"
    )
    parser.add_argument(
        "--cases",
        type=Path,
        default=Path("evaluation/graphrag/cases.v1.json"),
    )
    parser.add_argument("--import-id", required=True)
    parser.add_argument(
        "--json-output",
        type=Path,
        default=Path(".data/graphrag-evaluation/results.json"),
    )
    parser.add_argument(
        "--markdown-output",
        type=Path,
        default=Path(".data/graphrag-evaluation/report.md"),
    )
    return parser


def _source_versions(manifest: dict) -> dict[str, str]:
    try:
        return {item["dataset"]: item["version"] for item in manifest["sources"]}
    except (KeyError, TypeError) as error:
        raise EvaluationError("Active manifest lacks source dataset versions") from error


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    settings = Settings()
    suite = load_evaluation_suite(arguments.cases)
    if not settings.openrouter_api_key:
        raise SystemExit("OPENROUTER_API_KEY is required for vector query embeddings")
    if (
        settings.openrouter_embedding_model != EMBEDDING_MODEL
        or settings.openrouter_embedding_dimensions != EMBEDDING_DIMENSIONS
    ):
        raise SystemExit("Evaluation must use the pinned Checkpoint C embedding contract")
    runtime_password = settings.neo4j_runtime_password or settings.neo4j_import_password
    if not runtime_password:
        raise SystemExit("Neo4j runtime or import password is required")

    provider = OpenRouterProvider(
        api_key=settings.openrouter_api_key,
        model=settings.openrouter_model,
        timeout_ms=settings.openrouter_timeout_ms,
        max_output_tokens=settings.openrouter_max_output_tokens,
        max_cost_usd=settings.openrouter_max_cost_usd,
        prompt_cost_per_token=settings.openrouter_prompt_cost_per_token,
        completion_cost_per_token=settings.openrouter_completion_cost_per_token,
        embedding_model=settings.openrouter_embedding_model,
        embedding_dimensions=settings.openrouter_embedding_dimensions,
    )
    cached_provider = CachingEmbeddingProvider(provider)
    store = Neo4jRuntimeGraphStore.connect(
        uri=settings.neo4j_uri,
        username=settings.neo4j_runtime_username,
        password=runtime_password,
        database=settings.neo4j_database,
        fulltext_index=settings.neo4j_fulltext_index,
        vector_index=settings.neo4j_vector_index,
    )
    try:
        active_import_id, manifest = store.active_snapshot_manifest()
        if active_import_id != arguments.import_id:
            raise SystemExit(
                f"Requested import {arguments.import_id} is not active; active import is {active_import_id}"
            )
        manifest_versions = _source_versions(manifest)
        for case in suite.cases:
            for dataset, version in case.source_dataset_versions.items():
                if manifest_versions.get(dataset) != version:
                    raise SystemExit(
                        f"Case {case.case_id} expects {dataset} {version}, "
                        f"active import has {manifest_versions.get(dataset)}"
                    )

        verified_graph_edges = {}
        for case in suite.cases:
            for edge in case.required_edges:
                verified_graph_edges[edge.label] = store.relationship_exists(
                    active_import_id,
                    edge.source_id,
                    edge.relationship_type,
                    edge.target_id,
                )

        gold_ids = sorted(
            {
                logical_id
                for case in suite.cases
                for logical_id in (
                    *case.mandatory_seed_ids,
                    *case.acceptable_seed_ids,
                    *case.required_evidence_node_ids,
                    *(edge.source_id for edge in case.required_edges),
                    *(edge.target_id for edge in case.required_edges),
                )
            }
        )
        gold_record_status = {
            logical_id: store.gold_record_index_status(logical_id)
            for logical_id in gold_ids
        }
        invalid_gold = [
            logical_id
            for logical_id, status in gold_record_status.items()
            if status is None
            or not status["active"]
            or status["revoked"]
            or not status["has_text"]
            or status["embedding_dimensions"] != EMBEDDING_DIMENSIONS
        ]
        if invalid_gold:
            raise SystemExit(
                "Gold records are absent, inactive, or not index-ready: "
                + ", ".join(invalid_gold)
            )

        search_settings = SearchSettings(
            lexical_limit=settings.knowledge_lexical_limit,
            vector_limit=settings.knowledge_vector_limit,
            seed_limit=settings.knowledge_seed_limit,
            evidence_limit=settings.knowledge_evidence_limit,
            edge_limit=settings.knowledge_edge_limit,
            rrf_constant=settings.knowledge_rrf_constant,
            relationship_allowlist=frozenset(
                settings.knowledge_relationship_allowlist
            ),
        )

        def retrieve(case, mode):
            return retrieve_evidence_with_trace(
                SearchRequest(
                    build_case_query(case),
                    SearchSeedType(case.seed_type),
                    frozenset(Dataset(item) for item in case.dataset_filters),
                ),
                cached_provider,
                store,
                search_settings,
                mode=mode,
            )

        run_settings = {
            "import_id": active_import_id,
            "source_dataset_versions": manifest_versions,
            "embedding_provider": "openrouter",
            "embedding_model": EMBEDDING_MODEL,
            "embedding_dimensions": EMBEDDING_DIMENSIONS,
            "fulltext_index": settings.neo4j_fulltext_index,
            "vector_index": settings.neo4j_vector_index,
            "lexical_limit": search_settings.lexical_limit,
            "vector_limit": search_settings.vector_limit,
            "seed_limit": search_settings.seed_limit,
            "evidence_limit": search_settings.evidence_limit,
            "edge_limit": search_settings.edge_limit,
            "rrf_constant": search_settings.rrf_constant,
            "relationship_allowlist": sorted(search_settings.relationship_allowlist),
            "query_template_version": QUERY_TEMPLATE_VERSION,
            "query_embedding_cache": True,
            "required_edge_graph_presence": verified_graph_edges,
            "gold_record_index_status": gold_record_status,
        }
        result = run_evaluation_suite(suite, retrieve, run_settings)
        write_evaluation_outputs(
            result, arguments.json_output, arguments.markdown_output
        )
        print(f"Wrote machine results to {arguments.json_output}")
        print(f"Wrote review report to {arguments.markdown_output}")
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
