import argparse
import json
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from app.config import Settings
from app.providers.openrouter import OpenRouterProvider

from .graph import ImportGraphStore, Neo4jImportGraphStore, publish_prepared_import
from .importing import prepare_import
from .models import Dataset
from .retrieval import (
    SearchRequest,
    SearchSeedType,
    SearchSettings,
    retrieve_evidence,
)
from .runtime_graph import Neo4jRuntimeGraphStore
from .sources import (
    KnowledgeSourceError,
    parse_attack_stix,
    parse_atlas_stix,
    parse_capec_xml,
    parse_cwe_xml,
)


@dataclass(frozen=True)
class ImportPaths:
    attack: Path
    atlas: Path
    capec: Path
    cwe: Path


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def run_import(
    paths: ImportPaths,
    provider,
    store: ImportGraphStore,
    *,
    import_id: str,
    started_at: str,
    completed_at=now_iso,
    embedding_batch_size: int = 64,
):
    source_paths = {
        "ATT&CK": paths.attack,
        "ATLAS": paths.atlas,
        "CAPEC": paths.capec,
        "CWE": paths.cwe,
    }
    missing = [f"{name}: {path}" for name, path in source_paths.items() if not path.is_file()]
    if missing:
        raise KnowledgeSourceError(
            "Knowledge source files not found: " + "; ".join(missing)
        )
    # Fail before paid embeddings if Neo4j is unavailable or its indexes cannot
    # be created/verified. Publication repeats this idempotent safety check.
    store.ensure_schema()
    parsed = [
        parse_attack_stix(paths.attack),
        parse_atlas_stix(paths.atlas),
        parse_capec_xml(paths.capec),
        parse_cwe_xml(paths.cwe),
    ]
    prepared = prepare_import(
        parsed,
        provider,
        import_id=import_id,
        started_at=started_at,
        batch_size=embedding_batch_size,
    )
    return publish_prepared_import(store, prepared, completed_at=completed_at)


def run_search(
    query: str,
    provider,
    store,
    *,
    seed_type: SearchSeedType = SearchSeedType.THREAT_CONTEXT,
    datasets: frozenset[Dataset] | None = None,
    settings: SearchSettings = SearchSettings(),
):
    return retrieve_evidence(
        SearchRequest(query, seed_type, datasets),
        provider,
        store,
        settings,
    )


def _evidence_view(item) -> dict:
    result = asdict(item)
    result["dataset"] = item.dataset.value
    result["record_type"] = item.record_type.value
    return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Manage the pinned knowledge graph")
    commands = parser.add_subparsers(dest="command", required=True)
    import_command = commands.add_parser("import", help="Import all four pinned sources")
    import_command.add_argument("--attack", type=Path, required=True)
    import_command.add_argument("--atlas", type=Path, required=True)
    import_command.add_argument("--capec", type=Path, required=True)
    import_command.add_argument("--cwe", type=Path, required=True)
    import_command.add_argument("--embedding-batch-size", type=int, default=64)
    search_command = commands.add_parser(
        "search", help="Run read-only hybrid retrieval against the active snapshot"
    )
    search_command.add_argument("--query", required=True)
    search_command.add_argument(
        "--seed-type",
        choices=[item.value for item in SearchSeedType],
        default=SearchSeedType.THREAT_CONTEXT.value,
    )
    search_command.add_argument(
        "--dataset",
        action="append",
        choices=[item.value for item in Dataset],
        help="Narrow the seed-compatible datasets; may be repeated",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    arguments = _parser().parse_args(argv)
    settings = Settings()
    if not settings.openrouter_api_key:
        raise SystemExit("OPENROUTER_API_KEY is required for knowledge embeddings")
    if settings.openrouter_embedding_model != "openai/text-embedding-3-small":
        raise SystemExit("Checkpoint C requires openai/text-embedding-3-small")
    if settings.openrouter_embedding_dimensions != 1536:
        raise SystemExit("Checkpoint C requires 1536-dimensional embeddings")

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
    if arguments.command == "search":
        runtime_password = (
            settings.neo4j_runtime_password or settings.neo4j_import_password
        )
        if not runtime_password:
            raise SystemExit(
                "NEO4J_RUNTIME_PASSWORD (or NEO4J_IMPORT_PASSWORD for Community Edition) "
                "is required for knowledge search"
            )
        store = Neo4jRuntimeGraphStore.connect(
            uri=settings.neo4j_uri,
            username=settings.neo4j_runtime_username,
            password=runtime_password,
            database=settings.neo4j_database,
            fulltext_index=settings.neo4j_fulltext_index,
            vector_index=settings.neo4j_vector_index,
        )
        try:
            selected_datasets = (
                frozenset(Dataset(item) for item in arguments.dataset)
                if arguments.dataset
                else None
            )
            evidence = run_search(
                arguments.query,
                provider,
                store,
                seed_type=SearchSeedType(arguments.seed_type),
                datasets=selected_datasets,
                settings=SearchSettings(
                    lexical_limit=settings.knowledge_lexical_limit,
                    vector_limit=settings.knowledge_vector_limit,
                    seed_limit=settings.knowledge_seed_limit,
                    evidence_limit=settings.knowledge_evidence_limit,
                    edge_limit=settings.knowledge_edge_limit,
                    rrf_constant=settings.knowledge_rrf_constant,
                    relationship_allowlist=frozenset(
                        settings.knowledge_relationship_allowlist
                    ),
                ),
            )
            output = {
                "query": arguments.query,
                "seed_type": arguments.seed_type,
                "datasets": sorted(
                    item.value
                    for item in SearchRequest(
                        arguments.query,
                        SearchSeedType(arguments.seed_type),
                        selected_datasets,
                    ).effective_datasets
                ),
                "result_count": len(evidence),
                "evidence": [_evidence_view(item) for item in evidence],
            }
            print(json.dumps(output, indent=2, sort_keys=True))
        finally:
            store.close()
    else:
        if not settings.neo4j_import_password:
            raise SystemExit("NEO4J_IMPORT_PASSWORD is required for knowledge import")
        store = Neo4jImportGraphStore.connect(
            uri=settings.neo4j_uri,
            username=settings.neo4j_import_username,
            password=settings.neo4j_import_password,
            database=settings.neo4j_database,
            fulltext_index=settings.neo4j_fulltext_index,
            vector_index=settings.neo4j_vector_index,
        )
        try:
            started_at = now_iso()
            result = run_import(
                ImportPaths(
                    arguments.attack,
                    arguments.atlas,
                    arguments.capec,
                    arguments.cwe,
                ),
                provider,
                store,
                import_id=str(uuid4()),
                started_at=started_at,
                completed_at=now_iso,
                embedding_batch_size=arguments.embedding_batch_size,
            )
            print(json.dumps(result.manifest.to_dict(), indent=2, sort_keys=True))
        finally:
            store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
