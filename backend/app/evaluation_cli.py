"""Checkpoint G CLI. Only `match` and `snapshot-ids` contact external services."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .config import Settings
from .evaluation import (
    JUDGE_MODEL, EvaluationError, aggregate_runs, build_run, draft_adjudication,
    load_golden_system, propose_matches, render_report, score_run,
    score_rejected_captures,
)
from .knowledge.runtime_graph import Neo4jRuntimeGraphStore
from .providers.openrouter import OpenRouterProvider


def _read(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _write(path: Path, value: dict | str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Threat evaluation harness")
    sub = parser.add_subparsers(dest="command", required=True)
    prepare = sub.add_parser("prepare-run", help="Join exported threat set with evaluation capture")
    for name in ("threat-set", "capture", "output"):
        prepare.add_argument(f"--{name}", type=Path, required=True)
    prepare.add_argument("--system-id", required=True)
    prepare.add_argument("--split", choices=("dev", "test"), required=True)
    prepare.add_argument("--fallback-used", action="store_true")

    match = sub.add_parser("match", help="Live embeddings and Haiku 5.5 judge proposals")
    for name in ("golden", "run", "target-map", "proposals-output", "draft-output"):
        match.add_argument(f"--{name}", type=Path, required=True)
    match.add_argument("--allow-live", action="store_true", help="Acknowledge paid OpenRouter calls")

    score = sub.add_parser("score", help="Offline scoring from final human adjudication")
    for name in ("suite", "json-output", "markdown-output"):
        score.add_argument(f"--{name}", type=Path, required=True)

    snapshot = sub.add_parser("snapshot-ids", help="Export valid IDs from active Neo4j snapshot")
    snapshot.add_argument("--output", type=Path, required=True)
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    if args.command == "prepare-run":
        run = build_run(_read(args.threat_set), _read(args.capture), system_id=args.system_id,
                        split=args.split, fallback_used=args.fallback_used)
        _write(args.output, run)
        return 0

    if args.command == "match":
        if not args.allow_live:
            raise EvaluationError("Matching makes paid OpenRouter calls; pass --allow-live")
        settings = Settings()
        if not settings.openrouter_api_key:
            raise EvaluationError("OPENROUTER_API_KEY is required for matching")
        judge = OpenRouterProvider(
            api_key=settings.openrouter_api_key, model=JUDGE_MODEL,
            timeout_ms=settings.openrouter_timeout_ms,
            max_output_tokens=settings.openrouter_max_output_tokens,
            max_cost_usd=settings.openrouter_max_cost_usd,
            prompt_cost_per_token=settings.openrouter_eval_prompt_cost_per_token,
            completion_cost_per_token=settings.openrouter_eval_completion_cost_per_token,
            embedding_model=settings.openrouter_embedding_model,
            embedding_dimensions=settings.openrouter_embedding_dimensions,
        )
        golden = load_golden_system(args.golden)
        run = _read(args.run)
        proposals = propose_matches(golden, run, _read(args.target_map), judge, judge)
        _write(args.proposals_output, proposals)
        _write(args.draft_output, draft_adjudication(run, proposals))
        return 0

    if args.command == "score":
        suite = _read(args.suite)
        root = args.suite.parent
        active_file = _read(root / suite["active_ids"])
        active_ids = {framework: set(active_file.get(framework, []))
                      for framework in ("mitre_attack", "mitre_atlas")}
        results = []
        for case in suite["cases"]:
            golden = load_golden_system(root / case["golden"])
            run = _read(root / case["run"])
            final = _read(root / case["final"])
            proposals = _read(root / case["proposals"]) if case.get("proposals") else None
            results.append(score_run(golden, run, final, active_ids, proposals,
                                     active_import_id=active_file.get("import_id")))
        aggregate = aggregate_runs(results)
        rejected = score_rejected_captures(
            [_read(root / path) for path in suite.get("rejected_captures", [])], active_ids
        )
        output = {"active_snapshot": {key: active_file.get(key) for key in ("import_id", "source_versions")},
                  "runs": results, "aggregate": aggregate, "rejected_attempts": rejected}
        _write(args.json_output, output)
        _write(args.markdown_output, render_report(results, aggregate, rejected))
        return 0 if all(r["published_zero_invalid_gate"] for r in results) else 2

    settings = Settings()
    if not settings.neo4j_runtime_password:
        raise EvaluationError("NEO4J_RUNTIME_PASSWORD is required for snapshot-ids")
    graph = Neo4jRuntimeGraphStore.connect(
        uri=settings.neo4j_uri, username=settings.neo4j_runtime_username,
        password=settings.neo4j_runtime_password, database=settings.neo4j_database,
        fulltext_index=settings.neo4j_fulltext_index, vector_index=settings.neo4j_vector_index,
    )
    try:
        import_id, manifest = graph.active_snapshot_manifest()
        rows = graph._read(
            "MATCH (:KnowledgeCatalog {key: $catalog_key})-[:ACTIVE_SNAPSHOT]->"
            "(:KnowledgeSnapshot)-[:CONTAINS]->(n:CurrentKnowledgeRecord) "
            "WHERE n.record_type = 'technique' AND n.active = true AND n.revoked = false "
            "AND n.dataset IN ['attack', 'atlas'] "
            "RETURN n.dataset AS dataset, n.external_id AS external_id ORDER BY dataset, external_id",
            catalog_key=graph._catalog_key,
        )
        _write(args.output, {
            "import_id": import_id, "source_versions": manifest.get("source_versions"),
            "mitre_attack": sorted({r["external_id"] for r in rows if r["dataset"] == "attack"}),
            "mitre_atlas": sorted({r["external_id"] for r in rows if r["dataset"] == "atlas"}),
        })
    finally:
        graph.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
