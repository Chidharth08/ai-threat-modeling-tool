"""Read-only mapping comparison for the latest saved threat set."""

import argparse
import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import Settings
from app.db import Database
from app.knowledge.runtime_graph import Neo4jRuntimeGraphStore
from app.knowledge.models import Dataset, RecordType
from app.knowledge.retrieval import KnowledgeEvidence
from app.providers.openrouter import OpenRouterProvider
from app.threats import ThreatGenerationService, ThreatValidationError, prefer_specific_technique_ids


REPLAY_MODELS = {
    "openai/gpt-5.4-mini": (0.75e-6, 4.5e-6),
    "openai/gpt-5.4": (2.5e-6, 15e-6),
}


def replay_pricing(model: str) -> tuple[float, float]:
    return REPLAY_MODELS[model]


def replay_paths(root: Path, model: str, *, frozen: bool) -> tuple[Path, Path]:
    if not frozen:
        return root / ".data/mapping-diagnostic.json", root / ".data/mapping-summary.json"
    name = model.split("/")[-1]
    return (
        root / f".data/mapping-frozen-{name}-replay.json",
        root / f".data/mapping-frozen-{name}-summary.json",
    )


def build_diagnostic(threats, retrieved, mapping):
    """Show exactly which ATT&CK descriptions reached the mapping stage."""
    result = []
    for index, threat in enumerate(threats, 1):
        candidate_id = f"candidate-{index}"
        old_ids = next(
            item["technique_ids"] for item in threat["mapping_decisions"]
            if item["framework"] == "mitre_attack"
        )
        proposed = mapping.get("mappings", {}).get(candidate_id, {}).get("mitre_attack")
        new_ids = prefer_specific_technique_ids([
            item["technique_id"] for item in proposed.get("judgments", []) if item["fit"] == "yes"
        ]) if proposed else []
        techniques = [
            {
                "id": item.external_id, "name": item.name,
                "description": item.description,
                "sources": list(item.retrieval_sources),
                "selected_before": item.external_id in old_ids,
                "selected_now": item.external_id in new_ids,
            }
            for item in retrieved.get(candidate_id, [])
            if item.dataset.value == "attack" and item.record_type.value == "technique"
        ]
        result.append({
            "number": index, "title": threat["title"], "scenario": threat["scenario"],
            "old_attack_ids": old_ids, "new_attack_ids": new_ids,
            "old_ids_missing_from_current_shortlist": sorted(set(old_ids) - {item["id"] for item in techniques}),
            "attacker_action": proposed.get("attacker_action") if proposed else None,
            "judgments": proposed.get("judgments") if proposed else None,
            "retrieved_techniques": techniques,
        })
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--frozen", action="store_true", help="Use the saved 19-case shortlist and descriptions")
    parser.add_argument("--model", choices=tuple(REPLAY_MODELS), required=True,
                        help="Explicit archival model for this historical comparison")
    args = parser.parse_args()
    use_frozen = args.frozen
    root = Path(__file__).resolve().parents[2]
    frozen = json.loads((root / ".data/mapping-frozen.json").read_text(encoding="utf-8")) if use_frozen else None
    settings = Settings()
    database = Database(root / ".data/app.sqlite3")
    with database.connect() as connection:
        row = connection.execute(
            "SELECT content_json FROM threat_sets ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
    if row is None:
        raise SystemExit("No saved threat set")
    old = json.loads(row["content_json"])
    if len(old["threats"]) != 19:
        raise SystemExit(f"Expected 19 saved threats; found {len(old['threats'])}")
    if frozen and (frozen["source_threat_set_id"] != old["threat_set_id"] or len(frozen["cases"]) != 19):
        raise SystemExit("Frozen shortlist does not match the saved threat set")
    dfd_record = database.get_dfd(old["project_id"])
    if dfd_record is None:
        raise SystemExit("Approved DFD is unavailable")
    dfd = dfd_record["dfd"]
    if dfd["dfd_id"] != old["dfd_id"] or dfd["dfd_version"] != old["dfd_version"]:
        raise SystemExit("Saved threats do not match current DFD")
    actual = OpenRouterProvider(
        api_key=settings.openrouter_api_key,
        model=args.model,
        timeout_ms=settings.openrouter_timeout_ms,
        max_output_tokens=settings.openrouter_max_output_tokens,
        max_cost_usd=0.20,
        prompt_cost_per_token=replay_pricing(args.model)[0],
        completion_cost_per_token=replay_pricing(args.model)[1],
    )

    class ReplayProvider:
        name = actual.name
        model = actual.model
        mappings = None

        def embed(self, texts, task_type):
            return actual.embed(texts, task_type)

        def generate_structured(self, request):
            if request.task == "threat_enumerate":
                return {"candidates": [
                    {"candidate_id": f"candidate-{index}", "target_id": threat["target_id"],
                     "target_type": threat["target_type"], "stride_category": threat["stride_category"],
                     "title": threat["title"], "scenario": threat["scenario"],
                     "impact": threat["impact"], "rationale": threat["rationale"]}
                    for index, threat in enumerate(old["threats"], 1)
                ]}
            if request.task == "technique_map":
                response = actual.generate_structured(request)
                result = response.output_or_raise()
                if self.mappings is None:
                    self.mappings = {"mappings": {}}
                self.mappings["mappings"].update(result["mappings"])
                return response
            if request.task == "mitigate_and_review":
                raise SystemExit("Mapping replay complete; no threat set published")
            raise RuntimeError(request.task)

    replay = ReplayProvider()
    retrieved_by_candidate = {}

    class RecordingService(ThreatGenerationService):
        def _retrieve_candidate_evidence(self, provider, candidate, target):
            if frozen:
                case = frozen["cases"][int(candidate["candidate_id"].split("-")[-1]) - 1]
                if candidate["scenario"] != case["scenario"]:
                    raise SystemExit("Frozen scenario differs from replay candidate")
                evidence = [KnowledgeEvidence(
                    logical_id=item["logical_id"], dataset=Dataset(item["dataset"]),
                    external_id=item["external_id"], name=item["name"],
                    description=item["description"], record_type=RecordType(item["record_type"]),
                    active=item["active"], revoked=item["revoked"],
                    source_version=item["source_version"], fused_score=0.0,
                    retrieval_sources=("frozen",), import_id=item["import_id"],
                    source_object_id=item["source_object_id"],
                ) for item in case["techniques"]]
            else:
                evidence = super()._retrieve_candidate_evidence(provider, candidate, target)
            retrieved_by_candidate[candidate["candidate_id"]] = evidence
            return evidence
    graph = Neo4jRuntimeGraphStore.connect(
        uri=settings.neo4j_uri, username=settings.neo4j_runtime_username,
        password=settings.neo4j_runtime_password, database=settings.neo4j_database,
        fulltext_index=settings.neo4j_fulltext_index, vector_index=settings.neo4j_vector_index,
    )
    try:
        if frozen:
            active_snapshot, _ = graph.active_snapshot_manifest()
            if active_snapshot != frozen["snapshot_id"]:
                raise SystemExit("Knowledge snapshot changed since the shortlist was frozen")
            for case, threat in zip(frozen["cases"], old["threats"]):
                if case["scenario"] != threat["scenario"] or case["target_id"] != threat["target_id"]:
                    raise SystemExit("Frozen candidate differs from saved threat")
        service = RecordingService(
            primary_provider=replay, fallback_provider=None, graph=graph,
            reload_dfd=lambda: dfd_record, retry_delay_seconds=0,
        )
        validation_error = None
        try:
            service.generate({"id": old["project_id"], "frameworks": old["frameworks"]}, dfd)
        except SystemExit as finished:
            if replay.mappings is None:
                raise
            print(str(finished))
        except ThreatValidationError as error:
            if replay.mappings is None:
                raise
            validation_error = str(error)
            print(f"Replay mapping failed validation: {validation_error}")
        diagnostic = build_diagnostic(old["threats"], retrieved_by_candidate, replay.mappings)
        report_path, summary_path = replay_paths(root, args.model, frozen=bool(frozen))
        report_path.write_text(json.dumps(diagnostic, indent=2), encoding="utf-8")
        print(f"Full local diagnostic: {report_path}")
        for item in diagnostic:
            print(json.dumps({key: item[key] for key in (
                "number", "title", "old_attack_ids", "new_attack_ids",
                "old_ids_missing_from_current_shortlist",
            )}))
        if frozen:
            from utils.diagnose_mapping import score_case
            clear = []
            for case, item in zip(frozen["cases"], diagnostic):
                score = score_case(case["label"],
                                   [technique["external_id"] for technique in case["techniques"]],
                                   item["new_attack_ids"])
                if score is not None:
                    clear.append({"number": case["number"], **score})
            summary = {
                "model": args.model,
                "source_threat_set_id": frozen["source_threat_set_id"],
                "snapshot_id": frozen["snapshot_id"],
                "validation_error": validation_error,
                "clear_cases": len(clear),
                "unresolved_cases": len(frozen["cases"]) - len(clear),
                "acceptable_selected_cases": sum(bool(item["acceptable_selected"]) for item in clear),
                "excluded_selected_ids": sum(len(item["excluded_selected"]) for item in clear),
                "clear_case_details": clear,
            }
            summary_path.write_text(json.dumps(summary, indent=2), encoding="utf-8")
            print(f"Frozen-case summary: {summary_path}")
            print(json.dumps({key: value for key, value in summary.items() if key != "clear_case_details"}))
        if validation_error:
            print("This comparison shows raw proposals; the application rejected the mapping set.")
            raise SystemExit(2)
    finally:
        graph.close()


if __name__ == "__main__":
    main()
