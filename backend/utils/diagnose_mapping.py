"""Read-only Checkpoint D retrieval comparison on the saved 19 scenarios.

Labels below are provisional manual judgments. Unresolved cases are excluded
from accuracy counts until independently reviewed.
"""

import json
import sqlite3
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import Settings
from app.knowledge.models import Dataset
from app.knowledge.retrieval import (
    RetrievalMode, SearchRequest, SearchSeedType, SearchSettings, retrieve_evidence,
)
from app.knowledge.runtime_graph import Neo4jRuntimeGraphStore
from app.providers.openrouter import OpenRouterProvider
from app.threats import ThreatGenerationService, derive_dfd_targets


LABELS = {
    4: ("clear", ["T1565.002"], ["T1106", "T1557.002"], "HTTP data is modified in transit; no native OS API or ARP poisoning is stated."),
    5: ("clear", [], ["T1059.009", "T1528", "T1550.001"], "Missing auditability is not itself one of these attacker techniques."),
    6: ("clear", [], ["T1552.005", "T1528", "T1550.001"], "Passive exposure is described; metadata API access and token theft are unstated."),
    7: ("clear", ["T1499", "T1499.002", "T1499.003"], [], "High-rate requests exhaust a service or application."),
    9: ("clear", [], ["T1677", "T1648", "T1053.007"], "Workflow input tampering does not state pipeline, serverless execution, or container jobs."),
    10: ("clear", [], ["T1530", "T1567.004", "T1213.005"], "Passive connector leakage does not state data collection or webhook exfiltration."),
    14: ("clear", [], ["T1078.004", "T1550.001", "T1021.007"], "Missing attribution does not state account or remote-service abuse."),
    15: ("clear", ["T1499", "T1499.002", "T1499.003"], ["T1496.004"], "Request flooding fits exhaustion; compromised SaaS resource hijacking is unstated."),
    16: ("clear", [], ["T1219.001", "T1528", "T1552.007"], "Reading portal documentation does not state IDE tunneling, token theft, or container APIs."),
    17: ("clear", [], ["T1056.003", "T1127.002", "T1608.007"], "Editing docs does not state credential capture, ClickOnce execution, or AI retrieval."),
    18: ("clear", ["T1499"], ["T1056.003", "T1106", "T1127.002"], "Disrupting a portal is DoS, not capture, native OS APIs, or ClickOnce."),
}


def score_case(label, retrieved_ids, selected_ids):
    if label["status"] != "clear":
        return None
    retrieved, selected = set(retrieved_ids), set(selected_ids)
    acceptable, excluded = set(label["acceptable"]), set(label["excluded"])
    result = {
        "acceptable_retrieved": sorted(acceptable & retrieved),
        "acceptable_selected": sorted(acceptable & selected),
        "excluded_retrieved": sorted(excluded & retrieved),
        "excluded_selected": sorted(excluded & selected),
        "retrieval_has_match": bool(acceptable & retrieved) if acceptable else None,
        "mapping_missed_available_match": bool(acceptable & retrieved) and not bool(acceptable & selected),
    }
    return result


class CachedEmbeddings:
    def __init__(self, provider):
        self.provider = provider
        self.cache = {}

    def embed(self, texts, task_type):
        key = (tuple(texts), task_type)
        if key not in self.cache:
            self.cache[key] = self.provider.embed(texts, task_type)
        return self.cache[key]


def build_query(candidate, target, style="baseline"):
    if style == "scenario":
        return candidate["scenario"]
    if style != "baseline":
        raise ValueError(f"Unknown query style: {style}")
    return " ".join(part for part in (
        target.name, target.description, candidate["stride_category"],
        candidate["title"], candidate["scenario"],
    ) if part)


def retrieve_for_mode(candidate, target, mode, provider, graph, settings, query_style="baseline"):
    query = build_query(candidate, target, query_style)
    requests = [
        SearchRequest(query, SearchSeedType.THREAT_CONTEXT),
        SearchRequest(query, SearchSeedType.ATTACK_TECHNIQUE),
    ]
    if target.is_ai_target:
        requests.append(SearchRequest(query, SearchSeedType.ATLAS_TECHNIQUE))
    merged = {}
    for request in requests:
        for item in retrieve_evidence(request, provider, graph, settings, mode=mode):
            merged.setdefault(item.logical_id, item)
    return list(merged.values())[:settings.evidence_limit]


def main():
    query_style = "scenario" if "--scenario-query" in sys.argv[1:] else "baseline"
    production = "--production" in sys.argv[1:]
    root = Path(__file__).resolve().parents[2]
    settings = Settings()
    with sqlite3.connect(root / ".data/app.sqlite3") as connection:
        saved = connection.execute(
            "SELECT content_json FROM threat_sets ORDER BY created_at DESC LIMIT 1"
        ).fetchone()
        if not saved:
            raise SystemExit("Saved threat set is required")
        dfd_row = connection.execute(
            "SELECT content_json FROM dfds WHERE project_id = ? ORDER BY rowid DESC LIMIT 1",
            (json.loads(saved[0])["project_id"],),
        ).fetchone()
    if not dfd_row:
        raise SystemExit("Saved threat set and DFD are required")
    threat_set = json.loads(saved[0])
    dfd = json.loads(dfd_row[0])
    if len(threat_set["threats"]) != 19 or (dfd["dfd_id"], dfd["dfd_version"]) != (threat_set["dfd_id"], threat_set["dfd_version"]):
        raise SystemExit("Expected the original 19 threats and matching DFD")
    prior = json.loads((root / ".data/mapping-diagnostic.json").read_text(encoding="utf-8"))
    if len(prior) != 19 or any(prior[i]["scenario"] != threat["scenario"] for i, threat in enumerate(threat_set["threats"])):
        raise SystemExit("Fixed-shortlist mapping report does not match the saved scenarios")
    provider = CachedEmbeddings(OpenRouterProvider(
        api_key=settings.openrouter_api_key, model=settings.openrouter_model,
        timeout_ms=settings.openrouter_timeout_ms,
        max_output_tokens=settings.openrouter_max_output_tokens,
        max_cost_usd=settings.openrouter_max_cost_usd,
        prompt_cost_per_token=settings.openrouter_prompt_cost_per_token,
        completion_cost_per_token=settings.openrouter_completion_cost_per_token,
    ))
    search_settings = SearchSettings(
        lexical_limit=settings.knowledge_lexical_limit,
        vector_limit=settings.knowledge_vector_limit,
        seed_limit=settings.knowledge_seed_limit,
        evidence_limit=settings.knowledge_evidence_limit,
        edge_limit=settings.knowledge_edge_limit,
        rrf_constant=settings.knowledge_rrf_constant,
        relationship_allowlist=frozenset(settings.knowledge_relationship_allowlist),
    )
    graph = Neo4jRuntimeGraphStore.connect(
        uri=settings.neo4j_uri, username=settings.neo4j_runtime_username,
        password=settings.neo4j_runtime_password, database=settings.neo4j_database,
        fulltext_index=settings.neo4j_fulltext_index,
        vector_index=settings.neo4j_vector_index,
    )
    try:
        snapshot_id, _ = graph.active_snapshot_manifest()
        targets = derive_dfd_targets(dfd)
        service = ThreatGenerationService(
            primary_provider=provider, fallback_provider=None, graph=graph,
            reload_dfd=lambda: {"dfd": dfd}, search_settings=search_settings,
        )
        report = []
        for index, threat in enumerate(threat_set["threats"], 1):
            label_tuple = LABELS.get(index)
            label = (
                {"status": label_tuple[0], "acceptable": label_tuple[1],
                 "excluded": label_tuple[2], "rationale": label_tuple[3]}
                if label_tuple else {"status": "unresolved", "acceptable": [],
                                     "excluded": [], "rationale": "Requires independent adjudication."}
            )
            modes = {}
            variants = ["candidate_attacker_vector12"] if production else [
                RetrievalMode.VECTOR_EXPANDED.value, RetrievalMode.HYBRID_EXPANDED.value,
            ]
            for variant in variants:
                evidence = (
                    service._retrieve_candidate_evidence(provider, threat, targets[threat["target_id"]])
                    if production else retrieve_for_mode(
                        threat, targets[threat["target_id"]], RetrievalMode(variant),
                        provider, graph, search_settings, query_style,
                    )
                )
                techniques = [item for item in evidence if item.dataset is Dataset.ATTACK]
                ids = [item.external_id for item in techniques]
                modes[variant] = {
                    "ids": ids,
                    "techniques": [{"id": item.external_id, "name": item.name,
                                    "sources": list(item.retrieval_sources)} for item in techniques],
                    "score": score_case(label, ids, prior[index-1]["new_attack_ids"]),
                }
            report.append({
                "number": index, "title": threat["title"], "scenario": threat["scenario"],
                "label": label, "fixed_hybrid_mapping_ids": prior[index-1]["new_attack_ids"],
                "modes": modes,
            })
            print(json.dumps({
                "case": index, "label": label["status"], "acceptable": label["acceptable"],
                "hits": {name: modes[name]["score"]["acceptable_retrieved"] for name in variants} if label["status"] == "clear" else None,
                "mapped": prior[index-1]["new_attack_ids"],
            }), flush=True)
        output = root / (
            ".data/mapping-production-retrieval.json" if production else
            ".data/mapping-scenario-query-comparison.json" if query_style == "scenario" else
            ".data/mapping-mode-comparison.json"
        )
        output.write_text(json.dumps({
            "snapshot_id": snapshot_id, "source_threat_set_id": threat_set["threat_set_id"],
            "query_style": query_style,
            "modes": variants,
            "cases": report,
        }, indent=2), encoding="utf-8")
        print(f"Local report: {output}")
    finally:
        graph.close()


if __name__ == "__main__":
    main()
