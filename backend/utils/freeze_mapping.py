"""Freeze the current D retrieval shortlist for a local, read-only mapping replay.

The output contains project scenarios and catalog descriptions. It stays in
ignored .data/ and must never be committed.
"""

import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.config import Settings
from app.knowledge.mapping import MappingFramework
from app.knowledge.runtime_graph import Neo4jRuntimeGraphStore


def freeze(report: dict, threats: list[dict], snapshot_id: str, resolve) -> dict:
    if report["snapshot_id"] != snapshot_id or len(report["cases"]) != len(threats):
        raise ValueError("Retrieval report does not match the active snapshot or threat set")
    cases = []
    for index, (case, threat) in enumerate(zip(report["cases"], threats), 1):
        if case["number"] != index or case["scenario"] != threat["scenario"]:
            raise ValueError(f"Retrieval report differs from saved threat {index}")
        ids = case["modes"]["candidate_attacker_vector12"]["ids"]
        if len(ids) != len(set(ids)) or len(ids) > 12:
            raise ValueError(f"Invalid shortlist for threat {index}")
        techniques = []
        for technique_id in ids:
            record = resolve(MappingFramework.MITRE_ATTACK, technique_id)
            if record is None or not record.active or record.revoked:
                raise ValueError(f"Technique {technique_id} is unavailable")
            techniques.append({
                "logical_id": record.logical_id,
                "dataset": record.dataset.value,
                "external_id": record.external_id,
                "name": record.name,
                "description": record.description,
                "record_type": record.record_type.value,
                "active": record.active,
                "revoked": record.revoked,
                "source_version": record.source_version,
                "import_id": record.import_id,
                "source_object_id": record.source_object_id,
            })
        cases.append({
            "number": index,
            "candidate_id": f"candidate-{index}",
            "target_id": threat["target_id"],
            "target_type": threat["target_type"],
            "stride_category": threat["stride_category"],
            "title": threat["title"],
            "scenario": threat["scenario"],
            "impact": threat["impact"],
            "rationale": threat["rationale"],
            "label": case["label"],
            "prior_mapping_ids": case["fixed_hybrid_mapping_ids"],
            "techniques": techniques,
        })
    return {"snapshot_id": snapshot_id, "source_threat_set_id": report["source_threat_set_id"], "cases": cases}


def main() -> None:
    root = Path(__file__).resolve().parents[2]
    report = json.loads((root / ".data/mapping-production-retrieval.json").read_text(encoding="utf-8"))
    import sqlite3
    with sqlite3.connect(root / ".data/app.sqlite3") as connection:
        row = connection.execute(
            "SELECT content_json FROM threat_sets WHERE threat_set_id = ?",
            (report["source_threat_set_id"],),
        ).fetchone()
    if row is None:
        raise SystemExit("The source threat set is unavailable")
    saved = json.loads(row[0])
    settings = Settings()
    graph = Neo4jRuntimeGraphStore.connect(
        uri=settings.neo4j_uri, username=settings.neo4j_runtime_username,
        password=settings.neo4j_runtime_password, database=settings.neo4j_database,
        fulltext_index=settings.neo4j_fulltext_index, vector_index=settings.neo4j_vector_index,
    )
    try:
        snapshot_id, _ = graph.active_snapshot_manifest()
        result = freeze(report, saved["threats"], snapshot_id, graph.resolve_mapping_target)
    finally:
        graph.close()
    output = root / ".data/mapping-frozen.json"
    output.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(f"Froze {len(result['cases'])} cases in {output}")


if __name__ == "__main__":
    main()
