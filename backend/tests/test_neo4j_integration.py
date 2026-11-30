import os
import time
from dataclasses import replace
from uuid import uuid4

import pytest


pytestmark = pytest.mark.neo4j_integration

if os.getenv("RUN_NEO4J_INTEGRATION") != "1":
    pytest.skip(
        "Set RUN_NEO4J_INTEGRATION=1 for the disposable local Neo4j demonstration",
        allow_module_level=True,
    )

neo4j = pytest.importorskip("neo4j")

from app.knowledge.graph import (  # noqa: E402
    GraphStoreError,
    Neo4jImportGraphStore,
    publish_prepared_import,
)
from app.knowledge.importing import PreparedImport, prepare_import  # noqa: E402
from app.knowledge.mapping import (  # noqa: E402
    MappingDecision,
    MappingFramework,
    MappingStatus,
    validate_mapping_decision,
)
from app.knowledge.models import (  # noqa: E402
    Dataset,
    KnowledgeRecord,
    KnowledgeRelationship,
    ParsedDataset,
    RecordType,
)
from app.knowledge.retrieval import (  # noqa: E402
    SearchRequest,
    SearchSeedType,
    SearchSettings,
    retrieve_evidence,
)
from app.knowledge.runtime_graph import Neo4jRuntimeGraphStore  # noqa: E402
from app.providers.base import EmbeddingResult  # noqa: E402


class SyntheticEmbeddingProvider:
    name = "synthetic"
    model = "unused"

    def embed(self, texts, task_type):
        vectors = []
        for text in texts:
            value = 1.0 if "T1190" in text or task_type == "search_query" else 0.25
            vectors.append([value] * 1536)
        return EmbeddingResult(
            vectors,
            "synthetic",
            "openai/text-embedding-3-small",
            1536,
        )


def record(dataset, external_id, name, record_type, version):
    return KnowledgeRecord(
        dataset=dataset,
        external_id=external_id,
        name=name,
        description=f"Synthetic description for {name}",
        record_type=record_type,
        active=True,
        revoked=False,
        source_version=version,
        source_object_id=f"synthetic--{external_id}",
    )


def synthetic_sources(cwe_id="CWE-79"):
    attack = record(
        Dataset.ATTACK, "T1190", "Exploit Public-Facing Application",
        RecordType.TECHNIQUE, "20.1",
    )
    atlas = record(
        Dataset.ATLAS, "AML.T0051", "LLM Prompt Injection",
        RecordType.TECHNIQUE, "2026.10",
    )
    capec = record(
        Dataset.CAPEC, "CAPEC-100", "Overflow Buffers",
        RecordType.ATTACK_PATTERN, "3.9",
    )
    cwe = record(
        Dataset.CWE, cwe_id, "Improper Neutralization" if cwe_id == "CWE-79" else "SQL Injection",
        RecordType.WEAKNESS, "5.0",
    )
    relationships = (
        [KnowledgeRelationship(attack.logical_id, cwe.logical_id, "related-to")]
        if cwe_id == "CWE-79"
        else []
    )
    return [
        ParsedDataset(Dataset.ATTACK, "20.1", [attack]),
        ParsedDataset(Dataset.ATLAS, "2026.10", [atlas]),
        ParsedDataset(Dataset.CAPEC, "3.9", [capec], relationships),
        ParsedDataset(Dataset.CWE, "5.0", [cwe]),
    ]


def wait_for_search(search, predicate, timeout=15.0):
    deadline = time.monotonic() + timeout
    last = None
    while time.monotonic() < deadline:
        last = search()
        if predicate(last):
            return last
        time.sleep(0.25)
    pytest.fail(f"Neo4j indexes did not reflect the publication in time; last={last}")


def test_local_community_snapshot_retrieval_mapping_and_rollback() -> None:
    uri = os.getenv("NEO4J_URI", "bolt://127.0.0.1:7687")
    username = os.getenv("NEO4J_IMPORT_USERNAME", "neo4j")
    password = os.getenv("NEO4J_IMPORT_PASSWORD")
    database = os.getenv("NEO4J_DATABASE", "neo4j")
    if not password:
        pytest.fail("NEO4J_IMPORT_PASSWORD is required for the integration demonstration")

    namespace = f"checkpoint-c-{uuid4()}"
    catalog_key = namespace
    driver = neo4j.GraphDatabase.driver(uri, auth=(username, password))
    driver.verify_connectivity()
    importer = Neo4jImportGraphStore(
        driver,
        database=database,
        catalog_key=catalog_key,
    )
    runtime = Neo4jRuntimeGraphStore(
        driver,
        database=database,
        catalog_key=catalog_key,
    )
    provider = SyntheticEmbeddingProvider()
    import_ids = []

    try:
        first_id = f"{namespace}-first"
        import_ids.append(first_id)
        first = prepare_import(
            synthetic_sources(),
            provider,
            import_id=first_id,
            started_at="2026-11-18T10:00:00+00:00",
        )
        publish_prepared_import(
            importer,
            first,
            completed_at="2026-11-18T10:01:00+00:00",
        )
        with driver.session(database=database) as session:
            pointer_count = session.run(
                "MATCH (:KnowledgeCatalog {key: $catalog_key})"
                "-[pointer:ACTIVE_SNAPSHOT]->(:KnowledgeSnapshot) "
                "RETURN count(pointer) AS count",
                catalog_key=catalog_key,
            ).single()["count"]
        assert pointer_count == 1

        evidence = wait_for_search(
            lambda: retrieve_evidence(
                SearchRequest("Exploit public service", SearchSeedType.THREAT_CONTEXT),
                provider,
                runtime,
                SearchSettings(seed_limit=2, evidence_limit=4),
            ),
            lambda result: any(item.external_id == "T1190" for item in result)
            and any(item.external_id == "CWE-79" for item in result),
        )
        evidence_ids = {item.logical_id for item in evidence}
        assert evidence_ids <= {
            "attack:T1190",
            "atlas:AML.T0051",
            "capec:CAPEC-100",
            "cwe:CWE-79",
        }
        assert any(
            context.source_logical_id == "attack:T1190"
            and context.relationship_type == "related-to"
            and context.target_logical_id == "cwe:CWE-79"
            and context.discovery_stage == "evidence_induced"
            for item in evidence
            for context in item.relationship_context
        )
        validate_mapping_decision(
            MappingDecision(
                MappingFramework.MITRE_ATTACK,
                MappingStatus.MAPPED,
                ("T1190",),
                "Synthetic mapping demonstration",
            ),
            evidence,
            runtime,
        )

        second_id = f"{namespace}-second"
        import_ids.append(second_id)
        second = prepare_import(
            synthetic_sources("CWE-89"),
            provider,
            import_id=second_id,
            started_at="2026-11-18T10:02:00+00:00",
        )
        result = publish_prepared_import(
            importer,
            second,
            completed_at="2026-11-18T10:03:00+00:00",
        )
        assert result.previous_import_id == first_id
        wait_for_search(
            lambda: runtime.lexical_search(
                "Injection", frozenset({Dataset.CWE}), 10
            ),
            lambda rows: any(item.external_id == "CWE-89" for item in rows)
            and all(item.external_id != "CWE-79" for item in rows),
        )

        failed_id = f"{namespace}-failed"
        import_ids.append(failed_id)
        invalid_records = list(second.records)
        invalid_records[0] = replace(invalid_records[0], vector=[0.1])
        invalid = PreparedImport(second.manifest, invalid_records, second.relationships)
        invalid = replace(
            invalid,
            manifest=replace(invalid.manifest, import_id=failed_id),
        )
        with pytest.raises(GraphStoreError, match="counts or embeddings"):
            publish_prepared_import(
                importer,
                invalid,
                completed_at="2026-11-18T10:04:00+00:00",
            )
        current = runtime.lexical_search("SQL Injection", frozenset({Dataset.CWE}), 10)
        assert any(item.external_id == "CWE-89" for item in current)
    finally:
        with driver.session(database=database) as session:
            session.run(
                "MATCH (catalog:KnowledgeCatalog {key: $catalog_key}) DETACH DELETE catalog",
                catalog_key=catalog_key,
            ).consume()
            session.run(
                "MATCH (node) WHERE node.import_id IN $import_ids DETACH DELETE node",
                import_ids=import_ids,
            ).consume()
        driver.close()
