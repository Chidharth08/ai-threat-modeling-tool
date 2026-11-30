from dataclasses import replace
from pathlib import Path

import pytest

from app.knowledge.graph import (
    ACTIVATE_SNAPSHOT,
    GraphStoreError,
    Neo4jImportGraphStore,
    publish_prepared_import,
)
from app.knowledge.importing import ImportStatus, PreparedImport, prepare_import
from app.knowledge.sources import (
    parse_attack_stix,
    parse_atlas_stix,
    parse_capec_xml,
    parse_cwe_xml,
)
from app.providers.base import EmbeddingResult


FIXTURES = Path(__file__).parent / "fixtures" / "knowledge"


class FakeEmbeddingProvider:
    name = "fake"
    model = "unused"

    def embed(self, texts, task_type):
        return EmbeddingResult(
            [[0.1] * 1536 for _ in texts],
            "fake",
            "openai/text-embedding-3-small",
            1536,
        )


class FakeSnapshotStore:
    def __init__(self) -> None:
        self.snapshots = {}
        self.active_import_id = None
        self.fail_publication = False

    def ensure_schema(self):
        return None

    def stage(self, prepared):
        self.snapshots[prepared.manifest.import_id] = {
            "status": "staging",
            "records": {item.logical_id: item for item in prepared.records},
            "manifest": prepared.manifest,
        }

    def publish(self, prepared, completed_manifest):
        if self.fail_publication:
            raise GraphStoreError("synthetic publication failure")
        snapshot = self.snapshots[prepared.manifest.import_id]
        if len(snapshot["records"]) != prepared.manifest.record_count:
            raise GraphStoreError("synthetic count mismatch")
        previous = self.active_import_id
        snapshot["status"] = "completed"
        snapshot["manifest"] = completed_manifest
        self.active_import_id = prepared.manifest.import_id
        return previous

    def mark_failed(self, failed_manifest):
        snapshot = self.snapshots.get(failed_manifest.import_id)
        if snapshot:
            snapshot["status"] = "failed"
            snapshot["manifest"] = failed_manifest

    def current_ids(self):
        return set(self.snapshots[self.active_import_id]["records"])


class CapturingResult:
    def __init__(self, rows=None):
        self._rows = rows or []

    def consume(self):
        return None

    def data(self):
        return self._rows


class CapturingSession:
    def __init__(self):
        self.calls = []

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, traceback):
        return False

    def run(self, query, **parameters):
        self.calls.append((query, parameters))
        if query.startswith("SHOW INDEXES"):
            return CapturingResult(
                [
                    {"name": "knowledge_fulltext", "state": "ONLINE", "type": "FULLTEXT"},
                    {"name": "knowledge_vector", "state": "ONLINE", "type": "VECTOR"},
                ]
            )
        return CapturingResult()


class CapturingDriver:
    def __init__(self):
        self.session_instance = CapturingSession()

    def session(self, *, database):
        assert database == "neo4j"
        return self.session_instance


def sources():
    return [
        parse_attack_stix(FIXTURES / "enterprise-attack-20.1.json"),
        parse_atlas_stix(FIXTURES / "stix-atlas-2026.10.json"),
        parse_capec_xml(FIXTURES / "capec_v3.9.xml"),
        parse_cwe_xml(FIXTURES / "cwec_v5.0.xml"),
    ]


def prepared(import_id):
    return prepare_import(
        sources(),
        FakeEmbeddingProvider(),
        import_id=import_id,
        started_at="2026-11-18T10:00:00+00:00",
    )


def test_publication_activates_completed_snapshot_and_reports_previous() -> None:
    store = FakeSnapshotStore()

    first = publish_prepared_import(
        store, prepared("import-1"), completed_at="2026-11-18T10:01:00+00:00"
    )
    second = publish_prepared_import(
        store, prepared("import-2"), completed_at="2026-11-18T10:02:00+00:00"
    )

    assert first.previous_import_id is None
    assert second.previous_import_id == "import-1"
    assert second.manifest.status is ImportStatus.COMPLETED
    assert store.active_import_id == "import-2"
    assert store.snapshots["import-1"]["status"] == "completed"


def test_record_absent_from_new_snapshot_is_not_current_but_old_snapshot_is_preserved() -> None:
    store = FakeSnapshotStore()
    first = prepared("import-old")
    publish_prepared_import(
        store, first, completed_at="2026-11-18T10:01:00+00:00"
    )
    new_records = [item for item in first.records if item.logical_id != "cwe:CWE-79"]
    new_manifest = replace(first.manifest, import_id="import-new", record_count=3)
    second = PreparedImport(new_manifest, new_records, first.relationships)

    publish_prepared_import(
        store, second, completed_at="2026-11-18T10:02:00+00:00"
    )

    assert "cwe:CWE-79" not in store.current_ids()
    assert "cwe:CWE-79" in store.snapshots["import-old"]["records"]


def test_failed_publication_preserves_previous_active_snapshot() -> None:
    store = FakeSnapshotStore()
    publish_prepared_import(
        store, prepared("import-good"), completed_at="2026-11-18T10:01:00+00:00"
    )
    store.fail_publication = True

    with pytest.raises(GraphStoreError, match="synthetic publication failure"):
        publish_prepared_import(
            store,
            prepared("import-bad"),
            completed_at="2026-11-18T10:02:00+00:00",
        )

    assert store.active_import_id == "import-good"
    assert store.snapshots["import-bad"]["status"] == "failed"


def test_neo4j_schema_has_snapshot_identity_fulltext_and_pinned_vector_contract() -> None:
    driver = CapturingDriver()
    store = Neo4jImportGraphStore(driver, database="neo4j")

    store.ensure_schema()

    queries = "\n".join(query for query, _ in driver.session_instance.calls)
    assert "REQUIRE (record.import_id, record.logical_id) IS UNIQUE" in queries
    assert "REQUIRE snapshot.import_id IS UNIQUE" in queries
    assert "CREATE FULLTEXT INDEX `knowledge_fulltext`" in queries
    assert "FOR (record:CurrentKnowledgeRecord)" in queries
    assert "record.name, record.description, record.external_id, record.text" in queries
    assert "CREATE VECTOR INDEX `knowledge_vector`" in queries
    assert "`vector.dimensions`: 1536" in queries
    assert "`vector.similarity_function`: 'cosine'" in queries
    show_call = next(
        parameters
        for query, parameters in driver.session_instance.calls
        if query.startswith("SHOW INDEXES")
    )
    assert show_call == {"names": ["knowledge_fulltext", "knowledge_vector"]}


def test_neo4j_schema_identifiers_reject_cypher_injection() -> None:
    with pytest.raises(ValueError, match="identifiers"):
        Neo4jImportGraphStore(
            CapturingDriver(),
            database="neo4j",
            vector_index="vector`) MATCH (n) DETACH DELETE n //",
        )


def test_activation_aggregates_records_and_merges_one_catalog_pointer() -> None:
    assert "collect(new_record) AS new_records" in ACTIVATE_SNAPSHOT
    assert "collect(DISTINCT old_pointer) AS old_pointers" in ACTIVATE_SNAPSHOT
    assert "FOREACH (pointer IN old_pointers | DELETE pointer)" in ACTIVATE_SNAPSHOT
    assert "MERGE (catalog)-[:ACTIVE_SNAPSHOT]->(snapshot)" in ACTIVATE_SNAPSHOT
    assert "CREATE (catalog)-[:ACTIVE_SNAPSHOT]->(snapshot)" not in ACTIVATE_SNAPSHOT
