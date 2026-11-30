import json
import re
from dataclasses import dataclass
from typing import Any, Callable, Protocol

from .importing import (
    EMBEDDING_DIMENSIONS,
    ImportManifest,
    PreparedImport,
    complete_import_manifest,
    fail_import_manifest,
)


class GraphStoreError(RuntimeError):
    pass


@dataclass(frozen=True)
class PublicationResult:
    manifest: ImportManifest
    previous_import_id: str | None


class ImportGraphStore(Protocol):
    def ensure_schema(self) -> None: ...

    def stage(self, prepared: PreparedImport) -> None: ...

    def publish(
        self, prepared: PreparedImport, completed_manifest: ImportManifest
    ) -> str | None: ...

    def mark_failed(self, failed_manifest: ImportManifest) -> None: ...


def publish_prepared_import(
    store: ImportGraphStore,
    prepared: PreparedImport,
    *,
    completed_at: str | Callable[[], str],
) -> PublicationResult:
    """Stage then atomically activate an import; never activates partial data."""
    store.ensure_schema()
    try:
        store.stage(prepared)
        completion_time = completed_at() if callable(completed_at) else completed_at
        completed = complete_import_manifest(
            prepared.manifest,
            completed_at=completion_time,
        )
        previous_import_id = store.publish(prepared, completed)
        return PublicationResult(completed, previous_import_id)
    except Exception as error:
        reason = str(error).strip() or type(error).__name__
        failed = fail_import_manifest(prepared.manifest, reason=reason[:500])
        try:
            store.mark_failed(failed)
        except Exception:
            pass
        if isinstance(error, GraphStoreError):
            raise
        raise GraphStoreError("Knowledge import publication failed") from error


RECORD_CONSTRAINT = """
CREATE CONSTRAINT knowledge_record_identity IF NOT EXISTS
FOR (record:KnowledgeRecord)
REQUIRE (record.import_id, record.logical_id) IS UNIQUE
""".strip()

SNAPSHOT_CONSTRAINT = """
CREATE CONSTRAINT knowledge_snapshot_identity IF NOT EXISTS
FOR (snapshot:KnowledgeSnapshot)
REQUIRE snapshot.import_id IS UNIQUE
""".strip()

CATALOG_CONSTRAINT = """
CREATE CONSTRAINT knowledge_catalog_key IF NOT EXISTS
FOR (catalog:KnowledgeCatalog)
REQUIRE catalog.key IS UNIQUE
""".strip()

CREATE_SNAPSHOT = """
MERGE (snapshot:KnowledgeSnapshot {import_id: $import_id})
ON CREATE SET snapshot.status = 'staging', snapshot.started_at = $started_at
SET snapshot.manifest_json = $manifest_json
RETURN snapshot.status AS status
""".strip()

STAGE_RECORDS = """
MATCH (snapshot:KnowledgeSnapshot {import_id: $import_id})
UNWIND $records AS row
MERGE (record:KnowledgeRecord {import_id: $import_id, logical_id: row.logical_id})
SET record.dataset = row.dataset,
    record.external_id = row.external_id,
    record.name = row.name,
    record.description = row.description,
    record.record_type = row.record_type,
    record.active = row.active,
    record.revoked = row.revoked,
    record.source_version = row.source_version,
    record.source_object_id = row.source_object_id,
    record.text = row.text,
    record.embedding = row.embedding
MERGE (snapshot)-[:CONTAINS]->(record)
""".strip()

STAGE_RELATIONSHIPS = """
UNWIND $relationships AS row
MATCH (source:KnowledgeRecord {import_id: $import_id, logical_id: row.source_logical_id})
MATCH (target:KnowledgeRecord {import_id: $import_id, logical_id: row.target_logical_id})
MERGE (source)-[relationship:KNOWLEDGE_RELATION {
  import_id: $import_id,
  relationship_type: row.relationship_type,
  target_logical_id: row.target_logical_id
}]->(target)
""".strip()

COUNT_STAGED_RECORDS = """
MATCH (:KnowledgeSnapshot {import_id: $import_id})-[:CONTAINS]->(record:KnowledgeRecord)
RETURN count(record) AS count,
       count(CASE WHEN size(record.embedding) <> $dimensions THEN 1 END) AS invalid_embeddings
""".strip()

COUNT_STAGED_RELATIONSHIPS = """
MATCH (:KnowledgeRecord {import_id: $import_id})-[relationship:KNOWLEDGE_RELATION {import_id: $import_id}]->(:KnowledgeRecord {import_id: $import_id})
RETURN count(relationship) AS count
""".strip()

ACTIVATE_SNAPSHOT = """
MATCH (snapshot:KnowledgeSnapshot {import_id: $import_id, status: 'staging'})
MATCH (snapshot)-[:CONTAINS]->(new_record:KnowledgeRecord)
WITH snapshot, collect(new_record) AS new_records
MERGE (catalog:KnowledgeCatalog {key: $catalog_key})
OPTIONAL MATCH (catalog)-[old_pointer:ACTIVE_SNAPSHOT]->(previous:KnowledgeSnapshot)
OPTIONAL MATCH (previous)-[:CONTAINS]->(old_record:KnowledgeRecord)
WITH snapshot, catalog, new_records,
     collect(DISTINCT old_pointer) AS old_pointers,
     collect(DISTINCT old_record) AS old_records,
     head(collect(DISTINCT previous)) AS previous
FOREACH (record IN old_records | REMOVE record:CurrentKnowledgeRecord)
FOREACH (pointer IN old_pointers | DELETE pointer)
FOREACH (record IN new_records | SET record:CurrentKnowledgeRecord)
MERGE (catalog)-[:ACTIVE_SNAPSHOT]->(snapshot)
SET snapshot.status = 'completed',
    snapshot.completed_at = $completed_at,
    snapshot.manifest_json = $manifest_json
RETURN previous.import_id AS previous_import_id
""".strip()

MARK_FAILED = """
MATCH (snapshot:KnowledgeSnapshot {import_id: $import_id})
WHERE snapshot.status = 'staging'
SET snapshot.status = 'failed', snapshot.manifest_json = $manifest_json,
    snapshot.failure_reason = $failure_reason
""".strip()


class Neo4jImportGraphStore:
    """Write-capable import adapter. Runtime retrieval uses a separate class."""

    def __init__(
        self,
        driver: Any,
        *,
        database: str,
        fulltext_index: str = "knowledge_fulltext",
        vector_index: str = "knowledge_vector",
        write_batch_size: int = 500,
        catalog_key: str = "active",
    ) -> None:
        self._driver = driver
        self._database = database
        self._fulltext_index = self._safe_identifier(fulltext_index)
        self._vector_index = self._safe_identifier(vector_index)
        if write_batch_size < 1:
            raise ValueError("Neo4j write batch size must be positive")
        self._write_batch_size = write_batch_size
        self._catalog_key = catalog_key

    @staticmethod
    def _safe_identifier(value: str) -> str:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", value):
            raise ValueError("Neo4j schema identifiers must be alphanumeric")
        return value

    @classmethod
    def connect(
        cls,
        *,
        uri: str,
        username: str,
        password: str,
        database: str,
        fulltext_index: str = "knowledge_fulltext",
        vector_index: str = "knowledge_vector",
        catalog_key: str = "active",
    ) -> "Neo4jImportGraphStore":
        from neo4j import GraphDatabase

        driver = GraphDatabase.driver(uri, auth=(username, password))
        driver.verify_connectivity()
        return cls(
            driver,
            database=database,
            fulltext_index=fulltext_index,
            vector_index=vector_index,
            catalog_key=catalog_key,
        )

    def close(self) -> None:
        self._driver.close()

    def ensure_schema(self) -> None:
        statements = [
            RECORD_CONSTRAINT,
            SNAPSHOT_CONSTRAINT,
            CATALOG_CONSTRAINT,
            (
                f"CREATE FULLTEXT INDEX `{self._fulltext_index}` IF NOT EXISTS "
                "FOR (record:CurrentKnowledgeRecord) "
                "ON EACH [record.name, record.description, record.external_id, record.text]"
            ),
            (
                f"CREATE VECTOR INDEX `{self._vector_index}` IF NOT EXISTS "
                "FOR (record:CurrentKnowledgeRecord) ON record.embedding "
                "OPTIONS {indexConfig: {"
                f"`vector.dimensions`: {EMBEDDING_DIMENSIONS}, "
                "`vector.similarity_function`: 'cosine'}}"
            ),
        ]
        try:
            with self._driver.session(database=self._database) as session:
                for statement in statements:
                    session.run(statement).consume()
                session.run("CALL db.awaitIndexes(300)").consume()
                rows = session.run(
                    "SHOW INDEXES YIELD name, state, type "
                    "WHERE name IN $names RETURN name, state, type",
                    names=[self._fulltext_index, self._vector_index],
                ).data()
        except Exception as error:
            raise GraphStoreError("Neo4j schema/index setup failed") from error
        found = {row["name"]: (row["state"], row["type"]) for row in rows}
        expected = {
            self._fulltext_index: ("ONLINE", "FULLTEXT"),
            self._vector_index: ("ONLINE", "VECTOR"),
        }
        if found != expected:
            raise GraphStoreError("Neo4j full-text and vector indexes are not ready")

    @staticmethod
    def _record_row(item: Any) -> dict:
        record = item.record
        return {
            "logical_id": record.logical_id,
            "dataset": record.dataset.value,
            "external_id": record.external_id,
            "name": record.name,
            "description": record.description,
            "record_type": record.record_type.value,
            "active": record.active,
            "revoked": record.revoked,
            "source_version": record.source_version,
            "source_object_id": record.source_object_id,
            "text": item.text,
            "embedding": item.vector,
        }

    def stage(self, prepared: PreparedImport) -> None:
        manifest = prepared.manifest
        try:
            with self._driver.session(database=self._database) as session:
                status = session.run(
                    CREATE_SNAPSHOT,
                    import_id=manifest.import_id,
                    started_at=manifest.started_at,
                    manifest_json=json.dumps(manifest.to_dict(), sort_keys=True),
                ).single()["status"]
                if status != "staging":
                    raise GraphStoreError("Import ID already belongs to a non-staging snapshot")
                rows = [self._record_row(item) for item in prepared.records]
                for offset in range(0, len(rows), self._write_batch_size):
                    session.run(
                        STAGE_RECORDS,
                        import_id=manifest.import_id,
                        records=rows[offset : offset + self._write_batch_size],
                    ).consume()
                relationships = [
                    {
                        "source_logical_id": item.source_logical_id,
                        "target_logical_id": item.target_logical_id,
                        "relationship_type": item.relationship_type,
                    }
                    for item in prepared.relationships
                ]
                if relationships:
                    session.run(
                        STAGE_RELATIONSHIPS,
                        import_id=manifest.import_id,
                        relationships=relationships,
                    ).consume()
        except GraphStoreError:
            raise
        except Exception as error:
            raise GraphStoreError("Neo4j staging write failed") from error

    def publish(
        self, prepared: PreparedImport, completed_manifest: ImportManifest
    ) -> str | None:
        import_id = prepared.manifest.import_id

        def activate(transaction: Any) -> str | None:
            record_counts = transaction.run(
                COUNT_STAGED_RECORDS,
                import_id=import_id,
                dimensions=EMBEDDING_DIMENSIONS,
            ).single()
            relationship_counts = transaction.run(
                COUNT_STAGED_RELATIONSHIPS,
                import_id=import_id,
            ).single()
            if (
                record_counts["count"] != prepared.manifest.record_count
                or record_counts["invalid_embeddings"] != 0
                or relationship_counts["count"] != prepared.manifest.relationship_count
            ):
                raise GraphStoreError("Staged snapshot counts or embeddings are invalid")
            result = transaction.run(
                ACTIVATE_SNAPSHOT,
                import_id=import_id,
                catalog_key=self._catalog_key,
                completed_at=completed_manifest.completed_at,
                manifest_json=json.dumps(completed_manifest.to_dict(), sort_keys=True),
            ).single()
            if result is None:
                raise GraphStoreError("Staged snapshot is missing or no longer staging")
            return result["previous_import_id"]

        try:
            with self._driver.session(database=self._database) as session:
                return session.execute_write(activate)
        except GraphStoreError:
            raise
        except Exception as error:
            raise GraphStoreError("Neo4j snapshot publication failed") from error

    def mark_failed(self, failed_manifest: ImportManifest) -> None:
        try:
            with self._driver.session(database=self._database) as session:
                session.run(
                    MARK_FAILED,
                    import_id=failed_manifest.import_id,
                    manifest_json=json.dumps(failed_manifest.to_dict(), sort_keys=True),
                    failure_reason=failed_manifest.failure_reason,
                ).consume()
        except Exception as error:
            raise GraphStoreError("Could not mark staged Neo4j import as failed") from error
