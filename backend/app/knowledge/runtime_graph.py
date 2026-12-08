import json
import re
from typing import Any

from .models import Dataset, RecordType
from .mapping import MappingFramework
from .retrieval import (
    ExpandedRecord,
    GraphSearchRecord,
    RelationshipContext,
    RetrievalError,
)


_LUCENE_SPECIAL = re.compile(r'(&&|\|\||[+\-!(){}\[\]^"~*?:\\/])')


def escape_fulltext_query(value: str) -> str:
    """Treat application text as Lucene terms, not full-text query syntax."""
    normalized = " ".join(value.split())
    return _LUCENE_SPECIAL.sub(lambda match: "\\" + match.group(0), normalized)


LEXICAL_SEARCH = """
CALL db.index.fulltext.queryNodes($index_name, $search_text, {limit: $candidate_limit})
YIELD node, score
MATCH (:KnowledgeCatalog {key: $catalog_key})-[:ACTIVE_SNAPSHOT]->
      (:KnowledgeSnapshot)-[:CONTAINS]->(node)
WHERE node:CurrentKnowledgeRecord AND node.dataset IN $datasets
  AND node.active = true AND node.revoked = false
RETURN node.logical_id AS logical_id, node.dataset AS dataset,
       node.external_id AS external_id, node.name AS name,
       node.description AS description, node.record_type AS record_type,
       node.active AS active, node.revoked AS revoked,
       node.source_version AS source_version, node.import_id AS import_id,
       node.source_object_id AS source_object_id, score
ORDER BY score DESC, logical_id ASC
LIMIT $limit
""".strip()

VECTOR_SEARCH = """
CALL db.index.vector.queryNodes($index_name, $candidate_limit, $embedding)
YIELD node, score
MATCH (:KnowledgeCatalog {key: $catalog_key})-[:ACTIVE_SNAPSHOT]->
      (:KnowledgeSnapshot)-[:CONTAINS]->(node)
WHERE node:CurrentKnowledgeRecord AND node.dataset IN $datasets
  AND node.active = true AND node.revoked = false
RETURN node.logical_id AS logical_id, node.dataset AS dataset,
       node.external_id AS external_id, node.name AS name,
       node.description AS description, node.record_type AS record_type,
       node.active AS active, node.revoked AS revoked,
       node.source_version AS source_version, node.import_id AS import_id,
       node.source_object_id AS source_object_id, score
ORDER BY score DESC, logical_id ASC
LIMIT $limit
""".strip()

EXPAND_ONE_HOP = """
MATCH (:KnowledgeCatalog {key: $catalog_key})-[:ACTIVE_SNAPSHOT]->
      (snapshot:KnowledgeSnapshot)-[:CONTAINS]->(seed:CurrentKnowledgeRecord)
WHERE seed.logical_id IN $seed_ids
  AND seed.active = true AND seed.revoked = false
MATCH (seed)-[relationship:KNOWLEDGE_RELATION]-(neighbor:CurrentKnowledgeRecord)
MATCH (snapshot)-[:CONTAINS]->(neighbor)
WHERE relationship.relationship_type IN $relationship_types
  AND neighbor.active = true AND neighbor.revoked = false
RETURN neighbor.logical_id AS logical_id, neighbor.dataset AS dataset,
       neighbor.external_id AS external_id, neighbor.name AS name,
       neighbor.description AS description, neighbor.record_type AS record_type,
       neighbor.active AS active, neighbor.revoked AS revoked,
       neighbor.source_version AS source_version, neighbor.import_id AS import_id,
       neighbor.source_object_id AS source_object_id,
       CASE WHEN $query_vector IS NULL OR neighbor.embedding IS NULL THEN 0.0
            ELSE vector.similarity.cosine(neighbor.embedding, $query_vector) END AS score,
       seed.logical_id AS seed_logical_id,
       relationship.relationship_type AS relationship_type,
       startNode(relationship).logical_id AS source_logical_id,
       endNode(relationship).logical_id AS target_logical_id,
       CASE WHEN startNode(relationship) = seed THEN 'outgoing' ELSE 'incoming' END AS direction
ORDER BY CASE WHEN seed.dataset <> neighbor.dataset THEN 0 ELSE 1 END,
         score DESC, relationship_type, seed_logical_id, logical_id, direction
LIMIT $limit
""".strip()

RELATIONSHIPS_WITHIN_EVIDENCE = """
MATCH (:KnowledgeCatalog {key: $catalog_key})-[:ACTIVE_SNAPSHOT]->
      (snapshot:KnowledgeSnapshot)-[:CONTAINS]->(source:CurrentKnowledgeRecord)
MATCH (source)-[relationship:KNOWLEDGE_RELATION]->(target:CurrentKnowledgeRecord)
MATCH (snapshot)-[:CONTAINS]->(target)
WHERE source.logical_id IN $logical_ids
  AND target.logical_id IN $logical_ids
  AND relationship.relationship_type IN $relationship_types
  AND source.active = true AND source.revoked = false
  AND target.active = true AND target.revoked = false
RETURN target.logical_id AS logical_id, target.dataset AS dataset,
       target.external_id AS external_id, target.name AS name,
       target.description AS description, target.record_type AS record_type,
       target.active AS active, target.revoked AS revoked,
       target.source_version AS source_version, target.import_id AS import_id,
       target.source_object_id AS source_object_id, 0.0 AS score,
       source.logical_id AS source_logical_id,
       target.logical_id AS target_logical_id,
       relationship.relationship_type AS relationship_type
ORDER BY source_logical_id, relationship_type, target_logical_id
LIMIT $limit
""".strip()

RESOLVE_MAPPING_TARGET = """
MATCH (:KnowledgeCatalog {key: $catalog_key})-[:ACTIVE_SNAPSHOT]->
      (:KnowledgeSnapshot)-[:CONTAINS]->(record:CurrentKnowledgeRecord)
WHERE record.dataset = $dataset
  AND record.external_id = $external_id
  AND record.record_type = 'technique'
RETURN record.logical_id AS logical_id, record.dataset AS dataset,
       record.external_id AS external_id, record.name AS name,
       record.description AS description, record.record_type AS record_type,
       record.active AS active, record.revoked AS revoked,
       record.source_version AS source_version, record.import_id AS import_id,
       record.source_object_id AS source_object_id, 0.0 AS score
LIMIT 1
""".strip()

ACTIVE_SNAPSHOT_MANIFEST = """
MATCH (:KnowledgeCatalog {key: $catalog_key})-[:ACTIVE_SNAPSHOT]->
      (snapshot:KnowledgeSnapshot {status: 'completed'})
RETURN snapshot.import_id AS import_id, snapshot.manifest_json AS manifest_json
LIMIT 1
""".strip()

VERIFY_KNOWLEDGE_RELATIONSHIP = """
MATCH (source:CurrentKnowledgeRecord {
        import_id: $import_id, logical_id: $source_id
      })-[relationship:KNOWLEDGE_RELATION {
        import_id: $import_id, relationship_type: $relationship_type
      }]->(target:CurrentKnowledgeRecord {
        import_id: $import_id, logical_id: $target_id
      })
RETURN count(relationship) > 0 AS exists
""".strip()

GOLD_RECORD_INDEX_STATUS = """
MATCH (:KnowledgeCatalog {key: $catalog_key})-[:ACTIVE_SNAPSHOT]->
      (:KnowledgeSnapshot)-[:CONTAINS]->(record:CurrentKnowledgeRecord)
WHERE record.logical_id = $logical_id
RETURN record.logical_id AS logical_id,
       record.active AS active,
       record.revoked AS revoked,
       record.source_version AS source_version,
       record.import_id AS import_id,
       record.text IS NOT NULL AND trim(record.text) <> '' AS has_text,
       size(record.embedding) AS embedding_dimensions
LIMIT 1
""".strip()


class Neo4jRuntimeGraphStore:
    """Application-read-only adapter; Community Edition cannot enforce this in DB permissions."""

    def __init__(
        self,
        driver: Any,
        *,
        database: str,
        fulltext_index: str = "knowledge_fulltext",
        vector_index: str = "knowledge_vector",
        catalog_key: str = "active",
    ) -> None:
        self._driver = driver
        self._database = database
        self._fulltext_index = self._safe_identifier(fulltext_index)
        self._vector_index = self._safe_identifier(vector_index)
        self._catalog_key = catalog_key

    @staticmethod
    def _safe_identifier(value: str) -> str:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", value):
            raise ValueError("Neo4j index identifiers must be alphanumeric")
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
    ) -> "Neo4jRuntimeGraphStore":
        from neo4j import GraphDatabase, NotificationDisabledClassification

        driver = GraphDatabase.driver(
            uri, auth=(username, password),
            notifications_disabled_classifications=[NotificationDisabledClassification.DEPRECATION],
        )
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

    @staticmethod
    def _record(row: dict) -> GraphSearchRecord:
        return GraphSearchRecord(
            logical_id=row["logical_id"],
            dataset=Dataset(row["dataset"]),
            external_id=row["external_id"],
            name=row["name"],
            description=row["description"],
            record_type=RecordType(row["record_type"]),
            active=bool(row["active"]),
            revoked=bool(row["revoked"]),
            source_version=row["source_version"],
            score=float(row["score"]),
            import_id=row.get("import_id"),
            source_object_id=row.get("source_object_id"),
        )

    def _read(self, cypher: str, **parameters: Any) -> list[dict]:
        try:
            with self._driver.session(database=self._database) as session:
                return session.execute_read(
                    lambda transaction: transaction.run(cypher, **parameters).data()
                )
        except Exception as error:
            raise RetrievalError("Neo4j knowledge retrieval is unavailable") from error

    def lexical_search(self, query, datasets, limit):
        rows = self._read(
            LEXICAL_SEARCH,
            index_name=self._fulltext_index,
            search_text=escape_fulltext_query(query),
            catalog_key=self._catalog_key,
            datasets=sorted(dataset.value for dataset in datasets),
            candidate_limit=max(limit * 4, limit),
            limit=limit,
        )
        return [self._record(row) for row in rows]

    def vector_search(self, vector, datasets, limit):
        rows = self._read(
            VECTOR_SEARCH,
            index_name=self._vector_index,
            embedding=vector,
            catalog_key=self._catalog_key,
            datasets=sorted(dataset.value for dataset in datasets),
            candidate_limit=max(limit * 4, limit),
            limit=limit,
        )
        return [self._record(row) for row in rows]

    def expand_one_hop(self, seed_logical_ids, relationship_types, limit, query_vector=None):
        rows = self._read(
            EXPAND_ONE_HOP,
            seed_ids=seed_logical_ids,
            query_vector=query_vector,
            catalog_key=self._catalog_key,
            relationship_types=sorted(relationship_types),
            limit=limit,
        )
        return [
            ExpandedRecord(
                self._record(row),
                RelationshipContext(
                    seed_logical_id=row["seed_logical_id"],
                    relationship_type=row["relationship_type"],
                    direction=row["direction"],
                    source_logical_id=row["source_logical_id"],
                    target_logical_id=row["target_logical_id"],
                ),
            )
            for row in rows
        ]

    def relationships_within(self, logical_ids, relationship_types, limit):
        rows = self._read(
            RELATIONSHIPS_WITHIN_EVIDENCE,
            logical_ids=logical_ids,
            catalog_key=self._catalog_key,
            relationship_types=sorted(relationship_types),
            limit=limit,
        )
        return [
            ExpandedRecord(
                self._record(row),
                RelationshipContext(
                    seed_logical_id=None,
                    relationship_type=row["relationship_type"],
                    direction="incoming",
                    source_logical_id=row["source_logical_id"],
                    target_logical_id=row["target_logical_id"],
                    discovery_stage="evidence_induced",
                ),
            )
            for row in rows
        ]

    def active_snapshot_manifest(self) -> tuple[str, dict]:
        rows = self._read(ACTIVE_SNAPSHOT_MANIFEST, catalog_key=self._catalog_key)
        if not rows:
            raise RetrievalError("No completed active knowledge snapshot is published")
        try:
            manifest = json.loads(rows[0]["manifest_json"])
        except (KeyError, TypeError, json.JSONDecodeError) as error:
            raise RetrievalError("Active knowledge snapshot manifest is invalid") from error
        return rows[0]["import_id"], manifest

    def relationship_exists(
        self,
        import_id: str,
        source_logical_id: str,
        relationship_type: str,
        target_logical_id: str,
    ) -> bool:
        rows = self._read(
            VERIFY_KNOWLEDGE_RELATIONSHIP,
            import_id=import_id,
            source_id=source_logical_id,
            relationship_type=relationship_type,
            target_id=target_logical_id,
        )
        return bool(rows and rows[0]["exists"])

    def gold_record_index_status(self, logical_id: str) -> dict | None:
        rows = self._read(
            GOLD_RECORD_INDEX_STATUS,
            catalog_key=self._catalog_key,
            logical_id=logical_id,
        )
        return rows[0] if rows else None

    def resolve_mapping_target(self, framework, external_id):
        dataset = (
            Dataset.ATTACK
            if framework is MappingFramework.MITRE_ATTACK
            else Dataset.ATLAS
        )
        rows = self._read(
            RESOLVE_MAPPING_TARGET,
            catalog_key=self._catalog_key,
            dataset=dataset.value,
            external_id=external_id,
        )
        return self._record(rows[0]) if rows else None
