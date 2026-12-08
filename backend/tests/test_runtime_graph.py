from app.knowledge.models import Dataset
from app.knowledge.runtime_graph import (
    ACTIVE_SNAPSHOT_MANIFEST,
    EXPAND_ONE_HOP,
    LEXICAL_SEARCH,
    RESOLVE_MAPPING_TARGET,
    VERIFY_KNOWLEDGE_RELATIONSHIP,
    GOLD_RECORD_INDEX_STATUS,
    VECTOR_SEARCH,
    RELATIONSHIPS_WITHIN_EVIDENCE,
    Neo4jRuntimeGraphStore,
    escape_fulltext_query,
)


def test_connect_suppresses_only_deprecation_notifications(monkeypatch):
    from neo4j import GraphDatabase, NotificationDisabledClassification

    captured = {}

    class Driver:
        def verify_connectivity(self):
            pass

    def fake_driver(uri, **kwargs):
        captured.update(kwargs)
        return Driver()

    monkeypatch.setattr(GraphDatabase, "driver", fake_driver)
    Neo4jRuntimeGraphStore.connect(uri="bolt://localhost:7687", username="neo4j",
                                   password="test", database="neo4j")
    assert captured["notifications_disabled_classifications"] == [
        NotificationDisabledClassification.DEPRECATION
    ]


class Result:
    def data(self):
        return []


class Transaction:
    def __init__(self, calls):
        self.calls = calls

    def run(self, query, **parameters):
        self.calls.append((query, parameters))
        return Result()


class Session:
    def __init__(self, calls):
        self.calls = calls

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute_read(self, callback):
        return callback(Transaction(self.calls))


class Driver:
    def __init__(self):
        self.calls = []

    def session(self, *, database):
        assert database == "neo4j"
        return Session(self.calls)


def test_runtime_queries_are_predefined_parameterized_and_read_only() -> None:
    combined = "\n".join(
        (
            LEXICAL_SEARCH,
            VECTOR_SEARCH,
            EXPAND_ONE_HOP,
            RESOLVE_MAPPING_TARGET,
            ACTIVE_SNAPSHOT_MANIFEST,
            VERIFY_KNOWLEDGE_RELATIONSHIP,
            GOLD_RECORD_INDEX_STATUS,
            RELATIONSHIPS_WITHIN_EVIDENCE,
        )
    ).upper()
    for forbidden in (" CREATE ", " MERGE ", " SET ", " DELETE ", " REMOVE ", " DROP "):
        assert forbidden not in f" {combined} "

    driver = Driver()
    store = Neo4jRuntimeGraphStore(driver, database="neo4j")
    malicious = "x') MATCH (n) DETACH DELETE n //"
    store.lexical_search(malicious, frozenset({Dataset.ATTACK}), 8)

    query, parameters = driver.calls[0]
    assert malicious not in query
    assert parameters["search_text"] == escape_fulltext_query(malicious)
    assert parameters["datasets"] == ["attack"]
    assert parameters["catalog_key"] == "active"


def test_fulltext_query_escapes_lucene_operators_and_normalizes_whitespace() -> None:
    raw = 'gateway/application: "admin" && (public-service)\nnext\\path'

    escaped = escape_fulltext_query(raw)

    assert escaped == (
        'gateway\\/application\\: \\"admin\\" \\&& '
        '\\(public\\-service\\) next\\\\path'
    )


def test_all_search_and_edge_queries_are_scoped_to_the_configured_catalog() -> None:
    scoped_queries = (
        LEXICAL_SEARCH,
        VECTOR_SEARCH,
        EXPAND_ONE_HOP,
        RELATIONSHIPS_WITHIN_EVIDENCE,
    )

    for query in scoped_queries:
        assert "KnowledgeCatalog {key: $catalog_key}" in query
        assert "ACTIVE_SNAPSHOT" in query
        assert "CONTAINS" in query


def test_search_and_expansion_queries_filter_inactive_and_revoked_records() -> None:
    for query in (
        LEXICAL_SEARCH,
        VECTOR_SEARCH,
        EXPAND_ONE_HOP,
        RELATIONSHIPS_WITHIN_EVIDENCE,
    ):
        assert ".active = true" in query
        assert ".revoked = false" in query


def test_active_snapshot_manifest_is_read_through_the_catalog_pointer() -> None:
    class ManifestResult:
        def data(self):
            return [{"import_id": "import-1", "manifest_json": '{"status":"completed"}'}]

    class ManifestTransaction(Transaction):
        def run(self, query, **parameters):
            self.calls.append((query, parameters))
            return ManifestResult()

    class ManifestSession(Session):
        def execute_read(self, callback):
            return callback(ManifestTransaction(self.calls))

    class ManifestDriver(Driver):
        def session(self, *, database):
            return ManifestSession(self.calls)

    store = Neo4jRuntimeGraphStore(ManifestDriver(), database="neo4j")

    import_id, manifest = store.active_snapshot_manifest()

    assert import_id == "import-1"
    assert manifest == {"status": "completed"}


def test_relationship_verification_uses_directed_endpoints_and_active_import() -> None:
    class EdgeResult:
        def data(self):
            return [{"exists": True}]

    class EdgeTransaction(Transaction):
        def run(self, query, **parameters):
            self.calls.append((query, parameters))
            return EdgeResult()

    class EdgeSession(Session):
        def execute_read(self, callback):
            return callback(EdgeTransaction(self.calls))

    class EdgeDriver(Driver):
        def session(self, *, database):
            return EdgeSession(self.calls)

    driver = EdgeDriver()
    store = Neo4jRuntimeGraphStore(driver, database="neo4j")

    assert store.relationship_exists(
        "import-1", "capec:CAPEC-66", "related-to", "cwe:CWE-89"
    ) is True
    _, parameters = driver.calls[0]
    assert parameters == {
        "import_id": "import-1",
        "source_id": "capec:CAPEC-66",
        "relationship_type": "related-to",
        "target_id": "cwe:CWE-89",
    }


def test_evidence_edge_query_is_bounded_to_existing_node_ids() -> None:
    driver = Driver()
    store = Neo4jRuntimeGraphStore(driver, database="neo4j")

    assert store.relationships_within(
        ["capec:CAPEC-66", "cwe:CWE-89"], frozenset({"related-to"}), 12
    ) == []

    query, parameters = driver.calls[0]
    assert "source.logical_id IN $logical_ids" in query
    assert "target.logical_id IN $logical_ids" in query
    assert parameters["logical_ids"] == ["capec:CAPEC-66", "cwe:CWE-89"]
    assert parameters["limit"] == 12


def test_gold_record_status_checks_active_snapshot_text_and_embedding() -> None:
    class StatusResult:
        def data(self):
            return [
                {
                    "logical_id": "attack:T1698",
                    "active": True,
                    "revoked": False,
                    "source_version": "20.1",
                    "import_id": "import-1",
                    "has_text": True,
                    "embedding_dimensions": 1536,
                }
            ]

    class StatusTransaction(Transaction):
        def run(self, query, **parameters):
            self.calls.append((query, parameters))
            return StatusResult()

    class StatusSession(Session):
        def execute_read(self, callback):
            return callback(StatusTransaction(self.calls))

    class StatusDriver(Driver):
        def session(self, *, database):
            return StatusSession(self.calls)

    store = Neo4jRuntimeGraphStore(StatusDriver(), database="neo4j")

    status = store.gold_record_index_status("attack:T1698")

    assert status["has_text"] is True
    assert status["embedding_dimensions"] == 1536
    assert status["active"] is True
    assert status["revoked"] is False
