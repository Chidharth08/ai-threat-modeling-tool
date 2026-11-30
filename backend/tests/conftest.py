def pytest_configure(config):
    config.addinivalue_line(
        "markers",
        "neo4j_integration: requires an explicitly configured disposable local Neo4j Community database",
    )
