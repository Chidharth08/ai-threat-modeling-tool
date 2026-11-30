from pathlib import Path

import pytest

from app.knowledge.cli import ImportPaths, _parser, run_import
from app.knowledge.importing import ImportStatus
from app.knowledge.sources import KnowledgeSourceError
from app.providers.base import EmbeddingResult


FIXTURES = Path(__file__).parent / "fixtures" / "knowledge"


class Provider:
    name = "fake"
    model = "unused"

    def embed(self, texts, task_type):
        return EmbeddingResult(
            [[0.2] * 1536 for _ in texts],
            "fake",
            "openai/text-embedding-3-small",
            1536,
        )


class Store:
    def __init__(self):
        self.prepared = None
        self.schema_checks = 0

    def ensure_schema(self):
        self.schema_checks += 1

    def stage(self, prepared):
        self.prepared = prepared

    def publish(self, prepared, completed_manifest):
        assert prepared is self.prepared
        return None

    def mark_failed(self, failed_manifest):
        raise AssertionError("Successful import must not be marked failed")


def test_manual_import_command_path_parses_prepares_and_publishes_all_sources() -> None:
    store = Store()

    result = run_import(
        ImportPaths(
            FIXTURES / "enterprise-attack-20.1.json",
            FIXTURES / "stix-atlas-2026.10.json",
            FIXTURES / "capec_v3.9.xml",
            FIXTURES / "cwec_v5.0.xml",
        ),
        Provider(),
        store,
        import_id="manual-import",
        started_at="2026-11-18T10:00:00+00:00",
        completed_at="2026-11-18T10:01:00+00:00",
        embedding_batch_size=2,
    )

    assert result.manifest.status is ImportStatus.COMPLETED
    assert result.manifest.record_count == 4
    assert [item.dataset.value for item in result.manifest.sources] == [
        "attack", "atlas", "capec", "cwe"
    ]
    assert store.prepared.manifest.status is ImportStatus.STAGING
    assert store.schema_checks == 2


def test_manual_import_reports_all_missing_source_paths_before_embedding(tmp_path) -> None:
    provider = Provider()
    paths = ImportPaths(
        tmp_path / "attack.json",
        tmp_path / "atlas.json",
        tmp_path / "capec.xml",
        tmp_path / "cwe.xml",
    )

    with pytest.raises(KnowledgeSourceError) as error:
        run_import(
            paths,
            provider,
            Store(),
            import_id="missing-files",
            started_at="2026-11-18T10:00:00+00:00",
            completed_at="2026-11-18T10:01:00+00:00",
        )

    message = str(error.value)
    assert "ATT&CK" in message
    assert "ATLAS" in message
    assert "CAPEC" in message
    assert "CWE" in message


def test_search_subcommand_parses_query_seed_type_and_dataset_filters() -> None:
    arguments = _parser().parse_args(
        [
            "search",
            "--query",
            "prompt injection against an LLM",
            "--seed-type",
            "threat_context",
            "--dataset",
            "atlas",
            "--dataset",
            "capec",
        ]
    )

    assert arguments.command == "search"
    assert arguments.query == "prompt injection against an LLM"
    assert arguments.seed_type == "threat_context"
    assert arguments.dataset == ["atlas", "capec"]
