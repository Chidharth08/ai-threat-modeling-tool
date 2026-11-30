import json
from dataclasses import replace
from pathlib import Path

import pytest

from app.knowledge.importing import (
    ImportPreparationError,
    ImportStatus,
    complete_import_manifest,
    fail_import_manifest,
    prepare_import,
)
from app.knowledge.models import KnowledgeRelationship
from app.knowledge.sources import (
    parse_attack_stix,
    parse_atlas_stix,
    parse_capec_xml,
    parse_cwe_xml,
)
from app.providers.base import EmbeddingResult


FIXTURES = Path(__file__).parent / "fixtures" / "knowledge"


class FakeBatchEmbeddingProvider:
    name = "fake"
    model = "unused-generation-model"

    def __init__(self, provider_names: list[str] | None = None) -> None:
        self.provider_names = provider_names or ["fake"]
        self.calls: list[tuple[list[str], str]] = []

    def embed(self, texts, task_type):
        call_index = len(self.calls)
        self.calls.append((list(texts), task_type))
        provider_name = self.provider_names[min(call_index, len(self.provider_names) - 1)]
        vectors = [
            [float(call_index + record_index + 1)] * 1536
            for record_index in range(len(texts))
        ]
        return EmbeddingResult(
            vectors=vectors,
            provider=provider_name,
            model="openai/text-embedding-3-small",
            dimensions=1536,
            usage={"total_tokens": len(texts)},
        )


def parsed_sources():
    return [
        parse_attack_stix(FIXTURES / "enterprise-attack-20.1.json"),
        parse_atlas_stix(FIXTURES / "stix-atlas-2026.10.json"),
        parse_capec_xml(FIXTURES / "capec_v3.9.xml"),
        parse_cwe_xml(FIXTURES / "cwec_v5.0.xml"),
    ]


def test_prepare_import_builds_complete_staging_manifest_and_batches_embeddings() -> None:
    provider = FakeBatchEmbeddingProvider()

    prepared = prepare_import(
        parsed_sources(),
        provider,
        import_id="import-1",
        started_at="2026-11-17T10:00:00+00:00",
        batch_size=2,
    )

    assert prepared.manifest.status is ImportStatus.STAGING
    assert prepared.manifest.completed_at is None
    assert prepared.manifest.record_count == 4
    assert prepared.manifest.relationship_count == 0
    assert prepared.manifest.embedding_model == "openai/text-embedding-3-small"
    assert prepared.manifest.embedding_dimensions == 1536
    assert prepared.manifest.record_text_template_version == "1"
    assert prepared.manifest.embedding_batch_count == 2
    assert [source.dataset.value for source in prepared.manifest.sources] == [
        "attack", "atlas", "capec", "cwe"
    ]
    assert [source.version for source in prepared.manifest.sources] == [
        "20.1", "2026.10", "3.9", "5.0"
    ]
    assert prepared.manifest.sources[1].artifact == "stix-atlas.json"
    assert len(prepared.records) == 4
    assert len({record.logical_id for record in prepared.records}) == 4
    assert [len(call[0]) for call in provider.calls] == [2, 2]
    assert all(task == "search_document" for _, task in provider.calls)
    json.dumps(prepared.manifest.to_dict())


def test_incomplete_or_duplicate_source_set_is_rejected_before_embedding() -> None:
    provider = FakeBatchEmbeddingProvider()
    sources = parsed_sources()

    with pytest.raises(ImportPreparationError, match="exactly one"):
        prepare_import(
            sources[:-1],
            provider,
            import_id="import-incomplete",
            started_at="2026-11-17T10:00:00+00:00",
        )
    with pytest.raises(ImportPreparationError, match="exactly one"):
        prepare_import(
            [*sources, sources[0]],
            provider,
            import_id="import-duplicate",
            started_at="2026-11-17T10:00:00+00:00",
        )

    assert provider.calls == []


def test_embedding_provider_metadata_cannot_change_between_batches() -> None:
    provider = FakeBatchEmbeddingProvider(["provider-a", "provider-b"])

    with pytest.raises(ImportPreparationError, match="provider changed"):
        prepare_import(
            parsed_sources(),
            provider,
            import_id="import-drift",
            started_at="2026-11-17T10:00:00+00:00",
            batch_size=2,
        )


def test_unsupported_relationship_is_rejected_before_paid_embedding() -> None:
    provider = FakeBatchEmbeddingProvider()
    sources = parsed_sources()
    sources[0] = replace(
        sources[0],
        relationships=[KnowledgeRelationship("attack:T1190", "attack:T1190", "invented")],
    )

    with pytest.raises(ImportPreparationError, match="unsupported relationship"):
        prepare_import(
            sources,
            provider,
            import_id="import-bad-relationship",
            started_at="2026-11-18T10:00:00+00:00",
        )

    assert provider.calls == []


def test_manifest_state_transitions_are_explicit_and_one_way() -> None:
    prepared = prepare_import(
        parsed_sources(),
        FakeBatchEmbeddingProvider(),
        import_id="import-state",
        started_at="2026-11-17T10:00:00+00:00",
    )

    completed = complete_import_manifest(
        prepared.manifest,
        completed_at="2026-11-17T10:01:00+00:00",
    )
    assert completed.status is ImportStatus.COMPLETED
    assert completed.completed_at == "2026-11-17T10:01:00+00:00"
    assert completed.failure_reason is None

    with pytest.raises(ImportPreparationError, match="staging"):
        complete_import_manifest(completed, completed_at="2026-11-17T10:02:00+00:00")

    failed = fail_import_manifest(prepared.manifest, reason="Neo4j unavailable")
    assert failed.status is ImportStatus.FAILED
    assert failed.completed_at is None
    assert failed.failure_reason == "Neo4j unavailable"
    with pytest.raises(ImportPreparationError, match="staging"):
        complete_import_manifest(failed, completed_at="2026-11-17T10:02:00+00:00")

