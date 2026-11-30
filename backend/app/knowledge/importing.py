from dataclasses import asdict, dataclass, replace
from enum import Enum
from typing import Iterable

from app.providers.base import StructuredProvider

from .embeddings import (
    RECORD_TEXT_TEMPLATE_VERSION,
    EmbeddedKnowledge,
    embed_knowledge_records,
)
from .models import Dataset, KnowledgeRelationship, ParsedDataset


EMBEDDING_MODEL = "openai/text-embedding-3-small"
EMBEDDING_DIMENSIONS = 1536
RELATIONSHIP_ALLOWLIST = frozenset(
    {
        "related-to", "subtechnique-of", "child-of", "parent-of",
        "peer-of", "can-precede", "can-follow", "can-also-be", "overlaps",
        "requires", "starts-with", "mitigates", "uses",
    }
)


class ImportPreparationError(ValueError):
    pass


class ImportStatus(str, Enum):
    STAGING = "staging"
    COMPLETED = "completed"
    FAILED = "failed"


@dataclass(frozen=True)
class SourcePin:
    dataset: Dataset
    version: str
    artifact: str
    source_url: str
    license_name: str
    license_url: str


SOURCE_PINS: dict[Dataset, SourcePin] = {
    Dataset.ATTACK: SourcePin(
        Dataset.ATTACK,
        "20.1",
        "enterprise-attack-20.1.json",
        "https://github.com/mitre-attack/attack-stix-data/blob/master/enterprise-attack/enterprise-attack-20.1.json",
        "MITRE ATT&CK license",
        "https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt",
    ),
    Dataset.ATLAS: SourcePin(
        Dataset.ATLAS,
        "2026.10",
        "stix-atlas.json",
        "https://github.com/mitre-atlas/atlas-data/releases/tag/v2026.10",
        "Apache License 2.0",
        "https://github.com/mitre-atlas/atlas-data/blob/main/LICENSE",
    ),
    Dataset.CAPEC: SourcePin(
        Dataset.CAPEC,
        "3.9",
        "capec_v3.9.xml",
        "https://capec.mitre.org/data/archive.html",
        "MITRE CAPEC Terms of Use",
        "https://capec.mitre.org/about/termsofuse.html",
    ),
    Dataset.CWE: SourcePin(
        Dataset.CWE,
        "5.0",
        "cwec_v5.0.xml",
        "https://cwe.mitre.org/data/archive/",
        "MITRE CWE Terms of Use",
        "https://cwe.mitre.org/about/termsofuse.html",
    ),
}


@dataclass(frozen=True)
class SourceManifest:
    dataset: Dataset
    version: str
    artifact: str
    source_url: str
    license_name: str
    license_url: str
    record_count: int
    relationship_count: int
    skipped_record_ids: list[str]


@dataclass(frozen=True)
class ImportManifest:
    import_id: str
    status: ImportStatus
    started_at: str
    completed_at: str | None
    failure_reason: str | None
    sources: list[SourceManifest]
    record_count: int
    relationship_count: int
    embedding_provider: str
    embedding_model: str
    embedding_dimensions: int
    embedding_task_type: str
    embedding_batch_count: int
    record_text_template_version: str
    embedding_usage: dict[str, int]

    def to_dict(self) -> dict:
        result = asdict(self)
        result["status"] = self.status.value
        for source in result["sources"]:
            source["dataset"] = source["dataset"].value
        return result


@dataclass(frozen=True)
class PreparedImport:
    manifest: ImportManifest
    records: list[EmbeddedKnowledge]
    relationships: list[KnowledgeRelationship]


def _validate_source_set(parsed_sources: Iterable[ParsedDataset]) -> dict[Dataset, ParsedDataset]:
    sources = list(parsed_sources)
    by_dataset = {source.dataset: source for source in sources}
    if len(sources) != len(SOURCE_PINS) or set(by_dataset) != set(SOURCE_PINS):
        raise ImportPreparationError(
            "Import requires exactly one pinned source for ATT&CK, ATLAS, CAPEC, and CWE"
        )
    for dataset, pin in SOURCE_PINS.items():
        if by_dataset[dataset].source_version != pin.version:
            raise ImportPreparationError(
                f"{dataset.value} version must be {pin.version}"
            )
    return by_dataset


def prepare_import(
    parsed_sources: Iterable[ParsedDataset],
    provider: StructuredProvider,
    *,
    import_id: str,
    started_at: str,
    batch_size: int = 64,
) -> PreparedImport:
    if not import_id.strip() or not started_at.strip():
        raise ImportPreparationError("Import ID and start time are required")
    if batch_size < 1:
        raise ImportPreparationError("Embedding batch size must be positive")
    sources = _validate_source_set(parsed_sources)
    ordered_records = [
        record
        for dataset in SOURCE_PINS
        for record in sorted(sources[dataset].records, key=lambda item: item.external_id)
    ]
    logical_ids = [record.logical_id for record in ordered_records]
    if len(logical_ids) != len(set(logical_ids)):
        raise ImportPreparationError("Import contains duplicate logical record identities")

    relationships = [
        relationship
        for dataset in SOURCE_PINS
        for relationship in sources[dataset].relationships
    ]
    unsupported = sorted(
        {item.relationship_type for item in relationships} - RELATIONSHIP_ALLOWLIST
    )
    if unsupported:
        raise ImportPreparationError(
            f"Import contains unsupported relationship types: {', '.join(unsupported)}"
        )

    embedded: list[EmbeddedKnowledge] = []
    embedding_provider: str | None = None
    usage: dict[str, int] = {}
    batch_count = 0
    for offset in range(0, len(ordered_records), batch_size):
        batch = ordered_records[offset : offset + batch_size]
        batch_embedded, result = embed_knowledge_records(
            batch,
            provider,
            expected_model=EMBEDDING_MODEL,
            expected_dimensions=EMBEDDING_DIMENSIONS,
        )
        if embedding_provider is None:
            embedding_provider = result.provider
        elif embedding_provider != result.provider:
            raise ImportPreparationError("Embedding provider changed between batches")
        embedded.extend(batch_embedded)
        batch_count += 1
        for key, value in result.usage.items():
            usage[key] = usage.get(key, 0) + value

    source_manifests = [
        SourceManifest(
            dataset=dataset,
            version=pin.version,
            artifact=pin.artifact,
            source_url=pin.source_url,
            license_name=pin.license_name,
            license_url=pin.license_url,
            record_count=len(sources[dataset].records),
            relationship_count=len(sources[dataset].relationships),
            skipped_record_ids=list(sources[dataset].skipped_record_ids),
        )
        for dataset, pin in SOURCE_PINS.items()
    ]
    manifest = ImportManifest(
        import_id=import_id,
        status=ImportStatus.STAGING,
        started_at=started_at,
        completed_at=None,
        failure_reason=None,
        sources=source_manifests,
        record_count=len(ordered_records),
        relationship_count=sum(item.relationship_count for item in source_manifests),
        embedding_provider=embedding_provider or "",
        embedding_model=EMBEDDING_MODEL,
        embedding_dimensions=EMBEDDING_DIMENSIONS,
        embedding_task_type="search_document",
        embedding_batch_count=batch_count,
        record_text_template_version=RECORD_TEXT_TEMPLATE_VERSION,
        embedding_usage=usage,
    )
    return PreparedImport(
        manifest=manifest,
        records=embedded,
        relationships=relationships,
    )


def complete_import_manifest(
    manifest: ImportManifest, *, completed_at: str
) -> ImportManifest:
    if manifest.status is not ImportStatus.STAGING:
        raise ImportPreparationError("Only a staging import can be completed")
    if not completed_at.strip():
        raise ImportPreparationError("Import completion time is required")
    return replace(
        manifest,
        status=ImportStatus.COMPLETED,
        completed_at=completed_at,
        failure_reason=None,
    )


def fail_import_manifest(manifest: ImportManifest, *, reason: str) -> ImportManifest:
    if manifest.status is not ImportStatus.STAGING:
        raise ImportPreparationError("Only a staging import can fail")
    if not reason.strip():
        raise ImportPreparationError("Import failure reason is required")
    return replace(manifest, status=ImportStatus.FAILED, failure_reason=reason)
