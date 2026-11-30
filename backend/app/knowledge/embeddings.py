from dataclasses import dataclass

from app.providers.base import EmbeddingResult, StructuredProvider

from .models import KnowledgeRecord


RECORD_TEXT_TEMPLATE_VERSION = "1"


class KnowledgeEmbeddingError(ValueError):
    pass


@dataclass(frozen=True)
class EmbeddedKnowledge:
    record: KnowledgeRecord
    text: str
    vector: list[float]

    @property
    def logical_id(self) -> str:
        return self.record.logical_id


def record_text(record: KnowledgeRecord) -> str:
    """Stable v1 document representation used for indexing."""
    return "\n".join(
        (
            f"dataset: {record.dataset.value}",
            f"record_type: {record.record_type.value}",
            f"external_id: {record.external_id}",
            f"name: {record.name}",
            f"description: {record.description}",
        )
    )


def embed_knowledge_records(
    records: list[KnowledgeRecord],
    provider: StructuredProvider,
    *,
    expected_model: str,
    expected_dimensions: int,
) -> tuple[list[EmbeddedKnowledge], EmbeddingResult]:
    if not records:
        raise KnowledgeEmbeddingError("Cannot embed an empty knowledge record list")
    texts = [record_text(record) for record in records]
    result = provider.embed(texts, "search_document")
    if result.model != expected_model:
        raise KnowledgeEmbeddingError("Embedding model does not match the index contract")
    if result.dimensions != expected_dimensions:
        raise KnowledgeEmbeddingError("Embedding dimensions do not match the index contract")
    if len(result.vectors) != len(records):
        raise KnowledgeEmbeddingError("Embedding vector count does not match record count")
    embedded = [
        EmbeddedKnowledge(record, text, vector)
        for record, text, vector in zip(records, texts, result.vectors, strict=True)
    ]
    return embedded, result
