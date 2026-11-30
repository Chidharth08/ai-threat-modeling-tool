from dataclasses import dataclass, field
from math import isfinite
from typing import Literal, Protocol


@dataclass(frozen=True)
class ProviderImage:
    filename: str
    media_type: str
    data: bytes


@dataclass(frozen=True)
class StructuredRequest:
    task: str
    prompt: str
    response_schema: dict
    images: list[ProviderImage] = field(default_factory=list)


EmbeddingTask = Literal["search_document", "search_query"]


@dataclass(frozen=True)
class EmbeddingResult:
    vectors: list[list[float]]
    provider: str
    model: str
    dimensions: int
    usage: dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.provider.strip() or not self.model.strip():
            raise ValueError("Embedding provider and model are required")
        if self.dimensions < 1:
            raise ValueError("Embedding dimensions must be positive")
        if not self.vectors:
            raise ValueError("Embedding result must contain at least one vector")
        for vector in self.vectors:
            if len(vector) != self.dimensions:
                raise ValueError("Embedding vector dimension mismatch")
            if not all(isinstance(value, (int, float)) and isfinite(value) for value in vector):
                raise ValueError("Embedding vectors must contain only finite numbers")


class ProviderError(RuntimeError):
    def __init__(self, message: str, *, code: str = "provider_error", retryable: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.retryable = retryable


class StructuredProvider(Protocol):
    name: str
    model: str

    def generate_structured(self, request: StructuredRequest) -> dict:
        ...

    def embed(self, texts: list[str], task_type: EmbeddingTask) -> EmbeddingResult:
        ...
