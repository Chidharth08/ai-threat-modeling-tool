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
    strict_schema_response: bool = False
    reasoning_effort: str | None = None
    max_output_tokens: int | None = None
    provider_order: tuple[str, ...] | None = None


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
    def __init__(self, message: str, *, code: str = "provider_error", retryable: bool = False,
                 response_metadata: dict | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.retryable = retryable
        self.response_metadata = response_metadata or {}


@dataclass(frozen=True)
class ProviderResult:
    success: bool
    parsed_output: dict | None
    provider: str
    model: str
    latency_ms: float
    usage: dict[str, int] = field(default_factory=dict)
    error_code: str | None = None
    error_message: str | None = None
    retryable: bool = False
    served_by: str | None = None
    finish_reason: str | None = None
    response_id: str | None = None
    reasoning_tokens: int | None = None
    raw_output: str | None = None
    raw_response_body: dict | str | None = None
    cost_usd: float | None = None

    def output_or_raise(self) -> dict:
        if self.success and self.parsed_output is not None:
            return self.parsed_output
        raise ProviderError(
            self.error_message or "Provider generation failed",
            code=self.error_code or "provider_error",
            retryable=self.retryable,
        )


class StructuredProvider(Protocol):
    name: str
    model: str

    def generate_structured(self, request: StructuredRequest) -> ProviderResult:
        ...

    def embed(self, texts: list[str], task_type: EmbeddingTask) -> EmbeddingResult:
        ...
