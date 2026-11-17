from dataclasses import dataclass, field
from typing import Protocol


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
