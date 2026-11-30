from math import nan

import pytest

from app.knowledge.embeddings import (
    RECORD_TEXT_TEMPLATE_VERSION,
    KnowledgeEmbeddingError,
    embed_knowledge_records,
    record_text,
)
from app.knowledge.models import Dataset, KnowledgeRecord, RecordType
from app.providers.base import EmbeddingResult, ProviderError
from app.providers.openrouter import OpenRouterProvider


class StubResponse:
    def __init__(self, payload: dict, status_code: int = 200) -> None:
        self._payload = payload
        self.status_code = status_code
        self.headers = {}

    def json(self) -> dict:
        return self._payload


class StubClient:
    def __init__(self, response: StubResponse) -> None:
        self.response = response
        self.calls: list[dict] = []

    def post(self, url, **kwargs):
        self.calls.append({"url": url, **kwargs})
        return self.response


class FakeEmbeddingProvider:
    name = "fake"
    model = "unused-generation-model"

    def __init__(self, result: EmbeddingResult) -> None:
        self.result = result
        self.calls: list[tuple[list[str], str]] = []

    def embed(self, texts, task_type):
        self.calls.append((texts, task_type))
        return self.result


def knowledge_record() -> KnowledgeRecord:
    return KnowledgeRecord(
        dataset=Dataset.ATTACK,
        external_id="T1190",
        name="Exploit Public-Facing Application",
        description="Exploit an Internet-facing service.",
        record_type=RecordType.TECHNIQUE,
        active=True,
        revoked=False,
        source_version="20.1",
        source_object_id="attack-pattern--example",
    )


def openrouter(client: StubClient) -> OpenRouterProvider:
    return OpenRouterProvider(
        api_key="test-key",
        model="test-generation-model",
        timeout_ms=1000,
        max_output_tokens=100,
        max_cost_usd=1,
        prompt_cost_per_token=0,
        completion_cost_per_token=0,
        client=client,
    )


def test_embedding_result_rejects_wrong_dimensions_and_non_finite_values() -> None:
    with pytest.raises(ValueError, match="dimension"):
        EmbeddingResult([[0.1]], "fake", "model", 2)
    with pytest.raises(ValueError, match="finite"):
        EmbeddingResult([[nan, 0.1]], "fake", "model", 2)


def test_openrouter_embedding_request_is_typed_and_response_order_is_restored() -> None:
    first = [0.1] * 1536
    second = [0.2] * 1536
    client = StubClient(
        StubResponse(
            {
                "model": "text-embedding-3-small",
                "data": [
                    {"index": 1, "embedding": second},
                    {"index": 0, "embedding": first},
                ],
                "usage": {"prompt_tokens": 4, "total_tokens": 4},
            }
        )
    )

    result = openrouter(client).embed(["first", "second"], "search_document")

    assert result.vectors == [first, second]
    assert result.model == "openai/text-embedding-3-small"
    assert result.dimensions == 1536
    request = client.calls[0]["json"]
    assert request["model"] == "openai/text-embedding-3-small"
    assert request["dimensions"] == 1536
    assert request["input_type"] == "search_document"
    assert request["input"] == ["first", "second"]


def test_openrouter_rejects_model_drift_and_missing_vectors() -> None:
    wrong_model = StubClient(
        StubResponse({"model": "different/model", "data": [{"index": 0, "embedding": [0.0] * 1536}]})
    )
    with pytest.raises(ProviderError) as model_error:
        openrouter(wrong_model).embed(["text"], "search_query")
    assert model_error.value.code == "embedding_model_mismatch"

    missing = StubClient(
        StubResponse({"model": "openai/text-embedding-3-small", "data": []})
    )
    with pytest.raises(ProviderError) as count_error:
        openrouter(missing).embed(["text"], "search_query")
    assert count_error.value.code == "invalid_embedding_response"


def test_record_text_is_versioned_deterministic_and_excludes_source_metadata() -> None:
    text = record_text(knowledge_record())

    assert RECORD_TEXT_TEMPLATE_VERSION == "1"
    assert text == (
        "dataset: attack\n"
        "record_type: technique\n"
        "external_id: T1190\n"
        "name: Exploit Public-Facing Application\n"
        "description: Exploit an Internet-facing service."
    )
    assert "20.1" not in text
    assert "attack-pattern--example" not in text


def test_knowledge_embedding_uses_document_task_and_enforces_index_contract() -> None:
    vector = [0.25] * 1536
    provider = FakeEmbeddingProvider(
        EmbeddingResult([vector], "fake", "openai/text-embedding-3-small", 1536)
    )

    embedded, result = embed_knowledge_records(
        [knowledge_record()],
        provider,
        expected_model="openai/text-embedding-3-small",
        expected_dimensions=1536,
    )

    assert provider.calls[0][1] == "search_document"
    assert embedded[0].logical_id == "attack:T1190"
    assert embedded[0].vector == vector
    assert result.model == "openai/text-embedding-3-small"

    with pytest.raises(KnowledgeEmbeddingError, match="model"):
        embed_knowledge_records(
            [knowledge_record()],
            provider,
            expected_model="another/model",
            expected_dimensions=1536,
        )
