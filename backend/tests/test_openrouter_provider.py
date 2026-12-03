import json

import httpx

from app.providers.base import ProviderImage, StructuredRequest
from app.providers.openrouter import OpenRouterProvider


class FakeResponse:
    def __init__(self, status_code: int, payload: dict, headers: dict | None = None) -> None:
        self.status_code = status_code
        self._payload = payload
        self.headers = headers or {}

    def json(self) -> dict:
        return self._payload


class FakeClient:
    def __init__(self, response: FakeResponse) -> None:
        self.response = response
        self.call = None

    def post(self, url, **kwargs):
        self.call = {"url": url, **kwargs}
        return self.response


class FailingClient:
    def post(self, url, **kwargs):
        request = httpx.Request("POST", url)
        raise httpx.ConnectError("connection blocked", request=request)


def request_with_image() -> StructuredRequest:
    return StructuredRequest(
        task="dfd_extract",
        prompt="Extract a DFD",
        response_schema={
            "type": "object",
            "properties": {"title": {"type": "string"}, "nodes": {"type": "array"}},
            "required": ["title", "nodes"],
        },
        images=[ProviderImage(filename="diagram.png", media_type="image/png", data=b"image-bytes")],
    )


def provider_with(client: FakeClient, *, max_cost_usd: float = 0.05) -> OpenRouterProvider:
    return OpenRouterProvider(
        api_key="test-key",
        model="openai/gpt-5.4-mini",
        timeout_ms=75_000,
        max_output_tokens=8_192,
        max_cost_usd=max_cost_usd,
        prompt_cost_per_token=0.000000065,
        completion_cost_per_token=0.00000026,
        client=client,
    )


def test_openrouter_adapter_uses_json_schema_and_inline_image() -> None:
    client = FakeClient(
        FakeResponse(
            200,
            {
                "choices": [{"message": {"content": json.dumps({"title": "DFD", "nodes": []})}}],
                "usage": {"prompt_tokens": 12, "completion_tokens": 5},
            },
        )
    )
    request = request_with_image()

    result = provider_with(client).generate_structured(request)

    assert result.success is True
    assert result.parsed_output == {"title": "DFD", "nodes": []}
    assert result.provider == "openrouter"
    assert result.model == "openai/gpt-5.4-mini"
    assert result.usage == {"prompt_tokens": 12, "completion_tokens": 5}
    call = client.call
    assert call["url"] == "https://openrouter.ai/api/v1/chat/completions"
    assert call["headers"]["Authorization"] == "Bearer test-key"
    assert call["json"]["model"] == "openai/gpt-5.4-mini"
    assert call["json"]["max_tokens"] == 8_192
    assert "max_completion_tokens" not in call["json"]
    assert "temperature" not in call["json"]
    assert call["json"]["response_format"] == {"type": "json_object"}
    assert "tools" not in call["json"]
    content = call["json"]["messages"][0]["content"]
    assert content[0]["type"] == "text"
    assert "Return only one JSON object" in content[0]["text"]
    assert json.dumps(request.response_schema, separators=(",", ":")) in content[0]["text"]
    assert content[1]["image_url"]["url"].startswith("data:image/png;base64,")
    assert call["timeout"] == 75.0


def test_openrouter_adapter_classifies_503_as_retryable_unavailability() -> None:
    client = FakeClient(FakeResponse(503, {"error": {"message": "upstream unavailable"}}))

    result = provider_with(client).generate_structured(request_with_image())
    assert result.success is False
    assert result.error_code == "provider_unavailable"
    assert result.retryable is True


def test_openrouter_adapter_reports_sanitized_upstream_error() -> None:
    client = FakeClient(
        FakeResponse(
            400,
            {
                "error": {
                    "code": "unsupported_parameter",
                    "message": "temperature is unsupported for sk-test-key",
                }
            },
            headers={"x-request-id": "request-123"},
        )
    )

    result = provider_with(client).generate_structured(request_with_image())
    message = result.error_message or ""
    assert result.success is False
    assert result.error_code == "provider_request_failed"
    assert result.retryable is False
    assert "unsupported_parameter" in message
    assert "temperature is unsupported" in message
    assert "request-123" in message
    assert "sk-test-key" not in message


def test_openrouter_adapter_reports_nested_provider_schema_error() -> None:
    client = FakeClient(
        FakeResponse(
            400,
            {
                "error": {
                    "code": 400,
                    "message": "Provider returned error",
                    "metadata": {
                        "provider_name": "OpenAI",
                        "raw": "Invalid schema: 'const' is not permitted for sk-test-key",
                    },
                }
            },
        )
    )

    result = provider_with(client).generate_structured(request_with_image())

    message = result.error_message or ""
    assert "provider=OpenAI" in message
    assert "Invalid schema" in message
    assert "'const' is not permitted" in message
    assert "sk-test-key" not in message


def test_openrouter_adapter_reports_safe_network_exception() -> None:
    result = provider_with(FailingClient()).generate_structured(request_with_image())
    assert result.success is False
    assert result.error_code == "provider_request_failed"
    assert result.retryable is True
    assert "ConnectError" in (result.error_message or "")
    assert "connection blocked" in (result.error_message or "")


def test_openrouter_adapter_reports_status_for_empty_500_response() -> None:
    client = FakeClient(FakeResponse(500, {}))

    result = provider_with(client).generate_structured(request_with_image())
    assert result.success is False
    assert result.retryable is True
    assert "HTTP 500" in (result.error_message or "")


def test_openrouter_adapter_uses_plain_content_for_text_only_request() -> None:
    client = FakeClient(
        FakeResponse(
            200,
            {
                "choices": [
                    {
                        "message": {
                            "tool_calls": [
                                {
                                    "function": {
                                        "name": "dfd_extract",
                                        "arguments": json.dumps({"title": "DFD", "nodes": []}),
                                    }
                                }
                            ]
                        }
                    }
                ]
            },
        )
    )
    request = request_with_image()
    request = StructuredRequest(
        task=request.task,
        prompt=request.prompt,
        response_schema=request.response_schema,
    )

    provider_with(client).generate_structured(request)

    assert client.call["json"]["messages"][0]["content"] == "Extract a DFD"


def test_openrouter_adapter_can_require_strict_schema_without_tool_call() -> None:
    client = FakeClient(
        FakeResponse(
            200,
            {"choices": [{"message": {"content": json.dumps({"mappings": []})}}]},
        )
    )
    request = StructuredRequest(
        task="technique_map",
        prompt="Map candidates",
        response_schema={
            "type": "object",
            "properties": {
                "mappings": {
                    "type": "array",
                    "minItems": 1,
                    "items": {"type": "string", "enum": ["candidate-1"]},
                }
            },
            "required": ["mappings"],
        },
        strict_schema_response=True,
    )

    result = provider_with(client).generate_structured(request)

    assert result.parsed_output == {"mappings": []}
    assert client.call["json"]["response_format"]["type"] == "json_schema"
    assert client.call["json"]["response_format"]["json_schema"]["strict"] is True
    assert client.call["json"]["response_format"]["json_schema"]["schema"] == {
        "type": "object",
        "properties": {
            "mappings": {
                "type": "array",
                "minItems": 1,
                "items": {"type": "string", "enum": ["candidate-1"]},
            }
        },
        "required": ["mappings"],
    }
    assert client.call["json"]["provider"] == {"require_parameters": True}
    assert client.call["json"]["plugins"] == [{"id": "response-healing"}]
    assert "tools" not in client.call["json"]
    prompt = client.call["json"]["messages"][0]["content"]
    assert prompt == "Map candidates"


def test_openrouter_adapter_refuses_estimated_cost_above_limit() -> None:
    client = FakeClient(FakeResponse(200, {}))

    result = provider_with(client, max_cost_usd=0.000001).generate_structured(request_with_image())
    assert result.success is False
    assert result.error_code == "spend_limit"
    assert result.retryable is False
    assert client.call is None
