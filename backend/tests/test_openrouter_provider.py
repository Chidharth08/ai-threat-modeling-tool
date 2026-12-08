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
    assert "reasoning" not in call["json"]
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


def test_no_endpoints_routing_404_is_retryable_with_full_reason() -> None:
    reason = ("No endpoints found for deepseek/deepseek-v4.1-flash. Every candidate endpoint was removed "
              "during routing: Filter by Tier Endpoint Rows removed deepinfra/fp8/flex (Excluded tier "
              "endpoint rows the request did not opt into); Filter by Parameters removed alibaba, "
              "featherless/fp8, siliconflow/fp8; Filter by Provider Order removed deepinfra/fp8 (rate limited)")
    client = FakeClient(FakeResponse(404, {"error": {"code": 404, "message": reason}}))

    result = provider_with(client).generate_structured(request_with_image())
    assert result.success is False
    assert result.error_code == "no_endpoints"
    assert result.retryable is True
    assert "Filter by Provider Order removed deepinfra/fp8" in (result.error_message or "")


def test_other_404_stays_non_retryable() -> None:
    client = FakeClient(FakeResponse(404, {"error": {"code": 404, "message": "Model not found"}}))

    result = provider_with(client).generate_structured(request_with_image())
    assert result.error_code == "provider_request_failed"
    assert result.retryable is False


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


def test_deepseek_high_reasoning_is_sent_with_required_parameter_routing() -> None:
    client = FakeClient(FakeResponse(200, {"choices": [{"message": {"content": "{}"}}]}))
    provider = OpenRouterProvider(
        api_key="test-key", model="deepseek/deepseek-v4.1-flash",
        timeout_ms=75_000, max_output_tokens=8_192, max_cost_usd=0.30,
        prompt_cost_per_token=0.45e-6, completion_cost_per_token=1.8e-6,
        reasoning_effort="high", client=client,
    )
    request = StructuredRequest(
        task="technique_map", prompt="Map candidates",
        response_schema={"type": "object", "additionalProperties": False,
                         "required": [], "properties": {}},
        strict_schema_response=True,
    )
    provider.generate_structured(request)
    assert client.call["json"]["model"] == "deepseek/deepseek-v4.1-flash"
    assert client.call["json"]["reasoning"] == {"effort": "high"}
    assert client.call["json"]["provider"]["require_parameters"] is True
    assert client.call["json"]["max_tokens"] == 8_192


def test_provider_order_and_served_endpoint_metadata_are_recorded() -> None:
    client = FakeClient(FakeResponse(200, {
        "id": "gen-test", "provider": "DeepInfra",
        "choices": [{"finish_reason": "length", "message": {"content": "{}"}}],
        "usage": {"prompt_tokens": 100, "completion_tokens": 8192,
                  "completion_tokens_details": {"reasoning_tokens": 7000}},
    }))
    provider = OpenRouterProvider(
        api_key="test-key", model="deepseek/deepseek-v4.1-flash",
        timeout_ms=75_000, max_output_tokens=8192, max_cost_usd=0.30,
        prompt_cost_per_token=0.45e-6, completion_cost_per_token=1.8e-6,
        reasoning_effort="high", provider_order=("DeepSeek", "DeepInfra"), client=client,
    )
    result = provider.generate_structured(StructuredRequest(
        task="threat_enumerate", prompt="Enumerate", strict_schema_response=True,
        response_schema={"type": "object", "properties": {}, "required": []},
        reasoning_effort="low", max_output_tokens=32768,
    ))
    assert client.call["json"]["provider"] == {
        "order": ["DeepSeek", "DeepInfra"], "allow_fallbacks": False,
        "require_parameters": True,
    }
    assert client.call["json"]["reasoning"] == {"effort": "low"}
    assert client.call["json"]["max_tokens"] == 32768
    assert result.served_by == "DeepInfra"
    assert result.finish_reason == "length"
    assert result.response_id == "gen-test"
    assert result.reasoning_tokens == 7000


def test_empty_text_keeps_raw_response_and_usage_for_retry() -> None:
    payload = {"id": "gen-empty", "provider": "DeepInfra",
               "choices": [{"finish_reason": "stop", "message": {"content": ""}}],
               "usage": {"prompt_tokens": 91, "completion_tokens": 74, "cost": 0.004,
                         "completion_tokens_details": {"reasoning_tokens": 74}}}
    client = FakeClient(FakeResponse(200, payload))
    result = provider_with(client).generate_structured(StructuredRequest(
        task="technique_map", prompt="Map", strict_schema_response=True,
        response_schema={"type": "object", "properties": {}, "required": []},
    ))
    assert result.error_code == "empty_response"
    assert result.retryable
    assert result.raw_response_body == payload
    assert result.response_id == "gen-empty"
    assert result.served_by == "DeepInfra"
    assert result.finish_reason == "stop"
    assert result.reasoning_tokens == 74
    assert result.usage["completion_tokens"] == 74
    assert result.cost_usd == 0.004


def test_empty_retry_request_pins_next_provider_and_keeps_effort() -> None:
    client = FakeClient(FakeResponse(200, {
        "provider": "DeepInfra", "choices": [{"finish_reason": "stop", "message": {"content": "{}"}}],
        "usage": {"completion_tokens": 2},
    }))
    provider = OpenRouterProvider(
        api_key="test-key", model="deepseek/deepseek-v4.1-flash", timeout_ms=75_000,
        max_output_tokens=8192, max_cost_usd=0.30,
        prompt_cost_per_token=0.45e-6, completion_cost_per_token=1.8e-6,
        provider_order=("DeepSeek", "DeepInfra"), client=client,
    )
    provider.generate_structured(StructuredRequest(
        task="technique_map", prompt="Map", strict_schema_response=True,
        response_schema={"type": "object", "properties": {}, "required": []},
        provider_order=("DeepInfra",), reasoning_effort="low", max_output_tokens=4096,
    ))
    assert client.call["json"]["provider"] == {
        "order": ["DeepInfra"], "allow_fallbacks": False, "require_parameters": True,
    }
    assert client.call["json"]["reasoning"] == {"effort": "low"}
    assert client.call["json"]["max_tokens"] == 4096


def test_model_endpoint_catalog_is_read_only_and_reports_parameters() -> None:
    class CatalogClient:
        call = None

        def get(self, url, **kwargs):
            self.call = {"url": url, **kwargs}
            return FakeResponse(200, {"data": {"endpoints": [
                {"provider_name": "DeepInfra", "supported_parameters": ["reasoning", "max_tokens"]}
            ]}})

    client = CatalogClient()
    provider = OpenRouterProvider(
        api_key="test-key", model="deepseek/deepseek-v4.1-flash", timeout_ms=75_000,
        max_output_tokens=8192, max_cost_usd=0.30,
        prompt_cost_per_token=0.45e-6, completion_cost_per_token=1.8e-6,
        client=client,
    )
    result = provider.model_endpoints()
    assert result["data"]["endpoints"][0]["provider_name"] == "DeepInfra"
    assert client.call["url"].endswith("/deepseek/deepseek-v4.1-flash/endpoints")


def test_openrouter_adapter_refuses_estimated_cost_above_limit() -> None:
    client = FakeClient(FakeResponse(200, {}))

    result = provider_with(client, max_cost_usd=0.000001).generate_structured(request_with_image())
    assert result.success is False
    assert result.error_code == "spend_limit"
    assert result.retryable is False
    assert client.call is None
