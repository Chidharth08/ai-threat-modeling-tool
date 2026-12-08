import base64
import json
from math import ceil
import re
from time import perf_counter
from typing import Any

import httpx

from .base import (
    EmbeddingResult,
    EmbeddingTask,
    ProviderError,
    ProviderResult,
    StructuredRequest,
)


OPENROUTER_CHAT_URL = "https://openrouter.ai/api/v1/chat/completions"
OPENROUTER_EMBEDDINGS_URL = "https://openrouter.ai/api/v1/embeddings"
OPENROUTER_MODEL_ENDPOINTS_URL = "https://openrouter.ai/api/v1/models/{model}/endpoints"
PINNED_EMBEDDING_MODEL = "openai/text-embedding-3-small"
PINNED_EMBEDDING_DIMENSIONS = 1536
STRICT_SCHEMA_UNSUPPORTED_KEYWORDS = {
    "contains",
    "default",
    "format",
    "maxContains",
    "minContains",
    "uniqueItems",
}


def portable_strict_schema(value: Any) -> Any:
    """Keep structural constraints supported across strict OpenRouter endpoints."""
    if isinstance(value, dict):
        return {
            key: portable_strict_schema(item)
            for key, item in value.items()
            if key not in STRICT_SCHEMA_UNSUPPORTED_KEYWORDS
        }
    if isinstance(value, list):
        return [portable_strict_schema(item) for item in value]
    return value


class OpenRouterProvider:
    name = "openrouter"

    def __init__(
        self,
        *,
        api_key: str,
        model: str,
        timeout_ms: int,
        max_output_tokens: int,
        max_cost_usd: float,
        prompt_cost_per_token: float,
        completion_cost_per_token: float,
        client: Any = None,
        embedding_model: str = PINNED_EMBEDDING_MODEL,
        embedding_dimensions: int = PINNED_EMBEDDING_DIMENSIONS,
        temperature: float | None = None,
        reasoning_effort: str | None = None,
        provider_order: tuple[str, ...] = (),
    ) -> None:
        self.model = model
        self._api_key = api_key
        self._timeout_seconds = timeout_ms / 1000
        self._max_output_tokens = max_output_tokens
        self._max_cost_usd = max_cost_usd
        self._prompt_cost_per_token = prompt_cost_per_token
        self._completion_cost_per_token = completion_cost_per_token
        self._client = client or httpx.Client()
        self.embedding_model = embedding_model
        self.embedding_dimensions = embedding_dimensions
        self.temperature = temperature
        if reasoning_effort not in (None, "none", "minimal", "low", "medium", "high", "xhigh", "max"):
            raise ValueError("Unsupported OpenRouter reasoning effort")
        self.reasoning_effort = reasoning_effort
        self.provider_order = tuple(provider_order)

    def model_endpoints(self) -> dict:
        """Read-only endpoint catalog; it does not reveal historical routing decisions."""
        response = self._client.get(
            OPENROUTER_MODEL_ENDPOINTS_URL.format(model=self.model),
            headers={"Authorization": f"Bearer {self._api_key}"},
            timeout=self._timeout_seconds,
        )
        if response.status_code != 200:
            raise ProviderError(f"Endpoint catalog returned HTTP {response.status_code}",
                                code="endpoint_catalog_unavailable")
        payload = response.json()
        if not isinstance(payload, dict):
            raise ProviderError("Endpoint catalog returned an invalid response",
                                code="endpoint_catalog_invalid")
        return payload

    def _estimated_max_cost(self, request: StructuredRequest) -> float:
        schema_text = json.dumps(request.response_schema, separators=(",", ":"))
        estimated_input_tokens = ceil((len(request.prompt) + len(schema_text)) / 3)
        estimated_input_tokens += sum(ceil(len(image.data) / 3) for image in request.images)
        return (
            estimated_input_tokens * self._prompt_cost_per_token
            + (request.max_output_tokens or self._max_output_tokens) * self._completion_cost_per_token
        )

    def _safe_error_detail(self, response: Any) -> str:
        """Return bounded provider diagnostics without leaking credentials."""
        parts: list[str] = []
        try:
            payload = response.json()
            error = payload.get("error", {}) if isinstance(payload, dict) else {}
            if isinstance(error, dict):
                code = error.get("code")
                message = error.get("message")
                if code:
                    parts.append(f"code={str(code)[:80]}")
                if message:
                    safe_message = " ".join(str(message).split())
                    safe_message = safe_message.replace(self._api_key, "[redacted]")
                    safe_message = re.sub(
                        r"\bsk-[A-Za-z0-9_-]+",
                        "[redacted]",
                        safe_message,
                    )
                    parts.append(safe_message[:800])
                metadata = error.get("metadata")
                if isinstance(metadata, dict):
                    provider_name = metadata.get("provider_name")
                    if provider_name:
                        parts.append(f"provider={str(provider_name)[:80]}")
                    raw = metadata.get("raw")
                    if raw:
                        safe_raw = " ".join(str(raw).split())
                        safe_raw = safe_raw.replace(self._api_key, "[redacted]")
                        safe_raw = re.sub(
                            r"\bsk-[A-Za-z0-9_-]+",
                            "[redacted]",
                            safe_raw,
                        )
                        parts.append(safe_raw[:500])
        except (AttributeError, TypeError, ValueError):
            pass

        request_id = getattr(response, "headers", {}).get("x-request-id")
        if request_id:
            parts.append(f"request_id={str(request_id)[:100]}")
        return "; ".join(parts)

    def _safe_exception_detail(self, error: Exception) -> str:
        message = " ".join(str(error).split())
        message = message.replace(self._api_key, "[redacted]")
        message = re.sub(r"\bsk-[A-Za-z0-9_-]+", "[redacted]", message)
        return f"{type(error).__name__}: {message[:300]}"

    @staticmethod
    def _content(request: StructuredRequest, prompt: str) -> str | list[dict]:
        if not request.images:
            return prompt
        content: list[dict] = [{"type": "text", "text": prompt}]
        for image in request.images:
            encoded = base64.b64encode(image.data).decode("ascii")
            content.append(
                {
                    "type": "image_url",
                    "image_url": {
                        "url": f"data:{image.media_type};base64,{encoded}",
                    },
                }
            )
        return content

    @staticmethod
    def _response_text(payload: dict, task: str) -> str:
        try:
            calls = payload["choices"][0]["message"]["tool_calls"]
        except (KeyError, IndexError, TypeError) as error:
            raise ProviderError(
                "OpenRouter returned no structured tool result",
                code="empty_response",
                retryable=True,
            ) from error
        for call in calls:
            function = call.get("function", {}) if isinstance(call, dict) else {}
            if function.get("name") == task:
                return function.get("arguments", "")
        raise ProviderError(
            "OpenRouter returned the wrong structured tool result",
            code="invalid_json",
            retryable=True,
        )

    def _generate_structured_output(
        self, request: StructuredRequest
    ) -> tuple[dict, dict[str, int]]:
        if self._estimated_max_cost(request) > self._max_cost_usd:
            raise ProviderError(
                "Estimated OpenRouter request cost exceeds the configured operation limit",
                code="spend_limit",
                retryable=False,
            )

        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": request.max_output_tokens or self._max_output_tokens,
        }
        provider_order = self.provider_order if request.provider_order is None else request.provider_order
        if provider_order:
            payload["provider"] = {"order": list(provider_order),
                                   "allow_fallbacks": False, "require_parameters": True}
        if self.temperature is not None:
            payload["temperature"] = self.temperature
        effort = request.reasoning_effort or self.reasoning_effort
        if effort is not None:
            payload["reasoning"] = {"effort": effort}
            payload.setdefault("provider", {})["require_parameters"] = True
        if request.images:
            schema_text = json.dumps(request.response_schema, separators=(",", ":"))
            prompt = (
                f"{request.prompt}\n\nReturn only one JSON object matching this schema exactly. "
                f"Do not use Markdown fences. Schema:\n{schema_text}"
            )
            payload["messages"] = [
                {"role": "user", "content": self._content(request, prompt)}
            ]
            payload["response_format"] = {"type": "json_object"}
        elif request.strict_schema_response:
            payload["messages"] = [
                {"role": "user", "content": request.prompt}
            ]
            payload["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": request.task,
                    "strict": True,
                    "schema": portable_strict_schema(request.response_schema),
                },
            }
            payload.setdefault("provider", {})["require_parameters"] = True
            payload["plugins"] = [{"id": "response-healing"}]
        else:
            payload["messages"] = [
                {"role": "user", "content": self._content(request, request.prompt)}
            ]
            payload["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": request.task,
                        "description": "Return the required structured result. This function is not executed.",
                        "parameters": request.response_schema,
                    },
                }
            ]
            payload["tool_choice"] = "required"
        try:
            response = self._client.post(
                OPENROUTER_CHAT_URL,
                headers={
                    "Authorization": f"Bearer {self._api_key}",
                    "Content-Type": "application/json",
                },
                json=payload,
                timeout=self._timeout_seconds,
            )
        except httpx.TimeoutException as error:
            raise ProviderError(
                "OpenRouter did not respond before the request timeout",
                code="provider_timeout",
                retryable=True,
            ) from error
        except httpx.RequestError as error:
            raise ProviderError(
                f"OpenRouter network request failed ({self._safe_exception_detail(error)})",
                code="provider_request_failed",
                retryable=True,
            ) from error

        def response_metadata() -> dict:
            try:
                body = response.json()
            except (ValueError, TypeError):
                body = getattr(response, "text", None)
            return self._result_metadata(body, None)

        if response.status_code == 429:
            raise ProviderError(
                "OpenRouter rate limit reached (HTTP 429). Try again later.",
                code="rate_limited",
                retryable=True,
                response_metadata=response_metadata(),
            )
        if response.status_code == 503:
            raise ProviderError(
                "OpenRouter is temporarily unavailable (HTTP 503). Try again shortly.",
                code="provider_unavailable",
                retryable=True,
                response_metadata=response_metadata(),
            )
        if response.status_code in {408, 504}:
            raise ProviderError(
                "OpenRouter did not respond before the request timeout",
                code="provider_timeout",
                retryable=True,
                response_metadata=response_metadata(),
            )
        if response.status_code == 404:
            detail = self._safe_error_detail(response)
            if "no endpoints found" in detail.casefold():
                # OpenRouter had no eligible endpoint at this moment (rate limit, capacity, tier);
                # the request itself is valid, so the stage's bounded backoff retry applies.
                raise ProviderError(
                    f"OpenRouter found no eligible endpoint (HTTP 404: {detail})",
                    code="no_endpoints",
                    retryable=True,
                    response_metadata=response_metadata(),
                )
        if response.status_code >= 400:
            retryable = response.status_code >= 500
            detail = self._safe_error_detail(response)
            message = (
                "OpenRouter request failed temporarily"
                if retryable
                else "OpenRouter request failed"
            )
            message = f"{message} (HTTP {response.status_code}"
            if detail:
                message += f": {detail}"
            message += ")"
            raise ProviderError(
                message,
                code="provider_request_failed",
                retryable=retryable,
                response_metadata=response_metadata(),
            )

        response_payload = None
        try:
            response_payload = response.json()
            if not isinstance(response_payload, dict):
                raise ProviderError("OpenRouter returned a non-object response", code="invalid_json",
                                    retryable=True)
            if request.task == "threat_enumerate":
                choices = response_payload.get("choices", [])
                choice = choices[0] if choices else {}
                usage_payload = response_payload.get("usage", {})
                output_cap = request.max_output_tokens or self._max_output_tokens
                if (choice.get("finish_reason") == "length" or
                        usage_payload.get("completion_tokens", -1) >= output_cap):
                    message = choice.get("message", {})
                    raw_text = message.get("content") if isinstance(message, dict) else None
                    detail = usage_payload.get("completion_tokens_details", {})
                    return {}, {key: value for key, value in usage_payload.items() if isinstance(value, int)}, {
                        "served_by": response_payload.get("provider"),
                        "finish_reason": choice.get("finish_reason"),
                        "response_id": response_payload.get("id"),
                        "reasoning_tokens": detail.get("reasoning_tokens") if isinstance(detail, dict) else None,
                        "raw_output": raw_text if isinstance(raw_text, str) else None,
                        "raw_response_body": response_payload,
                    }
            if request.images or request.strict_schema_response:
                try:
                    text = response_payload["choices"][0]["message"]["content"]
                except (KeyError, IndexError, TypeError) as error:
                    raise ProviderError(
                        "OpenRouter returned no completion",
                        code="empty_response",
                        retryable=True,
                    ) from error
                if isinstance(text, str) and text.strip().startswith("```"):
                    lines = text.strip().splitlines()
                    text = "\n".join(lines[1:-1])
            else:
                text = self._response_text(response_payload, request.task)
            if not text:
                raise ProviderError(
                    "OpenRouter returned no text",
                    code="empty_response",
                    retryable=True,
                )
            parsed = json.loads(text)
        except ProviderError as error:
            if response_payload is not None:
                error.response_metadata = self._result_metadata(response_payload, None)
            raise
        except (ValueError, json.JSONDecodeError) as error:
            raise ProviderError(
                "OpenRouter returned malformed JSON",
                code="invalid_json",
                retryable=True,
                response_metadata=self._result_metadata(
                    response_payload if response_payload is not None else getattr(response, "text", None), None),
            ) from error
        if not isinstance(parsed, dict):
            raise ProviderError(
                "OpenRouter returned a non-object JSON value",
                code="invalid_json",
                retryable=True,
                response_metadata=self._result_metadata(response_payload, None),
            )
        metadata = self._result_metadata(response_payload, text if isinstance(text, str) else None)
        return parsed, metadata.pop("usage"), metadata

    @staticmethod
    def _result_metadata(payload: Any, raw_text: str | None) -> dict:
        if not isinstance(payload, dict):
            return {"raw_response_body": payload}
        usage_payload = payload.get("usage") or {}
        usage = {key: value for key, value in usage_payload.items() if isinstance(value, int)}
        choices = payload.get("choices") or []
        choice = choices[0] if choices and isinstance(choices[0], dict) else {}
        detail = usage_payload.get("completion_tokens_details") or {}
        return {
            "usage": usage, "served_by": payload.get("provider"),
            "finish_reason": choice.get("finish_reason"), "response_id": payload.get("id"),
            "reasoning_tokens": detail.get("reasoning_tokens") if isinstance(detail, dict) else None,
            "raw_output": raw_text, "raw_response_body": payload,
            "cost_usd": usage_payload.get("cost") if isinstance(usage_payload.get("cost"), (int, float)) else None,
        }

    def generate_structured(self, request: StructuredRequest) -> ProviderResult:
        started = perf_counter()
        try:
            parsed, usage, metadata = self._generate_structured_output(request)
            return ProviderResult(
                success=True,
                parsed_output=parsed,
                provider=self.name,
                model=self.model,
                latency_ms=(perf_counter() - started) * 1000,
                usage=usage,
                **metadata,
            )
        except ProviderError as error:
            return ProviderResult(
                success=False,
                parsed_output=None,
                provider=self.name,
                model=self.model,
                latency_ms=(perf_counter() - started) * 1000,
                error_code=error.code,
                error_message=str(error),
                retryable=error.retryable,
                **error.response_metadata,
            )

    def embed(self, texts: list[str], task_type: EmbeddingTask) -> EmbeddingResult:
        if not texts or any(not isinstance(text, str) or not text.strip() for text in texts):
            raise ProviderError(
                "Embedding input must contain non-empty text",
                code="invalid_embedding_input",
                retryable=False,
            )
        if task_type not in {"search_document", "search_query"}:
            raise ProviderError(
                "Unknown embedding task type",
                code="invalid_embedding_input",
                retryable=False,
            )
        try:
            response = self._client.post(
                OPENROUTER_EMBEDDINGS_URL,
                headers={
                    "Authorization": f"Bearer {self._api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": self.embedding_model,
                    "input": texts,
                    "dimensions": self.embedding_dimensions,
                    "input_type": task_type,
                    "encoding_format": "float",
                },
                timeout=self._timeout_seconds,
            )
        except httpx.TimeoutException as error:
            raise ProviderError(
                "OpenRouter embedding request timed out",
                code="provider_timeout",
                retryable=True,
            ) from error
        except httpx.RequestError as error:
            raise ProviderError(
                f"OpenRouter embedding request failed ({self._safe_exception_detail(error)})",
                code="provider_request_failed",
                retryable=True,
            ) from error

        if response.status_code >= 400:
            retryable = response.status_code in {408, 429, 500, 502, 503, 504}
            detail = self._safe_error_detail(response)
            message = f"OpenRouter embedding request failed (HTTP {response.status_code}"
            if detail:
                message += f": {detail}"
            message += ")"
            raise ProviderError(
                message,
                code="provider_request_failed",
                retryable=retryable,
            )

        try:
            payload = response.json()
            response_model = payload["model"]
            data = payload["data"]
        except (AttributeError, KeyError, TypeError, ValueError) as error:
            raise ProviderError(
                "OpenRouter returned a malformed embedding response",
                code="invalid_embedding_response",
                retryable=True,
            ) from error
        accepted_response_models = {self.embedding_model}
        if self.embedding_model.startswith("openai/"):
            accepted_response_models.add(self.embedding_model.removeprefix("openai/"))
        if response_model not in accepted_response_models:
            raise ProviderError(
                "OpenRouter returned embeddings from an unexpected model "
                f"({str(response_model)[:120]})",
                code="embedding_model_mismatch",
                retryable=False,
            )
        if not isinstance(data, list) or len(data) != len(texts):
            raise ProviderError(
                "OpenRouter returned the wrong number of embedding vectors",
                code="invalid_embedding_response",
                retryable=True,
            )
        try:
            ordered = sorted(data, key=lambda item: item["index"])
            if [item["index"] for item in ordered] != list(range(len(texts))):
                raise ValueError("Embedding indexes are not contiguous")
            vectors = [item["embedding"] for item in ordered]
            result = EmbeddingResult(
                vectors=vectors,
                provider=self.name,
                model=self.embedding_model,
                dimensions=self.embedding_dimensions,
                usage={
                    key: value
                    for key, value in payload.get("usage", {}).items()
                    if isinstance(value, int)
                },
            )
        except (KeyError, TypeError, ValueError) as error:
            raise ProviderError(
                "OpenRouter returned invalid embedding vectors",
                code="invalid_embedding_response",
                retryable=True,
            ) from error
        return result
