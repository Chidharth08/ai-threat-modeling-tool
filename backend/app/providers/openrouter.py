import base64
import json
from math import ceil
import re
from typing import Any

import httpx

from .base import ProviderError, StructuredRequest


OPENROUTER_CHAT_URL = "https://openrouter.ai/api/v1/chat/completions"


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
    ) -> None:
        self.model = model
        self._api_key = api_key
        self._timeout_seconds = timeout_ms / 1000
        self._max_output_tokens = max_output_tokens
        self._max_cost_usd = max_cost_usd
        self._prompt_cost_per_token = prompt_cost_per_token
        self._completion_cost_per_token = completion_cost_per_token
        self._client = client or httpx.Client()

    def _estimated_max_cost(self, request: StructuredRequest) -> float:
        schema_text = json.dumps(request.response_schema, separators=(",", ":"))
        estimated_input_tokens = ceil((len(request.prompt) + len(schema_text)) / 3)
        estimated_input_tokens += sum(ceil(len(image.data) / 3) for image in request.images)
        return (
            estimated_input_tokens * self._prompt_cost_per_token
            + self._max_output_tokens * self._completion_cost_per_token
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
                    parts.append(safe_message[:300])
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

    def generate_structured(self, request: StructuredRequest) -> dict:
        if self._estimated_max_cost(request) > self._max_cost_usd:
            raise ProviderError(
                "Estimated OpenRouter request cost exceeds the configured operation limit",
                code="spend_limit",
                retryable=False,
            )

        payload: dict[str, Any] = {
            "model": self.model,
            "max_tokens": self._max_output_tokens,
        }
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

        if response.status_code == 429:
            raise ProviderError(
                "OpenRouter rate limit reached (HTTP 429). Try again later.",
                code="rate_limited",
                retryable=True,
            )
        if response.status_code == 503:
            raise ProviderError(
                "OpenRouter is temporarily unavailable (HTTP 503). Try again shortly.",
                code="provider_unavailable",
                retryable=True,
            )
        if response.status_code in {408, 504}:
            raise ProviderError(
                "OpenRouter did not respond before the request timeout",
                code="provider_timeout",
                retryable=True,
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
            )

        try:
            response_payload = response.json()
            if request.images:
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
        except ProviderError:
            raise
        except (ValueError, json.JSONDecodeError) as error:
            raise ProviderError(
                "OpenRouter returned malformed JSON",
                code="invalid_json",
                retryable=True,
            ) from error
        if not isinstance(parsed, dict):
            raise ProviderError(
                "OpenRouter returned a non-object JSON value",
                code="invalid_json",
                retryable=True,
            )
        return parsed
