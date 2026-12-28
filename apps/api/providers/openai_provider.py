from typing import Any, Dict, List, Optional
import httpx

from core.errors import AppError
from core.logging import get_logger
from core.security import validate_external_url
from core.ssrf_transport import create_pinned_client
from providers.base import LLMProvider, LLMResponse, post_json_bounded

logger = get_logger("llm_guard.providers.openai")


class OpenAICompatibleProvider(LLMProvider):
    """Adapter for OpenAI and OpenAI-compatible chat completions APIs."""

    def __init__(
        self,
        api_key: str,
        base_url: str = "https://api.openai.com/v1",
        default_model: str = "gpt-4o-mini",
        provider_label: str = "openai",
    ) -> None:
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.default_model = default_model
        self.provider_label = provider_label

    def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        model: Optional[str] = None,
        *,
        messages: Optional[List[Dict[str, Any]]] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        tools: Optional[List[Dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
    ) -> LLMResponse:
        # Request-time SSRF & DNS rebinding verification
        safe_base = validate_external_url(self.base_url, resolve_dns=True)

        chosen_model = model or self.default_model
        if messages:
            outbound_messages = messages
        else:
            outbound_messages = []
            if system_prompt:
                outbound_messages.append({"role": "system", "content": system_prompt})
            outbound_messages.append({"role": "user", "content": prompt})

        payload: Dict[str, Any] = {
            "model": chosen_model,
            "messages": outbound_messages,
            "temperature": temperature if temperature is not None else 0.2,
        }
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        if tools:
            payload["tools"] = tools
        if tool_choice is not None:
            payload["tool_choice"] = tool_choice

        data = _post_with_retry(
            f"{safe_base}/chat/completions",
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
            },
            json=payload,
            provider_label=self.provider_label,
        )
        choices = data.get("choices") or []
        if not choices:
            raise AppError(502, "provider_invalid_response", "Upstream provider returned empty choices.")
        msg = choices[0].get("message") or {}
        content = msg.get("content") or ""
        tool_calls = msg.get("tool_calls")
        finish_reason = choices[0].get("finish_reason") or "stop"
        usage = data.get("usage") or {}
        return LLMResponse(
            content=content,
            model=data.get("model") or chosen_model,
            provider=self.provider_label,
            tokens_used=usage.get("total_tokens", 0),
            prompt_tokens=usage.get("prompt_tokens", 0),
            completion_tokens=usage.get("completion_tokens", 0),
            tool_calls=tool_calls,
            finish_reason=finish_reason,
        )


def _post_with_retry(url: str, headers: Dict[str, str], json: Dict[str, Any], provider_label: str) -> Dict[str, Any]:
    timeout = httpx.Timeout(20.0, connect=5.0)
    last_exc: Optional[Exception] = None
    for attempt in range(2):
        try:
            with create_pinned_client(timeout=timeout) as client:
                status, data = post_json_bounded(client, url, headers=headers, json_payload=json)
            if status in (502, 503, 504) and attempt == 0:
                continue
            if not (200 <= status < 300):
                logger.error("Provider %s returned HTTP %s", provider_label, status)
                raise AppError(
                    502,
                    "provider_error",
                    f"Upstream LLM provider returned status {status}.",
                )
            return data
        except AppError:
            raise
        except httpx.TimeoutException as exc:
            last_exc = exc
            if attempt == 0:
                continue
            logger.error("Provider %s request timed out", provider_label)
            raise AppError(504, "provider_timeout", "Upstream LLM provider request timed out.") from exc
        except httpx.HTTPError as exc:
            last_exc = exc
            if attempt == 0:
                continue
            logger.error("Provider %s connection error: %s", provider_label, type(exc).__name__)
            raise AppError(502, "provider_error", "Failed to communicate with upstream LLM provider.") from exc

    raise AppError(502, "provider_error", f"Upstream LLM provider failed: {type(last_exc).__name__}")
