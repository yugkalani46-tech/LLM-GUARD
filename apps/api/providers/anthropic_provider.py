from typing import Any, Dict, List, Optional
import httpx

from core.errors import AppError
from core.logging import get_logger
from core.security import validate_external_url
from core.ssrf_transport import create_pinned_client
from providers.base import LLMProvider, LLMResponse

logger = get_logger("llm_guard.providers.anthropic")


class AnthropicProvider(LLMProvider):
    """Adapter for Anthropic Messages API."""

    def __init__(
        self,
        api_key: str,
        base_url: str = "https://api.anthropic.com",
        default_model: str = "claude-3-5-sonnet-latest",
    ) -> None:
        self.api_key = api_key
        self.base_url = base_url.rstrip("/")
        self.default_model = default_model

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
        if tools or tool_choice is not None:
            raise AppError(
                400,
                "tools_not_supported_for_provider",
                "Tool definitions and tool_choice are currently supported only on OpenAI-compatible providers.",
            )

        safe_base = validate_external_url(self.base_url, resolve_dns=True)
        chosen_model = model or self.default_model

        outbound_msgs: List[Dict[str, Any]] = []
        extracted_sys: List[str] = []
        if messages:
            for m in messages:
                role = m.get("role", "user")
                content = m.get("content")
                if role in ("system", "developer") and isinstance(content, str):
                    extracted_sys.append(content)
                elif role in ("user", "assistant") and content is not None:
                    outbound_msgs.append({"role": role, "content": content})
            if not extracted_sys and system_prompt:
                extracted_sys.append(system_prompt)
        elif system_prompt:
            extracted_sys.append(system_prompt)
        if not outbound_msgs:
            outbound_msgs = [{"role": "user", "content": prompt}]

        payload: Dict[str, Any] = {
            "model": chosen_model,
            "max_tokens": max_tokens or 1024,
            "messages": outbound_msgs,
        }
        if extracted_sys:
            payload["system"] = "\n\n".join(extracted_sys)
        if temperature is not None:
            payload["temperature"] = temperature

        timeout = httpx.Timeout(20.0, connect=5.0)
        try:
            with create_pinned_client(timeout=timeout) as client:
                resp = client.post(
                    f"{safe_base}/v1/messages",
                    headers={
                        "x-api-key": self.api_key,
                        "anthropic-version": "2023-06-01",
                        "content-type": "application/json",
                    },
                    json=payload,
                )
        except AppError:
            raise
        except httpx.TimeoutException as exc:
            logger.error("Anthropic request timed out")
            raise AppError(504, "provider_timeout", "Upstream LLM provider request timed out.") from exc
        except httpx.HTTPError as exc:
            logger.error("Anthropic connection error: %s", type(exc).__name__)
            raise AppError(502, "provider_error", "Failed to communicate with upstream LLM provider.") from exc

        if 300 <= resp.status_code < 400:
            raise AppError(400, "ssrf_redirect_blocked", "Upstream provider redirects are blocked for security.")
        if not resp.is_success:
            logger.error("Anthropic returned HTTP %s", resp.status_code)
            raise AppError(502, "provider_error", f"Upstream LLM provider returned status {resp.status_code}.")

        data = resp.json()
        blocks = data.get("content", [])
        text = "".join(b.get("text", "") for b in blocks if b.get("type") == "text")
        usage = data.get("usage", {})
        in_tok = usage.get("input_tokens", 0)
        out_tok = usage.get("output_tokens", 0)
        stop_reason = data.get("stop_reason")
        finish_reason = "length" if stop_reason == "max_tokens" else "stop"
        return LLMResponse(
            content=text,
            model=chosen_model,
            provider="anthropic",
            tokens_used=in_tok + out_tok,
            prompt_tokens=in_tok,
            completion_tokens=out_tok,
            finish_reason=finish_reason,
        )
