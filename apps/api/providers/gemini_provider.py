from typing import Any, Dict, List, Optional
import httpx

from core.errors import AppError
from core.logging import get_logger
from core.security import validate_external_url
from core.ssrf_transport import create_pinned_client
from providers.base import LLMProvider, LLMResponse

logger = get_logger("llm_guard.providers.gemini")


class GeminiProvider(LLMProvider):
    """Adapter for Google Gemini Generative Language REST API."""

    def __init__(
        self,
        api_key: str,
        base_url: str = "https://generativelanguage.googleapis.com",
        default_model: str = "gemini-2.0-flash",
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

        contents: List[Dict[str, Any]] = []
        extracted_sys: List[str] = []
        if messages:
            for m in messages:
                role = m.get("role", "user")
                content = m.get("content")
                if role in ("system", "developer") and isinstance(content, str):
                    extracted_sys.append(content)
                elif isinstance(content, str) and content:
                    gem_role = "model" if role == "assistant" else "user"
                    contents.append({"role": gem_role, "parts": [{"text": content}]})
            if not extracted_sys and system_prompt:
                extracted_sys.append(system_prompt)
        elif system_prompt:
            extracted_sys.append(system_prompt)
        if not contents:
            contents = [{"role": "user", "parts": [{"text": prompt}]}]

        payload: Dict[str, Any] = {"contents": contents}
        if extracted_sys:
            payload["systemInstruction"] = {"parts": [{"text": "\n\n".join(extracted_sys)}]}
        gen_cfg: Dict[str, Any] = {}
        if temperature is not None:
            gen_cfg["temperature"] = temperature
        if max_tokens is not None:
            gen_cfg["maxOutputTokens"] = max_tokens
        if gen_cfg:
            payload["generationConfig"] = gen_cfg

        timeout = httpx.Timeout(20.0, connect=5.0)
        try:
            with create_pinned_client(timeout=timeout) as client:
                resp = client.post(
                    f"{safe_base}/v1beta/models/{chosen_model}:generateContent",
                    headers={
                        "x-goog-api-key": self.api_key,
                        "Content-Type": "application/json",
                    },
                    json=payload,
                )
        except AppError:
            raise
        except httpx.TimeoutException as exc:
            logger.error("Gemini request timed out")
            raise AppError(504, "provider_timeout", "Upstream LLM provider request timed out.") from exc
        except httpx.HTTPError as exc:
            logger.error("Gemini connection error: %s", type(exc).__name__)
            raise AppError(502, "provider_error", "Failed to communicate with upstream LLM provider.") from exc

        if 300 <= resp.status_code < 400:
            raise AppError(400, "ssrf_redirect_blocked", "Upstream provider redirects are blocked for security.")
        if not resp.is_success:
            logger.error("Gemini returned HTTP %s", resp.status_code)
            raise AppError(502, "provider_error", f"Upstream LLM provider returned status {resp.status_code}.")

        data = resp.json()
        candidates = data.get("candidates", [])
        parts = candidates[0].get("content", {}).get("parts", []) if candidates else []
        text = "".join(p.get("text", "") for p in parts)
        usage = data.get("usageMetadata", {})
        return LLMResponse(
            content=text,
            model=chosen_model,
            provider="gemini",
            tokens_used=usage.get("totalTokenCount", 0),
            prompt_tokens=usage.get("promptTokenCount", 0),
            completion_tokens=usage.get("candidatesTokenCount", 0),
        )
