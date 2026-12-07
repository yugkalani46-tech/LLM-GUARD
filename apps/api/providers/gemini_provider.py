from typing import Optional
import httpx

from providers.base import LLMProvider, LLMResponse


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
    ) -> LLMResponse:
        chosen_model = model or self.default_model
        payload: dict = {
            "contents": [{"role": "user", "parts": [{"text": prompt}]}],
        }
        if system_prompt:
            payload["systemInstruction"] = {"parts": [{"text": system_prompt}]}

        resp = httpx.post(
            f"{self.base_url}/v1beta/models/{chosen_model}:generateContent",
            headers={
                "x-goog-api-key": self.api_key,
                "Content-Type": "application/json",
            },
            json=payload,
            timeout=20.0,
            follow_redirects=False,
        )
        resp.raise_for_status()
        data = resp.json()
        candidates = data.get("candidates", [])
        parts = candidates[0].get("content", {}).get("parts", []) if candidates else []
        text = "".join(p.get("text", "") for p in parts)
        tokens = data.get("usageMetadata", {}).get("totalTokenCount", 0)
        return LLMResponse(
            content=text,
            model=chosen_model,
            provider="gemini",
            tokens_used=tokens,
        )
