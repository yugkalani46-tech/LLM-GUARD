from typing import Optional

from core.config import get_settings
from core.errors import AppError
from core.security import decrypt_secret
from models.entities import ProviderCredential
from providers.anthropic_provider import AnthropicProvider
from providers.base import LLMProvider, LLMResponse
from providers.gemini_provider import GeminiProvider
from providers.mock_provider import MockLLMProvider
from providers.openai_provider import OpenAICompatibleProvider


def build_provider_from_credential(cred: ProviderCredential) -> LLMProvider:
    api_key = decrypt_secret(cred.encrypted_api_key)
    ptype = cred.provider_type.lower()
    if ptype == "openai":
        return OpenAICompatibleProvider(
            api_key=api_key,
            base_url=cred.base_url or "https://api.openai.com/v1",
            default_model=cred.default_model,
            provider_label="openai",
        )
    if ptype == "openai_compatible":
        if not cred.base_url:
            raise AppError(400, "missing_base_url", "Custom OpenAI-compatible provider requires base_url.")
        return OpenAICompatibleProvider(
            api_key=api_key,
            base_url=cred.base_url,
            default_model=cred.default_model,
            provider_label="openai_compatible",
        )
    if ptype == "anthropic":
        return AnthropicProvider(
            api_key=api_key,
            base_url=cred.base_url or "https://api.anthropic.com",
            default_model=cred.default_model,
        )
    if ptype == "gemini":
        return GeminiProvider(
            api_key=api_key,
            base_url=cred.base_url or "https://generativelanguage.googleapis.com",
            default_model=cred.default_model,
        )
    raise AppError(400, "unsupported_provider", f"Unsupported provider type: {cred.provider_type}")


def get_llm_provider(
    provider_name: Optional[str] = None,
    credential: Optional[ProviderCredential] = None,
) -> LLMProvider:
    if credential is not None:
        return build_provider_from_credential(credential)

    settings = get_settings()
    if provider_name == "mock":
        if settings.APP_ENV in ("development", "test") and settings.ALLOW_MOCK_PROVIDER:
            return MockLLMProvider()
        raise AppError(
            403,
            "mock_provider_disabled",
            "Mock LLM provider is restricted to local development and automated testing.",
        )

    raise AppError(
        400,
        "provider_not_configured",
        "No active LLM provider credential configured for this workspace. Add one in Settings > LLM Providers.",
    )


__all__ = [
    "AnthropicProvider",
    "GeminiProvider",
    "LLMProvider",
    "LLMResponse",
    "MockLLMProvider",
    "OpenAICompatibleProvider",
    "build_provider_from_credential",
    "get_llm_provider",
]
