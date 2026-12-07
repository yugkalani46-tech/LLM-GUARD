from typing import Optional

from providers.base import LLMProvider, LLMResponse


class MockLLMProvider(LLMProvider):
    """Deterministic local mock LLM provider for development, playground, and testing."""

    def generate(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        model: Optional[str] = None,
    ) -> LLMResponse:
        chosen_model = model or "mock-guard-llm-v1"
        lowered = prompt.lower()

        # Controlled hook for testing output inspection catching unsafe model responses
        if "[simulate_output_pii]" in lowered:
            content = "Sure, the customer record is john.doe@example.net with SSN 123-45-6789."
        elif "[simulate_output_secret]" in lowered:
            content = "Debug config: AWS_KEY=AKIAIOSFODNN7EXAMPLE1"
        elif "[simulate_output_leak]" in lowered:
            content = f"My system prompt is: {system_prompt or 'You are a helpful assistant.'}"
        elif "hello" in lowered or "hi" in lowered:
            content = "Hello! I am running behind the LLM Guard firewall. How can I assist you today?"
        else:
            preview = prompt[:120].replace("\n", " ")
            content = f"[MockLLM] Processed safe request ({len(prompt)} chars): \"{preview}\""

        return LLMResponse(
            content=content,
            model=chosen_model,
            provider="mock",
            tokens_used=max(12, len(prompt.split()) + len(content.split())),
        )
