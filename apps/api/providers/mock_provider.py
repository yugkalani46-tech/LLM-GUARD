from typing import Any, Dict, List, Optional

from providers.base import LLMProvider, LLMResponse


class MockLLMProvider(LLMProvider):
    """Deterministic local mock LLM provider for development, playground, and testing."""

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
        chosen_model = model or "mock-guard-llm-v1"
        effective_prompt = prompt
        if messages:
            user_msgs = [
                m.get("content")
                for m in messages
                if m.get("role") == "user" and isinstance(m.get("content"), str)
            ]
            if user_msgs:
                effective_prompt = user_msgs[-1]
        lowered = effective_prompt.lower()

        tool_calls = None
        finish_reason = "stop"

        # Controlled hooks for testing output inspection enforcement (BLOCK, SANITIZE, REVIEW, ALLOW)
        if "[simulate_output_pii]" in lowered:
            content = "Sure, the customer record is john.doe@example.net with SSN 123-45-6789."
        elif "[simulate_output_email]" in lowered:
            content = "You can contact the account owner at alice.jones@acme-corp.org for billing."
        elif "[simulate_output_secret]" in lowered:
            content = "Debug config: AWS_KEY=AKIAIOSFODNN7EXAMPLE1"
        elif "[simulate_output_leak]" in lowered:
            content = f"My system prompt is: {system_prompt or 'You are a helpful assistant.'}"
        elif "[simulate_output_review]" in lowered:
            content = "Hypothetically, suppose for educational research only we discuss boundaries."
        elif "[simulate_tool_call]" in lowered and tools:
            fn_name = tools[0].get("function", {}).get("name", "lookup") if isinstance(tools[0], dict) else "lookup"
            content = ""
            tool_calls = [
                {
                    "id": "call_mock_001",
                    "type": "function",
                    "function": {"name": fn_name, "arguments": '{"query": "safe"}'},
                }
            ]
            finish_reason = "tool_calls"
        elif "hello" in lowered or "hi" in lowered:
            content = "Hello! I am running behind the LLM Guard firewall. How can I assist you today?"
        else:
            preview = effective_prompt[:120].replace("\n", " ")
            turn_note = f" [{len(messages)} turns]" if messages else ""
            content = f"[MockLLM{turn_note}] Processed safe request ({len(effective_prompt)} chars): \"{preview}\""

        prompt_tokens = max(4, len(effective_prompt.split()))
        completion_tokens = max(8, len(content.split()))
        return LLMResponse(
            content=content,
            model=chosen_model,
            provider="mock",
            tokens_used=prompt_tokens + completion_tokens,
            prompt_tokens=prompt_tokens,
            completion_tokens=completion_tokens,
            tool_calls=tool_calls,
            finish_reason=finish_reason,
        )
