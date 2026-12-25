"""Drop-in wrappers to protect ANY Python LLM callable with LLM Guard."""

from __future__ import annotations

import functools
from typing import Any, Callable, Optional

from llm_guard_sdk.client import LLMGuardClient


class LLMBlockedError(Exception):
    """Raised when LLM Guard blocks or holds a prompt or model output."""

    def __init__(self, direction: str, inspection: dict[str, Any]) -> None:
        self.direction = direction
        self.inspection = inspection
        decision = inspection.get("decision", "BLOCK")
        category = inspection.get("category") or inspection.get("primary_category", "unknown")
        super().__init__(f"LLM Guard {decision} on {direction} (category={category})")


class GuardedLLMWrapper:
    """Wrap any callable `(prompt: str) -> str` with input & output firewalling."""

    def __init__(
        self,
        client: LLMGuardClient,
        llm_fn: Callable[[str], str],
        policy_id: Optional[str] = None,
        raise_on_block: bool = True,
        refusal_message: str = "Request blocked by LLM Guard security policy.",
    ) -> None:
        self.client = client
        self.llm_fn = llm_fn
        self.policy_id = policy_id
        self.raise_on_block = raise_on_block
        self.refusal_message = refusal_message

    def __call__(self, prompt: str) -> str:
        in_res = self.client.inspect_input(prompt, policy_id=self.policy_id)
        decision = in_res.get("decision", "ALLOW")
        if decision in ("BLOCK", "REVIEW"):
            if self.raise_on_block:
                raise LLMBlockedError("input", in_res)
            return self.refusal_message

        safe_prompt = in_res.get("sanitized_text") if decision == "SANITIZE" else prompt
        raw_output = self.llm_fn(safe_prompt or prompt)

        out_res = self.client.inspect_output(raw_output, policy_id=self.policy_id)
        out_decision = out_res.get("decision", "ALLOW")
        if out_decision in ("BLOCK", "REVIEW"):
            if self.raise_on_block:
                raise LLMBlockedError("output", out_res)
            return self.refusal_message
        if out_decision == "SANITIZE" and out_res.get("sanitized_text") is not None:
            return str(out_res["sanitized_text"])
        return raw_output


def protect(
    client: LLMGuardClient,
    policy_id: Optional[str] = None,
    raise_on_block: bool = True,
    refusal_message: str = "Request blocked by LLM Guard security policy.",
) -> Callable[[Callable[[str], str]], Callable[[str], str]]:
    """Decorator to protect any `(prompt: str) -> str` LLM function in one line."""

    def decorator(fn: Callable[[str], str]) -> Callable[[str], str]:
        wrapper = GuardedLLMWrapper(
            client=client,
            llm_fn=fn,
            policy_id=policy_id,
            raise_on_block=raise_on_block,
            refusal_message=refusal_message,
        )

        @functools.wraps(fn)
        def wrapped(prompt: str) -> str:
            return wrapper(prompt)

        return wrapped

    return decorator
