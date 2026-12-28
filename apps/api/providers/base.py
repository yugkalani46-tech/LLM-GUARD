from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
import json as _json

import httpx

from core.errors import AppError

MAX_UPSTREAM_RESPONSE_BYTES = 1_048_576  # 1 MiB strict cap against unbounded upstream buffering


def post_json_bounded(
    client: httpx.Client,
    url: str,
    *,
    headers: Dict[str, str],
    json_payload: Dict[str, Any],
    max_bytes: int = MAX_UPSTREAM_RESPONSE_BYTES,
) -> tuple[int, Dict[str, Any]]:
    """POST JSON and stream the response body with a strict upper byte limit to prevent OOM."""
    with client.stream("POST", url, headers=headers, json=json_payload) as resp:
        status = resp.status_code
        if 300 <= status < 400:
            raise AppError(400, "ssrf_redirect_blocked", "Upstream provider redirects are blocked for security.")
        content_length = resp.headers.get("content-length")
        if content_length and content_length.isdigit() and int(content_length) > max_bytes:
            raise AppError(502, "provider_response_too_large", "Upstream LLM provider response exceeded size limit.")
        chunks: List[bytes] = []
        total = 0
        for chunk in resp.iter_bytes():
            total += len(chunk)
            if total > max_bytes:
                raise AppError(502, "provider_response_too_large", "Upstream LLM provider response exceeded size limit.")
            chunks.append(chunk)
        if not (200 <= status < 300):
            return status, {}
        raw = b"".join(chunks)
    try:
        data = _json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise AppError(502, "provider_invalid_response", "Upstream LLM provider returned invalid JSON.") from exc
    if not isinstance(data, dict):
        raise AppError(502, "provider_invalid_response", "Upstream LLM provider returned unexpected payload type.")
    return status, data


@dataclass
class LLMResponse:
    content: str
    model: str
    provider: str
    tokens_used: int = 0
    prompt_tokens: int = 0
    completion_tokens: int = 0
    tool_calls: Optional[List[Dict[str, Any]]] = None
    finish_reason: str = "stop"


class LLMProvider(ABC):
    @abstractmethod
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
        raise NotImplementedError
