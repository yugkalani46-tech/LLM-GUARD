from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any, Dict, List, Optional
import json as _json
import zlib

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
    """POST JSON and stream the response body with bounded raw read + bounded decompression
    to prevent OOM / gzip bombs while preserving status-based retries for non-2xx responses."""
    req_headers = dict(headers)
    # Request uncompressed JSON to avoid unnecessary decompression work; still guard against gzip/deflate if returned.
    if not any(k.lower() == "accept-encoding" for k in req_headers):
        req_headers["Accept-Encoding"] = "identity"

    with client.stream("POST", url, headers=req_headers, json=json_payload) as resp:
        status = resp.status_code
        if 300 <= status < 400:
            raise AppError(400, "ssrf_redirect_blocked", "Upstream provider redirects are blocked for security.")
        # Return non-2xx immediately without reading unused (potentially huge) error bodies so callers can retry 502/503/504.
        if not (200 <= status < 300):
            return status, {}

        content_length = resp.headers.get("content-length")
        if content_length and content_length.isdigit() and int(content_length) > max_bytes:
            raise AppError(502, "provider_response_too_large", "Upstream LLM provider response exceeded size limit.")

        encoding = (resp.headers.get("content-encoding") or "identity").strip().lower()
        decompressor: Optional[zlib._Decompress] = None
        if encoding == "gzip":
            decompressor = zlib.decompressobj(wbits=16 + zlib.MAX_WBITS)
        elif encoding == "deflate":
            decompressor = zlib.decompressobj(wbits=zlib.MAX_WBITS)
        elif encoding not in ("", "identity"):
            raise AppError(502, "provider_invalid_response", "Upstream LLM provider used unsupported Content-Encoding.")

        chunks: List[bytes] = []
        raw_total = 0
        decoded_total = 0
        # Use iter_raw() so HTTPX never allocates unbounded decompressed buffers before our cap runs.
        raw_iter = resp.iter_raw() if hasattr(resp, "iter_raw") else resp.iter_bytes()
        for raw_chunk in raw_iter:
            raw_total += len(raw_chunk)
            if raw_total > max_bytes:
                raise AppError(502, "provider_response_too_large", "Upstream LLM provider response exceeded size limit.")
            if decompressor is not None:
                remaining = (max_bytes - decoded_total) + 1
                decoded = decompressor.decompress(raw_chunk, remaining)
                decoded_total += len(decoded)
                if decoded_total > max_bytes or decompressor.unconsumed_tail:
                    raise AppError(502, "provider_response_too_large", "Upstream LLM provider response exceeded size limit.")
                if decoded:
                    chunks.append(decoded)
            else:
                decoded_total += len(raw_chunk)
                if decoded_total > max_bytes:
                    raise AppError(502, "provider_response_too_large", "Upstream LLM provider response exceeded size limit.")
                chunks.append(raw_chunk)
        if decompressor is not None:
            remaining = (max_bytes - decoded_total) + 1
            tail = decompressor.flush(remaining)
            decoded_total += len(tail)
            if decoded_total > max_bytes:
                raise AppError(502, "provider_response_too_large", "Upstream LLM provider response exceeded size limit.")
            if tail:
                chunks.append(tail)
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
