from typing import Any, Dict, Optional
import httpx


class LLMGuardError(Exception):
    def __init__(
        self,
        status_code: int,
        code: str,
        message: str,
        request_id: Optional[str] = None,
        details: Any = None,
    ) -> None:
        self.status_code = status_code
        self.code = code
        self.message = message
        self.request_id = request_id
        self.details = details
        super().__init__(f"[{status_code} {code}] {message}")


def _raise_for_envelope(resp: httpx.Response) -> None:
    if resp.is_success:
        return
    try:
        data = resp.json()
        err = data.get("error", {})
        raise LLMGuardError(
            status_code=resp.status_code,
            code=err.get("code", f"http_{resp.status_code}"),
            message=err.get("message", resp.text),
            request_id=data.get("request_id"),
            details=err.get("details"),
        )
    except ValueError:
        raise LLMGuardError(resp.status_code, f"http_{resp.status_code}", resp.text)


class LLMGuardClient:
    """Synchronous client for the LLM Guard /v1 API."""

    def __init__(
        self,
        base_url: str,
        api_key: Optional[str] = None,
        bearer_token: Optional[str] = None,
        timeout: float = 20.0,
        transport: Optional[httpx.BaseTransport] = None,
    ) -> None:
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if api_key:
            headers["X-API-Key"] = api_key
        elif bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers=headers,
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "LLMGuardClient":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()

    def health(self) -> Dict[str, Any]:
        resp = self._client.get("/health")
        _raise_for_envelope(resp)
        return resp.json()

    def ready(self) -> Dict[str, Any]:
        resp = self._client.get("/ready")
        _raise_for_envelope(resp)
        return resp.json()

    def inspect_input(
        self,
        text: str,
        policy_id: Optional[str] = None,
        fail_mode: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"text": text}
        if policy_id:
            payload["policy_id"] = policy_id
        if fail_mode:
            payload["fail_mode"] = fail_mode
        resp = self._client.post("/v1/inspect/input", json=payload)
        _raise_for_envelope(resp)
        return resp.json()

    def inspect_output(self, text: str, policy_id: Optional[str] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"text": text}
        if policy_id:
            payload["policy_id"] = policy_id
        resp = self._client.post("/v1/inspect/output", json=payload)
        _raise_for_envelope(resp)
        return resp.json()

    def guard_chat(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        policy_id: Optional[str] = None,
        provider_credential_id: Optional[str] = None,
        model: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"prompt": prompt}
        if system_prompt:
            payload["system_prompt"] = system_prompt
        if policy_id:
            payload["policy_id"] = policy_id
        if provider_credential_id:
            payload["provider_credential_id"] = provider_credential_id
        if model:
            payload["model"] = model
        resp = self._client.post("/v1/guard/chat", json=payload)
        _raise_for_envelope(resp)
        return resp.json()

    def engine_status(self) -> Dict[str, Any]:
        """Return active security engine version, layers, and ML model metrics."""
        resp = self._client.get("/v1/engine/status")
        _raise_for_envelope(resp)
        return resp.json()

    def chat_completions(
        self,
        messages: list[Dict[str, Any]],
        model: Optional[str] = None,
        policy_id: Optional[str] = None,
        provider_credential_id: Optional[str] = None,
        block_status_mode: str = "refusal_message",
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        tools: Optional[list[Dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
    ) -> Dict[str, Any]:
        """Call the OpenAI-compatible drop-in firewall proxy (/v1/chat/completions)."""
        payload: Dict[str, Any] = {
            "messages": messages,
            "block_status_mode": block_status_mode,
        }
        if model:
            payload["model"] = model
        if policy_id:
            payload["policy_id"] = policy_id
        if provider_credential_id:
            payload["provider_credential_id"] = provider_credential_id
        if temperature is not None:
            payload["temperature"] = temperature
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        if tools is not None:
            payload["tools"] = tools
        if tool_choice is not None:
            payload["tool_choice"] = tool_choice
        resp = self._client.post("/v1/chat/completions", json=payload)
        _raise_for_envelope(resp)
        return resp.json()


class AsyncLLMGuardClient:
    """Asynchronous client for the LLM Guard /v1 API."""

    def __init__(
        self,
        base_url: str,
        api_key: Optional[str] = None,
        bearer_token: Optional[str] = None,
        timeout: float = 20.0,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        headers: Dict[str, str] = {"Content-Type": "application/json"}
        if api_key:
            headers["X-API-Key"] = api_key
        elif bearer_token:
            headers["Authorization"] = f"Bearer {bearer_token}"
        self._client = httpx.AsyncClient(
            base_url=base_url.rstrip("/"),
            headers=headers,
            timeout=timeout,
            transport=transport,
            follow_redirects=False,
        )

    async def __aenter__(self) -> "AsyncLLMGuardClient":
        return self

    async def __aexit__(self, *args: Any) -> None:
        await self.close()

    async def close(self) -> None:
        await self._client.aclose()

    async def health(self) -> Dict[str, Any]:
        resp = await self._client.get("/health")
        _raise_for_envelope(resp)
        return resp.json()

    async def ready(self) -> Dict[str, Any]:
        resp = await self._client.get("/ready")
        _raise_for_envelope(resp)
        return resp.json()

    async def engine_status(self) -> Dict[str, Any]:
        resp = await self._client.get("/v1/engine/status")
        _raise_for_envelope(resp)
        return resp.json()

    async def inspect_output(self, text: str, policy_id: Optional[str] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"text": text}
        if policy_id:
            payload["policy_id"] = policy_id
        resp = await self._client.post("/v1/inspect/output", json=payload)
        _raise_for_envelope(resp)
        return resp.json()

    async def inspect_input(self, text: str, policy_id: Optional[str] = None) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"text": text}
        if policy_id:
            payload["policy_id"] = policy_id
        resp = await self._client.post("/v1/inspect/input", json=payload)
        _raise_for_envelope(resp)
        return resp.json()

    async def guard_chat(
        self,
        prompt: str,
        system_prompt: Optional[str] = None,
        policy_id: Optional[str] = None,
        provider_credential_id: Optional[str] = None,
        model: Optional[str] = None,
    ) -> Dict[str, Any]:
        payload: Dict[str, Any] = {"prompt": prompt}
        if system_prompt:
            payload["system_prompt"] = system_prompt
        if policy_id:
            payload["policy_id"] = policy_id
        if provider_credential_id:
            payload["provider_credential_id"] = provider_credential_id
        if model:
            payload["model"] = model
        resp = await self._client.post("/v1/guard/chat", json=payload)
        _raise_for_envelope(resp)
        return resp.json()
