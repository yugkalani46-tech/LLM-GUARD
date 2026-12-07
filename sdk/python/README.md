# LLM Guard Python SDK

Official Python client for integrating external LLM applications with **LLM Guard**.

## Installation

```bash
pip install -e ./sdk/python
```

## Quick Start

```python
from llm_guard_sdk import LLMGuardClient

client = LLMGuardClient(
    base_url="http://localhost:8000",
    api_key="lg_live_your_workspace_api_key",
)

# 1. Guarded Chat (input inspect -> LLM provider -> output inspect)
res = client.guard_chat(
    prompt="Summarize this support ticket without leaking secrets.",
    system_prompt="You are a helpful support assistant.",
)

if res["decision"] == "BLOCK":
    print("Blocked by firewall:", res["primary_category"])
elif res["decision"] == "REVIEW":
    print("Held for analyst review:", res["event_id"])
else:
    print("LLM Response:", res["response_text"])
```
