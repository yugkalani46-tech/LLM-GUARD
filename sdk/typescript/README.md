# @llm-guard/sdk (TypeScript / JavaScript)

Zero-dependency TypeScript/JavaScript client for integrating LLM Guard into Node.js, Next.js, Edge, or Bun LLM applications.

## Quick Start

```ts
import { LLMGuardClient, protectLLM } from "@llm-guard/sdk";

const guard = new LLMGuardClient({
  baseUrl: process.env.LLM_GUARD_URL || "http://localhost:8000",
  apiKey: process.env.LLM_GUARD_API_KEY, // Optional during local dev setup
});

// Option 1: Wrap any existing async LLM function
const safeAsk = protectLLM(guard, async (prompt) => {
  return await yourExistingLLM(prompt);
});
const reply = await safeAsk(userPrompt);

// Option 2: Use the OpenAI-compatible drop-in proxy
const completion = await guard.chatCompletions({
  model: "gpt-4o-mini",
  messages: [{ role: "user", content: userPrompt }],
});
```

## Run Tests

```bash
npm test
```
