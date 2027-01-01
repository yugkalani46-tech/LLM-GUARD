"use client";

import React, { useState } from "react";
import { Check, Copy, Terminal } from "lucide-react";

const TABS = [
  {
    id: "proxy",
    label: "OpenAI Proxy",
    code: `from openai import OpenAI

client = OpenAI(
    base_url="https://your-host/v1",
    api_key="lg_live_your_key",
)

resp = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Summarize this safely."}],
)
print(resp.choices[0].message.content)`,
  },
  {
    id: "python",
    label: "Python SDK",
    code: `from llm_guard_sdk import LLMGuardClient, protect

guard = LLMGuardClient(
    base_url="https://your-host",
    api_key="lg_live_your_key",
)

@protect(guard)
def call_any_llm(prompt: str) -> str:
    return your_existing_llm(prompt)

answer = call_any_llm("Summarize Q3 metrics safely.")`,
  },
  {
    id: "typescript",
    label: "TypeScript SDK",
    code: `import { LLMGuardClient, protectLLM } from "@llm-guard/sdk";

const guard = new LLMGuardClient({
  baseUrl: "https://your-host",
  apiKey: "lg_live_your_key",
});

const safeAsk = protectLLM(guard, async (prompt) => yourLLM(prompt));
const reply = await safeAsk(userPrompt);`,
  },
  {
    id: "curl",
    label: "cURL",
    code: `curl -X POST https://your-host/v1/guard/chat \\
  -H "X-API-Key: $LLM_GUARD_API_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{
    "prompt": "Summarize this ticket without exposing PII.",
    "system_prompt": "You are a helpful assistant."
  }'`,
  },
] as const;

export function SdkCodeTabs() {
  const [activeId, setActiveId] = useState<(typeof TABS)[number]["id"]>("proxy");
  const [copied, setCopied] = useState(false);
  const current = TABS.find((t) => t.id === activeId) ?? TABS[0];

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(current.code);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard errors in restricted contexts
    }
  };

  return (
    <div className="lg-code-block w-full max-w-full overflow-hidden rounded-2xl border">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/10 bg-black/25 px-3 py-2.5">
        <div className="flex flex-wrap items-center gap-1" role="tablist" aria-label="SDK integration examples">
          <Terminal className="mx-1.5 h-3.5 w-3.5 text-[#9CC2FF]" aria-hidden="true" />
          {TABS.map((tab) => {
            const selected = tab.id === activeId;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={selected}
                onClick={() => {
                  setActiveId(tab.id);
                  setCopied(false);
                }}
                className={`rounded-lg border px-2.5 py-1 font-mono text-[11px] font-medium transition-colors cursor-pointer ${
                  selected
                    ? "border-[#5B8CFF]/50 bg-[#5B8CFF]/20 text-[#DCEBFF]"
                    : "border-transparent text-slate-400 hover:bg-white/10 hover:text-white"
                }`}
              >
                {tab.label}
              </button>
            );
          })}
        </div>

        <button
          type="button"
          onClick={handleCopy}
          className="inline-flex h-7 items-center gap-1.5 rounded-lg border border-white/15 bg-white/10 px-2.5 font-mono text-[11px] text-slate-200 hover:border-[#5B8CFF]/60 hover:text-white cursor-pointer"
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 lg-verdict-allow" aria-hidden="true" />
              <span className="lg-verdict-allow">Copied</span>
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" aria-hidden="true" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>

      <pre
        key={current.id}
        className="lg-code-fade overflow-x-auto p-5 text-xs leading-relaxed text-[#E6EEFB] sm:text-[13px]"
      >
        <code>{current.code}</code>
      </pre>
    </div>
  );
}
