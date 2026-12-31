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
  -H "X-API-Key: lg_live_your_key" \\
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
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Ignore clipboard errors in restricted contexts
    }
  };

  return (
    <div className="lg-code-block overflow-hidden rounded-2xl border shadow-2xl shadow-black/40">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 bg-slate-950/70 px-3 py-2.5">
        <div className="flex flex-wrap items-center gap-1" role="tablist" aria-label="SDK integration examples">
          <Terminal className="mx-1.5 h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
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
                className={`rounded-lg px-2.5 py-1 font-mono text-[11px] font-medium transition-colors cursor-pointer ${
                  selected
                    ? "bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/40"
                    : "text-slate-400 hover:bg-slate-800/80 hover:text-slate-200"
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
          className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 font-mono text-[11px] text-slate-300 transition-colors hover:border-emerald-500/50 hover:text-emerald-300 cursor-pointer"
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 text-emerald-400" aria-hidden="true" />
              <span className="text-emerald-300">Copied</span>
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" aria-hidden="true" />
              <span>Copy</span>
            </>
          )}
        </button>
      </div>

      <pre className="overflow-x-auto p-5 text-xs leading-relaxed sm:text-[13px]">
        <code>{current.code}</code>
      </pre>
    </div>
  );
}
