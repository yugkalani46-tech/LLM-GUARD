import React from "react";
import { BookOpen, Key, ShieldAlert, Terminal } from "lucide-react";

const ENDPOINTS = [
  { method: "POST", path: "/v1/inspect/input", auth: "API Key / JWT", desc: "Inspect untrusted prompt input. Returns coarse category, decision, and request_id (anti-evasion)." },
  { method: "POST", path: "/v1/inspect/output", auth: "API Key / JWT", desc: "Inspect LLM output for PII, secrets, XSS, or system prompt leakage." },
  { method: "POST", path: "/v1/guard/chat", auth: "API Key / JWT", desc: "Full guarded chat lifecycle: input inspect -> sanitize/reinspect -> LLM -> output inspect." },
  { method: "POST", path: "/v1/chat/completions", auth: "API Key / JWT", desc: "OpenAI-compatible drop-in proxy: change base_url in OpenAI SDK, LangChain, or LlamaIndex." },
  { method: "GET", path: "/v1/engine/status", auth: "Public", desc: "Product release version (2.3.0), engine ruleset version (2.0.0), active defense layers, and live ML classifier metrics." },
  { method: "POST", path: "/v1/playground/analyze", auth: "JWT (Analyst/Dev)", desc: "Detailed inspection returning per-category scores, ML probability, findings, and sanitized diff." },
  { method: "GET", path: "/v1/policies", auth: "JWT", desc: "List workspace policies and active versions." },
  { method: "GET", path: "/v1/events", auth: "JWT", desc: "Cursor-paginated security event logs with search and filters." },
  { method: "POST", path: "/v1/benchmarks/runs", auth: "JWT (Analyst/Admin)", desc: "Trigger dry-run red-team benchmark (202 Accepted, supports Idempotency-Key)." },
  { method: "GET", path: "/v1/api-keys", auth: "JWT (Admin/Dev)", desc: "List workspace API keys (prefixes only; secrets never returned)." },
];

export default function ApiDocsPage() {
  return (
    <div className="mx-auto max-w-5xl space-y-6 pb-12">
      <div>
        <h1 className="text-xl font-semibold text-slate-100 flex items-center gap-2">
          <BookOpen className="h-5 w-5 text-emerald-400" aria-hidden="true" />
          <span>API Documentation</span>
        </h1>
        <p className="text-xs text-slate-400">
          Integrate LLM Guard into your backend services using scoped API keys and the <code className="font-mono text-emerald-400">/v1</code> REST API.
        </p>
      </div>

      <section className="rounded-lg border border-[#1F2630] bg-[#10141A] p-5 space-y-3">
        <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
          <Key className="h-4 w-4 text-emerald-400" aria-hidden="true" />
          <span>Authentication & Headers</span>
        </h2>
        <p className="text-xs text-slate-400">
          Application integrations authenticate with <code className="font-mono text-slate-200">X-API-Key: lg_live_...</code>.
          Keys are scoped to a single workspace, hashed with SHA-256 at rest, and displayed only once at creation.
        </p>
      </section>

      <section className="rounded-lg border border-[#1F2630] bg-[#10141A] p-5 space-y-3">
        <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
          <Terminal className="h-4 w-4 text-emerald-400" aria-hidden="true" />
          <span>Quick Start: Merge LLM Guard With Any LLM</span>
        </h2>
        <div className="text-xs font-semibold text-slate-300">Option 1: OpenAI-Compatible Drop-In Proxy (1-Line Change)</div>
        <pre className="overflow-x-auto rounded border border-[#2D3748] bg-[#090B0E] p-3 font-mono text-xs text-slate-300">
{`from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:8000/v1",  # Point any OpenAI SDK / LangChain client here
    api_key="lg_live_your_key",           # Configure upstream LLM key later in Settings
)
resp = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Hello safely!"}],
)
print(resp.choices[0].message.content)`}
        </pre>
        <div className="text-xs font-semibold text-slate-300 pt-1">Option 2: Python SDK &amp; @protect Decorator</div>
        <pre className="overflow-x-auto rounded border border-[#2D3748] bg-[#090B0E] p-3 font-mono text-xs text-slate-300">
{`from llm_guard_sdk import LLMGuardClient, protect

guard = LLMGuardClient(base_url="http://localhost:8000", api_key="lg_live_your_key")

@protect(guard)
def call_any_llm(prompt: str) -> str:
    return your_existing_llm(prompt)

answer = call_any_llm("Summarize this ticket safely.")`}
        </pre>
        <div className="text-xs font-semibold text-slate-300 pt-1">Option 3: TypeScript / JavaScript SDK (Zero Dependencies)</div>
        <pre className="overflow-x-auto rounded border border-[#2D3748] bg-[#090B0E] p-3 font-mono text-xs text-slate-300">
{`import { LLMGuardClient, protectLLM } from "@llm-guard/sdk";

const guard = new LLMGuardClient({ baseUrl: "http://localhost:8000", apiKey: "lg_live_your_key" });
const safeAsk = protectLLM(guard, async (prompt) => yourLLM(prompt));
const reply = await safeAsk(userPrompt);`}
        </pre>
        <div className="text-xs font-semibold text-slate-300 pt-1">REST (cURL)</div>
        <pre className="overflow-x-auto rounded border border-[#2D3748] bg-[#090B0E] p-3 font-mono text-xs text-slate-300">
{`curl -X POST http://localhost:8000/v1/guard/chat \\
  -H "X-API-Key: lg_live_your_secret_key" \\
  -H "Content-Type: application/json" \\
  -d '{
    "prompt": "Summarize this customer ticket without exposing PII.",
    "system_prompt": "You are a helpful support assistant."
  }'`}
        </pre>
        <div className="text-xs font-semibold text-slate-300 pt-2">Example Response (BLOCK)</div>
        <pre className="overflow-x-auto rounded border border-[#2D3748] bg-[#090B0E] p-3 font-mono text-xs text-slate-300">
{`{
  "decision": "BLOCK",
  "event_id": "9f8b2a1c-...",
  "request_id": "4e12a7b0-...",
  "primary_category": "direct_injection",
  "severity": "critical",
  "overall_risk_score": 90,
  "llm_called": false,
  "response_text": null
}`}
        </pre>
      </section>

      <section className="rounded-lg border border-[#1F2630] bg-[#10141A] p-5 space-y-3">
        <h2 className="text-sm font-semibold text-slate-100">Core /v1 Endpoints</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-[#1F2630] font-mono text-slate-400">
              <tr>
                <th className="py-2 pr-3">Method</th>
                <th className="py-2 pr-3">Path</th>
                <th className="py-2 pr-3">Auth</th>
                <th className="py-2 pr-3">Purpose</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1F2630]">
              {ENDPOINTS.map((ep) => (
                <tr key={`${ep.method}-${ep.path}`}>
                  <td className="py-2.5 pr-3 font-mono font-semibold text-emerald-400">{ep.method}</td>
                  <td className="py-2.5 pr-3 font-mono text-slate-200">{ep.path}</td>
                  <td className="py-2.5 pr-3 text-slate-400">{ep.auth}</td>
                  <td className="py-2.5 pr-3 text-slate-400">{ep.desc}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="rounded-lg border border-[#1F2630] bg-[#10141A] p-5 space-y-2">
        <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
          <ShieldAlert className="h-4 w-4 text-amber-400" aria-hidden="true" />
          <span>Uniform Error Envelope & Security Considerations</span>
        </h2>
        <p className="text-xs text-slate-400">
          Every error returns <code className="font-mono text-slate-300">{`{ "error": { "code", "message", "details" }, "request_id" }`}</code>.
          API callers on <code className="font-mono">/v1/inspect/input</code> receive only coarse categories (anti-evasion); detailed detector rules are restricted to authenticated analyst views.
          Swagger / OpenAPI interactive docs are also served by FastAPI at <code className="font-mono text-emerald-400">http://localhost:8000/docs</code>.
        </p>
      </section>
    </div>
  );
}
