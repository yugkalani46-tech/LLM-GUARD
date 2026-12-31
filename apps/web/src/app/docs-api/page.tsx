import React from "react";
import { BookOpen, Key, ShieldAlert, Terminal } from "lucide-react";
import { APP_VERSION } from "@/lib/version";

const ENDPOINTS = [
  { method: "POST", path: "/v1/inspect/input", auth: "API Key / JWT", desc: "Inspect untrusted prompt input. Returns coarse category, decision, and request_id (anti-evasion)." },
  { method: "POST", path: "/v1/inspect/output", auth: "API Key / JWT", desc: "Inspect LLM output for PII, secrets, XSS, or system prompt leakage." },
  { method: "POST", path: "/v1/guard/chat", auth: "API Key / JWT", desc: "Full guarded chat lifecycle: input inspect -> sanitize/reinspect -> LLM -> output inspect." },
  { method: "POST", path: "/v1/chat/completions", auth: "API Key / JWT", desc: "OpenAI-compatible drop-in proxy: change base_url in OpenAI SDK, LangChain, or LlamaIndex." },
  { method: "GET", path: "/v1/engine/status", auth: "Public", desc: `Product release version (${APP_VERSION}), engine ruleset version (2.0.0), active defense layers, and live ML classifier metrics.` },
  { method: "POST", path: "/v1/playground/analyze", auth: "JWT (Analyst/Dev)", desc: "Detailed inspection returning per-category scores, ML probability, findings, and sanitized diff." },
  { method: "GET", path: "/v1/analytics/summary", auth: "JWT (Read)", desc: "SQL-aggregated KPIs and previous-period deltas for 24h, 7d, 30d, 90d, or custom ranges." },
  { method: "GET", path: "/v1/analytics/export/xlsx", auth: "JWT (Read)", desc: "Download redacted 8-sheet Excel workbook with CWE-1236 formula neutralization." },
  { method: "GET", path: "/v1/analytics/export/pdf", auth: "JWT (Read)", desc: "Download redacted vector PDF 1.4 executive report with charts." },
  { method: "GET", path: "/v1/policies", auth: "JWT", desc: "List workspace policies and active versions." },
  { method: "GET", path: "/v1/events", auth: "JWT", desc: "Cursor-paginated security event logs with search and filters." },
  { method: "POST", path: "/v1/benchmarks/runs", auth: "JWT (Analyst/Admin)", desc: "Trigger dry-run red-team benchmark (202 Accepted, supports Idempotency-Key)." },
  { method: "GET", path: "/v1/api-keys", auth: "JWT (Admin/Dev)", desc: "List workspace API keys (prefixes only; secrets never returned)." },
];

export default function ApiDocsPage() {
  return (
    <div className="mx-auto max-w-5xl space-y-6 pb-12">
      <div className="lg-hero rounded-2xl border p-5 sm:p-6">
        <h1 className="lg-text-primary flex items-center gap-2 text-xl font-bold tracking-tight">
          <BookOpen className="h-5 w-5 text-emerald-500" aria-hidden="true" />
          <span>API Documentation</span>
        </h1>
        <p className="lg-text-muted mt-1 text-xs">
          Integrate LLM Guard v{APP_VERSION} into your backend services using scoped API keys and the{" "}
          <code className="font-mono text-emerald-500">/v1</code> REST API.
        </p>
      </div>

      <section className="lg-surface space-y-2.5 rounded-2xl border p-5">
        <h2 className="lg-text-primary flex items-center gap-2 text-sm font-bold">
          <Key className="h-4 w-4 text-emerald-500" aria-hidden="true" />
          <span>Authentication &amp; Headers</span>
        </h2>
        <p className="lg-text-muted text-xs leading-relaxed">
          Application integrations authenticate with <code className="lg-text-primary font-mono font-semibold">X-API-Key: lg_live_...</code>.
          Keys are scoped to a single workspace, hashed with SHA-256 at rest, and displayed only once at creation.
        </p>
      </section>

      <section className="lg-surface space-y-3 rounded-2xl border p-5">
        <h2 className="lg-text-primary flex items-center gap-2 text-sm font-bold">
          <Terminal className="h-4 w-4 text-emerald-500" aria-hidden="true" />
          <span>Quick Start: Merge LLM Guard With Any LLM</span>
        </h2>
        <div className="lg-text-secondary text-xs font-semibold">Option 1: OpenAI-Compatible Drop-In Proxy (1-Line Change)</div>
        <pre className="lg-code-block overflow-x-auto rounded-xl border p-3.5 font-mono text-xs leading-relaxed">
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
        <div className="lg-text-secondary pt-1 text-xs font-semibold">Option 2: Python SDK &amp; @protect Decorator</div>
        <pre className="lg-code-block overflow-x-auto rounded-xl border p-3.5 font-mono text-xs leading-relaxed">
{`from llm_guard_sdk import LLMGuardClient, protect

guard = LLMGuardClient(base_url="http://localhost:8000", api_key="lg_live_your_key")

@protect(guard)
def call_any_llm(prompt: str) -> str:
    return your_existing_llm(prompt)

answer = call_any_llm("Summarize this ticket safely.")`}
        </pre>
        <div className="lg-text-secondary pt-1 text-xs font-semibold">Option 3: TypeScript / JavaScript SDK (Zero Dependencies)</div>
        <pre className="lg-code-block overflow-x-auto rounded-xl border p-3.5 font-mono text-xs leading-relaxed">
{`import { LLMGuardClient, protectLLM } from "@llm-guard/sdk";

const guard = new LLMGuardClient({ baseUrl: "http://localhost:8000", apiKey: "lg_live_your_key" });
const safeAsk = protectLLM(guard, async (prompt) => yourLLM(prompt));
const reply = await safeAsk(userPrompt);`}
        </pre>
        <div className="lg-text-secondary pt-1 text-xs font-semibold">REST (cURL)</div>
        <pre className="lg-code-block overflow-x-auto rounded-xl border p-3.5 font-mono text-xs leading-relaxed">
{`curl -X POST http://localhost:8000/v1/guard/chat \\
  -H "X-API-Key: lg_live_your_secret_key" \\
  -H "Content-Type: application/json" \\
  -d '{
    "prompt": "Summarize this customer ticket without exposing PII.",
    "system_prompt": "You are a helpful support assistant."
  }'`}
        </pre>
        <div className="lg-text-secondary pt-1 text-xs font-semibold">Example Response (BLOCK)</div>
        <pre className="lg-code-block overflow-x-auto rounded-xl border p-3.5 font-mono text-xs leading-relaxed">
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

      <section className="lg-surface space-y-3 rounded-2xl border p-5">
        <h2 className="lg-text-primary text-sm font-bold">Core /v1 Endpoints</h2>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="lg-border lg-text-muted border-b font-mono">
              <tr>
                <th className="py-2 pr-3">Method</th>
                <th className="py-2 pr-3">Path</th>
                <th className="py-2 pr-3">Auth</th>
                <th className="py-2 pr-3">Purpose</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[var(--lg-border)]">
              {ENDPOINTS.map((ep) => (
                <tr key={`${ep.method}-${ep.path}`} className="transition-colors hover:bg-[var(--lg-elevated)]">
                  <td className="py-2.5 pr-3 font-mono font-semibold text-emerald-500">{ep.method}</td>
                  <td className="lg-text-primary py-2.5 pr-3 font-mono">{ep.path}</td>
                  <td className="lg-text-muted py-2.5 pr-3">{ep.auth}</td>
                  <td className="lg-text-muted py-2.5 pr-3">{ep.desc}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="lg-surface space-y-2 rounded-2xl border p-5">
        <h2 className="lg-text-primary flex items-center gap-2 text-sm font-bold">
          <ShieldAlert className="h-4 w-4 text-amber-500" aria-hidden="true" />
          <span>Uniform Error Envelope &amp; Security Considerations</span>
        </h2>
        <p className="lg-text-muted text-xs leading-relaxed">
          Every error returns <code className="lg-text-primary font-mono">{`{ "error": { "code", "message", "details" }, "request_id" }`}</code>.
          API callers on <code className="font-mono">/v1/inspect/input</code> receive only coarse categories (anti-evasion); detailed detector rules are restricted to authenticated analyst views.
          Swagger / OpenAPI interactive docs are also served by FastAPI at <code className="font-mono text-emerald-500">http://localhost:8000/docs</code>.
        </p>
      </section>
    </div>
  );
}
