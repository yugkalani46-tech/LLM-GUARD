"use client";

import React, { useMemo, useState } from "react";
import { Check, Copy, Search } from "lucide-react";
import { APP_VERSION } from "@/lib/version";
import { PageHeader } from "@/components/ui/PageHeader";
import { Card } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";

const ENDPOINTS = [
  { method: "POST", path: "/v1/inspect/input", group: "Inspection", auth: "API Key / JWT", desc: "Inspect untrusted prompt input. Returns decision, coarse category, and request_id." },
  { method: "POST", path: "/v1/inspect/output", group: "Inspection", auth: "API Key / JWT", desc: "Inspect LLM output for PII, secrets, XSS, or prompt leakage." },
  { method: "POST", path: "/v1/guard/chat", group: "Inspection", auth: "API Key / JWT", desc: "Full guarded chat lifecycle: input inspect → sanitize/reinspect → LLM → output inspect." },
  { method: "POST", path: "/v1/chat/completions", group: "Inspection", auth: "API Key / JWT", desc: "OpenAI-compatible drop-in proxy: swap base_url in OpenAI SDK, LangChain, or LlamaIndex." },
  { method: "POST", path: "/v1/playground/analyze", group: "Inspection", auth: "JWT", desc: "Detailed inspection returning per-category scores, ML probability, findings, and sanitized diff." },
  { method: "GET", path: "/v1/engine/status", group: "System", auth: "Public", desc: `Product version (${APP_VERSION}), ruleset version (2.0.0), active layers, and ML metadata.` },
  { method: "GET", path: "/v1/analytics/summary", group: "Analytics", auth: "JWT (Read)", desc: "SQL-aggregated KPIs and previous-period deltas for 24h, 7d, 30d, 90d, or custom ranges." },
  { method: "GET", path: "/v1/analytics/export/xlsx", group: "Analytics", auth: "JWT (Read)", desc: "Download redacted 8-sheet Excel workbook with CWE-1236 formula neutralization." },
  { method: "GET", path: "/v1/analytics/export/pdf", group: "Analytics", auth: "JWT (Read)", desc: "Download redacted vector PDF 1.4 executive report." },
  { method: "GET", path: "/v1/events", group: "Events", auth: "JWT", desc: "Cursor-paginated security event logs with search, sort, and filters." },
  { method: "POST", path: "/v1/events/{id}/report", group: "Events", auth: "JWT", desc: "Report a wrong verdict and queue the event for human review." },
  { method: "POST", path: "/v1/reviews/{id}/resolve", group: "Events", auth: "JWT (Analyst/Admin)", desc: "Resolve a pending review item atomically (locked against double-resolve races)." },
  { method: "GET", path: "/v1/policies", group: "Governance", auth: "JWT", desc: "List workspace policies and active versions." },
  { method: "POST", path: "/v1/benchmarks/runs", group: "Governance", auth: "JWT (Analyst/Admin)", desc: "Trigger dry-run red-team benchmark (202 Accepted, supports Idempotency-Key)." },
  { method: "GET", path: "/v1/api-keys", group: "Governance", auth: "JWT (Admin/Dev)", desc: "List workspace API keys (prefixes only; secrets never returned)." },
];

const SNIPPETS = [
  {
    id: "openai-proxy",
    title: "OpenAI-Compatible Proxy",
    code: `from openai import OpenAI

client = OpenAI(
    base_url="http://localhost:8000/v1",
    api_key="lg_live_your_key",
)
resp = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Hello safely!"}],
)`,
  },
  {
    id: "python-sdk",
    title: "Python SDK",
    code: `from llm_guard_sdk import LLMGuardClient, protect

guard = LLMGuardClient(base_url="http://localhost:8000", api_key="lg_live_your_key")

@protect(guard)
def call_any_llm(prompt: str) -> str:
    return your_existing_llm(prompt)`,
  },
  {
    id: "ts-sdk",
    title: "TypeScript SDK",
    code: `import { LLMGuardClient, protectLLM } from "@llm-guard/sdk";

const guard = new LLMGuardClient({ baseUrl: "http://localhost:8000", apiKey: "lg_live_your_key" });
const safeAsk = protectLLM(guard, async (prompt) => yourLLM(prompt));`,
  },
  {
    id: "curl",
    title: "REST (cURL)",
    code: `curl -X POST http://localhost:8000/v1/guard/chat \\
  -H "X-API-Key: lg_live_your_secret_key" \\
  -H "Content-Type: application/json" \\
  -d '{"prompt": "Summarize this ticket without exposing PII."}'`,
  },
];

function CopySnippet({ code }: { code: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div className="relative">
      <button
        type="button"
        onClick={async () => {
          try {
            await navigator.clipboard.writeText(code);
            setCopied(true);
            window.setTimeout(() => setCopied(false), 1600);
          } catch {
            // ignore
          }
        }}
        className="absolute right-3 top-3 inline-flex h-7 items-center gap-1 rounded-lg border border-white/15 bg-white/10 px-2 font-mono text-[11px] text-slate-200 hover:border-[#5B8CFF]/60 cursor-pointer"
      >
        {copied ? <Check className="h-3 w-3 lg-verdict-allow" /> : <Copy className="h-3 w-3" />}
        <span>{copied ? "Copied" : "Copy"}</span>
      </button>
      <pre className="lg-code-block overflow-x-auto rounded-xl border p-4 pr-24 text-xs leading-relaxed">
        <code>{code}</code>
      </pre>
    </div>
  );
}

export default function ApiDocsPage() {
  const [search, setSearch] = useState("");
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    if (!q) return ENDPOINTS;
    return ENDPOINTS.filter(
      (e) =>
        e.path.toLowerCase().includes(q) ||
        e.desc.toLowerCase().includes(q) ||
        e.group.toLowerCase().includes(q) ||
        e.method.toLowerCase().includes(q)
    );
  }, [search]);

  return (
    <div className="space-y-8 pb-12">
      <PageHeader
        eyebrow={`REST Reference · v${APP_VERSION}`}
        title="API Documentation"
        description="Integrate LLM Guard with scoped workspace API keys via the /v1 REST interface, OpenAI proxy, or Python and TypeScript SDKs."
      />

      <div className="grid gap-8 lg:grid-cols-12">
        {/* Sticky Table of Contents */}
        <aside className="hidden lg:col-span-3 lg:block">
          <nav aria-label="Documentation sections" className="sticky top-24 space-y-2 text-sm">
            <div className="pb-1 font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-[var(--lg-text-subtle)]">
              On this page
            </div>
            {[
              { href: "#auth", label: "Authentication" },
              { href: "#quickstart", label: "Quick Start" },
              { href: "#endpoints", label: "Endpoints" },
            ].map((item) => (
              <a
                key={item.href}
                href={item.href}
                className="block rounded-lg px-2.5 py-1.5 text-[var(--lg-text-muted)] hover:bg-[var(--lg-raised)] hover:text-[var(--lg-text)]"
              >
                {item.label}
              </a>
            ))}
          </nav>
        </aside>

        {/* Main Docs Content */}
        <div className="min-w-0 space-y-10 lg:col-span-9">
          <section id="auth" className="scroll-mt-24 space-y-3">
            <h2 className="text-xl font-bold text-[var(--lg-text)]">Authentication</h2>
            <Card depth="raised">
              <p className="gate-measure text-sm text-[var(--lg-text-muted)]">
                Pass a workspace-scoped API key via{" "}
                <code className="rounded bg-[var(--lg-raised)] px-1.5 py-0.5 font-mono text-xs text-[var(--lg-brand-text)]">
                  X-API-Key: lg_live_...
                </code>
                . Keys are hashed with SHA-256 at rest and displayed once upon creation. Console requests use HttpOnly cookies with double-submit CSRF headers on mutations.
              </p>
            </Card>
          </section>

          <section id="quickstart" className="scroll-mt-24 space-y-5">
            <h2 className="text-xl font-bold text-[var(--lg-text)]">Quick Start</h2>
            {SNIPPETS.map((s) => (
              <div key={s.id} className="space-y-2">
                <h3 className="text-sm font-semibold text-[var(--lg-text-secondary)]">{s.title}</h3>
                <CopySnippet code={s.code} />
              </div>
            ))}
          </section>

          <section id="endpoints" className="scroll-mt-24 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <h2 className="text-xl font-bold text-[var(--lg-text)]">Endpoints</h2>
              <div className="relative w-full sm:w-64">
                <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--lg-text-subtle)]" aria-hidden="true" />
                <Input
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter endpoints…"
                  className="pl-9"
                  aria-label="Filter API endpoints"
                />
              </div>
            </div>

            <div className="gate-raised divide-y divide-[var(--lg-border)] overflow-hidden rounded-2xl border">
              {filtered.length === 0 ? (
                <p className="p-6 text-center text-sm text-[var(--lg-text-muted)]">
                  No endpoints match “{search}”.
                </p>
              ) : (
                filtered.map((ep) => (
                  <div key={`${ep.method}-${ep.path}`} className="lg-row-hover flex flex-col gap-2 px-5 py-4 sm:flex-row sm:items-start sm:justify-between">
                    <div className="min-w-0 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          className={`rounded-md border px-2 py-0.5 font-mono text-[10px] font-bold ${
                            ep.method === "GET" ? "lg-accent-pill" : "lg-dec-sanitize"
                          }`}
                        >
                          {ep.method}
                        </span>
                        <code className="break-all font-mono text-xs font-semibold text-[var(--lg-text)]">
                          {ep.path}
                        </code>
                      </div>
                      <p className="text-xs text-[var(--lg-text-muted)]">{ep.desc}</p>
                    </div>
                    <span className="shrink-0 font-mono text-[10px] text-[var(--lg-text-subtle)]">
                      {ep.auth}
                    </span>
                  </div>
                ))
              )}
            </div>
          </section>
        </div>
      </div>
    </div>
  );
}
