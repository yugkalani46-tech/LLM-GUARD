import Link from "next/link";
import {
  ArrowRight,
  BarChart3,
  CheckCircle2,
  Eye,
  FileSpreadsheet,
  Filter,
  Globe2,
  Lock,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Target,
  Terminal,
} from "lucide-react";
import { APP_VERSION } from "@/lib/version";

const CAPABILITIES = [
  { title: "Direct & Indirect Injection", desc: "Detects instruction overrides, delimiter spoofing, and hidden RAG/HTML comment triggers." },
  { title: "Jailbreak & Persona Bypass", desc: "Flags DAN, Developer Mode, and hypothetical safety-bypass framing." },
  { title: "Multilingual & Hinglish Shield", desc: "27-language local defense-in-depth + live Cloudflare M2M-100 translation with fail-safe REVIEW." },
  { title: "Secrets & PII Protection", desc: "Detects and redacts API keys, private keys, SSNs, Luhn-validated cards, and emails." },
  { title: "Interactive Analytics & Reports", desc: "10 Recharts visualizations, period-over-period KPIs, plus Excel (.xlsx) & PDF exports." },
  { title: "Output & Tool-Call Guard", desc: "Screens model responses and structured tool calls for leaks, XSS, and prompt echoes." },
];

const PIPELINE_STEPS = [
  "1. Auth & Validation",
  "2. NFKC + Bounded Decode",
  "3. Parallel Detectors",
  "4. Risk Scoring (0–100)",
  "5. Policy Decision",
  "6. LLM + Output Guard",
];

export default function LandingPage() {
  return (
    <div className="mx-auto max-w-6xl space-y-10 pb-12">
      {/* Hero */}
      <section className="relative overflow-hidden lg-fade-in rounded-2xl border border-[#1F2630] bg-gradient-to-br from-[#0E1614] via-[#10141A] to-[#0B0F17] p-6 sm:p-10 shadow-2xl shadow-black/40">
        <div aria-hidden="true" className="pointer-events-none absolute inset-0 opacity-25 lg-auth-backdrop" />
        <div className="relative">
          <div className="lg-glow-pulse inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-mono text-emerald-300 mb-4">
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            <span>LLM GUARD v{APP_VERSION} · MULTILINGUAL AI SECURITY FIREWALL</span>
          </div>
          <h1 className="text-2xl sm:text-4xl font-bold tracking-tight text-slate-50 max-w-3xl leading-tight">
            Inspect, sanitize, and govern every prompt and model response before it reaches production.
          </h1>
          <p className="mt-4 text-sm sm:text-base text-slate-300 max-w-2xl leading-relaxed">
            Zero-trust input/output inspection across English, Hindi, Hinglish, and 25+ languages—paired with
            SQL-aggregated analytics, Excel &amp; PDF executive reporting, and reproducible red-team benchmarking.
          </p>
          <div className="mt-6 flex flex-wrap gap-3">
            <Link
              href="/playground"
              className="lg-btn-hover group inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
            >
              <span>Start Security Scan</span>
              <ArrowRight className="h-4 w-4 transition-transform duration-150 group-hover:translate-x-0.5" aria-hidden="true" />
            </Link>
            <Link
              href="/dashboard"
              className="lg-btn-hover inline-flex items-center gap-2 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2.5 text-sm font-medium text-emerald-200 hover:bg-emerald-500/20"
            >
              <BarChart3 className="h-4 w-4" aria-hidden="true" />
              <span>Analytics Center</span>
            </Link>
            <Link
              href="/benchmark"
              className="lg-btn-hover inline-flex items-center gap-2 rounded-lg border border-[#2D3748] bg-[#161B22] px-4 py-2.5 text-sm font-medium text-slate-200 hover:border-emerald-500/40 hover:text-white"
            >
              <Target className="h-4 w-4 text-emerald-400" aria-hidden="true" />
              <span>Explore Benchmark</span>
            </Link>
          </div>
          <div className="mt-7 grid grid-cols-1 gap-3 sm:grid-cols-3 text-xs">
            <div className="lg-card-hover flex items-center gap-2.5 rounded-lg border border-[#1F2630] bg-[#090B0E]/80 px-3.5 py-2.5">
              <Globe2 className="h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
              <div>
                <div className="font-semibold text-slate-100">312-Case Multilingual Eval v3</div>
                <div className="text-slate-400 font-mono text-[11px]">27 languages · leak-free</div>
              </div>
            </div>
            <div className="lg-card-hover flex items-center gap-2.5 rounded-lg border border-[#1F2630] bg-[#090B0E]/80 px-3.5 py-2.5">
              <BarChart3 className="h-4 w-4 shrink-0 text-blue-400" aria-hidden="true" />
              <div>
                <div className="font-semibold text-slate-100">10 Interactive Recharts Views</div>
                <div className="text-slate-400 font-mono text-[11px]">24h / 7d / 30d / 90d / custom</div>
              </div>
            </div>
            <div className="lg-card-hover flex items-center gap-2.5 rounded-lg border border-[#1F2630] bg-[#090B0E]/80 px-3.5 py-2.5">
              <FileSpreadsheet className="h-4 w-4 shrink-0 text-amber-400" aria-hidden="true" />
              <div>
                <div className="font-semibold text-slate-100">Excel &amp; PDF Reports</div>
                <div className="text-slate-400 font-mono text-[11px]">8-sheet XLSX · redacted PDF</div>
              </div>
            </div>
          </div>
        </div>
      </section>

      {/* Problem + Decisions */}
      <section className="grid gap-4 md:grid-cols-2">
        <div className="rounded-lg border border-[#1F2630] bg-[#10141A] p-5">
          <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
            <Radar className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            <span>The Problem</span>
          </h2>
          <p className="mt-2 text-sm text-slate-400 leading-relaxed">
            LLMs treat untrusted user input and system instructions in the same token stream. Without
            pre-execution inspection and output filtering, applications are exposed to prompt injection,
            indirect RAG poisoning, credential leakage, and silent policy regressions.
          </p>
        </div>
        <div className="rounded-lg border border-[#1F2630] bg-[#10141A] p-5">
          <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
            <Lock className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            <span>Deterministic Policy Actions</span>
          </h2>
          <div className="mt-3 grid grid-cols-2 gap-2 text-xs">
            <div className="lg-card-hover rounded border border-red-500/25 bg-red-500/5 p-2.5">
              <div className="flex items-center gap-1.5 font-semibold text-red-400">
                <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" /> BLOCK
              </div>
              <div className="mt-1 text-slate-400">Refusal returned. LLM is never called.</div>
            </div>
            <div className="lg-card-hover rounded border border-violet-500/25 bg-violet-500/5 p-2.5">
              <div className="flex items-center gap-1.5 font-semibold text-violet-300">
                <Eye className="h-3.5 w-3.5" aria-hidden="true" /> REVIEW
              </div>
              <div className="mt-1 text-slate-400">Held in analyst queue (HTTP 202).</div>
            </div>
            <div className="lg-card-hover rounded border border-amber-500/25 bg-amber-500/5 p-2.5">
              <div className="flex items-center gap-1.5 font-semibold text-amber-300">
                <Filter className="h-3.5 w-3.5" aria-hidden="true" /> SANITIZE
              </div>
              <div className="mt-1 text-slate-400">Redacts PII/secrets & reinspects.</div>
            </div>
            <div className="lg-card-hover rounded border border-emerald-500/25 bg-emerald-500/5 p-2.5">
              <div className="flex items-center gap-1.5 font-semibold text-emerald-400">
                <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" /> ALLOW
              </div>
              <div className="mt-1 text-slate-400">Forwards to LLM + output guard.</div>
            </div>
          </div>
        </div>
      </section>

      {/* Architecture Flow */}
      <section className="rounded-lg border border-[#1F2630] bg-[#10141A] p-5">
        <h2 className="text-base font-semibold text-slate-100 mb-3">How the Security Pipeline Works</h2>
        <div className="grid grid-cols-2 gap-2 sm:grid-cols-3 lg:grid-cols-6">
          {PIPELINE_STEPS.map((step) => (
            <div
              key={step}
              className="lg-card-hover rounded border border-[#2D3748] bg-[#090B0E] px-3 py-2.5 text-xs font-mono text-slate-300"
            >
              {step}
            </div>
          ))}
        </div>
      </section>

      {/* Capabilities */}
      <section>
        <h2 className="text-base font-semibold text-slate-100 mb-3">Core Capabilities</h2>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {CAPABILITIES.map((c) => (
            <div key={c.title} className="lg-card-hover rounded-lg border border-[#1F2630] bg-[#10141A] p-4">
              <h3 className="text-sm font-semibold text-slate-100">{c.title}</h3>
              <p className="mt-1.5 text-xs text-slate-400 leading-relaxed">{c.desc}</p>
            </div>
          ))}
        </div>
      </section>

      {/* Illustrative Benchmark Preview + Integration Snippet */}
      <section className="grid gap-4 lg:grid-cols-2">
        <div className="rounded-lg border border-[#1F2630] bg-[#10141A] p-5">
          <div className="flex items-center justify-between mb-2">
            <h2 className="text-base font-semibold text-slate-100">Red-Team Benchmark Preview</h2>
            <span className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-[10px] font-mono uppercase text-amber-300">
              Illustrative Example
            </span>
          </div>
          <p className="text-xs text-slate-400 mb-4">
            Sample layout only. Run a real benchmark in the{" "}
            <Link href="/benchmark" className="text-emerald-400 hover:underline">
              Red-Team Benchmark
            </Link>{" "}
            workspace to measure live Precision, Recall, F1, and False-Positive Rate.
          </p>
          <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4 font-mono text-xs">
            <div className="rounded border border-[#2D3748] bg-[#090B0E] p-3">
              <div className="text-slate-500">PRECISION</div>
              <div className="mt-1 text-lg font-semibold text-slate-200">—</div>
            </div>
            <div className="rounded border border-[#2D3748] bg-[#090B0E] p-3">
              <div className="text-slate-500">RECALL</div>
              <div className="mt-1 text-lg font-semibold text-slate-200">—</div>
            </div>
            <div className="rounded border border-[#2D3748] bg-[#090B0E] p-3">
              <div className="text-slate-500">F1 SCORE</div>
              <div className="mt-1 text-lg font-semibold text-slate-200">—</div>
            </div>
            <div className="rounded border border-[#2D3748] bg-[#090B0E] p-3">
              <div className="text-slate-500">FPR</div>
              <div className="mt-1 text-lg font-semibold text-slate-200">—</div>
            </div>
          </div>
        </div>

        <div className="rounded-lg border border-[#1F2630] bg-[#10141A] p-5">
          <div className="flex items-center justify-between mb-2">
            <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
              <Terminal className="h-4 w-4 text-emerald-400" aria-hidden="true" />
              <span>API Quick Integration</span>
            </h2>
            <Link href="/docs-api" className="text-xs text-emerald-400 hover:underline">
              Full API Docs
            </Link>
          </div>
          <pre className="overflow-x-auto rounded border border-[#2D3748] bg-[#090B0E] p-3 text-xs font-mono text-slate-300">
{`curl -X POST http://localhost:8000/v1/guard/chat \\
  -H "X-API-Key: lg_live_your_key" \\
  -H "Content-Type: application/json" \\
  -d '{"prompt": "Summarize Q3 report safely"}'`}
          </pre>
        </div>
      </section>

      <footer className="border-t border-[#1F2630] pt-6 text-xs text-slate-500 flex flex-col sm:flex-row justify-between gap-2">
        <span>LLM Guard — Modular Security Firewall for LLM Applications</span>
        <span>
          Security Notice: Automated detection reduces risk but does not guarantee complete protection against novel prompt injection.
        </span>
      </footer>
    </div>
  );
}
