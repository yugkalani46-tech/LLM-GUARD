import Link from "next/link";
import {
  ArrowRight,
  BookOpen,
  FileSpreadsheet,
  Globe2,
  KeyRound,
  Lock,
  Radar,
  ShieldCheck,
  Target,
} from "lucide-react";
import { LandingHeroClient } from "@/components/LandingHeroClient";
import { InteractiveCard } from "@/components/ui/Card";
import { SdkCodeTabs } from "@/components/SdkCodeTabs";
import { APP_VERSION } from "@/lib/version";

const SEQUENCE = [
  {
    num: "01",
    title: "Authenticate & Rate Limit",
    detail: "Verify scoped API key or HttpOnly session cookie, enforce CSRF on mutations, and count per-client requests through trusted proxy resolution.",
  },
  {
    num: "02",
    title: "Normalize & Decode",
    detail: "Apply Unicode NFKC normalization, strip hidden control characters, and safely unwrap bounded Base64, Hex, URL, and ROT13 obfuscation.",
  },
  {
    num: "03",
    title: "Detect Language & Inspect Parallel Copy",
    detail: "Identify script and language locally, then inspect an untrusted English translation copy alongside the untouched original prompt.",
  },
  {
    num: "04",
    title: "Score Rules, Intent & Policy",
    detail: "Evaluate deterministic threat rules, semantic intent heuristics, and workspace policy thresholds with strict BLOCK > REVIEW > SANITIZE > ALLOW precedence.",
  },
  {
    num: "05",
    title: "Guard Output & Tool Arguments",
    detail: "Re-run inspection on model replies and structured tool-call arguments before delivering JSON or streaming responses downstream.",
  },
  {
    num: "06",
    title: "Audit Without Leaking Secrets",
    detail: "Persist correlated verdicts with redacted excerpts, route uncertain decisions to the review queue, and export formatted Excel or vector PDF reports.",
  },
];

export default function LandingPage() {
  return (
    <div className="space-y-24 pb-16 sm:space-y-28 lg:space-y-32">
      {/* 1. Split Hero with Hero-Only Horizon Grid & Interactive CSS 3D Gate */}
      <LandingHeroClient />

      {/* 2. Real Numbered Sequence (Editorial hairlines, NOT repetitive boxed cards) */}
      <section className="space-y-10" aria-labelledby="pipeline-heading">
        <div className="grid gap-6 lg:grid-cols-12 lg:items-end">
          <div className="lg:col-span-7">
            <p className="font-mono text-xs uppercase tracking-[0.16em] text-[var(--lg-brand-text)]">
              Inspection Sequence
            </p>
            <h2
              id="pipeline-heading"
              className="mt-2 text-[28px] font-bold leading-tight text-[var(--lg-text)] sm:text-[40px]"
            >
              Six ordered checkpoints, one clear verdict.
            </h2>
          </div>
          <p className="gate-measure text-sm text-[var(--lg-text-muted)] lg:col-span-5">
            Every request travels sequentially through deterministic checks before reaching an upstream provider. Original user input is never silently altered when evaluating a parallel translation copy.
          </p>
        </div>

        <ol className="divide-y divide-[var(--lg-border)] border-y border-[var(--lg-border)]">
          {SEQUENCE.map((step) => (
            <li
              key={step.num}
              className="grid gap-3 py-6 sm:grid-cols-12 sm:items-baseline sm:gap-6"
            >
              <span className="font-mono text-sm font-semibold text-[var(--lg-brand-text)] sm:col-span-1">
                {step.num}
              </span>
              <h3 className="text-lg font-semibold text-[var(--lg-text)] sm:col-span-4">
                {step.title}
              </h3>
              <p className="gate-measure text-sm text-[var(--lg-text-muted)] sm:col-span-7">
                {step.detail}
              </p>
            </li>
          ))}
        </ol>
      </section>

      {/* 3. Asymmetric Feature Grid (12-col: 7+5, then 4+4+4) */}
      <section className="space-y-10" aria-labelledby="capabilities-heading">
        <div className="flex flex-wrap items-end justify-between gap-4">
          <div className="space-y-2">
            <p className="font-mono text-xs uppercase tracking-[0.16em] text-[var(--lg-brand-text)]">
              Capabilities
            </p>
            <h2
              id="capabilities-heading"
              className="text-[28px] font-bold leading-tight text-[var(--lg-text)] sm:text-[40px]"
            >
              Engineered for teams shipping real LLM apps.
            </h2>
          </div>
          <Link
            href="/threats"
            className="inline-flex items-center gap-1.5 text-sm font-semibold text-[var(--lg-brand-text)] hover:underline"
          >
            <span>Browse threat matrix</span>
            <ArrowRight className="h-4 w-4" aria-hidden="true" />
          </Link>
        </div>

        <div className="grid gap-5 md:grid-cols-12">
          <InteractiveCard wrapperClassName="md:col-span-7" className="flex h-full flex-col justify-between gap-6">
            <div>
              <Globe2 className="h-6 w-6 text-[var(--lg-brand-text)]" aria-hidden="true" />
              <h3 className="mt-4 text-xl font-bold text-[var(--lg-text)]">
                Multilingual &amp; code-switched defense
              </h3>
              <p className="gate-measure mt-2 text-sm text-[var(--lg-text-muted)]">
                Runs local Unicode and script rules across English, Hindi, Hinglish, and additional languages alongside pluggable self-hosted or Cloudflare Workers AI translation. When a configured translator fails or times out, policy fails safely to <span className="font-mono text-[var(--lg-review-fg)]">REVIEW</span> or <span className="font-mono text-[var(--lg-block-fg)]">BLOCK</span>.
              </p>
            </div>
            <div className="flex flex-wrap gap-2 font-mono text-[11px] text-[var(--lg-text-secondary)]">
              {["EN", "HI", "HI-LATN", "BN", "TA", "TE", "UR", "AR", "ZH", "ES", "FR", "DE"].map((code) => (
                <span
                  key={code}
                  className="rounded-md border border-[var(--lg-border)] bg-[var(--lg-raised)] px-2 py-0.5"
                >
                  {code}
                </span>
              ))}
            </div>
          </InteractiveCard>

          <InteractiveCard wrapperClassName="md:col-span-5" className="flex h-full flex-col justify-between gap-6">
            <div>
              <Lock className="h-6 w-6 text-[var(--lg-brand-text)]" aria-hidden="true" />
              <h3 className="mt-4 text-xl font-bold text-[var(--lg-text)]">
                Hardened auth &amp; workspace isolation
              </h3>
              <p className="mt-2 text-sm text-[var(--lg-text-muted)]">
                Argon2id password hashing, 6-digit Brevo email OTP verification, HttpOnly cookies, single-flight refresh rotation, CSRF protection, strict CSP, and PostgreSQL row scoping.
              </p>
            </div>
            <div className="border-t border-[var(--lg-border)] pt-4 font-mono text-xs text-[var(--lg-text-subtle)]">
              PostgreSQL · Redis Lua rate limits · SSRF DNS pinning
            </div>
          </InteractiveCard>

          <InteractiveCard wrapperClassName="md:col-span-4" className="h-full">
            <Radar className="h-5 w-5 text-[var(--lg-brand-text)]" aria-hidden="true" />
            <h3 className="mt-4 text-lg font-semibold text-[var(--lg-text)]">Output &amp; tool-call guard</h3>
            <p className="mt-2 text-sm text-[var(--lg-text-muted)]">
              Inspects model text and structured tool-call arguments for secret leaks, XSS, and prompt echoes before release.
            </p>
          </InteractiveCard>

          <InteractiveCard wrapperClassName="md:col-span-4" className="h-full">
            <Target className="h-5 w-5 text-[var(--lg-brand-text)]" aria-hidden="true" />
            <h3 className="mt-4 text-lg font-semibold text-[var(--lg-text)]">Red-team benchmark worker</h3>
            <p className="mt-2 text-sm text-[var(--lg-text-muted)]">
              Execute versioned evaluation datasets against your active policy with confusion matrices and run-to-run comparisons.
            </p>
          </InteractiveCard>

          <InteractiveCard wrapperClassName="md:col-span-4" className="h-full">
            <FileSpreadsheet className="h-5 w-5 text-[var(--lg-brand-text)]" aria-hidden="true" />
            <h3 className="mt-4 text-lg font-semibold text-[var(--lg-text)]">Redacted executive exports</h3>
            <p className="mt-2 text-sm text-[var(--lg-text-muted)]">
              Generate formatted multi-sheet Excel workbooks with formula-injection protection and pure-Python vector PDF reports.
            </p>
          </InteractiveCard>
        </div>
      </section>

      {/* 4. Drop-in SDK Integration */}
      <section className="grid gap-10 lg:grid-cols-12 lg:items-center" aria-labelledby="sdk-heading">
        <div className="space-y-4 lg:col-span-5">
          <p className="font-mono text-xs uppercase tracking-[0.16em] text-[var(--lg-brand-text)]">
            Integration
          </p>
          <h2 id="sdk-heading" className="text-[28px] font-bold leading-tight text-[var(--lg-text)] sm:text-[36px]">
            Drop into any stack in one call.
          </h2>
          <p className="gate-measure text-sm text-[var(--lg-text-muted)]">
            Point an OpenAI-compatible client directly at the proxy endpoint, wrap Python/TypeScript calls with our SDKs, or integrate via standard JSON REST requests.
          </p>
          <div className="flex flex-wrap gap-3 pt-2">
            <Link
              href="/docs-api"
              className="lg-btn-secondary inline-flex h-10 items-center gap-2 rounded-lg border px-4 text-sm font-medium"
            >
              <BookOpen className="h-4 w-4" aria-hidden="true" />
              <span>Read API Docs</span>
            </Link>
            <Link
              href="/settings"
              className="inline-flex h-10 items-center gap-1.5 px-2 text-sm font-semibold text-[var(--lg-brand-text)] hover:underline"
            >
              <KeyRound className="h-4 w-4" aria-hidden="true" />
              <span>Manage API keys</span>
            </Link>
          </div>
        </div>
        <div className="min-w-0 lg:col-span-7">
          <SdkCodeTabs />
        </div>
      </section>

      {/* 5. Final CTA */}
      <section className="gate-raised rounded-3xl border px-6 py-12 text-center sm:px-10 sm:py-16">
        <ShieldCheck className="mx-auto h-9 w-9 text-[var(--lg-brand-text)]" aria-hidden="true" />
        <h2 className="mx-auto mt-4 max-w-2xl text-[28px] font-bold leading-tight text-[var(--lg-text)] sm:text-[40px]">
          Put your prompts through the gate before production traffic does.
        </h2>
        <p className="mx-auto mt-3 max-w-xl text-sm text-[var(--lg-text-muted)] sm:text-base">
          Test attack vectors in the interactive playground, review real matched rules, or create a workspace to track policies and events.
        </p>
        <div className="mt-8 flex flex-wrap items-center justify-center gap-3">
          <Link
            href="/playground"
            className="lg-btn-primary inline-flex h-11 items-center gap-2 rounded-lg px-6 text-sm font-semibold"
          >
            <span>Open Playground</span>
            <ArrowRight className="h-4 w-4" aria-hidden="true" />
          </Link>
          <Link
            href="/login"
            className="lg-btn-secondary inline-flex h-11 items-center gap-2 rounded-lg border px-6 text-sm font-medium"
          >
            <span>Create Workspace</span>
          </Link>
        </div>
      </section>

      {/* 6. Minimal Editorial Footer */}
      <footer className="flex flex-col gap-6 border-t border-[var(--lg-border)] pt-8 text-sm text-[var(--lg-text-muted)] sm:flex-row sm:items-center sm:justify-between">
        <div className="flex items-center gap-3">
          <span className="font-mono text-xs font-semibold text-[var(--lg-text)]">
            LLM GUARD v{APP_VERSION}
          </span>
          <span className="text-[var(--lg-text-subtle)]">·</span>
          <span className="text-xs">Open-source LLM security firewall</span>
        </div>
        <nav aria-label="Footer navigation" className="flex flex-wrap gap-5 text-xs">
          <Link href="/docs-api" className="hover:text-[var(--lg-text)]">API Docs</Link>
          <Link href="/threats" className="hover:text-[var(--lg-text)]">Threat Matrix</Link>
          <Link href="/benchmark" className="hover:text-[var(--lg-text)]">Benchmarks</Link>
          <Link href="/events" className="hover:text-[var(--lg-text)]">Events</Link>
          <Link href="/settings" className="hover:text-[var(--lg-text)]">Settings</Link>
        </nav>
      </footer>
    </div>
  );
}
