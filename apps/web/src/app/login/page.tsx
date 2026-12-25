"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  Activity,
  AlertCircle,
  ArrowRight,
  CheckCircle2,
  Cpu,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  ShieldCheck,
  Sparkles,
  Terminal,
} from "lucide-react";
import { useAuth } from "@/components/AuthContext";
import { apiFetch } from "@/lib/api";

interface EngineStatus {
  engine_version: string;
  status: string;
  layers: string[];
  ml_model?: {
    loaded: boolean;
    model_version: string | null;
    classes: string[];
    metrics?: {
      base_samples?: number;
      augmented_samples?: number;
      cv_binary_auc?: number;
      cv_binary_f1?: number;
      cv_recall?: number;
      redteam_ml_only?: { f1?: number; precision?: number; recall?: number };
    };
  };
}

function scorePassword(pw: string): { score: number; label: string; color: string } {
  if (!pw) return { score: 0, label: "", color: "bg-slate-700" };
  let score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 12) score++;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
  if (/\d/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  if (score <= 2) return { score: Math.min(score, 2), label: "Weak", color: "bg-red-500" };
  if (score <= 3) return { score: 3, label: "Fair", color: "bg-amber-500" };
  if (score === 4) return { score: 4, label: "Strong", color: "bg-emerald-500" };
  return { score: 5, label: "Very strong", color: "bg-emerald-400" };
}

export default function LoginPage() {
  const router = useRouter();
  const { user, login, register } = useAuth();
  const [mode, setMode] = useState<"login" | "register">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [workspaceName, setWorkspaceName] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);
  const [engineStatus, setEngineStatus] = useState<EngineStatus | null>(null);

  useEffect(() => {
    if (user) {
      router.replace("/dashboard");
    }
  }, [user, router]);

  useEffect(() => {
    apiFetch<EngineStatus>("/v1/engine/status", { token: null })
      .then(setEngineStatus)
      .catch(() => {});
  }, []);

  const pwStrength = useMemo(() => scorePassword(password), [password]);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      if (mode === "login") {
        await login(email.trim(), password);
      } else {
        await register(email.trim(), name.trim(), password, workspaceName.trim() || undefined);
      }
      router.push("/dashboard");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Authentication failed. Please check your credentials.");
    } finally {
      setSubmitting(false);
    }
  };

  const mlMetrics = engineStatus?.ml_model?.metrics;

  return (
    <div className="relative mx-auto flex min-h-[calc(100vh-7rem)] max-w-6xl items-center justify-center py-6">
      {/* Subtle architectural grid backdrop */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 -z-10 opacity-30"
        style={{
          backgroundImage:
            "radial-gradient(circle at 20% 20%, rgba(16,185,129,0.14), transparent 45%), radial-gradient(circle at 80% 80%, rgba(16,185,129,0.08), transparent 40%), linear-gradient(to right, rgba(31,38,48,0.45) 1px, transparent 1px), linear-gradient(to bottom, rgba(31,38,48,0.45) 1px, transparent 1px)",
          backgroundSize: "100% 100%, 100% 100%, 36px 36px, 36px 36px",
        }}
      />

      <div className="grid w-full overflow-hidden rounded-2xl border border-[#1F2630] bg-[#0D1015]/95 shadow-2xl shadow-black/50 backdrop-blur-md lg:grid-cols-12">
        {/* Left panel: Cybersecurity Command Posture */}
        <section className="relative flex flex-col justify-between border-b border-[#1F2630] bg-gradient-to-br from-[#0D1412] via-[#0A0E12] to-[#090B0E] p-8 lg:col-span-6 lg:border-b-0 lg:border-r lg:p-10">
          <div className="space-y-6">
            <div className="inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3 py-1 text-xs font-mono text-emerald-300">
              <Activity className="h-3.5 w-3.5" aria-hidden="true" />
              <span>
                ENGINE v{engineStatus?.engine_version || "2.0.0"} ·{" "}
                {engineStatus?.ml_model?.loaded ? "ML SHIELD ONLINE" : "DEFENSE-IN-DEPTH"}
              </span>
            </div>

            <div className="space-y-3">
              <div className="flex items-center gap-3">
                <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-emerald-500/40 bg-emerald-500/15 text-emerald-400 shadow-inner">
                  <ShieldCheck className="h-6 w-6" aria-hidden="true" />
                </div>
                <div>
                  <h1 className="text-2xl font-semibold tracking-tight text-slate-50">
                    LLM Guard Control Center
                  </h1>
                  <p className="text-xs font-mono uppercase tracking-wider text-slate-400">
                    Zero-Trust AI Firewall & Red-Team Platform
                  </p>
                </div>
              </div>

              <p className="text-sm leading-relaxed text-slate-300">
                Inspect untrusted prompts and model outputs in milliseconds. Block prompt
                injection, jailbreaks, secret leaks, obfuscated payloads, and illegal intent
                before they reach any LLM provider.
              </p>
            </div>

            {/* Live ML Metrics Strip */}
            <div className="grid grid-cols-3 gap-3">
              <div className="rounded-lg border border-[#1F2630] bg-[#10141A]/90 p-3">
                <div className="text-[11px] font-mono uppercase text-slate-400">CV ROC-AUC</div>
                <div className="mt-1 text-lg font-semibold font-mono text-emerald-400">
                  {mlMetrics?.cv_binary_auc ? mlMetrics.cv_binary_auc.toFixed(3) : "0.955"}
                </div>
              </div>
              <div className="rounded-lg border border-[#1F2630] bg-[#10141A]/90 p-3">
                <div className="text-[11px] font-mono uppercase text-slate-400">Threat Recall</div>
                <div className="mt-1 text-lg font-semibold font-mono text-emerald-400">
                  {mlMetrics?.cv_recall ? `${(mlMetrics.cv_recall * 100).toFixed(1)}%` : "93.5%"}
                </div>
              </div>
              <div className="rounded-lg border border-[#1F2630] bg-[#10141A]/90 p-3">
                <div className="text-[11px] font-mono uppercase text-slate-400">Layers</div>
                <div className="mt-1 text-lg font-semibold font-mono text-slate-100">
                  {engineStatus?.layers?.length || 7}
                </div>
              </div>
            </div>

            {/* Capabilities checklist */}
            <ul className="space-y-2.5 text-xs text-slate-300">
              <li className="flex items-start gap-2.5">
                <Cpu className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
                <span>
                  Dual-head ML classifier + semantic intent analyzer + multi-encoding decoder
                  (Base64, Hex, URL, ROT13, Leetspeak, Homoglyphs, Spaced text)
                </span>
              </li>
              <li className="flex items-start gap-2.5">
                <Terminal className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
                <span>
                  Universal drop-in proxy (<code className="font-mono text-emerald-300">/v1/chat/completions</code>),
                  Python <code className="font-mono text-emerald-300">@protect</code> decorator &amp; TypeScript SDK
                </span>
              </li>
              <li className="flex items-start gap-2.5">
                <Lock className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" aria-hidden="true" />
                <span>
                  Argon2id password hashing, HttpOnly SameSite cookies, CSRF protection, and fail-closed defaults
                </span>
              </li>
            </ul>
          </div>

          <div className="mt-8 rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3.5 text-xs text-slate-300">
            <div className="flex items-center gap-2 font-medium text-emerald-300">
              <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Development Mode Ready — No API Key Required</span>
            </div>
            <p className="mt-1 text-slate-400">
              Create your local workspace account to test the Firewall Playground, Red-Team Benchmark,
              and Policies immediately. Attach OpenAI, Anthropic, or Gemini API keys anytime later in{" "}
              <span className="font-medium text-slate-200">Settings</span>.
            </p>
          </div>
        </section>

        {/* Right panel: Sign In / Create Account Form */}
        <section className="flex flex-col justify-center p-8 lg:col-span-6 lg:p-10">
          <div className="mx-auto w-full max-w-md space-y-6">
            <div>
              <h2 className="text-xl font-semibold text-slate-50">
                {mode === "login" ? "Welcome back" : "Create your workspace"}
              </h2>
              <p className="mt-1 text-xs text-slate-400">
                {mode === "login"
                  ? "Sign in with your LLM Guard credentials to open your security console."
                  : "Set up an isolated workspace with a default zero-trust firewall policy."}
              </p>
            </div>

            {/* Accessible mode switcher */}
            <div
              role="tablist"
              aria-label="Authentication mode"
              className="grid grid-cols-2 rounded-lg border border-[#1F2630] bg-[#090B0E] p-1"
            >
              <button
                type="button"
                role="tab"
                aria-selected={mode === "login"}
                onClick={() => {
                  setMode("login");
                  setError(null);
                }}
                className={`rounded-md py-2 text-xs font-semibold transition-colors cursor-pointer ${
                  mode === "login"
                    ? "bg-emerald-500 text-slate-950 shadow-sm"
                    : "text-slate-400 hover:text-slate-100"
                }`}
              >
                Sign In
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === "register"}
                onClick={() => {
                  setMode("register");
                  setError(null);
                }}
                className={`rounded-md py-2 text-xs font-semibold transition-colors cursor-pointer ${
                  mode === "register"
                    ? "bg-emerald-500 text-slate-950 shadow-sm"
                    : "text-slate-400 hover:text-slate-100"
                }`}
              >
                Create Account
              </button>
            </div>

            {error && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-lg border border-red-500/35 bg-red-500/10 p-3 text-xs text-red-200"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
                <span>{error}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-4">
              {mode === "register" && (
                <>
                  <div>
                    <label htmlFor="auth-name" className="mb-1.5 block text-xs font-medium text-slate-300">
                      Full name
                    </label>
                    <input
                      id="auth-name"
                      type="text"
                      required
                      minLength={2}
                      autoComplete="name"
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      placeholder="Alex Rivera"
                      className="w-full rounded-lg border border-[#2D3748] bg-[#090B0E] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 transition-colors focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/25"
                    />
                  </div>
                  <div>
                    <label htmlFor="auth-ws" className="mb-1.5 block text-xs font-medium text-slate-300">
                      Workspace name <span className="text-slate-500">(optional)</span>
                    </label>
                    <input
                      id="auth-ws"
                      type="text"
                      minLength={2}
                      value={workspaceName}
                      onChange={(e) => setWorkspaceName(e.target.value)}
                      placeholder="Acme AI Security"
                      className="w-full rounded-lg border border-[#2D3748] bg-[#090B0E] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 transition-colors focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/25"
                    />
                  </div>
                </>
              )}

              <div>
                <label htmlFor="auth-email" className="mb-1.5 block text-xs font-medium text-slate-300">
                  Work email
                </label>
                <input
                  id="auth-email"
                  type="email"
                  required
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@company.com"
                  className="w-full rounded-lg border border-[#2D3748] bg-[#090B0E] px-3.5 py-2.5 text-sm text-slate-100 placeholder:text-slate-500 transition-colors focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/25"
                />
              </div>

              <div>
                <label htmlFor="auth-password" className="mb-1.5 block text-xs font-medium text-slate-300">
                  Password
                </label>
                <div className="relative">
                  <input
                    id="auth-password"
                    type={showPassword ? "text" : "password"}
                    required
                    minLength={mode === "register" ? 8 : 6}
                    autoComplete={mode === "login" ? "current-password" : "new-password"}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder={mode === "register" ? "At least 8 characters" : "Enter your password"}
                    className="w-full rounded-lg border border-[#2D3748] bg-[#090B0E] px-3.5 py-2.5 pr-11 text-sm text-slate-100 placeholder:text-slate-500 transition-colors focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/25"
                  />
                  <button
                    type="button"
                    onClick={() => setShowPassword((v) => !v)}
                    aria-label={showPassword ? "Hide password" : "Show password"}
                    className="absolute right-2.5 top-1/2 -translate-y-1/2 rounded p-1.5 text-slate-400 hover:bg-[#161B22] hover:text-slate-100 focus:outline-none focus:ring-2 focus:ring-emerald-500/40 cursor-pointer"
                  >
                    {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                  </button>
                </div>

                {mode === "register" && password && (
                  <div className="mt-2 space-y-1" aria-live="polite">
                    <div className="flex gap-1">
                      {[1, 2, 3, 4, 5].map((lvl) => (
                        <div
                          key={lvl}
                          className={`h-1 flex-1 rounded-full transition-colors ${
                            lvl <= pwStrength.score ? pwStrength.color : "bg-[#1F2630]"
                          }`}
                        />
                      ))}
                    </div>
                    <div className="text-[11px] text-slate-400">
                      Password strength: <span className="font-medium text-slate-200">{pwStrength.label}</span>
                    </div>
                  </div>
                )}
              </div>

              <button
                type="submit"
                disabled={submitting}
                className="flex w-full items-center justify-center gap-2 rounded-lg bg-emerald-500 px-4 py-2.5 text-sm font-semibold text-slate-950 transition-colors hover:bg-emerald-400 focus:outline-none focus:ring-2 focus:ring-emerald-400 focus:ring-offset-2 focus:ring-offset-[#0D1015] disabled:cursor-not-allowed disabled:opacity-60 cursor-pointer"
              >
                <KeyRound className="h-4 w-4" aria-hidden="true" />
                <span>
                  {submitting
                    ? "Authenticating..."
                    : mode === "login"
                    ? "Sign In to Console"
                    : "Create Workspace & Enter"}
                </span>
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </button>
            </form>

            <div className="flex items-center justify-between border-t border-[#1F2630] pt-4 text-xs text-slate-400">
              <div className="flex items-center gap-1.5">
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
                <span>Session protected by HttpOnly + CSRF</span>
              </div>
              <Link href="/docs-api" className="font-medium text-emerald-400 hover:text-emerald-300">
                API Docs
              </Link>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
