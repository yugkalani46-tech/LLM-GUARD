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
  MailCheck,
  ShieldCheck,
  Sparkles,
  Terminal,
} from "lucide-react";
import { APP_VERSION } from "@/lib/version";
import { useAuth } from "@/components/AuthContext";
import { ApiError, apiFetch } from "@/lib/api";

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
  if (!pw) return { score: 0, label: "", color: "bg-slate-600" };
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

type AuthMode = "login" | "register" | "verify_otp" | "forgot";

export default function LoginPage() {
  const router = useRouter();
  const { user, login, register, verifyEmail, resendOtp, forgotPassword, resetPassword } = useAuth();
  const [mode, setMode] = useState<AuthMode>("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [workspaceName, setWorkspaceName] = useState("");
  const [otpCode, setOtpCode] = useState("");
  const [forgotOtpSent, setForgotOtpSent] = useState(false);
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [successBanner, setSuccessBanner] = useState<{ title: string; message: string } | null>(null);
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
    setNotice(null);
    setSuccessBanner(null);
    setSubmitting(true);
    try {
      if (mode === "login") {
        await login(email.trim(), password);
        router.push("/dashboard");
      } else if (mode === "register") {
        const res = await register(email.trim(), name.trim(), password, workspaceName.trim() || undefined);
        if (res.requiresVerification) {
          setEmail(res.email);
          setOtpCode("");
          setNotice(res.message);
          setMode("verify_otp");
        } else {
          router.push("/dashboard");
        }
      } else if (mode === "verify_otp") {
        const msg = await verifyEmail(email.trim(), otpCode.trim());
        setOtpCode("");
        setPassword("");
        setSuccessBanner({
          title: "Account created successfully!",
          message: msg || "Your email has been verified and your workspace is ready. Sign in below to continue.",
        });
        setMode("login");
      } else if (mode === "forgot") {
        if (!forgotOtpSent) {
          const msg = await forgotPassword(email.trim());
          setForgotOtpSent(true);
          setOtpCode("");
          setPassword("");
          setNotice(msg);
        } else {
          await resetPassword(email.trim(), otpCode.trim(), password);
          setForgotOtpSent(false);
          setOtpCode("");
          setPassword("");
          setSuccessBanner({
            title: "Password recovered successfully!",
            message: "Your password has been updated and old sessions were revoked. Sign in below with your new password.",
          });
          setMode("login");
        }
      }
    } catch (err: unknown) {
      if (err instanceof ApiError && err.code === "email_not_verified") {
        setError(err.message);
        setMode("verify_otp");
      } else {
        setError(err instanceof Error ? err.message : "Authentication failed. Please check your credentials.");
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleResendOtp = async () => {
    if (!email.trim()) return;
    setError(null);
    setNotice(null);
    setSubmitting(true);
    try {
      const purpose = mode === "forgot" ? "password_reset" : "email_verify";
      const msg = await resendOtp(email.trim(), purpose);
      setNotice(msg);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to resend verification code.");
    } finally {
      setSubmitting(false);
    }
  };

  const mlMetrics = engineStatus?.ml_model?.metrics;

  return (
    <div className="relative mx-auto flex min-h-[calc(100vh-6.5rem)] max-w-5xl items-center justify-center py-2">
      <div
        aria-hidden="true"
        className="lg-auth-backdrop pointer-events-none fixed inset-0 -z-10 opacity-70"
      />

      <div className="lg-fade-in lg-surface grid w-full overflow-hidden rounded-3xl border md:grid-cols-12">
        {/* Compact Left Showcase (fits above the fold even at 860–1280px) */}
        <section className="lg-hero relative flex flex-col justify-between border-b p-6 md:col-span-6 md:border-b-0 md:border-r lg:p-8">
          <div aria-hidden="true" className="lg-grid-overlay pointer-events-none absolute inset-0 opacity-60" />
          <div className="relative space-y-5">
            <div className="lg-accent-pill inline-flex items-center gap-2 rounded-full border px-3 py-1 font-mono text-[10px] font-semibold">
              <Activity className="h-3 w-3" aria-hidden="true" />
              <span>
                LLM GUARD v{APP_VERSION} ·{" "}
                {engineStatus?.ml_model?.loaded ? "ML SHIELD ONLINE" : "ZERO-TRUST FIREWALL"}
              </span>
            </div>

            <div className="flex items-center gap-3">
              <div className="lg-glow-pulse flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl border border-emerald-500/40 bg-gradient-to-br from-emerald-500/25 to-cyan-500/15 text-emerald-500">
                <ShieldCheck className="h-6 w-6" aria-hidden="true" />
              </div>
              <div>
                <h1 className="lg-text-primary text-xl font-extrabold tracking-tight lg:text-2xl">
                  Control Center
                </h1>
                <p className="lg-text-subtle font-mono text-[10px] uppercase tracking-wider">
                  AI Firewall &amp; Analytics Suite
                </p>
              </div>
            </div>

            <p className="lg-text-muted text-xs leading-relaxed sm:text-[13px]">
              Protect prompts, outputs, and tool calls across <strong className="lg-text-primary">27 languages</strong> with
              SQL-aggregated telemetry, Excel/PDF reports, and fail-closed RBAC.
            </p>

            <div className="grid grid-cols-3 gap-2.5">
              <div className="lg-surface rounded-xl border p-2.5">
                <div className="lg-text-subtle font-mono text-[9px] uppercase">CV AUC</div>
                <div className="mt-0.5 font-mono text-base font-bold tabular-nums text-emerald-500">
                  {mlMetrics?.cv_binary_auc ? mlMetrics.cv_binary_auc.toFixed(3) : "0.931"}
                </div>
              </div>
              <div className="lg-surface rounded-xl border p-2.5">
                <div className="lg-text-subtle font-mono text-[9px] uppercase">Recall</div>
                <div className="mt-0.5 font-mono text-base font-bold tabular-nums text-emerald-500">
                  {mlMetrics?.cv_recall ? `${(mlMetrics.cv_recall * 100).toFixed(1)}%` : "93.5%"}
                </div>
              </div>
              <div className="lg-surface rounded-xl border p-2.5">
                <div className="lg-text-subtle font-mono text-[9px] uppercase">Layers</div>
                <div className="lg-text-primary mt-0.5 font-mono text-base font-bold tabular-nums">
                  {engineStatus?.layers?.length || 7}
                </div>
              </div>
            </div>

            <ul className="lg-text-secondary space-y-2 text-xs">
              <li className="flex items-center gap-2.5">
                <Cpu className="h-3.5 w-3.5 shrink-0 text-emerald-500" aria-hidden="true" />
                <span>Dual-head ML + semantic intent + multi-encoding decoder</span>
              </li>
              <li className="flex items-center gap-2.5">
                <Terminal className="h-3.5 w-3.5 shrink-0 text-cyan-500" aria-hidden="true" />
                <span>Universal proxy, Python &amp; TypeScript SDKs</span>
              </li>
              <li className="flex items-center gap-2.5">
                <Lock className="h-3.5 w-3.5 shrink-0 text-emerald-500" aria-hidden="true" />
                <span>Argon2id, Brevo OTP, HttpOnly cookies &amp; CSRF</span>
              </li>
            </ul>
          </div>

          <div className="lg-accent-pill relative mt-5 rounded-xl border p-3 text-[11px]">
            <div className="flex items-center gap-1.5 font-semibold">
              <Sparkles className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Verified Workspace Onboarding</span>
            </div>
            <p className="lg-text-muted mt-0.5 leading-snug">
              Accounts activate only after 6-digit email OTP verification.
            </p>
          </div>
        </section>

        {/* Right Auth Panel — Immediately Visible Above the Fold */}
        <section className="flex flex-col justify-center p-6 md:col-span-6 lg:p-8">
          <div className="mx-auto w-full max-w-sm space-y-4">
            <div>
              <h2 className="lg-text-primary text-lg font-bold tracking-tight">
                {mode === "login"
                  ? "Welcome back"
                  : mode === "register"
                  ? "Create your workspace"
                  : mode === "verify_otp"
                  ? "Verify your email"
                  : "Reset your password"}
              </h2>
              <p className="lg-text-muted mt-0.5 text-xs">
                {mode === "login"
                  ? "Sign in with your verified LLM Guard credentials."
                  : mode === "register"
                  ? "Account created only after 6-digit OTP verification."
                  : mode === "verify_otp"
                  ? "Enter the 6-digit code sent to your email (expires in 5m)."
                  : "Enter your verified email to receive a recovery OTP."}
              </p>
            </div>

            {(mode === "login" || mode === "register") && (
              <div
                role="tablist"
                aria-label="Authentication mode"
                className="lg-elevated grid grid-cols-2 rounded-xl border p-1"
              >
                <button
                  type="button"
                  role="tab"
                  aria-selected={mode === "login"}
                  onClick={() => {
                    setMode("login");
                    setError(null);
                    setNotice(null);
                  }}
                  className={`rounded-lg py-1.5 text-xs font-semibold transition-all cursor-pointer ${
                    mode === "login"
                      ? "bg-gradient-to-r from-emerald-500 to-teal-500 text-slate-950 shadow-sm"
                      : "lg-text-muted hover:text-[var(--lg-text)]"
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
                    setNotice(null);
                  }}
                  className={`rounded-lg py-1.5 text-xs font-semibold transition-all cursor-pointer ${
                    mode === "register"
                      ? "bg-gradient-to-r from-emerald-500 to-teal-500 text-slate-950 shadow-sm"
                      : "lg-text-muted hover:text-[var(--lg-text)]"
                  }`}
                >
                  Create Account
                </button>
              </div>
            )}

            {error && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-xl border border-red-500/35 bg-red-500/10 p-3 text-xs text-red-400"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{error}</span>
              </div>
            )}

            {successBanner && (
              <div
                role="status"
                aria-live="polite"
                className="lg-pop-in lg-accent-pill flex items-start gap-2.5 rounded-xl border p-3 text-xs"
              >
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                <div className="flex-1">
                  <div className="font-semibold">{successBanner.title}</div>
                  <div className="lg-text-secondary mt-0.5">{successBanner.message}</div>
                </div>
                <button
                  type="button"
                  onClick={() => setSuccessBanner(null)}
                  aria-label="Dismiss success message"
                  className="rounded px-1 text-xs opacity-70 hover:opacity-100 cursor-pointer"
                >
                  ×
                </button>
              </div>
            )}

            {notice && (
              <div
                role="status"
                className="lg-pop-in lg-accent-pill flex items-start gap-2 rounded-xl border p-3 text-xs"
              >
                <MailCheck className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                <span>{notice}</span>
              </div>
            )}

            <form onSubmit={handleSubmit} className="space-y-3">
              {mode === "register" && (
                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <label htmlFor="auth-name" className="lg-text-secondary mb-1 block text-xs font-medium">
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
                      className="lg-input w-full rounded-xl border px-3 py-2 text-sm transition-colors focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/25"
                    />
                  </div>
                  <div>
                    <label htmlFor="auth-ws" className="lg-text-secondary mb-1 block text-xs font-medium">
                      Workspace <span className="lg-text-subtle">(opt)</span>
                    </label>
                    <input
                      id="auth-ws"
                      type="text"
                      minLength={2}
                      value={workspaceName}
                      onChange={(e) => setWorkspaceName(e.target.value)}
                      placeholder="Acme Sec"
                      className="lg-input w-full rounded-xl border px-3 py-2 text-sm transition-colors focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/25"
                    />
                  </div>
                </div>
              )}

              <div>
                <label htmlFor="auth-email" className="lg-text-secondary mb-1 block text-xs font-medium">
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
                  className="lg-input w-full rounded-xl border px-3.5 py-2 text-sm transition-colors focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/25"
                />
              </div>

              {(mode === "verify_otp" || (mode === "forgot" && forgotOtpSent)) && (
                <div>
                  <label htmlFor="auth-otp" className="lg-text-secondary mb-1 block text-xs font-medium">
                    6-Digit OTP Code
                  </label>
                  <input
                    id="auth-otp"
                    type="text"
                    required
                    inputMode="numeric"
                    pattern="\d{6}"
                    maxLength={6}
                    value={otpCode}
                    onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                    placeholder="000000"
                    className="lg-input w-full rounded-xl border px-3.5 py-2 font-mono text-base tracking-[0.35em] focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/25"
                  />
                </div>
              )}

              {(mode === "login" || mode === "register" || (mode === "forgot" && forgotOtpSent)) && (
                <div>
                  <label htmlFor="auth-password" className="lg-text-secondary mb-1 block text-xs font-medium">
                    {mode === "forgot" ? "New Password" : "Password"}
                  </label>
                  <div className="relative">
                    <input
                      id="auth-password"
                      type={showPassword ? "text" : "password"}
                      required
                      minLength={mode === "login" ? 6 : 8}
                      autoComplete={mode === "login" ? "current-password" : "new-password"}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={mode === "login" ? "Enter your password" : "At least 8 characters"}
                      className="lg-input w-full rounded-xl border px-3.5 py-2 pr-10 text-sm transition-colors focus:border-emerald-500 focus:outline-none focus:ring-2 focus:ring-emerald-500/25"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={showPassword ? "Hide password" : "Show password"}
                      className="lg-text-muted absolute right-2 top-1/2 -translate-y-1/2 rounded-lg p-1.5 hover:bg-[var(--lg-elevated)] cursor-pointer"
                    >
                      {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>

                  {(mode === "register" || (mode === "forgot" && forgotOtpSent)) && password && (
                    <div className="mt-1.5 space-y-1" aria-live="polite">
                      <div className="flex gap-1">
                        {[1, 2, 3, 4, 5].map((lvl) => (
                          <div
                            key={lvl}
                            className={`h-1 flex-1 rounded-full transition-colors ${
                              lvl <= pwStrength.score ? pwStrength.color : "bg-[var(--lg-muted)]"
                            }`}
                          />
                        ))}
                      </div>
                      <div className="lg-text-subtle text-[10px]">
                        Strength: <span className="lg-text-primary font-medium">{pwStrength.label}</span>
                      </div>
                    </div>
                  )}
                </div>
              )}

              <button
                type="submit"
                disabled={submitting}
                className="lg-btn-hover flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-emerald-500 to-teal-500 px-4 py-2.5 text-sm font-semibold text-slate-950 disabled:cursor-not-allowed disabled:opacity-60 cursor-pointer"
              >
                <KeyRound className="h-4 w-4" aria-hidden="true" />
                <span>
                  {submitting
                    ? "Processing..."
                    : mode === "login"
                    ? "Sign In to Console"
                    : mode === "register"
                    ? "Send Verification OTP"
                    : mode === "verify_otp"
                    ? "Verify OTP & Create Account"
                    : forgotOtpSent
                    ? "Reset Password"
                    : "Send Recovery OTP"}
                </span>
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </button>

              {mode === "verify_otp" && (
                <button
                  type="button"
                  disabled={submitting}
                  onClick={handleResendOtp}
                  className="lg-elevated lg-text-secondary w-full rounded-xl border py-2 text-xs font-medium hover:border-emerald-500/40 disabled:opacity-50 cursor-pointer"
                >
                  Resend 6-Digit OTP
                </button>
              )}
            </form>

            <div className="lg-border lg-text-muted flex flex-wrap items-center justify-between gap-2 border-t pt-3 text-xs">
              {mode === "login" ? (
                <button
                  type="button"
                  onClick={() => {
                    setMode("forgot");
                    setForgotOtpSent(false);
                    setError(null);
                    setNotice(null);
                  }}
                  className="font-medium text-emerald-500 hover:underline cursor-pointer"
                >
                  Forgot password?
                </button>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    setMode("login");
                    setForgotOtpSent(false);
                    setError(null);
                    setNotice(null);
                  }}
                  className="font-medium text-emerald-500 hover:underline cursor-pointer"
                >
                  Back to Sign In
                </button>
              )}
              <div className="flex items-center gap-1.5">
                <CheckCircle2 className="h-3.5 w-3.5 text-emerald-500" aria-hidden="true" />
                <span>HttpOnly + CSRF</span>
                <span className="lg-text-subtle">·</span>
                <Link href="/docs-api" className="font-medium text-emerald-500 hover:underline">
                  API Docs
                </Link>
              </div>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
