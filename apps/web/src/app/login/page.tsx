"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  AlertCircle,
  ArrowRight,
  Building2,
  CheckCircle2,
  Eye,
  EyeOff,
  KeyRound,
  Lock,
  Mail,
  MailCheck,
  ShieldCheck,
  User,
} from "lucide-react";
import { APP_VERSION } from "@/lib/version";
import { useAuth } from "@/components/AuthContext";
import { ApiError, apiFetch } from "@/lib/api";
import { Button } from "@/components/ui/Button";
import { Input, Label } from "@/components/ui/Input";

interface EngineStatus {
  engine_version: string;
  status: string;
  layers: string[];
  ml_model?: {
    loaded: boolean;
    model_version: string | null;
    classes: string[];
    metrics?: { cv_binary_auc?: number; cv_recall?: number };
  };
}

function scorePassword(pw: string): { score: number; label: string; colorClass: string } {
  if (!pw) return { score: 0, label: "", colorClass: "bg-[var(--lg-muted)]" };
  let score = 0;
  if (pw.length >= 8) score++;
  if (pw.length >= 12) score++;
  if (/[A-Z]/.test(pw) && /[a-z]/.test(pw)) score++;
  if (/\d/.test(pw)) score++;
  if (/[^A-Za-z0-9]/.test(pw)) score++;
  if (score <= 2) return { score: Math.min(score, 2), label: "Weak", colorClass: "bg-[var(--lg-block)]" };
  if (score <= 3) return { score: 3, label: "Fair", colorClass: "bg-[var(--lg-sanitize)]" };
  if (score === 4) return { score: 4, label: "Strong", colorClass: "bg-[var(--lg-brand)]" };
  return { score: 5, label: "Very strong", colorClass: "bg-[var(--lg-allow)]" };
}

/** 6 individual OTP boxes supporting paste, auto-advance, arrow keys, and backspace. */
function OtpBoxes({ value, onChange }: { value: string; onChange: (next: string) => void }) {
  const inputsRef = useRef<Array<HTMLInputElement | null>>([]);
  const digits = Array.from({ length: 6 }, (_, i) => value[i] ?? "");

  const updateDigit = (index: number, raw: string) => {
    const cleaned = raw.replace(/\D/g, "");
    if (!cleaned) {
      const next = digits.slice();
      next[index] = "";
      onChange(next.join(""));
      return;
    }
    if (cleaned.length > 1) {
      const merged = cleaned.slice(0, 6);
      onChange(merged);
      inputsRef.current[Math.min(merged.length, 5)]?.focus();
      return;
    }
    const next = digits.slice();
    next[index] = cleaned;
    onChange(next.join(""));
    if (index < 5) inputsRef.current[index + 1]?.focus();
  };

  const handlePaste = (e: React.ClipboardEvent<HTMLInputElement>) => {
    const pasted = e.clipboardData.getData("text").replace(/\D/g, "").slice(0, 6);
    if (!pasted) return;
    e.preventDefault();
    onChange(pasted);
    inputsRef.current[Math.min(pasted.length, 5)]?.focus();
  };

  return (
    <div className="grid grid-cols-6 gap-2" role="group" aria-label="6-digit verification code">
      {digits.map((digit, i) => (
        <input
          key={i}
          ref={(el) => {
            inputsRef.current[i] = el;
          }}
          type="text"
          inputMode="numeric"
          autoComplete={i === 0 ? "one-time-code" : "off"}
          aria-label={`Digit ${i + 1} of 6`}
          maxLength={6}
          value={digit}
          onPaste={handlePaste}
          onChange={(e) => updateDigit(i, e.target.value)}
          onKeyDown={(e) => {
            if (e.key === "Backspace" && !digits[i] && i > 0) {
              inputsRef.current[i - 1]?.focus();
            } else if (e.key === "ArrowLeft" && i > 0) {
              inputsRef.current[i - 1]?.focus();
            } else if (e.key === "ArrowRight" && i < 5) {
              inputsRef.current[i + 1]?.focus();
            }
          }}
          className="lg-input h-12 w-full rounded-lg border text-center font-mono text-lg font-bold text-[var(--lg-text)]"
        />
      ))}
    </div>
  );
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
    if (user) router.replace("/dashboard");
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

    if ((mode === "verify_otp" || (mode === "forgot" && forgotOtpSent)) && otpCode.length !== 6) {
      setError("Please enter all 6 digits of your verification code.");
      return;
    }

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
          title: "Account created successfully",
          message: msg || "Your email has been verified and your workspace is ready. Sign in below.",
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
            title: "Password updated",
            message: "Your password has been reset and previous sessions were revoked. Sign in below.",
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

  const layersCount = engineStatus?.layers?.length;

  return (
    <div className="mx-auto flex min-h-[calc(100vh-8rem)] w-full min-w-0 max-w-5xl items-center justify-center py-4">
      <div className="gate-floating grid w-full min-w-0 overflow-hidden rounded-3xl border md:grid-cols-12">
        {/* Brand Visual Panel */}
        <section className="relative flex min-w-0 flex-col justify-between overflow-hidden border-b border-[var(--lg-border)] bg-[var(--lg-raised)] p-7 sm:p-9 md:col-span-5 md:border-b-0 md:border-r">
          <div className="relative z-10 min-w-0 space-y-6">
            <div className="inline-flex items-center gap-2 rounded-lg border border-[var(--lg-brand-border)] bg-[var(--lg-brand-soft)] px-2.5 py-1 font-mono text-[11px] font-semibold text-[var(--lg-brand-text)]">
              <span>LLM GUARD v{APP_VERSION}</span>
            </div>

            <div className="space-y-3">
              <h1 className="text-[28px] font-bold leading-tight text-[var(--lg-text)]">
                Step through the security gate.
              </h1>
              <p className="text-sm text-[var(--lg-text-muted)]">
                Manage policies, inspect flagged events, run red-team evaluations, and control API keys from one workspace.
              </p>
            </div>

            {/* Minimal stacked layer motif */}
            <div className="hidden space-y-2 pt-2 md:block" aria-hidden="true">
              {["01 · Session & CSRF", "02 · Input Normalization", "03 · Policy Verdict"].map((label, idx) => (
                <div
                  key={label}
                  className={`flex items-center justify-between rounded-xl border border-[var(--lg-border)] bg-[var(--lg-surface)] px-3.5 py-2.5 text-xs ${
                    idx === 2 ? "border-[var(--lg-brand-border)]" : ""
                  }`}
                >
                  <span className="font-mono text-[11px] text-[var(--lg-text-secondary)]">{label}</span>
                  <span className="h-1.5 w-1.5 rounded-full bg-[var(--lg-brand)]" />
                </div>
              ))}
            </div>
          </div>

          <div className="relative z-10 mt-8 space-y-2 border-t border-[var(--lg-border)] pt-5 text-xs text-[var(--lg-text-muted)]">
            <div className="flex items-center gap-2">
              <ShieldCheck className="h-4 w-4 shrink-0 text-[var(--lg-brand-text)]" aria-hidden="true" />
              <span>Argon2id · Brevo 6-digit OTP · HttpOnly cookies</span>
            </div>
            {typeof layersCount === "number" && (
              <div className="font-mono text-[11px] text-[var(--lg-text-subtle)]">
                Active engine layers: {layersCount}
              </div>
            )}
          </div>
        </section>

        {/* Focused Form Panel */}
        <section className="flex min-w-0 flex-col justify-center p-6 sm:p-9 md:col-span-7 lg:p-11">
          <div className="mx-auto w-full min-w-0 max-w-sm space-y-5">
            <div>
              <h2 className="text-2xl font-bold text-[var(--lg-text)]">
                {mode === "login"
                  ? "Sign in"
                  : mode === "register"
                  ? "Create account"
                  : mode === "verify_otp"
                  ? "Verify your email"
                  : "Reset password"}
              </h2>
              <p className="mt-1 text-sm text-[var(--lg-text-muted)]">
                {mode === "login"
                  ? "Enter your verified credentials to continue."
                  : mode === "register"
                  ? "Your account activates only after OTP verification."
                  : mode === "verify_otp"
                  ? "Paste or type the 6-digit code sent to your inbox."
                  : "Enter your email to receive a one-time recovery code."}
              </p>
            </div>

            {(mode === "login" || mode === "register") && (
              <div role="tablist" aria-label="Authentication mode" className="grid grid-cols-2 gap-1 rounded-xl border border-[var(--lg-border)] bg-[var(--lg-raised)] p-1">
                {(["login", "register"] as const).map((m) => (
                  <button
                    key={m}
                    type="button"
                    role="tab"
                    aria-selected={mode === m}
                    onClick={() => {
                      setMode(m);
                      setError(null);
                      setNotice(null);
                    }}
                    className={`h-9 rounded-lg text-xs font-semibold transition-all duration-150 cursor-pointer ${
                      mode === m
                        ? "bg-[var(--lg-surface)] text-[var(--lg-text)] shadow-sm ring-1 ring-[var(--lg-border-strong)]"
                        : "text-[var(--lg-text-muted)] hover:text-[var(--lg-text)]"
                    }`}
                  >
                    {m === "login" ? "Sign In" : "Create Account"}
                  </button>
                ))}
              </div>
            )}

            {error && (
              <div role="alert" className="lg-dec-block flex items-start gap-2.5 rounded-xl border p-3 text-xs">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                <span className="min-w-0 leading-relaxed">{error}</span>
              </div>
            )}

            {successBanner && (
              <div role="status" aria-live="polite" className="lg-dec-allow flex items-start gap-2.5 rounded-xl border p-3 text-xs">
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                <div className="min-w-0 flex-1">
                  <div className="font-semibold">{successBanner.title}</div>
                  <div className="mt-0.5 opacity-90">{successBanner.message}</div>
                </div>
                <button type="button" onClick={() => setSuccessBanner(null)} aria-label="Dismiss" className="opacity-70 hover:opacity-100 cursor-pointer">×</button>
              </div>
            )}

            {notice && (
              <div role="status" className="lg-accent-pill flex items-start gap-2.5 rounded-xl border p-3 text-xs">
                <MailCheck className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                <span className="min-w-0 leading-relaxed">{notice}</span>
              </div>
            )}

            <form key={`${mode}-${forgotOtpSent ? "otp" : "email"}`} onSubmit={handleSubmit} className="lg-code-fade space-y-4">
              {mode === "register" && (
                <div className="grid gap-3 sm:grid-cols-2">
                  <div className="space-y-1.5">
                    <Label htmlFor="auth-name">Full name</Label>
                    <div className="relative">
                      <User className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--lg-text-subtle)]" aria-hidden="true" />
                      <Input id="auth-name" type="text" required minLength={2} autoComplete="name" value={name} onChange={(e) => setName(e.target.value)} placeholder="Alex Rivera" className="pl-9" />
                    </div>
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="auth-ws">Workspace <span className="font-normal text-[var(--lg-text-subtle)]">(opt)</span></Label>
                    <div className="relative">
                      <Building2 className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--lg-text-subtle)]" aria-hidden="true" />
                      <Input id="auth-ws" type="text" minLength={2} value={workspaceName} onChange={(e) => setWorkspaceName(e.target.value)} placeholder="Acme Sec" className="pl-9" />
                    </div>
                  </div>
                </div>
              )}

              <div className="space-y-1.5">
                <Label htmlFor="auth-email">Work email</Label>
                <div className="relative">
                  <Mail className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--lg-text-subtle)]" aria-hidden="true" />
                  <Input id="auth-email" type="email" required autoComplete="email" value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@company.com" className="pl-9" />
                </div>
              </div>

              {(mode === "verify_otp" || (mode === "forgot" && forgotOtpSent)) && (
                <div className="space-y-1.5">
                  <Label>Verification code</Label>
                  <OtpBoxes value={otpCode} onChange={setOtpCode} />
                </div>
              )}

              {(mode === "login" || mode === "register" || (mode === "forgot" && forgotOtpSent)) && (
                <div className="space-y-1.5">
                  <div className="flex items-center justify-between">
                    <Label htmlFor="auth-password">{mode === "forgot" ? "New password" : "Password"}</Label>
                    {mode === "login" && (
                      <button
                        type="button"
                        onClick={() => {
                          setMode("forgot");
                          setForgotOtpSent(false);
                          setError(null);
                          setNotice(null);
                        }}
                        className="text-xs font-semibold text-[var(--lg-brand-text)] hover:underline cursor-pointer"
                      >
                        Forgot password?
                      </button>
                    )}
                  </div>
                  <div className="relative">
                    <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--lg-text-subtle)]" aria-hidden="true" />
                    <Input
                      id="auth-password"
                      type={showPassword ? "text" : "password"}
                      required
                      minLength={mode === "login" ? 6 : 8}
                      autoComplete={mode === "login" ? "current-password" : "new-password"}
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                      placeholder={mode === "login" ? "Enter your password" : "At least 8 characters"}
                      className="pl-9 pr-10"
                    />
                    <button
                      type="button"
                      onClick={() => setShowPassword((v) => !v)}
                      aria-label={showPassword ? "Hide password" : "Show password"}
                      className="absolute right-2 top-1/2 -translate-y-1/2 rounded-md p-1.5 text-[var(--lg-text-muted)] hover:bg-[var(--lg-raised)] hover:text-[var(--lg-text)] cursor-pointer"
                    >
                      {showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
                    </button>
                  </div>
                  {(mode === "register" || (mode === "forgot" && forgotOtpSent)) && password && (
                    <div className="space-y-1 pt-1" aria-live="polite">
                      <div className="flex gap-1">
                        {[1, 2, 3, 4, 5].map((lvl) => (
                          <div key={lvl} className={`h-1 flex-1 rounded-full ${lvl <= pwStrength.score ? pwStrength.colorClass : "bg-[var(--lg-muted)]"}`} />
                        ))}
                      </div>
                      <div className="flex justify-between text-[11px] text-[var(--lg-text-muted)]">
                        <span>Mix upper, lower, digit &amp; symbol</span>
                        <span className="font-semibold text-[var(--lg-text)]">{pwStrength.label}</span>
                      </div>
                    </div>
                  )}
                </div>
              )}

              <Button type="submit" variant="primary" size="lg" loading={submitting} className="w-full">
                <KeyRound className="h-4 w-4" aria-hidden="true" />
                <span>
                  {mode === "login"
                    ? "Sign In"
                    : mode === "register"
                    ? "Send Verification OTP"
                    : mode === "verify_otp"
                    ? "Verify & Create Account"
                    : forgotOtpSent
                    ? "Reset Password"
                    : "Send Recovery OTP"}
                </span>
                <ArrowRight className="h-4 w-4" aria-hidden="true" />
              </Button>

              {mode === "verify_otp" && (
                <Button type="button" variant="secondary" size="md" loading={submitting} onClick={handleResendOtp} className="w-full">
                  Resend 6-digit code
                </Button>
              )}
            </form>

            <div className="flex flex-wrap items-center justify-between gap-2 border-t border-[var(--lg-border)] pt-4 text-xs text-[var(--lg-text-muted)]">
              {mode === "login" ? (
                <span>Protected by strict CSP &amp; CSRF</span>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    setMode("login");
                    setForgotOtpSent(false);
                    setError(null);
                    setNotice(null);
                  }}
                  className="font-semibold text-[var(--lg-brand-text)] hover:underline cursor-pointer"
                >
                  ← Back to Sign In
                </button>
              )}
              <Link href="/docs-api" className="font-semibold text-[var(--lg-brand-text)] hover:underline">
                API Docs
              </Link>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
