"use client";

import React, { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
  Activity,
  BookOpen,
  FileText,
  FlaskConical,
  LayoutDashboard,
  Lock,
  LogIn,
  LogOut,
  Menu,
  Radar,
  Settings,
  Shield,
  ShieldCheck,
  Target,
  X,
} from "lucide-react";
import { ApiError, apiFetch } from "@/lib/api";
import { useAuth } from "@/components/AuthContext";

const PRIMARY_NAV = [
  { href: "/", label: "Overview", icon: Shield },
  { href: "/dashboard", label: "Security Dashboard", icon: LayoutDashboard },
  { href: "/playground", label: "Firewall Playground", icon: FlaskConical },
  { href: "/benchmark", label: "Red-Team Benchmark", icon: Target },
  { href: "/policies", label: "Security Policies", icon: Lock },
  { href: "/threats", label: "Threat Detection", icon: Radar },
  { href: "/events", label: "Security Event Logs", icon: FileText },
];

const SECONDARY_NAV = [
  { href: "/docs-api", label: "API Documentation", icon: BookOpen },
  { href: "/settings", label: "Settings", icon: Settings },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { user, workspace, login, register, verifyEmailOtp, logout, loading } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [authModalOpen, setAuthModalOpen] = useState(false);
  const [authMode, setAuthMode] = useState<"login" | "register" | "verify_otp" | "forgot">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [wsName, setWsName] = useState("");
  const [otpCode, setOtpCode] = useState("");
  const [forgotOtpSent, setForgotOtpSent] = useState(false);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [authError, setAuthError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    setAuthNotice(null);
    setSubmitting(true);
    try {
      if (authMode === "login") {
        await login(email, password);
        setAuthModalOpen(false);
      } else if (authMode === "register") {
        const res = await register(email, name, password, wsName);
        setAuthNotice(res.message);
        setOtpCode("");
        setAuthMode("verify_otp");
      } else if (authMode === "verify_otp") {
        await verifyEmailOtp(email, otpCode);
        if (password) {
          await login(email, password);
          setAuthModalOpen(false);
        } else {
          setAuthNotice("Email verified! You can now sign in with your password.");
          setAuthMode("login");
        }
      } else {
        if (!forgotOtpSent) {
          await apiFetch("/v1/auth/forgot-password", {
            method: "POST",
            token: null,
            body: JSON.stringify({ email }),
          });
          setForgotOtpSent(true);
          setAuthNotice("If an account exists, a 6-digit recovery OTP has been sent.");
        } else {
          await apiFetch("/v1/auth/reset-password", {
            method: "POST",
            token: null,
            body: JSON.stringify({ email, otp: otpCode, new_password: password }),
          });
          setAuthNotice("Password reset complete. You may now sign in.");
          setAuthMode("login");
          setOtpCode("");
          setForgotOtpSent(false);
        }
      }
    } catch (err: unknown) {
      if (err instanceof ApiError && err.code === "email_not_verified") {
        setAuthMode("verify_otp");
        setAuthNotice("Your account is not verified yet. Enter your 6-digit OTP or request a new one.");
      } else {
        setAuthError(err instanceof Error ? err.message : "Authentication failed");
      }
    } finally {
      setSubmitting(false);
    }
  };

  const handleResendOtp = async () => {
    setAuthError(null);
    setAuthNotice(null);
    setSubmitting(true);
    try {
      await apiFetch("/v1/auth/resend-otp", {
        method: "POST",
        token: null,
        body: JSON.stringify({ email, purpose: "email_verify" }),
      });
      setAuthNotice("Verification OTP resent. Check your email (or server terminal in local dev mode).");
    } catch (err: unknown) {
      setAuthError(err instanceof Error ? err.message : "Failed to resend OTP");
    } finally {
      setSubmitting(false);
    }
  };

  const renderNavLinks = (items: typeof PRIMARY_NAV) =>
    items.map((item) => {
      const active = pathname === item.href;
      const Icon = item.icon;
      return (
        <Link
          key={item.href}
          href={item.href}
          onClick={() => setMobileOpen(false)}
          className={`flex items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium transition-colors ${
            active
              ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/20"
              : "text-slate-400 hover:bg-[#161B22] hover:text-slate-100 border border-transparent"
          }`}
        >
          <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{item.label}</span>
        </Link>
      );
    });

  return (
    <div className="flex min-h-screen bg-[#090B0E] text-slate-100">
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-[#1F2630] bg-[#0D1015] lg:flex">
        <div className="flex h-14 items-center gap-2.5 border-b border-[#1F2630] px-4">
          <div className="flex h-8 w-8 items-center justify-center rounded-md bg-emerald-500/15 border border-emerald-500/30 text-emerald-400">
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-slate-100">LLM Guard</div>
            <div className="text-[11px] font-mono text-slate-500">SECURITY FIREWALL</div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-3" aria-label="Primary Navigation">
          <div className="px-3 pb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Operations
          </div>
          {renderNavLinks(PRIMARY_NAV)}
        </nav>

        <div className="border-t border-[#1F2630] p-3 space-y-1">
          <div className="px-3 pb-1 text-[11px] font-semibold uppercase tracking-wider text-slate-500">
            Developer & Admin
          </div>
          {renderNavLinks(SECONDARY_NAV)}
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-black/70" onClick={() => setMobileOpen(false)} />
          <aside className="relative z-10 flex w-72 flex-col border-r border-[#1F2630] bg-[#0D1015]">
            <div className="flex h-14 items-center justify-between border-b border-[#1F2630] px-4">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5 text-emerald-400" aria-hidden="true" />
                <span className="font-semibold text-sm">LLM Guard</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileOpen(false)}
                aria-label="Close navigation menu"
                className="rounded p-1.5 text-slate-400 hover:bg-[#161B22] hover:text-slate-100 cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="flex-1 space-y-1 p-3" aria-label="Mobile Navigation">
              {renderNavLinks(PRIMARY_NAV)}
              <div className="my-3 border-t border-[#1F2630]" />
              {renderNavLinks(SECONDARY_NAV)}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content Column */}
      <div className="flex flex-1 flex-col min-w-0">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between border-b border-[#1F2630] bg-[#090B0E]/95 px-4 backdrop-blur-sm lg:px-6">
          <div className="flex items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              className="rounded-md p-2 text-slate-400 hover:bg-[#161B22] hover:text-slate-100 lg:hidden cursor-pointer"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex items-center gap-2 text-xs text-slate-400">
              <Activity className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              <span className="hidden sm:inline font-mono">ENGINE v1.0.0</span>
              {workspace && (
                <>
                  <span className="text-slate-600">/</span>
                  <span className="font-medium text-slate-200">{workspace.name}</span>
                </>
              )}
            </div>
          </div>

          <div className="flex items-center gap-3">
            {loading ? (
              <span className="text-xs text-slate-500">Checking session...</span>
            ) : user ? (
              <div className="flex items-center gap-3">
                <div className="hidden sm:flex items-center gap-2 rounded-md border border-[#1F2630] bg-[#10141A] px-2.5 py-1 text-xs">
                  <span className="text-slate-300">{user.email}</span>
                  <span className="rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] uppercase text-emerald-400">
                    {user.role}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={logout}
                  className="inline-flex items-center gap-1.5 rounded-md border border-[#1F2630] bg-[#10141A] px-2.5 py-1.5 text-xs font-medium text-slate-300 hover:bg-[#161B22] hover:text-white cursor-pointer"
                >
                  <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Sign Out</span>
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setAuthModalOpen(true)}
                className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
              >
                <LogIn className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Sign In</span>
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 p-4 lg:p-6">{children}</main>
      </div>

      {/* Sign In / Register Modal */}
      {authModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4" role="dialog" aria-modal="true" aria-labelledby="auth-modal-title">
          <div className="w-full max-w-md rounded-lg border border-[#1F2630] bg-[#10141A] p-6 shadow-xl">
            <div className="flex items-center justify-between mb-4">
              <h2 id="auth-modal-title" className="text-base font-semibold text-slate-100">
                {authMode === "login"
                  ? "Sign in to LLM Guard"
                  : authMode === "register"
                  ? "Create Workspace Account"
                  : authMode === "verify_otp"
                  ? "Verify Email OTP"
                  : "Reset Password"}
              </h2>
              <button
                type="button"
                onClick={() => setAuthModalOpen(false)}
                aria-label="Close modal"
                className="rounded p-1 text-slate-400 hover:bg-[#161B22] hover:text-white cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {authError && (
              <div className="mb-4 rounded border border-red-500/30 bg-red-500/10 p-2.5 text-xs text-red-300" role="alert">
                {authError}
              </div>
            )}
            {authNotice && (
              <div className="mb-4 rounded border border-emerald-500/30 bg-emerald-500/10 p-2.5 text-xs text-emerald-300">
                {authNotice}
              </div>
            )}

            <form onSubmit={handleAuthSubmit} className="space-y-3">
              {authMode === "register" && (
                <>
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1">Full Name</label>
                    <input
                      type="text"
                      required
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      className="w-full rounded-md border border-[#2D3748] bg-[#090B0E] px-3 py-2 text-sm text-slate-100"
                    />
                  </div>
                  <div>
                    <label className="block text-xs font-medium text-slate-300 mb-1">Workspace Name</label>
                    <input
                      type="text"
                      value={wsName}
                      onChange={(e) => setWsName(e.target.value)}
                      placeholder="Acme Security Ops"
                      className="w-full rounded-md border border-[#2D3748] bg-[#090B0E] px-3 py-2 text-sm text-slate-100"
                    />
                  </div>
                </>
              )}
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1">Email</label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full rounded-md border border-[#2D3748] bg-[#090B0E] px-3 py-2 text-sm text-slate-100"
                />
              </div>
              {(authMode === "verify_otp" || (authMode === "forgot" && forgotOtpSent)) && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    6-Digit OTP Code
                  </label>
                  <input
                    type="text"
                    required
                    inputMode="numeric"
                    pattern="\d{6}"
                    maxLength={6}
                    value={otpCode}
                    onChange={(e) => setOtpCode(e.target.value)}
                    placeholder="123456"
                    className="w-full rounded-md border border-[#2D3748] bg-[#090B0E] px-3 py-2 text-sm text-slate-100 font-mono tracking-widest"
                  />
                </div>
              )}
              {(authMode === "login" || authMode === "register" || (authMode === "forgot" && forgotOtpSent)) && (
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1">
                    {authMode === "forgot" ? "New Password" : "Password"}
                  </label>
                  <input
                    type="password"
                    required
                    minLength={8}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full rounded-md border border-[#2D3748] bg-[#090B0E] px-3 py-2 text-sm text-slate-100"
                  />
                </div>
              )}
              <button
                type="submit"
                disabled={submitting}
                className="w-full rounded-md bg-emerald-500 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50 cursor-pointer"
              >
                {submitting
                  ? "Processing..."
                  : authMode === "login"
                  ? "Sign In"
                  : authMode === "register"
                  ? "Create Account & Send OTP"
                  : authMode === "verify_otp"
                  ? "Verify OTP & Activate"
                  : forgotOtpSent
                  ? "Reset Password"
                  : "Send Recovery OTP"}
              </button>
              {authMode === "verify_otp" && (
                <button
                  type="button"
                  disabled={submitting}
                  onClick={handleResendOtp}
                  className="w-full rounded-md border border-[#2D3748] bg-[#161B22] py-1.5 text-xs text-slate-300 hover:text-white cursor-pointer"
                >
                  Resend 6-Digit OTP
                </button>
              )}
            </form>

            <div className="mt-4 flex flex-wrap justify-between gap-2 text-xs text-slate-400">
              {authMode === "login" ? (
                <>
                  <button
                    type="button"
                    onClick={() => {
                      setAuthMode("register");
                      setAuthError(null);
                      setAuthNotice(null);
                    }}
                    className="text-emerald-400 hover:underline cursor-pointer"
                  >
                    Create workspace account
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setAuthMode("forgot");
                      setForgotOtpSent(false);
                      setAuthError(null);
                      setAuthNotice(null);
                    }}
                    className="text-slate-400 hover:text-slate-200 hover:underline cursor-pointer"
                  >
                    Forgot password?
                  </button>
                </>
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    setAuthMode("login");
                    setForgotOtpSent(false);
                    setAuthError(null);
                    setAuthNotice(null);
                  }}
                  className="text-emerald-400 hover:underline cursor-pointer"
                >
                  Back to Sign In
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
