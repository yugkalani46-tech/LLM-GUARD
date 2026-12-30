"use client";

import React, { useEffect, useState } from "react";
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
  Moon,
  Radar,
  Settings,
  Shield,
  ShieldCheck,
  Sun,
  Target,
  X,
} from "lucide-react";
import { useAuth } from "@/components/AuthContext";
import { PageTransition } from "@/components/MotionPrimitives";
import { APP_RELEASE_LABEL, APP_VERSION } from "@/lib/version";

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
  const { user, workspace, login, register, verifyEmail, logout, loading } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [authModalOpen, setAuthModalOpen] = useState(false);

  useEffect(() => {
    try {
      const saved = window.localStorage.getItem("lg_theme");
      if (saved === "light" || saved === "dark") {
        setTheme(saved);
        document.documentElement.setAttribute("data-theme", saved);
        document.documentElement.classList.toggle("dark", saved === "dark");
      }
    } catch {
      // Ignore storage access errors in restricted browsing contexts
    }
  }, []);

  const toggleTheme = () => {
    const next = theme === "dark" ? "light" : "dark";
    setTheme(next);
    try {
      document.documentElement.setAttribute("data-theme", next);
      document.documentElement.classList.toggle("dark", next === "dark");
      window.localStorage.setItem("lg_theme", next);
    } catch {
      // Ignore storage access errors
    }
  };
  const [authMode, setAuthMode] = useState<"login" | "register" | "verify_otp">("login");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [name, setName] = useState("");
  const [wsName, setWsName] = useState("");
  const [otpCode, setOtpCode] = useState("");
  const [authError, setAuthError] = useState<string | null>(null);
  const [authNotice, setAuthNotice] = useState<string | null>(null);
  const [authSuccessTitle, setAuthSuccessTitle] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!authModalOpen && !mobileOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setAuthModalOpen(false);
        setMobileOpen(false);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [authModalOpen, mobileOpen]);

  const handleAuthSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setAuthError(null);
    setAuthNotice(null);
    setAuthSuccessTitle(null);
    setSubmitting(true);
    try {
      if (authMode === "login") {
        await login(email, password);
        setAuthModalOpen(false);
      } else if (authMode === "register") {
        const res = await register(email, name, password, wsName);
        if (res.requiresVerification) {
          setAuthMode("verify_otp");
          setAuthNotice(res.message);
        } else {
          setAuthModalOpen(false);
        }
      } else {
        const msg = await verifyEmail(email, otpCode);
        setAuthMode("login");
        setOtpCode("");
        setPassword("");
        setAuthSuccessTitle("Account created successfully!");
        setAuthNotice(msg || "Your email has been verified. Sign in below to continue.");
      }
    } catch (err: unknown) {
      setAuthError(err instanceof Error ? err.message : "Authentication failed");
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
          aria-current={active ? "page" : undefined}
          onClick={() => setMobileOpen(false)}
          className={`group flex items-center gap-2.5 rounded-md px-3 py-2 text-sm font-medium transition-all duration-150 ${
            active
              ? "bg-emerald-500/10 text-emerald-400 border border-emerald-500/25 shadow-sm shadow-emerald-950/30"
              : "text-slate-400 hover:bg-[#161B22] hover:text-slate-100 hover:translate-x-0.5 border border-transparent"
          }`}
        >
          <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{item.label}</span>
        </Link>
      );
    });

  return (
    <div className="flex min-h-screen bg-[#090B0E] text-slate-100">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[60] focus:rounded-md focus:bg-emerald-500 focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:text-slate-950"
      >
        Skip to main content
      </a>
      {/* Desktop Sidebar */}
      <aside className="hidden w-64 shrink-0 flex-col border-r border-[#1F2630] bg-[#0D1015] lg:flex">
        <div className="flex h-14 items-center gap-2.5 border-b border-[#1F2630] px-4">
          <div className="lg-glow-pulse flex h-8 w-8 items-center justify-center rounded-md bg-emerald-500/15 border border-emerald-500/30 text-emerald-400">
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-slate-100">LLM Guard</div>
            <div className="text-[11px] font-mono text-slate-500">v{APP_VERSION} · FIREWALL</div>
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
                <span className="rounded bg-emerald-500/10 px-1.5 py-0.5 font-mono text-[10px] text-emerald-400">
                  v{APP_VERSION}
                </span>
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
              <span className="hidden sm:inline font-mono text-slate-200">{APP_RELEASE_LABEL}</span>
              <span className="inline sm:hidden font-mono text-slate-200">v{APP_VERSION}</span>
              {workspace && (
                <>
                  <span className="text-slate-600">/</span>
                  <span className="font-medium text-slate-200">{workspace.name}</span>
                </>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
              className="rounded-md border border-[#1F2630] bg-[#10141A] p-1.5 text-slate-400 transition-colors hover:border-emerald-500/40 hover:text-slate-100 cursor-pointer"
            >
              {theme === "dark" ? <Sun className="h-3.5 w-3.5" aria-hidden="true" /> : <Moon className="h-3.5 w-3.5" aria-hidden="true" />}
            </button>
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
              <div className="flex items-center gap-2">
                <Link
                  href="/login"
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 transition-colors cursor-pointer"
                >
                  <LogIn className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Sign In</span>
                </Link>
              </div>
            )}
          </div>
        </header>

        <main id="main-content" tabIndex={-1} className="flex-1 p-4 lg:p-6 focus:outline-none">
          <PageTransition key={pathname}>{children}</PageTransition>
        </main>
      </div>

      {/* Sign In / Register Modal */}
      {authModalOpen && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4" role="dialog" aria-modal="true" aria-labelledby="auth-modal-title">
          <div className="lg-pop-in w-full max-w-md rounded-lg border border-[#1F2630] bg-[#10141A] p-6 shadow-xl">
            <div className="flex items-center justify-between mb-4">
              <h2 id="auth-modal-title" className="text-base font-semibold text-slate-100">
                {authMode === "login"
                  ? "Sign in to LLM Guard"
                  : authMode === "register"
                  ? "Create Workspace Account"
                  : "Verify Email OTP"}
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
              <div
                className="lg-pop-in mb-4 rounded-lg border border-emerald-400/45 bg-emerald-500/15 p-3 text-xs text-emerald-100"
                role="status"
                aria-live="polite"
              >
                {authSuccessTitle && (
                  <div className="mb-0.5 text-sm font-semibold text-emerald-200">{authSuccessTitle}</div>
                )}
                <div>{authNotice}</div>
              </div>
            )}

            <form onSubmit={handleAuthSubmit} className="space-y-3">
              {authMode === "register" && (
                <>
                  <div>
                    <label htmlFor="modal-auth-name" className="block text-xs font-medium text-slate-300 mb-1">Full Name</label>
                    <input
                      id="modal-auth-name"
                      type="text"
                      required
                      value={name}
                      onChange={(e) => setName(e.target.value)}
                      className="w-full rounded-md border border-[#2D3748] bg-[#090B0E] px-3 py-2 text-sm text-slate-100 transition-colors focus:border-emerald-500"
                    />
                  </div>
                  <div>
                    <label htmlFor="modal-auth-ws" className="block text-xs font-medium text-slate-300 mb-1">Workspace Name</label>
                    <input
                      id="modal-auth-ws"
                      type="text"
                      value={wsName}
                      onChange={(e) => setWsName(e.target.value)}
                      placeholder="Acme Security Ops"
                      className="w-full rounded-md border border-[#2D3748] bg-[#090B0E] px-3 py-2 text-sm text-slate-100 transition-colors focus:border-emerald-500"
                    />
                  </div>
                </>
              )}
              <div>
                <label htmlFor="modal-auth-email" className="block text-xs font-medium text-slate-300 mb-1">Email</label>
                <input
                  id="modal-auth-email"
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full rounded-md border border-[#2D3748] bg-[#090B0E] px-3 py-2 text-sm text-slate-100 transition-colors focus:border-emerald-500"
                />
              </div>
              {authMode === "verify_otp" ? (
                <div>
                  <label htmlFor="modal-auth-otp" className="block text-xs font-medium text-slate-300 mb-1">6-Digit OTP</label>
                  <input
                    id="modal-auth-otp"
                    type="text"
                    required
                    inputMode="numeric"
                    pattern="\d{6}"
                    maxLength={6}
                    value={otpCode}
                    onChange={(e) => setOtpCode(e.target.value.replace(/\D/g, "").slice(0, 6))}
                    className="w-full rounded-md border border-[#2D3748] bg-[#090B0E] px-3 py-2 text-sm text-slate-100 font-mono tracking-widest transition-colors focus:border-emerald-500"
                  />
                </div>
              ) : (
                <div>
                  <label htmlFor="modal-auth-password" className="block text-xs font-medium text-slate-300 mb-1">Password</label>
                  <input
                    id="modal-auth-password"
                    type="password"
                    required
                    minLength={authMode === "register" ? 8 : 6}
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    className="w-full rounded-md border border-[#2D3748] bg-[#090B0E] px-3 py-2 text-sm text-slate-100 transition-colors focus:border-emerald-500"
                  />
                </div>
              )}
              <button
                type="submit"
                disabled={submitting}
                className="lg-btn-hover w-full rounded-md bg-emerald-500 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50 cursor-pointer"
              >
                {submitting
                  ? "Processing..."
                  : authMode === "login"
                  ? "Sign In"
                  : authMode === "register"
                  ? "Send Verification OTP"
                  : "Verify OTP & Create Account"}
              </button>
            </form>

            <div className="mt-4 text-center text-xs text-slate-400">
              {authMode === "login" ? (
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
              ) : (
                <button
                  type="button"
                  onClick={() => {
                    setAuthMode("login");
                    setAuthError(null);
                    setAuthNotice(null);
                  }}
                  className="text-emerald-400 hover:underline cursor-pointer"
                >
                  Already have an account? Sign in
                </button>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
