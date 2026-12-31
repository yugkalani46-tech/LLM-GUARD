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

const ROUTE_LABELS: Record<string, string> = {
  "/": "Overview",
  "/dashboard": "Analytics Center",
  "/playground": "Firewall Playground",
  "/benchmark": "Red-Team Benchmark",
  "/policies": "Security Policies",
  "/threats": "Threat Detection",
  "/events": "Security Event Logs",
  "/docs-api": "API Documentation",
  "/settings": "Workspace Settings",
  "/login": "Control Center Sign In",
};

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { user, workspace, login, register, verifyEmail, logout, loading } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [theme, setTheme] = useState<"dark" | "light">("dark");
  const [authModalOpen, setAuthModalOpen] = useState(false);

  useEffect(() => {
    try {
      const domTheme = document.documentElement.getAttribute("data-theme");
      const saved = window.localStorage.getItem("lg_theme");
      const resolved = saved === "light" || saved === "dark" ? saved : domTheme === "light" ? "light" : "dark";
      setTheme(resolved);
      document.documentElement.setAttribute("data-theme", resolved);
      document.documentElement.classList.toggle("dark", resolved === "dark");
      document.documentElement.classList.toggle("light", resolved === "light");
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
      document.documentElement.classList.toggle("light", next === "light");
      window.localStorage.setItem("lg_theme", next);
      document.cookie = `lg_theme=${next}; path=/; max-age=31536000; SameSite=Lax`;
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
          className={`group relative flex items-center gap-2.5 rounded-lg px-3 py-2 text-[13px] font-medium transition-all duration-150 ${
            active
              ? "lg-accent-pill border shadow-sm"
              : "lg-text-muted border border-transparent hover:border-[var(--lg-border)] hover:bg-[var(--lg-surface-hover)] hover:text-[var(--lg-text)]"
          }`}
        >
          {active && (
            <span
              aria-hidden="true"
              className="absolute left-0 top-1/2 h-4 w-0.5 -translate-y-1/2 rounded-r bg-emerald-500"
            />
          )}
          <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span className="truncate">{item.label}</span>
          {active && (
            <span
              aria-hidden="true"
              className="ml-auto h-1.5 w-1.5 rounded-full bg-emerald-400"
            />
          )}
        </Link>
      );
    });

  const currentLabel = ROUTE_LABELS[pathname] || "Console";

  return (
    <div className="lg-canvas flex min-h-screen">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[60] focus:rounded-md focus:bg-emerald-500 focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:text-slate-950"
      >
        Skip to main content
      </a>

      {/* Desktop Sidebar */}
      <aside className="lg-sidebar hidden w-64 shrink-0 flex-col border-r lg:flex">
        <div className="lg-border flex h-14 items-center gap-2.5 border-b px-4">
          <div className="lg-glow-pulse flex h-8 w-8 items-center justify-center rounded-lg border border-emerald-500/40 bg-gradient-to-br from-emerald-500/20 to-cyan-500/15 text-emerald-500">
            <ShieldCheck className="h-4 w-4" aria-hidden="true" />
          </div>
          <div className="min-w-0">
            <div className="lg-text-primary flex items-center gap-1.5 text-sm font-bold tracking-tight">
              <span>LLM Guard</span>
              <span className="lg-accent-pill rounded border px-1.5 py-0.5 font-mono text-[9px] font-semibold">
                v{APP_VERSION}
              </span>
            </div>
            <div className="lg-text-subtle font-mono text-[10px] tracking-wider uppercase">
              AI Security Firewall
            </div>
          </div>
        </div>

        <nav className="flex-1 space-y-1 p-3" aria-label="Primary Navigation">
          <div className="lg-text-subtle px-3 pb-1.5 pt-1 text-[10px] font-semibold uppercase tracking-[0.12em]">
            Command Center
          </div>
          {renderNavLinks(PRIMARY_NAV)}
        </nav>

        <div className="lg-border space-y-3 border-t p-3">
          <div className="space-y-1">
            <div className="lg-text-subtle px-3 pb-1 text-[10px] font-semibold uppercase tracking-[0.12em]">
              Developer &amp; Admin
            </div>
            {renderNavLinks(SECONDARY_NAV)}
          </div>

          <div className="lg-elevated rounded-xl border p-3">
            <div className="flex items-center gap-2">
              <span className="lg-live-dot h-2 w-2 rounded-full bg-emerald-500" aria-hidden="true" />
              <span className="lg-text-primary text-[11px] font-semibold">Zero-Trust Shield</span>
            </div>
            <div className="lg-text-subtle mt-1 font-mono text-[10px] leading-relaxed">
              ML 2.3.0-ml · 27 Langs
              <br />
              Fail-Closed · PG + Redis
            </div>
          </div>
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-xs" onClick={() => setMobileOpen(false)} />
          <aside className="lg-sidebar relative z-10 flex w-72 flex-col border-r shadow-2xl">
            <div className="lg-border flex h-14 items-center justify-between border-b px-4">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5 text-emerald-500" aria-hidden="true" />
                <span className="lg-text-primary text-sm font-bold">LLM Guard</span>
                <span className="lg-accent-pill rounded border px-1.5 py-0.5 font-mono text-[10px]">
                  v{APP_VERSION}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setMobileOpen(false)}
                aria-label="Close navigation menu"
                className="lg-text-muted rounded-md p-1.5 hover:bg-[var(--lg-elevated)] cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="flex-1 space-y-1 p-3" aria-label="Mobile Navigation">
              {renderNavLinks(PRIMARY_NAV)}
              <div className="lg-border my-3 border-t" />
              {renderNavLinks(SECONDARY_NAV)}
            </nav>
          </aside>
        </div>
      )}

      {/* Main Content Column */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="lg-header sticky top-0 z-30 flex h-14 items-center justify-between border-b px-4 backdrop-blur-md lg:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              className="lg-text-muted rounded-lg p-1.5 hover:bg-[var(--lg-elevated)] lg:hidden cursor-pointer"
            >
              <Menu className="h-5 w-5" />
            </button>
            <div className="flex min-w-0 items-center gap-2 text-xs">
              <Activity className="h-3.5 w-3.5 shrink-0 text-emerald-500" aria-hidden="true" />
              <span className="hidden sm:inline lg-text-primary font-mono font-semibold">{APP_RELEASE_LABEL}</span>
              <span className="inline sm:hidden lg-text-primary font-mono font-semibold">v{APP_VERSION}</span>
              <span className="lg-text-subtle hidden md:inline">/</span>
              <span className="lg-text-muted hidden truncate md:inline">{currentLabel}</span>
              {workspace && (
                <>
                  <span className="lg-text-subtle">/</span>
                  <span className="lg-accent-pill truncate rounded-full border px-2 py-0.5 text-[11px] font-medium">
                    {workspace.name}
                  </span>
                </>
              )}
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
              className="lg-elevated lg-text-secondary inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium transition-colors hover:border-emerald-500/40 cursor-pointer"
            >
              {theme === "dark" ? (
                <>
                  <Sun className="h-3.5 w-3.5 text-amber-400" aria-hidden="true" />
                  <span className="hidden sm:inline">Light</span>
                </>
              ) : (
                <>
                  <Moon className="h-3.5 w-3.5 text-indigo-500" aria-hidden="true" />
                  <span className="hidden sm:inline">Dark</span>
                </>
              )}
            </button>
            {loading ? (
              <span className="lg-text-subtle hidden text-xs sm:inline">Checking session...</span>
            ) : user ? (
              <div className="flex items-center gap-2">
                <div className="lg-elevated hidden items-center gap-2 rounded-lg border px-2.5 py-1 text-xs sm:flex">
                  <span className="lg-text-secondary max-w-[160px] truncate">{user.email}</span>
                  <span className="lg-accent-pill rounded border px-1.5 py-0.5 font-mono text-[10px] uppercase">
                    {user.role}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={logout}
                  className="lg-elevated lg-text-secondary inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-medium hover:border-emerald-500/40 cursor-pointer"
                >
                  <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Sign Out</span>
                </button>
              </div>
            ) : (
              <Link
                href="/login"
                className="lg-btn-hover inline-flex items-center gap-1.5 rounded-lg bg-gradient-to-r from-emerald-500 to-teal-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 cursor-pointer"
              >
                <LogIn className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Sign In</span>
              </Link>
            )}
          </div>
        </header>

        <main id="main-content" tabIndex={-1} className="flex-1 p-4 lg:p-6 focus:outline-none">
          <PageTransition key={pathname}>{children}</PageTransition>
        </main>
      </div>

      {/* Sign In / Register Modal */}
      {authModalOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
          aria-labelledby="auth-modal-title"
        >
          <div className="lg-pop-in lg-surface w-full max-w-md rounded-2xl border p-6">
            <div className="mb-4 flex items-center justify-between">
              <h2 id="auth-modal-title" className="lg-text-primary text-base font-semibold">
                {authMode === "login"
                  ? "Sign in to LLM Guard"
                  : authMode === "register"
                  ? "Create Workspace Account"
                  : "Verify Email OTP"}
              </h2>
              <button
                type="button"
                onClick={() => setAuthModalOpen(false)}
                aria-label="Close sign in dialog"
                className="lg-text-muted rounded-md p-1 hover:bg-[var(--lg-elevated)] cursor-pointer"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            {authError && (
              <div role="alert" className="mb-3 rounded-lg border border-red-500/30 bg-red-500/10 p-2.5 text-xs text-red-400">
                {authError}
              </div>
            )}
            {authSuccessTitle && (
              <div role="status" className="mb-3 rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-2.5 text-xs">
                <div className="font-semibold text-emerald-500">{authSuccessTitle}</div>
                {authNotice && <div className="lg-text-secondary mt-0.5">{authNotice}</div>}
              </div>
            )}
            {!authSuccessTitle && authNotice && (
              <div role="status" className="lg-accent-pill mb-3 rounded-lg border p-2.5 text-xs">
                {authNotice}
              </div>
            )}

            <form onSubmit={handleAuthSubmit} className="space-y-3">
              {authMode === "register" && (
                <>
                  <input
                    type="text"
                    required
                    placeholder="Full Name"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    className="lg-input w-full rounded-lg border px-3 py-2 text-sm focus:border-emerald-500 focus:outline-none"
                  />
                  <input
                    type="text"
                    placeholder="Workspace Name (optional)"
                    value={wsName}
                    onChange={(e) => setWsName(e.target.value)}
                    className="lg-input w-full rounded-lg border px-3 py-2 text-sm focus:border-emerald-500 focus:outline-none"
                  />
                </>
              )}
              <input
                type="email"
                required
                placeholder="Work Email"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                className="lg-input w-full rounded-lg border px-3 py-2 text-sm focus:border-emerald-500 focus:outline-none"
              />
              {authMode === "verify_otp" ? (
                <input
                  type="text"
                  required
                  maxLength={6}
                  placeholder="6-Digit OTP"
                  value={otpCode}
                  onChange={(e) => setOtpCode(e.target.value)}
                  className="lg-input w-full rounded-lg border px-3 py-2 font-mono text-sm tracking-widest focus:border-emerald-500 focus:outline-none"
                />
              ) : (
                <input
                  type="password"
                  required
                  placeholder="Password"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="lg-input w-full rounded-lg border px-3 py-2 text-sm focus:border-emerald-500 focus:outline-none"
                />
              )}
              <button
                type="submit"
                disabled={submitting}
                className="lg-btn-hover w-full rounded-lg bg-gradient-to-r from-emerald-500 to-teal-500 py-2.5 text-sm font-semibold text-slate-950 disabled:opacity-50 cursor-pointer"
              >
                {submitting
                  ? "Submitting..."
                  : authMode === "login"
                  ? "Sign In"
                  : authMode === "register"
                  ? "Create Account"
                  : "Verify OTP"}
              </button>
            </form>

            <div className="lg-text-muted mt-4 flex justify-between text-xs">
              <button
                type="button"
                onClick={() => setAuthMode(authMode === "login" ? "register" : "login")}
                className="text-emerald-500 hover:underline cursor-pointer"
              >
                {authMode === "login" ? "Need an account? Sign up" : "Already registered? Sign in"}
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
