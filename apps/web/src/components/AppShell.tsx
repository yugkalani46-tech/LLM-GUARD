"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import {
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
  { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { href: "/playground", label: "Playground", icon: FlaskConical },
  { href: "/benchmark", label: "Benchmark", icon: Target },
  { href: "/policies", label: "Policies", icon: Lock },
  { href: "/threats", label: "Threats", icon: Radar },
  { href: "/events", label: "Events", icon: FileText },
];

const SECONDARY_NAV = [
  { href: "/docs-api", label: "API Docs", icon: BookOpen },
  { href: "/settings", label: "Settings", icon: Settings },
];

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { user, workspace, logout, loading } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [theme, setTheme] = useState<"dark" | "light">("dark");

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

  useEffect(() => {
    if (!mobileOpen) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setMobileOpen(false);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [mobileOpen]);

  const renderDrawerLinks = (items: typeof PRIMARY_NAV) =>
    items.map((item) => {
      const active = pathname === item.href;
      const Icon = item.icon;
      return (
        <Link
          key={item.href}
          href={item.href}
          aria-current={active ? "page" : undefined}
          onClick={() => setMobileOpen(false)}
          className={`flex items-center gap-3 rounded-xl px-3.5 py-2.5 text-sm font-medium transition-all ${
            active
              ? "lg-accent-pill border shadow-sm"
              : "lg-text-muted border border-transparent hover:bg-[var(--lg-elevated)] hover:text-[var(--lg-text)]"
          }`}
        >
          <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{item.label}</span>
        </Link>
      );
    });

  return (
    <div className="lg-canvas flex min-h-screen flex-col">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-[60] focus:rounded-md focus:bg-emerald-500 focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:text-slate-950"
      >
        Skip to main content
      </a>

      {/* Full-Width Modern Floating Top Command Bar */}
      <header className="lg-header sticky top-0 z-40 border-b">
        <div className="mx-auto flex h-16 max-w-[1400px] items-center justify-between gap-3 px-4 sm:px-6">
          {/* Brand */}
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              className="lg-text-muted rounded-xl border border-[var(--lg-border)] p-2 hover:bg-[var(--lg-elevated)] xl:hidden cursor-pointer"
            >
              <Menu className="h-4 w-4" />
            </button>

            <Link href="/" className="group flex items-center gap-2.5">
              <div className="lg-glow-pulse flex h-9 w-9 shrink-0 items-center justify-center rounded-xl border border-emerald-500/40 bg-gradient-to-br from-emerald-500/25 via-teal-500/15 to-cyan-500/20 text-emerald-500 transition-transform group-hover:scale-105">
                <ShieldCheck className="h-4.5 w-4.5" aria-hidden="true" />
              </div>
              <div className="leading-tight">
                <span className="hidden sm:inline lg-text-primary font-mono text-sm font-bold tracking-tight">{APP_RELEASE_LABEL}</span>
                <span className="inline sm:hidden lg-text-primary font-mono text-xs font-bold">v{APP_VERSION}</span>
                {workspace && (
                  <div className="lg-text-subtle max-w-[140px] truncate text-[10px] font-medium">
                    {workspace.name}
                  </div>
                )}
              </div>
            </Link>
          </div>

          {/* Center Floating Pill Nav (Desktop) */}
          <nav
            aria-label="Primary Navigation"
            className="lg-nav-dock hidden items-center gap-1 rounded-full border p-1 xl:flex"
          >
            {PRIMARY_NAV.map((item) => {
              const active = pathname === item.href;
              const Icon = item.icon;
              return (
                <Link
                  key={item.href}
                  href={item.href}
                  aria-current={active ? "page" : undefined}
                  className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-3 py-1.5 text-xs font-semibold transition-all duration-150 ${
                    active
                      ? "bg-gradient-to-r from-emerald-500 to-teal-500 text-slate-950 shadow-sm shadow-emerald-500/30"
                      : "lg-text-muted hover:bg-[var(--lg-elevated)] hover:text-[var(--lg-text)]"
                  }`}
                >
                  <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                  <span>{item.label}</span>
                </Link>
              );
            })}
            <Link
              href="/docs-api"
              aria-current={pathname === "/docs-api" ? "page" : undefined}
              className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-3 py-1.5 text-xs font-semibold transition-all duration-150 ${
                pathname === "/docs-api"
                  ? "bg-gradient-to-r from-emerald-500 to-teal-500 text-slate-950 shadow-sm shadow-emerald-500/30"
                  : "lg-text-muted hover:bg-[var(--lg-elevated)] hover:text-[var(--lg-text)]"
              }`}
            >
              <BookOpen className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span>Docs</span>
            </Link>
          </nav>

          {/* Right Controls */}
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={toggleTheme}
              aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
              className="lg-elevated lg-text-secondary inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-medium transition-colors hover:border-emerald-500/40 cursor-pointer"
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

            <Link
              href="/settings"
              aria-label="Settings"
              className={`hidden rounded-full border p-2 transition-colors sm:inline-flex ${
                pathname === "/settings"
                  ? "lg-accent-pill"
                  : "lg-elevated lg-text-muted hover:border-emerald-500/40 hover:text-[var(--lg-text)]"
              }`}
            >
              <Settings className="h-3.5 w-3.5" aria-hidden="true" />
            </Link>

            {loading ? (
              <span className="lg-text-subtle hidden text-xs sm:inline">...</span>
            ) : user ? (
              <div className="flex items-center gap-2">
                <div className="lg-elevated hidden items-center gap-2 rounded-full border px-3 py-1 text-xs md:flex">
                  <span className="lg-live-dot h-1.5 w-1.5 rounded-full bg-emerald-500" aria-hidden="true" />
                  <span className="lg-text-secondary max-w-[140px] truncate">{user.email}</span>
                  <span className="lg-accent-pill rounded-full border px-1.5 py-0.5 font-mono text-[9px] font-bold uppercase">
                    {user.role}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={logout}
                  aria-label="Sign Out"
                  className="lg-elevated lg-text-secondary inline-flex items-center gap-1.5 rounded-full border px-3 py-1.5 text-xs font-medium hover:border-red-500/40 hover:text-red-400 cursor-pointer"
                >
                  <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                  <span className="hidden sm:inline">Sign Out</span>
                </button>
              </div>
            ) : (
              <Link
                href="/login"
                className="lg-btn-hover inline-flex items-center gap-1.5 rounded-full bg-gradient-to-r from-emerald-500 to-teal-400 px-4 py-1.5 text-xs font-bold text-slate-950 cursor-pointer"
              >
                <LogIn className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Sign In</span>
              </Link>
            )}
          </div>
        </div>
      </header>

      {/* Mobile / Tablet Slide-Over Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex xl:hidden">
          <div className="fixed inset-0 bg-black/60 backdrop-blur-xs" onClick={() => setMobileOpen(false)} />
          <aside className="lg-sidebar relative z-10 flex w-72 flex-col border-r shadow-2xl">
            <div className="lg-border flex h-16 items-center justify-between border-b px-4">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-5 w-5 text-emerald-500" aria-hidden="true" />
                <span className="lg-text-primary text-sm font-bold">LLM Guard</span>
                <span className="lg-accent-pill rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold">
                  v{APP_VERSION}
                </span>
              </div>
              <button
                type="button"
                onClick={() => setMobileOpen(false)}
                aria-label="Close navigation menu"
                className="lg-text-muted rounded-lg p-1.5 hover:bg-[var(--lg-elevated)] cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>
            <nav className="flex-1 space-y-1 p-3" aria-label="Mobile Navigation">
              {renderDrawerLinks(PRIMARY_NAV)}
              <div className="lg-border my-3 border-t" />
              {renderDrawerLinks(SECONDARY_NAV)}
            </nav>
            <div className="lg-border border-t p-3">
              <div className="lg-elevated rounded-xl border p-3">
                <div className="flex items-center gap-2 text-xs font-semibold lg-text-primary">
                  <span className="lg-live-dot h-2 w-2 rounded-full bg-emerald-500" aria-hidden="true" />
                  <span>Zero-Trust Shield</span>
                </div>
                <div className="lg-text-subtle mt-1 font-mono text-[10px]">
                  ML 2.3.0-ml · 27 Langs · PG + Redis
                </div>
              </div>
            </div>
          </aside>
        </div>
      )}

      {/* Full-Width Main Workspace */}
      <main
        id="main-content"
        tabIndex={-1}
        className="mx-auto w-full max-w-[1400px] flex-1 px-4 py-6 sm:px-6 lg:py-8 focus:outline-none"
      >
        <PageTransition key={pathname}>{children}</PageTransition>
      </main>
    </div>
  );
}
