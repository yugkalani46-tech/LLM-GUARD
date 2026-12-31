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
  PanelLeftClose,
  PanelLeftOpen,
  Radar,
  Search,
  Settings,
  Shield,
  Sun,
  Target,
  X,
} from "lucide-react";
import { useAuth } from "@/components/AuthContext";
import { PageTransition } from "@/components/MotionPrimitives";
import { CommandPalette } from "@/components/CommandPalette";
import { APP_RELEASE_LABEL, APP_VERSION } from "@/lib/version";

interface NavItem {
  href: string;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}

const NAV_GROUPS: { title: string; items: NavItem[] }[] = [
  {
    title: "Monitor",
    items: [
      { href: "/", label: "Overview", icon: Shield },
      { href: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
      { href: "/events", label: "Events", icon: FileText },
      { href: "/threats", label: "Threats", icon: Radar },
    ],
  },
  {
    title: "Defense",
    items: [
      { href: "/playground", label: "Playground", icon: FlaskConical },
      { href: "/benchmark", label: "Benchmark", icon: Target },
      { href: "/policies", label: "Policies", icon: Lock },
    ],
  },
  {
    title: "System",
    items: [
      { href: "/docs-api", label: "API Docs", icon: BookOpen },
      { href: "/settings", label: "Settings", icon: Settings },
    ],
  },
];

const ROUTE_TITLES: Record<string, string> = {
  "/": "Overview",
  "/dashboard": "Analytics Dashboard",
  "/events": "Events & Review Queue",
  "/threats": "Threat Intelligence",
  "/playground": "Firewall Playground",
  "/benchmark": "Red-Team Benchmark",
  "/policies": "Security Policies",
  "/docs-api": "API Documentation",
  "/settings": "Workspace Settings",
  "/login": "Sign In",
};

function GateMark({ className = "h-4 w-4" }: { className?: string }) {
  return (
    <svg viewBox="0 0 24 24" fill="none" className={className} aria-hidden="true">
      <path d="M5 20V9a7 7 0 0 1 14 0v11" stroke="currentColor" strokeWidth="2.1" strokeLinecap="round" />
      <path d="M9 20V10a3 3 0 0 1 6 0v10" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" opacity="0.72" />
      <path d="M6.5 14h11" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" />
    </svg>
  );
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { user, workspace, logout, loading } = useAuth();
  const [mobileOpen, setMobileOpen] = useState(false);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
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
      if (window.localStorage.getItem("lg_sidebar_collapsed") === "1") {
        setSidebarCollapsed(true);
      }
    } catch {
      // Ignore storage errors
    }
  }, []);

  // Global Ctrl+K / Cmd+K command palette shortcut
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  // Close mobile drawer on Escape
  useEffect(() => {
    if (!mobileOpen) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMobileOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [mobileOpen]);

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
      // Ignore storage errors
    }
  };

  const toggleSidebar = () => {
    setSidebarCollapsed((prev) => {
      const next = !prev;
      try {
        window.localStorage.setItem("lg_sidebar_collapsed", next ? "1" : "0");
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  };

  const currentTitle = ROUTE_TITLES[pathname] || "LLM Guard";

  const renderNavGroups = (onNavigate?: () => void) => (
    <div className="space-y-6">
      {NAV_GROUPS.map((group) => (
        <div key={group.title} className="space-y-1">
          <div className="px-3 pb-1 font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-[var(--lg-text-subtle)]">
            {group.title}
          </div>
          {group.items.map((item) => {
            const active = pathname === item.href;
            const Icon = item.icon;
            return (
              <Link
                key={item.href}
                href={item.href}
                aria-current={active ? "page" : undefined}
                onClick={onNavigate}
                className={`group relative flex min-h-[38px] items-center gap-2.5 rounded-lg px-3 py-1.5 text-sm font-medium transition-all duration-150 ${
                  active
                    ? "bg-[var(--lg-brand-soft)] text-[var(--lg-brand-text)]"
                    : "text-[var(--lg-text-muted)] hover:bg-[var(--lg-raised)] hover:text-[var(--lg-text)]"
                }`}
              >
                {active && (
                  <span
                    className="absolute left-0 top-1.5 bottom-1.5 w-[3px] rounded-r-full bg-[var(--lg-brand)]"
                    aria-hidden="true"
                  />
                )}
                <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                <span className="truncate">{item.label}</span>
              </Link>
            );
          })}
        </div>
      ))}
    </div>
  );

  const isLanding = pathname === "/";

  return (
    <div className="gate-backdrop relative flex min-h-screen w-full overflow-x-hidden">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-3 focus:top-3 focus:z-[95] focus:rounded-lg focus:bg-[var(--lg-brand)] focus:px-3 focus:py-2 focus:text-xs focus:font-semibold focus:text-[var(--lg-brand-fg)]"
      >
        Skip to main content
      </a>

      {/* Collapsible Desktop Sidebar (hidden on landing so hero breathes edge-to-edge on wide screens? Keep persistent nav accessible!) */}
      <aside
        aria-label="Sidebar Navigation"
        className={`gate-nav hidden transition-transform duration-200 ease-out lg:fixed lg:inset-y-0 lg:left-0 lg:z-30 lg:flex lg:w-[236px] lg:flex-col lg:border-r ${
          sidebarCollapsed ? "lg:-translate-x-full lg:pointer-events-none" : "lg:translate-x-0"
        }`}
      >
        <div className="flex h-16 shrink-0 items-center justify-between gap-2 border-b border-[var(--lg-border)] px-4">
          <Link href="/" className="flex min-w-0 items-center gap-2.5">
            <div className="lg-brand-badge flex h-8 w-8 shrink-0 items-center justify-center rounded-lg">
              <GateMark className="h-4.5 w-4.5" />
            </div>
            <div className="min-w-0 leading-none">
              <div className="truncate font-mono text-[11px] font-bold tracking-tight text-[var(--lg-text)]">
                {APP_RELEASE_LABEL}
              </div>
              <div className="mt-1 truncate text-[10px] text-[var(--lg-text-subtle)]">
                Security Gate
              </div>
            </div>
          </Link>
          <button
            type="button"
            onClick={toggleSidebar}
            aria-label="Collapse sidebar"
            title="Collapse sidebar"
            className="inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg text-[var(--lg-text-muted)] hover:bg-[var(--lg-raised)] hover:text-[var(--lg-text)] cursor-pointer"
          >
            <PanelLeftClose className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <nav aria-label="Primary Navigation" className="flex-1 overflow-y-auto px-3 py-5">
          {renderNavGroups()}
        </nav>

        <div className="shrink-0 space-y-2.5 border-t border-[var(--lg-border)] p-3">
          {workspace && (
            <div className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-raised)] px-3 py-2">
              <div className="font-mono text-[9px] font-semibold uppercase tracking-wider text-[var(--lg-text-subtle)]">
                Workspace
              </div>
              <div className="mt-0.5 truncate text-xs font-semibold text-[var(--lg-text)]" title={workspace.name}>
                {workspace.name}
              </div>
            </div>
          )}
          <button
            type="button"
            onClick={() => setPaletteOpen(true)}
            className="flex h-9 w-full items-center justify-between rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] px-2.5 text-xs text-[var(--lg-text-muted)] hover:border-[var(--lg-border-hover)] hover:text-[var(--lg-text)] cursor-pointer"
          >
            <span className="inline-flex items-center gap-2">
              <Search className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Quick jump</span>
            </span>
            <kbd className="rounded border border-[var(--lg-border)] bg-[var(--lg-raised)] px-1.5 py-0.5 font-mono text-[10px]">
              Ctrl K
            </kbd>
          </button>
        </div>
      </aside>

      {/* Main Column */}
      <div
        className={`flex min-h-screen min-w-0 flex-1 flex-col transition-[padding] duration-200 ease-out ${
          sidebarCollapsed ? "lg:pl-0" : "lg:pl-[236px]"
        }`}
      >
        {/* Glass Sticky Top Header */}
        <header className="gate-nav sticky top-0 z-20 flex h-16 shrink-0 items-center justify-between gap-3 border-b px-3 sm:px-5 lg:px-8">
          <div className="flex min-w-0 items-center gap-2.5">
            <button
              type="button"
              onClick={() => setMobileOpen(true)}
              aria-label="Open navigation menu"
              className="lg-btn-secondary inline-flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border lg:hidden cursor-pointer"
            >
              <Menu className="h-4 w-4" aria-hidden="true" />
            </button>

            {sidebarCollapsed && (
              <button
                type="button"
                onClick={toggleSidebar}
                aria-label="Expand sidebar"
                title="Expand sidebar"
                className="lg-btn-secondary hidden h-9 w-9 shrink-0 items-center justify-center rounded-lg border lg:inline-flex cursor-pointer"
              >
                <PanelLeftOpen className="h-4 w-4" aria-hidden="true" />
              </button>
            )}

            <Link href="/" className="flex min-w-0 items-center gap-2 lg:hidden">
              <div className="lg-brand-badge flex h-7 w-7 shrink-0 items-center justify-center rounded-lg">
                <GateMark className="h-4 w-4" />
              </div>
              <span className="hidden sm:inline truncate font-mono text-xs font-bold tracking-tight text-[var(--lg-text)]">{APP_RELEASE_LABEL}</span>
              <span className="inline sm:hidden font-mono text-xs font-bold text-[var(--lg-text)]">v{APP_VERSION}</span>
            </Link>

            <div className="hidden min-w-0 items-center gap-2 lg:flex">
              <span className="font-mono text-[11px] text-[var(--lg-text-subtle)]">llm-guard</span>
              <span className="text-xs text-[var(--lg-text-subtle)]">/</span>
              <span className="truncate text-sm font-semibold text-[var(--lg-text)]">{currentTitle}</span>
            </div>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              aria-label="Open command palette"
              className="lg-btn-secondary hidden h-9 items-center gap-2 rounded-lg border px-3 text-xs sm:inline-flex lg:hidden cursor-pointer"
            >
              <Search className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Search</span>
            </button>

            <button
              type="button"
              onClick={toggleTheme}
              aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
              className="lg-btn-secondary inline-flex h-9 items-center gap-1.5 rounded-lg border px-3 text-xs font-medium cursor-pointer"
            >
              {theme === "dark" ? (
                <>
                  <Sun className="h-3.5 w-3.5 text-[var(--lg-sanitize)]" aria-hidden="true" />
                  <span className="hidden sm:inline">Light</span>
                </>
              ) : (
                <>
                  <Moon className="h-3.5 w-3.5 text-[var(--lg-brand)]" aria-hidden="true" />
                  <span className="hidden sm:inline">Dark</span>
                </>
              )}
            </button>

            {loading ? (
              <span className="px-2 text-xs text-[var(--lg-text-subtle)]">…</span>
            ) : user ? (
              <div className="flex items-center gap-2">
                <div className="hidden items-center gap-2 rounded-lg border border-[var(--lg-border)] bg-[var(--lg-raised)] px-2.5 py-1.5 text-xs md:flex">
                  <span className="max-w-[150px] truncate text-[var(--lg-text-secondary)]" title={user.email}>
                    {user.email}
                  </span>
                  <span className="lg-accent-pill rounded-md border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase">
                    {user.role}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={logout}
                  aria-label="Sign Out"
                  className="lg-btn-secondary inline-flex h-9 items-center gap-1.5 rounded-lg border px-3 text-xs font-medium hover:text-[var(--lg-block-fg)] cursor-pointer"
                >
                  <LogOut className="h-3.5 w-3.5" aria-hidden="true" />
                  <span className="hidden sm:inline">Sign Out</span>
                </button>
              </div>
            ) : (
              <Link
                href="/login"
                className="lg-btn-primary inline-flex h-9 items-center gap-1.5 rounded-lg px-3.5 text-xs font-semibold cursor-pointer"
              >
                <LogIn className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Sign In</span>
              </Link>
            )}
          </div>
        </header>

        {/* Main Content */}
        <main
          id="main-content"
          tabIndex={-1}
          className={`mx-auto w-full max-w-[1280px] flex-1 focus:outline-none ${
            isLanding ? "px-4 py-6 sm:px-6 lg:px-8" : "px-4 py-6 sm:px-6 lg:px-8 lg:py-8"
          }`}
        >
          <PageTransition key={pathname}>{children}</PageTransition>
        </main>
      </div>

      {/* Mobile Drawer (closes automatically on selection) */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden" role="dialog" aria-modal="true" aria-label="Navigation menu">
          <div className="gate-overlay fixed inset-0" onClick={() => setMobileOpen(false)} aria-hidden="true" />
          <aside className="gate-nav lg-drawer-in relative z-10 flex w-72 max-w-[84vw] flex-col border-r shadow-2xl">
            <div className="flex h-16 items-center justify-between border-b border-[var(--lg-border)] px-4">
              <div className="flex min-w-0 items-center gap-2.5">
                <div className="lg-brand-badge flex h-7 w-7 shrink-0 items-center justify-center rounded-lg">
                  <GateMark className="h-4 w-4" />
                </div>
                <span className="truncate font-mono text-xs font-bold text-[var(--lg-text)]">LLM Guard v{APP_VERSION}</span>
              </div>
              <button
                type="button"
                onClick={() => setMobileOpen(false)}
                aria-label="Close navigation menu"
                className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-[var(--lg-text-muted)] hover:bg-[var(--lg-raised)] cursor-pointer"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
            <nav className="flex-1 overflow-y-auto px-3 py-4" aria-label="Mobile Navigation">
              {renderNavGroups(() => setMobileOpen(false))}
            </nav>
            {workspace && (
              <div className="border-t border-[var(--lg-border)] p-3">
                <div className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-raised)] px-3 py-2">
                  <div className="font-mono text-[9px] uppercase text-[var(--lg-text-subtle)]">Workspace</div>
                  <div className="mt-0.5 truncate text-xs font-semibold text-[var(--lg-text)]">{workspace.name}</div>
                </div>
              </div>
            )}
          </aside>
        </div>
      )}

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        theme={theme}
        onToggleTheme={toggleTheme}
      />
    </div>
  );
}
