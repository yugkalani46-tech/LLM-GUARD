"use client";

import React, { useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { useRouter } from "next/navigation";
import {
  ArrowRight,
  BookOpen,
  FileText,
  FlaskConical,
  LayoutDashboard,
  Lock,
  LogIn,
  Moon,
  Radar,
  Search,
  Settings,
  Shield,
  Sun,
  Target,
} from "lucide-react";

interface CommandItem {
  id: string;
  label: string;
  group: string;
  keywords: string;
  icon: React.ComponentType<{ className?: string }>;
  action: () => void;
}

export function CommandPalette({
  open,
  onClose,
  theme,
  onToggleTheme,
}: {
  open: boolean;
  onClose: () => void;
  theme: "dark" | "light";
  onToggleTheme: () => void;
}) {
  const router = useRouter();
  const [query, setQuery] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const items = useMemo<CommandItem[]>(
    () => [
      { id: "home", label: "Overview", group: "Navigate", keywords: "landing gate home", icon: Shield, action: () => router.push("/") },
      { id: "dashboard", label: "Dashboard", group: "Navigate", keywords: "analytics charts kpi telemetry", icon: LayoutDashboard, action: () => router.push("/dashboard") },
      { id: "playground", label: "Playground", group: "Navigate", keywords: "test prompt analyze attack", icon: FlaskConical, action: () => router.push("/playground") },
      { id: "events", label: "Events & Reviews", group: "Navigate", keywords: "logs audit queue review", icon: FileText, action: () => router.push("/events") },
      { id: "threats", label: "Threat Matrix", group: "Navigate", keywords: "rules categories attacks", icon: Radar, action: () => router.push("/threats") },
      { id: "benchmark", label: "Benchmark", group: "Navigate", keywords: "red team confusion matrix eval", icon: Target, action: () => router.push("/benchmark") },
      { id: "policies", label: "Policies", group: "Navigate", keywords: "thresholds rules enforce", icon: Lock, action: () => router.push("/policies") },
      { id: "docs", label: "API Docs", group: "Navigate", keywords: "sdk openai proxy curl rest", icon: BookOpen, action: () => router.push("/docs-api") },
      { id: "settings", label: "Settings", group: "Navigate", keywords: "api keys providers workspace backup", icon: Settings, action: () => router.push("/settings") },
      { id: "login", label: "Sign In / Account", group: "Account", keywords: "auth login signup otp", icon: LogIn, action: () => router.push("/login") },
      {
        id: "theme",
        label: theme === "dark" ? "Switch to Light theme" : "Switch to Dark theme",
        group: "Preferences",
        keywords: "color mode appearance dark light",
        icon: theme === "dark" ? Sun : Moon,
        action: onToggleTheme,
      },
    ],
    [router, theme, onToggleTheme]
  );

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items;
    return items.filter(
      (i) =>
        i.label.toLowerCase().includes(q) ||
        i.group.toLowerCase().includes(q) ||
        i.keywords.includes(q)
    );
  }, [items, query]);

  useEffect(() => {
    if (open) {
      setQuery("");
      setActiveIndex(0);
      window.setTimeout(() => inputRef.current?.focus(), 20);
    }
  }, [open]);

  useEffect(() => {
    if (activeIndex >= filtered.length) setActiveIndex(0);
  }, [filtered.length, activeIndex]);

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        onClose();
      } else if (e.key === "ArrowDown") {
        e.preventDefault();
        setActiveIndex((prev) => (filtered.length ? (prev + 1) % filtered.length : 0));
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        setActiveIndex((prev) => (filtered.length ? (prev - 1 + filtered.length) % filtered.length : 0));
      } else if (e.key === "Enter" && filtered[activeIndex]) {
        e.preventDefault();
        filtered[activeIndex].action();
        onClose();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, filtered, activeIndex, onClose]);

  if (!open || typeof document === "undefined") return null;

  return createPortal(
    <div
      className="fixed inset-0 z-[90] flex items-start justify-center px-4 pt-[14vh]"
      role="dialog"
      aria-modal="true"
      aria-label="Command palette"
    >
      <div className="gate-overlay fixed inset-0 z-0" onClick={onClose} aria-hidden="true" />
      <div className="gate-floating relative z-20 w-full max-w-lg overflow-hidden rounded-2xl border">
        <div className="flex items-center gap-3 border-b border-[var(--lg-border)] px-4 py-3">
          <Search className="h-4 w-4 shrink-0 text-[var(--lg-text-muted)]" aria-hidden="true" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            placeholder="Jump to page or action…"
            className="w-full bg-transparent text-sm text-[var(--lg-text)] placeholder:text-[var(--lg-text-subtle)] focus:outline-none"
          />
          <kbd className="rounded-md border border-[var(--lg-border)] bg-[var(--lg-raised)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--lg-text-muted)]">
            ESC
          </kbd>
        </div>

        <ul className="max-h-80 overflow-y-auto p-2" role="listbox">
          {filtered.length === 0 ? (
            <li className="px-3 py-8 text-center text-sm text-[var(--lg-text-muted)]">
              No commands match “{query}”.
            </li>
          ) : (
            filtered.map((item, idx) => {
              const Icon = item.icon;
              const active = idx === activeIndex;
              return (
                <li key={item.id} role="option" aria-selected={active}>
                  <button
                    type="button"
                    onMouseEnter={() => setActiveIndex(idx)}
                    onClick={() => {
                      item.action();
                      onClose();
                    }}
                    className={`flex w-full items-center justify-between gap-3 rounded-lg px-3 py-2.5 text-left text-sm transition-colors cursor-pointer ${
                      active
                        ? "bg-[var(--lg-brand-soft)] text-[var(--lg-brand-text)]"
                        : "text-[var(--lg-text-secondary)] hover:bg-[var(--lg-raised)]"
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-3">
                      <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
                      <span className="truncate font-medium">{item.label}</span>
                    </span>
                    <span className="flex shrink-0 items-center gap-1.5 text-[11px] text-[var(--lg-text-subtle)]">
                      <span>{item.group}</span>
                      {active && <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />}
                    </span>
                  </button>
                </li>
              );
            })
          )}
        </ul>
      </div>
    </div>,
    document.body
  );
}
