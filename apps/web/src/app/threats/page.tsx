"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import { Search, ShieldCheck } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/components/AuthContext";
import { SeverityBadge } from "@/components/ui/Badge";
import { Card } from "@/components/ui/Card";
import { Input } from "@/components/ui/Input";
import { PageHeader } from "@/components/ui/PageHeader";
import { EmptyState, ErrorState } from "@/components/ui/Skeleton";
import { TableShell, Th } from "@/components/ui/Table";

interface ThreatCategory {
  category: string;
  label: string;
  default_severity: string;
  description: string;
  event_count: number;
  avg_risk_score: number;
}

interface ThreatPattern {
  rule_id: string;
  detector: string;
  category: string;
  severity: string;
  hits: number;
  avg_risk_score: number;
  sample_explanation: string;
}

export default function ThreatsPage() {
  const { user, loading: authLoading } = useAuth();
  const [categories, setCategories] = useState<ThreatCategory[]>([]);
  const [patterns, setPatterns] = useState<ThreatPattern[]>([]);
  const [selectedCat, setSelectedCat] = useState<string>("");
  const [search, setSearch] = useState("");
  const [error, setError] = useState<string | null>(null);

  const load = () => {
    setError(null);
    Promise.all([
      apiFetch<{ items: ThreatCategory[] }>("/v1/threats/categories"),
      apiFetch<{ items: ThreatPattern[] }>("/v1/threats/patterns"),
    ])
      .then(([c, p]) => {
        setCategories(c.items);
        setPatterns(p.items);
      })
      .catch((err: unknown) => {
        setError(err instanceof Error ? err.message : "Failed to load threat telemetry");
      });
  };

  useEffect(() => {
    if (!authLoading && user) load();
  }, [authLoading, user]);

  const filteredPatterns = useMemo(() => {
    const q = search.trim().toLowerCase();
    return patterns.filter((p) => {
      if (selectedCat && p.category !== selectedCat) return false;
      if (!q) return true;
      return (
        p.rule_id.toLowerCase().includes(q) ||
        p.detector.toLowerCase().includes(q) ||
        p.category.toLowerCase().includes(q) ||
        p.sample_explanation.toLowerCase().includes(q)
      );
    });
  }, [patterns, selectedCat, search]);

  if (authLoading) {
    return <div className="lg-skeleton h-72 rounded-2xl border border-[var(--lg-border)]" aria-busy="true" aria-label="Loading threats" />;
  }

  if (!user) {
    return (
      <Card depth="floating" className="mx-auto max-w-xl py-12 text-center">
        <div className="lg-accent-pill mx-auto flex h-12 w-12 items-center justify-center rounded-xl border">
          <ShieldCheck className="h-6 w-6" aria-hidden="true" />
        </div>
        <h1 className="mt-5 text-xl font-bold text-[var(--lg-text)]">Sign in to view Threat Matrix</h1>
        <p className="mx-auto mt-2 max-w-md text-sm text-[var(--lg-text-muted)]">
          Inspect SQL-aggregated threat categories, severity counts, and matched rule patterns.
        </p>
        <Link href="/login" className="lg-btn-primary mt-6 inline-flex h-10 items-center rounded-lg px-5 text-sm font-semibold">
          Sign In
        </Link>
      </Card>
    );
  }

  return (
    <div className="space-y-8">
      <PageHeader
        eyebrow="Detection Telemetry"
        title="Threat Matrix"
        description="Filter workspace events by threat category and search triggered rule patterns across detectors."
        actions={
          <div className="relative w-full sm:w-64">
            <Search className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-[var(--lg-text-subtle)]" aria-hidden="true" />
            <Input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search rules…"
              className="pl-9"
              aria-label="Search threat rules"
            />
          </div>
        }
      />

      {error && <ErrorState message={error} onRetry={load} />}

      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() => setSelectedCat("")}
          className={`rounded-lg border px-3 py-1.5 text-xs font-semibold cursor-pointer ${
            selectedCat === ""
              ? "border-[var(--lg-brand)] bg-[var(--lg-brand-soft)] text-[var(--lg-brand-text)]"
              : "border-[var(--lg-border)] bg-[var(--lg-surface)] text-[var(--lg-text-muted)] hover:text-[var(--lg-text)]"
          }`}
        >
          All categories
        </button>
        {categories.map((c) => {
          const active = selectedCat === c.category;
          return (
            <button
              key={c.category}
              type="button"
              onClick={() => setSelectedCat(active ? "" : c.category)}
              className={`inline-flex items-center gap-2 rounded-lg border px-3 py-1.5 text-xs font-medium cursor-pointer ${
                active
                  ? "border-[var(--lg-brand)] bg-[var(--lg-brand-soft)] text-[var(--lg-brand-text)]"
                  : "border-[var(--lg-border)] bg-[var(--lg-surface)] text-[var(--lg-text-muted)] hover:border-[var(--lg-border-hover)] hover:text-[var(--lg-text)]"
              }`}
            >
              <span>{c.label}</span>
              <span className="font-mono text-[10px] opacity-80">{c.event_count}</span>
            </button>
          );
        })}
      </div>

      {filteredPatterns.length === 0 ? (
        <EmptyState
          title="No matching rule patterns"
          description="Try clearing your search or category filter, or run sample prompts in the Playground to generate events."
        />
      ) : (
        <TableShell>
          <thead>
            <tr>
              <Th>Rule ID</Th>
              <Th>Category</Th>
              <Th>Severity</Th>
              <Th>Hits</Th>
              <Th>Avg Risk</Th>
              <Th>Explanation</Th>
            </tr>
          </thead>
          <tbody className="divide-y divide-[var(--lg-border)]">
            {filteredPatterns.map((p) => (
              <tr key={`${p.rule_id}-${p.category}`} className="lg-row-hover">
                <td className="px-4 py-3 font-mono text-xs font-semibold text-[var(--lg-brand-text)]">
                  {p.rule_id}
                </td>
                <td className="px-4 py-3 text-xs text-[var(--lg-text-secondary)]">{p.category}</td>
                <td className="px-4 py-3">
                  <SeverityBadge severity={p.severity} />
                </td>
                <td className="px-4 py-3 font-mono text-xs tabular-nums text-[var(--lg-text)]">
                  {p.hits}
                </td>
                <td className="px-4 py-3 font-mono text-xs tabular-nums text-[var(--lg-text-muted)]">
                  {p.avg_risk_score.toFixed(1)}
                </td>
                <td className="max-w-xs px-4 py-3 text-xs text-[var(--lg-text-muted)]">
                  {p.sample_explanation}
                </td>
              </tr>
            ))}
          </tbody>
        </TableShell>
      )}
    </div>
  );
}
