"use client";

import React, { useEffect, useState } from "react";
import { AlertCircle, Radar, ShieldCheck } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/components/AuthContext";
import { SeverityBadge } from "@/components/StatusBadges";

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
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!authLoading && user) {
      Promise.all([
        apiFetch<{ items: ThreatCategory[] }>("/v1/threats/categories"),
        apiFetch<{ items: ThreatPattern[] }>("/v1/threats/patterns"),
      ])
        .then(([c, p]) => {
          setCategories(c.items);
          setPatterns(p.items);
        })
        .catch((err: unknown) => {
          setError(err instanceof Error ? err.message : "Failed to load threat intelligence");
        });
    }
  }, [authLoading, user]);

  if (!authLoading && !user) {
    return (
      <div className="lg-hero mx-auto max-w-3xl rounded-3xl border p-10 text-center">
        <ShieldCheck className="mx-auto h-10 w-10 text-emerald-500" aria-hidden="true" />
        <h1 className="lg-text-primary mt-3 text-lg font-bold">Sign in to view Threat Detection</h1>
        <p className="lg-text-muted mt-1 text-xs">
          Inspect live detector hits, category severity, and rule telemetry in your workspace.
        </p>
      </div>
    );
  }

  const filteredPatterns = selectedCat
    ? patterns.filter((p) => p.category === selectedCat)
    : patterns;

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="lg-hero rounded-2xl border p-5 sm:p-6">
        <h1 className="lg-text-primary flex items-center gap-2 text-xl font-bold tracking-tight">
          <Radar className="h-5 w-5 text-emerald-500" aria-hidden="true" />
          <span>Threat Detection &amp; Investigation</span>
        </h1>
        <p className="lg-text-muted mt-1 text-xs">
          Explore all 9 threat categories, live hit counts, average risk scores, and triggered detector rules.
        </p>
      </div>

      {error && (
        <div className="flex items-center gap-2 rounded-xl border border-red-500/35 bg-red-500/10 p-3 text-xs text-red-400" role="alert">
          <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      <div className="grid gap-3.5 sm:grid-cols-2 lg:grid-cols-3">
        {categories.map((c) => (
          <button
            key={c.category}
            type="button"
            onClick={() => setSelectedCat(selectedCat === c.category ? "" : c.category)}
            className={`lg-card-hover rounded-2xl border p-4 text-left cursor-pointer ${
              selectedCat === c.category
                ? "lg-accent-pill"
                : "lg-surface"
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="lg-text-primary text-sm font-semibold">{c.label}</span>
              <SeverityBadge severity={c.default_severity} />
            </div>
            <p className="lg-text-muted mt-1.5 text-xs leading-relaxed">{c.description}</p>
            <div className="lg-border lg-text-secondary mt-3 flex items-center justify-between border-t pt-2.5 font-mono text-xs">
              <span>Events: {c.event_count}</span>
              <span>Avg Risk: {c.avg_risk_score}</span>
            </div>
          </button>
        ))}
      </div>

      <div className="lg-surface space-y-3 rounded-2xl border p-5">
        <div className="flex items-center justify-between">
          <h2 className="lg-text-primary text-sm font-bold">
            Triggered Detector Patterns {selectedCat ? `(${selectedCat})` : "(All)"}
          </h2>
          {selectedCat && (
            <button
              type="button"
              onClick={() => setSelectedCat("")}
              className="text-xs font-medium text-emerald-500 hover:underline cursor-pointer"
            >
              Clear filter
            </button>
          )}
        </div>

        {filteredPatterns.length === 0 ? (
          <div className="lg-text-subtle py-8 text-center text-xs">
            No detector patterns triggered yet. Run inspections in the Playground or API to observe live patterns.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="lg-border lg-text-muted border-b font-mono">
                <tr>
                  <th className="py-2 pr-3">Rule ID</th>
                  <th className="py-2 pr-3">Detector</th>
                  <th className="py-2 pr-3">Category</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Hits</th>
                  <th className="py-2 pr-3">Avg Risk</th>
                  <th className="py-2 pr-3">Explanation</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--lg-border)]">
                {filteredPatterns.map((p) => (
                  <tr key={p.rule_id} className="transition-colors hover:bg-[var(--lg-elevated)]">
                    <td className="py-2.5 pr-3 font-mono font-semibold text-emerald-500">{p.rule_id}</td>
                    <td className="lg-text-secondary py-2.5 pr-3 font-mono">{p.detector}</td>
                    <td className="lg-text-muted py-2.5 pr-3 font-mono">{p.category}</td>
                    <td className="py-2.5 pr-3"><SeverityBadge severity={p.severity} /></td>
                    <td className="lg-text-primary py-2.5 pr-3 font-mono">{p.hits}</td>
                    <td className="lg-text-primary py-2.5 pr-3 font-mono">{p.avg_risk_score}</td>
                    <td className="lg-text-muted max-w-md py-2.5 pr-3">{p.sample_explanation}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
