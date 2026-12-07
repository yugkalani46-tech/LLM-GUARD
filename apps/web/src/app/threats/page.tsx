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
      <div className="mx-auto max-w-3xl rounded-lg border border-[#1F2630] bg-[#10141A] p-8 text-center">
        <ShieldCheck className="mx-auto h-10 w-10 text-emerald-400" aria-hidden="true" />
        <h1 className="mt-3 text-lg font-semibold">Sign in to view Threat Detection</h1>
      </div>
    );
  }

  const filteredPatterns = selectedCat
    ? patterns.filter((p) => p.category === selectedCat)
    : patterns;

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div>
        <h1 className="text-xl font-semibold text-slate-100 flex items-center gap-2">
          <Radar className="h-5 w-5 text-emerald-400" aria-hidden="true" />
          <span>Threat Detection & Investigation</span>
        </h1>
        <p className="text-xs text-slate-400">
          Explore the 9 threat categories, live hit counts, average risk scores, and triggered detector rules.
        </p>
      </div>

      {error && (
        <div className="rounded border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-300 flex items-center gap-2" role="alert">
          <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
        {categories.map((c) => (
          <button
            key={c.category}
            type="button"
            onClick={() => setSelectedCat(selectedCat === c.category ? "" : c.category)}
            className={`rounded-lg border p-4 text-left transition-colors cursor-pointer ${
              selectedCat === c.category
                ? "border-emerald-500 bg-emerald-500/10"
                : "border-[#1F2630] bg-[#10141A] hover:border-slate-500"
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-sm font-semibold text-slate-100">{c.label}</span>
              <SeverityBadge severity={c.default_severity} />
            </div>
            <p className="mt-1.5 text-xs text-slate-400 leading-relaxed">{c.description}</p>
            <div className="mt-3 flex items-center justify-between border-t border-[#1F2630] pt-2 font-mono text-xs text-slate-300">
              <span>Events: {c.event_count}</span>
              <span>Avg Risk: {c.avg_risk_score}</span>
            </div>
          </button>
        ))}
      </div>

      <div className="rounded-lg border border-[#1F2630] bg-[#10141A] p-5 space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-100">
            Triggered Detector Patterns {selectedCat ? `(${selectedCat})` : "(All)"}
          </h2>
          {selectedCat && (
            <button
              type="button"
              onClick={() => setSelectedCat("")}
              className="text-xs text-emerald-400 hover:underline cursor-pointer"
            >
              Clear filter
            </button>
          )}
        </div>

        {filteredPatterns.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-500">
            No detector patterns triggered yet. Run inspections in the Playground or API to observe live patterns.
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#1F2630] font-mono text-slate-400">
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
              <tbody className="divide-y divide-[#1F2630]">
                {filteredPatterns.map((p) => (
                  <tr key={p.rule_id} className="hover:bg-[#161B22]">
                    <td className="py-2.5 pr-3 font-mono text-emerald-400">{p.rule_id}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">{p.detector}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">{p.category}</td>
                    <td className="py-2.5 pr-3"><SeverityBadge severity={p.severity} /></td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200">{p.hits}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200">{p.avg_risk_score}</td>
                    <td className="py-2.5 pr-3 text-slate-400 max-w-md">{p.sample_explanation}</td>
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
