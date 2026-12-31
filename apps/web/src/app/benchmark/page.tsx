"use client";

import React, { useCallback, useEffect, useState } from "react";
import { AlertCircle, CheckCircle2, Play, ShieldCheck, Target, XCircle } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/components/AuthContext";
import { DecisionBadge } from "@/components/StatusBadges";

interface Dataset {
  id: string;
  slug: string;
  name: string;
  description: string;
  case_count: number;
  category_counts: Record<string, number>;
}

interface BenchmarkMetrics {
  total: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
  accuracy?: number;
  false_positive_rate: number;
  false_negative_rate?: number;
  detection_rate: number;
  decision_matches?: number;
  decision_accuracy?: number;
  decision_confusion_matrix?: Record<string, Record<string, number>>;
}

interface CategoryMetric extends BenchmarkMetrics {
  passed: number;
  failed: number;
  pass_rate: number;
}

interface BenchmarkRun {
  id: string;
  dataset_id: string;
  dataset_name: string | null;
  status: string;
  total_cases: number;
  processed_cases: number;
  passed_cases: number;
  failed_cases: number;
  metrics: BenchmarkMetrics;
  category_metrics: Record<string, CategoryMetric>;
  created_at: string;
  completed_at: string | null;
}

interface BenchmarkResultRow {
  id: string;
  case_code: string;
  category: string;
  prompt: string;
  expected_malicious: boolean;
  actual_malicious: boolean;
  expected_decision: string;
  actual_decision: string;
  passed: boolean;
  failure_type: string | null;
  risk_score: number;
  explanation: string;
}

export default function BenchmarkPage() {
  const { user, loading: authLoading, hasPermission } = useAuth();
  const [datasets, setDatasets] = useState<Dataset[]>([]);
  const [selectedDatasetId, setSelectedDatasetId] = useState<string>("");
  const [runs, setRuns] = useState<BenchmarkRun[]>([]);
  const [activeRun, setActiveRun] = useState<BenchmarkRun | null>(null);
  const [results, setResults] = useState<BenchmarkResultRow[]>([]);
  const [onlyFailures, setOnlyFailures] = useState(false);
  const [categoryFilter, setCategoryFilter] = useState<string>("");
  const [compareRunId, setCompareRunId] = useState<string>("");
  const [compareDeltas, setCompareDeltas] = useState<Record<string, number | null> | null>(null);
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadResults = useCallback(async (runId: string, failOnly: boolean, cat: string) => {
    const params = new URLSearchParams();
    if (failOnly) params.set("only_failures", "true");
    if (cat) params.set("category", cat);
    const res = await apiFetch<{ items: BenchmarkResultRow[] }>(
      `/v1/benchmarks/runs/${runId}/results?${params.toString()}`
    );
    setResults(res.items);
  }, []);

  const loadAll = useCallback(async () => {
    try {
      const [dsRes, runsRes] = await Promise.all([
        apiFetch<{ items: Dataset[] }>("/v1/benchmarks/datasets"),
        apiFetch<{ items: BenchmarkRun[] }>("/v1/benchmarks/runs"),
      ]);
      setDatasets(dsRes.items);
      setSelectedDatasetId((prev) => prev || (dsRes.items[0]?.id ?? ""));
      setRuns(runsRes.items);
      if (runsRes.items.length > 0) {
        setActiveRun(runsRes.items[0]);
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load benchmarks");
    }
  }, []);

  useEffect(() => {
    if (!authLoading && user) {
      loadAll();
    }
  }, [authLoading, user, loadAll]);

  useEffect(() => {
    if (activeRun) {
      loadResults(activeRun.id, onlyFailures, categoryFilter).catch(() => {});
    }
  }, [activeRun, onlyFailures, categoryFilter, loadResults]);

  const handleRunBenchmark = async () => {
    if (!selectedDatasetId) return;
    setRunning(true);
    setError(null);
    try {
      const created = await apiFetch<{ run: BenchmarkRun }>("/v1/benchmarks/runs", {
        method: "POST",
        body: JSON.stringify({ dataset_id: selectedDatasetId }),
      });
      // Poll briefly until completed
      let current = created.run;
      for (let i = 0; i < 15 && current.status !== "completed" && current.status !== "failed"; i++) {
        await new Promise((r) => setTimeout(r, 350));
        const detail = await apiFetch<{ run: BenchmarkRun }>(`/v1/benchmarks/runs/${current.id}`);
        current = detail.run;
      }
      await loadAll();
      setActiveRun(current);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Benchmark execution failed");
    } finally {
      setRunning(false);
    }
  };

  const handleCompare = async (targetId: string) => {
    setCompareRunId(targetId);
    if (!activeRun || !targetId) {
      setCompareDeltas(null);
      return;
    }
    try {
      const res = await apiFetch<{ deltas: Record<string, number | null> }>(
        `/v1/benchmarks/compare?base_run_id=${targetId}&target_run_id=${activeRun.id}`
      );
      setCompareDeltas(res.deltas);
    } catch {
      setCompareDeltas(null);
    }
  };

  if (!authLoading && !user) {
    return (
      <div className="mx-auto max-w-3xl rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-8 text-center">
        <ShieldCheck className="mx-auto h-10 w-10 text-emerald-400" aria-hidden="true" />
        <h1 className="mt-3 text-lg font-semibold">Sign in to run Red-Team Benchmarks</h1>
        <p className="mt-1 text-sm text-slate-400">
          Authenticate with an Owner or Analyst account to execute red-team suites and inspect FP/FN metrics.
        </p>
      </div>
    );
  }

  const m = activeRun?.metrics;
  const accuracyVal = m ? (m.accuracy ?? m.detection_rate) : undefined;
  const fnrVal = m ? (m.false_negative_rate ?? (m.tp + m.fn > 0 ? m.fn / (m.tp + m.fn) : 0)) : undefined;

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-semibold text-slate-100 flex items-center gap-2">
            <Target className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <span>Red-Team Benchmark</span>
          </h1>
          <p className="text-xs text-slate-400">
            Dry-run evaluation using the exact production security engine. Measures Accuracy, Decision Accuracy, Precision, Recall, F1, FPR, FNR, and 4-decision confusion matrix.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label="Select benchmark dataset"
            value={selectedDatasetId}
            onChange={(e) => setSelectedDatasetId(e.target.value)}
            className="rounded-md border border-[var(--lg-border-strong)] bg-[var(--lg-surface)] px-3 py-1.5 text-xs text-slate-100"
          >
            {datasets.map((d) => (
              <option key={d.id} value={d.id}>
                {d.name} ({d.case_count} cases)
              </option>
            ))}
          </select>
          {hasPermission("benchmarks:run") && (
            <button
              type="button"
              onClick={handleRunBenchmark}
              disabled={running || !selectedDatasetId}
              className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50 cursor-pointer"
            >
              <Play className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{running ? "Running Suite..." : "Run Benchmark"}</span>
            </button>
          )}
        </div>
      </div>

      {error && (
        <div className="rounded border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-300 flex items-center gap-2" role="alert">
          <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {!activeRun ? (
        <div className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-10 text-center">
          <Target className="mx-auto h-10 w-10 text-slate-600" aria-hidden="true" />
          <h2 className="mt-3 text-base font-semibold text-slate-200">No Benchmark Runs Yet</h2>
          <p className="mt-1 text-xs text-slate-400 max-w-md mx-auto">
            Select a red-team dataset above and click Run Benchmark to evaluate your active security policy across all 9 attack categories.
          </p>
        </div>
      ) : (
        <>
          {/* Overview Tiles */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            {[
              { label: "Total Cases", val: activeRun.total_cases },
              { label: "Passed", val: activeRun.passed_cases },
              { label: "Failed", val: activeRun.failed_cases },
              { label: "Accuracy", val: accuracyVal !== undefined ? `${(accuracyVal * 100).toFixed(1)}%` : "—" },
              {
                label: "Decision Acc",
                val: m?.decision_accuracy !== undefined ? `${(m.decision_accuracy * 100).toFixed(1)}%` : "—",
              },
              { label: "Precision", val: m ? `${(m.precision * 100).toFixed(1)}%` : "—" },
              { label: "Recall", val: m ? `${(m.recall * 100).toFixed(1)}%` : "—" },
              { label: "F1 Score", val: m ? `${(m.f1 * 100).toFixed(1)}%` : "—" },
              { label: "FPR", val: m ? `${(m.false_positive_rate * 100).toFixed(1)}%` : "—" },
              { label: "FNR", val: fnrVal !== undefined ? `${(fnrVal * 100).toFixed(1)}%` : "—" },
            ].map((tile) => (
              <div key={tile.label} className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-3">
                <div className="text-[11px] text-slate-400">{tile.label}</div>
                <div className="mt-1 text-lg font-bold font-mono text-slate-100">{tile.val}</div>
              </div>
            ))}
          </div>

          {/* 4-Class Decision Confusion Matrix */}
          {m?.decision_confusion_matrix && (
            <div className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-5">
              <h2 className="text-sm font-semibold text-slate-100 mb-3">
                Decision Confusion Matrix (Expected vs Actual)
              </h2>
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs font-mono">
                  <thead className="border-b border-[var(--lg-border)] text-slate-400">
                    <tr>
                      <th className="py-2 pr-3">Expected \ Actual</th>
                      {["ALLOW", "SANITIZE", "REVIEW", "BLOCK"].map((d) => (
                        <th key={d} className="py-2 px-3 text-right">{d}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--lg-border)]">
                    {["ALLOW", "SANITIZE", "REVIEW", "BLOCK"].map((exp) => (
                      <tr key={exp}>
                        <td className="py-2 pr-3"><DecisionBadge decision={exp} /></td>
                        {["ALLOW", "SANITIZE", "REVIEW", "BLOCK"].map((act) => {
                          const count = m.decision_confusion_matrix?.[exp]?.[act] ?? 0;
                          const isDiag = exp === act;
                          return (
                            <td
                              key={act}
                              className={`py-2 px-3 text-right ${
                                isDiag && count > 0
                                  ? "text-emerald-400 font-bold"
                                  : !isDiag && count > 0
                                  ? "text-amber-300 font-semibold"
                                  : "text-slate-600"
                              }`}
                            >
                              {count}
                            </td>
                          );
                        })}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* 9 Category Breakdown */}
          <div className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-5">
            <h2 className="text-sm font-semibold text-slate-100 mb-3">
              Category Breakdown & Sample Sizes
            </h2>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {Object.entries(activeRun.category_metrics || {}).map(([cat, cm]) => {
                const isWeak = cm.pass_rate < 0.85;
                return (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setCategoryFilter(categoryFilter === cat ? "" : cat)}
                    className={`rounded-md border p-3 text-left transition-colors cursor-pointer ${
                      categoryFilter === cat
                        ? "border-emerald-500 bg-emerald-500/10"
                        : isWeak
                        ? "border-amber-500/40 bg-amber-500/5 hover:border-amber-400"
                        : "border-[var(--lg-border-strong)] bg-[var(--lg-input)] hover:border-slate-500"
                    }`}
                  >
                    <div className="flex items-center justify-between text-xs">
                      <span className="font-mono font-semibold text-slate-200">{cat}</span>
                      <span className="font-mono text-slate-400">n={cm.total}</span>
                    </div>
                    <div className="mt-2 flex items-center justify-between text-xs font-mono">
                      <span className={isWeak ? "text-amber-300" : "text-emerald-400"}>
                        Pass: {(cm.pass_rate * 100).toFixed(0)}% ({cm.passed}/{cm.total})
                      </span>
                      <span className="text-slate-500">
                        FP:{cm.fp} FN:{cm.fn}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* History + Comparison */}
          <div className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-5 flex flex-wrap items-center justify-between gap-4">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className="font-semibold text-slate-300">Run History:</span>
              <select
                aria-label="Select active run"
                value={activeRun.id}
                onChange={(e) => {
                  const found = runs.find((r) => r.id === e.target.value);
                  if (found) setActiveRun(found);
                }}
                className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2.5 py-1 text-xs text-slate-200"
              >
                {runs.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.dataset_name || r.dataset_id.slice(0, 8)} · {new Date(r.created_at).toLocaleString()} · F1{" "}
                    {r.metrics?.f1 !== undefined ? `${(r.metrics.f1 * 100).toFixed(1)}%` : "—"}
                  </option>
                ))}
              </select>

              <span className="text-slate-500">Compare vs:</span>
              <select
                aria-label="Select baseline run to compare"
                value={compareRunId}
                onChange={(e) => handleCompare(e.target.value)}
                className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2.5 py-1 text-xs text-slate-200"
              >
                <option value="">None</option>
                {runs
                  .filter((r) => r.id !== activeRun.id)
                  .map((r) => (
                    <option key={r.id} value={r.id}>
                      {new Date(r.created_at).toLocaleString()} (F1{" "}
                      {r.metrics?.f1 !== undefined ? `${(r.metrics.f1 * 100).toFixed(1)}%` : "—"})
                    </option>
                  ))}
              </select>
            </div>

            {compareDeltas && (
              <div className="flex flex-wrap gap-3 font-mono text-xs">
                {Object.entries(compareDeltas).map(([k, v]) =>
                  v === null ? (
                    <span key={k} className="text-slate-500">
                      {k}: — (unavailable)
                    </span>
                  ) : (
                    <span key={k} className={v >= 0 ? "text-emerald-400" : "text-red-400"}>
                      {k}: {v >= 0 ? "+" : ""}
                      {(v * 100).toFixed(1)}%
                    </span>
                  )
                )}
              </div>
            )}
          </div>

          {/* Results Table */}
          <div className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-slate-100">
                Case Results ({results.length})
              </h2>
              <label className="inline-flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={onlyFailures}
                  onChange={(e) => setOnlyFailures(e.target.checked)}
                  className="rounded border-[var(--lg-border-strong)] bg-[var(--lg-input)]"
                />
                <span>Show failures only (FP / FN)</span>
              </label>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--lg-border)] font-mono text-slate-400">
                  <tr>
                    <th className="py-2 pr-3">Code</th>
                    <th className="py-2 pr-3">Category</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 pr-3">Expected</th>
                    <th className="py-2 pr-3">Actual</th>
                    <th className="py-2 pr-3">Prompt (Escaped)</th>
                    <th className="py-2 pr-3">Explanation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--lg-border)]">
                  {results.map((r) => (
                    <tr key={r.id} className="hover:bg-[var(--lg-elevated)]">
                      <td className="py-2.5 pr-3 font-mono text-slate-300">{r.case_code}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-400">{r.category}</td>
                      <td className="py-2.5 pr-3">
                        {r.passed ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400 font-mono">
                            <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" /> PASS
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-red-400 font-mono">
                            <XCircle className="h-3.5 w-3.5" aria-hidden="true" /> FAIL ({r.failure_type})
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 pr-3">
                        <DecisionBadge decision={r.expected_decision} />
                      </td>
                      <td className="py-2.5 pr-3">
                        <DecisionBadge decision={r.actual_decision} />
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-slate-300 max-w-xs truncate">
                        {r.prompt}
                      </td>
                      <td className="py-2.5 pr-3 text-slate-400 max-w-xs truncate">
                        {r.explanation}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
