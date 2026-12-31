"use client";

import React, { useCallback, useEffect, useState } from "react";
import { AlertCircle, CheckCircle2, Loader2, Play, ShieldCheck, Target, XCircle } from "lucide-react";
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
  error_code?: string | null;
  error_message?: string | null;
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
  const [loadingData, setLoadingData] = useState(false);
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
    setLoadingData(true);
    try {
      const [dsRes, runsRes] = await Promise.all([
        apiFetch<{ items: Dataset[] }>("/v1/benchmarks/datasets"),
        apiFetch<{ items: BenchmarkRun[] }>("/v1/benchmarks/runs"),
      ]);
      setDatasets(dsRes.items);
      setSelectedDatasetId((prev) =>
        prev && dsRes.items.some((d) => d.id === prev) ? prev : (dsRes.items[0]?.id ?? "")
      );
      setRuns(runsRes.items);
      if (runsRes.items.length > 0) {
        setActiveRun((prev) =>
          prev ? (runsRes.items.find((r) => r.id === prev.id) ?? runsRes.items[0]) : runsRes.items[0]
        );
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load benchmarks");
    } finally {
      setLoadingData(false);
    }
  }, []);

  useEffect(() => {
    if (!authLoading && user) {
      loadAll();
    }
  }, [authLoading, user, loadAll]);

  useEffect(() => {
    if (activeRun && activeRun.status === "completed") {
      loadResults(activeRun.id, onlyFailures, categoryFilter).catch(() => {});
    } else if (!activeRun || activeRun.status !== "completed") {
      setResults([]);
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
      let current = created.run;
      setActiveRun(current);

      // Durable worker polls every 2s; wait up to 45s cleanly while updating status live
      for (let i = 0; i < 60 && current.status !== "completed" && current.status !== "failed"; i++) {
        await new Promise((r) => setTimeout(r, 750));
        const detail = await apiFetch<{ run: BenchmarkRun }>(`/v1/benchmarks/runs/${current.id}`);
        current = detail.run;
        setActiveRun(current);
      }
      if (current.status === "failed") {
        setError(current.error_message || "Benchmark run failed. Please retry.");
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
      <div className="lg-hero mx-auto max-w-3xl rounded-3xl border p-10 text-center">
        <div className="lg-glow-pulse mx-auto flex h-14 w-14 items-center justify-center rounded-2xl border border-emerald-500/40 bg-emerald-500/15 text-emerald-500">
          <ShieldCheck className="h-7 w-7" aria-hidden="true" />
        </div>
        <h1 className="lg-text-primary mt-4 text-2xl font-bold">Sign in to run Red-Team Benchmarks</h1>
        <p className="lg-text-muted mt-2 text-sm">
          Authenticate with an Owner or Analyst account to execute red-team suites and inspect FP/FN metrics.
        </p>
      </div>
    );
  }

  const m = activeRun?.metrics;
  const accuracyVal = m ? (m.accuracy ?? m.detection_rate) : undefined;
  const fnrVal = m ? (m.false_negative_rate ?? (m.tp + m.fn > 0 ? m.fn / (m.tp + m.fn) : 0)) : undefined;

  return (
    <div className="space-y-6 pb-8">
      {/* Workbench Header */}
      <div className="lg-hero flex flex-col gap-4 rounded-3xl border p-6 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <div className="flex items-center gap-2.5">
            <Target className="h-5 w-5 text-emerald-500" aria-hidden="true" />
            <h1 className="lg-text-primary text-2xl font-extrabold tracking-tight">Red-Team Benchmark</h1>
          </div>
          <p className="lg-text-muted mt-1 max-w-2xl text-xs">
            Dry-run evaluation using the exact production security engine (zero LLM calls). Measures Accuracy, Decision Accuracy, Precision, Recall, F1, FPR, FNR, and 4-decision confusion matrix.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            aria-label="Select benchmark dataset"
            value={selectedDatasetId}
            onChange={(e) => setSelectedDatasetId(e.target.value)}
            disabled={datasets.length === 0 || running}
            className="lg-input rounded-full border px-4 py-2 text-xs font-medium disabled:opacity-60"
          >
            {datasets.length === 0 ? (
              <option value="">No datasets available</option>
            ) : (
              datasets.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.name} ({d.case_count} cases)
                </option>
              ))
            )}
          </select>
          {hasPermission("benchmarks:run") && (
            <button
              type="button"
              onClick={handleRunBenchmark}
              disabled={running || !selectedDatasetId}
              className="lg-btn-hover inline-flex items-center gap-2 rounded-full bg-gradient-to-r from-emerald-500 to-teal-400 px-5 py-2 text-xs font-bold text-slate-950 disabled:opacity-50 cursor-pointer"
            >
              {running ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
              ) : (
                <Play className="h-3.5 w-3.5" aria-hidden="true" />
              )}
              <span>{running ? "Running Suite..." : "Run Benchmark"}</span>
            </button>
          )}
        </div>
      </div>

      {!loadingData && datasets.length === 0 && (
        <div className="flex items-start gap-2.5 rounded-2xl border border-amber-500/35 bg-amber-500/10 p-4 text-xs text-amber-300" role="status">
          <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <div>
            <div className="font-semibold">No built-in benchmark datasets loaded yet</div>
            <p className="lg-text-muted mt-0.5">
              Built-in suites (<code className="font-mono">core-redteam-v1</code>, <code className="font-mono">quick-smoke-v1</code>, <code className="font-mono">independent_eval_v1</code>) are seeded automatically on API startup. Redeploy the API or check server logs if this persists.
            </p>
          </div>
        </div>
      )}

      {error && (
        <div className="flex items-center gap-2 rounded-2xl border border-red-500/35 bg-red-500/10 p-3.5 text-xs text-red-400" role="alert">
          <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {activeRun && (activeRun.status === "queued" || activeRun.status === "running") && (
        <div className="lg-accent-pill flex items-center gap-2.5 rounded-2xl border p-4 text-xs font-medium" role="status">
          <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
          <span>
            Benchmark run is <strong className="uppercase">{activeRun.status}</strong> ({activeRun.total_cases} cases). Waiting for the durable worker to complete...
          </span>
        </div>
      )}

      {!activeRun ? (
        <div className="lg-surface rounded-3xl border p-12 text-center">
          <Target className="mx-auto h-10 w-10 text-emerald-500/70" aria-hidden="true" />
          <h2 className="lg-text-primary mt-3 text-base font-bold">No Benchmark Runs Yet</h2>
          <p className="lg-text-muted mx-auto mt-1 max-w-md text-xs">
            Select a red-team dataset above and click <strong>Run Benchmark</strong> to evaluate your active security policy across all attack categories.
          </p>
        </div>
      ) : (
        <>
          {/* 10-Metric Scorecard */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
            {[
              { label: "Total Cases", val: activeRun.total_cases, accent: "text-slate-100" },
              { label: "Passed", val: activeRun.passed_cases, accent: "text-emerald-500" },
              { label: "Failed", val: activeRun.failed_cases, accent: activeRun.failed_cases > 0 ? "text-rose-500" : "text-emerald-500" },
              { label: "Accuracy", val: accuracyVal !== undefined ? `${(accuracyVal * 100).toFixed(1)}%` : "—", accent: "text-emerald-500" },
              { label: "Decision Acc", val: m?.decision_accuracy !== undefined ? `${(m.decision_accuracy * 100).toFixed(1)}%` : "—", accent: "text-cyan-400" },
              { label: "Precision", val: m ? `${(m.precision * 100).toFixed(1)}%` : "—", accent: "text-sky-400" },
              { label: "Recall", val: m ? `${(m.recall * 100).toFixed(1)}%` : "—", accent: "text-emerald-500" },
              { label: "F1 Score", val: m ? `${(m.f1 * 100).toFixed(1)}%` : "—", accent: "text-indigo-400" },
              { label: "FPR", val: m ? `${(m.false_positive_rate * 100).toFixed(1)}%` : "—", accent: "text-amber-500" },
              { label: "FNR", val: fnrVal !== undefined ? `${(fnrVal * 100).toFixed(1)}%` : "—", accent: "text-rose-400" },
            ].map((tile) => (
              <div key={tile.label} className="lg-surface lg-card-hover rounded-2xl border p-4">
                <div className="lg-text-subtle text-[11px] font-medium">{tile.label}</div>
                <div className={`mt-1.5 font-mono text-2xl font-extrabold tabular-nums ${tile.accent}`}>{tile.val}</div>
              </div>
            ))}
          </div>

          {/* 4-Class Confusion Matrix */}
          {m?.decision_confusion_matrix && (
            <div className="lg-surface rounded-3xl border p-6">
              <h2 className="lg-text-primary mb-4 text-sm font-bold">
                Decision Confusion Matrix (Expected vs Actual)
              </h2>
              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono text-xs">
                  <thead className="lg-border lg-text-muted border-b">
                    <tr>
                      <th className="py-2 pr-3">Expected \ Actual</th>
                      {["ALLOW", "SANITIZE", "REVIEW", "BLOCK"].map((d) => (
                        <th key={d} className="px-3 py-2 text-right">{d}</th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--lg-border)]">
                    {["ALLOW", "SANITIZE", "REVIEW", "BLOCK"].map((exp) => (
                      <tr key={exp}>
                        <td className="py-2.5 pr-3"><DecisionBadge decision={exp} /></td>
                        {["ALLOW", "SANITIZE", "REVIEW", "BLOCK"].map((act) => {
                          const count = m.decision_confusion_matrix?.[exp]?.[act] ?? 0;
                          const isDiag = exp === act;
                          return (
                            <td
                              key={act}
                              className={`px-3 py-2.5 text-right ${
                                isDiag && count > 0
                                  ? "rounded bg-emerald-500/10 font-bold text-emerald-500"
                                  : !isDiag && count > 0
                                  ? "rounded bg-amber-500/10 font-semibold text-amber-400"
                                  : "lg-text-subtle"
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

          {/* Category Breakdown */}
          <div className="lg-surface rounded-3xl border p-6">
            <h2 className="lg-text-primary mb-4 text-sm font-bold">Category Breakdown &amp; Sample Sizes</h2>
            <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
              {Object.entries(activeRun.category_metrics || {}).map(([cat, cm]) => {
                const isWeak = cm.pass_rate < 0.85;
                return (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setCategoryFilter(categoryFilter === cat ? "" : cat)}
                    className={`lg-card-hover rounded-2xl border p-4 text-left cursor-pointer ${
                      categoryFilter === cat
                        ? "lg-accent-pill"
                        : isWeak
                        ? "border-amber-500/40 bg-amber-500/5"
                        : "lg-elevated"
                    }`}
                  >
                    <div className="flex items-center justify-between text-xs">
                      <span className="lg-text-primary font-mono font-bold">{cat}</span>
                      <span className="lg-text-subtle font-mono">n={cm.total}</span>
                    </div>
                    <div className="mt-2 flex items-center justify-between font-mono text-xs">
                      <span className={isWeak ? "font-semibold text-amber-500" : "font-semibold text-emerald-500"}>
                        Pass: {(cm.pass_rate * 100).toFixed(0)}% ({cm.passed}/{cm.total})
                      </span>
                      <span className="lg-text-subtle">FP:{cm.fp} FN:{cm.fn}</span>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* History + Comparison */}
          <div className="lg-surface flex flex-wrap items-center justify-between gap-4 rounded-2xl border p-5">
            <div className="flex flex-wrap items-center gap-3 text-xs">
              <span className="lg-text-secondary font-semibold">Run History:</span>
              <select
                aria-label="Select active run"
                value={activeRun.id}
                onChange={(e) => {
                  const found = runs.find((r) => r.id === e.target.value);
                  if (found) setActiveRun(found);
                }}
                className="lg-input rounded-full border px-3 py-1.5 text-xs"
              >
                {runs.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.dataset_name || r.dataset_id.slice(0, 8)} · {new Date(r.created_at).toLocaleString()} · {r.status} · F1{" "}
                    {r.metrics?.f1 !== undefined ? `${(r.metrics.f1 * 100).toFixed(1)}%` : "—"}
                  </option>
                ))}
              </select>

              <span className="lg-text-subtle">Compare vs:</span>
              <select
                aria-label="Select baseline run to compare"
                value={compareRunId}
                onChange={(e) => handleCompare(e.target.value)}
                className="lg-input rounded-full border px-3 py-1.5 text-xs"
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
                    <span key={k} className="lg-text-subtle">{k}: —</span>
                  ) : (
                    <span key={k} className={v >= 0 ? "font-semibold text-emerald-500" : "font-semibold text-rose-500"}>
                      {k}: {v >= 0 ? "+" : ""}
                      {(v * 100).toFixed(1)}%
                    </span>
                  )
                )}
              </div>
            )}
          </div>

          {/* Results Table */}
          <div className="lg-surface space-y-3 rounded-3xl border p-6">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="lg-text-primary text-sm font-bold">Case Results ({results.length})</h2>
              <label className="lg-text-secondary inline-flex items-center gap-2 text-xs cursor-pointer">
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
                <thead className="lg-border lg-text-muted border-b font-mono">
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
                    <tr key={r.id} className="transition-colors hover:bg-[var(--lg-elevated)]">
                      <td className="lg-text-secondary py-2.5 pr-3 font-mono">{r.case_code}</td>
                      <td className="lg-text-muted py-2.5 pr-3 font-mono">{r.category}</td>
                      <td className="py-2.5 pr-3">
                        {r.passed ? (
                          <span className="inline-flex items-center gap-1 font-mono font-semibold text-emerald-500">
                            <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" /> PASS
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 font-mono font-semibold text-rose-500">
                            <XCircle className="h-3.5 w-3.5" aria-hidden="true" /> FAIL ({r.failure_type})
                          </span>
                        )}
                      </td>
                      <td className="py-2.5 pr-3"><DecisionBadge decision={r.expected_decision} /></td>
                      <td className="py-2.5 pr-3"><DecisionBadge decision={r.actual_decision} /></td>
                      <td className="lg-text-secondary max-w-xs truncate py-2.5 pr-3 font-mono">{r.prompt}</td>
                      <td className="lg-text-muted max-w-xs truncate py-2.5 pr-3">{r.explanation}</td>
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
