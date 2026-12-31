"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import {
  Activity,
  AlertCircle,
  ArrowDownRight,
  ArrowUpRight,
  BarChart3,
  Calendar,
  Download,
  EyeOff,
  FileSpreadsheet,
  FileText,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { apiFetch, apiFetchRaw } from "@/lib/api";
import { useAuth } from "@/components/AuthContext";
import { DecisionBadge, SeverityBadge } from "@/components/StatusBadges";
import { PageTransition, SkeletonCard } from "@/components/MotionPrimitives";
import {
  ActivityPatternsData,
  BenchmarkTrendItem,
  CategoryTrendsData,
  DashboardCharts,
  DistributionData,
  TimeseriesPoint,
} from "@/components/DashboardCharts";

interface DeltaValue {
  abs: number;
  pct: number | null;
}

interface SummaryData {
  has_live_data: boolean;
  requests_analyzed: number;
  events_total: number;
  input_events_count: number;
  output_events_count: number;
  chat_events_count?: number;
  threats_detected: number;
  blocked_count: number;
  sanitized_count: number;
  review_count: number;
  pending_reviews: number;
  sensitive_data_incidents_prevented: number;
  detection_rate_pct: number;
  avg_latency_ms: number;
  min_latency_ms?: number;
  max_latency_ms?: number;
  deltas?: Record<string, DeltaValue>;
  period?: { range: string; start: string; end: string; granularity: string; days: number };
  last_benchmark: {
    id: string;
    completed_at: string | null;
    f1: number | null;
    precision: number | null;
    recall: number | null;
  } | null;
}

interface EventRow {
  id: string;
  request_id: string;
  direction: string;
  decision: string;
  severity: string;
  primary_category: string;
  overall_risk_score: number;
  redacted_excerpt: string;
  created_at: string;
}

interface StatusData {
  firewall: string;
  engine: string;
  api: string;
  engine_version: string;
  provider: string;
  last_benchmark_at: string | null;
}

type RangeKey = "24h" | "7d" | "30d" | "90d" | "custom";

function DeltaChip({ delta, invertGood = false }: { delta?: DeltaValue; invertGood?: boolean }) {
  if (!delta) return null;
  const pct = delta.pct;
  if (pct === null || delta.abs === 0) {
    return <span className="text-[10px] font-mono text-slate-500">0% vs prev</span>;
  }
  const positive = delta.abs > 0;
  const good = invertGood ? !positive : positive;
  const cls = good ? "text-emerald-400" : "text-amber-400";
  return (
    <span className={`inline-flex items-center gap-0.5 text-[10px] font-mono ${cls}`}>
      {positive ? <ArrowUpRight className="h-3 w-3" aria-hidden="true" /> : <ArrowDownRight className="h-3 w-3" aria-hidden="true" />}
      <span className="sr-only">{positive ? "increase of " : "decrease of "}</span>
      {Math.abs(pct).toFixed(1)}% vs prev
    </span>
  );
}

export default function DashboardPage() {
  const { user, loading: authLoading } = useAuth();
  const [rangeKey, setRangeKey] = useState<RangeKey>("30d");
  const [customStart, setCustomStart] = useState("");
  const [customEnd, setCustomEnd] = useState("");

  const [summary, setSummary] = useState<SummaryData | null>(null);
  const [dist, setDist] = useState<DistributionData | null>(null);
  const [series, setSeries] = useState<TimeseriesPoint[]>([]);
  const [patterns, setPatterns] = useState<ActivityPatternsData | null>(null);
  const [catTrends, setCatTrends] = useState<CategoryTrendsData | null>(null);
  const [benchTrends, setBenchTrends] = useState<BenchmarkTrendItem[]>([]);
  const [recentEvents, setRecentEvents] = useState<EventRow[]>([]);
  const [sysStatus, setSysStatus] = useState<StatusData | null>(null);

  const [loading, setLoading] = useState(false);
  const [exporting, setExporting] = useState<"xlsx" | "pdf" | null>(null);
  const [showGraphs, setShowGraphs] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const reqGenRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);

  const buildQueryString = useCallback(() => {
    if (rangeKey === "custom") {
      if (!customStart || !customEnd) return null;
      return `start_date=${encodeURIComponent(customStart)}&end_date=${encodeURIComponent(customEnd)}`;
    }
    return `range=${encodeURIComponent(rangeKey)}`;
  }, [rangeKey, customStart, customEnd]);

  const loadDashboard = useCallback(async () => {
    const qs = buildQueryString();
    if (!qs) {
      setError("Please select both start and end dates for a custom range.");
      return;
    }
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;
    const gen = ++reqGenRef.current;

    setLoading(true);
    setError(null);
    try {
      const sig = { signal: controller.signal };
      const [statusRes, sumRes, distRes, tsRes, patRes, catRes, benchRes, evRes] = await Promise.all([
        apiFetch<StatusData>("/status", { token: null, ...sig }),
        apiFetch<SummaryData>(`/v1/analytics/summary?${qs}`, sig),
        apiFetch<DistributionData>(`/v1/analytics/distributions?${qs}`, sig),
        apiFetch<{ series: TimeseriesPoint[] }>(`/v1/analytics/timeseries?${qs}`, sig),
        apiFetch<ActivityPatternsData>(`/v1/analytics/activity-patterns?${qs}`, sig),
        apiFetch<CategoryTrendsData>(`/v1/analytics/category-trends?${qs}`, sig),
        apiFetch<{ items: BenchmarkTrendItem[] }>("/v1/analytics/benchmark-trends?limit=20", sig),
        apiFetch<{ items: EventRow[] }>("/v1/events?limit=10", sig),
      ]);
      if (gen !== reqGenRef.current) return;
      setSysStatus(statusRes);
      setSummary(sumRes);
      setDist(distRes);
      setSeries(tsRes.series);
      setPatterns(patRes);
      setCatTrends(catRes);
      setBenchTrends(benchRes.items);
      setRecentEvents(evRes.items);
    } catch (err: unknown) {
      if (controller.signal.aborted || gen !== reqGenRef.current) return;
      setError(err instanceof Error ? err.message : "Failed to load dashboard telemetry");
    } finally {
      if (gen === reqGenRef.current) {
        setLoading(false);
      }
    }
  }, [buildQueryString]);

  useEffect(() => {
    return () => abortRef.current?.abort();
  }, []);

  useEffect(() => {
    if (!authLoading && user && rangeKey !== "custom") {
      loadDashboard();
    }
  }, [authLoading, user, rangeKey, loadDashboard]);

  const handleExport = async (format: "xlsx" | "pdf") => {
    const qs = buildQueryString();
    if (!qs) {
      setError("Please select both start and end dates before exporting.");
      return;
    }
    setExporting(format);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetchRaw(`/v1/analytics/export/${format}?${qs}`, { method: "GET" });
      if (!res.ok) {
        const body = await res.json().catch(() => ({}));
        throw new Error(body?.error?.message || `Export failed (HTTP ${res.status})`);
      }
      const blob = await res.blob();
      const cd = res.headers.get("content-disposition") || "";
      const match = cd.match(/filename="?([^";]+)"?/i);
      const rawName = match ? match[1] : `llm_guard_report.${format}`;
      const filename = rawName.replace(/[^a-zA-Z0-9._-]/g, "_") || `llm_guard_report.${format}`;
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
      setNotice(`Downloaded ${filename} (redacted, workspace-scoped).`);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : `Failed to export ${format.toUpperCase()} report.`);
    } finally {
      setExporting(null);
    }
  };

  if (!authLoading && !user) {
    return (
      <PageTransition className="mx-auto max-w-4xl">
        <div className="lg-hero relative overflow-hidden rounded-3xl border p-8 text-center sm:p-10">
          <div aria-hidden="true" className="lg-grid-overlay pointer-events-none absolute inset-0 opacity-60" />
          <div className="relative space-y-5">
            <div className="lg-glow-pulse mx-auto flex h-14 w-14 items-center justify-center rounded-2xl border border-emerald-500/40 bg-emerald-500/15 text-emerald-500">
              <ShieldCheck className="h-7 w-7" aria-hidden="true" />
            </div>
            <div>
              <h1 className="lg-text-primary text-2xl font-extrabold tracking-tight">
                Analytics Center
              </h1>
              <p className="lg-text-muted mx-auto mt-2 max-w-lg text-sm">
                Workspace telemetry, interactive charts, and redacted Excel/PDF reports are protected by authentication and RBAC.
              </p>
            </div>
            <div className="mx-auto grid max-w-2xl grid-cols-1 gap-3 text-left sm:grid-cols-3">
              <div className="lg-surface rounded-2xl border p-4">
                <div className="font-mono text-[10px] font-semibold uppercase text-emerald-500">KPIs</div>
                <div className="lg-text-primary mt-1 text-sm font-bold">10 Live Metrics</div>
                <div className="lg-text-subtle mt-0.5 text-xs">With previous-period deltas</div>
              </div>
              <div className="lg-surface rounded-2xl border p-4">
                <div className="font-mono text-[10px] font-semibold uppercase text-sky-500">Charts</div>
                <div className="lg-text-primary mt-1 text-sm font-bold">10 Recharts Views</div>
                <div className="lg-text-subtle mt-0.5 text-xs">24h / 7d / 30d / 90d / custom</div>
              </div>
              <div className="lg-surface rounded-2xl border p-4">
                <div className="font-mono text-[10px] font-semibold uppercase text-amber-500">Exports</div>
                <div className="lg-text-primary mt-1 text-sm font-bold">XLSX &amp; Vector PDF</div>
                <div className="lg-text-subtle mt-0.5 text-xs">8-sheet workbook · redacted</div>
              </div>
            </div>
            <Link
              href="/login"
              className="lg-btn-hover inline-flex items-center rounded-xl bg-gradient-to-r from-emerald-500 to-teal-500 px-6 py-2.5 text-sm font-semibold text-slate-950"
            >
              Sign In to Console
            </Link>
          </div>
        </div>
      </PageTransition>
    );
  }

  const kpis: { label: string; val: string | number; sub?: string; delta?: DeltaValue; invertGood?: boolean }[] = [
    {
      label: "Unique Requests",
      val: summary?.requests_analyzed ?? 0,
      sub: "Distinct request IDs",
      delta: summary?.deltas?.requests_analyzed,
    },
    {
      label: "Inspection Events",
      val: summary?.events_total ?? 0,
      sub: `${summary?.input_events_count ?? 0} in · ${summary?.output_events_count ?? 0} out`,
      delta: summary?.deltas?.events_total,
    },
    {
      label: "Threats Detected",
      val: summary?.threats_detected ?? 0,
      delta: summary?.deltas?.threats_detected,
    },
    {
      label: "Blocked Requests",
      val: summary?.blocked_count ?? 0,
      delta: summary?.deltas?.blocked_count,
    },
    {
      label: "Sanitized Requests",
      val: summary?.sanitized_count ?? 0,
      delta: summary?.deltas?.sanitized_count,
    },
    {
      label: "Review Required",
      val: summary?.review_count ?? 0,
      delta: summary?.deltas?.review_count,
    },
    {
      label: "Sensitive Prevented",
      val: summary?.sensitive_data_incidents_prevented ?? 0,
      sub: "PII & secrets",
      delta: summary?.deltas?.sensitive_data_incidents_prevented,
    },
    {
      label: "Detection Rate",
      val: `${summary?.detection_rate_pct ?? 0}%`,
      delta: summary?.deltas?.detection_rate_pct,
    },
    {
      label: "Avg Latency",
      val: `${summary?.avg_latency_ms ?? 0} ms`,
      delta: summary?.deltas?.avg_latency_ms,
      invertGood: true,
    },
    {
      label: "Pending Reviews",
      val: summary?.pending_reviews ?? 0,
      sub: "Current queue",
    },
  ];

  return (
    <PageTransition className="mx-auto max-w-7xl space-y-6 pb-8">
      {/* Header + Export Controls */}
      <div className="lg-hero flex flex-col gap-4 rounded-3xl border p-6 lg:flex-row lg:items-center lg:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="lg-text-primary text-2xl font-extrabold tracking-tight">Security Analytics Center</h1>
            {summary && (
              <span className="lg-accent-pill rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold">
                {summary.has_live_data ? "LIVE TELEMETRY" : "NO EVENTS IN RANGE"}
              </span>
            )}
          </div>
          <p className="lg-text-muted mt-1 text-xs">
            SQL-aggregated workspace firewall metrics. Distinct request IDs are tracked separately from input/output events.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            aria-expanded={showGraphs}
            onClick={() => setShowGraphs((v) => !v)}
            className={`lg-btn-hover inline-flex items-center gap-1.5 rounded-full px-4 py-2 text-xs font-bold cursor-pointer ${
              showGraphs
                ? "border border-indigo-500/40 bg-indigo-500/15 text-indigo-300"
                : "bg-gradient-to-r from-emerald-500 to-teal-400 text-slate-950"
            }`}
          >
            {showGraphs ? (
              <>
                <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Hide Graphs</span>
              </>
            ) : (
              <>
                <BarChart3 className="h-3.5 w-3.5" aria-hidden="true" />
                <span>Show Graphs (10)</span>
              </>
            )}
          </button>
          <button
            type="button"
            onClick={() => handleExport("xlsx")}
            disabled={exporting !== null}
            className="lg-btn-hover inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/10 px-3.5 py-2 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50 cursor-pointer"
          >
            <FileSpreadsheet className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{exporting === "xlsx" ? "Generating..." : "Export Excel"}</span>
            <Download className="h-3 w-3" aria-hidden="true" />
          </button>
          <button
            type="button"
            onClick={() => handleExport("pdf")}
            disabled={exporting !== null}
            className="lg-btn-hover inline-flex items-center gap-1.5 rounded-full border border-blue-500/40 bg-blue-500/10 px-3.5 py-2 text-xs font-semibold text-blue-300 hover:bg-blue-500/20 disabled:opacity-50 cursor-pointer"
          >
            <FileText className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{exporting === "pdf" ? "Generating..." : "Export PDF"}</span>
            <Download className="h-3 w-3" aria-hidden="true" />
          </button>
          <button
            type="button"
            onClick={loadDashboard}
            disabled={loading}
            className="lg-elevated lg-text-secondary inline-flex items-center gap-1.5 rounded-full border px-3.5 py-2 text-xs font-semibold hover:border-emerald-500/40 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} aria-hidden="true" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Date Range Filter Bar */}
      <div className="lg-surface flex flex-wrap items-center gap-2 rounded-2xl border p-2.5">
        <span className="lg-text-muted ml-1.5 mr-1 inline-flex items-center gap-1.5 text-xs font-medium">
          <Calendar className="h-3.5 w-3.5 text-emerald-500" aria-hidden="true" />
          <span>Range:</span>
        </span>
        {(
          [
            { key: "24h", label: "24h" },
            { key: "7d", label: "7d / Weekly" },
            { key: "30d", label: "30d / Monthly" },
            { key: "90d", label: "90d" },
            { key: "custom", label: "Custom" },
          ] as { key: RangeKey; label: string }[]
        ).map((item) => (
          <button
            key={item.key}
            type="button"
            aria-pressed={rangeKey === item.key}
            onClick={() => setRangeKey(item.key)}
            className={`rounded-full px-3.5 py-1.5 text-xs font-semibold transition-all cursor-pointer ${
              rangeKey === item.key
                ? "bg-gradient-to-r from-emerald-500 to-teal-500 text-slate-950 shadow-sm"
                : "lg-text-secondary hover:bg-[var(--lg-elevated)]"
            }`}
          >
            {item.label}
          </button>
        ))}

        {rangeKey === "custom" && (
          <div className="flex flex-wrap items-center gap-2 ml-1">
            <input
              type="date"
              aria-label="Start date"
              value={customStart}
              onChange={(e) => setCustomStart(e.target.value)}
              className="rounded-md border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2.5 py-1 text-xs text-slate-200"
            />
            <span className="text-xs text-slate-500">to</span>
            <input
              type="date"
              aria-label="End date"
              value={customEnd}
              onChange={(e) => setCustomEnd(e.target.value)}
              className="rounded-md border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2.5 py-1 text-xs text-slate-200"
            />
            <button
              type="button"
              onClick={loadDashboard}
              className="rounded-md bg-emerald-500 px-3 py-1 text-xs font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
            >
              Apply
            </button>
          </div>
        )}
      </div>

      {error && (
        <div className="rounded-lg border border-red-500/35 bg-red-500/10 p-3 text-xs text-red-200 flex items-center gap-2" role="alert">
          <AlertCircle className="h-4 w-4 shrink-0 text-red-400" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}
      {notice && (
        <div className="lg-pop-in rounded-lg border border-emerald-500/35 bg-emerald-500/10 p-3 text-xs text-emerald-200" role="status">
          {notice}
        </div>
      )}

      {/* System Status Strip */}
      {sysStatus && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="lg-card-hover rounded-xl border border-[var(--lg-border)] bg-[var(--lg-surface)] p-3.5">
            <div className="text-[10px] font-mono uppercase text-slate-500">Firewall</div>
            <div className="mt-1 flex items-center gap-1.5 text-xs font-semibold text-emerald-400 uppercase">
              <Activity className="h-3.5 w-3.5" aria-hidden="true" /> {sysStatus.firewall}
            </div>
          </div>
          <div className="lg-card-hover rounded-xl border border-[var(--lg-border)] bg-[var(--lg-surface)] p-3.5">
            <div className="text-[10px] font-mono uppercase text-slate-500">Engine</div>
            <div className="mt-1 text-xs font-semibold text-slate-200 font-mono">
              {sysStatus.engine} (v{sysStatus.engine_version})
            </div>
          </div>
          <div className="lg-card-hover rounded-xl border border-[var(--lg-border)] bg-[var(--lg-surface)] p-3.5">
            <div className="text-[10px] font-mono uppercase text-slate-500">API / Provider</div>
            <div className="mt-1 text-xs font-semibold text-slate-200 font-mono uppercase">
              {sysStatus.api} · {sysStatus.provider}
            </div>
          </div>
          <div className="lg-card-hover rounded-xl border border-[var(--lg-border)] bg-[var(--lg-surface)] p-3.5">
            <div className="text-[10px] font-mono uppercase text-slate-500">Last Benchmark</div>
            <div className="mt-1 text-xs font-semibold text-emerald-300 font-mono truncate">
              {summary?.last_benchmark
                ? `F1: ${(Number(summary.last_benchmark.f1 ?? 0) * 100).toFixed(1)}%`
                : "Not run yet"}
            </div>
          </div>
        </div>
      )}

      {/* 10 KPI Cards */}
      {loading && !summary ? (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
          {Array.from({ length: 10 }).map((_, i) => (
            <SkeletonCard key={i} className="h-24" />
          ))}
        </div>
      ) : (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
          {kpis.map((kpi) => (
            <div key={kpi.label} className="lg-card-hover rounded-xl border border-[var(--lg-border)] bg-[var(--lg-surface)] p-4">
              <div className="text-[11px] text-slate-400">{kpi.label}</div>
              <div className="mt-1.5 text-2xl font-bold font-mono tracking-tight text-slate-50">{kpi.val}</div>
              <div className="mt-1 flex flex-wrap items-center justify-between gap-1">
                {kpi.sub && <span className="text-[10px] text-slate-500">{kpi.sub}</span>}
                <DeltaChip delta={kpi.delta} invertGood={kpi.invertGood} />
              </div>
            </div>
          ))}
        </div>
      )}

      {summary && !summary.has_live_data && (
        <div className="rounded-xl border border-[var(--lg-border)] bg-[var(--lg-surface)] p-6 text-center">
          <p className="text-sm text-slate-200">No security events recorded in this date window yet.</p>
          <p className="mt-1 text-xs text-slate-400">
            Scan prompts in the Playground or call <code className="font-mono text-emerald-400">/v1/inspect/input</code> to populate live analytics.
          </p>
          <Link
            href="/playground"
            className="lg-btn-hover mt-4 inline-flex items-center rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
          >
            Open Firewall Playground
          </Link>
        </div>
      )}

      {/* 10 Interactive Recharts Visualizations (On-Demand via Show Graphs button) */}
      {showGraphs ? (
        <div className="lg-fade-in space-y-3">
          <div className="flex items-center justify-between">
            <h2 className="lg-text-primary flex items-center gap-2 text-sm font-bold">
              <BarChart3 className="h-4 w-4 text-emerald-500" aria-hidden="true" />
              <span>Interactive Visualizations (10 Charts)</span>
            </h2>
            <button
              type="button"
              onClick={() => setShowGraphs(false)}
              className="lg-elevated lg-text-secondary inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold hover:border-indigo-500/40 cursor-pointer"
            >
              <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Hide Graphs</span>
            </button>
          </div>
          <DashboardCharts
            series={series}
            dist={dist}
            patterns={patterns}
            catTrends={catTrends}
            benchTrends={benchTrends}
          />
        </div>
      ) : (
        <div className="lg-surface flex flex-col items-center justify-between gap-4 rounded-2xl border p-5 sm:flex-row">
          <div className="flex items-center gap-3.5">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-emerald-500/30 bg-emerald-500/10 text-emerald-500">
              <BarChart3 className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <h2 className="lg-text-primary text-sm font-bold">Visual Analytics (10 Interactive Charts)</h2>
              <p className="lg-text-muted text-xs">
                Graphs stay hidden by default to keep the overview clean and fast. Expand anytime to inspect trends, categories, latency, and patterns.
              </p>
            </div>
          </div>
          <button
            type="button"
            aria-expanded={false}
            onClick={() => setShowGraphs(true)}
            className="lg-btn-hover inline-flex shrink-0 items-center gap-2 rounded-full bg-gradient-to-r from-emerald-500 to-teal-400 px-5 py-2 text-xs font-bold text-slate-950 cursor-pointer"
          >
            <BarChart3 className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Show Graphs</span>
          </button>
        </div>
      )}

      {/* Recent Events Table */}
      <div className="rounded-xl border border-[var(--lg-border)] bg-[var(--lg-surface)] p-5">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-100">Recent Security Events</h2>
          <Link href="/events" className="text-xs text-emerald-400 hover:underline">
            View All Logs →
          </Link>
        </div>
        {recentEvents.length === 0 ? (
          <div className="py-6 text-center text-xs text-slate-500">No recent events.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[var(--lg-border)] text-slate-400 font-mono">
                <tr>
                  <th className="py-2 pr-3">Decision</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Dir</th>
                  <th className="py-2 pr-3">Category</th>
                  <th className="py-2 pr-3">Risk</th>
                  <th className="py-2 pr-3">Redacted Excerpt</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--lg-border)]">
                {recentEvents.map((ev) => (
                  <tr key={ev.id} className="transition-colors hover:bg-[var(--lg-elevated)]">
                    <td className="py-2.5 pr-3"><DecisionBadge decision={ev.decision} /></td>
                    <td className="py-2.5 pr-3"><SeverityBadge severity={ev.severity} /></td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">{ev.direction}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">{ev.primary_category}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200">{ev.overall_risk_score}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400 max-w-md truncate">{ev.redacted_excerpt}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </PageTransition>
  );
}
