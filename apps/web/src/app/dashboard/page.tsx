"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import dynamic from "next/dynamic";
import Link from "next/link";
import { motion } from "framer-motion";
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
  Loader2,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import { apiFetch, apiFetchRaw } from "@/lib/api";
import { useAuth } from "@/components/AuthContext";
import { OnboardingChecklist } from "@/components/OnboardingChecklist";
import { DecisionBadge, SeverityBadge } from "@/components/StatusBadges";
import { AnimatedCounter, SkeletonCard, SpotlightCard, StaggerReveal } from "@/components/MotionPrimitives";
import type {
  ActivityPatternsData,
  BenchmarkTrendItem,
  CategoryTrendsData,
  DistributionData,
  TimeseriesPoint,
} from "@/components/DashboardCharts";

const DashboardCharts = dynamic(
  () => import("@/components/DashboardCharts").then((m) => m.DashboardCharts),
  {
    ssr: false,
    loading: () => (
      <div className="grid gap-4 lg:grid-cols-2">
        {Array.from({ length: 4 }).map((_, i) => (
          <SkeletonCard key={i} className="h-[272px]" />
        ))}
      </div>
    ),
  }
);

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
  deltas?: Record<string, DeltaValue>;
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

const RANGE_LABELS: Record<RangeKey, string> = {
  "24h": "24h",
  "7d": "7d / Weekly",
  "30d": "30d / Monthly",
  "90d": "90d",
  custom: "Custom",
};

function DeltaChip({ delta, invertGood = false }: { delta?: DeltaValue; invertGood?: boolean }) {
  if (!delta) return null;
  const pct = delta.pct;
  if (pct === null || delta.abs === 0) {
    return <span className="lg-text-subtle font-mono text-[10px]">0% vs prev</span>;
  }
  const positive = delta.abs > 0;
  const good = invertGood ? !positive : positive;
  const cls = good ? "text-teal-400" : "text-[var(--lg-brand-text)]";
  return (
    <span className={`inline-flex items-center gap-0.5 font-mono text-[10px] font-semibold ${cls}`}>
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
  const [loadingCharts, setLoadingCharts] = useState(false);
  const [exporting, setExporting] = useState<"xlsx" | "pdf" | null>(null);
  const [showGraphs, setShowGraphs] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const coreGenRef = useRef(0);
  const coreAbortRef = useRef<AbortController | null>(null);
  const chartAbortRef = useRef<AbortController | null>(null);
  const chartCacheKeyRef = useRef<string>("");
  const activeQsRef = useRef<string>("");
  const showGraphsRef = useRef<boolean>(showGraphs);
  showGraphsRef.current = showGraphs;

  const buildQueryString = useCallback(() => {
    if (rangeKey === "custom") {
      if (!customStart || !customEnd) return null;
      return `start_date=${encodeURIComponent(customStart)}&end_date=${encodeURIComponent(customEnd)}`;
    }
    return `range=${encodeURIComponent(rangeKey)}`;
  }, [rangeKey, customStart, customEnd]);

  const loadCharts = useCallback(async (qs: string, force = false) => {
    activeQsRef.current = qs;
    if (!force && chartCacheKeyRef.current === qs) {
      chartAbortRef.current?.abort();
      chartAbortRef.current = null;
      setLoadingCharts(false);
      return;
    }
    if (force) {
      chartCacheKeyRef.current = "";
    }
    chartAbortRef.current?.abort();
    const controller = new AbortController();
    chartAbortRef.current = controller;
    setLoadingCharts(true);
    try {
      const sig = { signal: controller.signal };
      const [distRes, tsRes, patRes, catRes, benchRes] = await Promise.all([
        apiFetch<DistributionData>(`/v1/analytics/distributions?${qs}`, sig),
        apiFetch<{ series: TimeseriesPoint[] }>(`/v1/analytics/timeseries?${qs}`, sig),
        apiFetch<ActivityPatternsData>(`/v1/analytics/activity-patterns?${qs}`, sig),
        apiFetch<CategoryTrendsData>(`/v1/analytics/category-trends?${qs}`, sig),
        apiFetch<{ items: BenchmarkTrendItem[] }>("/v1/analytics/benchmark-trends?limit=20", sig),
      ]);
      if (controller.signal.aborted || activeQsRef.current !== qs) return;
      setDist(distRes);
      setSeries(tsRes.series);
      setPatterns(patRes);
      setCatTrends(catRes);
      setBenchTrends(benchRes.items);
      chartCacheKeyRef.current = qs;
    } catch (err: unknown) {
      if (controller.signal.aborted || activeQsRef.current !== qs) return;
      setError(err instanceof Error ? err.message : "Failed to load chart visualizations");
    } finally {
      if (chartAbortRef.current === controller) {
        chartAbortRef.current = null;
        setLoadingCharts(false);
      }
    }
  }, []);

  const loadDashboard = useCallback(
    async (forceCharts = false) => {
      const qs = buildQueryString();
      if (!qs) {
        setError("Please select both start and end dates for a custom range.");
        return;
      }
      coreAbortRef.current?.abort();
      const controller = new AbortController();
      coreAbortRef.current = controller;
      const gen = ++coreGenRef.current;

      setLoading(true);
      setError(null);
      try {
        const sig = { signal: controller.signal };
        const [statusRes, sumRes, evRes] = await Promise.all([
          apiFetch<StatusData>("/status", { token: null, ...sig }),
          apiFetch<SummaryData>(`/v1/analytics/summary?${qs}`, sig),
          apiFetch<{ items: EventRow[] }>("/v1/events?limit=8", sig),
        ]);
        if (gen !== coreGenRef.current) return;
        setSysStatus(statusRes);
        setSummary(sumRes);
        setRecentEvents(evRes.items);
        if (showGraphsRef.current) {
          // If the user toggled Show Graphs on while core requests were in flight and an
          // active chart fetch is already running for this query, let it complete.
          if (forceCharts || (!chartAbortRef.current && chartCacheKeyRef.current !== qs)) {
            await loadCharts(qs, forceCharts);
          }
        } else if (!showGraphsRef.current && (forceCharts || chartCacheKeyRef.current !== qs)) {
          chartAbortRef.current?.abort();
          chartAbortRef.current = null;
          setLoadingCharts(false);
          chartCacheKeyRef.current = "";
        }
      } catch (err: unknown) {
        if (controller.signal.aborted || gen !== coreGenRef.current) return;
        setError(err instanceof Error ? err.message : "Failed to load dashboard telemetry");
      } finally {
        if (gen === coreGenRef.current) setLoading(false);
      }
    },
    [buildQueryString, loadCharts]
  );

  useEffect(() => {
    return () => {
      coreAbortRef.current?.abort();
      chartAbortRef.current?.abort();
    };
  }, []);

  useEffect(() => {
    if (!authLoading && user && rangeKey !== "custom") {
      loadDashboard(false);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [authLoading, user, rangeKey]);

  // Live dashboard polling (30s) that pauses automatically when the browser tab is hidden
  useEffect(() => {
    if (authLoading || !user || rangeKey === "custom") return;
    const interval = window.setInterval(() => {
      if (document.visibilityState === "visible") {
        void loadDashboard(false);
      }
    }, 30_000);
    const onVisibility = () => {
      if (document.visibilityState === "visible") {
        void loadDashboard(false);
      }
    };
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      window.clearInterval(interval);
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [authLoading, user, rangeKey, loadDashboard]);

  const handleToggleGraphs = () => {
    const next = !showGraphs;
    showGraphsRef.current = next;
    setShowGraphs(next);
    if (next) {
      const qs = buildQueryString();
      if (qs) void loadCharts(qs, false);
    }
  };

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
      setNotice(`Downloaded ${filename} (${RANGE_LABELS[rangeKey]} · redacted, workspace-scoped).`);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : `Failed to export ${format.toUpperCase()} report.`);
    } finally {
      setExporting(null);
    }
  };

  if (authLoading) {
    return (
      <div className="space-y-4" aria-busy="true" aria-label="Loading analytics">
        <SkeletonCard className="h-24" />
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
          {Array.from({ length: 5 }).map((_, i) => (
            <SkeletonCard key={i} className="h-[96px]" />
          ))}
        </div>
        <SkeletonCard className="h-48" />
      </div>
    );
  }

  if (!user) {
    return (
      <SpotlightCard className="lg-hero mx-auto max-w-2xl rounded-2xl border p-8 text-center sm:p-10">
        <div className="relative z-10 space-y-4">
          <div className="lg-brand-badge mx-auto flex h-12 w-12 items-center justify-center rounded-xl">
            <ShieldCheck className="h-6 w-6" aria-hidden="true" />
          </div>
          <h1 className="lg-text-primary text-xl font-bold tracking-tight">Security Analytics Center</h1>
          <p className="lg-text-muted mx-auto max-w-md text-xs leading-relaxed">
            Workspace telemetry, 10 on-demand interactive Recharts views, and redacted Excel/PDF reports are protected by authentication and RBAC.
          </p>
          <div className="mx-auto grid max-w-lg grid-cols-3 gap-2.5 pt-2 text-left">
            <div className="lg-elevated rounded-xl border p-3">
              <div className="font-mono text-[10px] font-semibold uppercase text-[var(--lg-brand-text)]">KPIs</div>
              <div className="lg-text-primary mt-0.5 text-xs font-semibold">10 Metrics</div>
            </div>
            <div className="lg-elevated rounded-xl border p-3">
              <div className="font-mono text-[10px] font-semibold uppercase text-[var(--lg-brand-text)]">Charts</div>
              <div className="lg-text-primary mt-0.5 text-xs font-semibold">10 Lazy Views</div>
            </div>
            <div className="lg-elevated rounded-xl border p-3">
              <div className="font-mono text-[10px] font-semibold uppercase text-[var(--lg-brand-text)]">Reports</div>
              <div className="lg-text-primary mt-0.5 text-xs font-semibold">XLSX &amp; PDF</div>
            </div>
          </div>
          <div className="pt-2">
            <Link href="/login" className="lg-btn-primary inline-flex h-10 items-center rounded-xl px-5 text-xs font-semibold">
              Sign In to Console
            </Link>
          </div>
        </div>
      </SpotlightCard>
    );
  }

  const activeRangeText =
    rangeKey === "custom" && customStart && customEnd ? `${customStart} → ${customEnd}` : RANGE_LABELS[rangeKey];

  const kpis: {
    label: string;
    value: number;
    decimals?: number;
    suffix?: string;
    sub?: string;
    delta?: DeltaValue;
    invertGood?: boolean;
    accent: string;
  }[] = [
    { label: "Unique Requests", value: summary?.requests_analyzed ?? 0, sub: "Distinct IDs", delta: summary?.deltas?.requests_analyzed, accent: "text-[var(--lg-brand-text)]" },
    { label: "Inspection Events", value: summary?.events_total ?? 0, sub: `${summary?.input_events_count ?? 0} in · ${summary?.output_events_count ?? 0} out`, delta: summary?.deltas?.events_total, accent: "text-[var(--lg-brand-text)]" },
    { label: "Threats Detected", value: summary?.threats_detected ?? 0, delta: summary?.deltas?.threats_detected, invertGood: true, accent: "text-rose-400" },
    { label: "Blocked Requests", value: summary?.blocked_count ?? 0, delta: summary?.deltas?.blocked_count, accent: "text-rose-400" },
    { label: "Sanitized Requests", value: summary?.sanitized_count ?? 0, delta: summary?.deltas?.sanitized_count, accent: "text-[var(--lg-brand-text)]" },
    { label: "Review Required", value: summary?.review_count ?? 0, delta: summary?.deltas?.review_count, invertGood: true, accent: "text-[var(--lg-brand-text)]" },
    { label: "Sensitive Prevented", value: summary?.sensitive_data_incidents_prevented ?? 0, sub: "PII & secrets", delta: summary?.deltas?.sensitive_data_incidents_prevented, accent: "text-[var(--lg-brand-text)]" },
    { label: "Detection Rate", value: summary?.detection_rate_pct ?? 0, decimals: 1, suffix: "%", delta: summary?.deltas?.detection_rate_pct, accent: "text-teal-400" },
    { label: "Avg Latency", value: summary?.avg_latency_ms ?? 0, decimals: 1, suffix: " ms", delta: summary?.deltas?.avg_latency_ms, invertGood: true, accent: "text-[var(--lg-brand-text)]" },
    { label: "Pending Reviews", value: summary?.pending_reviews ?? 0, sub: "Open queue", accent: "text-[var(--lg-brand-text)]" },
  ];

  return (
    <div className="space-y-5 pb-6">
      <div className="lg-hero flex flex-col gap-4 rounded-2xl border p-5 xl:flex-row xl:items-center xl:justify-between">
        <div>
          <div className="flex flex-wrap items-center gap-2.5">
            <h1 className="lg-heading-gradient text-2xl font-extrabold tracking-tight">Security Analytics</h1>
            {summary && (
              <span className="lg-accent-pill rounded-full border px-2.5 py-0.5 font-mono text-[10px] font-semibold">
                {summary.has_live_data ? "LIVE TELEMETRY" : "NO EVENTS IN RANGE"}
              </span>
            )}
          </div>
          <p className="lg-text-muted mt-1 text-xs">
            SQL-aggregated telemetry for <span className="font-mono">{activeRangeText}</span>. Distinct request IDs tracked separately from input/output events.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            aria-expanded={showGraphs}
            onClick={handleToggleGraphs}
            className={`inline-flex h-9 items-center gap-1.5 rounded-xl border px-3.5 text-xs font-semibold cursor-pointer ${
              showGraphs ? "lg-btn-secondary" : "lg-btn-primary border-transparent"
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
                <span>Show Graphs</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => handleExport("xlsx")}
            disabled={exporting !== null}
            title={`Export Excel for ${activeRangeText}`}
            className="lg-btn-secondary inline-flex h-9 items-center gap-1.5 rounded-xl border px-3 text-xs font-medium disabled:opacity-50 cursor-pointer"
          >
            <FileSpreadsheet className="h-3.5 w-3.5 text-[var(--lg-brand-text)]" aria-hidden="true" />
            <span>{exporting === "xlsx" ? "Exporting..." : "Export Excel"}</span>
            <Download className="h-3 w-3 opacity-70" aria-hidden="true" />
          </button>

          <button
            type="button"
            onClick={() => handleExport("pdf")}
            disabled={exporting !== null}
            title={`Export PDF for ${activeRangeText}`}
            className="lg-btn-secondary inline-flex h-9 items-center gap-1.5 rounded-xl border px-3 text-xs font-medium disabled:opacity-50 cursor-pointer"
          >
            <FileText className="h-3.5 w-3.5 text-[var(--lg-brand-text)]" aria-hidden="true" />
            <span>{exporting === "pdf" ? "Exporting..." : "Export PDF"}</span>
            <Download className="h-3 w-3 opacity-70" aria-hidden="true" />
          </button>

          <button
            type="button"
            onClick={() => loadDashboard(true)}
            disabled={loading}
            aria-label="Refresh analytics"
            className="lg-btn-secondary inline-flex h-9 items-center rounded-xl border px-2.5 text-xs disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} aria-hidden="true" />
          </button>
        </div>
      </div>

      {/* Onboarding checklist (hidden automatically once dismissed or complete) */}
      <OnboardingChecklist eventsTotal={summary?.events_total ?? 0} />

      {/* Range Bar with Animated Sliding Indicator */}
      <div className="lg-surface flex flex-wrap items-center gap-2 rounded-xl border p-2">
        <span className="lg-text-subtle ml-1.5 mr-0.5 inline-flex items-center gap-1.5 text-xs font-medium">
          <Calendar className="h-3.5 w-3.5 text-[var(--lg-brand-text)]" aria-hidden="true" />
          <span>Range:</span>
        </span>
        {(["24h", "7d", "30d", "90d", "custom"] as RangeKey[]).map((key) => {
          const active = rangeKey === key;
          return (
            <button
              key={key}
              type="button"
              aria-pressed={active}
              onClick={() => setRangeKey(key)}
              className={`relative min-h-[32px] rounded-lg px-3 py-1 text-xs font-semibold transition-colors cursor-pointer ${
                active ? "lg-text-accent" : "lg-text-muted hover:text-[var(--lg-text)]"
              }`}
            >
              {active && (
                <motion.span
                  layoutId="dash-range-pill"
                  transition={{ type: "spring", stiffness: 420, damping: 32 }}
                  className="lg-accent-pill absolute inset-0 rounded-lg border"
                  aria-hidden="true"
                />
              )}
              <span className="relative z-10">{RANGE_LABELS[key]}</span>
            </button>
          );
        })}

        {rangeKey === "custom" && (
          <div className="ml-1 flex flex-wrap items-center gap-2">
            <input type="date" aria-label="Start date" value={customStart} onChange={(e) => setCustomStart(e.target.value)} className="lg-input h-8 rounded-lg border px-2 text-xs" />
            <span className="lg-text-subtle text-xs">to</span>
            <input type="date" aria-label="End date" value={customEnd} onChange={(e) => setCustomEnd(e.target.value)} className="lg-input h-8 rounded-lg border px-2 text-xs" />
            <button type="button" onClick={() => loadDashboard(true)} className="lg-btn-primary h-8 rounded-lg px-3 text-xs font-semibold cursor-pointer">
              Apply
            </button>
          </div>
        )}
      </div>

      {error && (
        <div role="alert" className="lg-dec-block flex items-center gap-2 rounded-xl border p-3 text-xs">
          <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}
      {notice && (
        <div role="status" className="lg-dec-allow rounded-xl border p-3 text-xs">
          {notice}
        </div>
      )}

      {sysStatus && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="lg-surface rounded-xl border px-4 py-3">
            <div className="lg-text-subtle font-mono text-[10px] uppercase">Firewall</div>
            <div className="mt-1 flex items-center gap-1.5 font-mono text-xs font-bold uppercase text-teal-400">
              <Activity className="h-3.5 w-3.5" aria-hidden="true" /> {sysStatus.firewall}
            </div>
          </div>
          <div className="lg-surface rounded-xl border px-4 py-3">
            <div className="lg-text-subtle font-mono text-[10px] uppercase">Engine Ruleset</div>
            <div className="lg-text-primary mt-1 font-mono text-xs font-semibold">
              {sysStatus.engine} (v{sysStatus.engine_version})
            </div>
          </div>
          <div className="lg-surface rounded-xl border px-4 py-3">
            <div className="lg-text-subtle font-mono text-[10px] uppercase">API / Provider</div>
            <div className="lg-text-primary mt-1 truncate font-mono text-xs font-semibold uppercase">
              {sysStatus.api} · {sysStatus.provider}
            </div>
          </div>
          <div className="lg-surface rounded-xl border px-4 py-3">
            <div className="lg-text-subtle font-mono text-[10px] uppercase">Last Benchmark</div>
            <div className="mt-1 truncate font-mono text-xs font-semibold text-[var(--lg-brand-text)]">
              {summary?.last_benchmark ? `F1: ${(Number(summary.last_benchmark.f1 ?? 0) * 100).toFixed(1)}%` : "Not run yet"}
            </div>
          </div>
        </div>
      )}

      {/* Animated KPI Grid */}
      {loading && !summary ? (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
          {Array.from({ length: 10 }).map((_, i) => (
            <SkeletonCard key={i} className="h-[98px]" />
          ))}
        </div>
      ) : (
        <StaggerReveal className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
          {kpis.map((kpi) => (
            <SpotlightCard key={kpi.label} className="lg-surface lg-card-hover rounded-xl border p-4">
              <div className="relative z-10">
                <div className="lg-text-subtle text-[11px] font-medium">{kpi.label}</div>
                <div className={`mt-1.5 font-mono text-2xl font-bold tracking-tight ${kpi.accent}`}>
                  <AnimatedCounter value={kpi.value} decimals={kpi.decimals ?? 0} suffix={kpi.suffix ?? ""} />
                </div>
                <div className="mt-1.5 flex flex-wrap items-center justify-between gap-1">
                  {kpi.sub && <span className="lg-text-subtle text-[10px]">{kpi.sub}</span>}
                  <DeltaChip delta={kpi.delta} invertGood={kpi.invertGood} />
                </div>
              </div>
            </SpotlightCard>
          ))}
        </StaggerReveal>
      )}

      {summary && !summary.has_live_data && (
        <div className="lg-surface rounded-xl border p-6 text-center">
          <p className="lg-text-primary text-sm font-semibold">No security events recorded in {activeRangeText}</p>
          <p className="lg-text-muted mt-1 text-xs">
            Scan prompts in the Playground or send traffic to <code className="font-mono text-[var(--lg-brand-text)]">/v1/inspect/input</code>.
          </p>
          <Link href="/playground" className="lg-btn-primary mt-4 inline-flex h-9 items-center rounded-xl px-4 text-xs font-semibold">
            Open Playground
          </Link>
        </div>
      )}

      {showGraphs ? (
        <div className="lg-fade-in space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h2 className="lg-text-primary flex items-center gap-2 text-sm font-bold">
              <BarChart3 className="h-4 w-4 text-[var(--lg-brand-text)]" aria-hidden="true" />
              <span>Visual Analytics (10 Views · {activeRangeText})</span>
              {loadingCharts && <Loader2 className="h-3.5 w-3.5 animate-spin text-[var(--lg-brand-text)]" aria-hidden="true" />}
            </h2>
            <button type="button" onClick={handleToggleGraphs} className="lg-btn-secondary inline-flex h-8 items-center gap-1.5 rounded-lg border px-3 text-xs font-medium cursor-pointer">
              <EyeOff className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Hide Graphs</span>
            </button>
          </div>
          <DashboardCharts series={series} dist={dist} patterns={patterns} catTrends={catTrends} benchTrends={benchTrends} />
        </div>
      ) : (
        <SpotlightCard className="lg-surface flex flex-col items-start justify-between gap-3 rounded-xl border p-5 sm:flex-row sm:items-center">
          <div className="relative z-10 flex items-center gap-3.5">
            <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl border border-[var(--lg-brand-border)] bg-[var(--lg-brand-soft)] text-[var(--lg-brand-text)]">
              <BarChart3 className="h-5 w-5" aria-hidden="true" />
            </div>
            <div>
              <h2 className="lg-text-primary text-sm font-bold">Interactive Visualizations (10 Charts)</h2>
              <p className="lg-text-muted text-xs">Lazy-loaded on demand to keep initial load fast and responsive.</p>
            </div>
          </div>
          <button
            type="button"
            aria-expanded={false}
            onClick={handleToggleGraphs}
            className="lg-btn-primary relative z-10 inline-flex h-9 shrink-0 items-center gap-1.5 rounded-xl px-4 text-xs font-semibold cursor-pointer"
          >
            <BarChart3 className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Show Graphs</span>
          </button>
        </SpotlightCard>
      )}

      <div className="lg-surface overflow-hidden rounded-xl border">
        <div className="lg-border flex items-center justify-between border-b px-5 py-3.5">
          <h2 className="lg-text-primary text-xs font-bold tracking-tight">Recent Security Events</h2>
          <Link href="/events" className="lg-text-accent text-xs font-semibold hover:underline">
            View All Events →
          </Link>
        </div>
        {recentEvents.length === 0 ? (
          <div className="lg-text-subtle px-5 py-10 text-center text-xs">No recent events in workspace.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="lg-border lg-elevated lg-text-subtle border-b font-mono text-[10px] uppercase tracking-wider">
                <tr>
                  <th className="py-2.5 pl-5 pr-3">Decision</th>
                  <th className="py-2.5 pr-3">Severity</th>
                  <th className="py-2.5 pr-3">Dir</th>
                  <th className="py-2.5 pr-3">Category</th>
                  <th className="py-2.5 pr-3">Risk</th>
                  <th className="py-2.5 pr-5">Redacted Excerpt</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--lg-border)]">
                {recentEvents.map((ev) => (
                  <tr key={ev.id} className="lg-row-hover">
                    <td className="py-2.5 pl-5 pr-3"><DecisionBadge decision={ev.decision} /></td>
                    <td className="py-2.5 pr-3"><SeverityBadge severity={ev.severity} /></td>
                    <td className="lg-text-subtle py-2.5 pr-3 font-mono text-[11px] uppercase">{ev.direction}</td>
                    <td className="lg-text-secondary py-2.5 pr-3 font-mono text-[11px]">{ev.primary_category}</td>
                    <td className="lg-text-primary py-2.5 pr-3 font-mono tabular-nums">{ev.overall_risk_score}</td>
                    <td className="lg-text-muted max-w-md truncate py-2.5 pr-5 font-mono text-[11px]">{ev.redacted_excerpt}</td>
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
