"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { Activity, AlertCircle, RefreshCw, ShieldCheck } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/components/AuthContext";
import { DecisionBadge, SeverityBadge } from "@/components/StatusBadges";

interface SummaryData {
  has_live_data: boolean;
  requests_analyzed: number;
  threats_detected: number;
  blocked_count: number;
  sanitized_count: number;
  review_count: number;
  pending_reviews: number;
  sensitive_data_incidents_prevented: number;
  detection_rate_pct: number;
  avg_latency_ms: number;
  last_benchmark: {
    id: string;
    completed_at: string | null;
    f1: number | null;
    precision: number | null;
    recall: number | null;
  } | null;
}

interface DistributionData {
  categories: { name: string; count: number }[];
  severities: { name: string; count: number }[];
  decisions: { name: string; count: number }[];
}

interface TimeseriesPoint {
  date: string;
  total: number;
  ALLOW: number;
  BLOCK: number;
  SANITIZE: number;
  REVIEW: number;
}

interface EventRow {
  id: string;
  request_id: string;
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

export default function DashboardPage() {
  const { user, loading: authLoading } = useAuth();
  const [summary, setSummary] = useState<SummaryData | null>(null);
  const [dist, setDist] = useState<DistributionData | null>(null);
  const [series, setSeries] = useState<TimeseriesPoint[]>([]);
  const [recentEvents, setRecentEvents] = useState<EventRow[]>([]);
  const [sysStatus, setSysStatus] = useState<StatusData | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [statusRes, sumRes, distRes, tsRes, evRes] = await Promise.all([
        apiFetch<StatusData>("/status", { token: null }),
        apiFetch<SummaryData>("/v1/analytics/summary"),
        apiFetch<DistributionData>("/v1/analytics/distributions"),
        apiFetch<{ series: TimeseriesPoint[] }>("/v1/analytics/timeseries?days=7"),
        apiFetch<{ items: EventRow[] }>("/v1/events?limit=8"),
      ]);
      setSysStatus(statusRes);
      setSummary(sumRes);
      setDist(distRes);
      setSeries(tsRes.series);
      setRecentEvents(evRes.items);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load dashboard telemetry");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!authLoading && user) {
      loadDashboard();
    }
  }, [authLoading, user, loadDashboard]);

  if (!authLoading && !user) {
    return (
      <div className="mx-auto max-w-3xl rounded-lg border border-[#1F2630] bg-[#10141A] p-8 text-center">
        <ShieldCheck className="mx-auto h-10 w-10 text-emerald-400" aria-hidden="true" />
        <h1 className="mt-3 text-lg font-semibold">Sign in to view Security Dashboard</h1>
        <p className="mt-1 text-sm text-slate-400">
          Workspace telemetry is isolated by authentication and RBAC. Click Sign In in the top bar to use a demo account or create a workspace.
        </p>
      </div>
    );
  }

  const maxSeriesTotal = Math.max(1, ...series.map((s) => s.total));
  const maxCatCount = Math.max(1, ...(dist?.categories.map((c) => c.count) || [1]));

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100">Security Dashboard</h1>
          <p className="text-xs text-slate-400">
            Live workspace firewall telemetry. No fabricated metrics—counts reflect actual inspected events.
          </p>
        </div>
        <div className="flex items-center gap-2">
          {summary && (
            <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-1 text-[11px] font-mono text-emerald-400">
              {summary.has_live_data ? "LIVE WORKSPACE DATA" : "NO EVENTS YET"}
            </span>
          )}
          <button
            type="button"
            onClick={loadDashboard}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-md border border-[#2D3748] bg-[#161B22] px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-[#1F2630] cursor-pointer"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} aria-hidden="true" />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-md border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-300 flex items-center gap-2" role="alert">
          <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {/* System Status Strip */}
      {sysStatus && (
        <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
          <div className="rounded-lg border border-[#1F2630] bg-[#10141A] p-3">
            <div className="text-[11px] font-mono text-slate-500">FIREWALL</div>
            <div className="mt-1 flex items-center gap-1.5 text-xs font-semibold text-emerald-400 uppercase">
              <Activity className="h-3.5 w-3.5" aria-hidden="true" /> {sysStatus.firewall}
            </div>
          </div>
          <div className="rounded-lg border border-[#1F2630] bg-[#10141A] p-3">
            <div className="text-[11px] font-mono text-slate-500">ENGINE</div>
            <div className="mt-1 text-xs font-semibold text-slate-200 font-mono">
              {sysStatus.engine} (v{sysStatus.engine_version})
            </div>
          </div>
          <div className="rounded-lg border border-[#1F2630] bg-[#10141A] p-3">
            <div className="text-[11px] font-mono text-slate-500">API / PROVIDER</div>
            <div className="mt-1 text-xs font-semibold text-slate-200 font-mono uppercase">
              {sysStatus.api} · {sysStatus.provider}
            </div>
          </div>
          <div className="rounded-lg border border-[#1F2630] bg-[#10141A] p-3">
            <div className="text-[11px] font-mono text-slate-500">LAST BENCHMARK</div>
            <div className="mt-1 text-xs font-semibold text-slate-200 font-mono truncate">
              {summary?.last_benchmark
                ? `F1: ${(Number(summary.last_benchmark.f1 ?? 0) * 100).toFixed(1)}%`
                : "Not run yet"}
            </div>
          </div>
        </div>
      )}

      {/* KPI Tiles */}
      <div className="grid grid-cols-2 gap-3 lg:grid-cols-5">
        {[
          { label: "Requests Analyzed", val: summary?.requests_analyzed ?? 0 },
          { label: "Threats Detected", val: summary?.threats_detected ?? 0 },
          { label: "Blocked", val: summary?.blocked_count ?? 0 },
          { label: "Sensitive-Data Prevented", val: summary?.sensitive_data_incidents_prevented ?? 0 },
          { label: "Detection Rate", val: `${summary?.detection_rate_pct ?? 0}%` },
        ].map((kpi) => (
          <div key={kpi.label} className="rounded-lg border border-[#1F2630] bg-[#10141A] p-4">
            <div className="text-xs text-slate-400">{kpi.label}</div>
            <div className="mt-2 text-2xl font-bold font-mono text-slate-100">{kpi.val}</div>
          </div>
        ))}
      </div>

      {/* Empty CTA if no events */}
      {summary && !summary.has_live_data && (
        <div className="rounded-lg border border-[#1F2630] bg-[#10141A] p-6 text-center">
          <p className="text-sm text-slate-300">No security events have been recorded in this workspace yet.</p>
          <p className="mt-1 text-xs text-slate-400">
            Test a prompt in the Firewall Playground or send traffic to <code className="font-mono text-emerald-400">/v1/inspect/input</code> to populate live telemetry.
          </p>
          <Link
            href="/playground"
            className="mt-4 inline-flex items-center rounded-md bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
          >
            Open Firewall Playground
          </Link>
        </div>
      )}

      {/* Charts Grid */}
      <div className="grid gap-4 lg:grid-cols-2">
        {/* Activity Over Time */}
        <div className="rounded-lg border border-[#1F2630] bg-[#10141A] p-5">
          <h2 className="text-sm font-semibold text-slate-100 mb-3">Activity Over Time (7d)</h2>
          {series.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-500">No activity data yet.</div>
          ) : (
            <div className="space-y-2.5">
              {series.map((pt) => (
                <div key={pt.date} className="space-y-1">
                  <div className="flex justify-between text-xs font-mono text-slate-400">
                    <span>{pt.date}</span>
                    <span>
                      {pt.total} req ({pt.BLOCK} block · {pt.SANITIZE} sanitize · {pt.ALLOW} allow)
                    </span>
                  </div>
                  <svg
                    className="h-2.5 w-full overflow-hidden rounded bg-[#1B212A]"
                    viewBox="0 0 100 10"
                    preserveAspectRatio="none"
                    role="img"
                    aria-label={`${pt.date}: ${pt.BLOCK} block, ${pt.SANITIZE} sanitize, ${pt.REVIEW} review, ${pt.ALLOW} allow`}
                  >
                    {(() => {
                      const wBlock = (pt.BLOCK / maxSeriesTotal) * 100;
                      const wSanitize = (pt.SANITIZE / maxSeriesTotal) * 100;
                      const wReview = (pt.REVIEW / maxSeriesTotal) * 100;
                      const wAllow = (pt.ALLOW / maxSeriesTotal) * 100;
                      return (
                        <>
                          {wBlock > 0 && (
                            <rect x={0} y={0} width={wBlock} height={10} fill="#ef4444">
                              <title>{`BLOCK: ${pt.BLOCK}`}</title>
                            </rect>
                          )}
                          {wSanitize > 0 && (
                            <rect x={wBlock} y={0} width={wSanitize} height={10} fill="#f59e0b">
                              <title>{`SANITIZE: ${pt.SANITIZE}`}</title>
                            </rect>
                          )}
                          {wReview > 0 && (
                            <rect x={wBlock + wSanitize} y={0} width={wReview} height={10} fill="#8b5cf6">
                              <title>{`REVIEW: ${pt.REVIEW}`}</title>
                            </rect>
                          )}
                          {wAllow > 0 && (
                            <rect x={wBlock + wSanitize + wReview} y={0} width={wAllow} height={10} fill="#10b981">
                              <title>{`ALLOW: ${pt.ALLOW}`}</title>
                            </rect>
                          )}
                        </>
                      );
                    })()}
                  </svg>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Attack Categories */}
        <div className="rounded-lg border border-[#1F2630] bg-[#10141A] p-5">
          <h2 className="text-sm font-semibold text-slate-100 mb-3">Attack Categories</h2>
          {!dist || dist.categories.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-500">No threat categories triggered yet.</div>
          ) : (
            <div className="space-y-2.5">
              {dist.categories.map((c) => (
                <div key={c.name} className="space-y-1">
                  <div className="flex justify-between text-xs">
                    <span className="font-mono text-slate-300">{c.name}</span>
                    <span className="font-mono text-slate-400">{c.count}</span>
                  </div>
                  <svg
                    className="h-2 w-full overflow-hidden rounded bg-[#1B212A]"
                    viewBox="0 0 100 8"
                    preserveAspectRatio="none"
                    role="img"
                    aria-label={`${c.name}: ${c.count}`}
                  >
                    <rect
                      x={0}
                      y={0}
                      width={(c.count / maxCatCount) * 100}
                      height={8}
                      fill="#10b981"
                    />
                  </svg>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Severity & Decision Distributions */}
        <div className="rounded-lg border border-[#1F2630] bg-[#10141A] p-5">
          <h2 className="text-sm font-semibold text-slate-100 mb-3">Severity Distribution</h2>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {(dist?.severities || []).map((s) => (
              <div key={s.name} className="rounded border border-[#2D3748] bg-[#090B0E] p-3">
                <SeverityBadge severity={s.name} />
                <div className="mt-2 text-xl font-bold font-mono text-slate-100">{s.count}</div>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-lg border border-[#1F2630] bg-[#10141A] p-5">
          <h2 className="text-sm font-semibold text-slate-100 mb-3">Firewall Decisions</h2>
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            {(dist?.decisions || []).map((d) => (
              <div key={d.name} className="rounded border border-[#2D3748] bg-[#090B0E] p-3">
                <DecisionBadge decision={d.name} />
                <div className="mt-2 text-xl font-bold font-mono text-slate-100">{d.count}</div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Recent Events Table */}
      <div className="rounded-lg border border-[#1F2630] bg-[#10141A] p-5">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-semibold text-slate-100">Recent Security Events</h2>
          <Link href="/events" className="text-xs text-emerald-400 hover:underline">
            View All Logs
          </Link>
        </div>
        {recentEvents.length === 0 ? (
          <div className="py-6 text-center text-xs text-slate-500">No recent events.</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#1F2630] text-slate-400 font-mono">
                <tr>
                  <th className="py-2 pr-3">Decision</th>
                  <th className="py-2 pr-3">Severity</th>
                  <th className="py-2 pr-3">Category</th>
                  <th className="py-2 pr-3">Risk</th>
                  <th className="py-2 pr-3">Redacted Excerpt</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1F2630]">
                {recentEvents.map((ev) => (
                  <tr key={ev.id} className="hover:bg-[#161B22]">
                    <td className="py-2.5 pr-3"><DecisionBadge decision={ev.decision} /></td>
                    <td className="py-2.5 pr-3"><SeverityBadge severity={ev.severity} /></td>
                    <td className="py-2.5 pr-3 font-mono text-slate-300">{ev.primary_category}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-200">{ev.overall_risk_score}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400 max-w-md truncate">
                      {ev.redacted_excerpt}
                    </td>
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
