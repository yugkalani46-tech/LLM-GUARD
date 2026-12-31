"use client";

import React, { useId, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { SpotlightCard } from "@/components/MotionPrimitives";

export interface TimeseriesPoint {
  date: string;
  total: number;
  threats: number;
  ALLOW: number;
  BLOCK: number;
  SANITIZE: number;
  REVIEW: number;
  input_count: number;
  output_count: number;
  avg_latency_ms: number;
}

export interface DistributionData {
  categories: { name: string; count: number; avg_risk?: number }[];
  severities: { name: string; count: number }[];
  decisions: { name: string; count: number }[];
  directions?: { name: string; count: number }[];
}

export interface ActivityPatternsData {
  hourly: { hour: string; total: number; threats: number }[];
  daily: { day: string; total: number; threats: number }[];
  timezone: string;
}

export interface CategoryTrendsData {
  categories: string[];
  series: Record<string, string | number>[];
}

export interface BenchmarkTrendItem {
  id: string;
  date: string;
  dataset_name: string;
  engine_version: string;
  total_cases: number;
  passed_cases: number;
  failed_cases: number;
  precision: number;
  recall: number;
  f1: number;
  fpr: number;
}

const TOOLTIP_STYLE: React.CSSProperties = {
  backgroundColor: "var(--lg-surface-solid)",
  border: "1px solid var(--lg-border-strong)",
  borderRadius: "10px",
  fontSize: "12px",
  color: "var(--lg-text)",
  boxShadow: "var(--lg-shadow-floating)",
};

const SEV_COLORS: Record<string, string> = {
  low: "#6E85A6",
  medium: "#FFC15C",
  high: "#FF915C",
  critical: "#FF5C6C",
};

const DIR_COLORS: Record<string, string> = {
  input: "#5B8CFF",
  output: "#9CC2FF",
  chat: "#2EE6A6",
};

const TREND_PALETTE = ["#FF5C6C", "#FFC15C", "#A996FF", "#5B8CFF", "#2EE6A6"];

function EmptyChart({ message }: { message: string }) {
  return (
    <div className="lg-border lg-elevated lg-text-subtle flex h-[220px] items-center justify-center rounded-lg border border-dashed px-4 text-center text-xs">
      {message}
    </div>
  );
}

function ChartCard({
  title,
  subtitle,
  action,
  ariaLabel,
  children,
}: {
  title: string;
  subtitle?: string;
  action?: React.ReactNode;
  ariaLabel: string;
  children: React.ReactNode;
}) {
  return (
    <SpotlightCard className="lg-surface lg-card-hover rounded-xl border p-4 sm:p-5">
      <section aria-label={ariaLabel} className="relative z-10">
        <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
          <div className="min-w-0">
            <h3 className="lg-text-primary text-xs font-semibold tracking-tight">{title}</h3>
            {subtitle && <p className="lg-text-subtle mt-0.5 text-[11px]">{subtitle}</p>}
          </div>
          {action}
        </div>
        {children}
      </section>
    </SpotlightCard>
  );
}

export function DashboardCharts({
  series,
  dist,
  patterns,
  catTrends,
  benchTrends,
}: {
  series: TimeseriesPoint[];
  dist: DistributionData | null;
  patterns: ActivityPatternsData | null;
  catTrends: CategoryTrendsData | null;
  benchTrends: BenchmarkTrendItem[];
}) {
  const [patternView, setPatternView] = useState<"hourly" | "daily">("hourly");
  const uid = useId().replace(/:/g, "");
  const totalGradId = `lgTotalGrad-${uid}`;
  const threatGradId = `lgThreatGrad-${uid}`;
  const latGradId = `lgLatGrad-${uid}`;

  const hasSeries = series.length > 0;
  const hasCategories = Boolean(dist && dist.categories.length > 0);
  const hasSeverities = Boolean(dist && dist.severities.some((s) => s.count > 0));
  const hasDirections = Boolean(dist?.directions && dist.directions.some((d) => d.count > 0));
  const hasPatterns = Boolean(
    patterns &&
      (patternView === "hourly"
        ? patterns.hourly.some((h) => h.total > 0)
        : patterns.daily.some((d) => d.total > 0))
  );
  const hasCatTrends = Boolean(catTrends && catTrends.series.length > 0 && catTrends.categories.length > 0);
  const hasBench = benchTrends.length > 0;

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <ChartCard title="Security Activity Over Time" subtitle="Total inspection events vs flagged threats" ariaLabel="Security activity over time area chart">
        {!hasSeries ? (
          <EmptyChart message="No inspection events recorded for this period." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={series}>
                <defs>
                  <linearGradient id={totalGradId} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#5B8CFF" stopOpacity={0.34} />
                    <stop offset="95%" stopColor="#5B8CFF" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id={threatGradId} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.3} />
                    <stop offset="95%" stopColor="#f43f5e" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--lg-chart-grid)" />
                <XAxis dataKey="date" tick={{ fill: "var(--lg-chart-tick)", fontSize: 10 }} tickFormatter={(v: string) => v.slice(5)} />
                <YAxis tick={{ fill: "var(--lg-chart-tick)", fontSize: 10 }} allowDecimals={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
                <Area type="monotone" dataKey="total" name="Total Events" stroke="#5B8CFF" strokeWidth={2} fill={`url(#${totalGradId})`} />
                <Area type="monotone" dataKey="threats" name="Threats" stroke="#f43f5e" strokeWidth={2} fill={`url(#${threatGradId})`} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      <ChartCard title="Decisions Breakdown" subtitle="BLOCK vs REVIEW vs SANITIZE vs ALLOW" ariaLabel="Firewall decisions stacked bar chart">
        {!hasSeries ? (
          <EmptyChart message="No decision data recorded for this period." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={series}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--lg-chart-grid)" />
                <XAxis dataKey="date" tick={{ fill: "var(--lg-chart-tick)", fontSize: 10 }} tickFormatter={(v: string) => v.slice(5)} />
                <YAxis tick={{ fill: "var(--lg-chart-tick)", fontSize: 10 }} allowDecimals={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
                <Bar dataKey="ALLOW" stackId="a" fill="#2dd4bf" name="ALLOW" />
                <Bar dataKey="SANITIZE" stackId="a" fill="#f59e0b" name="SANITIZE" />
                <Bar dataKey="REVIEW" stackId="a" fill="#A996FF" name="REVIEW" />
                <Bar dataKey="BLOCK" stackId="a" fill="#f43f5e" name="BLOCK" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      <ChartCard title="Threat Detection Trend" subtitle="Flagged threats (BLOCK + REVIEW + SANITIZE) per bucket" ariaLabel="Threat detection trend line chart">
        {!hasSeries ? (
          <EmptyChart message="No threat trend data yet." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={series}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--lg-chart-grid)" />
                <XAxis dataKey="date" tick={{ fill: "var(--lg-chart-tick)", fontSize: 10 }} tickFormatter={(v: string) => v.slice(5)} />
                <YAxis tick={{ fill: "var(--lg-chart-tick)", fontSize: 10 }} allowDecimals={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
                <Line type="monotone" dataKey="BLOCK" stroke="#f43f5e" strokeWidth={2} dot={{ r: 2.5 }} />
                <Line type="monotone" dataKey="REVIEW" stroke="#A996FF" strokeWidth={2} dot={{ r: 2.5 }} />
                <Line type="monotone" dataKey="SANITIZE" stroke="#f59e0b" strokeWidth={2} dot={{ r: 2.5 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      <ChartCard title="Threat Category Distribution" subtitle="Most frequently triggered non-benign categories" ariaLabel="Threat category distribution bar chart">
        {!hasCategories ? (
          <EmptyChart message="No threat categories triggered in this period." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={dist!.categories.slice(0, 8)} layout="vertical" margin={{ left: 6, right: 16 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--lg-chart-grid)" />
                <XAxis type="number" tick={{ fill: "var(--lg-chart-tick)", fontSize: 10 }} allowDecimals={false} />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={120}
                  tick={{ fill: "var(--lg-chart-tick-strong)", fontSize: 10 }}
                  tickFormatter={(v: string) => (v.length > 17 ? `${v.slice(0, 16)}…` : v)}
                />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Bar dataKey="count" name="Events" fill="#9CC2FF" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      <ChartCard title="Severity Distribution" subtitle="Low, medium, high, and critical event proportions" ariaLabel="Severity distribution donut chart">
        {!hasSeverities ? (
          <EmptyChart message="No severity data recorded for this period." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={dist!.severities} dataKey="count" nameKey="name" cx="50%" cy="50%" innerRadius={52} outerRadius={80} paddingAngle={3}>
                  {dist!.severities.map((s) => (
                    <Cell key={s.name} fill={SEV_COLORS[s.name] || "#64748b"} />
                  ))}
                </Pie>
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      <ChartCard title="Input vs Output Inspection" subtitle="Separates prompt, model response, and full chat events" ariaLabel="Input vs output inspection distribution donut chart">
        {!hasDirections ? (
          <EmptyChart message="No direction breakdown available yet." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={dist!.directions!} dataKey="count" nameKey="name" cx="50%" cy="50%" innerRadius={52} outerRadius={80} paddingAngle={3}>
                  {dist!.directions!.map((d) => (
                    <Cell key={d.name} fill={DIR_COLORS[d.name] || "#5B8CFF"} />
                  ))}
                </Pie>
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      <ChartCard title="Attack Category Trends" subtitle="Top 5 threat categories tracked over time" ariaLabel="Attack category trends multi-series area chart">
        {!hasCatTrends ? (
          <EmptyChart message="No multi-category threat history yet." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={catTrends!.series}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--lg-chart-grid)" />
                <XAxis dataKey="date" tick={{ fill: "var(--lg-chart-tick)", fontSize: 10 }} tickFormatter={(v: string) => v.slice(5)} />
                <YAxis tick={{ fill: "var(--lg-chart-tick)", fontSize: 10 }} allowDecimals={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
                {catTrends!.categories.map((cat, idx) => (
                  <Area
                    key={cat}
                    type="monotone"
                    dataKey={cat}
                    stackId="cats"
                    stroke={TREND_PALETTE[idx % TREND_PALETTE.length]}
                    fill={TREND_PALETTE[idx % TREND_PALETTE.length]}
                    fillOpacity={0.22}
                  />
                ))}
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      <ChartCard title="Average Inspection Latency" subtitle="Firewall overhead in milliseconds (lower is better)" ariaLabel="Average inspection latency area chart">
        {!hasSeries ? (
          <EmptyChart message="No latency telemetry recorded yet." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={series}>
                <defs>
                  <linearGradient id={latGradId} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#9CC2FF" stopOpacity={0.34} />
                    <stop offset="95%" stopColor="#9CC2FF" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--lg-chart-grid)" />
                <XAxis dataKey="date" tick={{ fill: "var(--lg-chart-tick)", fontSize: 10 }} tickFormatter={(v: string) => v.slice(5)} />
                <YAxis tick={{ fill: "var(--lg-chart-tick)", fontSize: 10 }} unit="ms" />
                <Tooltip contentStyle={TOOLTIP_STYLE} formatter={(val) => [`${val} ms`, "Avg Latency"]} />
                <Area type="monotone" dataKey="avg_latency_ms" name="Avg Latency (ms)" stroke="#9CC2FF" strokeWidth={2} fill={`url(#${latGradId})`} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      <ChartCard
        title="Activity Patterns (UTC)"
        subtitle={patternView === "hourly" ? "Traffic & threats by hour of day" : "Traffic & threats by day of week"}
        ariaLabel="Daily and hourly activity pattern bar chart"
        action={
          <div className="lg-elevated inline-flex rounded-lg border p-0.5 text-[11px]">
            <button
              type="button"
              aria-pressed={patternView === "hourly"}
              onClick={() => setPatternView("hourly")}
              className={`rounded-md px-2.5 py-0.5 transition-colors cursor-pointer ${
                patternView === "hourly" ? "bg-[var(--lg-surface-solid)] lg-text-primary font-semibold shadow-sm" : "lg-text-muted"
              }`}
            >
              Hourly
            </button>
            <button
              type="button"
              aria-pressed={patternView === "daily"}
              onClick={() => setPatternView("daily")}
              className={`rounded-md px-2.5 py-0.5 transition-colors cursor-pointer ${
                patternView === "daily" ? "bg-[var(--lg-surface-solid)] lg-text-primary font-semibold shadow-sm" : "lg-text-muted"
              }`}
            >
              Daily
            </button>
          </div>
        }
      >
        {!hasPatterns ? (
          <EmptyChart message="No activity pattern data for this period." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={
                  patternView === "hourly"
                    ? patterns!.hourly.map((h) => ({ label: h.hour, total: h.total, threats: h.threats }))
                    : patterns!.daily.map((d) => ({ label: d.day, total: d.total, threats: d.threats }))
                }
              >
                <CartesianGrid strokeDasharray="3 3" stroke="var(--lg-chart-grid)" />
                <XAxis dataKey="label" tick={{ fill: "var(--lg-chart-tick)", fontSize: 10 }} />
                <YAxis tick={{ fill: "var(--lg-chart-tick)", fontSize: 10 }} allowDecimals={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
                <Bar dataKey="total" name="Total" fill="#5B8CFF" radius={[3, 3, 0, 0]} />
                <Bar dataKey="threats" name="Threats" fill="#f43f5e" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      <ChartCard title="Benchmark Performance Trends" subtitle="Precision, Recall, F1, and False-Positive Rate (%)" ariaLabel="Benchmark performance trends line chart">
        {!hasBench ? (
          <EmptyChart message="Run a Red-Team Benchmark to track historical F1, precision, and recall." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={benchTrends}>
                <CartesianGrid strokeDasharray="3 3" stroke="var(--lg-chart-grid)" />
                <XAxis dataKey="date" tick={{ fill: "var(--lg-chart-tick)", fontSize: 10 }} tickFormatter={(v: string) => v.slice(5, 10)} />
                <YAxis domain={[0, 100]} tick={{ fill: "var(--lg-chart-tick)", fontSize: 10 }} unit="%" />
                <Tooltip contentStyle={TOOLTIP_STYLE} formatter={(val) => [`${val}%`, ""]} />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
                <Line type="monotone" dataKey="f1" name="F1 (%)" stroke="#5B8CFF" strokeWidth={2.2} dot={{ r: 3 }} />
                <Line type="monotone" dataKey="precision" name="Precision (%)" stroke="#2dd4bf" strokeWidth={1.8} dot={{ r: 2 }} />
                <Line type="monotone" dataKey="recall" name="Recall (%)" stroke="#A996FF" strokeWidth={1.8} dot={{ r: 2 }} />
                <Line type="monotone" dataKey="fpr" name="FPR (%)" stroke="#f43f5e" strokeWidth={1.8} strokeDasharray="4 4" dot={{ r: 2 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>
    </div>
  );
}
