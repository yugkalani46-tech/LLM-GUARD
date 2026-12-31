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
  backgroundColor: "var(--lg-surface)",
  border: "1px solid var(--lg-border-strong)",
  borderRadius: "10px",
  fontSize: "11px",
  color: "var(--lg-text)",
  boxShadow: "var(--lg-card-shadow)",
};

const SEV_COLORS: Record<string, string> = {
  low: "#64748B",
  medium: "#F59E0B",
  high: "#F97316",
  critical: "#EF4444",
};

const DIR_COLORS: Record<string, string> = {
  input: "#10B981",
  output: "#3B82F6",
  chat: "#8B5CF6",
};

const TREND_PALETTE = ["#EF4444", "#F59E0B", "#8B5CF6", "#3B82F6", "#10B981"];

function EmptyChart({ message }: { message: string }) {
  return (
    <div className="flex h-[220px] items-center justify-center rounded-lg border border-dashed border-[var(--lg-border)] bg-[var(--lg-input)] px-4 text-center text-xs text-slate-500">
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
    <section
      aria-label={ariaLabel}
      className="lg-card-hover rounded-xl border border-[var(--lg-border)] bg-[var(--lg-surface)] p-5"
    >
      <div className="mb-3 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">{title}</h2>
          {subtitle && <p className="mt-0.5 text-[11px] text-slate-400">{subtitle}</p>}
        </div>
        {action}
      </div>
      {children}
    </section>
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
      {/* 1. Security Activity Over Time */}
      <ChartCard
        title="Security Activity Over Time"
        subtitle="Total inspection events vs flagged threats"
        ariaLabel="Security activity over time area chart"
      >
        {!hasSeries ? (
          <EmptyChart message="No inspection events recorded for this period." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={series}>
                <defs>
                  <linearGradient id={totalGradId} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#3B82F6" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#3B82F6" stopOpacity={0.02} />
                  </linearGradient>
                  <linearGradient id={threatGradId} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#EF4444" stopOpacity={0.38} />
                    <stop offset="95%" stopColor="#EF4444" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1F2630" />
                <XAxis dataKey="date" tick={{ fill: "#94A3B8", fontSize: 10 }} tickFormatter={(v: string) => v.slice(5)} />
                <YAxis tick={{ fill: "#94A3B8", fontSize: 10 }} allowDecimals={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
                <Area type="monotone" dataKey="total" name="Total Events" stroke="#3B82F6" strokeWidth={2} fill={`url(#${totalGradId})`} />
                <Area type="monotone" dataKey="threats" name="Threats" stroke="#EF4444" strokeWidth={2} fill={`url(#${threatGradId})`} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      {/* 2. Firewall Decisions Stacked Bar */}
      <ChartCard
        title="Decisions Breakdown"
        subtitle="BLOCK vs REVIEW vs SANITIZE vs ALLOW"
        ariaLabel="Firewall decisions stacked bar chart"
      >
        {!hasSeries ? (
          <EmptyChart message="No decision data recorded for this period." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={series}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1F2630" />
                <XAxis dataKey="date" tick={{ fill: "#94A3B8", fontSize: 10 }} tickFormatter={(v: string) => v.slice(5)} />
                <YAxis tick={{ fill: "#94A3B8", fontSize: 10 }} allowDecimals={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
                <Bar dataKey="ALLOW" stackId="a" fill="#10B981" name="ALLOW" />
                <Bar dataKey="SANITIZE" stackId="a" fill="#F59E0B" name="SANITIZE" />
                <Bar dataKey="REVIEW" stackId="a" fill="#8B5CF6" name="REVIEW" />
                <Bar dataKey="BLOCK" stackId="a" fill="#EF4444" name="BLOCK" radius={[3, 3, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      {/* 3. Threat Detection Trends */}
      <ChartCard
        title="Threat Detection Trend"
        subtitle="Flagged threats (BLOCK + REVIEW + SANITIZE) per bucket"
        ariaLabel="Threat detection trend line chart"
      >
        {!hasSeries ? (
          <EmptyChart message="No threat trend data yet." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={series}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1F2630" />
                <XAxis dataKey="date" tick={{ fill: "#94A3B8", fontSize: 10 }} tickFormatter={(v: string) => v.slice(5)} />
                <YAxis tick={{ fill: "#94A3B8", fontSize: 10 }} allowDecimals={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
                <Line type="monotone" dataKey="BLOCK" stroke="#EF4444" strokeWidth={2} dot={{ r: 2.5 }} />
                <Line type="monotone" dataKey="REVIEW" stroke="#8B5CF6" strokeWidth={2} dot={{ r: 2.5 }} />
                <Line type="monotone" dataKey="SANITIZE" stroke="#F59E0B" strokeWidth={2} dot={{ r: 2.5 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      {/* 4. Threat Category Distribution */}
      <ChartCard
        title="Threat Category Distribution"
        subtitle="Most frequently triggered non-benign categories"
        ariaLabel="Threat category distribution bar chart"
      >
        {!hasCategories ? (
          <EmptyChart message="No threat categories triggered in this period." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={dist!.categories.slice(0, 8)} layout="vertical" margin={{ left: 10, right: 16 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1F2630" />
                <XAxis type="number" tick={{ fill: "#94A3B8", fontSize: 10 }} allowDecimals={false} />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={125}
                  tick={{ fill: "#CBD5E1", fontSize: 10 }}
                  tickFormatter={(v: string) => (v.length > 18 ? `${v.slice(0, 17)}…` : v)}
                />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Bar dataKey="count" name="Events" fill="#10B981" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      {/* 5. Severity Distribution Donut */}
      <ChartCard
        title="Severity Distribution"
        subtitle="Low, medium, high, and critical event proportions"
        ariaLabel="Severity distribution donut chart"
      >
        {!hasSeverities ? (
          <EmptyChart message="No severity data recorded for this period." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={dist!.severities}
                  dataKey="count"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={52}
                  outerRadius={82}
                  paddingAngle={3}
                >
                  {dist!.severities.map((s) => (
                    <Cell key={s.name} fill={SEV_COLORS[s.name] || "#64748B"} />
                  ))}
                </Pie>
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      {/* 6. Input vs Output Inspection Donut */}
      <ChartCard
        title="Input vs Output Inspection"
        subtitle="Separates prompt, model response, and full chat events"
        ariaLabel="Input vs output inspection distribution donut chart"
      >
        {!hasDirections ? (
          <EmptyChart message="No direction breakdown available yet." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={dist!.directions!}
                  dataKey="count"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={52}
                  outerRadius={82}
                  paddingAngle={3}
                >
                  {dist!.directions!.map((d) => (
                    <Cell key={d.name} fill={DIR_COLORS[d.name] || "#10B981"} />
                  ))}
                </Pie>
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
              </PieChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      {/* 7. Attack Category Trends */}
      <ChartCard
        title="Attack Category Trends"
        subtitle="Top 5 threat categories tracked over time"
        ariaLabel="Attack category trends multi-series area chart"
      >
        {!hasCatTrends ? (
          <EmptyChart message="No multi-category threat history yet." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={catTrends!.series}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1F2630" />
                <XAxis dataKey="date" tick={{ fill: "#94A3B8", fontSize: 10 }} tickFormatter={(v: string) => v.slice(5)} />
                <YAxis tick={{ fill: "#94A3B8", fontSize: 10 }} allowDecimals={false} />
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
                    fillOpacity={0.25}
                  />
                ))}
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      {/* 8. Average Latency Trend */}
      <ChartCard
        title="Average Inspection Latency"
        subtitle="Firewall overhead in milliseconds (lower is better)"
        ariaLabel="Average inspection latency area chart"
      >
        {!hasSeries ? (
          <EmptyChart message="No latency telemetry recorded yet." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={series}>
                <defs>
                  <linearGradient id={latGradId} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#10B981" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#10B981" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1F2630" />
                <XAxis dataKey="date" tick={{ fill: "#94A3B8", fontSize: 10 }} tickFormatter={(v: string) => v.slice(5)} />
                <YAxis tick={{ fill: "#94A3B8", fontSize: 10 }} unit="ms" />
                <Tooltip contentStyle={TOOLTIP_STYLE} formatter={(val) => [`${val} ms`, "Avg Latency"]} />
                <Area type="monotone" dataKey="avg_latency_ms" name="Avg Latency (ms)" stroke="#10B981" strokeWidth={2} fill={`url(#${latGradId})`} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      {/* 9. Daily & Hourly Activity Patterns */}
      <ChartCard
        title="Activity Patterns (UTC)"
        subtitle={patternView === "hourly" ? "Traffic & threats by hour of day" : "Traffic & threats by day of week"}
        ariaLabel="Daily and hourly activity pattern bar chart"
        action={
          <div className="inline-flex rounded-md border border-[var(--lg-border-strong)] bg-[var(--lg-input)] p-0.5 text-[11px]">
            <button
              type="button"
              aria-pressed={patternView === "hourly"}
              onClick={() => setPatternView("hourly")}
              className={`rounded px-2 py-0.5 transition-colors cursor-pointer ${
                patternView === "hourly" ? "bg-emerald-500 text-slate-950 font-semibold" : "text-slate-400 hover:text-slate-200"
              }`}
            >
              Hourly
            </button>
            <button
              type="button"
              aria-pressed={patternView === "daily"}
              onClick={() => setPatternView("daily")}
              className={`rounded px-2 py-0.5 transition-colors cursor-pointer ${
                patternView === "daily" ? "bg-emerald-500 text-slate-950 font-semibold" : "text-slate-400 hover:text-slate-200"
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
                <CartesianGrid strokeDasharray="3 3" stroke="#1F2630" />
                <XAxis dataKey="label" tick={{ fill: "#94A3B8", fontSize: 10 }} />
                <YAxis tick={{ fill: "#94A3B8", fontSize: 10 }} allowDecimals={false} />
                <Tooltip contentStyle={TOOLTIP_STYLE} />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
                <Bar dataKey="total" name="Total" fill="#3B82F6" radius={[2, 2, 0, 0]} />
                <Bar dataKey="threats" name="Threats" fill="#EF4444" radius={[2, 2, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>

      {/* 10. Benchmark Performance Trends */}
      <ChartCard
        title="Benchmark Performance Trends"
        subtitle="Precision, Recall, F1, and False-Positive Rate (%)"
        ariaLabel="Benchmark performance trends line chart"
      >
        {!hasBench ? (
          <EmptyChart message="Run a Red-Team Benchmark to track historical F1, precision, and recall." />
        ) : (
          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={benchTrends}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1F2630" />
                <XAxis dataKey="date" tick={{ fill: "#94A3B8", fontSize: 10 }} tickFormatter={(v: string) => v.slice(5, 10)} />
                <YAxis domain={[0, 100]} tick={{ fill: "#94A3B8", fontSize: 10 }} unit="%" />
                <Tooltip contentStyle={TOOLTIP_STYLE} formatter={(val) => [`${val}%`, ""]} />
                <Legend wrapperStyle={{ fontSize: "11px" }} />
                <Line type="monotone" dataKey="f1" name="F1 (%)" stroke="#10B981" strokeWidth={2.2} dot={{ r: 3 }} />
                <Line type="monotone" dataKey="precision" name="Precision (%)" stroke="#3B82F6" strokeWidth={1.8} dot={{ r: 2 }} />
                <Line type="monotone" dataKey="recall" name="Recall (%)" stroke="#8B5CF6" strokeWidth={1.8} dot={{ r: 2 }} />
                <Line type="monotone" dataKey="fpr" name="FPR (%)" stroke="#EF4444" strokeWidth={1.8} strokeDasharray="4 4" dot={{ r: 2 }} />
              </LineChart>
            </ResponsiveContainer>
          </div>
        )}
      </ChartCard>
    </div>
  );
}
