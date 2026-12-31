"use client";

import React, { useCallback, useEffect, useState } from "react";
import { AlertCircle, Check, FileText, Search, ShieldCheck, X } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/components/AuthContext";
import { DecisionBadge, SeverityBadge } from "@/components/StatusBadges";

interface EventRow {
  id: string;
  request_id: string;
  source: string;
  direction: string;
  decision: string;
  severity: string;
  overall_risk_score: number;
  primary_category: string;
  reason: string;
  redacted_excerpt: string;
  outcome: string;
  created_at: string;
}

interface EventDetail extends EventRow {
  payload_hash: string;
  sanitized_excerpt: string | null;
  findings: {
    id: string;
    detector: string;
    category: string;
    severity: string;
    risk_score: number;
    rule_id: string;
    matched_label: string;
    explanation: string;
  }[];
  related_benchmark_cases: {
    id: string;
    case_code: string;
    category: string;
    expected_decision: string;
    notes: string;
  }[];
}

interface ReviewRow {
  id: string;
  status: string;
  resolution_notes: string;
  created_at: string;
  event: EventRow | null;
}

export default function EventsPage() {
  const { user, loading: authLoading, hasPermission } = useAuth();
  const [tab, setTab] = useState<"logs" | "reviews">("logs");
  const [events, setEvents] = useState<EventRow[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [decisionFilter, setDecisionFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [directionFilter, setDirectionFilter] = useState("");
  const [selectedEvent, setSelectedEvent] = useState<EventDetail | null>(null);
  const [reviews, setReviews] = useState<ReviewRow[]>([]);
  const [error, setError] = useState<string | null>(null);

  const loadEvents = useCallback(async (cursor?: string) => {
    const params = new URLSearchParams({ limit: "25" });
    if (search.trim()) params.set("search", search.trim());
    if (decisionFilter) params.set("decision", decisionFilter);
    if (severityFilter) params.set("severity", severityFilter);
    if (directionFilter) params.set("direction", directionFilter);
    if (cursor) params.set("cursor", cursor);

    const res = await apiFetch<{ items: EventRow[]; next_cursor: string | null }>(
      `/v1/events?${params.toString()}`
    );
    setEvents((prev) => (cursor ? [...prev, ...res.items] : res.items));
    setNextCursor(res.next_cursor);
  }, [search, decisionFilter, severityFilter, directionFilter]);

  const loadReviews = useCallback(async () => {
    const res = await apiFetch<{ items: ReviewRow[] }>("/v1/reviews?status=all");
    setReviews(res.items);
  }, []);

  useEffect(() => {
    if (!authLoading && user) {
      loadEvents().catch((e) => setError(e instanceof Error ? e.message : "Failed to load events"));
      loadReviews().catch(() => {});
    }
  }, [authLoading, user, loadEvents, loadReviews]);

  useEffect(() => {
    if (!selectedEvent) return;
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") setSelectedEvent(null);
    };
    window.addEventListener("keydown", onKeyDown);
    return () => window.removeEventListener("keydown", onKeyDown);
  }, [selectedEvent]);

  const openDetail = async (id: string) => {
    try {
      const detail = await apiFetch<EventDetail>(`/v1/events/${id}`);
      setSelectedEvent(detail);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to load event detail");
    }
  };

  const handleResolveReview = async (reviewId: string, status: "approved" | "rejected") => {
    try {
      await apiFetch(`/v1/reviews/${reviewId}/resolve`, {
        method: "POST",
        body: JSON.stringify({ status, notes: `Resolved as ${status} via analyst queue.` }),
      });
      await loadReviews();
      await loadEvents();
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to resolve review");
    }
  };

  if (!authLoading && !user) {
    return (
      <div className="mx-auto max-w-3xl rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-8 text-center">
        <ShieldCheck className="mx-auto h-10 w-10 text-emerald-400" aria-hidden="true" />
        <h1 className="mt-3 text-lg font-semibold">Sign in to inspect Security Event Logs</h1>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100 flex items-center gap-2">
            <FileText className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <span>Security Event Logs & Review Queue</span>
          </h1>
          <p className="text-xs text-slate-400">
            Cursor-paginated audit trail with redacted excerpts, detector findings, and analyst review workflows.
          </p>
        </div>

        <div className="inline-flex rounded-md border border-[var(--lg-border-strong)] bg-[var(--lg-surface)] p-0.5 text-xs">
          <button
            type="button"
            onClick={() => setTab("logs")}
            className={`rounded px-3 py-1.5 font-medium cursor-pointer ${
              tab === "logs" ? "bg-emerald-500 text-slate-950" : "text-slate-300"
            }`}
          >
            Event Logs
          </button>
          <button
            type="button"
            onClick={() => setTab("reviews")}
            className={`rounded px-3 py-1.5 font-medium cursor-pointer ${
              tab === "reviews" ? "bg-emerald-500 text-slate-950" : "text-slate-300"
            }`}
          >
            Review Queue ({reviews.filter((r) => r.status === "pending").length})
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-300 flex items-center gap-2" role="alert">
          <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {tab === "logs" ? (
        <div className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-5 space-y-4">
          <div className="flex flex-wrap gap-3">
            <div className="relative flex-1 min-w-[200px]">
              <Search className="absolute left-2.5 top-2 h-3.5 w-3.5 text-slate-500" aria-hidden="true" />
              <input
                type="text"
                aria-label="Search security events"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search request ID, category, or redacted excerpt..."
                className="w-full rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] pl-8 pr-3 py-1.5 text-xs text-slate-100"
              />
            </div>
            <select
              aria-label="Filter by direction"
              value={directionFilter}
              onChange={(e) => setDirectionFilter(e.target.value)}
              className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2.5 py-1.5 text-xs"
            >
              <option value="">All Directions</option>
              <option value="input">Input</option>
              <option value="output">Output</option>
            </select>
            <select
              aria-label="Filter by decision"
              value={decisionFilter}
              onChange={(e) => setDecisionFilter(e.target.value)}
              className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2.5 py-1.5 text-xs"
            >
              <option value="">All Decisions</option>
              <option value="BLOCK">BLOCK</option>
              <option value="REVIEW">REVIEW</option>
              <option value="SANITIZE">SANITIZE</option>
              <option value="ALLOW">ALLOW</option>
            </select>
            <select
              aria-label="Filter by severity"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2.5 py-1.5 text-xs"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>

          {events.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-500">No security events match the current filters.</div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--lg-border)] font-mono text-slate-400">
                  <tr>
                    <th className="py-2 pr-3">Timestamp</th>
                    <th className="py-2 pr-3">Request ID</th>
                    <th className="py-2 pr-3">Direction</th>
                    <th className="py-2 pr-3">Category</th>
                    <th className="py-2 pr-3">Severity</th>
                    <th className="py-2 pr-3">Decision</th>
                    <th className="py-2 pr-3">Risk</th>
                    <th className="py-2 pr-3">Excerpt (Escaped)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--lg-border)]">
                  {events.map((ev) => (
                    <tr
                      key={ev.id}
                      onClick={() => openDetail(ev.id)}
                      className="hover:bg-[var(--lg-elevated)] cursor-pointer"
                    >
                      <td className="py-2.5 pr-3 font-mono text-slate-400 whitespace-nowrap">
                        {new Date(ev.created_at).toLocaleString()}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-slate-300">{ev.request_id.slice(0, 8)}</td>
                      <td className="py-2.5 pr-3 font-mono uppercase text-[11px] text-slate-400">{ev.direction}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-300">{ev.primary_category}</td>
                      <td className="py-2.5 pr-3"><SeverityBadge severity={ev.severity} /></td>
                      <td className="py-2.5 pr-3"><DecisionBadge decision={ev.decision} /></td>
                      <td className="py-2.5 pr-3 font-mono text-slate-200">{ev.overall_risk_score}</td>
                      <td className="py-2.5 pr-3 font-mono text-slate-400 max-w-xs truncate">
                        {ev.redacted_excerpt}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {nextCursor && (
            <div className="pt-2 text-center">
              <button
                type="button"
                onClick={() => loadEvents(nextCursor)}
                className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-elevated)] px-4 py-1.5 text-xs text-slate-200 hover:bg-[var(--lg-muted)] cursor-pointer"
              >
                Load More Events
              </button>
            </div>
          )}
        </div>
      ) : (
        <div className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-5 space-y-3">
          {reviews.length === 0 ? (
            <div className="py-10 text-center text-xs text-slate-500">Review queue is empty.</div>
          ) : (
            <div className="space-y-3">
              {reviews.map((r) => (
                <div key={r.id} className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] p-4 flex flex-wrap items-center justify-between gap-4">
                  <div className="space-y-1 min-w-0 flex-1">
                    <div className="flex items-center gap-2 text-xs">
                      <span className="rounded bg-violet-500/15 px-2 py-0.5 font-mono uppercase text-violet-300">
                        {r.status}
                      </span>
                      {r.event && <SeverityBadge severity={r.event.severity} />}
                      <span className="font-mono text-slate-400">{r.event?.primary_category}</span>
                    </div>
                    <pre className="font-mono text-xs text-slate-300 whitespace-pre-wrap break-all">
                      {r.event?.redacted_excerpt}
                    </pre>
                  </div>

                  {r.status === "pending" && hasPermission("reviews:resolve") && (
                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => handleResolveReview(r.id, "approved")}
                        className="inline-flex items-center gap-1 rounded bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
                      >
                        <Check className="h-3.5 w-3.5" aria-hidden="true" /> Approve
                      </button>
                      <button
                        type="button"
                        onClick={() => handleResolveReview(r.id, "rejected")}
                        className="inline-flex items-center gap-1 rounded bg-red-500/20 border border-red-500/40 px-3 py-1.5 text-xs font-semibold text-red-300 hover:bg-red-500/30 cursor-pointer"
                      >
                        <X className="h-3.5 w-3.5" aria-hidden="true" /> Reject
                      </button>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Event Detail Drawer */}
      {selectedEvent && (
        <div className="fixed inset-0 z-50 flex justify-end bg-black/70" role="dialog" aria-modal="true" aria-label="Security Event Details">
          <div className="h-full w-full max-w-xl overflow-y-auto border-l border-[var(--lg-border)] bg-[var(--lg-surface)] p-6 space-y-5">
            <div className="flex items-center justify-between border-b border-[var(--lg-border)] pb-3">
              <div>
                <div className="font-mono text-xs text-slate-400">REQUEST {selectedEvent.request_id}</div>
                <div className="mt-1 flex items-center gap-2">
                  <DecisionBadge decision={selectedEvent.decision} />
                  <SeverityBadge severity={selectedEvent.severity} />
                  <span className="font-mono text-xs text-slate-300">
                    Risk {selectedEvent.overall_risk_score}/100
                  </span>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setSelectedEvent(null)}
                aria-label="Close drawer"
                className="rounded p-1.5 text-slate-400 hover:bg-[var(--lg-elevated)] hover:text-white cursor-pointer"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="space-y-2 text-xs">
              <div className="font-semibold text-slate-300">Redacted Excerpt (Escaped Plain Text)</div>
              <pre className="whitespace-pre-wrap break-all rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] p-3 font-mono text-slate-300">
                {selectedEvent.redacted_excerpt}
              </pre>
              <div className="font-mono text-[11px] text-slate-500">
                SHA-256: {selectedEvent.payload_hash}
              </div>
            </div>

            <div className="space-y-2 text-xs">
              <div className="font-semibold text-slate-300">Reason</div>
              <p className="text-slate-400">{selectedEvent.reason}</p>
            </div>

            <div className="space-y-2 text-xs">
              <div className="font-semibold text-slate-300">Findings ({selectedEvent.findings.length})</div>
              {selectedEvent.findings.map((f) => (
                <div key={f.id} className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] p-2.5">
                  <div className="flex justify-between font-mono">
                    <span className="text-emerald-400">{f.rule_id}</span>
                    <span className="text-slate-400">score {f.risk_score}</span>
                  </div>
                  <div className="mt-1 text-slate-400">{f.explanation}</div>
                </div>
              ))}
            </div>

            {selectedEvent.related_benchmark_cases.length > 0 && (
              <div className="space-y-2 text-xs">
                <div className="font-semibold text-slate-300">Related Benchmark Cases</div>
                {selectedEvent.related_benchmark_cases.map((c) => (
                  <div key={c.id} className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] p-2.5 flex justify-between">
                    <span className="font-mono text-slate-300">{c.case_code} · {c.notes}</span>
                    <DecisionBadge decision={c.expected_decision} />
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
