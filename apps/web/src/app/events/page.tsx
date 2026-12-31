"use client";

import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import Link from "next/link";
import { AnimatePresence, motion } from "framer-motion";
import {
  AlertCircle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Clock,
  Copy,
  FileText,
  Filter,
  Loader2,
  RefreshCw,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/components/AuthContext";
import { DecisionBadge, SeverityBadge } from "@/components/StatusBadges";
import { AnimatedCounter, SpotlightCard } from "@/components/MotionPrimitives";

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
  latency_ms?: number;
  created_at: string;
}

interface EventDetail extends EventRow {
  payload_hash: string;
  sanitized_excerpt: string | null;
  recommended_action?: string;
  engine_version?: string;
  llm_called?: boolean;
  findings: {
    id: string;
    detector: string;
    category: string;
    severity: string;
    confidence?: number;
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
    severity?: string;
    notes: string;
  }[];
  review_item?: {
    id: string;
    status: string;
    resolution_notes: string;
    resolved_at: string | null;
  } | null;
}

interface ReviewRow {
  id: string;
  status: string;
  resolution_notes: string;
  created_at: string;
  resolved_at?: string | null;
  event: EventRow | null;
}

function RiskMeter({ score }: { score: number }) {
  const clamped = Math.max(0, Math.min(100, score));
  const fill = clamped >= 75 ? "#f43f5e" : clamped >= 50 ? "#fb923c" : clamped >= 25 ? "#f59e0b" : "#2dd4bf";
  return (
    <div className="flex items-center gap-2">
      <svg
        className="h-1.5 w-12 shrink-0 overflow-hidden rounded-full bg-[var(--lg-muted)]"
        viewBox="0 0 48 6"
        preserveAspectRatio="none"
        aria-hidden="true"
      >
        <rect x={0} y={0} width={Math.round((clamped / 100) * 48)} height={6} rx={3} fill={fill} />
      </svg>
      <span className="lg-text-primary w-6 font-mono text-xs font-semibold tabular-nums">{clamped}</span>
    </div>
  );
}

function formatShortTime(iso: string): string {
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export default function EventsPage() {
  const { user, loading: authLoading, hasPermission } = useAuth();
  const [tab, setTab] = useState<"logs" | "reviews">("logs");

  // Event logs state
  const [events, setEvents] = useState<EventRow[]>([]);
  const [nextCursor, setNextCursor] = useState<string | null>(null);
  const [loadingEvents, setLoadingEvents] = useState(false);
  const [loadingMore, setLoadingMore] = useState(false);
  const [lastSyncedAt, setLastSyncedAt] = useState<string | null>(null);

  // Filters (with debounced search)
  const [searchInput, setSearchInput] = useState("");
  const [debouncedSearch, setDebouncedSearch] = useState("");
  const [decisionFilter, setDecisionFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [directionFilter, setDirectionFilter] = useState("");
  const [sortOrder, setSortOrder] = useState<"created_at_desc" | "risk_desc">("created_at_desc");
  const [mobileFiltersOpen, setMobileFiltersOpen] = useState(false);

  // Detail drawer state
  const [selectedEvent, setSelectedEvent] = useState<EventDetail | null>(null);
  const [loadingDetailId, setLoadingDetailId] = useState<string | null>(null);
  const [expandedFindings, setExpandedFindings] = useState<Record<string, boolean>>({});
  const [copiedId, setCopiedId] = useState(false);
  const [reportingEventId, setReportingEventId] = useState<string | null>(null);
  const [reportedIds, setReportedIds] = useState<Record<string, boolean>>({});
  const closeBtnRef = useRef<HTMLButtonElement | null>(null);
  const lastTriggerRef = useRef<HTMLElement | null>(null);

  // Review queue state
  const [reviews, setReviews] = useState<ReviewRow[]>([]);
  const [pendingTotal, setPendingTotal] = useState(0);
  const [reviewFilter, setReviewFilter] = useState<"pending" | "all" | "approved" | "rejected">("pending");
  const [loadingReviews, setLoadingReviews] = useState(false);
  const [confirmAction, setConfirmAction] = useState<{ id: string; status: "approved" | "rejected" } | null>(null);
  const [reviewNotes, setReviewNotes] = useState<Record<string, string>>({});
  const [resolvingId, setResolvingId] = useState<string | null>(null);
  const [eventsRefreshTick, setEventsRefreshTick] = useState(0);
  const [reviewsRefreshTick, setReviewsRefreshTick] = useState(0);

  // Feedback
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  // Concurrency guards
  const eventsAbortRef = useRef<AbortController | null>(null);
  const eventsGenRef = useRef(0);
  const eventsQueryKeyRef = useRef<string>("");
  const detailAbortRef = useRef<AbortController | null>(null);
  const reviewsAbortRef = useRef<AbortController | null>(null);

  // Debounce search input (280ms)
  useEffect(() => {
    const timer = window.setTimeout(() => {
      setDebouncedSearch(searchInput.trim());
    }, 280);
    return () => window.clearTimeout(timer);
  }, [searchInput]);

  const loadEvents = useCallback(
    async (cursor?: string) => {
      eventsAbortRef.current?.abort();
      const controller = new AbortController();
      eventsAbortRef.current = controller;
      const gen = ++eventsGenRef.current;

      const baseParams = new URLSearchParams({ limit: "25", sort: sortOrder });
      if (debouncedSearch) baseParams.set("search", debouncedSearch);
      if (decisionFilter) baseParams.set("decision", decisionFilter);
      if (severityFilter) baseParams.set("severity", severityFilter);
      if (directionFilter) baseParams.set("direction", directionFilter);
      const queryKey = baseParams.toString();
      const isQueryChange = !cursor && eventsQueryKeyRef.current !== "" && eventsQueryKeyRef.current !== queryKey;

      if (cursor) {
        setLoadingMore(true);
      } else {
        setLoadingEvents(true);
        if (isQueryChange) {
          // Clear rows and continuation cursor together when switching filters/search/sort
          // so stale events never appear under new controls. For same-query refreshes,
          // retain both rows and cursor intact if the refresh request fails.
          setEvents([]);
          setNextCursor(null);
        }
      }
      setError(null);

      try {
        const params = new URLSearchParams(baseParams);
        if (cursor) params.set("cursor", cursor);

        const res = await apiFetch<{ items: EventRow[]; next_cursor: string | null }>(
          `/v1/events?${params.toString()}`,
          { signal: controller.signal }
        );
        if (gen !== eventsGenRef.current) return;
        eventsQueryKeyRef.current = queryKey;
        setEvents((prev) => (cursor ? [...prev, ...res.items] : res.items));
        setNextCursor(res.next_cursor);
        setLastSyncedAt(new Date().toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit" }));
      } catch (e: unknown) {
        if (controller.signal.aborted || gen !== eventsGenRef.current) return;
        setError(e instanceof Error ? e.message : "Failed to load security events");
      } finally {
        if (gen === eventsGenRef.current) {
          setLoadingEvents(false);
          setLoadingMore(false);
        }
      }
    },
    [debouncedSearch, decisionFilter, severityFilter, directionFilter, sortOrder]
  );

  const loadReviews = useCallback(async (statusOverride?: "pending" | "all" | "approved" | "rejected") => {
    reviewsAbortRef.current?.abort();
    const controller = new AbortController();
    reviewsAbortRef.current = controller;
    const requestedStatus = statusOverride ?? reviewFilter;
    setLoadingReviews(true);
    if (tab === "reviews") setError(null);
    try {
      // Always fetch pending directly so resolved items exceeding the API's 100-row cap never hide older pending reviews
      const [listRes, pendingRes] = await Promise.all([
        apiFetch<{ items: ReviewRow[] }>(`/v1/reviews?status=${encodeURIComponent(requestedStatus)}`, {
          signal: controller.signal,
        }),
        requestedStatus === "pending"
          ? Promise.resolve(null)
          : apiFetch<{ items: ReviewRow[] }>("/v1/reviews?status=pending", {
              signal: controller.signal,
            }),
      ]);
      if (!controller.signal.aborted) {
        setReviews(listRes.items);
        setPendingTotal(pendingRes ? pendingRes.items.length : listRes.items.length);
      }
    } catch (e: unknown) {
      if (!controller.signal.aborted && tab === "reviews") {
        setError(e instanceof Error ? e.message : "Failed to load review queue");
      }
    } finally {
      if (!controller.signal.aborted) setLoadingReviews(false);
    }
  }, [tab, reviewFilter]);

  // Reset cursor & fetch events when filters/search/sort or post-resolve refresh tick change
  useEffect(() => {
    if (!authLoading && user) {
      loadEvents();
    }
    return () => eventsAbortRef.current?.abort();
  }, [authLoading, user, loadEvents, eventsRefreshTick]);

  // Fetch pending review count once on mount (NOT on every keystroke/filter)
  useEffect(() => {
    if (!authLoading && user) {
      loadReviews("pending");
    }
    return () => reviewsAbortRef.current?.abort();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [authLoading, user]);

  // Refresh reviews when switching to the reviews tab, changing its status filter, or after resolution
  useEffect(() => {
    if (!authLoading && user && (tab === "reviews" || reviewsRefreshTick > 0)) {
      loadReviews(reviewFilter);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tab, reviewFilter, reviewsRefreshTick]);

  // Keyboard accessibility & focus return for detail drawer
  useEffect(() => {
    if (!selectedEvent) return;
    closeBtnRef.current?.focus();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        setSelectedEvent(null);
      }
    };
    window.addEventListener("keydown", onKeyDown);
    return () => {
      window.removeEventListener("keydown", onKeyDown);
      lastTriggerRef.current?.focus();
    };
  }, [selectedEvent]);

  useEffect(() => {
    return () => {
      detailAbortRef.current?.abort();
    };
  }, []);

  const openDetail = async (id: string, trigger?: HTMLElement | null) => {
    if (loadingDetailId === id) return;
    if (trigger) lastTriggerRef.current = trigger;
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;
    setLoadingDetailId(id);
    setError(null);
    setCopiedId(false);
    setExpandedFindings({});
    try {
      const detail = await apiFetch<EventDetail>(`/v1/events/${id}`, {
        signal: controller.signal,
      });
      if (!controller.signal.aborted) {
        setSelectedEvent(detail);
      }
    } catch (e: unknown) {
      if (!controller.signal.aborted) {
        setError(e instanceof Error ? e.message : "Failed to load event detail");
      }
    } finally {
      if (!controller.signal.aborted) setLoadingDetailId(null);
    }
  };

  const handleResolveReview = async (reviewId: string, status: "approved" | "rejected") => {
    if (resolvingId) return;
    setResolvingId(reviewId);
    setError(null);
    setNotice(null);
    try {
      const note = (reviewNotes[reviewId] || "").trim() || `Resolved as ${status} via analyst queue.`;
      await apiFetch(`/v1/reviews/${reviewId}/resolve`, {
        method: "POST",
        body: JSON.stringify({ status, notes: note }),
      });
      setConfirmAction(null);
      setNotice(`Review marked as ${status}.`);
      // Trigger both refreshes via effects so they always read the latest active filters
      setReviewsRefreshTick((t) => t + 1);
      setEventsRefreshTick((t) => t + 1);
    } catch (e: unknown) {
      setError(e instanceof Error ? e.message : "Failed to resolve review item");
    } finally {
      setResolvingId(null);
    }
  };

  const clearFilters = () => {
    setSearchInput("");
    setDebouncedSearch("");
    setDecisionFilter("");
    setSeverityFilter("");
    setDirectionFilter("");
    setSortOrder("created_at_desc");
  };

  const activeFilterCount = [
    debouncedSearch,
    decisionFilter,
    severityFilter,
    directionFilter,
  ].filter(Boolean).length;

  // Accurate scoped metrics from the currently loaded event slice (no fabricated totals)
  const scopedStats = useMemo(() => {
    let blocked = 0;
    let review = 0;
    let highCrit = 0;
    for (const ev of events) {
      if (ev.decision === "BLOCK") blocked++;
      if (ev.decision === "REVIEW") review++;
      if (ev.severity === "critical" || ev.severity === "high") highCrit++;
    }
    return { loaded: events.length, blocked, review, highCrit };
  }, [events]);

  const pendingCount = pendingTotal;
  const visibleReviews = reviews;

  const copyRequestId = async (rid: string) => {
    try {
      await navigator.clipboard.writeText(rid);
      setCopiedId(true);
      setTimeout(() => setCopiedId(false), 1800);
    } catch {
      // Ignore clipboard errors in restricted environments
    }
  };

  if (authLoading) {
    return (
      <div className="space-y-4" aria-busy="true" aria-label="Loading security events">
        <div className="lg-skeleton h-10 w-64 rounded-md" />
        <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-4">
          {Array.from({ length: 4 }).map((_, i) => (
            <div key={i} className="lg-skeleton h-[72px] rounded-lg" />
          ))}
        </div>
        <div className="lg-skeleton h-64 rounded-lg" />
      </div>
    );
  }

  if (!user) {
    return (
      <div className="lg-surface mx-auto max-w-2xl rounded-xl border p-8 text-center">
        <div className="lg-accent-pill mx-auto flex h-11 w-11 items-center justify-center rounded-lg border">
          <ShieldCheck className="h-5 w-5" aria-hidden="true" />
        </div>
        <h1 className="lg-text-primary mt-4 text-lg font-semibold">Sign in to inspect Security Events</h1>
        <p className="lg-text-muted mt-1 text-xs">
          Event logs, detector findings, and analyst review workflows are protected by workspace RBAC.
        </p>
        <Link href="/login" className="lg-btn-primary mt-5 inline-flex h-9 items-center rounded-md px-4 text-xs font-semibold">
          Sign In
        </Link>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {/* Header & Mode Switch */}
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="lg-text-primary flex items-center gap-2 text-xl font-semibold tracking-tight">
            <FileText className="h-5 w-5 text-[var(--lg-brand-text)]" aria-hidden="true" />
            <span>Security Events &amp; Review Queue</span>
          </h1>
          <p className="lg-text-muted mt-0.5 text-xs">
            Cursor-paginated inspection log with redacted excerpts, detector attribution, and analyst triage.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div role="tablist" aria-label="Events view" className="lg-elevated inline-flex rounded-xl border p-1 text-xs">
            <button
              type="button"
              role="tab"
              aria-selected={tab === "logs"}
              onClick={() => setTab("logs")}
              className={`relative min-h-[32px] rounded-lg px-3.5 py-1 font-semibold transition-colors cursor-pointer ${
                tab === "logs" ? "lg-text-accent" : "lg-text-muted hover:text-[var(--lg-text)]"
              }`}
            >
              {tab === "logs" && (
                <motion.span
                  layoutId="events-view-pill"
                  transition={{ type: "spring", stiffness: 420, damping: 32 }}
                  className="lg-accent-pill absolute inset-0 rounded-lg border"
                  aria-hidden="true"
                />
              )}
              <span className="relative z-10">Event Logs</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={tab === "reviews"}
              onClick={() => setTab("reviews")}
              className={`relative inline-flex min-h-[32px] items-center gap-1.5 rounded-lg px-3.5 py-1 font-semibold transition-colors cursor-pointer ${
                tab === "reviews" ? "lg-text-accent" : "lg-text-muted hover:text-[var(--lg-text)]"
              }`}
            >
              {tab === "reviews" && (
                <motion.span
                  layoutId="events-view-pill"
                  transition={{ type: "spring", stiffness: 420, damping: 32 }}
                  className="lg-accent-pill absolute inset-0 rounded-lg border"
                  aria-hidden="true"
                />
              )}
              <span className="relative z-10">Review Queue</span>
              <span
                className={`relative z-10 rounded-full px-1.5 py-0.5 font-mono text-[10px] font-semibold tabular-nums ${
                  pendingCount > 0 ? "lg-dec-review border" : "bg-[var(--lg-muted)] lg-text-muted"
                }`}
              >
                {pendingCount}
              </span>
            </button>
          </div>

          <button
            type="button"
            onClick={() => (tab === "logs" ? loadEvents() : loadReviews())}
            disabled={loadingEvents || loadingReviews}
            className="lg-btn-secondary inline-flex h-9 items-center gap-1.5 rounded-lg border px-3 text-xs font-medium disabled:opacity-50 cursor-pointer"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loadingEvents || loadingReviews ? "animate-spin" : ""}`}
              aria-hidden="true"
            />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {/* Feedback Alerts */}
      {error && (
        <div role="alert" className="lg-dec-block flex items-start justify-between gap-2 rounded-md border p-3 text-xs">
          <div className="flex items-start gap-2">
            <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{error}</span>
          </div>
          <button type="button" onClick={() => setError(null)} aria-label="Dismiss error" className="cursor-pointer opacity-75 hover:opacity-100">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}
      {notice && (
        <div role="status" className="lg-dec-allow flex items-center justify-between gap-2 rounded-md border p-3 text-xs">
          <div className="flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span>{notice}</span>
          </div>
          <button type="button" onClick={() => setNotice(null)} aria-label="Dismiss notification" className="cursor-pointer opacity-75 hover:opacity-100">
            <X className="h-3.5 w-3.5" />
          </button>
        </div>
      )}

      {tab === "logs" ? (
        <div className="space-y-4">
          {/* Scoped Status Strip (explicitly labeled as current loaded view) */}
          <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
            <SpotlightCard className="lg-surface lg-card-hover rounded-xl border px-4 py-3.5">
              <div className="relative z-10">
                <div className="lg-text-subtle flex items-center justify-between text-[11px] font-medium">
                  <span>Loaded Events</span>
                  {nextCursor && <span className="lg-accent-pill rounded-full border px-1.5 py-0.5 font-mono text-[9px]">page+</span>}
                </div>
                <div className="mt-1 font-mono text-2xl font-bold text-[var(--lg-brand-text)]">
                  <AnimatedCounter value={scopedStats.loaded} />
                </div>
              </div>
            </SpotlightCard>
            <SpotlightCard className="lg-surface lg-card-hover rounded-xl border px-4 py-3.5">
              <div className="relative z-10">
                <div className="lg-text-subtle text-[11px] font-medium">Blocked (Loaded)</div>
                <div className="mt-1 font-mono text-2xl font-bold text-rose-400">
                  <AnimatedCounter value={scopedStats.blocked} />
                </div>
              </div>
            </SpotlightCard>
            <SpotlightCard className="lg-surface lg-card-hover rounded-xl border px-4 py-3.5">
              <div className="relative z-10">
                <div className="lg-text-subtle text-[11px] font-medium">Held for Review</div>
                <div className="mt-1 font-mono text-2xl font-bold text-[var(--lg-brand-text)]">
                  <AnimatedCounter value={scopedStats.review} />
                </div>
              </div>
            </SpotlightCard>
            <SpotlightCard className="lg-surface lg-card-hover rounded-xl border px-4 py-3.5">
              <div className="relative z-10">
                <div className="lg-text-subtle text-[11px] font-medium">High / Critical</div>
                <div className="mt-1 font-mono text-2xl font-bold text-[var(--lg-brand-text)]">
                  <AnimatedCounter value={scopedStats.highCrit} />
                </div>
              </div>
            </SpotlightCard>
          </div>

          {/* Filter Toolbar + Table Surface */}
          <div className="lg-surface overflow-hidden rounded-lg border">
            <div className="lg-border space-y-2.5 border-b p-3 sm:p-3.5">
              <div className="flex items-center gap-2">
                <div className="relative min-w-0 flex-1">
                  <Search className="lg-text-subtle pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2" aria-hidden="true" />
                  <input
                    type="search"
                    aria-label="Search security events"
                    value={searchInput}
                    onChange={(e) => setSearchInput(e.target.value)}
                    placeholder="Search request ID, category, reason, or redacted excerpt..."
                    className="lg-input h-9 w-full rounded-md border pl-9 pr-8 text-xs"
                  />
                  {searchInput && (
                    <button
                      type="button"
                      onClick={() => {
                        setSearchInput("");
                        setDebouncedSearch("");
                      }}
                      aria-label="Clear search"
                      className="lg-text-subtle absolute right-2 top-1/2 -translate-y-1/2 rounded p-1 hover:text-[var(--lg-text)] cursor-pointer"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>

                {/* Mobile Filter Toggle */}
                <button
                  type="button"
                  onClick={() => setMobileFiltersOpen((v) => !v)}
                  aria-expanded={mobileFiltersOpen}
                  className="lg-btn-secondary inline-flex h-9 shrink-0 items-center gap-1.5 rounded-lg border px-3 text-xs font-medium md:hidden cursor-pointer"
                >
                  <SlidersHorizontal className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Filters</span>
                  {activeFilterCount > 0 && (
                    <span className="lg-accent-pill rounded border px-1 font-mono text-[10px] font-semibold">
                      {activeFilterCount}
                    </span>
                  )}
                </button>

                {/* Desktop Filter Selects */}
                <div className="hidden items-center gap-2 md:flex">
                  <select
                    aria-label="Filter by direction"
                    value={directionFilter}
                    onChange={(e) => setDirectionFilter(e.target.value)}
                    className="lg-input h-9 rounded-lg border px-2.5 text-xs"
                  >
                    <option value="">All Directions</option>
                    <option value="input">Input</option>
                    <option value="output">Output</option>
                    <option value="chat">Chat</option>
                  </select>
                  <select
                    aria-label="Filter by decision"
                    value={decisionFilter}
                    onChange={(e) => setDecisionFilter(e.target.value)}
                    className="lg-input h-9 rounded-lg border px-2.5 text-xs"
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
                    className="lg-input h-9 rounded-lg border px-2.5 text-xs"
                  >
                    <option value="">All Severities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                  <select
                    aria-label="Sort events"
                    value={sortOrder}
                    onChange={(e) => setSortOrder(e.target.value as "created_at_desc" | "risk_desc")}
                    className="lg-input h-9 rounded-lg border px-2.5 text-xs"
                  >
                    <option value="created_at_desc">Newest First</option>
                    <option value="risk_desc">Highest Risk</option>
                  </select>
                </div>
              </div>

              {/* Mobile Expandable Filter Drawer */}
              {mobileFiltersOpen && (
                <div className="lg-elevated grid grid-cols-1 gap-2 rounded-md border p-3 sm:grid-cols-2 md:hidden">
                  <select
                    aria-label="Filter by direction mobile"
                    value={directionFilter}
                    onChange={(e) => setDirectionFilter(e.target.value)}
                    className="lg-input h-10 rounded-lg border px-2.5 text-xs"
                  >
                    <option value="">All Directions</option>
                    <option value="input">Input</option>
                    <option value="output">Output</option>
                    <option value="chat">Chat</option>
                  </select>
                  <select
                    aria-label="Filter by decision mobile"
                    value={decisionFilter}
                    onChange={(e) => setDecisionFilter(e.target.value)}
                    className="lg-input h-10 rounded-lg border px-2.5 text-xs"
                  >
                    <option value="">All Decisions</option>
                    <option value="BLOCK">BLOCK</option>
                    <option value="REVIEW">REVIEW</option>
                    <option value="SANITIZE">SANITIZE</option>
                    <option value="ALLOW">ALLOW</option>
                  </select>
                  <select
                    aria-label="Filter by severity mobile"
                    value={severityFilter}
                    onChange={(e) => setSeverityFilter(e.target.value)}
                    className="lg-input h-10 rounded-lg border px-2.5 text-xs"
                  >
                    <option value="">All Severities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                  </select>
                  <select
                    aria-label="Sort events mobile"
                    value={sortOrder}
                    onChange={(e) => setSortOrder(e.target.value as "created_at_desc" | "risk_desc")}
                    className="lg-input h-10 rounded-lg border px-2.5 text-xs"
                  >
                    <option value="created_at_desc">Newest First</option>
                    <option value="risk_desc">Highest Risk</option>
                  </select>
                </div>
              )}

              {/* Active Filters + Sync Status Line */}
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                <div className="flex flex-wrap items-center gap-1.5">
                  {activeFilterCount > 0 ? (
                    <>
                      <span className="lg-text-subtle inline-flex items-center gap-1 mr-0.5">
                        <Filter className="h-3 w-3" aria-hidden="true" /> Active:
                      </span>
                      {debouncedSearch && (
                        <button type="button" onClick={() => { setSearchInput(""); setDebouncedSearch(""); }} className="lg-elevated lg-text-secondary inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono cursor-pointer hover:border-amber-500/40">
                          <span>q:&quot;{debouncedSearch.slice(0, 18)}&quot;</span>
                          <X className="h-3 w-3" />
                        </button>
                      )}
                      {directionFilter && (
                        <button type="button" onClick={() => setDirectionFilter("")} className="lg-elevated lg-text-secondary inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono uppercase cursor-pointer hover:border-amber-500/40">
                          <span>{directionFilter}</span>
                          <X className="h-3 w-3" />
                        </button>
                      )}
                      {decisionFilter && (
                        <button type="button" onClick={() => setDecisionFilter("")} className="lg-elevated lg-text-secondary inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono cursor-pointer hover:border-amber-500/40">
                          <span>{decisionFilter}</span>
                          <X className="h-3 w-3" />
                        </button>
                      )}
                      {severityFilter && (
                        <button type="button" onClick={() => setSeverityFilter("")} className="lg-elevated lg-text-secondary inline-flex items-center gap-1 rounded border px-2 py-0.5 font-mono uppercase cursor-pointer hover:border-amber-500/40">
                          <span>{severityFilter}</span>
                          <X className="h-3 w-3" />
                        </button>
                      )}
                      <button type="button" onClick={clearFilters} className="ml-1 font-medium text-[var(--lg-brand-text)] hover:underline cursor-pointer">
                        Clear all
                      </button>
                    </>
                  ) : (
                    <span className="lg-text-subtle">Showing latest events · scope limited to loaded cursor window</span>
                  )}
                </div>

                <div className="lg-text-subtle inline-flex items-center gap-1.5 font-mono">
                  {loadingEvents ? (
                    <>
                      <Loader2 className="h-3 w-3 animate-spin" aria-hidden="true" />
                      <span>Updating...</span>
                    </>
                  ) : lastSyncedAt ? (
                    <>
                      <Clock className="h-3 w-3" aria-hidden="true" />
                      <span>Synced {lastSyncedAt}</span>
                    </>
                  ) : null}
                </div>
              </div>
            </div>

            {/* Loading Skeleton */}
            {loadingEvents && events.length === 0 ? (
              <div className="space-y-2 p-4">
                {Array.from({ length: 6 }).map((_, i) => (
                  <div key={i} className="lg-skeleton h-10 rounded-md" aria-hidden="true" />
                ))}
              </div>
            ) : events.length === 0 ? (
              <div className="px-6 py-12 text-center">
                <ShieldCheck className="lg-text-subtle mx-auto h-8 w-8 opacity-60" aria-hidden="true" />
                <p className="lg-text-secondary mt-2 text-sm font-medium">No security events match your filters</p>
                <p className="lg-text-subtle mt-1 text-xs">
                  {activeFilterCount > 0
                    ? "Try clearing one or more active filters."
                    : "Run a scan in the Playground or send traffic to /v1/inspect/input."}
                </p>
                {activeFilterCount > 0 && (
                  <button type="button" onClick={clearFilters} className="lg-btn-secondary mt-3 inline-flex h-8 items-center rounded-lg border px-3 text-xs font-medium cursor-pointer">
                    Clear Filters
                  </button>
                )}
              </div>
            ) : (
              <>
                {/* Desktop Scannable Table (md+) */}
                <div className="hidden overflow-x-auto md:block">
                  <table className="w-full text-left text-xs">
                    <thead className="lg-border lg-elevated lg-text-subtle border-b font-mono text-[10px] uppercase tracking-wider">
                      <tr>
                        <th className="py-2.5 pl-4 pr-3">Time</th>
                        <th className="py-2.5 pr-3">Decision</th>
                        <th className="py-2.5 pr-3">Severity</th>
                        <th className="py-2.5 pr-3">Risk</th>
                        <th className="py-2.5 pr-3">Category</th>
                        <th className="py-2.5 pr-3">Dir / Source</th>
                        <th className="py-2.5 pr-3">Redacted Excerpt</th>
                        <th className="py-2.5 pr-4 text-right">ID</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-[var(--lg-border)]">
                      {events.map((ev) => {
                        const isFetching = loadingDetailId === ev.id;
                        return (
                          <tr
                            key={ev.id}
                            tabIndex={0}
                            onClick={(e) => openDetail(ev.id, e.currentTarget)}
                            onKeyDown={(e) => {
                              if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                openDetail(ev.id, e.currentTarget);
                              }
                            }}
                            className="lg-row-hover cursor-pointer focus-visible:bg-[var(--lg-surface-hover)] focus-visible:outline-none"
                          >
                            <td className="lg-text-muted whitespace-nowrap py-2.5 pl-4 pr-3 font-mono text-[11px] tabular-nums">
                              {formatShortTime(ev.created_at)}
                            </td>
                            <td className="py-2.5 pr-3">
                              <DecisionBadge decision={ev.decision} />
                            </td>
                            <td className="py-2.5 pr-3">
                              <SeverityBadge severity={ev.severity} />
                            </td>
                            <td className="py-2.5 pr-3">
                              <RiskMeter score={ev.overall_risk_score} />
                            </td>
                            <td className="lg-text-secondary whitespace-nowrap py-2.5 pr-3 font-mono text-[11px]">
                              {ev.primary_category}
                            </td>
                            <td className="lg-text-subtle whitespace-nowrap py-2.5 pr-3 font-mono text-[10px] uppercase">
                              {ev.direction} · {ev.source}
                            </td>
                            <td className="lg-text-muted max-w-[260px] truncate py-2.5 pr-3 font-mono text-[11px]">
                              {ev.redacted_excerpt}
                            </td>
                            <td className="whitespace-nowrap py-2.5 pr-4 text-right font-mono text-[11px] lg-text-subtle">
                              {isFetching ? (
                                <Loader2 className="ml-auto h-3.5 w-3.5 animate-spin text-[var(--lg-brand-text)]" aria-hidden="true" />
                              ) : (
                                ev.request_id.slice(0, 8)
                              )}
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>

                {/* Mobile Compact Cards (<md) — Zero Horizontal Overflow */}
                <div className="divide-y divide-[var(--lg-border)] md:hidden">
                  {events.map((ev) => (
                    <button
                      key={ev.id}
                      type="button"
                      onClick={(e) => openDetail(ev.id, e.currentTarget)}
                      className="lg-row-hover w-full space-y-2 p-3.5 text-left cursor-pointer"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-1.5">
                          <DecisionBadge decision={ev.decision} />
                          <SeverityBadge severity={ev.severity} />
                        </div>
                        <RiskMeter score={ev.overall_risk_score} />
                      </div>
                      <div className="flex items-center justify-between gap-2 text-[11px]">
                        <span className="lg-text-secondary truncate font-mono">{ev.primary_category}</span>
                        <span className="lg-text-subtle shrink-0 font-mono uppercase">{ev.direction}</span>
                      </div>
                      <p className="lg-text-muted line-clamp-2 break-words font-mono text-[11px]">
                        {ev.redacted_excerpt}
                      </p>
                      <div className="lg-text-subtle flex items-center justify-between font-mono text-[10px]">
                        <span>{formatShortTime(ev.created_at)}</span>
                        <span>{ev.request_id.slice(0, 8)} →</span>
                      </div>
                    </button>
                  ))}
                </div>

                {/* Cursor Pagination Footer */}
                <div className="lg-border flex flex-wrap items-center justify-between gap-3 border-t px-4 py-3 text-xs">
                  <span className="lg-text-subtle font-mono text-[11px]">
                    Loaded {events.length} event{events.length === 1 ? "" : "s"}
                    {nextCursor ? " · more available" : " · end of results"}
                  </span>
                  {nextCursor && (
                    <button
                      type="button"
                      onClick={() => loadEvents(nextCursor)}
                      disabled={loadingMore || loadingEvents}
                      className="lg-btn-secondary inline-flex h-8 items-center gap-1.5 rounded-lg border px-3 text-xs font-medium disabled:opacity-50 cursor-pointer"
                    >
                      {loadingMore && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
                      <span>{loadingMore ? "Loading..." : "Load More Events"}</span>
                    </button>
                  )}
                </div>
              </>
            )}
          </div>
        </div>
      ) : (
        /* Review Queue Tab */
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="lg-elevated inline-flex rounded-md border p-0.5 text-xs">
              {(["pending", "all", "approved", "rejected"] as const).map((status) => (
                <button
                  key={status}
                  type="button"
                  onClick={() => setReviewFilter(status)}
                  className={`min-h-[30px] rounded px-2.5 py-1 text-xs font-medium capitalize transition-colors cursor-pointer ${
                    reviewFilter === status
                      ? "bg-[var(--lg-surface)] lg-text-primary shadow-sm"
                      : "lg-text-muted hover:text-[var(--lg-text)]"
                  }`}
                >
                  {status}
                </button>
              ))}
            </div>
            <span className="lg-text-subtle font-mono text-[11px]">
              Showing {visibleReviews.length} of {reviews.length} review item{reviews.length === 1 ? "" : "s"}
            </span>
          </div>

          <div className="lg-surface overflow-hidden rounded-lg border">
            {loadingReviews && reviews.length === 0 ? (
              <div className="space-y-2 p-4">
                {Array.from({ length: 3 }).map((_, i) => (
                  <div key={i} className="lg-skeleton h-20 rounded-md" aria-hidden="true" />
                ))}
              </div>
            ) : visibleReviews.length === 0 ? (
              <div className="px-6 py-12 text-center">
                <CheckCircle2 className="lg-text-subtle mx-auto h-8 w-8 opacity-60" aria-hidden="true" />
                <p className="lg-text-secondary mt-2 text-sm font-medium">No {reviewFilter === "all" ? "" : reviewFilter} review items</p>
                <p className="lg-text-subtle mt-1 text-xs">Requests evaluated as REVIEW appear here for analyst triage.</p>
              </div>
            ) : (
              <div className="divide-y divide-[var(--lg-border)]">
                {visibleReviews.map((r) => {
                  const isPending = r.status === "pending";
                  const isConfirming = confirmAction?.id === r.id;
                  const isBusy = resolvingId === r.id;
                  return (
                    <div key={r.id} className="space-y-3 p-4">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-2 text-xs">
                          <span
                            className={`rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase ${
                              r.status === "pending"
                                ? "lg-dec-review"
                                : r.status === "approved"
                                ? "lg-dec-allow"
                                : "lg-dec-block"
                            }`}
                          >
                            {r.status}
                          </span>
                          {r.event && <SeverityBadge severity={r.event.severity} />}
                          {r.event && (
                            <span className="lg-text-secondary font-mono text-[11px]">{r.event.primary_category}</span>
                          )}
                          <span className="lg-text-subtle font-mono text-[10px]">
                            {formatShortTime(r.created_at)}
                          </span>
                        </div>
                        {r.event && (
                          <button
                            type="button"
                            onClick={(e) => openDetail(r.event!.id, e.currentTarget)}
                            className="text-xs font-medium text-[var(--lg-brand-text)] hover:underline cursor-pointer"
                          >
                            Inspect Event →
                          </button>
                        )}
                      </div>

                      {r.event && (
                        <pre className="lg-elevated lg-border overflow-x-auto whitespace-pre-wrap break-words rounded-md border p-3 font-mono text-[11px] lg-text-secondary">
                          {r.event.redacted_excerpt}
                        </pre>
                      )}

                      {r.resolution_notes && !isPending && (
                        <p className="lg-text-muted text-xs">
                          <span className="font-medium lg-text-secondary">Analyst notes:</span> {r.resolution_notes}
                        </p>
                      )}

                      {isPending && hasPermission("reviews:resolve") && (
                        <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
                          <input
                            type="text"
                            aria-label="Analyst resolution note"
                            value={reviewNotes[r.id] || ""}
                            onChange={(e) =>
                              setReviewNotes((prev) => ({ ...prev, [r.id]: e.target.value }))
                            }
                            placeholder="Optional resolution note..."
                            className="lg-input h-9 flex-1 rounded-lg border px-3 text-xs"
                          />

                          {isConfirming ? (
                            <div className="flex shrink-0 flex-wrap items-center gap-2">
                              <span className="lg-text-secondary text-xs font-medium">
                                Confirm {confirmAction!.status}?
                              </span>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => handleResolveReview(r.id, confirmAction!.status)}
                                className={`inline-flex h-9 items-center gap-1 rounded-md px-3 text-xs font-semibold disabled:opacity-50 cursor-pointer ${
                                  confirmAction!.status === "approved"
                                    ? "lg-btn-primary"
                                    : "bg-rose-600 text-white hover:bg-rose-500"
                                }`}
                              >
                                {isBusy && <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />}
                                <span>Yes, {confirmAction!.status === "approved" ? "Approve" : "Reject"}</span>
                              </button>
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => setConfirmAction(null)}
                                className="lg-btn-secondary inline-flex h-9 items-center rounded-lg border px-2.5 text-xs font-medium cursor-pointer"
                              >
                                Cancel
                              </button>
                            </div>
                          ) : (
                            <div className="flex shrink-0 items-center gap-2">
                              <button
                                type="button"
                                disabled={Boolean(resolvingId)}
                                onClick={() => setConfirmAction({ id: r.id, status: "approved" })}
                                className="lg-dec-allow inline-flex h-9 items-center gap-1 rounded-lg border px-3 text-xs font-semibold hover:opacity-90 disabled:opacity-50 cursor-pointer"
                              >
                                <Check className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>Approve</span>
                              </button>
                              <button
                                type="button"
                                disabled={Boolean(resolvingId)}
                                onClick={() => setConfirmAction({ id: r.id, status: "rejected" })}
                                className="lg-dec-block inline-flex h-9 items-center gap-1 rounded-lg border px-3 text-xs font-semibold hover:opacity-90 disabled:opacity-50 cursor-pointer"
                              >
                                <X className="h-3.5 w-3.5" aria-hidden="true" />
                                <span>Reject</span>
                              </button>
                            </div>
                          )}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Animated Accessible Event Detail Drawer */}
      <AnimatePresence>
      {selectedEvent && (
        <motion.div
          initial={{ opacity: 0 }}
          animate={{ opacity: 1 }}
          exit={{ opacity: 0 }}
          transition={{ duration: 0.18 }}
          className="fixed inset-0 z-50 flex justify-end bg-black/65 backdrop-blur-xs"
          role="dialog"
          aria-modal="true"
          aria-labelledby="event-drawer-title"
          onClick={(e) => {
            if (e.target === e.currentTarget) setSelectedEvent(null);
          }}
        >
          <motion.div
            initial={{ x: 48, opacity: 0.6 }}
            animate={{ x: 0, opacity: 1 }}
            exit={{ x: 48, opacity: 0 }}
            transition={{ type: "spring", stiffness: 360, damping: 34 }}
            className="lg-drawer flex h-full w-full max-w-xl flex-col border-l"
          >
            <div className="lg-border flex shrink-0 items-start justify-between gap-3 border-b px-5 py-4">
              <div className="min-w-0">
                <div className="flex flex-wrap items-center gap-2">
                  <h2 id="event-drawer-title" className="lg-text-primary text-sm font-semibold">
                    Security Event Detail
                  </h2>
                  <DecisionBadge decision={selectedEvent.decision} />
                  <SeverityBadge severity={selectedEvent.severity} />
                </div>
                <div className="mt-1.5 flex items-center gap-1.5 font-mono text-[11px] lg-text-subtle">
                  <span className="truncate">{selectedEvent.request_id}</span>
                  <button
                    type="button"
                    onClick={() => copyRequestId(selectedEvent.request_id)}
                    aria-label="Copy request ID"
                    className="lg-text-muted inline-flex h-6 w-6 shrink-0 items-center justify-center rounded hover:bg-[var(--lg-elevated)] cursor-pointer"
                  >
                    {copiedId ? <Check className="h-3 w-3 text-[var(--lg-allow)]" /> : <Copy className="h-3 w-3" />}
                  </button>
                  <button
                    type="button"
                    disabled={reportingEventId === selectedEvent.id || Boolean(reportedIds[selectedEvent.id])}
                    onClick={async () => {
                      setReportingEventId(selectedEvent.id);
                      try {
                        await apiFetch(`/v1/events/${encodeURIComponent(selectedEvent.id)}/report`, {
                          method: "POST",
                          body: JSON.stringify({ reason: `Reported wrong verdict (${selectedEvent.decision}) from Event Console.` }),
                        });
                        setReportedIds((prev) => ({ ...prev, [selectedEvent.id]: true }));
                        setNotice("Event queued for human review.");
                        setReviewsRefreshTick((n) => n + 1);
                      } catch (e: unknown) {
                        setError(e instanceof Error ? e.message : "Failed to report event.");
                      } finally {
                        setReportingEventId(null);
                      }
                    }}
                    className="lg-btn-secondary ml-2 inline-flex h-6 shrink-0 items-center rounded-md border px-2 text-[10px] font-semibold disabled:opacity-60 cursor-pointer"
                  >
                    {reportedIds[selectedEvent.id]
                      ? "Reported"
                      : reportingEventId === selectedEvent.id
                      ? "Reporting…"
                      : "Report wrong verdict"}
                  </button>
                </div>
              </div>
              <button
                ref={closeBtnRef}
                type="button"
                onClick={() => setSelectedEvent(null)}
                aria-label="Close event detail drawer"
                className="lg-btn-secondary inline-flex h-8 w-8 shrink-0 items-center justify-center rounded-md border cursor-pointer"
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>

            <div className="flex-1 space-y-5 overflow-y-auto px-5 py-4 text-xs">
              {/* Metadata Grid */}
              <div className="grid grid-cols-2 gap-2.5 sm:grid-cols-3">
                <div className="lg-elevated rounded-md border p-2.5">
                  <div className="lg-text-subtle font-mono text-[10px] uppercase">Risk Score</div>
                  <div className="mt-1"><RiskMeter score={selectedEvent.overall_risk_score} /></div>
                </div>
                <div className="lg-elevated rounded-md border p-2.5">
                  <div className="lg-text-subtle font-mono text-[10px] uppercase">Direction</div>
                  <div className="lg-text-primary mt-1 font-mono uppercase">{selectedEvent.direction}</div>
                </div>
                <div className="lg-elevated rounded-md border p-2.5">
                  <div className="lg-text-subtle font-mono text-[10px] uppercase">Source</div>
                  <div className="lg-text-primary mt-1 font-mono">{selectedEvent.source}</div>
                </div>
                <div className="lg-elevated rounded-md border p-2.5">
                  <div className="lg-text-subtle font-mono text-[10px] uppercase">Category</div>
                  <div className="lg-text-primary mt-1 truncate font-mono" title={selectedEvent.primary_category}>
                    {selectedEvent.primary_category}
                  </div>
                </div>
                <div className="lg-elevated rounded-md border p-2.5">
                  <div className="lg-text-subtle font-mono text-[10px] uppercase">Outcome</div>
                  <div className="lg-text-primary mt-1 font-mono">{selectedEvent.outcome}</div>
                </div>
                <div className="lg-elevated rounded-md border p-2.5">
                  <div className="lg-text-subtle font-mono text-[10px] uppercase">Timestamp</div>
                  <div className="lg-text-primary mt-1 font-mono text-[11px]">{formatShortTime(selectedEvent.created_at)}</div>
                </div>
              </div>

              {/* Reason */}
              <div className="space-y-1">
                <div className="lg-text-secondary font-semibold">Decision Rationale</div>
                <p className="lg-text-muted leading-relaxed">{selectedEvent.reason}</p>
                {selectedEvent.recommended_action && (
                  <p className="lg-elevated lg-border mt-1.5 rounded-lg border px-3 py-2 lg-text-secondary">
                    <span className="font-semibold text-[var(--lg-brand-text)]">Recommended action: </span>
                    {selectedEvent.recommended_action}
                  </p>
                )}
              </div>

              {/* Redacted & Sanitized Excerpts */}
              <div className="space-y-2">
                <div className="lg-text-secondary font-semibold">Redacted Excerpt (Escaped Plain Text)</div>
                <pre className="lg-elevated lg-border max-h-40 overflow-auto whitespace-pre-wrap break-words rounded-md border p-3 font-mono text-[11px] lg-text-primary">
                  {selectedEvent.redacted_excerpt}
                </pre>
                {selectedEvent.sanitized_excerpt && (
                  <div className="space-y-1.5 pt-1">
                    <div className="font-semibold text-[var(--lg-brand-text)]">Sanitized Excerpt</div>
                    <pre className="lg-dec-allow max-h-40 overflow-auto whitespace-pre-wrap break-words rounded-md border p-3 font-mono text-[11px]">
                      {selectedEvent.sanitized_excerpt}
                    </pre>
                  </div>
                )}
                <div className="lg-text-subtle break-all font-mono text-[10px]">
                  SHA-256: {selectedEvent.payload_hash}
                </div>
              </div>

              {/* Expandable Detector Findings */}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <div className="lg-text-secondary font-semibold">
                    Detector Findings ({selectedEvent.findings.length})
                  </div>
                  {selectedEvent.findings.length > 0 && (
                    <span className="lg-text-subtle font-mono text-[10px]">Click rule to expand</span>
                  )}
                </div>
                {selectedEvent.findings.length === 0 ? (
                  <div className="lg-elevated lg-border lg-text-subtle rounded-md border p-3">
                    No detector rules triggered on this event.
                  </div>
                ) : (
                  <div className="space-y-2">
                    {selectedEvent.findings.map((f) => {
                      const isOpen = Boolean(expandedFindings[f.id]);
                      return (
                        <div key={f.id} className="lg-elevated lg-border overflow-hidden rounded-md border">
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedFindings((prev) => ({ ...prev, [f.id]: !prev[f.id] }))
                            }
                            aria-expanded={isOpen}
                            className="flex w-full items-center justify-between gap-2 px-3 py-2.5 text-left cursor-pointer hover:bg-[var(--lg-surface-hover)]"
                          >
                            <div className="flex min-w-0 items-center gap-2">
                              {isOpen ? (
                                <ChevronDown className="h-3.5 w-3.5 shrink-0 lg-text-subtle" />
                              ) : (
                                <ChevronRight className="h-3.5 w-3.5 shrink-0 lg-text-subtle" />
                              )}
                              <span className="truncate font-mono font-semibold text-[var(--lg-brand-text)]">
                                {f.rule_id}
                              </span>
                              <SeverityBadge severity={f.severity} />
                            </div>
                            <span className="lg-text-secondary shrink-0 font-mono text-[11px] tabular-nums">
                              score {f.risk_score}
                            </span>
                          </button>
                          {isOpen && (
                            <div className="lg-border space-y-1.5 border-t px-3 py-2.5">
                              <p className="lg-text-muted leading-relaxed">{f.explanation}</p>
                              <div className="flex flex-wrap gap-3 font-mono text-[10px] lg-text-subtle">
                                <span>detector: {f.detector}</span>
                                <span>category: {f.category}</span>
                                {typeof f.confidence === "number" && (
                                  <span>confidence: {(f.confidence * 100).toFixed(0)}%</span>
                                )}
                              </div>
                              <div className="font-mono text-[10px] lg-text-secondary">
                                matched: <code>{f.matched_label}</code>
                              </div>
                            </div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Related Benchmark Cases */}
              {selectedEvent.related_benchmark_cases.length > 0 && (
                <div className="space-y-2">
                  <div className="lg-text-secondary font-semibold flex items-center gap-1.5">
                    <ShieldAlert className="h-3.5 w-3.5 text-[var(--lg-brand-text)]" aria-hidden="true" />
                    <span>Related Benchmark Cases</span>
                  </div>
                  <div className="space-y-1.5">
                    {selectedEvent.related_benchmark_cases.map((c) => (
                      <div
                        key={c.id}
                        className="lg-elevated lg-border flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2"
                      >
                        <div className="min-w-0">
                          <span className="lg-text-primary font-mono font-semibold">{c.case_code}</span>
                          <span className="lg-text-muted ml-2">{c.notes}</span>
                        </div>
                        <DecisionBadge decision={c.expected_decision} />
                      </div>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </motion.div>
        </motion.div>
      )}
      </AnimatePresence>
    </div>
  );
}
