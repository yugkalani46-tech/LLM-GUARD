"use client";

import React, { useCallback, useEffect, useState } from "react";
import Link from "next/link";
import { AlertCircle, CheckCircle2, History, Lock, RotateCcw, Save, ShieldCheck } from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/components/AuthContext";
import { DecisionBadge, SeverityBadge } from "@/components/StatusBadges";

interface PolicyRule {
  id: string;
  rule_key: string;
  name: string;
  category: string;
  is_enabled: boolean;
  priority: number;
  severity: "low" | "medium" | "high" | "critical";
  action: "ALLOW" | "SANITIZE" | "REVIEW" | "BLOCK";
  threshold: number;
}

interface PolicyVersion {
  id: string;
  policy_id: string;
  version_number: number;
  enforcement_mode: "enforce" | "audit_only";
  fail_mode: "closed" | "open";
  block_threshold: number;
  review_threshold: number;
  sanitize_threshold: number;
  change_summary: string;
  created_at: string;
  rules: PolicyRule[];
}

interface Policy {
  id: string;
  name: string;
  description: string;
  is_default: boolean;
  is_enabled: boolean;
  active_version_id: string | null;
  active_version: PolicyVersion | null;
}

export default function PoliciesPage() {
  const { user, loading: authLoading, hasPermission } = useAuth();
  const [policies, setPolicies] = useState<Policy[]>([]);
  const [selectedPolicy, setSelectedPolicy] = useState<Policy | null>(null);
  const [versions, setVersions] = useState<PolicyVersion[]>([]);
  const [draftVersion, setDraftVersion] = useState<PolicyVersion | null>(null);
  const [changeSummary, setChangeSummary] = useState("Updated rule thresholds");
  const [saving, setSaving] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const isDirty = Boolean(
    draftVersion &&
      selectedPolicy?.active_version &&
      JSON.stringify(draftVersion) !== JSON.stringify(selectedPolicy.active_version)
  );

  // Warn before closing/leaving tab with unsaved policy changes
  useEffect(() => {
    if (!isDirty) return;
    const onBeforeUnload = (e: BeforeUnloadEvent) => {
      e.preventDefault();
      e.returnValue = "";
    };
    window.addEventListener("beforeunload", onBeforeUnload);
    return () => window.removeEventListener("beforeunload", onBeforeUnload);
  }, [isDirty]);

  const loadVersions = useCallback(async (polId: string) => {
    const res = await apiFetch<{ items: PolicyVersion[] }>(`/v1/policies/${polId}/versions`);
    setVersions(res.items);
  }, []);

  const loadPolicies = useCallback(
    async (preferredId?: string) => {
      try {
        const res = await apiFetch<{ items: Policy[] }>("/v1/policies");
        setPolicies(res.items);
        if (res.items.length > 0) {
          const current = preferredId
            ? res.items.find((p) => p.id === preferredId) || res.items[0]
            : res.items[0];
          setSelectedPolicy(current);
          if (current.active_version) setDraftVersion(structuredClone(current.active_version));
          await loadVersions(current.id);
        }
      } catch (err: unknown) {
        setError(err instanceof Error ? err.message : "Failed to load policies");
      }
    },
    [loadVersions]
  );

  useEffect(() => {
    if (!authLoading && user) {
      loadPolicies();
    }
  }, [authLoading, user, loadPolicies]);

  const handleSaveNewVersion = async () => {
    if (!selectedPolicy || !draftVersion || saving) return;
    setSaving(true);
    setError(null);
    setMessage(null);
    try {
      await apiFetch(`/v1/policies/${selectedPolicy.id}/versions`, {
        method: "POST",
        body: JSON.stringify({
          enforcement_mode: draftVersion.enforcement_mode,
          fail_mode: draftVersion.fail_mode,
          block_threshold: draftVersion.block_threshold,
          review_threshold: draftVersion.review_threshold,
          sanitize_threshold: draftVersion.sanitize_threshold,
          change_summary: changeSummary,
          rules: draftVersion.rules.map((r) => ({
            rule_key: r.rule_key,
            name: r.name,
            category: r.category,
            is_enabled: r.is_enabled,
            priority: r.priority,
            severity: r.severity,
            action: r.action,
            threshold: r.threshold,
          })),
        }),
      });
      setMessage("Saved new active policy version.");
      await loadPolicies(selectedPolicy.id);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to save policy version");
    } finally {
      setSaving(false);
    }
  };

  const handleRollback = async (versionId: string) => {
    if (!selectedPolicy || saving) return;
    setSaving(true);
    setError(null);
    setMessage(null);
    try {
      await apiFetch(`/v1/policies/${selectedPolicy.id}/rollback`, {
        method: "POST",
        body: JSON.stringify({ target_version_id: versionId }),
      });
      setMessage("Rolled back active policy version.");
      await loadPolicies(selectedPolicy.id);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Rollback failed");
    } finally {
      setSaving(false);
    }
  };

  if (authLoading) {
    return <div className="lg-skeleton h-64 rounded-lg" aria-busy="true" aria-label="Loading policies" />;
  }

  if (!user) {
    return (
      <div className="lg-surface mx-auto max-w-2xl rounded-xl border p-8 text-center">
        <div className="lg-accent-pill mx-auto flex h-11 w-11 items-center justify-center rounded-lg border">
          <ShieldCheck className="h-5 w-5" aria-hidden="true" />
        </div>
        <h1 className="lg-text-primary mt-4 text-lg font-semibold">Sign in to manage Security Policies</h1>
        <p className="lg-text-muted mt-1 text-xs">
          Edit versioned detection thresholds, enforcement modes, and rollback history.
        </p>
        <Link href="/login" className="lg-btn-primary mt-5 inline-flex h-9 items-center rounded-md px-4 text-xs font-semibold">
          Sign In
        </Link>
      </div>
    );
  }

  const canWrite = hasPermission("policies:write");

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
        <div>
          <h1 className="lg-text-primary flex items-center gap-2 text-xl font-semibold tracking-tight">
            <Lock className="h-5 w-5 text-[var(--lg-brand-text)]" aria-hidden="true" />
            <span>Security Policies</span>
          </h1>
          <p className="lg-text-muted mt-0.5 text-xs">
            Immutable versioned rulesets, enforcement mode controls, and one-click rollback.
          </p>
        </div>

        <select
          aria-label="Select policy"
          value={selectedPolicy?.id || ""}
          onChange={(e) => {
            const pol = policies.find((p) => p.id === e.target.value) || null;
            setSelectedPolicy(pol);
            if (pol?.active_version) setDraftVersion(structuredClone(pol.active_version));
            if (pol) loadVersions(pol.id);
          }}
          className="lg-input h-9 rounded-lg border px-3 text-xs font-medium"
        >
          {policies.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name} {p.is_default ? "(Default)" : ""}
            </option>
          ))}
        </select>
      </div>

      {error && (
        <div role="alert" className="lg-dec-block flex items-center gap-2 rounded-md border p-3 text-xs">
          <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}
      {message && (
        <div role="status" className="lg-dec-allow flex items-center gap-2 rounded-md border p-3 text-xs">
          <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{message}</span>
        </div>
      )}

      {draftVersion && (
        <div className="grid gap-4 lg:grid-cols-3">
          <div className="lg-surface overflow-hidden rounded-lg border lg:col-span-2">
            <div className="lg-border grid gap-3 border-b p-4 sm:grid-cols-4">
              <div>
                <label htmlFor="policy-enforcement-mode" className="lg-text-subtle mb-1 block text-[11px] font-medium">Enforcement</label>
                <select
                  id="policy-enforcement-mode"
                  disabled={!canWrite}
                  value={draftVersion.enforcement_mode}
                  onChange={(e) => setDraftVersion({ ...draftVersion, enforcement_mode: e.target.value as "enforce" | "audit_only" })}
                  className="lg-input h-9 w-full rounded-lg border px-2 text-xs"
                >
                  <option value="enforce">Enforce</option>
                  <option value="audit_only">Audit Only</option>
                </select>
              </div>
              <div>
                <label htmlFor="policy-fail-mode" className="lg-text-subtle mb-1 block text-[11px] font-medium">Fail Mode</label>
                <select
                  id="policy-fail-mode"
                  disabled={!canWrite}
                  value={draftVersion.fail_mode}
                  onChange={(e) => setDraftVersion({ ...draftVersion, fail_mode: e.target.value as "closed" | "open" })}
                  className="lg-input h-9 w-full rounded-lg border px-2 text-xs"
                >
                  <option value="closed">Fail-Closed</option>
                  <option value="open">Fail-Open</option>
                </select>
              </div>
              <div>
                <label htmlFor="policy-block-threshold" className="lg-text-subtle mb-1 block text-[11px] font-medium">Block Threshold</label>
                <input
                  id="policy-block-threshold"
                  type="number"
                  min={0}
                  max={100}
                  disabled={!canWrite}
                  value={draftVersion.block_threshold}
                  onChange={(e) => setDraftVersion({ ...draftVersion, block_threshold: Number(e.target.value) })}
                  className="lg-input h-9 w-full rounded-lg border px-2.5 font-mono text-xs tabular-nums"
                />
              </div>
              <div>
                <label htmlFor="policy-review-threshold" className="lg-text-subtle mb-1 block text-[11px] font-medium">Review Threshold</label>
                <input
                  id="policy-review-threshold"
                  type="number"
                  min={0}
                  max={100}
                  disabled={!canWrite}
                  value={draftVersion.review_threshold}
                  onChange={(e) => setDraftVersion({ ...draftVersion, review_threshold: Number(e.target.value) })}
                  className="lg-input h-9 w-full rounded-lg border px-2.5 font-mono text-xs tabular-nums"
                />
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="lg-border lg-elevated lg-text-subtle border-b font-mono text-[10px] uppercase">
                  <tr>
                    <th className="py-2 pl-4 pr-2">On</th>
                    <th className="py-2 pr-3">Rule / Category</th>
                    <th className="py-2 pr-3">Severity</th>
                    <th className="py-2 pr-3">Action</th>
                    <th className="py-2 pr-4">Threshold</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--lg-border)]">
                  {draftVersion.rules.map((rule, idx) => (
                    <tr key={rule.rule_key} className="lg-row-hover">
                      <td className="py-2.5 pl-4 pr-2">
                        <input
                          type="checkbox"
                          aria-label={`Enable ${rule.name}`}
                          disabled={!canWrite}
                          checked={rule.is_enabled}
                          onChange={(e) => {
                            const copy = [...draftVersion.rules];
                            copy[idx] = { ...rule, is_enabled: e.target.checked };
                            setDraftVersion({ ...draftVersion, rules: copy });
                          }}
                        />
                      </td>
                      <td className="py-2.5 pr-3">
                        <div className="lg-text-primary font-medium">{rule.name}</div>
                        <div className="lg-text-subtle font-mono text-[10px]">{rule.category}</div>
                      </td>
                      <td className="py-2.5 pr-3"><SeverityBadge severity={rule.severity} /></td>
                      <td className="py-2.5 pr-3">
                        {canWrite ? (
                          <select
                            aria-label={`Action for ${rule.name}`}
                            value={rule.action}
                            onChange={(e) => {
                              const copy = [...draftVersion.rules];
                              copy[idx] = { ...rule, action: e.target.value as PolicyRule["action"] };
                              setDraftVersion({ ...draftVersion, rules: copy });
                            }}
                            className="lg-input h-8 rounded-lg border px-2 font-mono text-xs"
                          >
                            <option value="BLOCK">BLOCK</option>
                            <option value="REVIEW">REVIEW</option>
                            <option value="SANITIZE">SANITIZE</option>
                            <option value="ALLOW">ALLOW</option>
                          </select>
                        ) : (
                          <DecisionBadge decision={rule.action} />
                        )}
                      </td>
                      <td className="py-2.5 pr-4">
                        <input
                          type="number"
                          aria-label={`Threshold for ${rule.name}`}
                          min={0}
                          max={100}
                          disabled={!canWrite}
                          value={rule.threshold}
                          onChange={(e) => {
                            const copy = [...draftVersion.rules];
                            copy[idx] = { ...rule, threshold: Number(e.target.value) };
                            setDraftVersion({ ...draftVersion, rules: copy });
                          }}
                          className="lg-input h-8 w-16 rounded-lg border px-2 font-mono text-xs tabular-nums"
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {canWrite && (
              <div className="lg-border sticky bottom-0 z-10 flex flex-wrap items-center gap-2.5 border-t bg-[var(--lg-surface)] p-4">
                {isDirty && (
                  <span className="lg-dec-sanitize rounded-md border px-2 py-0.5 font-mono text-[10px] font-semibold">
                    Unsaved changes
                  </span>
                )}
                <input
                  type="text"
                  aria-label="Policy version change summary"
                  value={changeSummary}
                  onChange={(e) => setChangeSummary(e.target.value)}
                  placeholder="Change summary..."
                  className="lg-input h-9 min-w-[200px] flex-1 rounded-lg border px-3 text-xs"
                />
                {isDirty && selectedPolicy?.active_version && (
                  <button
                    type="button"
                    onClick={() => setDraftVersion(structuredClone(selectedPolicy.active_version!))}
                    className="lg-btn-secondary inline-flex h-9 items-center rounded-lg border px-3 text-xs font-medium cursor-pointer"
                  >
                    Discard
                  </button>
                )}
                <button
                  type="button"
                  onClick={handleSaveNewVersion}
                  disabled={saving}
                  className="lg-btn-primary inline-flex h-9 items-center gap-1.5 rounded-lg px-3.5 text-xs font-semibold disabled:opacity-50 cursor-pointer"
                >
                  <Save className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>{saving ? "Publishing..." : "Publish New Version"}</span>
                </button>
              </div>
            )}
          </div>

          <div className="lg-surface space-y-3 rounded-xl border p-4">
            <h2 className="lg-text-primary flex items-center gap-2 text-xs font-semibold">
              <History className="h-4 w-4 text-[var(--lg-brand-text)]" aria-hidden="true" />
              <span>Version History</span>
            </h2>
            <div className="space-y-2">
              {versions.map((v) => {
                const isActive = v.id === selectedPolicy?.active_version_id;
                return (
                  <div
                    key={v.id}
                    className={`rounded-md border p-3 text-xs ${isActive ? "lg-accent-pill" : "lg-elevated"}`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="lg-text-primary font-mono font-semibold">
                        v{v.version_number} {isActive && "(ACTIVE)"}
                      </span>
                      <span className="lg-text-subtle font-mono text-[10px]">
                        {v.enforcement_mode} · fail-{v.fail_mode}
                      </span>
                    </div>
                    <p className="lg-text-muted mt-1">{v.change_summary}</p>
                    {!isActive && canWrite && (
                      <button
                        type="button"
                        onClick={() => handleRollback(v.id)}
                        disabled={saving}
                        className="mt-2 inline-flex items-center gap-1 text-[11px] font-medium text-[var(--lg-brand-text)] hover:underline cursor-pointer"
                      >
                        <RotateCcw className="h-3 w-3" aria-hidden="true" /> Rollback to v{v.version_number}
                      </button>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
