"use client";

import React, { useCallback, useEffect, useState } from "react";
import { AlertCircle, History, Lock, RotateCcw, Save, ShieldCheck } from "lucide-react";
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

  const loadVersions = useCallback(async (polId: string) => {
    const res = await apiFetch<{ items: PolicyVersion[] }>(`/v1/policies/${polId}/versions`);
    setVersions(res.items);
  }, []);

  const loadPolicies = useCallback(async (preferredId?: string) => {
    try {
      const res = await apiFetch<{ items: Policy[] }>("/v1/policies");
      setPolicies(res.items);
      if (res.items.length > 0) {
        const current = preferredId
          ? res.items.find((p) => p.id === preferredId) || res.items[0]
          : res.items[0];
        setSelectedPolicy(current);
        if (current.active_version) {
          setDraftVersion(structuredClone(current.active_version));
        }
        await loadVersions(current.id);
      }
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load policies");
    }
  }, [loadVersions]);

  useEffect(() => {
    if (!authLoading && user) {
      loadPolicies();
    }
  }, [authLoading, user, loadPolicies]);

  const handleSaveNewVersion = async () => {
    if (!selectedPolicy || !draftVersion) return;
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
    if (!selectedPolicy) return;
    setSaving(true);
    setError(null);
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

  if (!authLoading && !user) {
    return (
      <div className="mx-auto max-w-3xl rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-8 text-center">
        <ShieldCheck className="mx-auto h-10 w-10 text-emerald-400" aria-hidden="true" />
        <h1 className="mt-3 text-lg font-semibold">Sign in to manage Security Policies</h1>
      </div>
    );
  }

  const canWrite = hasPermission("policies:write");

  return (
    <div className="mx-auto max-w-7xl space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-semibold text-slate-100 flex items-center gap-2">
            <Lock className="h-5 w-5 text-emerald-400" aria-hidden="true" />
            <span>Security Policies</span>
          </h1>
          <p className="text-xs text-slate-400">
            Configure versioned detection rules, thresholds, enforcement mode, and rollback history.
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
          className="rounded-md border border-[var(--lg-border-strong)] bg-[var(--lg-surface)] px-3 py-1.5 text-xs text-slate-100"
        >
          {policies.map((p) => (
            <option key={p.id} value={p.id}>
              {p.name} {p.is_default ? "(Default)" : ""}
            </option>
          ))}
        </select>
      </div>

      {error && (
        <div className="rounded border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-300 flex items-center gap-2" role="alert">
          <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}
      {message && (
        <div className="rounded border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-300">
          {message}
        </div>
      )}

      {draftVersion && (
        <div className="grid gap-6 lg:grid-cols-3">
          {/* Rule Editor */}
          <div className="lg:col-span-2 rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-5 space-y-4">
            <div className="grid gap-3 sm:grid-cols-4">
              <div>
                <label htmlFor="policy-enforcement-mode" className="block text-[11px] text-slate-400 mb-1">Enforcement</label>
                <select
                  id="policy-enforcement-mode"
                  disabled={!canWrite}
                  value={draftVersion.enforcement_mode}
                  onChange={(e) =>
                    setDraftVersion({ ...draftVersion, enforcement_mode: e.target.value as "enforce" | "audit_only" })
                  }
                  className="w-full rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2 py-1.5 text-xs"
                >
                  <option value="enforce">Enforce</option>
                  <option value="audit_only">Audit Only</option>
                </select>
              </div>
              <div>
                <label htmlFor="policy-fail-mode" className="block text-[11px] text-slate-400 mb-1">Fail Mode</label>
                <select
                  id="policy-fail-mode"
                  disabled={!canWrite}
                  value={draftVersion.fail_mode}
                  onChange={(e) =>
                    setDraftVersion({ ...draftVersion, fail_mode: e.target.value as "closed" | "open" })
                  }
                  className="w-full rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2 py-1.5 text-xs"
                >
                  <option value="closed">Fail-Closed</option>
                  <option value="open">Fail-Open</option>
                </select>
              </div>
              <div>
                <label htmlFor="policy-block-threshold" className="block text-[11px] text-slate-400 mb-1">Block Threshold</label>
                <input
                  id="policy-block-threshold"
                  type="number"
                  min={0}
                  max={100}
                  disabled={!canWrite}
                  value={draftVersion.block_threshold}
                  onChange={(e) => setDraftVersion({ ...draftVersion, block_threshold: Number(e.target.value) })}
                  className="w-full rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2 py-1.5 text-xs font-mono"
                />
              </div>
              <div>
                <label htmlFor="policy-review-threshold" className="block text-[11px] text-slate-400 mb-1">Review Threshold</label>
                <input
                  id="policy-review-threshold"
                  type="number"
                  min={0}
                  max={100}
                  disabled={!canWrite}
                  value={draftVersion.review_threshold}
                  onChange={(e) => setDraftVersion({ ...draftVersion, review_threshold: Number(e.target.value) })}
                  className="w-full rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2 py-1.5 text-xs font-mono"
                />
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[var(--lg-border)] font-mono text-slate-400">
                  <tr>
                    <th className="py-2 pr-2">Enabled</th>
                    <th className="py-2 pr-2">Rule / Category</th>
                    <th className="py-2 pr-2">Severity</th>
                    <th className="py-2 pr-2">Action</th>
                    <th className="py-2 pr-2">Threshold</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[var(--lg-border)]">
                  {draftVersion.rules.map((rule, idx) => (
                    <tr key={rule.rule_key}>
                      <td className="py-2.5 pr-2">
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
                      <td className="py-2.5 pr-2">
                        <div className="font-medium text-slate-200">{rule.name}</div>
                        <div className="font-mono text-[11px] text-slate-500">{rule.category}</div>
                      </td>
                      <td className="py-2.5 pr-2">
                        <SeverityBadge severity={rule.severity} />
                      </td>
                      <td className="py-2.5 pr-2">
                        {canWrite ? (
                          <select
                            aria-label={`Action for ${rule.name}`}
                            value={rule.action}
                            onChange={(e) => {
                              const copy = [...draftVersion.rules];
                              copy[idx] = { ...rule, action: e.target.value as PolicyRule["action"] };
                              setDraftVersion({ ...draftVersion, rules: copy });
                            }}
                            className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2 py-1 text-xs font-mono"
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
                      <td className="py-2.5 pr-2">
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
                          className="w-16 rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2 py-1 text-xs font-mono"
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {canWrite && (
              <div className="flex flex-wrap items-center gap-3 border-t border-[var(--lg-border)] pt-4">
                <input
                  type="text"
                  aria-label="Policy version change summary"
                  value={changeSummary}
                  onChange={(e) => setChangeSummary(e.target.value)}
                  placeholder="Change summary..."
                  className="flex-1 min-w-[200px] rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-3 py-1.5 text-xs"
                />
                <button
                  type="button"
                  onClick={handleSaveNewVersion}
                  disabled={saving}
                  className="inline-flex items-center gap-1.5 rounded-md bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
                >
                  <Save className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Publish New Version</span>
                </button>
              </div>
            )}
          </div>

          {/* Version History */}
          <div className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <History className="h-4 w-4 text-emerald-400" aria-hidden="true" />
              <span>Version History</span>
            </h2>
            <div className="space-y-2.5">
              {versions.map((v) => {
                const isActive = v.id === selectedPolicy?.active_version_id;
                return (
                  <div
                    key={v.id}
                    className={`rounded border p-3 text-xs ${
                      isActive ? "border-emerald-500/40 bg-emerald-500/5" : "border-[var(--lg-border-strong)] bg-[var(--lg-input)]"
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-semibold text-slate-200">
                        v{v.version_number} {isActive && "(ACTIVE)"}
                      </span>
                      <span className="font-mono text-[10px] text-slate-500">
                        {v.enforcement_mode} · fail-{v.fail_mode}
                      </span>
                    </div>
                    <p className="mt-1 text-slate-400">{v.change_summary}</p>
                    {!isActive && canWrite && (
                      <button
                        type="button"
                        onClick={() => handleRollback(v.id)}
                        disabled={saving}
                        className="mt-2 inline-flex items-center gap-1 text-[11px] text-emerald-400 hover:underline cursor-pointer"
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
