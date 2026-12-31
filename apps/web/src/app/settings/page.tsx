"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import Link from "next/link";
import { motion } from "framer-motion";
import {
  AlertCircle,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  FolderOpen,
  Key,
  Plus,
  Settings,
  ShieldCheck,
  Trash2,
  Users,
} from "lucide-react";
import { apiFetch } from "@/lib/api";
import { useAuth } from "@/components/AuthContext";

interface ApiKeyRow {
  id: string;
  name: string;
  key_prefix: string;
  scopes: string[];
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

interface WorkspaceInfo {
  id: string;
  name: string;
  slug: string;
  fail_mode: "closed" | "open";
  raw_capture_enabled: boolean;
  retention_days: number;
  notification_email: string | null;
  alert_on_block: boolean;
}

interface ProviderRow {
  id: string;
  name: string;
  provider_type: "openai" | "anthropic" | "gemini" | "openai_compatible";
  base_url: string | null;
  default_model: string;
  key_hint: string;
  is_default: boolean;
  is_enabled: boolean;
}

interface MemberRow {
  id: string;
  email: string;
  name: string;
  role: string;
}

interface AuditRow {
  id: string;
  actor_email: string;
  action: string;
  resource_type: string;
  created_at: string;
}

type SettingsTab = "keys" | "providers" | "workspace" | "backups" | "team";

export default function SettingsPage() {
  const { user, loading: authLoading, hasPermission } = useAuth();
  const [activeTab, setActiveTab] = useState<SettingsTab>("keys");

  const [keys, setKeys] = useState<ApiKeyRow[]>([]);
  const [newKeyName, setNewKeyName] = useState("");
  const [createdSecret, setCreatedSecret] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  const [ws, setWs] = useState<WorkspaceInfo | null>(null);
  const [members, setMembers] = useState<MemberRow[]>([]);
  const [audits, setAudits] = useState<AuditRow[]>([]);
  const [providers, setProviders] = useState<ProviderRow[]>([]);

  const [provName, setProvName] = useState("");
  const [provType, setProvType] = useState<ProviderRow["provider_type"]>("openai");
  const [provModel, setProvModel] = useState("gpt-4o-mini");
  const [provBaseUrl, setProvBaseUrl] = useState("");
  const [provKey, setProvKey] = useState("");

  const [error, setError] = useState<string | null>(null);
  const [savedMsg, setSavedMsg] = useState<string | null>(null);

  const [backupFolderName, setBackupFolderName] = useState<string | null>(null);
  const [autoBackupEnabled, setAutoBackupEnabled] = useState(false);
  const [autoBackupMinutes, setAutoBackupMinutes] = useState(60);
  const [lastBackupAt, setLastBackupAt] = useState<string | null>(null);
  const [backupStatus, setBackupStatus] = useState<string | null>(null);
  const [backingUp, setBackingUp] = useState(false);
  const backupDirRef = useRef<{
    name: string;
    getFileHandle: (name: string, opts: { create: boolean }) => Promise<{
      createWritable: () => Promise<{ write: (data: string) => Promise<void>; close: () => Promise<void> }>;
    }>;
  } | null>(null);

  const loadSettings = useCallback(async () => {
    try {
      const tasks: Promise<unknown>[] = [
        apiFetch<{ workspace: WorkspaceInfo }>("/v1/workspace").then((r) => setWs(r.workspace)),
      ];
      if (hasPermission("apikeys:read")) {
        tasks.push(apiFetch<{ items: ApiKeyRow[] }>("/v1/api-keys").then((r) => setKeys(r.items)));
      }
      if (hasPermission("providers:read")) {
        tasks.push(apiFetch<{ items: ProviderRow[] }>("/v1/providers").then((r) => setProviders(r.items)));
      }
      if (hasPermission("members:read")) {
        tasks.push(apiFetch<{ items: MemberRow[] }>("/v1/members").then((r) => setMembers(r.items)));
      }
      if (hasPermission("audit:read")) {
        tasks.push(apiFetch<{ items: AuditRow[] }>("/v1/audit-logs?limit=20").then((r) => setAudits(r.items)));
      }
      await Promise.all(tasks);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to load settings");
    }
  }, [hasPermission]);

  useEffect(() => {
    if (!authLoading && user) {
      loadSettings();
    }
  }, [authLoading, user, loadSettings]);

  const handleCreateKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newKeyName.trim()) return;
    setError(null);
    setCreatedSecret(null);
    try {
      const res = await apiFetch<{ api_key: ApiKeyRow & { secret: string } }>("/v1/api-keys", {
        method: "POST",
        body: JSON.stringify({ name: newKeyName.trim(), scopes: ["inspect:run", "playground:run"] }),
      });
      setCreatedSecret(res.api_key.secret);
      setNewKeyName("");
      await loadSettings();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to create API key");
    }
  };

  const handleRevokeKey = async (id: string) => {
    try {
      await apiFetch(`/v1/api-keys/${id}`, { method: "DELETE" });
      await loadSettings();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to revoke API key");
    }
  };

  const handleSaveWorkspace = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ws) return;
    setSavedMsg(null);
    setError(null);
    try {
      await apiFetch("/v1/workspace", {
        method: "PATCH",
        body: JSON.stringify({
          name: ws.name,
          fail_mode: ws.fail_mode,
          raw_capture_enabled: ws.raw_capture_enabled,
          retention_days: ws.retention_days,
          notification_email: ws.notification_email || null,
          alert_on_block: ws.alert_on_block,
        }),
      });
      setSavedMsg("Workspace security preferences saved.");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to update workspace");
    }
  };

  const handleCreateProvider = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSavedMsg(null);
    try {
      await apiFetch("/v1/providers", {
        method: "POST",
        body: JSON.stringify({
          name: provName.trim(),
          provider_type: provType,
          default_model: provModel.trim(),
          base_url: provBaseUrl.trim() || null,
          api_key: provKey.trim(),
          is_default: true,
        }),
      });
      setProvName("");
      setProvKey("");
      setProvBaseUrl("");
      setSavedMsg("Encrypted LLM provider credential saved.");
      await loadSettings();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to save provider credential");
    }
  };

  const handleDeleteProvider = async (id: string) => {
    try {
      await apiFetch(`/v1/providers/${id}`, { method: "DELETE" });
      await loadSettings();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to delete provider");
    }
  };

  const handleRunRetention = async () => {
    setError(null);
    setSavedMsg(null);
    try {
      const res = await apiFetch<{ deleted_events: number; deleted_expired_tokens: number }>(
        "/v1/workspace/retention/run",
        { method: "POST" }
      );
      setSavedMsg(
        `Retention cleanup complete: ${res.deleted_events} old events and ${res.deleted_expired_tokens} expired tokens removed.`
      );
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Retention cleanup failed");
    }
  };

  const handleSelectBackupFolder = async () => {
    setError(null);
    setBackupStatus(null);
    const picker = (window as unknown as {
      showDirectoryPicker?: (opts?: { mode?: string }) => Promise<{
        name: string;
        getFileHandle: (name: string, opts: { create: boolean }) => Promise<{
          createWritable: () => Promise<{ write: (data: string) => Promise<void>; close: () => Promise<void> }>;
        }>;
      }>;
    }).showDirectoryPicker;
    if (!picker) {
      setBackupStatus("Folder selection is unsupported in this browser; Backup Now downloads a JSON file instead.");
      return;
    }
    try {
      const handle = await picker({ mode: "readwrite" });
      backupDirRef.current = handle;
      setBackupFolderName(handle.name);
      setBackupStatus(`Backup folder selected: ${handle.name}`);
    } catch (err: unknown) {
      if ((err as { name?: string })?.name !== "AbortError") {
        setError(err instanceof Error ? err.message : "Could not open backup folder.");
      }
    }
  };

  const handleRunBackup = useCallback(async () => {
    setBackingUp(true);
    setError(null);
    setBackupStatus(null);
    try {
      const snapshot = await apiFetch<Record<string, unknown>>("/v1/workspace/backup");
      const content = JSON.stringify(snapshot, null, 2);
      const stamp = new Date().toISOString().replace(/[:.]/g, "-");
      const slug = ws?.slug || "workspace";
      const fileName = `llm-guard-backup-${slug}-${stamp}.json`;

      if (backupDirRef.current) {
        const fileHandle = await backupDirRef.current.getFileHandle(fileName, { create: true });
        const writable = await fileHandle.createWritable();
        await writable.write(content);
        await writable.close();
        setBackupStatus(`Saved ${fileName} to folder "${backupDirRef.current.name}".`);
      } else {
        const blob = new Blob([content], { type: "application/json" });
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = fileName;
        a.click();
        URL.revokeObjectURL(url);
        setBackupStatus(`Downloaded ${fileName}. Select a folder for automatic saves.`);
      }
      setLastBackupAt(new Date().toLocaleString());
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Backup failed.");
    } finally {
      setBackingUp(false);
    }
  }, [ws?.slug]);

  useEffect(() => {
    if (!autoBackupEnabled || !hasPermission("workspace:write")) return;
    const ms = Math.max(15, autoBackupMinutes) * 60 * 1000;
    const timer = window.setInterval(() => {
      void handleRunBackup();
    }, ms);
    return () => window.clearInterval(timer);
  }, [autoBackupEnabled, autoBackupMinutes, handleRunBackup, hasPermission]);

  if (authLoading) {
    return <div className="lg-skeleton h-64 rounded-lg" aria-busy="true" aria-label="Loading settings" />;
  }

  if (!user) {
    return (
      <div className="lg-surface mx-auto max-w-2xl rounded-xl border p-8 text-center">
        <div className="lg-accent-pill mx-auto flex h-11 w-11 items-center justify-center rounded-lg border">
          <ShieldCheck className="h-5 w-5" aria-hidden="true" />
        </div>
        <h1 className="lg-text-primary mt-4 text-lg font-semibold">Sign in to manage Workspace Settings</h1>
        <p className="lg-text-muted mt-1 text-xs">
          API keys, encrypted provider credentials, backups, RBAC members, and audit logs require authentication.
        </p>
        <Link href="/login" className="lg-btn-primary mt-5 inline-flex h-9 items-center rounded-md px-4 text-xs font-semibold">
          Sign In
        </Link>
      </div>
    );
  }

  const tabs: { id: SettingsTab; label: string; icon: React.ComponentType<{ className?: string }> }[] = [
    ...(hasPermission("apikeys:read") ? [{ id: "keys" as const, label: "API Keys", icon: Key }] : []),
    ...(hasPermission("providers:read") ? [{ id: "providers" as const, label: "Providers", icon: Cpu }] : []),
    { id: "workspace", label: "Workspace", icon: Settings },
    ...(hasPermission("workspace:write") ? [{ id: "backups" as const, label: "Backups", icon: Download }] : []),
    ...(hasPermission("members:read") || hasPermission("audit:read") ? [{ id: "team" as const, label: "Team & Audit", icon: Users }] : []),
  ];

  const effectiveTab = tabs.some((t) => t.id === activeTab) ? activeTab : (tabs[0]?.id ?? "workspace");

  return (
    <div className="space-y-5">
      <div>
        <h1 className="lg-text-primary flex items-center gap-2 text-xl font-semibold tracking-tight">
          <Settings className="h-5 w-5 text-[var(--lg-brand-text)]" aria-hidden="true" />
          <span>Workspace Settings</span>
        </h1>
        <p className="lg-text-muted mt-0.5 text-xs">
          Manage scoped API keys, encrypted LLM credentials, workspace defaults, backups, RBAC members, and audit logs.
        </p>
      </div>

      {/* Section Tabs */}
      <div role="tablist" aria-label="Settings sections" className="lg-border flex gap-1 overflow-x-auto border-b">
        {tabs.map((t, index) => {
          const Icon = t.icon;
          const selected = effectiveTab === t.id;
          return (
            <button
              key={t.id}
              id={`settings-tab-${t.id}`}
              type="button"
              role="tab"
              aria-selected={selected}
              aria-controls={`settings-panel-${t.id}`}
              tabIndex={selected ? 0 : -1}
              onClick={() => {
                setActiveTab(t.id);
                setError(null);
                setSavedMsg(null);
              }}
              onKeyDown={(e) => {
                if (!tabs.length) return;
                let nextIndex: number | null = null;
                if (e.key === "ArrowRight") nextIndex = (index + 1) % tabs.length;
                else if (e.key === "ArrowLeft") nextIndex = (index - 1 + tabs.length) % tabs.length;
                else if (e.key === "Home") nextIndex = 0;
                else if (e.key === "End") nextIndex = tabs.length - 1;
                if (nextIndex === null) return;
                e.preventDefault();
                const nextTab = tabs[nextIndex];
                setActiveTab(nextTab.id);
                setError(null);
                setSavedMsg(null);
                document.getElementById(`settings-tab-${nextTab.id}`)?.focus();
              }}
              className={`relative inline-flex h-10 shrink-0 items-center gap-1.5 px-3.5 text-xs font-semibold transition-colors cursor-pointer ${
                selected ? "lg-text-accent" : "lg-text-muted hover:text-[var(--lg-text)]"
              }`}
            >
              <Icon className="h-3.5 w-3.5" aria-hidden="true" />
              <span>{t.label}</span>
              {selected && (
                <motion.span
                  layoutId="settings-tab-line"
                  transition={{ type: "spring", stiffness: 420, damping: 32 }}
                  className="absolute inset-x-0 bottom-0 h-[2px] bg-gradient-to-r from-[#5B8CFF] to-[#9CC2FF]"
                  aria-hidden="true"
                />
              )}
            </button>
          );
        })}
      </div>

      {error && (
        <div role="alert" className="lg-dec-block flex items-center gap-2 rounded-md border p-3 text-xs">
          <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}
      {savedMsg && (
        <div role="status" className="lg-dec-allow flex items-center gap-2 rounded-md border p-3 text-xs">
          <CheckCircle2 className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{savedMsg}</span>
        </div>
      )}

      <div
        role="tabpanel"
        id={`settings-panel-${effectiveTab}`}
        aria-labelledby={`settings-tab-${effectiveTab}`}
        tabIndex={0}
        className="space-y-5 focus:outline-none"
      >
      {/* API Keys */}
      {effectiveTab === "keys" && hasPermission("apikeys:read") && (
        <section className="lg-surface space-y-4 rounded-xl border p-4 sm:p-5">
          <div>
            <h2 className="lg-text-primary text-sm font-semibold">Scoped API Keys</h2>
            <p className="lg-text-subtle mt-0.5 text-xs">Hashed with SHA-256 at rest. Secrets are displayed once upon creation.</p>
          </div>

          {createdSecret && (
            <div className="lg-dec-sanitize space-y-2 rounded-md border p-3 text-xs">
              <div className="font-semibold">Copy your new API key now — it will never be displayed again:</div>
              <div className="lg-code-block flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2 font-mono text-sky-300">
                <span className="break-all">{createdSecret}</span>
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard.writeText(createdSecret);
                    setCopied(true);
                    setTimeout(() => setCopied(false), 2000);
                  }}
                  className="inline-flex h-7 items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 text-[11px] text-slate-200 cursor-pointer"
                >
                  {copied ? <Check className="h-3 w-3 text-[var(--lg-brand-text)]" /> : <Copy className="h-3 w-3" />}
                  <span>{copied ? "Copied" : "Copy"}</span>
                </button>
              </div>
            </div>
          )}

          {hasPermission("apikeys:write") && (
            <form onSubmit={handleCreateKey} className="flex flex-wrap gap-2">
              <input
                type="text"
                aria-label="New API key name"
                required
                value={newKeyName}
                onChange={(e) => setNewKeyName(e.target.value)}
                placeholder="Key name (e.g., prod-chatbot-gateway)"
                className="lg-input h-9 min-w-[200px] flex-1 rounded-lg border px-3 text-xs"
              />
              <button type="submit" className="lg-btn-primary inline-flex h-9 items-center gap-1.5 rounded-md px-3.5 text-xs font-semibold cursor-pointer">
                <Plus className="h-3.5 w-3.5" aria-hidden="true" /> Create Key
              </button>
            </form>
          )}

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="lg-border lg-elevated lg-text-subtle border-b font-mono text-[10px] uppercase">
                <tr>
                  <th className="py-2 pl-3 pr-3">Name</th>
                  <th className="py-2 pr-3">Prefix</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Created</th>
                  <th className="py-2 pr-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--lg-border)]">
                {keys.map((k) => (
                  <tr key={k.id} className="lg-row-hover">
                    <td className="lg-text-primary py-2.5 pl-3 pr-3 font-medium">{k.name}</td>
                    <td className="lg-text-muted py-2.5 pr-3 font-mono">{k.key_prefix}••••••••</td>
                    <td className="py-2.5 pr-3 font-mono text-[11px]">
                      {k.revoked_at ? (
                        <span className="font-semibold text-rose-400">REVOKED</span>
                      ) : (
                        <span className="font-semibold text-[var(--lg-brand-text)]">ACTIVE</span>
                      )}
                    </td>
                    <td className="lg-text-muted py-2.5 pr-3 tabular-nums">{new Date(k.created_at).toLocaleDateString()}</td>
                    <td className="py-2.5 pr-3 text-right">
                      {!k.revoked_at && hasPermission("apikeys:write") && (
                        <button type="button" onClick={() => handleRevokeKey(k.id)} className="inline-flex items-center gap-1 text-rose-400 hover:underline cursor-pointer">
                          <Trash2 className="h-3.5 w-3.5" aria-hidden="true" /> Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {/* Providers */}
      {effectiveTab === "providers" && hasPermission("providers:read") && (
        <section className="lg-surface space-y-4 rounded-xl border p-4 sm:p-5">
          <div>
            <h2 className="lg-text-primary text-sm font-semibold">LLM Provider Credentials</h2>
            <p className="lg-text-subtle mt-0.5 text-xs">
              Encrypted with Fernet authenticated encryption (AES-128-CBC + HMAC-SHA256) and never returned after saving.
            </p>
          </div>

          {hasPermission("providers:write") && (
            <form onSubmit={handleCreateProvider} className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
              <input type="text" aria-label="Provider label" required value={provName} onChange={(e) => setProvName(e.target.value)} placeholder="Label (e.g. Prod OpenAI)" className="lg-input h-9 rounded-lg border px-2.5 text-xs" />
              <select aria-label="Provider type" value={provType} onChange={(e) => setProvType(e.target.value as ProviderRow["provider_type"])} className="lg-input h-9 rounded-lg border px-2.5 text-xs">
                <option value="openai">OpenAI</option>
                <option value="anthropic">Anthropic</option>
                <option value="gemini">Google Gemini</option>
                <option value="openai_compatible">OpenAI-Compatible</option>
              </select>
              <input type="text" aria-label="Provider default model" required value={provModel} onChange={(e) => setProvModel(e.target.value)} placeholder="Model (e.g. gpt-4o-mini)" className="lg-input h-9 rounded-lg border px-2.5 font-mono text-xs" />
              <input type="password" aria-label="Provider API key" required value={provKey} onChange={(e) => setProvKey(e.target.value)} placeholder="Provider API Key" className="lg-input h-9 rounded-lg border px-2.5 font-mono text-xs" />
              <button type="submit" className="lg-btn-primary inline-flex h-9 items-center justify-center gap-1 rounded-md px-3 text-xs font-semibold cursor-pointer">
                <Plus className="h-3.5 w-3.5" aria-hidden="true" /> Add Provider
              </button>
              {provType === "openai_compatible" && (
                <input type="url" aria-label="OpenAI-compatible base URL" required value={provBaseUrl} onChange={(e) => setProvBaseUrl(e.target.value)} placeholder="https://your-endpoint.example.com/v1" className="lg-input h-9 rounded-lg border px-2.5 font-mono text-xs sm:col-span-2 lg:col-span-5" />
              )}
            </form>
          )}

          {providers.length === 0 ? (
            <div className="lg-text-subtle py-4 text-xs">No LLM provider credentials configured yet.</div>
          ) : (
            <div className="space-y-2 text-xs">
              {providers.map((p) => (
                <div key={p.id} className="lg-elevated lg-border flex flex-wrap items-center justify-between gap-2 rounded-lg border px-3 py-2.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="lg-text-primary font-medium">{p.name}</span>
                    <span className="font-mono text-[10px] uppercase text-[var(--lg-brand-text)]">{p.provider_type}</span>
                    <span className="lg-text-muted font-mono text-[11px]">{p.default_model}</span>
                    <span className="lg-text-subtle font-mono text-[11px]">{p.key_hint}</span>
                    {p.is_default && <span className="lg-accent-pill rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold">DEFAULT</span>}
                  </div>
                  {hasPermission("providers:write") && (
                    <button type="button" onClick={() => handleDeleteProvider(p.id)} className="inline-flex items-center gap-1 text-rose-400 hover:underline cursor-pointer">
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" /> Remove
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Workspace */}
      {effectiveTab === "workspace" && ws && (
        <form onSubmit={handleSaveWorkspace} className="lg-surface space-y-4 rounded-xl border p-4 sm:p-5">
          <h2 className="lg-text-primary text-sm font-semibold">Workspace Security Preferences</h2>
          <div className="grid gap-3.5 sm:grid-cols-3 text-xs">
            <div>
              <label htmlFor="ws-name" className="lg-text-subtle mb-1 block font-medium">Workspace Name</label>
              <input id="ws-name" type="text" disabled={!hasPermission("workspace:write")} value={ws.name} onChange={(e) => setWs({ ...ws, name: e.target.value })} className="lg-input h-9 w-full rounded-lg border px-3" />
            </div>
            <div>
              <label htmlFor="ws-fail-mode" className="lg-text-subtle mb-1 block font-medium">Default Fail Mode</label>
              <select id="ws-fail-mode" disabled={!hasPermission("workspace:write")} value={ws.fail_mode} onChange={(e) => setWs({ ...ws, fail_mode: e.target.value as "closed" | "open" })} className="lg-input h-9 w-full rounded-lg border px-3">
                <option value="closed">Fail-Closed (Recommended)</option>
                <option value="open">Fail-Open</option>
              </select>
            </div>
            <div>
              <label htmlFor="ws-retention" className="lg-text-subtle mb-1 block font-medium">Log Retention (Days)</label>
              <input id="ws-retention" type="number" min={1} max={365} disabled={!hasPermission("workspace:write")} value={ws.retention_days} onChange={(e) => setWs({ ...ws, retention_days: Number(e.target.value) })} className="lg-input h-9 w-full rounded-lg border px-3 font-mono tabular-nums" />
            </div>
          </div>
          <label className="lg-text-secondary flex items-center gap-2 text-xs cursor-pointer">
            <input type="checkbox" disabled={!hasPermission("workspace:write")} checked={ws.raw_capture_enabled} onChange={(e) => setWs({ ...ws, raw_capture_enabled: e.target.checked })} />
            <span>Opt-in raw payload capture (off by default; redacted excerpts + SHA-256 hashes always stored)</span>
          </label>
          {hasPermission("workspace:write") && (
            <div className="flex flex-wrap gap-2.5">
              <button type="submit" className="lg-btn-primary h-9 rounded-md px-4 text-xs font-semibold cursor-pointer">Save Preferences</button>
              <button type="button" onClick={handleRunRetention} className="lg-btn-secondary h-9 rounded-lg border px-4 text-xs font-medium cursor-pointer">Run Retention Cleanup Now</button>
            </div>
          )}
        </form>
      )}

      {/* Backups */}
      {effectiveTab === "backups" && hasPermission("workspace:write") && (
        <section className="lg-surface space-y-4 rounded-xl border p-4 sm:p-5">
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h2 className="lg-text-primary text-sm font-semibold">Workspace Backups (Manual &amp; Automatic)</h2>
              <p className="lg-text-subtle mt-0.5 text-xs">
                Save secret-free JSON snapshots (settings, policies, rules, benchmark runs, event metadata) to a folder you choose.
              </p>
            </div>
            {backupFolderName && (
              <span className="lg-accent-pill rounded-lg border px-2.5 py-1 font-mono text-[11px]">
                Folder: {backupFolderName}
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button type="button" onClick={handleSelectBackupFolder} className="lg-btn-secondary inline-flex h-9 items-center gap-1.5 rounded-lg border px-3.5 text-xs font-medium cursor-pointer">
              <FolderOpen className="h-3.5 w-3.5 text-[var(--lg-brand-text)]" aria-hidden="true" />
              {backupFolderName ? "Change Folder" : "Choose Backup Folder"}
            </button>
            <button type="button" disabled={backingUp} onClick={() => void handleRunBackup()} className="lg-btn-primary inline-flex h-9 items-center gap-1.5 rounded-md px-3.5 text-xs font-semibold disabled:opacity-60 cursor-pointer">
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              {backingUp ? "Backing up..." : "Backup Now"}
            </button>
          </div>

          <div className="lg-border lg-text-secondary flex flex-wrap items-center gap-4 border-t pt-3 text-xs">
            <label className="flex items-center gap-2 cursor-pointer">
              <input type="checkbox" checked={autoBackupEnabled} onChange={(e) => setAutoBackupEnabled(e.target.checked)} />
              <span>Enable automatic backup</span>
            </label>
            <label className="flex items-center gap-2">
              <span className="lg-text-muted">Every</span>
              <select value={autoBackupMinutes} onChange={(e) => setAutoBackupMinutes(Number(e.target.value))} className="lg-input h-8 rounded-lg border px-2 text-xs">
                <option value={15}>15 minutes</option>
                <option value={60}>1 hour</option>
                <option value={360}>6 hours</option>
                <option value={1440}>24 hours</option>
              </select>
            </label>
            {lastBackupAt && <span className="lg-text-subtle font-mono text-[11px]">Last backup: {lastBackupAt}</span>}
          </div>

          {backupStatus && <p className="text-xs text-[var(--lg-brand-text)]" role="status">{backupStatus}</p>}
          <p className="lg-text-subtle text-[11px]">
            Automatic backups run while this tab stays open. Browsers without direct folder access fall back to file downloads.
          </p>
        </section>
      )}

      {/* Team & Audit */}
      {effectiveTab === "team" && (
        <div className="grid gap-4 lg:grid-cols-2">
          {members.length > 0 && (
            <section className="lg-surface space-y-3 rounded-xl border p-4">
              <h2 className="lg-text-primary text-xs font-semibold">Workspace Members (RBAC)</h2>
              <div className="space-y-2 text-xs">
                {members.map((m) => (
                  <div key={m.id} className="lg-elevated lg-border flex items-center justify-between gap-2 rounded-lg border px-3 py-2">
                    <div className="min-w-0">
                      <div className="lg-text-primary truncate font-medium">{m.name}</div>
                      <div className="lg-text-subtle truncate font-mono text-[11px]">{m.email}</div>
                    </div>
                    <span className="lg-accent-pill shrink-0 rounded border px-2 py-0.5 font-mono text-[10px] font-semibold uppercase">{m.role}</span>
                  </div>
                ))}
              </div>
            </section>
          )}

          {audits.length > 0 && (
            <section className="lg-surface space-y-3 rounded-xl border p-4">
              <h2 className="lg-text-primary text-xs font-semibold">Recent Audit Logs</h2>
              <div className="max-h-80 space-y-2 overflow-y-auto text-xs">
                {audits.map((a) => (
                  <div key={a.id} className="lg-elevated lg-border rounded-lg border px-3 py-2">
                    <div className="flex flex-wrap justify-between gap-1 font-mono text-[11px]">
                      <span className="font-medium text-[var(--lg-brand-text)]">{a.action}</span>
                      <span className="lg-text-subtle tabular-nums">{new Date(a.created_at).toLocaleString()}</span>
                    </div>
                    <div className="lg-text-muted mt-0.5 truncate">Actor: {a.actor_email}</div>
                  </div>
                ))}
              </div>
            </section>
          )}
        </div>
      )}
      </div>
    </div>
  );
}
