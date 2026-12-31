"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import { AlertCircle, Check, Copy, Cpu, Download, FolderOpen, Key, Plus, Settings, ShieldCheck, Trash2 } from "lucide-react";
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

export default function SettingsPage() {
  const { user, loading: authLoading, hasPermission } = useAuth();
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
      const wsRes = await apiFetch<{ workspace: WorkspaceInfo }>("/v1/workspace");
      setWs(wsRes.workspace);
      if (hasPermission("apikeys:read")) {
        const kRes = await apiFetch<{ items: ApiKeyRow[] }>("/v1/api-keys");
        setKeys(kRes.items);
      }
      if (hasPermission("providers:read")) {
        const pRes = await apiFetch<{ items: ProviderRow[] }>("/v1/providers");
        setProviders(pRes.items);
      }
      if (hasPermission("members:read")) {
        const mRes = await apiFetch<{ items: MemberRow[] }>("/v1/members");
        setMembers(mRes.items);
      }
      if (hasPermission("audit:read")) {
        const aRes = await apiFetch<{ items: AuditRow[] }>("/v1/audit-logs?limit=20");
        setAudits(aRes.items);
      }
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
      setBackupStatus("Your browser does not support folder selection; Backup Now will download a JSON file instead.");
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

  if (!authLoading && !user) {
    return (
      <div className="mx-auto max-w-3xl rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-8 text-center">
        <ShieldCheck className="mx-auto h-10 w-10 text-emerald-400" aria-hidden="true" />
        <h1 className="mt-3 text-lg font-semibold">Sign in to manage Settings & API Keys</h1>
      </div>
    );
  }

  return (
    <div className="mx-auto max-w-6xl space-y-6 pb-12">
      <div>
        <h1 className="text-xl font-semibold text-slate-100 flex items-center gap-2">
          <Settings className="h-5 w-5 text-emerald-400" aria-hidden="true" />
          <span>Settings & API Key Management</span>
        </h1>
        <p className="text-xs text-slate-400">
          Manage workspace security defaults, scoped API keys (secrets shown once only), team RBAC, and audit logs.
        </p>
      </div>

      {error && (
        <div className="rounded border border-red-500/30 bg-red-500/10 p-3 text-xs text-red-300 flex items-center gap-2" role="alert">
          <AlertCircle className="h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}
      {savedMsg && (
        <div className="rounded border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-300">
          {savedMsg}
        </div>
      )}

      {/* API Keys */}
      {hasPermission("apikeys:read") && (
        <section className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-5 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Key className="h-4 w-4 text-emerald-400" aria-hidden="true" />
              <span>API Keys</span>
            </h2>
          </div>

          {createdSecret && (
            <div className="rounded border border-amber-500/40 bg-amber-500/10 p-3 space-y-2 text-xs">
              <div className="font-semibold text-amber-300">
                Copy your new API key now — it will never be displayed again:
              </div>
              <div className="flex items-center justify-between gap-2 rounded bg-[var(--lg-input)] px-3 py-2 font-mono text-emerald-300">
                <span className="break-all">{createdSecret}</span>
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard.writeText(createdSecret);
                    setCopied(true);
                    setTimeout(() => setCopied(false), 2000);
                  }}
                  className="inline-flex items-center gap-1 rounded border border-[var(--lg-border-strong)] px-2 py-1 text-[11px] text-slate-200 hover:bg-[var(--lg-elevated)] cursor-pointer"
                >
                  {copied ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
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
                className="flex-1 min-w-[220px] rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-3 py-1.5 text-xs"
              />
              <button
                type="submit"
                className="inline-flex items-center gap-1.5 rounded bg-emerald-500 px-3 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" /> Create Key
              </button>
            </form>
          )}

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[var(--lg-border)] font-mono text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Name</th>
                  <th className="py-2 pr-3">Prefix</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2 pr-3">Created</th>
                  <th className="py-2 pr-3">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--lg-border)]">
                {keys.map((k) => (
                  <tr key={k.id}>
                    <td className="py-2.5 pr-3 text-slate-200">{k.name}</td>
                    <td className="py-2.5 pr-3 font-mono text-slate-400">{k.key_prefix}••••••••</td>
                    <td className="py-2.5 pr-3 font-mono">
                      {k.revoked_at ? (
                        <span className="text-red-400">REVOKED</span>
                      ) : (
                        <span className="text-emerald-400">ACTIVE</span>
                      )}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-400">
                      {new Date(k.created_at).toLocaleDateString()}
                    </td>
                    <td className="py-2.5 pr-3">
                      {!k.revoked_at && hasPermission("apikeys:write") && (
                        <button
                          type="button"
                          onClick={() => handleRevokeKey(k.id)}
                          className="inline-flex items-center gap-1 text-red-400 hover:underline cursor-pointer"
                        >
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

      {/* LLM Provider Credentials (Encrypted) */}
      {hasPermission("providers:read") && (
        <section className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Cpu className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            <span>LLM Provider Credentials (Encrypted at Rest)</span>
          </h2>
          <p className="text-xs text-slate-400">
            Connect your own OpenAI, Anthropic, Gemini, or custom OpenAI-compatible endpoint. Provider keys are encrypted with authenticated encryption and never returned after saving.
          </p>

          {hasPermission("providers:write") && (
            <form onSubmit={handleCreateProvider} className="grid gap-2.5 sm:grid-cols-5 text-xs">
              <input
                type="text"
                aria-label="Provider label"
                required
                value={provName}
                onChange={(e) => setProvName(e.target.value)}
                placeholder="Label (e.g. Prod OpenAI)"
                className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2.5 py-1.5"
              />
              <select
                aria-label="Provider type"
                value={provType}
                onChange={(e) => setProvType(e.target.value as ProviderRow["provider_type"])}
                className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2.5 py-1.5"
              >
                <option value="openai">OpenAI</option>
                <option value="anthropic">Anthropic</option>
                <option value="gemini">Google Gemini</option>
                <option value="openai_compatible">OpenAI-Compatible</option>
              </select>
              <input
                type="text"
                aria-label="Provider default model"
                required
                value={provModel}
                onChange={(e) => setProvModel(e.target.value)}
                placeholder="Model (e.g. gpt-4o-mini)"
                className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2.5 py-1.5 font-mono"
              />
              <input
                type="password"
                aria-label="Provider API key"
                required
                value={provKey}
                onChange={(e) => setProvKey(e.target.value)}
                placeholder="Provider API Key"
                className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2.5 py-1.5 font-mono"
              />
              <button
                type="submit"
                className="inline-flex items-center justify-center gap-1 rounded bg-emerald-500 px-3 py-1.5 font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
              >
                <Plus className="h-3.5 w-3.5" aria-hidden="true" /> Add Provider
              </button>
              {provType === "openai_compatible" && (
                <input
                  type="url"
                  aria-label="OpenAI-compatible base URL"
                  required
                  value={provBaseUrl}
                  onChange={(e) => setProvBaseUrl(e.target.value)}
                  placeholder="https://your-endpoint.example.com/v1"
                  className="sm:col-span-5 rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2.5 py-1.5 font-mono"
                />
              )}
            </form>
          )}

          {providers.length === 0 ? (
            <div className="text-xs text-slate-500">No LLM provider credentials configured yet.</div>
          ) : (
            <div className="space-y-2 text-xs">
              {providers.map((p) => (
                <div key={p.id} className="flex flex-wrap items-center justify-between gap-2 rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-3 py-2">
                  <div>
                    <span className="font-medium text-slate-200">{p.name}</span>
                    <span className="ml-2 font-mono text-[11px] text-emerald-400 uppercase">{p.provider_type}</span>
                    <span className="ml-2 font-mono text-[11px] text-slate-400">{p.default_model}</span>
                    <span className="ml-2 font-mono text-[11px] text-slate-500">{p.key_hint}</span>
                    {p.is_default && (
                      <span className="ml-2 rounded bg-emerald-500/15 px-1.5 py-0.5 font-mono text-[10px] text-emerald-300">
                        DEFAULT
                      </span>
                    )}
                  </div>
                  {hasPermission("providers:write") && (
                    <button
                      type="button"
                      onClick={() => handleDeleteProvider(p.id)}
                      className="inline-flex items-center gap-1 text-red-400 hover:underline cursor-pointer"
                    >
                      <Trash2 className="h-3.5 w-3.5" aria-hidden="true" /> Remove
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </section>
      )}

      {/* Workspace Security Preferences */}
      {ws && (
        <form onSubmit={handleSaveWorkspace} className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-100">Workspace & Security Preferences</h2>
          <div className="grid gap-4 sm:grid-cols-3 text-xs">
            <div>
              <label htmlFor="ws-name" className="block text-slate-400 mb-1">Workspace Name</label>
              <input
                id="ws-name"
                type="text"
                disabled={!hasPermission("workspace:write")}
                value={ws.name}
                onChange={(e) => setWs({ ...ws, name: e.target.value })}
                className="w-full rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-3 py-1.5"
              />
            </div>
            <div>
              <label htmlFor="ws-fail-mode" className="block text-slate-400 mb-1">Default Fail Mode</label>
              <select
                id="ws-fail-mode"
                disabled={!hasPermission("workspace:write")}
                value={ws.fail_mode}
                onChange={(e) => setWs({ ...ws, fail_mode: e.target.value as "closed" | "open" })}
                className="w-full rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-3 py-1.5"
              >
                <option value="closed">Fail-Closed (Recommended)</option>
                <option value="open">Fail-Open</option>
              </select>
            </div>
            <div>
              <label htmlFor="ws-retention" className="block text-slate-400 mb-1">Log Retention (Days)</label>
              <input
                id="ws-retention"
                type="number"
                min={1}
                max={365}
                disabled={!hasPermission("workspace:write")}
                value={ws.retention_days}
                onChange={(e) => setWs({ ...ws, retention_days: Number(e.target.value) })}
                className="w-full rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-3 py-1.5 font-mono"
              />
            </div>
          </div>
          <label className="flex items-center gap-2 text-xs text-slate-300 cursor-pointer">
            <input
              type="checkbox"
              disabled={!hasPermission("workspace:write")}
              checked={ws.raw_capture_enabled}
              onChange={(e) => setWs({ ...ws, raw_capture_enabled: e.target.checked })}
            />
            <span>Opt-in raw payload capture (off by default; redacted excerpts + SHA-256 hashes always stored)</span>
          </label>
          {hasPermission("workspace:write") && (
            <div className="flex flex-wrap gap-3">
              <button
                type="submit"
                className="rounded bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 cursor-pointer"
              >
                Save Preferences
              </button>
              <button
                type="button"
                onClick={handleRunRetention}
                className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-elevated)] px-4 py-1.5 text-xs font-medium text-slate-200 hover:bg-[var(--lg-muted)] cursor-pointer"
              >
                Run Retention Cleanup Now
              </button>
            </div>
          )}
        </form>
      )}

      {/* Workspace Backups (Manual + Automatic to Chosen Folder) */}
      {hasPermission("workspace:write") && (
        <section className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="flex items-center gap-2 text-sm font-semibold text-slate-100">
                <Download className="h-4 w-4 text-emerald-400" aria-hidden="true" />
                Workspace Backups (Manual &amp; Automatic)
              </h2>
              <p className="mt-0.5 text-xs text-slate-400">
                Choose a local folder on your device to save secret-free JSON backups (workspace settings, policies, rules, benchmark runs, and event metadata).
              </p>
            </div>
            {backupFolderName && (
              <span className="rounded bg-emerald-500/10 px-2.5 py-1 font-mono text-[11px] text-emerald-300">
                Folder: {backupFolderName}
              </span>
            )}
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <button
              type="button"
              onClick={handleSelectBackupFolder}
              className="inline-flex items-center gap-1.5 rounded border border-[var(--lg-border-strong)] bg-[var(--lg-elevated)] px-3.5 py-1.5 text-xs font-medium text-slate-200 hover:bg-[var(--lg-muted)] cursor-pointer"
            >
              <FolderOpen className="h-3.5 w-3.5 text-emerald-400" aria-hidden="true" />
              {backupFolderName ? "Change Folder" : "Choose Backup Folder"}
            </button>
            <button
              type="button"
              disabled={backingUp}
              onClick={() => void handleRunBackup()}
              className="inline-flex items-center gap-1.5 rounded bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-60 cursor-pointer"
            >
              <Download className="h-3.5 w-3.5" aria-hidden="true" />
              {backingUp ? "Backing up..." : "Backup Now"}
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-4 border-t border-[var(--lg-border)] pt-3 text-xs text-slate-300">
            <label className="flex items-center gap-2 cursor-pointer">
              <input
                type="checkbox"
                checked={autoBackupEnabled}
                onChange={(e) => setAutoBackupEnabled(e.target.checked)}
              />
              <span>Enable automatic backup</span>
            </label>
            <label className="flex items-center gap-2">
              <span className="text-slate-400">Every</span>
              <select
                value={autoBackupMinutes}
                onChange={(e) => setAutoBackupMinutes(Number(e.target.value))}
                className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-2 py-1 text-xs"
              >
                <option value={15}>15 minutes</option>
                <option value={60}>1 hour</option>
                <option value={360}>6 hours</option>
                <option value={1440}>24 hours</option>
              </select>
            </label>
            {lastBackupAt && (
              <span className="font-mono text-[11px] text-slate-400">
                Last backup: {lastBackupAt}
              </span>
            )}
          </div>

          {backupStatus && (
            <p className="text-xs text-emerald-300" role="status">
              {backupStatus}
            </p>
          )}
          <p className="text-[11px] text-slate-500">
            Note: Automatic backup runs while this tab remains open. If your browser does not support direct folder selection (e.g., Firefox/Safari), backups fall back to standard file download. Re-select your folder after refreshing the page.
          </p>
        </section>
      )}

      {/* Members & Audit Logs */}
      <div className="grid gap-6 lg:grid-cols-2">
        {members.length > 0 && (
          <section className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-100">Workspace Members (RBAC)</h2>
            <div className="space-y-2 text-xs">
              {members.map((m) => (
                <div key={m.id} className="flex items-center justify-between rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-3 py-2">
                  <div>
                    <div className="font-medium text-slate-200">{m.name}</div>
                    <div className="text-slate-500 font-mono text-[11px]">{m.email}</div>
                  </div>
                  <span className="rounded bg-emerald-500/10 px-2 py-0.5 font-mono text-[10px] uppercase text-emerald-400">
                    {m.role}
                  </span>
                </div>
              ))}
            </div>
          </section>
        )}

        {audits.length > 0 && (
          <section className="rounded-lg border border-[var(--lg-border)] bg-[var(--lg-surface)] p-5 space-y-3">
            <h2 className="text-sm font-semibold text-slate-100">Recent Audit Logs</h2>
            <div className="space-y-2 text-xs max-h-64 overflow-y-auto">
              {audits.map((a) => (
                <div key={a.id} className="rounded border border-[var(--lg-border-strong)] bg-[var(--lg-input)] px-3 py-2">
                  <div className="flex justify-between font-mono text-[11px]">
                    <span className="text-emerald-400">{a.action}</span>
                    <span className="text-slate-500">{new Date(a.created_at).toLocaleString()}</span>
                  </div>
                  <div className="mt-0.5 text-slate-400">Actor: {a.actor_email}</div>
                </div>
              ))}
            </div>
          </section>
        )}
      </div>
    </div>
  );
}
