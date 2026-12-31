import crypto from "crypto";
import { NextRequest, NextResponse } from "next/server";
import { normalizeBackendUrl } from "@/lib/readiness";
import { buildForwardedHeaders, readBoundedBody } from "@/lib/proxySecurity";
import { ALL_PERMISSIONS, loadStore, saveStore } from "@/lib/serverlessGuard";
import {
  ensureWorkspacePolicies,
  errJson,
  handleAnalyticsAndThreats,
  handleBenchmarks,
  handleEngineStatus,
  handleInspection,
  handlePublicAuth,
  resolveAuth,
} from "@/lib/serverlessHandlers";

const BACKEND_URL = normalizeBackendUrl(process.env.BACKEND_INTERNAL_URL);

function isSafeProxySegments(segments: string[]): boolean {
  if (!segments.length) return false;
  for (const seg of segments) {
    if (!seg || seg === "." || seg === "..") return false;
    if (/[\x00-\x1f\x7f\\]/.test(seg)) return false;
    let decoded = seg;
    try {
      decoded = decodeURIComponent(seg);
    } catch {
      return false;
    }
    if (decoded === "." || decoded === ".." || decoded.includes("/") || decoded.includes("\\") || /[\x00-\x1f\x7f]/.test(decoded)) {
      return false;
    }
  }
  return true;
}

async function proxyToBackend(req: NextRequest, segments: string[]): Promise<NextResponse> {
  if (!isSafeProxySegments(segments)) {
    return errJson(400, "invalid_path", "Invalid API request path.");
  }
  const bounded = await readBoundedBody(req.method, req.headers, req.body);
  if (!bounded.ok) {
    return errJson(bounded.status, bounded.code, bounded.message);
  }
  const encodedPath = segments.map((s) => encodeURIComponent(s)).join("/");
  const url = `${BACKEND_URL!}/v1/${encodedPath}${req.nextUrl.search}`;
  const headers = buildForwardedHeaders(req.headers);
  const body = bounded.body ? Buffer.from(bounded.body) : undefined;
  const res = await fetch(url, { method: req.method, headers, body, redirect: "manual" });
  return new NextResponse(res.body, { status: res.status, headers: new Headers(res.headers) });
}

async function handle(req: NextRequest, context: { params: Promise<{ path: string[] }> }): Promise<NextResponse> {
  const { path: segments } = await context.params;
  if (BACKEND_URL) return proxyToBackend(req, segments);

  // Fail closed unconditionally in production when BACKEND_INTERNAL_URL is missing
  if (process.env.NODE_ENV === "production") {
    return errJson(
      503,
      "backend_not_configured",
      "Production mode requires BACKEND_INTERNAL_URL pointing to the durable FastAPI backend."
    );
  }

  const route = segments.join("/");
  const method = req.method.toUpperCase();
  const rid = crypto.randomUUID();

  if (route === "engine/status" && method === "GET") {
    return handleEngineStatus(rid);
  }

  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  let body: Record<string, any> = {};
  if (!["GET", "HEAD", "DELETE"].includes(method)) {
    const bounded = await readBoundedBody(method, req.headers, req.body);
    if (!bounded.ok) {
      return errJson(bounded.status, bounded.code, bounded.message);
    }
    if (bounded.body) {
      try {
        body = JSON.parse(Buffer.from(bounded.body).toString("utf-8")) as Record<string, unknown>;
      } catch {
        body = {};
      }
    }
  }

  const publicRes = handlePublicAuth(req, route, method, body, rid);
  if (publicRes) return publicRes;

  const auth = resolveAuth(req);
  if (!auth) return errJson(401, "authentication_required", "Please sign in to access this resource.");

  if (["POST", "PUT", "PATCH", "DELETE"].includes(method)) {
    const hasCookieSession = Boolean(req.cookies.get("lg_session")?.value);
    const hasApiKey = Boolean(req.headers.get("x-api-key"));
    if (hasCookieSession && !hasApiKey) {
      const csrfCookie = req.cookies.get("lg_csrf_token")?.value || "";
      const csrfHeader = req.headers.get("x-csrf-token") || "";
      const cookieBuf = Buffer.from(csrfCookie, "utf-8");
      const headerBuf = Buffer.from(csrfHeader, "utf-8");
      const sameLen = cookieBuf.length > 0 && cookieBuf.length === headerBuf.length;
      if (!sameLen || !crypto.timingSafeEqual(cookieBuf, headerBuf)) {
        return errJson(403, "csrf_validation_failed", "Missing or invalid CSRF token.");
      }
    }
  }

  if (route === "auth/me" && method === "GET") {
    return NextResponse.json({
      user: { id: auth.id, email: auth.email, name: auth.name, role: auth.role, permissions: ALL_PERMISSIONS },
      workspace: { id: auth.workspaceId, name: auth.workspaceName, slug: auth.workspaceSlug },
      request_id: rid,
    });
  }

  const wsPolicies = ensureWorkspacePolicies(auth.workspaceId);

  if ((route === "playground/analyze" || route === "inspect/input" || route === "inspect/output" || route === "chat/completions") && method === "POST") {
    return handleInspection(route, body, auth, wsPolicies, rid);
  }

  if (method === "GET") {
    const analyticsRes = handleAnalyticsAndThreats(route, auth, rid);
    if (analyticsRes) return analyticsRes;
  }

  const benchRes = handleBenchmarks(req, route, segments, method, auth, wsPolicies, rid);
  if (benchRes) return benchRes;

  const store = loadStore();
  const wsEvents = store.events.filter((e) => e.workspace_id === auth.workspaceId);
  const wsReviews = store.reviews.filter((r) => r.workspace_id === auth.workspaceId);

  // Events & Reviews
  if (route === "events" && method === "GET") {
    const dec = req.nextUrl.searchParams.get("decision");
    const sev = req.nextUrl.searchParams.get("severity");
    const dir = req.nextUrl.searchParams.get("direction");
    const search = (req.nextUrl.searchParams.get("search") || "").toLowerCase();
    let items = wsEvents;
    if (dec) items = items.filter((e) => e.decision === dec.toUpperCase());
    if (sev) items = items.filter((e) => e.severity === sev.toLowerCase());
    if (dir) items = items.filter((e) => e.direction === dir.toLowerCase());
    if (search) {
      items = items.filter(
        (e) =>
          e.request_id.toLowerCase().includes(search) ||
          e.primary_category.toLowerCase().includes(search) ||
          e.redacted_excerpt.toLowerCase().includes(search)
      );
    }
    return NextResponse.json({ items: items.slice(0, 50), next_cursor: null, has_more: false, request_id: rid });
  }
  if (segments[0] === "events" && segments.length === 2 && method === "GET") {
    const ev = wsEvents.find((e) => e.id === segments[1]);
    return ev ? NextResponse.json({ ...ev, related_benchmark_cases: [], request_id: rid }) : errJson(404, "event_not_found", "Security event not found.");
  }
  if (route === "reviews" && method === "GET") {
    return NextResponse.json({ items: wsReviews, request_id: rid });
  }
  if (segments[0] === "reviews" && segments[2] === "resolve" && method === "POST") {
    const rev = wsReviews.find((r) => r.id === segments[1]);
    if (!rev) return errJson(404, "review_not_found", "Review item not found.");
    rev.status = body.status;
    rev.resolution_notes = body.notes || "";
    rev.resolved_at = new Date().toISOString();
    saveStore(store);
    return NextResponse.json({ id: rev.id, status: rev.status, resolved_at: rev.resolved_at, request_id: rid });
  }

  // Policies
  if (route === "policies" && method === "GET") {
    return NextResponse.json({
      items: wsPolicies.map((p) => ({ ...p, active_version: p.versions.find((v) => v.id === p.active_version_id) || p.versions[0] })),
      request_id: rid,
    });
  }
  if (segments[0] === "policies" && segments[2] === "versions" && method === "GET") {
    const pol = wsPolicies.find((p) => p.id === segments[1]);
    return pol ? NextResponse.json({ policy_id: pol.id, active_version_id: pol.active_version_id, items: pol.versions, request_id: rid }) : errJson(404, "policy_not_found", "Policy not found.");
  }
  if (segments[0] === "policies" && segments[2] === "versions" && method === "POST") {
    const pol = wsPolicies.find((p) => p.id === segments[1]);
    if (!pol) return errJson(404, "policy_not_found", "Policy not found.");
    const nextNum = (pol.versions[0]?.version_number || 0) + 1;
    const vid = crypto.randomUUID();
    const ver = {
      id: vid,
      policy_id: pol.id,
      version_number: nextNum,
      enforcement_mode: body.enforcement_mode || "enforce",
      fail_mode: body.fail_mode || "closed",
      block_threshold: body.block_threshold ?? 75,
      review_threshold: body.review_threshold ?? 50,
      sanitize_threshold: body.sanitize_threshold ?? 25,
      change_summary: body.change_summary || "Updated policy",
      created_at: new Date().toISOString(),
      rules: (body.rules || []).map((r: Record<string, unknown>) => ({ id: crypto.randomUUID(), ...r })),
    };
    pol.versions.unshift(ver);
    pol.active_version_id = vid;
    saveStore(store);
    return NextResponse.json({ version: ver, request_id: rid }, { status: 201 });
  }
  if (segments[0] === "policies" && segments[2] === "rollback" && method === "POST") {
    const pol = wsPolicies.find((p) => p.id === segments[1]);
    const target = pol?.versions.find((v) => v.id === body.target_version_id);
    if (!pol || !target) return errJson(404, "policy_version_not_found", "Target version not found.");
    pol.active_version_id = target.id;
    saveStore(store);
    return NextResponse.json({ policy: { ...pol, active_version: target }, request_id: rid });
  }

  // Workspace, Keys, Providers, Members, Audit
  if (route === "workspace" && method === "GET") {
    return NextResponse.json({ workspace: { id: auth.workspaceId, name: auth.workspaceName, slug: auth.workspaceSlug, fail_mode: "closed", raw_capture_enabled: false, retention_days: 30, notification_email: null, alert_on_block: true }, request_id: rid });
  }
  if (route === "workspace" && method === "PATCH") {
    return NextResponse.json({ workspace: { id: auth.workspaceId, name: body.name || auth.workspaceName, slug: auth.workspaceSlug, fail_mode: body.fail_mode || "closed", raw_capture_enabled: Boolean(body.raw_capture_enabled), retention_days: body.retention_days || 30 }, request_id: rid });
  }
  if (route === "workspace/retention/run" && method === "POST") {
    return NextResponse.json({ deleted_events: 0, deleted_expired_tokens: 0, retention_days: 30, request_id: rid });
  }
  if (route === "api-keys" && method === "GET") {
    return NextResponse.json({ items: store.apiKeys.filter((k) => k.workspace_id === auth.workspaceId), request_id: rid });
  }
  if (route === "api-keys" && method === "POST") {
    if (body.scopes !== undefined && (!Array.isArray(body.scopes) || !body.scopes.every((s: unknown) => typeof s === "string"))) {
      return errJson(422, "invalid_scope", "API key scopes must be an array of strings.");
    }
    const rawScopes: string[] = Array.isArray(body.scopes)
      ? body.scopes.map((s: string) => s.trim()).filter(Boolean)
      : ["inspect:run"];
    const invalid = rawScopes.filter((s) => !ALL_PERMISSIONS.includes(s));
    if (rawScopes.length === 0 || invalid.length > 0) {
      return errJson(422, "invalid_scope", `Unsupported API key scopes: ${invalid.join(", ") || "empty"}`);
    }
    const raw = `lg_live_${crypto.randomBytes(24).toString("base64url")}`;
    const k = { id: crypto.randomUUID(), workspace_id: auth.workspaceId, name: String(body.name || "api-key"), key_prefix: raw.slice(0, 14), key_hash: crypto.createHash("sha256").update(raw).digest("hex"), scopes: Array.from(new Set(rawScopes)), last_used_at: null, revoked_at: null, created_at: new Date().toISOString() };
    store.apiKeys.unshift(k);
    saveStore(store);
    return NextResponse.json({ api_key: { ...k, secret: raw }, request_id: rid }, { status: 201 });
  }
  if (segments[0] === "api-keys" && segments.length === 2 && method === "DELETE") {
    const k = store.apiKeys.find((x) => x.id === segments[1] && x.workspace_id === auth.workspaceId);
    if (!k) return errJson(404, "api_key_not_found", "API key not found.");
    k.revoked_at = new Date().toISOString();
    saveStore(store);
    return NextResponse.json({ id: k.id, revoked_at: k.revoked_at, request_id: rid });
  }
  if (route === "providers" && method === "GET") {
    return NextResponse.json({ items: store.providers.filter((p) => p.workspace_id === auth.workspaceId), request_id: rid });
  }
  if (route === "providers" && method === "POST") {
    const raw = String(body.api_key || "");
    const p = { id: crypto.randomUUID(), workspace_id: auth.workspaceId, name: String(body.name || "Provider"), provider_type: body.provider_type || "openai", base_url: body.base_url || null, default_model: body.default_model || "gpt-4o-mini", key_hint: raw.length >= 4 ? `...${raw.slice(-4)}` : "****", is_default: Boolean(body.is_default), is_enabled: true, created_at: new Date().toISOString() };
    store.providers.unshift(p);
    saveStore(store);
    return NextResponse.json({ provider: p, request_id: rid }, { status: 201 });
  }
  if (segments[0] === "providers" && segments.length === 2 && method === "DELETE") {
    store.providers = store.providers.filter((p) => !(p.id === segments[1] && p.workspace_id === auth.workspaceId));
    saveStore(store);
    return NextResponse.json({ deleted: true, request_id: rid });
  }
  if (route === "members" && method === "GET") {
    return NextResponse.json({ items: store.users.filter((u) => u.workspaceId === auth.workspaceId).map((u) => ({ id: u.id, email: u.email, name: u.name, role: u.role })), request_id: rid });
  }
  if (route === "audit-logs" && method === "GET") {
    return NextResponse.json({ items: store.auditLogs.filter((a) => a.workspace_id === auth.workspaceId).slice(0, 30), request_id: rid });
  }

  return errJson(404, "not_found", `Endpoint /v1/${route} not found.`);
}

export const GET = handle;
export const POST = handle;
export const PATCH = handle;
export const PUT = handle;
export const DELETE = handle;
