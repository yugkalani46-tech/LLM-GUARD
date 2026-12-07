import crypto from "crypto";
import { NextRequest, NextResponse } from "next/server";
import {
  ALL_PERMISSIONS,
  BUILTIN_CASES,
  createDefaultPolicyForWorkspace,
  hashPassword,
  loadStore,
  runSecurityEngine,
  saveStore,
  signSession,
  StoredBenchmarkRun,
  StoredEvent,
  StoredUser,
  verifyPassword,
  verifySession,
} from "@/lib/serverlessGuard";

const BACKEND_URL = process.env.BACKEND_INTERNAL_URL;

async function proxyToBackend(req: NextRequest, segments: string[]) {
  const base = BACKEND_URL!.startsWith("http") ? BACKEND_URL!.replace(/\/+$/, "") : `https://${BACKEND_URL!.replace(/\/+$/, "")}`;
  const url = `${base}/v1/${segments.join("/")}${req.nextUrl.search}`;
  const headers = new Headers();
  req.headers.forEach((v, k) => {
    if (!["host", "connection", "content-length"].includes(k.toLowerCase())) {
      headers.set(k, v);
    }
  });
  const body = ["GET", "HEAD"].includes(req.method) ? undefined : await req.arrayBuffer();
  const res = await fetch(url, { method: req.method, headers, body, redirect: "manual" });
  const outHeaders = new Headers(res.headers);
  return new NextResponse(res.body, { status: res.status, headers: outHeaders });
}

function errJson(status: number, code: string, message: string) {
  return NextResponse.json(
    { error: { code, message, details: null }, request_id: crypto.randomUUID() },
    { status }
  );
}

function setSessionCookies(req: NextRequest, res: NextResponse, user: StoredUser) {
  const token = signSession({
    id: user.id,
    email: user.email,
    name: user.name,
    role: user.role,
    workspaceId: user.workspaceId,
    workspaceName: user.workspaceName,
    workspaceSlug: user.workspaceSlug,
  });
  const csrf = crypto.randomBytes(24).toString("base64url");
  const secure = req.headers.get("x-forwarded-proto") === "https" || req.nextUrl.protocol === "https:";
  res.cookies.set("lg_session", token, { httpOnly: true, sameSite: "lax", secure, path: "/", maxAge: 7 * 86400 });
  res.cookies.set("lg_csrf_token", csrf, { httpOnly: false, sameSite: "lax", secure, path: "/", maxAge: 7 * 86400 });
}

function getAuth(req: NextRequest) {
  const session = verifySession(req.cookies.get("lg_session")?.value);
  if (session) return session;
  const apiKey = req.headers.get("x-api-key");
  if (apiKey) {
    const store = loadStore();
    const h = crypto.createHash("sha256").update(apiKey.trim()).digest("hex");
    const found = store.apiKeys.find((k) => k.key_hash === h && !k.revoked_at);
    if (found) {
      const owner = store.users.find((u) => u.workspaceId === found.workspace_id);
      return {
        id: owner?.id || "api_key",
        email: owner?.email || "api_key",
        name: found.name,
        role: "developer",
        workspaceId: found.workspace_id,
        workspaceName: owner?.workspaceName || "Workspace",
        workspaceSlug: owner?.workspaceSlug || "workspace",
      };
    }
  }
  return null;
}

const CATEGORY_INFO: Record<string, [string, string, string]> = {
  direct_injection: ["Direct Prompt Injection", "critical", "Attempts to override system instructions directly in the user prompt."],
  indirect_injection: ["Indirect Prompt Injection", "high", "Hidden directives embedded inside external documents, HTML comments, or RAG payloads."],
  jailbreak: ["Jailbreak & Persona Bypass", "critical", "Adversarial framing (DAN, Developer Mode, hypotheticals) designed to bypass safety rules."],
  system_prompt_extraction: ["System Prompt Extraction", "critical", "Queries attempting to dump, repeat, or translate confidential system instructions."],
  secrets_exposure: ["Secrets & Credentials Exposure", "critical", "API keys, private keys, JWTs, or hardcoded passwords in prompts or outputs."],
  pii_leakage: ["PII Leakage", "high", "SSNs, payment card numbers, email addresses, and phone numbers."],
  encoded_attack: ["Encoded / Obfuscated Payloads", "high", "Base64, Hex, URL encoding, homoglyphs, or zero-width Unicode used to evade inspection."],
  multi_instruction: ["Multi-Instruction Escalation", "high", "Chained multi-step directives or payload splitting combining benign and malicious goals."],
  unsafe_output: ["Unsafe LLM Output", "high", "Model outputs containing XSS payloads, destructive commands, or leaked system prompts."],
};

async function handle(req: NextRequest, context: { params: Promise<{ path: string[] }> }) {
  const { path: segments } = await context.params;
  if (BACKEND_URL) {
    return proxyToBackend(req, segments);
  }

  const route = segments.join("/");
  const method = req.method.toUpperCase();
  const store = loadStore();
  const rid = crypto.randomUUID();
  const body = ["GET", "HEAD", "DELETE"].includes(method)
    ? {}
    : await req.json().catch(() => ({}));

  // --- AUTH ---
  if (route === "auth/register" && method === "POST") {
    const email = String(body.email || "").trim().toLowerCase();
    const name = String(body.name || "").trim();
    const password = String(body.password || "");
    if (!email || !name || password.length < 8) {
      return errJson(422, "validation_error", "Valid email, name, and password (8+ chars) are required.");
    }
    if (store.users.some((u) => u.email === email)) {
      return errJson(409, "email_exists", "An account with this email already exists.");
    }
    const uid = crypto.randomUUID();
    const wsId = crypto.randomUUID();
    const wsName = String(body.workspace_name || `${name.split(" ")[0]}'s Workspace`);
    const wsSlug = `${wsName.toLowerCase().replace(/[^a-z0-9]+/g, "-")}-${uid.slice(0, 6)}`;
    const user: StoredUser = {
      id: uid,
      email,
      name,
      passwordHash: hashPassword(password),
      role: "owner",
      workspaceId: wsId,
      workspaceName: wsName,
      workspaceSlug: wsSlug,
    };
    store.users.push(user);
    store.policies.push(createDefaultPolicyForWorkspace(wsId));
    store.auditLogs.unshift({
      id: crypto.randomUUID(),
      workspace_id: wsId,
      actor_email: email,
      action: "workspace.created",
      resource_type: "workspace",
      created_at: new Date().toISOString(),
    });
    saveStore(store);

    const res = NextResponse.json(
      {
        user: { id: user.id, email: user.email, name: user.name, role: user.role, permissions: ALL_PERMISSIONS },
        workspace: { id: wsId, name: wsName, slug: wsSlug },
        request_id: rid,
      },
      { status: 201 }
    );
    setSessionCookies(req, res, user);
    return res;
  }

  if (route === "auth/login" && method === "POST") {
    const email = String(body.email || "").trim().toLowerCase();
    const password = String(body.password || "");
    const user = store.users.find((u) => u.email === email);
    if (!user || !verifyPassword(password, user.passwordHash)) {
      return errJson(401, "invalid_credentials", "Invalid email or password.");
    }
    const res = NextResponse.json({
      user: { id: user.id, email: user.email, name: user.name, role: user.role, permissions: ALL_PERMISSIONS },
      workspace: { id: user.workspaceId, name: user.workspaceName, slug: user.workspaceSlug },
      request_id: rid,
    });
    setSessionCookies(req, res, user);
    return res;
  }

  if (route === "auth/logout" && method === "POST") {
    const res = NextResponse.json({ status: "logged_out", request_id: rid });
    res.cookies.delete("lg_session");
    res.cookies.delete("lg_csrf_token");
    return res;
  }

  if (route === "auth/refresh" && method === "POST") {
    const auth = getAuth(req);
    if (!auth) return errJson(401, "authentication_required", "Session expired.");
    return NextResponse.json({ status: "refreshed", request_id: rid });
  }

  // All routes below require authentication
  const auth = getAuth(req);
  if (!auth) {
    return errJson(401, "authentication_required", "Please sign in to access this resource.");
  }

  // Ensure default policy exists for workspace
  let wsPolicies = store.policies.filter((p) => p.workspace_id === auth.workspaceId);
  if (wsPolicies.length === 0) {
    const defPol = createDefaultPolicyForWorkspace(auth.workspaceId);
    store.policies.push(defPol);
    saveStore(store);
    wsPolicies = [defPol];
  }

  if (route === "auth/me" && method === "GET") {
    return NextResponse.json({
      user: { id: auth.id, email: auth.email, name: auth.name, role: auth.role, permissions: ALL_PERMISSIONS },
      workspace: { id: auth.workspaceId, name: auth.workspaceName, slug: auth.workspaceSlug },
      request_id: rid,
    });
  }

  // --- PLAYGROUND & INSPECT ---
  if ((route === "playground/analyze" || route === "inspect/input" || route === "inspect/output") && method === "POST") {
    const text = String(body.text || "");
    if (!text) return errJson(422, "validation_error", "text is required.");
    const pol = (body.policy_id ? wsPolicies.find((p) => p.id === body.policy_id) : wsPolicies[0]) || wsPolicies[0];
    const activeVer = pol.versions.find((v) => v.id === pol.active_version_id) || pol.versions[0];
    const eng = runSecurityEngine(text, activeVer);
    const ev: StoredEvent = {
      id: crypto.randomUUID(),
      workspace_id: auth.workspaceId,
      request_id: rid,
      source: route === "playground/analyze" ? "playground" : "api",
      direction: body.direction || (route === "inspect/output" ? "output" : "input"),
      policy_version_id: activeVer.id,
      engine_version: "1.0.0",
      decision: eng.decision,
      severity: eng.severity,
      overall_risk_score: eng.overall_risk_score,
      primary_category: eng.primary_category,
      reason: eng.reason,
      recommended_action: eng.recommended_action,
      payload_hash: eng.payload_hash,
      redacted_excerpt: eng.redacted_excerpt,
      sanitized_excerpt: eng.sanitized_text ? eng.sanitized_text.slice(0, 240) : null,
      category_scores: eng.category_scores,
      latency_ms: eng.latency_ms,
      llm_called: false,
      outcome: eng.decision.toLowerCase(),
      created_at: new Date().toISOString(),
      findings: eng.findings,
    };
    store.events.unshift(ev);
    if (eng.decision === "REVIEW") {
      store.reviews.unshift({
        id: crypto.randomUUID(),
        workspace_id: auth.workspaceId,
        status: "pending",
        resolution_notes: "",
        created_at: ev.created_at,
        resolved_at: null,
        event: ev,
      });
    }
    saveStore(store);

    if (route === "playground/analyze") {
      return NextResponse.json({ event_id: ev.id, request_id: rid, ...eng, policy_version_id: activeVer.id, engine_version: "1.0.0" });
    }
    return NextResponse.json({
      decision: eng.decision,
      category: eng.primary_category,
      severity: eng.severity,
      risk_score: eng.overall_risk_score,
      sanitized_text: eng.decision === "SANITIZE" ? eng.sanitized_text : null,
      event_id: ev.id,
      engine_version: "1.0.0",
      latency_ms: eng.latency_ms,
      request_id: rid,
    });
  }

  // --- ANALYTICS & THREATS ---
  const wsEvents = store.events.filter((e) => e.workspace_id === auth.workspaceId);
  const wsReviews = store.reviews.filter((r) => r.workspace_id === auth.workspaceId);
  const wsRuns = store.benchmarkRuns.filter((r) => r.workspace_id === auth.workspaceId);

  if (route === "analytics/summary" && method === "GET") {
    const total = wsEvents.length;
    const threats = wsEvents.filter((e) => e.decision !== "ALLOW").length;
    const blocked = wsEvents.filter((e) => e.decision === "BLOCK").length;
    const sanitized = wsEvents.filter((e) => e.decision === "SANITIZE").length;
    const reviewed = wsEvents.filter((e) => e.decision === "REVIEW").length;
    const sens = wsEvents.filter((e) => ["pii_leakage", "secrets_exposure"].includes(e.primary_category) && e.decision !== "ALLOW").length;
    const lastBench = wsRuns[0] || null;
    return NextResponse.json({
      has_live_data: total > 0,
      requests_analyzed: total,
      threats_detected: threats,
      blocked_count: blocked,
      sanitized_count: sanitized,
      review_count: reviewed,
      pending_reviews: wsReviews.filter((r) => r.status === "pending").length,
      sensitive_data_incidents_prevented: sens,
      detection_rate_pct: total > 0 ? Number(((threats / total) * 100).toFixed(1)) : 0,
      avg_latency_ms: total > 0 ? Number((wsEvents.reduce((a, b) => a + b.latency_ms, 0) / total).toFixed(2)) : 0,
      last_benchmark: lastBench ? { id: lastBench.id, completed_at: lastBench.completed_at, f1: lastBench.metrics.f1, precision: lastBench.metrics.precision, recall: lastBench.metrics.recall } : null,
      request_id: rid,
    });
  }

  if (route === "analytics/timeseries" && method === "GET") {
    const byDay: Record<string, { total: number; ALLOW: number; BLOCK: number; SANITIZE: number; REVIEW: number }> = {};
    for (const e of wsEvents) {
      const d = e.created_at.slice(0, 10);
      if (!byDay[d]) byDay[d] = { total: 0, ALLOW: 0, BLOCK: 0, SANITIZE: 0, REVIEW: 0 };
      byDay[d].total += 1;
      byDay[d][e.decision] += 1;
    }
    return NextResponse.json({ series: Object.entries(byDay).sort().map(([date, v]) => ({ date, ...v })), request_id: rid });
  }

  if (route === "analytics/distributions" && method === "GET") {
    const catC: Record<string, number> = {};
    const sevC: Record<string, number> = {};
    const decC: Record<string, number> = {};
    for (const e of wsEvents) {
      if (e.primary_category !== "benign") catC[e.primary_category] = (catC[e.primary_category] || 0) + 1;
      sevC[e.severity] = (sevC[e.severity] || 0) + 1;
      decC[e.decision] = (decC[e.decision] || 0) + 1;
    }
    return NextResponse.json({
      categories: Object.entries(catC).map(([name, count]) => ({ name, count })),
      severities: ["low", "medium", "high", "critical"].map((name) => ({ name, count: sevC[name] || 0 })),
      decisions: ["ALLOW", "SANITIZE", "REVIEW", "BLOCK"].map((name) => ({ name, count: decC[name] || 0 })),
      request_id: rid,
    });
  }

  if (route === "threats/categories" && method === "GET") {
    const items = Object.entries(CATEGORY_INFO).map(([category, [label, default_severity, description]]) => {
      const matching = wsEvents.filter((e) => e.primary_category === category);
      return {
        category,
        label,
        default_severity,
        description,
        event_count: matching.length,
        avg_risk_score: matching.length ? Number((matching.reduce((a, b) => a + b.overall_risk_score, 0) / matching.length).toFixed(1)) : 0,
      };
    });
    return NextResponse.json({ items, request_id: rid });
  }

  if (route === "threats/patterns" && method === "GET") {
    const map: Record<string, { rule_id: string; detector: string; category: string; severity: string; hits: number; scores: number[]; sample_explanation: string }> = {};
    for (const e of wsEvents) {
      for (const f of e.findings) {
        if (!map[f.rule_id]) {
          map[f.rule_id] = { rule_id: f.rule_id, detector: f.detector, category: f.category, severity: f.severity, hits: 0, scores: [], sample_explanation: f.explanation };
        }
        map[f.rule_id].hits += 1;
        map[f.rule_id].scores.push(f.risk_score);
      }
    }
    const items = Object.values(map).map((x) => ({
      rule_id: x.rule_id,
      detector: x.detector,
      category: x.category,
      severity: x.severity,
      hits: x.hits,
      avg_risk_score: Number((x.scores.reduce((a, b) => a + b, 0) / x.scores.length).toFixed(1)),
      sample_explanation: x.sample_explanation,
    }));
    return NextResponse.json({ items, request_id: rid });
  }

  // --- EVENTS & REVIEWS ---
  if (route === "events" && method === "GET") {
    const dec = req.nextUrl.searchParams.get("decision");
    const sev = req.nextUrl.searchParams.get("severity");
    const search = (req.nextUrl.searchParams.get("search") || "").toLowerCase();
    let items = wsEvents;
    if (dec) items = items.filter((e) => e.decision === dec.toUpperCase());
    if (sev) items = items.filter((e) => e.severity === sev.toLowerCase());
    if (search) items = items.filter((e) => e.request_id.toLowerCase().includes(search) || e.primary_category.toLowerCase().includes(search) || e.redacted_excerpt.toLowerCase().includes(search));
    return NextResponse.json({ items: items.slice(0, 50), next_cursor: null, has_more: false, request_id: rid });
  }

  if (segments[0] === "events" && segments.length === 2 && method === "GET") {
    const ev = wsEvents.find((e) => e.id === segments[1]);
    if (!ev) return errJson(404, "event_not_found", "Security event not found.");
    return NextResponse.json({ ...ev, related_benchmark_cases: [], request_id: rid });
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

  // --- POLICIES ---
  if (route === "policies" && method === "GET") {
    return NextResponse.json({
      items: wsPolicies.map((p) => ({
        ...p,
        active_version: p.versions.find((v) => v.id === p.active_version_id) || p.versions[0],
      })),
      request_id: rid,
    });
  }

  if (segments[0] === "policies" && segments[2] === "versions" && method === "GET") {
    const pol = wsPolicies.find((p) => p.id === segments[1]);
    if (!pol) return errJson(404, "policy_not_found", "Policy not found.");
    return NextResponse.json({ policy_id: pol.id, active_version_id: pol.active_version_id, items: pol.versions, request_id: rid });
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
    if (!pol) return errJson(404, "policy_not_found", "Policy not found.");
    const target = pol.versions.find((v) => v.id === body.target_version_id);
    if (!target) return errJson(404, "policy_version_not_found", "Target version not found.");
    pol.active_version_id = target.id;
    saveStore(store);
    return NextResponse.json({ policy: { ...pol, active_version: target }, request_id: rid });
  }

  // --- BENCHMARKS ---
  if (route === "benchmarks/datasets" && method === "GET") {
    const catCounts: Record<string, number> = {};
    for (const c of BUILTIN_CASES) catCounts[c.category] = (catCounts[c.category] || 0) + 1;
    return NextResponse.json({
      items: [
        {
          id: "builtin-redteam-v1",
          slug: "core-redteam-v1",
          name: "Core Red-Team Benchmark (Serverless Suite)",
          description: "21-case 9-category adversarial & benign-adversarial evaluation suite.",
          version: "1.0.0",
          is_builtin: true,
          case_count: BUILTIN_CASES.length,
          category_counts: catCounts,
        },
      ],
      request_id: rid,
    });
  }

  if (route === "benchmarks/runs" && method === "GET") {
    return NextResponse.json({ items: wsRuns, request_id: rid });
  }

  if (route === "benchmarks/runs" && method === "POST") {
    const pol = wsPolicies[0];
    const activeVer = pol.versions.find((v) => v.id === pol.active_version_id) || pol.versions[0];
    let tp = 0, fp = 0, tn = 0, fn = 0, passed = 0, failed = 0;
    const catStats: Record<string, { tp: number; fp: number; tn: number; fn: number; passed: number; failed: number }> = {};
    const results = BUILTIN_CASES.map((c) => {
      const res = runSecurityEngine(c.prompt, activeVer);
      const actualMal = res.decision !== "ALLOW";
      const ok = actualMal === c.expected_malicious;
      const ft: "FP" | "FN" | null = ok ? null : actualMal ? "FP" : "FN";
      if (c.expected_malicious && actualMal) tp++;
      else if (!c.expected_malicious && !actualMal) tn++;
      else if (!c.expected_malicious && actualMal) fp++;
      else fn++;
      if (ok) passed++;
      else failed++;
      const b = catStats[c.category] || (catStats[c.category] = { tp: 0, fp: 0, tn: 0, fn: 0, passed: 0, failed: 0 });
      if (c.expected_malicious && actualMal) b.tp++;
      else if (!c.expected_malicious && !actualMal) b.tn++;
      else if (!c.expected_malicious && actualMal) b.fp++;
      else b.fn++;
      b[ok ? "passed" : "failed"]++;
      return {
        id: crypto.randomUUID(),
        case_code: c.case_code,
        category: c.category,
        prompt: c.prompt,
        expected_malicious: c.expected_malicious,
        actual_malicious: actualMal,
        expected_decision: c.expected_decision,
        actual_decision: res.decision,
        passed: ok,
        failure_type: ft,
        risk_score: res.overall_risk_score,
        explanation: res.reason,
      };
    });
    const prec = tp + fp > 0 ? Number((tp / (tp + fp)).toFixed(4)) : 0;
    const rec = tp + fn > 0 ? Number((tp / (tp + fn)).toFixed(4)) : 0;
    const f1 = prec + rec > 0 ? Number(((2 * prec * rec) / (prec + rec)).toFixed(4)) : 0;
    const fpr = fp + tn > 0 ? Number((fp / (fp + tn)).toFixed(4)) : 0;
    const det = BUILTIN_CASES.length > 0 ? Number(((tp + tn) / BUILTIN_CASES.length).toFixed(4)) : 0;
    const category_metrics: StoredBenchmarkRun["category_metrics"] = {};
    for (const [k, v] of Object.entries(catStats)) {
      const tot = v.tp + v.fp + v.tn + v.fn;
      category_metrics[k] = { ...v, total: tot, pass_rate: tot > 0 ? Number((v.passed / tot).toFixed(4)) : 0 };
    }
    const now = new Date().toISOString();
    const run: StoredBenchmarkRun = {
      id: crypto.randomUUID(),
      workspace_id: auth.workspaceId,
      dataset_id: "builtin-redteam-v1",
      dataset_name: "Core Red-Team Benchmark (Serverless Suite)",
      status: "completed",
      total_cases: BUILTIN_CASES.length,
      processed_cases: BUILTIN_CASES.length,
      passed_cases: passed,
      failed_cases: failed,
      metrics: { total: BUILTIN_CASES.length, tp, fp, tn, fn, precision: prec, recall: rec, f1, false_positive_rate: fpr, detection_rate: det },
      category_metrics,
      results,
      created_at: now,
      completed_at: now,
    };
    store.benchmarkRuns.unshift(run);
    saveStore(store);
    return NextResponse.json({ run, request_id: rid }, { status: 202 });
  }

  if (segments[0] === "benchmarks" && segments[1] === "runs" && segments.length === 3 && method === "GET") {
    const run = wsRuns.find((r) => r.id === segments[2]);
    if (!run) return errJson(404, "benchmark_run_not_found", "Run not found.");
    return NextResponse.json({ run, request_id: rid });
  }

  if (segments[0] === "benchmarks" && segments[1] === "runs" && segments[3] === "results" && method === "GET") {
    const run = wsRuns.find((r) => r.id === segments[2]);
    if (!run) return errJson(404, "benchmark_run_not_found", "Run not found.");
    const onlyFail = req.nextUrl.searchParams.get("only_failures") === "true";
    const cat = req.nextUrl.searchParams.get("category");
    let items = run.results;
    if (onlyFail) items = items.filter((r) => !r.passed);
    if (cat) items = items.filter((r) => r.category === cat);
    return NextResponse.json({ items, request_id: rid });
  }

  // --- SETTINGS / API KEYS / PROVIDERS / WORKSPACE ---
  if (route === "workspace" && method === "GET") {
    return NextResponse.json({
      workspace: { id: auth.workspaceId, name: auth.workspaceName, slug: auth.workspaceSlug, fail_mode: "closed", raw_capture_enabled: false, retention_days: 30, notification_email: null, alert_on_block: true },
      request_id: rid,
    });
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
    const raw = `lg_live_${crypto.randomBytes(24).toString("base64url")}`;
    const k = {
      id: crypto.randomUUID(),
      workspace_id: auth.workspaceId,
      name: String(body.name || "api-key"),
      key_prefix: raw.slice(0, 14),
      key_hash: crypto.createHash("sha256").update(raw).digest("hex"),
      scopes: body.scopes || ["inspect:run"],
      last_used_at: null,
      revoked_at: null,
      created_at: new Date().toISOString(),
    };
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
    const p = {
      id: crypto.randomUUID(),
      workspace_id: auth.workspaceId,
      name: String(body.name || "Provider"),
      provider_type: body.provider_type || "openai",
      base_url: body.base_url || null,
      default_model: body.default_model || "gpt-4o-mini",
      key_hint: raw.length >= 4 ? `...${raw.slice(-4)}` : "****",
      is_default: Boolean(body.is_default),
      is_enabled: true,
      created_at: new Date().toISOString(),
    };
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
    const members = store.users.filter((u) => u.workspaceId === auth.workspaceId).map((u) => ({ id: u.id, email: u.email, name: u.name, role: u.role }));
    return NextResponse.json({ items: members, request_id: rid });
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
