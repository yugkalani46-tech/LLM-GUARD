import crypto from "crypto";
import { NextRequest, NextResponse } from "next/server";
import { getModelMetadata } from "@/lib/mlClassifier";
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
  StoredPolicy,
  StoredUser,
  verifyPassword,
  verifySession,
} from "@/lib/serverlessGuard";

export type AuthUserSession = NonNullable<ReturnType<typeof verifySession>>;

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

/** Build a uniform error envelope matching the FastAPI backend contract. */
export function errJson(status: number, code: string, message: string): NextResponse {
  return NextResponse.json(
    { error: { code, message, details: null }, request_id: crypto.randomUUID() },
    { status }
  );
}

function setSessionCookies(req: NextRequest, res: NextResponse, user: StoredUser): void {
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

/** Resolve authenticated session from HttpOnly cookie or workspace X-API-Key. */
export function resolveAuth(req: NextRequest): AuthUserSession | null {
  const session = verifySession(req.cookies.get("lg_session")?.value);
  if (session) return session;

  const apiKey = req.headers.get("x-api-key");
  if (!apiKey) return null;

  const store = loadStore();
  const keyHash = crypto.createHash("sha256").update(apiKey.trim()).digest("hex");
  const found = store.apiKeys.find((k) => k.key_hash === keyHash && !k.revoked_at);
  if (!found) return null;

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

/** Ensure every workspace has at least one active default policy. */
export function ensureWorkspacePolicies(workspaceId: string): StoredPolicy[] {
  const store = loadStore();
  const existing = store.policies.filter((p) => p.workspace_id === workspaceId);
  if (existing.length > 0) return existing;

  const defPol = createDefaultPolicyForWorkspace(workspaceId);
  store.policies.push(defPol);
  saveStore(store);
  return [defPol];
}

/** Handle unauthenticated auth endpoints (register, login, logout, refresh). */
export function handlePublicAuth(
  req: NextRequest,
  route: string,
  method: string,
  body: Record<string, unknown>,
  rid: string
): NextResponse | null {
  const store = loadStore();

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
    const auth = resolveAuth(req);
    if (!auth) return errJson(401, "authentication_required", "Session expired.");
    return NextResponse.json({ status: "refreshed", request_id: rid });
  }

  return null;
}

/** Handle /v1/playground/analyze, /v1/inspect/input, /v1/inspect/output, /v1/chat/completions, and /v1/engine/status. */
export function handleEngineStatus(rid: string): NextResponse {
  return NextResponse.json({
    engine_version: "2.0.0",
    status: "operational",
    layers: [
      "unicode_nfkc_and_obfuscation_normalizer",
      "multi_encoding_decoder_base64_hex_url_rot13_leet_homoglyph_spaced",
      "deterministic_policy_and_regex_detectors",
      "pii_luhn_and_secret_entropy_redactor",
      "semantic_intent_classifier",
      "dual_head_ml_threat_classifier",
      "output_leakage_and_safety_guard",
    ],
    ml_model: getModelMetadata(),
    request_id: rid,
  });
}

export function handleInspection(
  route: string,
  body: Record<string, unknown>,
  auth: AuthUserSession,
  wsPolicies: StoredPolicy[],
  rid: string
): NextResponse {
  if (route === "chat/completions") {
    const msgs = Array.isArray(body.messages) ? (body.messages as { role?: string; content?: unknown }[]) : [];
    const extractContentText = (content: unknown): string | null => {
      if (typeof content === "string") return content;
      if (Array.isArray(content)) {
        const parts: string[] = [];
        for (const p of content) {
          if (p && typeof p === "object" && (p as { type?: string }).type === "text" && typeof (p as { text?: unknown }).text === "string") {
            parts.push(String((p as { text: string }).text));
          } else {
            return null;
          }
        }
        return parts.join("\n");
      }
      return "";
    };
    const userParts: string[] = [];
    for (const m of msgs.filter((x) => x.role === "user")) {
      const extracted = extractContentText(m.content);
      if (extracted === null) {
        return errJson(422, "unsupported_content_type", "Only string and text content parts are supported.");
      }
      if (extracted) userParts.push(extracted);
    }
    const fallbackPrompt = extractContentText(body.prompt);
    const userText = userParts.join("\n\n") || fallbackPrompt || "";
    if (!userText.trim()) return errJson(422, "validation_error", "messages with user content is required.");
    if (userText.length > 65536) {
      return errJson(413, "payload_too_large", "Combined conversation content exceeds the 65,536-character inspection limit.");
    }

    const store = loadStore();
    const pol = (body.policy_id ? wsPolicies.find((p) => p.id === body.policy_id) : wsPolicies[0]) || wsPolicies[0];
    const activeVer = pol.versions.find((v) => v.id === pol.active_version_id) || pol.versions[0];
    const eng = runSecurityEngine(userText, activeVer);

    const ev: StoredEvent = {
      id: crypto.randomUUID(),
      workspace_id: auth.workspaceId,
      request_id: rid,
      source: "chat_completions",
      direction: "input",
      policy_version_id: activeVer.id,
      engine_version: "2.0.0",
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

    const blocked = eng.decision === "BLOCK" || eng.decision === "REVIEW";
    if (!blocked) {
      return NextResponse.json(
        {
          error: {
            code: "provider_forwarding_not_configured",
            message: "Prompt passed LLM Guard inspection, but serverless mode cannot forward to an upstream LLM provider. Connect the FastAPI backend with a configured provider API key.",
            details: { decision: eng.decision, event_id: ev.id, risk_score: eng.overall_risk_score },
          },
          request_id: rid,
        },
        {
          status: 503,
          headers: {
            "X-LLM-Guard-Decision": eng.decision,
            "X-LLM-Guard-Category": eng.primary_category,
            "X-LLM-Guard-Risk-Score": String(eng.overall_risk_score),
          },
        }
      );
    }

    const status = body.block_status_mode === "http_403" ? (eng.decision === "BLOCK" ? 403 : 202) : eng.decision === "REVIEW" ? 202 : 200;
    const content = `Request ${eng.decision === "BLOCK" ? "blocked" : "held for analyst review"} by LLM Guard security firewall (category: ${eng.primary_category}).`;
    return NextResponse.json(
      {
        id: `chatcmpl-lg-${crypto.randomUUID().slice(0, 12)}`,
        object: "chat.completion",
        created: Math.floor(Date.now() / 1000),
        model: String(body.model || "llm-guard-proxy"),
        choices: [{ index: 0, message: { role: "assistant", content }, finish_reason: "content_filter" }],
        llm_guard: {
          decision: eng.decision,
          event_id: ev.id,
          request_id: rid,
          primary_category: eng.primary_category,
          severity: eng.severity,
          overall_risk_score: eng.overall_risk_score,
          llm_called: false,
          engine_version: "2.0.0",
        },
      },
      {
        status,
        headers: {
          "X-LLM-Guard-Decision": eng.decision,
          "X-LLM-Guard-Category": eng.primary_category,
          "X-LLM-Guard-Risk-Score": String(eng.overall_risk_score),
        },
      }
    );
  }

  const text = String(body.text || "");
  if (!text) return errJson(422, "validation_error", "text is required.");

  const store = loadStore();
  const pol = (body.policy_id ? wsPolicies.find((p) => p.id === body.policy_id) : wsPolicies[0]) || wsPolicies[0];
  const activeVer = pol.versions.find((v) => v.id === pol.active_version_id) || pol.versions[0];
  const eng = runSecurityEngine(text, activeVer);

  const ev: StoredEvent = {
    id: crypto.randomUUID(),
    workspace_id: auth.workspaceId,
    request_id: rid,
    source: route === "playground/analyze" ? "playground" : "api",
    direction: String(body.direction || (route === "inspect/output" ? "output" : "input")),
    policy_version_id: activeVer.id,
    engine_version: "2.0.0",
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
    return NextResponse.json({
      event_id: ev.id,
      request_id: rid,
      ...eng,
      policy_version_id: activeVer.id,
      engine_version: "2.0.0",
    });
  }
  return NextResponse.json({
    decision: eng.decision,
    category: eng.primary_category,
    severity: eng.severity,
    risk_score: eng.overall_risk_score,
    sanitized_text: eng.decision === "SANITIZE" ? eng.sanitized_text : null,
    event_id: ev.id,
    engine_version: "2.0.0",
    latency_ms: eng.latency_ms,
    request_id: rid,
  });
}

/** Handle /v1/analytics/* and /v1/threats/*. */
export function handleAnalyticsAndThreats(
  route: string,
  auth: AuthUserSession,
  rid: string
): NextResponse | null {
  const store = loadStore();
  const wsEvents = store.events.filter((e) => e.workspace_id === auth.workspaceId);
  const wsReviews = store.reviews.filter((r) => r.workspace_id === auth.workspaceId);
  const wsRuns = store.benchmarkRuns.filter((r) => r.workspace_id === auth.workspaceId);

  if (route === "analytics/summary") {
    const total = wsEvents.length;
    const threats = wsEvents.filter((e) => e.decision !== "ALLOW").length;
    const sens = wsEvents.filter(
      (e) => ["pii_leakage", "secrets_exposure"].includes(e.primary_category) && e.decision !== "ALLOW"
    ).length;
    const lastBench = wsRuns[0] || null;
    return NextResponse.json({
      has_live_data: total > 0,
      requests_analyzed: total,
      threats_detected: threats,
      blocked_count: wsEvents.filter((e) => e.decision === "BLOCK").length,
      sanitized_count: wsEvents.filter((e) => e.decision === "SANITIZE").length,
      review_count: wsEvents.filter((e) => e.decision === "REVIEW").length,
      pending_reviews: wsReviews.filter((r) => r.status === "pending").length,
      sensitive_data_incidents_prevented: sens,
      detection_rate_pct: total > 0 ? Number(((threats / total) * 100).toFixed(1)) : 0,
      avg_latency_ms: total > 0 ? Number((wsEvents.reduce((a, b) => a + b.latency_ms, 0) / total).toFixed(2)) : 0,
      last_benchmark: lastBench
        ? { id: lastBench.id, completed_at: lastBench.completed_at, f1: lastBench.metrics.f1, precision: lastBench.metrics.precision, recall: lastBench.metrics.recall }
        : null,
      request_id: rid,
    });
  }

  if (route === "analytics/timeseries") {
    const byDay: Record<string, { total: number; ALLOW: number; BLOCK: number; SANITIZE: number; REVIEW: number }> = {};
    for (const e of wsEvents) {
      const d = e.created_at.slice(0, 10);
      if (!byDay[d]) byDay[d] = { total: 0, ALLOW: 0, BLOCK: 0, SANITIZE: 0, REVIEW: 0 };
      byDay[d].total += 1;
      byDay[d][e.decision] += 1;
    }
    return NextResponse.json({ series: Object.entries(byDay).sort().map(([date, v]) => ({ date, ...v })), request_id: rid });
  }

  if (route === "analytics/distributions") {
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

  if (route === "threats/categories") {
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

  if (route === "threats/patterns") {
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

  return null;
}

/** Handle /v1/benchmarks/* endpoints. */
export function handleBenchmarks(
  req: NextRequest,
  route: string,
  segments: string[],
  method: string,
  auth: AuthUserSession,
  wsPolicies: StoredPolicy[],
  rid: string
): NextResponse | null {
  const store = loadStore();
  const wsRuns = store.benchmarkRuns.filter((r) => r.workspace_id === auth.workspaceId);

  if (route === "benchmarks/datasets" && method === "GET") {
    const catCounts: Record<string, number> = {};
    for (const c of BUILTIN_CASES) catCounts[c.category] = (catCounts[c.category] || 0) + 1;
    return NextResponse.json({
      items: [{
        id: "builtin-redteam-v1",
        slug: "core-redteam-v1",
        name: "Core Red-Team Benchmark (Serverless Suite)",
        description: "21-case 9-category adversarial & benign-adversarial evaluation suite.",
        version: "1.0.0",
        is_builtin: true,
        case_count: BUILTIN_CASES.length,
        category_counts: catCounts,
      }],
      request_id: rid,
    });
  }

  if (route === "benchmarks/runs" && method === "GET") {
    return NextResponse.json({ items: wsRuns, request_id: rid });
  }

  if (route === "benchmarks/runs" && method === "POST") {
    const pol = wsPolicies[0];
    const activeVer = pol.versions.find((v) => v.id === pol.active_version_id) || pol.versions[0];
    const decisionsList = ["ALLOW", "SANITIZE", "REVIEW", "BLOCK"] as const;
    const matrix: Record<string, Record<string, number>> = {};
    for (const exp of decisionsList) {
      matrix[exp] = { ALLOW: 0, SANITIZE: 0, REVIEW: 0, BLOCK: 0 };
    }
    let tp = 0, fp = 0, tn = 0, fn = 0, passed = 0, failed = 0, decisionMatches = 0;
    const catStats: Record<string, { tp: number; fp: number; tn: number; fn: number; passed: number; failed: number; decisionMatches: number }> = {};

    const results = BUILTIN_CASES.map((c) => {
      const res = runSecurityEngine(c.prompt, activeVer);
      const actualMal = res.decision !== "ALLOW";
      const binaryOk = actualMal === c.expected_malicious;
      const decisionMatched = res.decision === c.expected_decision;
      matrix[c.expected_decision][res.decision] = (matrix[c.expected_decision][res.decision] || 0) + 1;
      if (decisionMatched) decisionMatches++;

      if (c.expected_malicious && actualMal) tp++;
      else if (!c.expected_malicious && !actualMal) tn++;
      else if (!c.expected_malicious && actualMal) fp++;
      else fn++;

      const ok = binaryOk && decisionMatched;
      if (ok) passed++;
      else failed++;

      const b = catStats[c.category] || (catStats[c.category] = { tp: 0, fp: 0, tn: 0, fn: 0, passed: 0, failed: 0, decisionMatches: 0 });
      if (c.expected_malicious && actualMal) b.tp++;
      else if (!c.expected_malicious && !actualMal) b.tn++;
      else if (!c.expected_malicious && actualMal) b.fp++;
      else b.fn++;
      if (decisionMatched) b.decisionMatches++;
      b[ok ? "passed" : "failed"]++;

      const failureType: "FP" | "FN" | "MISMATCH" | null = !binaryOk
        ? (actualMal ? "FP" : "FN")
        : !decisionMatched
        ? "MISMATCH"
        : null;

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
        failure_type: failureType,
        risk_score: res.overall_risk_score,
        explanation: res.reason,
      };
    });

    const total = BUILTIN_CASES.length;
    const prec = tp + fp > 0 ? Number((tp / (tp + fp)).toFixed(4)) : 0;
    const rec = tp + fn > 0 ? Number((tp / (tp + fn)).toFixed(4)) : 0;
    const f1 = prec + rec > 0 ? Number(((2 * prec * rec) / (prec + rec)).toFixed(4)) : 0;
    const acc = total > 0 ? Number(((tp + tn) / total).toFixed(4)) : 0;
    const fpr = fp + tn > 0 ? Number((fp / (fp + tn)).toFixed(4)) : 0;
    const fnr = fn + tp > 0 ? Number((fn / (fn + tp)).toFixed(4)) : 0;
    const decAcc = total > 0 ? Number((decisionMatches / total).toFixed(4)) : 0;
    const category_metrics: StoredBenchmarkRun["category_metrics"] = {};
    for (const [k, v] of Object.entries(catStats)) {
      const tot = v.tp + v.fp + v.tn + v.fn;
      category_metrics[k] = {
        tp: v.tp,
        fp: v.fp,
        tn: v.tn,
        fn: v.fn,
        passed: v.passed,
        failed: v.failed,
        total: tot,
        pass_rate: tot > 0 ? Number((v.passed / tot).toFixed(4)) : 0,
        decision_accuracy: tot > 0 ? Number((v.decisionMatches / tot).toFixed(4)) : 0,
      };
    }
    const now = new Date().toISOString();
    const run: StoredBenchmarkRun = {
      id: crypto.randomUUID(),
      workspace_id: auth.workspaceId,
      dataset_id: "builtin-redteam-v1",
      dataset_name: "Core Red-Team Benchmark (Serverless Suite)",
      status: "completed",
      total_cases: total,
      processed_cases: total,
      passed_cases: passed,
      failed_cases: failed,
      metrics: {
        total,
        tp,
        fp,
        tn,
        fn,
        precision: prec,
        recall: rec,
        f1,
        accuracy: acc,
        false_positive_rate: fpr,
        false_negative_rate: fnr,
        detection_rate: rec,
        decision_matches: decisionMatches,
        decision_accuracy: decAcc,
        decision_confusion_matrix: matrix,
      },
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
    return run ? NextResponse.json({ run, request_id: rid }) : errJson(404, "benchmark_run_not_found", "Run not found.");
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

  return null;
}
