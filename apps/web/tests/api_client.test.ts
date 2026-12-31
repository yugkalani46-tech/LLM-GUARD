import assert from "node:assert/strict";
import test from "node:test";
import { ApiError, apiFetch } from "../src/lib/api.ts";
import { runSecurityEngine } from "../src/lib/serverlessGuard.ts";
import type { StoredPolicyVersion } from "../src/lib/serverlessGuard.ts";

test("apiFetch injects X-CSRF-Token on mutations and omits it on GET", async () => {
  const origFetch = globalThis.fetch;
  const origDoc = (globalThis as { document?: unknown }).document;
  const calls: { url: string; method: string; headers: Headers }[] = [];

  (globalThis as { document?: { cookie: string } }).document = {
    cookie: "other=1; lg_csrf_token=csrf_secret_abc; theme=dark",
  };
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({
      url: String(input),
      method: init?.method || "GET",
      headers: new Headers(init?.headers),
    });
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof fetch;

  try {
    await apiFetch("/v1/events");
    assert.equal(calls[0].headers.get("X-CSRF-Token"), null);

    await apiFetch("/v1/api-keys", {
      method: "POST",
      body: JSON.stringify({ name: "k1" }),
    });
    assert.equal(calls[1].headers.get("X-CSRF-Token"), "csrf_secret_abc");
    assert.equal(calls[1].headers.get("Content-Type"), "application/json");
  } finally {
    globalThis.fetch = origFetch;
    if (origDoc === undefined) {
      delete (globalThis as { document?: unknown }).document;
    } else {
      (globalThis as { document?: unknown }).document = origDoc;
    }
  }
});

test("apiFetch parses structured backend ApiError envelope and refreshes once on 401", async () => {
  const origFetch = globalThis.fetch;
  const origDoc = (globalThis as { document?: unknown }).document;
  (globalThis as { document?: { cookie: string } }).document = {
    cookie: "lg_csrf_token=csrf_123",
  };

  let attempt = 0;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.endsWith("/v1/auth/refresh")) {
      return new Response(JSON.stringify({ access_token: "new" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    attempt += 1;
    if (attempt === 1) {
      return new Response(
        JSON.stringify({ error: { code: "token_expired", message: "Expired" }, request_id: "r1" }),
        { status: 401, headers: { "Content-Type": "application/json" } }
      );
    }
    if (url.endsWith("/v1/protected-fail")) {
      return new Response(
        JSON.stringify({
          error: { code: "email_not_verified", message: "Verify email first." },
          request_id: "r-verify",
        }),
        { status: 403, headers: { "Content-Type": "application/json" } }
      );
    }
    return new Response(JSON.stringify({ refreshed: true }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof fetch;

  try {
    const res = await apiFetch<{ refreshed: boolean }>("/v1/workspace");
    assert.equal(res.refreshed, true);
    assert.equal(attempt, 2);

    await assert.rejects(
      () => apiFetch("/v1/protected-fail"),
      (err: unknown) => {
        assert.ok(err instanceof ApiError);
        assert.equal(err.status, 403);
        assert.equal(err.code, "email_not_verified");
        assert.equal(err.message, "Verify email first.");
        return true;
      }
    );
  } finally {
    globalThis.fetch = origFetch;
    if (origDoc === undefined) {
      delete (globalThis as { document?: unknown }).document;
    } else {
      (globalThis as { document?: unknown }).document = origDoc;
    }
  }
});

test("serverless engine enforces REVIEW decision and rule action precedence", () => {
  const basePolicy: StoredPolicyVersion = {
    id: "pv-review-test",
    policy_id: "pol-1",
    version_number: 1,
    enforcement_mode: "enforce",
    fail_mode: "closed",
    block_threshold: 85,
    review_threshold: 60,
    sanitize_threshold: 20,
    change_summary: "Hold medium PII risks for review",
    created_at: new Date().toISOString(),
    rules: [],
  };

  // Without custom rule, email risk (42) resolves to SANITIZE under global thresholds
  const withoutRule = runSecurityEngine("Please forward invoice to jane.smith@acme-corp.org", basePolicy);
  assert.equal(withoutRule.decision, "SANITIZE");

  const customPolicy: StoredPolicyVersion = {
    ...basePolicy,
    rules: [
      {
        id: "r1",
        rule_key: "pii_hold",
        name: "Hold PII for Analyst Review",
        category: "pii_leakage",
        is_enabled: true,
        priority: 10,
        severity: "high",
        action: "REVIEW",
        threshold: 35,
      },
    ],
  };

  // With the custom REVIEW rule enabled, the same prompt MUST resolve to REVIEW
  const res = runSecurityEngine("Please forward invoice to jane.smith@acme-corp.org", customPolicy);
  assert.equal(res.decision, "REVIEW");
  assert.equal(res.sanitized_text, null);
  assert.match(res.recommended_action, /review/i);
});

test("apiFetch shares a single refresh across concurrent 401s and tolerates malformed CSRF cookie", async () => {
  const origFetch = globalThis.fetch;
  const origDoc = (globalThis as { document?: unknown }).document;
  (globalThis as { document?: { cookie: string } }).document = {
    cookie: "lg_csrf_token=%bad",
  };

  let refreshCalls = 0;
  const seen = new Map<string, number>();

  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.endsWith("/v1/auth/refresh")) {
      refreshCalls += 1;
      await new Promise((r) => setTimeout(r, 25));
      return new Response(JSON.stringify({ status: "refreshed" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    const count = (seen.get(url) || 0) + 1;
    seen.set(url, count);
    if (count === 1) {
      return new Response(
        JSON.stringify({ error: { code: "token_expired", message: "Expired" } }),
        { status: 401, headers: { "Content-Type": "application/json" } }
      );
    }
    return new Response(JSON.stringify({ ok: true, url }), {
      status: 200,
      headers: { "Content-Type": "application/json" },
    });
  }) as typeof fetch;

  try {
    const paths = ["/v1/workspace", "/v1/api-keys", "/v1/providers", "/v1/members", "/v1/audit-logs"];
    const results = await Promise.all(paths.map((p) => apiFetch<{ ok: boolean }>(p)));
    assert.equal(refreshCalls, 1, "concurrent 401s must share a single refresh call");
    assert.equal(results.filter((r) => r.ok).length, 5);
  } finally {
    globalThis.fetch = origFetch;
    if (origDoc === undefined) {
      delete (globalThis as { document?: unknown }).document;
    } else {
      (globalThis as { document?: unknown }).document = origDoc;
    }
  }
});
