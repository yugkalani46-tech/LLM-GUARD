import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { checkBackendReadiness, normalizeBackendUrl } from "../src/lib/readiness.ts";

test("normalizeBackendUrl trims whitespace and rejects malformed URLs", () => {
  assert.equal(normalizeBackendUrl(" http://api:8000/ "), "http://api:8000");
  assert.equal(normalizeBackendUrl("api.example.com/"), "https://api.example.com");
  assert.equal(normalizeBackendUrl("   "), null);
  assert.equal(normalizeBackendUrl("ftp://api:8000"), null);
});

test("checkBackendReadiness fails closed with 503 when BACKEND_INTERNAL_URL is missing", async () => {
  const res = await checkBackendReadiness(undefined);
  assert.equal(res.status, 503);
  const body = JSON.parse(res.body) as { status: string; checks: Record<string, string> };
  assert.equal(body.status, "not_ready");
  assert.equal(body.checks.backend, "unconfigured");
});

test("checkBackendReadiness fails closed safely without leaking URL when backend is unreachable", async () => {
  const fakeFetch = (async () => {
    throw new Error("connect ECONNREFUSED internal-secret-host.local:8000");
  }) as typeof fetch;
  const res = await checkBackendReadiness("http://internal-secret-host.local:8000", fakeFetch);
  assert.equal(res.status, 503);
  assert.ok(!res.body.includes("internal-secret-host"));
  assert.ok(!res.body.includes("ECONNREFUSED"));
  const body = JSON.parse(res.body) as { status: string; checks: Record<string, string> };
  assert.equal(body.status, "not_ready");
  assert.equal(body.checks.backend, "unreachable");
});

test("checkBackendReadiness forwards 200 when backend readiness succeeds", async () => {
  const fakeFetch = (async (url: string | URL | Request, init?: RequestInit) => {
    assert.equal(String(url), "http://api:8000/ready");
    assert.equal(init?.redirect, "error");
    return new Response(
      JSON.stringify({ status: "ready", checks: { database: "ok", redis: "ok" } }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  }) as typeof fetch;
  const res = await checkBackendReadiness("http://api:8000/", fakeFetch);
  assert.equal(res.status, 200);
  const body = JSON.parse(res.body) as { status: string };
  assert.equal(body.status, "ready");
});

test("health route does not spoof serverless mode and middleware enforces strict CSP", () => {
  const webRoot = path.resolve(import.meta.dirname, "../src");
  const healthSrc = fs.readFileSync(path.join(webRoot, "app/health/route.ts"), "utf8");
  assert.ok(!healthSrc.includes("serverless"));
  assert.ok(healthSrc.includes("llm-guard-web"));

  const middlewareSrc = fs.readFileSync(path.join(webRoot, "middleware.ts"), "utf8");
  const codeWithoutComments = middlewareSrc.replace(/\/\*[\s\S]*?\*\/|\/\/.*$/gm, "");
  assert.ok(codeWithoutComments.includes("'nonce-${nonce}'"));
  assert.ok(!codeWithoutComments.includes("'unsafe-inline'"));
  assert.ok(codeWithoutComments.includes("style-src-attr 'none'"));
});

test("no JSX inline style={{...}} attributes remain in apps/web/src", () => {
  const srcRoot = path.resolve(import.meta.dirname, "../src");
  const hits: string[] = [];
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (/\.(ts|tsx)$/.test(entry.name)) {
        const content = fs.readFileSync(full, "utf8");
        if (content.includes("style={{")) hits.push(full);
      }
    }
  };
  walk(srcRoot);
  assert.deepEqual(hits, []);
});
