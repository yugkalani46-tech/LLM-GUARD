import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { loadStore, saveStore, signSession, verifySession } from "../src/lib/serverlessGuard.ts";

test("signSession and store fail closed in production even with ALLOW_EPHEMERAL_DEV_STORE=true", () => {
  const env = process.env as Record<string, string | undefined>;
  const prevNodeEnv = env.NODE_ENV;
  const prevJwt = env.JWT_SECRET;
  const prevSession = env.SESSION_SECRET;
  const prevDemo = env.ALLOW_EPHEMERAL_DEV_STORE;
  try {
    env.NODE_ENV = "production";
    delete env.JWT_SECRET;
    delete env.SESSION_SECRET;
    env.ALLOW_EPHEMERAL_DEV_STORE = "true";

    assert.throws(
      () =>
        signSession({
          id: "u1",
          email: "u@example.com",
          name: "User",
          role: "owner",
          workspaceId: "w1",
          workspaceName: "WS",
          workspaceSlug: "ws",
        }),
      /production/i
    );
    assert.throws(() => loadStore(), /production/i);
    assert.throws(
      () =>
        saveStore({
          users: [],
          policies: [],
          events: [],
          reviews: [],
          apiKeys: [],
          providers: [],
          benchmarkRuns: [],
          auditLogs: [],
        }),
      /production/i
    );
    assert.equal(verifySession("forged.token"), null);
  } finally {
    if (prevNodeEnv === undefined) delete env.NODE_ENV;
    else env.NODE_ENV = prevNodeEnv;
    if (prevJwt !== undefined) env.JWT_SECRET = prevJwt;
    if (prevSession !== undefined) env.SESSION_SECRET = prevSession;
    if (prevDemo === undefined) delete env.ALLOW_EPHEMERAL_DEV_STORE;
    else env.ALLOW_EPHEMERAL_DEV_STORE = prevDemo;
  }
});

test("v1 proxy route places production guard before all fallback handlers and validates segments", () => {
  const src = fs.readFileSync(
    path.join(process.cwd(), "src/app/v1/[...path]/route.ts"),
    "utf-8"
  );
  const prodGuardIdx = src.indexOf('process.env.NODE_ENV === "production"');
  const engineStatusIdx = src.indexOf('route === "engine/status"');
  const publicAuthIdx = src.indexOf("handlePublicAuth(");
  assert.ok(prodGuardIdx > -1, "production guard must exist");
  assert.ok(prodGuardIdx < engineStatusIdx, "production guard must run before engine/status fallback");
  assert.ok(prodGuardIdx < publicAuthIdx, "production guard must run before public auth fallback");
  assert.ok(src.includes("isSafeProxySegments("), "proxy must reject traversal segments");
  const proxyHelper = fs.readFileSync(
    path.join(process.cwd(), "src/lib/proxySecurity.ts"),
    "utf-8"
  );
  assert.ok(proxyHelper.includes('"x-forwarded-host"'), "proxy must strip spoofable x-forwarded-host");
  assert.ok(proxyHelper.includes('"x-forwarded-for"'), "proxy must strip spoofable x-forwarded-for");
  assert.ok(src.includes("buildForwardedHeaders("), "proxy route must use buildForwardedHeaders");
  assert.ok(src.includes("readBoundedBody("), "proxy route must enforce streaming body limit");
});

test("development session signing uses ephemeral random secret and rejects tampering", () => {
  const env = process.env as Record<string, string | undefined>;
  const prevNodeEnv = env.NODE_ENV;
  try {
    env.NODE_ENV = "test";
    const tok = signSession({
      id: "u2",
      email: "dev@example.com",
      name: "Dev",
      role: "owner",
      workspaceId: "w2",
      workspaceName: "Dev WS",
      workspaceSlug: "dev-ws",
    });
    assert.ok(verifySession(tok));
    assert.equal(verifySession(`${tok.slice(0, -1)}Z`), null);
  } finally {
    if (prevNodeEnv === undefined) delete env.NODE_ENV;
    else env.NODE_ENV = prevNodeEnv;
  }
});
