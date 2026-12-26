import assert from "node:assert/strict";
import test from "node:test";
import { signSession, verifySession } from "../src/lib/serverlessGuard.ts";

test("signSession fails closed in production when JWT_SECRET is missing", () => {
  const env = process.env as Record<string, string | undefined>;
  const prevNodeEnv = env.NODE_ENV;
  const prevJwt = env.JWT_SECRET;
  const prevSession = env.SESSION_SECRET;
  const prevDemo = env.ALLOW_EPHEMERAL_DEV_STORE;
  try {
    env.NODE_ENV = "production";
    delete env.JWT_SECRET;
    delete env.SESSION_SECRET;
    delete env.ALLOW_EPHEMERAL_DEV_STORE;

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
      /JWT_SECRET/
    );
    assert.equal(verifySession("forged.token"), null);
  } finally {
    if (prevNodeEnv === undefined) delete env.NODE_ENV;
    else env.NODE_ENV = prevNodeEnv;
    if (prevJwt !== undefined) env.JWT_SECRET = prevJwt;
    if (prevSession !== undefined) env.SESSION_SECRET = prevSession;
    if (prevDemo !== undefined) env.ALLOW_EPHEMERAL_DEV_STORE = prevDemo;
  }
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
