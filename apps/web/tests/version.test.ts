import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import { APP_RELEASE_LABEL, APP_VERSION, ENGINE_VERSION } from "../src/lib/version.ts";

const webRoot = path.resolve(import.meta.dirname, "..");
const repoRoot = path.resolve(webRoot, "..", "..");

test("product release version is consistent across web package, version module, and backend config", () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(webRoot, "package.json"), "utf8"));
  assert.equal(pkg.version, APP_VERSION);
  assert.equal(APP_VERSION, "2.4.0");
  assert.equal(APP_RELEASE_LABEL, "LLM GUARD v2.4.0");
  assert.equal(ENGINE_VERSION, "2.0.0");

  const pyCfg = fs.readFileSync(path.join(repoRoot, "apps", "api", "core", "config.py"), "utf8");
  assert.match(pyCfg, new RegExp(`APP_VERSION:\\s*str\\s*=\\s*"${APP_VERSION.replace(/\./g, "\\.")}"`));
});

test("AppShell displays LLM GUARD v2.4.0 on desktop and version on mobile without stale ENGINE v2.0.0", () => {
  const appShell = fs.readFileSync(path.join(webRoot, "src", "components", "AppShell.tsx"), "utf8");
  assert.doesNotMatch(appShell, /ENGINE v2\.0\.0/);
  assert.match(appShell, /APP_RELEASE_LABEL/);
  assert.match(appShell, /hidden sm:inline[^>]*>\{APP_RELEASE_LABEL\}/);
  assert.match(appShell, /inline sm:hidden[^>]*>v\{APP_VERSION\}/);
  assert.match(appShell, /Mobile Navigation/);
});

test("login, layout, health, and readiness surfaces use authoritative APP_VERSION", () => {
  const login = fs.readFileSync(path.join(webRoot, "src", "app", "login", "page.tsx"), "utf8");
  assert.doesNotMatch(login, /ENGINE v\{/);
  assert.match(login, /LLM GUARD v\{APP_VERSION\}/);

  const layout = fs.readFileSync(path.join(webRoot, "src", "app", "layout.tsx"), "utf8");
  assert.match(layout, /LLM Guard v\$\{APP_VERSION\}/);

  const health = fs.readFileSync(path.join(webRoot, "src", "app", "health", "route.ts"), "utf8");
  assert.match(health, /app_version:\s*APP_VERSION/);
});
