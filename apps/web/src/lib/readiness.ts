import { APP_VERSION, ENGINE_VERSION } from "./version.ts";

export const READY_TIMEOUT_MS = 4000;

export interface ReadinessResult {
  status: number;
  body: string;
  contentType: string;
}

export function normalizeBackendUrl(rawBackend: string | undefined): string | null {
  const trimmed = rawBackend?.trim();
  if (!trimmed) return null;
  const hasScheme = /^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed);
  if (hasScheme && !trimmed.startsWith("http://") && !trimmed.startsWith("https://")) {
    return null;
  }
  const withScheme = hasScheme
    ? trimmed.replace(/\/+$/, "")
    : `https://${trimmed.replace(/\/+$/, "")}`;
  try {
    const parsed = new URL(withScheme);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
    if (!parsed.hostname) return null;
    return withScheme;
  } catch {
    return null;
  }
}

export async function checkBackendReadiness(
  rawBackend: string | undefined,
  fetchImpl: typeof fetch = fetch
): Promise<ReadinessResult> {
  const base = normalizeBackendUrl(rawBackend);
  if (!base) {
    return {
      status: 503,
      body: JSON.stringify({
        status: "not_ready",
        checks: { backend: "unconfigured" },
        app_version: APP_VERSION,
        engine_version: ENGINE_VERSION,
      }),
      contentType: "application/json",
    };
  }

  try {
    const res = await fetchImpl(`${base}/ready`, {
      cache: "no-store",
      redirect: "error",
      signal: AbortSignal.timeout(READY_TIMEOUT_MS),
    });
    const body = await res.text();
    return {
      status: res.ok ? 200 : 503,
      body,
      contentType: res.headers.get("content-type") || "application/json",
    };
  } catch {
    return {
      status: 503,
      body: JSON.stringify({
        status: "not_ready",
        checks: { backend: "unreachable" },
        app_version: APP_VERSION,
        engine_version: ENGINE_VERSION,
      }),
      contentType: "application/json",
    };
  }
}
