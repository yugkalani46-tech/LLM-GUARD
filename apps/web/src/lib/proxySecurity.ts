import net from "node:net";

export const DEFAULT_MAX_REQUEST_BYTES = 131_072; // 128 KB (matches apps/api MAX_REQUEST_BYTES)

export const STRIPPED_REQUEST_HEADERS = new Set([
  "host",
  "connection",
  "content-length",
  "transfer-encoding",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "upgrade",
  "forwarded",
  "x-forwarded-host",
  "x-forwarded-for",
  "x-real-ip",
  "x-client-ip",
  "true-client-ip",
  "cf-connecting-ip",
]);

export function getMaxRequestBytes(rawEnv: string | undefined = process.env.MAX_REQUEST_BYTES): number {
  if (!rawEnv) return DEFAULT_MAX_REQUEST_BYTES;
  const parsed = Number.parseInt(rawEnv.trim(), 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : DEFAULT_MAX_REQUEST_BYTES;
}

export function getTrustedProxyHops(rawEnv: string | undefined = process.env.TRUSTED_PROXY_HOPS): number {
  if (!rawEnv) return 0;
  const parsed = Number.parseInt(rawEnv.trim(), 10);
  return Number.isFinite(parsed) && parsed > 0 ? Math.min(parsed, 10) : 0;
}

export function isValidIp(value: string): boolean {
  return net.isIP(value) !== 0;
}

/**
 * Build a sanitized X-Forwarded-For header containing ONLY the rightmost `trustedProxyHops`
 * valid IP addresses appended by known upstream proxies. When `trustedProxyHops === 0`
 * (direct / untrusted exposure), returns null so client-supplied spoofed headers are dropped.
 */
export function sanitizeForwardedFor(
  incomingXff: string | null | undefined,
  trustedProxyHops: number
): string | null {
  if (!incomingXff || trustedProxyHops <= 0) return null;
  const validIps = incomingXff
    .split(",")
    .map((part) => part.trim())
    .filter((part) => part.length > 0 && isValidIp(part));
  if (validIps.length === 0) return null;
  return validIps.slice(-trustedProxyHops).join(", ");
}

export function buildForwardedHeaders(
  incoming: Headers,
  trustedProxyHops: number = getTrustedProxyHops()
): Headers {
  const out = new Headers();
  incoming.forEach((value, key) => {
    if (!STRIPPED_REQUEST_HEADERS.has(key.toLowerCase())) {
      out.set(key, value);
    }
  });
  const sanitizedXff = sanitizeForwardedFor(incoming.get("x-forwarded-for"), trustedProxyHops);
  if (sanitizedXff) {
    out.set("x-forwarded-for", sanitizedXff);
  }
  return out;
}

export type BoundedBodyResult =
  | { ok: true; body: Uint8Array | undefined }
  | { ok: false; status: 400 | 413; code: string; message: string };

/**
 * Enforce MAX_REQUEST_BYTES while streaming, including chunked requests without Content-Length.
 * Cancels the upstream ReadableStream immediately upon exceeding `maxBytes` so memory stays bounded.
 */
export async function readBoundedBody(
  method: string,
  headers: Headers,
  stream: ReadableStream<Uint8Array> | null,
  maxBytes: number = getMaxRequestBytes()
): Promise<BoundedBodyResult> {
  const upper = method.toUpperCase();
  if (upper === "GET" || upper === "HEAD") {
    return { ok: true, body: undefined };
  }

  const contentLength = headers.get("content-length");
  if (contentLength !== null) {
    const trimmed = contentLength.trim();
    if (!/^\d+$/.test(trimmed)) {
      return {
        ok: false,
        status: 400,
        code: "invalid_content_length",
        message: "Invalid Content-Length header.",
      };
    }
    const cl = Number.parseInt(trimmed, 10);
    if (!Number.isSafeInteger(cl) || cl < 0) {
      return {
        ok: false,
        status: 400,
        code: "invalid_content_length",
        message: "Negative or invalid Content-Length header.",
      };
    }
    if (cl > maxBytes) {
      return {
        ok: false,
        status: 413,
        code: "payload_too_large",
        message: `Request exceeds maximum size of ${maxBytes} bytes.`,
      };
    }
  }

  if (!stream) {
    return { ok: true, body: undefined };
  }

  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel("payload_too_large").catch(() => {});
        return {
          ok: false,
          status: 413,
          code: "payload_too_large",
          message: `Request exceeds maximum size of ${maxBytes} bytes.`,
        };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  if (total === 0) return { ok: true, body: undefined };
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, body: merged };
}
