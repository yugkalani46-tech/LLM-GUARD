import { NextRequest, NextResponse } from "next/server";

function generateNonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function buildConnectSrc(): string {
  const origins = new Set<string>(["'self'"]);
  const publicApi = process.env.NEXT_PUBLIC_API_URL;
  if (publicApi) {
    try {
      origins.add(new URL(publicApi).origin);
    } catch {
      // Ignore malformed env value; keep strict 'self'
    }
  } else if (process.env.NODE_ENV !== "production") {
    origins.add("http://localhost:8000");
    origins.add("http://127.0.0.1:8000");
  }
  return Array.from(origins).join(" ");
}

export function middleware(request: NextRequest) {
  const nonce = generateNonce();
  const isDev = process.env.NODE_ENV !== "production";

  // Strict nonce-based script-src and style-src: NO 'unsafe-inline' for scripts, styles, or style attributes
  // across every route. Next.js 15 automatically attaches this nonce to its framework hydration scripts;
  // Recharts and MotionPrimitives apply dynamic client styles via CSSOM (no inline style="..." attributes in HTML).
  const scriptSrc = isDev
    ? `'self' 'nonce-${nonce}' 'strict-dynamic' 'unsafe-eval'`
    : `'self' 'nonce-${nonce}' 'strict-dynamic'`;

  const csp = [
    "default-src 'self'",
    `script-src ${scriptSrc}`,
    `style-src 'self' 'nonce-${nonce}'`,
    `style-src-elem 'self' 'nonce-${nonce}'`,
    "style-src-attr 'none'",
    "img-src 'self' data: blob:",
    "font-src 'self' data:",
    `connect-src ${buildConnectSrc()}`,
    "worker-src 'self'",
    "object-src 'none'",
    "frame-ancestors 'none'",
    "base-uri 'self'",
    "form-action 'self'",
  ].join("; ");

  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);

  const response = NextResponse.next({
    request: {
      headers: requestHeaders,
    },
  });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = {
  matcher: [
    {
      source: "/((?!v1/|_next/static|_next/image|favicon.ico).*)",
      missing: [
        { type: "header", key: "next-router-prefetch" },
        { type: "header", key: "purpose", value: "prefetch" },
      ],
    },
  ],
};
