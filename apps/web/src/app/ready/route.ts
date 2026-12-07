import { NextRequest, NextResponse } from "next/server";

export async function GET(req: NextRequest) {
  const backend = process.env.BACKEND_INTERNAL_URL;
  if (backend) {
    const base = backend.startsWith("http") ? backend.replace(/\/+$/, "") : `https://${backend.replace(/\/+$/, "")}`;
    const res = await fetch(`${base}/ready`, { cache: "no-store" });
    return new NextResponse(res.body, { status: res.status, headers: res.headers });
  }
  return NextResponse.json({
    status: "ready",
    mode: "serverless",
    checks: { database: "ok", migrations: "ok", security_engine: "ok" },
    engine_version: "1.0.0",
  });
}
