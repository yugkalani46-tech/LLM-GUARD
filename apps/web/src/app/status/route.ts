import { NextRequest, NextResponse } from "next/server";

export async function GET(req: NextRequest) {
  const backend = process.env.BACKEND_INTERNAL_URL;
  if (backend) {
    const base = backend.startsWith("http") ? backend.replace(/\/+$/, "") : `https://${backend.replace(/\/+$/, "")}`;
    const res = await fetch(`${base}/status`, { cache: "no-store" });
    return new NextResponse(res.body, { status: res.status, headers: res.headers });
  }
  return NextResponse.json({
    firewall: "operational",
    engine: "operational",
    api: "operational",
    engine_version: "1.0.0",
    provider: "serverless",
    last_benchmark_at: null,
  });
}
