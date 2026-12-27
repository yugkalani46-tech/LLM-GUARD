import { NextResponse } from "next/server";

export async function GET() {
  return NextResponse.json(
    {
      status: "ok",
      service: "llm-guard-web",
      engine_version: "2.0.0",
    },
    { status: 200, headers: { "Cache-Control": "no-store" } }
  );
}
