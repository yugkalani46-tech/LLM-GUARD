import { NextResponse } from "next/server";
import { APP_VERSION, ENGINE_VERSION } from "@/lib/version";

export async function GET() {
  return NextResponse.json(
    {
      status: "ok",
      service: "llm-guard-web",
      app_version: APP_VERSION,
      engine_version: ENGINE_VERSION,
    },
    { status: 200, headers: { "Cache-Control": "no-store" } }
  );
}
