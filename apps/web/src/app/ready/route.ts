import { NextResponse } from "next/server";
import { checkBackendReadiness } from "@/lib/readiness";

export async function GET() {
  const result = await checkBackendReadiness(process.env.BACKEND_INTERNAL_URL);
  return new NextResponse(result.body, {
    status: result.status,
    headers: {
      "Content-Type": result.contentType,
      "Cache-Control": "no-store",
    },
  });
}
