import type { Metadata } from "next";
import { cookies, headers } from "next/headers";
import "./globals.css";
import { AuthProvider } from "@/components/AuthContext";
import { AppShell } from "@/components/AppShell";
import { MotionProvider } from "@/components/MotionPrimitives";
import { APP_VERSION } from "@/lib/version";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: `LLM Guard v${APP_VERSION} — Security Firewall for LLM Applications`,
  description:
    "Zero-trust input/output inspection, multilingual defense-in-depth, advanced analytics, and red-team benchmarking for LLM applications.",
};

export default async function RootLayout({ children }: { children: React.ReactNode }) {
  // Reading request headers binds dynamic SSR rendering to the per-request CSP nonce header
  await headers();
  const cookieStore = await cookies();
  const theme = cookieStore.get("lg_theme")?.value === "light" ? "light" : "dark";
  return (
    <html lang="en" className={theme} data-theme={theme}>
      <body className="min-h-screen antialiased">
        <MotionProvider>
          <AuthProvider>
            <AppShell>{children}</AppShell>
          </AuthProvider>
        </MotionProvider>
      </body>
    </html>
  );
}
