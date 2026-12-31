import type { Metadata } from "next";
import { cookies, headers } from "next/headers";
import "@fontsource-variable/sora";
import "@fontsource-variable/manrope";
import "@fontsource-variable/jetbrains-mono";
import "./globals.css";
import { AuthProvider } from "@/components/AuthContext";
import { AppShell } from "@/components/AppShell";
import { MotionProvider } from "@/components/MotionPrimitives";
import { ToastProvider } from "@/components/ui/Toast";
import { APP_VERSION } from "@/lib/version";

export const dynamic = "force-dynamic";

export const metadata: Metadata = {
  title: `LLM Guard v${APP_VERSION} — The Security Gate for LLM Applications`,
  description:
    "Every request passes through inspection layers and receives a verdict. Zero-trust input/output firewall, multilingual rules, auditing, and red-team benchmarks.",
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
          <ToastProvider>
            <AuthProvider>
              <AppShell>{children}</AppShell>
            </AuthProvider>
          </ToastProvider>
        </MotionProvider>
      </body>
    </html>
  );
}
