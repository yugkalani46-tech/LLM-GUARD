import Link from "next/link";
import { ArrowLeft, Compass } from "lucide-react";

export default function NotFound() {
  return (
    <div className="mx-auto flex min-h-[60vh] max-w-lg flex-col items-center justify-center px-4 text-center">
      <div className="flex h-14 w-14 items-center justify-center rounded-2xl border border-[var(--lg-border-strong)] bg-[var(--lg-raised)] text-[var(--lg-brand-text)]">
        <Compass className="h-7 w-7" aria-hidden="true" />
      </div>
      <p className="mt-6 font-mono text-xs uppercase tracking-[0.16em] text-[var(--lg-brand-text)]">
        404 · Not found
      </p>
      <h1 className="mt-2 text-3xl font-bold text-[var(--lg-text)]">
        That route isn’t behind the gate.
      </h1>
      <p className="mt-3 text-sm text-[var(--lg-text-muted)]">
        The page may have moved or the URL may be mistyped. Jump back to the console or press Ctrl+K to navigate anywhere.
      </p>
      <div className="mt-7 flex flex-wrap justify-center gap-3">
        <Link href="/" className="lg-btn-primary inline-flex h-10 items-center gap-2 rounded-lg px-4 text-sm font-semibold">
          <ArrowLeft className="h-4 w-4" aria-hidden="true" />
          <span>Back to Overview</span>
        </Link>
        <Link href="/dashboard" className="lg-btn-secondary inline-flex h-10 items-center rounded-lg border px-4 text-sm font-medium">
          Open Dashboard
        </Link>
      </div>
    </div>
  );
}
