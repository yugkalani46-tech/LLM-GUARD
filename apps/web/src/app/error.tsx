"use client";

import React, { useEffect } from "react";
import Link from "next/link";
import { AlertTriangle, RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/Button";

export default function GlobalError({
  error,
  reset,
}: {
  error: Error & { digest?: string };
  reset: () => void;
}) {
  useEffect(() => {
    console.error("App route error:", error.digest || error.message);
  }, [error]);

  return (
    <div className="mx-auto flex min-h-[60vh] max-w-lg flex-col items-center justify-center px-4 text-center">
      <div className="lg-dec-block flex h-14 w-14 items-center justify-center rounded-2xl border">
        <AlertTriangle className="h-7 w-7" aria-hidden="true" />
      </div>
      <p className="mt-6 font-mono text-xs uppercase tracking-[0.16em] text-[var(--lg-block-fg)]">
        Runtime error
      </p>
      <h1 className="mt-2 text-3xl font-bold text-[var(--lg-text)]">
        Something interrupted this view.
      </h1>
      <p className="mt-3 text-sm text-[var(--lg-text-muted)]">
        Your session and data are safe. Try reloading this section or head back to the dashboard.
      </p>
      {error.digest && (
        <p className="mt-3 rounded-lg border border-[var(--lg-border)] bg-[var(--lg-raised)] px-3 py-1 font-mono text-[11px] text-[var(--lg-text-muted)]">
          ref: {error.digest}
        </p>
      )}
      <div className="mt-7 flex flex-wrap justify-center gap-3">
        <Button variant="primary" size="md" onClick={() => reset()}>
          <RefreshCw className="h-4 w-4" aria-hidden="true" />
          <span>Try again</span>
        </Button>
        <Link href="/dashboard" className="lg-btn-secondary inline-flex h-10 items-center rounded-lg border px-4 text-sm font-medium">
          Open Dashboard
        </Link>
      </div>
    </div>
  );
}
