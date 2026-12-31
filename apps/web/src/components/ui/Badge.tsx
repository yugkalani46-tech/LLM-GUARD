"use client";

import React from "react";
import { AlertTriangle, CheckCircle2, Eye, Filter, Info, ShieldAlert, ShieldCheck } from "lucide-react";

export function VerdictBadge({ decision }: { decision: string }) {
  const d = decision.toUpperCase();
  if (d === "BLOCK") {
    return (
      <span className="lg-dec-block inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border px-2.5 py-0.5 font-mono text-[11px] font-semibold">
        <ShieldAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>BLOCK</span>
      </span>
    );
  }
  if (d === "REVIEW") {
    return (
      <span className="lg-dec-review inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border px-2.5 py-0.5 font-mono text-[11px] font-semibold">
        <Eye className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>REVIEW</span>
      </span>
    );
  }
  if (d === "SANITIZE") {
    return (
      <span className="lg-dec-sanitize inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border px-2.5 py-0.5 font-mono text-[11px] font-semibold">
        <Filter className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
        <span>SANITIZE</span>
      </span>
    );
  }
  return (
    <span className="lg-dec-allow inline-flex items-center gap-1.5 whitespace-nowrap rounded-lg border px-2.5 py-0.5 font-mono text-[11px] font-semibold">
      <CheckCircle2 className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>ALLOW</span>
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const s = severity.toLowerCase();
  if (s === "critical") {
    return (
      <span className="lg-sev-critical inline-flex items-center gap-1 whitespace-nowrap rounded-lg border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase">
        <ShieldAlert className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>Critical</span>
      </span>
    );
  }
  if (s === "high") {
    return (
      <span className="lg-sev-high inline-flex items-center gap-1 whitespace-nowrap rounded-lg border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase">
        <AlertTriangle className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>High</span>
      </span>
    );
  }
  if (s === "medium") {
    return (
      <span className="lg-sev-medium inline-flex items-center gap-1 whitespace-nowrap rounded-lg border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase">
        <Info className="h-3 w-3 shrink-0" aria-hidden="true" />
        <span>Medium</span>
      </span>
    );
  }
  return (
    <span className="lg-sev-low inline-flex items-center gap-1 whitespace-nowrap rounded-lg border px-2 py-0.5 font-mono text-[11px] font-semibold uppercase">
      <ShieldCheck className="h-3 w-3 shrink-0" aria-hidden="true" />
      <span>Low</span>
    </span>
  );
}

export function Tag({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return (
    <span className={`inline-flex items-center rounded-lg border border-[var(--lg-border)] bg-[var(--lg-raised)] px-2.5 py-0.5 text-xs font-medium text-[var(--lg-text-secondary)] ${className}`}>
      {children}
    </span>
  );
}
