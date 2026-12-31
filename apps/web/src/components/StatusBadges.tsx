"use client";

import React from "react";
import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  Filter,
  Info,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";

export function DecisionBadge({ decision }: { decision: string }) {
  const d = decision.toUpperCase();
  if (d === "BLOCK") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-red-500/30 bg-red-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-red-500">
        <ShieldAlert className="h-3.5 w-3.5" aria-hidden="true" />
        <span>BLOCK</span>
      </span>
    );
  }
  if (d === "REVIEW") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-violet-500/30 bg-violet-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-violet-500">
        <Eye className="h-3.5 w-3.5" aria-hidden="true" />
        <span>REVIEW</span>
      </span>
    );
  }
  if (d === "SANITIZE") {
    return (
      <span className="inline-flex items-center gap-1.5 rounded-full border border-amber-500/30 bg-amber-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-amber-500">
        <Filter className="h-3.5 w-3.5" aria-hidden="true" />
        <span>SANITIZE</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-semibold text-emerald-500">
      <CheckCircle2 className="h-3.5 w-3.5" aria-hidden="true" />
      <span>ALLOW</span>
    </span>
  );
}

export function SeverityBadge({ severity }: { severity: string }) {
  const s = severity.toLowerCase();
  if (s === "critical") {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-red-500/30 bg-red-500/10 px-2 py-0.5 text-xs font-medium text-red-400">
        <ShieldAlert className="h-3 w-3" aria-hidden="true" />
        <span>CRITICAL</span>
      </span>
    );
  }
  if (s === "high") {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-orange-500/30 bg-orange-500/10 px-2 py-0.5 text-xs font-medium text-orange-300">
        <AlertTriangle className="h-3 w-3" aria-hidden="true" />
        <span>HIGH</span>
      </span>
    );
  }
  if (s === "medium") {
    return (
      <span className="inline-flex items-center gap-1 rounded border border-amber-500/30 bg-amber-500/10 px-2 py-0.5 text-xs font-medium text-amber-300">
        <Info className="h-3 w-3" aria-hidden="true" />
        <span>MEDIUM</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1 rounded border border-slate-600/40 bg-slate-700/20 px-2 py-0.5 text-xs font-medium text-slate-300">
      <ShieldCheck className="h-3 w-3" aria-hidden="true" />
      <span>LOW</span>
    </span>
  );
}
