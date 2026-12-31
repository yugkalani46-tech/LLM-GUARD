"use client";

import React from "react";

export function TableShell({
  children,
  className = "",
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      className={`gate-raised overflow-x-auto rounded-2xl border ${className}`}
    >
      <table className="w-full min-w-[680px] border-collapse text-left text-sm">
        {children}
      </table>
    </div>
  );
}

export function Th({
  children,
  className = "",
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <th
      className={`border-b border-[var(--lg-border)] bg-[var(--lg-raised)] px-4 py-3 text-[11px] font-semibold uppercase tracking-[0.1em] text-[var(--lg-text-muted)] ${className}`}
    >
      {children}
    </th>
  );
}
