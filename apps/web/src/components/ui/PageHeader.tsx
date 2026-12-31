"use client";

import React from "react";

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow?: string;
  title: string;
  description?: string;
  actions?: React.ReactNode;
}) {
  return (
    <header className="flex flex-col gap-4 border-b border-[var(--lg-border)] pb-6 sm:flex-row sm:items-end sm:justify-between">
      <div className="min-w-0 space-y-1.5">
        {eyebrow && (
          <div className="font-mono text-xs font-medium uppercase tracking-[0.14em] text-[var(--lg-brand-text)]">
            {eyebrow}
          </div>
        )}
        <h1 className="text-[28px] font-bold leading-tight text-[var(--lg-text)] sm:text-[34px]">
          {title}
        </h1>
        {description && (
          <p className="gate-measure text-sm text-[var(--lg-text-muted)] sm:text-[15px]">
            {description}
          </p>
        )}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}
