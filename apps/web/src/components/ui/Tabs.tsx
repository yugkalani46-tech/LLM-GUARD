"use client";

import React from "react";

export interface TabOption<T extends string> {
  id: T;
  label: string;
  count?: number;
  icon?: React.ComponentType<{ className?: string }>;
}

export function Tabs<T extends string>({
  items,
  value,
  onChange,
  ariaLabel,
  idPrefix = "gate-tab",
}: {
  items: TabOption<T>[];
  value: T;
  onChange: (next: T) => void;
  ariaLabel: string;
  idPrefix?: string;
}) {
  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className="inline-flex max-w-full flex-wrap items-center gap-1 rounded-xl border border-[var(--lg-border)] bg-[var(--lg-raised)] p-1"
    >
      {items.map((item, idx) => {
        const selected = item.id === value;
        const Icon = item.icon;
        return (
          <button
            key={item.id}
            id={`${idPrefix}-${item.id}`}
            type="button"
            role="tab"
            aria-selected={selected}
            tabIndex={selected ? 0 : -1}
            onClick={() => onChange(item.id)}
            onKeyDown={(e) => {
              let nextIdx: number | null = null;
              if (e.key === "ArrowRight") nextIdx = (idx + 1) % items.length;
              else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + items.length) % items.length;
              else if (e.key === "Home") nextIdx = 0;
              else if (e.key === "End") nextIdx = items.length - 1;
              if (nextIdx === null) return;
              e.preventDefault();
              const next = items[nextIdx];
              onChange(next.id);
              document.getElementById(`${idPrefix}-${next.id}`)?.focus();
            }}
            className={`inline-flex h-8 items-center gap-1.5 rounded-lg px-3 text-xs font-semibold transition-all duration-150 cursor-pointer ${
              selected
                ? "bg-[var(--lg-surface)] text-[var(--lg-text)] shadow-sm ring-1 ring-[var(--lg-border-strong)]"
                : "text-[var(--lg-text-muted)] hover:text-[var(--lg-text)]"
            }`}
          >
            {Icon && <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />}
            <span>{item.label}</span>
            {typeof item.count === "number" && (
              <span className="rounded-md bg-[var(--lg-brand-soft)] px-1.5 py-0.5 font-mono text-[10px] text-[var(--lg-brand-text)]">
                {item.count}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}
