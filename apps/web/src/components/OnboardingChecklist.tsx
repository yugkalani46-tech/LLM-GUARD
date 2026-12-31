"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { ArrowRight, CheckCircle2, Circle, X } from "lucide-react";
import { apiFetch } from "@/lib/api";

export function OnboardingChecklist({ eventsTotal }: { eventsTotal: number }) {
  const [dismissed, setDismissed] = useState(true);
  const [hasKey, setHasKey] = useState(false);
  const [viewedEvent, setViewedEvent] = useState(false);

  useEffect(() => {
    try {
      setDismissed(window.localStorage.getItem("lg_onboarding_dismissed") === "1");
      setViewedEvent(window.localStorage.getItem("lg_viewed_event") === "1");
    } catch {
      setDismissed(false);
    }
    apiFetch<{ items: Array<{ revoked_at?: string | null }> }>("/v1/api-keys")
      .then((res) => {
        setHasKey(res.items.some((k) => !k.revoked_at));
      })
      .catch(() => {});
  }, []);

  if (dismissed) return null;

  const steps = [
    {
      done: hasKey,
      label: "Create a scoped API key",
      detail: "Generate a workspace key hashed with SHA-256.",
      href: "/settings",
      cta: "Go to Settings",
    },
    {
      done: eventsTotal > 0,
      label: "Send your first inspected request",
      detail: "Test a prompt in the Playground or hit /v1/guard/chat.",
      href: "/playground",
      cta: "Open Playground",
    },
    {
      done: viewedEvent || eventsTotal > 0,
      label: "Inspect the logged event",
      detail: "Verify matched rules, severity, and review actions.",
      href: "/events",
      cta: "View Events",
    },
  ];

  const completed = steps.filter((s) => s.done).length;
  if (completed === steps.length) return null;

  return (
    <section
      aria-label="Getting started checklist"
      className="gate-raised rounded-2xl border p-5"
    >
      <div className="flex items-start justify-between gap-4">
        <div>
          <p className="font-mono text-[10px] font-semibold uppercase tracking-[0.14em] text-[var(--lg-brand-text)]">
            Onboarding · {completed}/{steps.length} complete
          </p>
          <h2 className="mt-1 text-base font-semibold text-[var(--lg-text)]">
            Get your first prompt through the gate
          </h2>
        </div>
        <button
          type="button"
          onClick={() => {
            setDismissed(true);
            try {
              window.localStorage.setItem("lg_onboarding_dismissed", "1");
            } catch {
              // ignore
            }
          }}
          aria-label="Dismiss onboarding checklist"
          className="rounded-lg p-1 text-[var(--lg-text-muted)] hover:bg-[var(--lg-raised)] hover:text-[var(--lg-text)] cursor-pointer"
        >
          <X className="h-4 w-4" aria-hidden="true" />
        </button>
      </div>

      <ol className="mt-4 grid gap-3 md:grid-cols-3">
        {steps.map((s) => (
          <li
            key={s.label}
            className="flex flex-col justify-between gap-3 rounded-xl border border-[var(--lg-border)] bg-[var(--lg-raised)] p-4"
          >
            <div className="flex items-start gap-2.5">
              {s.done ? (
                <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-[var(--lg-allow)]" aria-hidden="true" />
              ) : (
                <Circle className="mt-0.5 h-4 w-4 shrink-0 text-[var(--lg-text-subtle)]" aria-hidden="true" />
              )}
              <div className="min-w-0">
                <div className={`text-xs font-semibold ${s.done ? "line-through text-[var(--lg-text-muted)]" : "text-[var(--lg-text)]"}`}>
                  {s.label}
                </div>
                <p className="mt-0.5 text-xs text-[var(--lg-text-muted)]">{s.detail}</p>
              </div>
            </div>
            {!s.done && (
              <Link
                href={s.href}
                className="inline-flex items-center gap-1 text-xs font-semibold text-[var(--lg-brand-text)] hover:underline"
              >
                <span>{s.cta}</span>
                <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
              </Link>
            )}
          </li>
        ))}
      </ol>
    </section>
  );
}
