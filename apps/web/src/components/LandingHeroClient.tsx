"use client";

import React, { useState } from "react";
import Link from "next/link";
import { ArrowRight, FlaskConical, LayoutDashboard } from "lucide-react";
import { GATE_SAMPLES, Gate3DHero, type GateSample } from "@/components/Gate3DHero";

export function LandingHeroClient() {
  const [selected, setSelected] = useState<GateSample>(GATE_SAMPLES[0]);

  return (
    <section className="gate-hero-shell px-6 py-10 sm:px-10 sm:py-14 lg:px-14 lg:py-16">
      {/* Perspective grid ONLY inside the hero, fading smoothly toward the horizon */}
      <div className="gate-hero-grid" aria-hidden="true" />

      <div className="relative z-10 grid items-center gap-12 lg:grid-cols-12">
        <div className="min-w-0 space-y-6 lg:col-span-6">
          <p className="font-mono text-xs font-medium uppercase tracking-[0.16em] text-[var(--lg-brand-text)]">
            LLM Security Firewall · The Gate
          </p>

          <h1 className="gate-hero-title text-[var(--lg-text)]">
            Every prompt passes the gate.
          </h1>

          <p className="gate-measure text-base text-[var(--lg-text-muted)] sm:text-[17px]">
            Inspect inputs, outputs, and structured tool calls before they reach your model or your users. Deterministic policy layers, multilingual analysis, redacted audit trails, and reproducible red-team evaluation.
          </p>

          <div className="flex flex-wrap items-center gap-3 pt-2">
            <Link
              href="/playground"
              className="lg-btn-primary inline-flex h-11 items-center gap-2 rounded-lg px-5 text-sm font-semibold"
            >
              <FlaskConical className="h-4 w-4" aria-hidden="true" />
              <span>Test in Playground</span>
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </Link>
            <Link
              href="/dashboard"
              className="lg-btn-secondary inline-flex h-11 items-center gap-2 rounded-lg border px-5 text-sm font-medium"
            >
              <LayoutDashboard className="h-4 w-4" aria-hidden="true" />
              <span>Open Console</span>
            </Link>
          </div>
        </div>

        <div className="min-w-0 lg:col-span-6">
          <Gate3DHero sample={selected} onSelectSample={setSelected} />
        </div>
      </div>
    </section>
  );
}
