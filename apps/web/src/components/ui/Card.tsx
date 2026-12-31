"use client";

import React from "react";

export type CardDepth = "flat" | "raised" | "floating";

const DEPTH_CLASSES: Record<CardDepth, string> = {
  flat: "gate-flat",
  raised: "gate-raised",
  floating: "gate-floating",
};

export function Card({
  depth = "raised",
  className = "",
  children,
}: {
  depth?: CardDepth;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <div className={`rounded-2xl border p-5 sm:p-6 ${DEPTH_CLASSES[depth]} ${className}`}>
      {children}
    </div>
  );
}

/**
 * Interactive card with crisp pure-CSS hover lift, border brighten, and shadow depth.
 * Zero JS inline style mutations — 100% reliable under strict CSP (`style-src-attr 'none'`).
 */
export function InteractiveCard({
  depth = "raised",
  wrapperClassName = "",
  className = "",
  children,
}: {
  depth?: CardDepth;
  maxTilt?: number;
  wrapperClassName?: string;
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <div className={`lg-tilt-wrap min-w-0 ${wrapperClassName}`}>
      <div
        className={`lg-tilt-card rounded-2xl border p-5 sm:p-6 ${DEPTH_CLASSES[depth]} ${className}`}
      >
        {children}
      </div>
    </div>
  );
}
