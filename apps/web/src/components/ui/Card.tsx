"use client";

import React, { useEffect, useRef } from "react";
import { useReducedMotion } from "framer-motion";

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
 * Interactive 4-degree tilt card with cursor-following light.
 * Uses CSSOM setProperty + rAF (zero inline style attributes, disabled on touch & reduced motion).
 */
export function InteractiveCard({
  depth = "raised",
  maxTilt = 4,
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
  const ref = useRef<HTMLDivElement | null>(null);
  const rafRef = useRef<number | null>(null);
  const prefersReduced = useReducedMotion();

  const handleMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (prefersReduced || e.pointerType === "touch" || !ref.current) return;
    const el = ref.current;
    const rect = el.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    const px = x / rect.width - 0.5;
    const py = y / rect.height - 0.5;
    if (rafRef.current) cancelAnimationFrame(rafRef.current);
    rafRef.current = requestAnimationFrame(() => {
      el.style.setProperty("--lg-mx", `${x}px`);
      el.style.setProperty("--lg-my", `${y}px`);
      el.style.transform = `perspective(1000px) rotateX(${(-py * maxTilt).toFixed(2)}deg) rotateY(${(px * maxTilt).toFixed(2)}deg) translateY(-4px)`;
    });
  };

  const handleLeave = () => {
    if (!ref.current) return;
    if (rafRef.current) cancelAnimationFrame(rafRef.current);
    ref.current.style.transform = "";
  };

  useEffect(() => {
    return () => {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
    };
  }, []);

  return (
    <div className={`lg-tilt-wrap min-w-0 ${wrapperClassName}`}>
      <div
        ref={ref}
        onPointerMove={handleMove}
        onPointerLeave={handleLeave}
        className={`lg-spotlight lg-tilt-card rounded-2xl border p-5 sm:p-6 ${DEPTH_CLASSES[depth]} ${className}`}
      >
        {children}
      </div>
    </div>
  );
}
