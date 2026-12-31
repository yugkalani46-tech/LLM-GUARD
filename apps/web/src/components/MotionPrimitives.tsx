"use client";

import React, { useEffect, useRef, useState } from "react";
import { MotionConfig, animate, useReducedMotion } from "framer-motion";

const EASE_OUT_EXPO: [number, number, number, number] = [0.16, 1, 0.3, 1];

export function MotionProvider({ children }: { children: React.ReactNode }) {
  return <MotionConfig reducedMotion="user">{children}</MotionConfig>;
}

/**
 * Smooth page transition wrapper (pure CSS keyframes — zero inline style attributes,
 * preserves strict CSP `style-src-attr 'none'`).
 */
export function PageTransition({
  children,
  className = "",
}: {
  children: React.ReactNode;
  className?: string;
}) {
  return <div className={`lg-fade-in ${className}`}>{children}</div>;
}

const DELAY_CLASS: Record<number, string> = {
  0: "lg-delay-0",
  1: "lg-delay-1",
  2: "lg-delay-2",
  3: "lg-delay-3",
};

/**
 * Staggered entrance container using pure CSS keyframes so SSR and hydration
 * emit zero inline style attributes (100% strict CSP `style-src-attr 'none'` compliant).
 */
export function StaggerReveal({
  children,
  className = "",
  delay = 0,
}: {
  children: React.ReactNode;
  className?: string;
  delay?: number;
}) {
  const step = Math.min(3, Math.max(0, Math.round(delay / 0.06)));
  return <div className={`lg-rise-in ${DELAY_CLASS[step] ?? "lg-delay-0"} ${className}`}>{children}</div>;
}

/**
 * Interactive 3D perspective tilt + cursor spotlight card.
 * Updates DOM CSSOM transform & CSS variables directly via ref inside rAF:
 * - Zero React re-renders during mouse movement
 * - Zero JSX inline style attributes (100% strict CSP `style-src-attr 'none'`)
 * - Automatically disabled when `prefers-reduced-motion` is set
 * - Pass grid span classes (e.g. `md:col-span-4`) via `wrapperClassName` so the
 *   outer perspective container participates directly in CSS Grid layout.
 */
export function TiltCard({
  children,
  className = "",
  wrapperClassName = "",
  maxTilt = 4.5,
}: {
  children: React.ReactNode;
  className?: string;
  wrapperClassName?: string;
  maxTilt?: number;
}) {
  const cardRef = useRef<HTMLDivElement | null>(null);
  const rafRef = useRef<number | null>(null);
  const prefersReduced = useReducedMotion();

  const handleMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (prefersReduced || e.pointerType === "touch" || !cardRef.current) return;
    const el = cardRef.current;
    const rect = el.getBoundingClientRect();
    const x = e.clientX - rect.left;
    const y = e.clientY - rect.top;
    const px = x / rect.width - 0.5;
    const py = y / rect.height - 0.5;

    if (rafRef.current) cancelAnimationFrame(rafRef.current);
    rafRef.current = requestAnimationFrame(() => {
      el.style.setProperty("--lg-mx", `${x}px`);
      el.style.setProperty("--lg-my", `${y}px`);
      el.style.transform = `perspective(1000px) rotateX(${(-py * maxTilt).toFixed(2)}deg) rotateY(${(px * maxTilt).toFixed(2)}deg) translateY(-2px)`;
    });
  };

  const handleLeave = () => {
    if (!cardRef.current) return;
    if (rafRef.current) cancelAnimationFrame(rafRef.current);
    cardRef.current.style.transform = "";
  };

  useEffect(() => {
    return () => {
      if (rafRef.current) cancelAnimationFrame(rafRef.current);
    };
  }, []);

  return (
    <div className={`lg-tilt-wrap min-w-0 ${wrapperClassName}`}>
      <div
        ref={cardRef}
        onPointerMove={handleMove}
        onPointerLeave={handleLeave}
        className={`lg-spotlight lg-tilt-card ${className}`}
      >
        {children}
      </div>
    </div>
  );
}

/** Cursor-tracking subtle radial spotlight wrapper without 3D tilt (for tables, panels, wide cards). */
export function SpotlightCard({
  children,
  className = "",
}: {
  children: React.ReactNode;
  className?: string;
}) {
  const ref = useRef<HTMLDivElement | null>(null);
  const prefersReduced = useReducedMotion();

  const handleMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (prefersReduced || e.pointerType === "touch" || !ref.current) return;
    const rect = ref.current.getBoundingClientRect();
    ref.current.style.setProperty("--lg-mx", `${e.clientX - rect.left}px`);
    ref.current.style.setProperty("--lg-my", `${e.clientY - rect.top}px`);
  };

  return (
    <div ref={ref} onPointerMove={handleMove} className={`lg-spotlight min-w-0 ${className}`}>
      {children}
    </div>
  );
}

/** Smooth spring-eased numerical counter for real KPI metrics (respects prefers-reduced-motion). */
export function AnimatedCounter({
  value,
  decimals = 0,
  suffix = "",
  prefix = "",
}: {
  value: number;
  decimals?: number;
  suffix?: string;
  prefix?: string;
}) {
  const prefersReduced = useReducedMotion();
  const [display, setDisplay] = useState<number>(value);
  const prevRef = useRef<number>(0);

  useEffect(() => {
    if (prefersReduced || !Number.isFinite(value)) {
      setDisplay(value);
      prevRef.current = value;
      return;
    }
    const controls = animate(prevRef.current, value, {
      duration: 0.65,
      ease: EASE_OUT_EXPO,
      onUpdate: (latest) => {
        prevRef.current = latest;
        setDisplay(latest);
      },
    });
    return () => controls.stop();
  }, [value, prefersReduced]);

  const formatted = decimals > 0 ? display.toFixed(decimals) : Math.round(display).toLocaleString();
  return (
    <span className="tabular-nums">
      {prefix}
      {formatted}
      {suffix}
    </span>
  );
}

export function SkeletonCard({ className = "" }: { className?: string }) {
  return <div className={`lg-skeleton lg-border rounded-xl border ${className}`} aria-hidden="true" />;
}
