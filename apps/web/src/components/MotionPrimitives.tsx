"use client";

import React from "react";
import { MotionConfig } from "framer-motion";

export function MotionProvider({ children }: { children: React.ReactNode }) {
  return <MotionConfig reducedMotion="user">{children}</MotionConfig>;
}

// Pure CSS keyframe entrance avoids SSR inline `style="opacity:0"` attributes so strict CSP
// (`style-src-attr 'none'`) remains intact across every route without console violations.
export function PageTransition({ children, className = "" }: { children: React.ReactNode; className?: string }) {
  return <div className={`lg-fade-in ${className}`}>{children}</div>;
}

export function PanelReveal({
  children,
  className = "",
}: {
  children: React.ReactNode;
  delay?: number;
  className?: string;
}) {
  return <div className={`lg-fade-in ${className}`}>{children}</div>;
}

export function SkeletonCard({ className = "" }: { className?: string }) {
  return <div className={`lg-skeleton rounded-xl border border-[#1F2630] bg-[#10141A] ${className}`} aria-hidden="true" />;
}
