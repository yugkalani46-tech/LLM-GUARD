"use client";

import React from "react";

export const Label = React.forwardRef<HTMLLabelElement, React.LabelHTMLAttributes<HTMLLabelElement>>(
  function Label({ className = "", ...rest }, ref) {
    return (
      <label
        ref={ref}
        className={`block text-xs font-medium text-[var(--lg-text-secondary)] ${className}`}
        {...rest}
      />
    );
  }
);

export const Input = React.forwardRef<HTMLInputElement, React.InputHTMLAttributes<HTMLInputElement>>(
  function Input({ className = "", ...rest }, ref) {
    return (
      <input
        ref={ref}
        className={`lg-input h-10 w-full rounded-lg border px-3 text-sm disabled:cursor-not-allowed disabled:opacity-55 ${className}`}
        {...rest}
      />
    );
  }
);

export const Textarea = React.forwardRef<
  HTMLTextAreaElement,
  React.TextareaHTMLAttributes<HTMLTextAreaElement>
>(function Textarea({ className = "", ...rest }, ref) {
  return (
    <textarea
      ref={ref}
      className={`lg-input w-full rounded-lg border px-3 py-2.5 text-sm leading-relaxed disabled:cursor-not-allowed disabled:opacity-55 ${className}`}
      {...rest}
    />
  );
});

export const Select = React.forwardRef<HTMLSelectElement, React.SelectHTMLAttributes<HTMLSelectElement>>(
  function Select({ className = "", ...rest }, ref) {
    return (
      <select
        ref={ref}
        className={`lg-input h-10 w-full rounded-lg border px-3 text-sm disabled:cursor-not-allowed disabled:opacity-55 ${className}`}
        {...rest}
      />
    );
  }
);

export function FieldError({ message }: { message?: string | null }) {
  if (!message) return null;
  return (
    <p role="alert" className="mt-1.5 text-xs font-medium text-[var(--lg-block-fg)]">
      {message}
    </p>
  );
}
