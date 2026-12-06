import type { HTMLAttributes } from "react";

export type BadgeTone = "neutral" | "accent" | "positive" | "warning" | "danger";

export function Badge({
  className = "",
  tone = "neutral",
  ...props
}: HTMLAttributes<HTMLSpanElement> & { tone?: BadgeTone }) {
  return (
    <span
      {...props}
      className={`st-badge st-badge--${tone} ${className}`.trim()}
      data-slot="badge"
    />
  );
}
