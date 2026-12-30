// Canonical severity pill. The color + leading glyph (non-color a11y cue) come
// from the global `.finding-severity-pill.severity-*` rules in App.css, so this
// renders identically on every route. Use this instead of hand-inlining the class
// with ad-hoc, divergent severity normalization.

const KNOWN = new Set(["critical", "high", "medium", "low", "info"]);

/** Normalize an arbitrary API severity string to a known band (case-insensitive). */
export function normalizeSeverity(severity: string | null | undefined): string {
  const s = (severity ?? "").trim().toLowerCase();
  return KNOWN.has(s) ? s : "info";
}

export default function SeverityPill({
  severity,
  className,
}: {
  severity: string | null | undefined;
  className?: string;
}) {
  const band = normalizeSeverity(severity);
  return (
    <span className={`finding-severity-pill severity-${band}${className ? ` ${className}` : ""}`}>
      {band}
    </span>
  );
}
