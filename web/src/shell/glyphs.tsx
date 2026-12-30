// Shared line-glyph set for the Venery shell + Settings. Single source of truth so
// the Settings integration cards render the SAME crisp per-module icons an operator
// already recognizes from the top navigation (previously Settings used crude 2-letter
// text monograms, breaking coherence). 24×24, 1.6 stroke, currentColor, decorative.

// Venery mark: a V with antlers.
export function BrandMark({ size = 30 }: { size?: number }) {
  return (
    <svg className="brand-mark" viewBox="0 0 32 32" width={size} height={size} fill="none" aria-hidden>
      <path
        d="M6 5v8l10 14L26 13V5M6 10 2 6m4 7 5-5m15 2 4-4m-4 7-5-5"
        stroke="currentColor"
        strokeWidth="2.3"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    </svg>
  );
}

function LineGlyph({ d }: { d: string }) {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" fill="none" aria-hidden>
      <path d={d} stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export const GlyphGrid = () => <LineGlyph d="M3 3h7v7H3zm11 0h7v7h-7zM3 14h7v7H3zm11 0h7v7h-7z" />;
export const GlyphSearch = () => <LineGlyph d="M20 20l-5-5m2-5a7 7 0 1 1-14 0 7 7 0 0 1 14 0" />;
export const GlyphShield = () => (
  <LineGlyph d="m12 3 8 3v5c0 5-4 8-8 10-4-2-8-5-8-10V6zM8 12l3 3 5-6" />
);
export const GlyphPulse = () => <LineGlyph d="M2 12h5l3-8 4 16 3-8h5" />;
export const GlyphCheck = () => <LineGlyph d="m5 12 4 4L19 6" />;
export const GlyphArrow = () => <LineGlyph d="m9 5 7 7-7 7" />;
export const GlyphGlobe = () => (
  <LineGlyph d="M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0M3 12h18M12 3c5 5 5 13 0 18-5-5-5-13 0-18" />
);
export const GlyphEye = () => (
  <LineGlyph d="M2 12c5-9 15-9 20 0-5 9-15 9-20 0m13 0a3 3 0 1 1-6 0 3 3 0 0 1 6 0" />
);

export function GlyphGear() {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" fill="none" aria-hidden>
      <circle cx="12" cy="12" r="3.2" stroke="currentColor" strokeWidth="1.6" />
      <path
        d="M12 2.5v3M12 18.5v3M21.5 12h-3M5.5 12h-3M18.7 5.3l-2.1 2.1M7.4 16.6l-2.1 2.1M18.7 18.7l-2.1-2.1M7.4 7.4 5.3 5.3"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
      />
    </svg>
  );
}

// Penthound = crosshair on a target.
export function GlyphTarget() {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" fill="none" aria-hidden>
      <circle cx="12" cy="12" r="7" stroke="currentColor" strokeWidth="1.6" />
      <path d="M12 2v5M12 17v5M2 12h5M17 12h5" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
      <circle cx="12" cy="12" r="1.4" fill="currentColor" />
    </svg>
  );
}

// Theme switch: sun, moon, and a half-filled disc for "follow the system".
export function GlyphTheme({ pref }: { pref: "system" | "light" | "dark" }) {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" fill="none" aria-hidden>
      {pref === "light" && (
        <>
          <circle cx="12" cy="12" r="4" stroke="currentColor" strokeWidth="1.6" />
          <path
            d="M12 3v2M12 19v2M3 12h2M19 12h2M5.6 5.6 7 7M17 17l1.4 1.4M18.4 5.6 17 7M7 17l-1.4 1.4"
            stroke="currentColor"
            strokeWidth="1.6"
            strokeLinecap="round"
          />
        </>
      )}
      {pref === "dark" && (
        <path
          d="M19.5 14.2A8 8 0 0 1 9.8 4.5a8 8 0 1 0 9.7 9.7Z"
          stroke="currentColor"
          strokeWidth="1.6"
          strokeLinejoin="round"
        />
      )}
      {pref === "system" && (
        <>
          <circle cx="12" cy="12" r="8" stroke="currentColor" strokeWidth="1.6" />
          <path d="M12 4a8 8 0 0 1 0 16Z" fill="currentColor" />
        </>
      )}
    </svg>
  );
}

export function GlyphDoc() {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" fill="none" aria-hidden>
      <path d="M6 3h7l5 5v13H6V3Z" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" />
      <path d="M13 3v5h5" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" />
      <path d="M9 13h6M9 16h6" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
    </svg>
  );
}

// Threat model = data-flow graph: nodes joined by flows across a boundary.
export function GlyphGraph() {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" fill="none" aria-hidden>
      <path
        d="M7 6.5 12 11M12 11l5-4.5M12 11v5"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
      />
      <circle cx="6" cy="5.5" r="2.4" stroke="currentColor" strokeWidth="1.6" />
      <circle cx="18" cy="5.5" r="2.4" stroke="currentColor" strokeWidth="1.6" />
      <circle cx="12" cy="18" r="2.4" stroke="currentColor" strokeWidth="1.6" />
      <circle cx="12" cy="10.5" r="1.4" fill="currentColor" />
    </svg>
  );
}

// ── Settings-specific glyphs ──────────────────────────────────────────────
// LLM & Git core: a processor die — "the model that powers the suite".
export function GlyphCpu() {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" fill="none" aria-hidden>
      <rect x="7" y="7" width="10" height="10" rx="2" stroke="currentColor" strokeWidth="1.6" />
      <rect x="10.25" y="10.25" width="3.5" height="3.5" rx="1" fill="currentColor" opacity=".7" />
      <path
        d="M9.5 3.5v2M12 3.5v2M14.5 3.5v2M9.5 18.5v2M12 18.5v2M14.5 18.5v2M3.5 9.5h2M3.5 12h2M3.5 14.5h2M18.5 9.5h2M18.5 12h2M18.5 14.5h2"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
      />
    </svg>
  );
}

// Custom models: stacked layers — a registry of model definitions.
export function GlyphModel() {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" fill="none" aria-hidden>
      <path d="M12 3 21 8l-9 5-9-5 9-5Z" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" />
      <path
        d="M3.5 12 12 17l8.5-5M3.5 16 12 21l8.5-5"
        stroke="currentColor"
        strokeWidth="1.6"
        strokeLinecap="round"
        strokeLinejoin="round"
        opacity=".55"
      />
    </svg>
  );
}

// Danger zone: warning triangle (replaces the bare "!" text glyph).
export function GlyphWarning() {
  return (
    <svg viewBox="0 0 24 24" width="18" height="18" fill="none" aria-hidden>
      <path d="M12 4 21 19H3L12 4Z" stroke="currentColor" strokeWidth="1.6" strokeLinejoin="round" />
      <path d="M12 10v4" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" />
      <circle cx="12" cy="16.4" r="0.95" fill="currentColor" />
    </svg>
  );
}
