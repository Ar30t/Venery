import { useEffect, useState } from "react";

function prefersReduced(): boolean {
  return (
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches
  );
}

/**
 * Ease-out count-up for headline numbers. Returns `null` until `target` is
 * non-null (so callers can fall back to the raw value), otherwise the current
 * animated integer. Honors prefers-reduced-motion (settles instantly) and
 * cleans up its rAF on unmount / target change.
 *
 * Shared by Reports and the Penthound dashboard.
 */
export function useCountUp(target: number | null, active = true): number | null {
  const [n, setN] = useState(0);
  useEffect(() => {
    if (target == null) return;
    if (!active || prefersReduced()) {
      setN(target);
      return;
    }
    let raf = 0;
    const t0 = performance.now();
    const dur = 900;
    const tick = (now: number) => {
      const p = Math.min(1, (now - t0) / dur);
      const e = 1 - Math.pow(1 - p, 3); // easeOutCubic
      setN(Math.round(target * e));
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [target, active]);
  return target == null ? null : n;
}
