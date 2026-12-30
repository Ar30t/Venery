import { useEffect, useRef, useState } from "react";
import { useLocation } from "react-router-dom";

/**
 * Thin accent progress bar that pulses across the top on each client-side route
 * change (the familiar perceived-performance cue). Self-contained: renders
 * nothing until the first navigation, and reduced-motion hides it entirely.
 */
export default function RouteProgress() {
  const { pathname } = useLocation();
  const [tick, setTick] = useState(0);
  const first = useRef(true);

  useEffect(() => {
    if (first.current) {
      first.current = false; // skip the initial page load
      return;
    }
    setTick((t) => t + 1);
  }, [pathname]);

  if (tick === 0) return null;
  // `key` restarts the one-shot CSS animation on every navigation.
  return <div key={tick} className="vn-route-progress" aria-hidden="true" />;
}
