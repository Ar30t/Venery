import { useEffect, useState } from "react";

export type ThemePref = "system" | "light" | "dark";

// Also read by the inline script in index.html, which sets data-mode before first paint.
const KEY = "venery-theme";
const NEXT: Record<ThemePref, ThemePref> = { system: "light", light: "dark", dark: "system" };

function readPref(): ThemePref {
  try {
    const saved = localStorage.getItem(KEY);
    return saved === "light" || saved === "dark" ? saved : "system";
  } catch {
    return "system"; // storage blocked (private mode / policy)
  }
}

function savePref(pref: ThemePref) {
  try {
    if (pref === "system") localStorage.removeItem(KEY);
    else localStorage.setItem(KEY, pref);
  } catch {
    // Storage blocked: the choice still applies until reload.
  }
}

/** Light/dark preference. "system" follows the OS live; other tabs stay in sync. */
export function useTheme() {
  const [pref, setPref] = useState<ThemePref>(readPref);

  useEffect(() => {
    const os = window.matchMedia("(prefers-color-scheme: dark)");
    const apply = () => {
      const mode = pref === "system" ? (os.matches ? "dark" : "light") : pref;
      document.documentElement.setAttribute("data-mode", mode);
    };
    apply();
    os.addEventListener("change", apply);
    return () => os.removeEventListener("change", apply);
  }, [pref]);

  useEffect(() => {
    const onStorage = (e: StorageEvent) => {
      if (e.key === KEY || e.key === null) setPref(readPref());
    };
    window.addEventListener("storage", onStorage);
    return () => window.removeEventListener("storage", onStorage);
  }, []);

  const next = NEXT[pref];
  const cycle = () => {
    savePref(next);
    setPref(next);
  };
  return { pref, next, cycle };
}
