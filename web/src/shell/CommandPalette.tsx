import { useCallback, useEffect, useMemo, useRef, useState, type RefObject } from "react";
import { useNavigate } from "react-router-dom";
import { useModalA11y } from "../components/useModalA11y";
import { GlyphSearch } from "./glyphs";

type Command = { id: string; label: string; hint: string; to: string; keywords: string };

// Static nav/action registry. Mirrors the router in App.tsx + the shell nav.
const COMMANDS: Command[] = [
  { id: "home", label: "Overview", hint: "Findings, posture and scans", to: "/home", keywords: "home landing posture start" },
  { id: "penthound", label: "Penthound", hint: "Autonomous pentest", to: "/penthound", keywords: "scan pentest dashboard attack runs" },
  { id: "new-scan", label: "New scan", hint: "Start a pentest", to: "/scan/new", keywords: "run start pentest target penthound" },
  { id: "lymer", label: "Lymer", hint: "Threat modeling", to: "/lymer", keywords: "stride threat model design" },
  { id: "reports", label: "Reports", hint: "Findings & posture", to: "/reports", keywords: "findings posture score rollup" },
  { id: "integrations", label: "Integrations", hint: "Penthound integrations", to: "/integrations", keywords: "defectdojo connect export" },
  { id: "settings", label: "Settings", hint: "LLM, Git, cost & integrations", to: "/settings", keywords: "config llm api key cost git" },
];

/**
 * ⌘K / Ctrl+K command palette for instant suite-wide navigation. Self-contained:
 * owns its open state via the global hotkey and a `vn:cmdk` window event (the
 * topbar trigger dispatches that). Renders nothing until opened, so it can't
 * affect any surface's layout or logic.
 */
export default function CommandPalette() {
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [query, setQuery] = useState("");
  const [active, setActive] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);
  const panelRef = useRef<HTMLDivElement>(null);

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return COMMANDS;
    return COMMANDS.filter(
      (c) =>
        c.label.toLowerCase().includes(q) ||
        c.hint.toLowerCase().includes(q) ||
        c.keywords.includes(q)
    );
  }, [query]);

  const close = useCallback(() => {
    setOpen(false);
    setQuery("");
    setActive(0);
  }, []);

  // Escape, focus trap, focus-into-dialog, focus restore to the trigger, and
  // body-scroll lock — the same contract every other dialog in the app uses.
  useModalA11y(open, panelRef as RefObject<HTMLElement | null>, close);

  // Global open hotkey (⌘K / Ctrl+K) + custom event from the topbar trigger.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && (e.key === "k" || e.key === "K")) {
        e.preventDefault();
        setOpen((o) => !o);
      }
    };
    const onOpenEvent = () => setOpen(true);
    window.addEventListener("keydown", onKey);
    window.addEventListener("vn:cmdk", onOpenEvent);
    return () => {
      window.removeEventListener("keydown", onKey);
      window.removeEventListener("vn:cmdk", onOpenEvent);
    };
  }, []);

  // Reset the highlighted row on open; useModalA11y moves focus into the panel
  // (its first focusable is the search input).
  useEffect(() => {
    if (open) setActive(0);
  }, [open]);

  // Keep the active index in range as results shrink.
  useEffect(() => {
    setActive((a) => Math.min(a, Math.max(0, results.length - 1)));
  }, [results.length]);

  if (!open) return null;

  const go = (c: Command | undefined) => {
    if (!c) return;
    navigate(c.to);
    close();
  };

  const onInputKey = (e: React.KeyboardEvent) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      setActive((a) => Math.min(a + 1, results.length - 1));
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      setActive((a) => Math.max(a - 1, 0));
    } else if (e.key === "Enter") {
      e.preventDefault();
      go(results[active]);
    } else if (e.key === "Escape") {
      e.preventDefault();
      close();
    }
  };

  return (
    <div className="cmdk-backdrop" onClick={close}>
      <div
        className="cmdk-panel"
        ref={panelRef}
        tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="cmdk-input-row">
          <span className="cmdk-input-icon" aria-hidden>
            <GlyphSearch />
          </span>
          <input
            ref={inputRef}
            className="cmdk-input"
            placeholder="Jump to a module or action…"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={onInputKey}
            aria-label="Search commands"
            role="combobox"
            aria-expanded={results.length > 0}
            aria-controls="cmdk-listbox"
            aria-activedescendant={results[active] ? `cmdk-opt-${results[active].id}` : undefined}
          />
          <kbd className="cmdk-esc">esc</kbd>
        </div>
        <div className="cmdk-list" id="cmdk-listbox" role="listbox" aria-label="Commands">
          {results.length === 0 ? (
            <div className="cmdk-empty">No matches</div>
          ) : (
            results.map((c, i) => (
              <button
                key={c.id}
                id={`cmdk-opt-${c.id}`}
                type="button"
                role="option"
                aria-selected={i === active}
                className={`cmdk-item${i === active ? " cmdk-item--active" : ""}`}
                onMouseEnter={() => setActive(i)}
                onClick={() => go(c)}
              >
                <span className="cmdk-item__label">{c.label}</span>
                <span className="cmdk-item__hint">{c.hint}</span>
              </button>
            ))
          )}
        </div>
      </div>
    </div>
  );
}
