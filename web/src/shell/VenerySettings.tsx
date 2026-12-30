import {
  FormEvent,
  useEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { api } from "../api";
import { confirmDialog } from "../components/ConfirmDialog";
import ModelsCard from "./ModelsCard";
import { GlyphCpu, GlyphWarning } from "./glyphs";
import "./settings.css";

// Platform-wide settings shared by every Venery module (Penthound, Lymer):
// the LLM the agents call and the Git token used to fetch private repos.
//
// Layout: a sticky, grouped section rail (scroll-spy) on the left + a single
// readable content column on the right.

// "configured" means stored, not verified.
type CardStatus = "off" | "configured";
const STATUS_LABEL: Record<CardStatus, string> = {
  off: "Not configured",
  configured: "Configured",
};

// Topbar is 58px (shell.css --vn-topbar-h); offset scroll-spy + jump anchors below it.
const TOPBAR_OFFSET = 72;

export default function VenerySettings() {
  const [penthoundLlm, setPenthoundLlm] = useState("");
  const [llmApiKey, setLlmApiKey] = useState("");
  const [llmApiBase, setLlmApiBase] = useState("");
  const [llmInCost, setLlmInCost] = useState("");
  const [llmOutCost, setLlmOutCost] = useState("");
  const [gitPat, setGitPat] = useState("");
  const [hasKey, setHasKey] = useState(false);
  const [hasGitPat, setHasGitPat] = useState(false);

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [llmError, setLlmError] = useState<string>();
  const [clearing, setClearing] = useState(false);
  const [clearError, setClearError] = useState<string>();
  const [cleared, setCleared] = useState<string | null>(null);

  // Snapshot of the saved non-secret fields: the baseline for dirty-state and Cancel.
  const snapLlm = useRef("");

  useEffect(() => {
    api
      .getConfig()
      .then((c) => {
        setPenthoundLlm(c.penthound_llm || "");
        setLlmApiBase(c.llm_api_base || "");
        setLlmInCost(c.penthound_llm_input_cost || "");
        setLlmOutCost(c.penthound_llm_output_cost || "");
        setHasKey(c.has_api_key);
        setHasGitPat(c.has_git_pat);
        snapLlm.current = JSON.stringify({
          penthoundLlm: c.penthound_llm || "",
          llmApiBase: c.llm_api_base || "",
          llmInCost: c.penthound_llm_input_cost || "",
          llmOutCost: c.penthound_llm_output_cost || "",
        });
      })
      .catch((e) => setLlmError(e instanceof Error ? e.message : "Failed to load config"))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    if (!cleared) return;
    // Destructive confirmation lingers longer than a routine save.
    const t = window.setTimeout(() => setCleared(null), 10000);
    return () => window.clearTimeout(t);
  }, [cleared]);

  // Clear the transient "saved" flag after a few seconds.
  useEffect(() => {
    if (!saved) return;
    const t = window.setTimeout(() => setSaved(false), 4000);
    return () => window.clearTimeout(t);
  }, [saved]);

  const llmDirty =
    !loading &&
    (JSON.stringify({ penthoundLlm, llmApiBase, llmInCost, llmOutCost }) !== snapLlm.current ||
      Boolean(llmApiKey) ||
      Boolean(gitPat));
  // Drives the rail + header chip.
  const llmStatus: CardStatus =
    penthoundLlm.trim() && (hasKey || llmApiKey.trim()) ? "configured" : "off";

  async function handleClearReports() {
    const ok = await confirmDialog({
      title: "Clear all reports?",
      body:
        "This permanently deletes every finding and asset from the shared store " +
        "(~/.penthound/venery.db). Findings already pushed to DefectDojo will remain there. " +
        "This cannot be undone.",
      action: "Clear all reports",
    });
    if (!ok) return;
    setClearError(undefined);
    setCleared(null);
    setClearing(true);
    try {
      const res = await api.clearReports();
      setCleared(`Cleared ${res.findings} finding(s) and ${res.assets} asset(s).`);
    } catch (e) {
      setClearError(e instanceof Error ? e.message : "Failed to clear reports");
    } finally {
      setClearing(false);
    }
  }

  // Secrets are keep-on-blank: callers omit them unless the user typed a new value.
  async function save(body: Record<string, string | undefined>) {
    setLlmError(undefined);
    setSaved(false);
    setSaving(true);
    try {
      await api.updateConfig(body);
      setSaved(true);
      return true;
    } catch (err) {
      setLlmError(err instanceof Error ? err.message : "Save failed");
      return false;
    } finally {
      setSaving(false);
    }
  }

  async function handleSaveLlm(e: FormEvent) {
    e.preventDefault();
    const ok = await save({
      penthound_llm: penthoundLlm || undefined,
      llm_api_key: llmApiKey || undefined,
      // Base URL is an echoed, optional override — send "" (not undefined) when cleared so
      // the server drops it. undefined would omit the field and keep the stored value.
      llm_api_base: llmApiBase,
      penthound_llm_input_cost: llmInCost,
      penthound_llm_output_cost: llmOutCost,
      penthound_git_pat: gitPat || undefined,
    });
    if (!ok) return;
    if (llmApiKey) setHasKey(true);
    if (gitPat) setHasGitPat(true);
    setLlmApiKey("");
    setGitPat("");
    snapLlm.current = JSON.stringify({ penthoundLlm, llmApiBase, llmInCost, llmOutCost });
  }

  // Explicitly revoke the stored Git token. The input starts empty (the secret is
  // never echoed), so a blank field can't mean "clear" — a normal save keeps it.
  // The server clears PENTHOUND_GIT_PAT only on an empty string, so send that here.
  async function handleClearGitPat() {
    if (!hasGitPat || saving) return;
    const ok = await save({ penthound_git_pat: "" });
    if (!ok) return;
    setHasGitPat(false);
    setGitPat("");
  }

  function resetLlm() {
    setLlmApiKey("");
    setGitPat("");
    const s = safeParse(snapLlm.current, {
      penthoundLlm,
      llmApiBase,
      llmInCost,
      llmOutCost,
    });
    setPenthoundLlm(s.penthoundLlm);
    setLlmApiBase(s.llmApiBase);
    setLlmInCost(s.llmInCost);
    setLlmOutCost(s.llmOutCost);
    setLlmError(undefined);
  }

  // Grouped section rail: required → destructive. One data source feeds both the
  // desktop sidebar and the mobile sticky strip (via responsive CSS).
  const railGroups: RailGroup[] = [
    {
      id: "platform",
      label: "Platform core",
      items: [
        { anchor: "card-llm", label: "LLM & Git", status: llmStatus },
        { anchor: "card-models", label: "Custom models" },
      ],
    },
    {
      id: "data",
      label: "Data",
      items: [{ anchor: "card-danger", label: "Danger zone", danger: true }],
    },
  ];

  const anchors = useMemo(
    () => railGroups.flatMap((g) => g.items.map((i) => i.anchor)),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [],
  );
  const spy = useScrollSpy(anchors, TOPBAR_OFFSET, !loading);
  const activeAnchor = spy ?? anchors[0];

  return (
    <section className="card settings-page vn-settings">

      <header className="settings-header settings-animate settings-animate--1">
        <div className="settings-header__top">
          <h1>Platform settings</h1>
        </div>
        <p>
          Shared by every Venery module. The model powers Lymer and Penthound; the Git
          token is used to fetch private repositories. Stored in{" "}
          <code>~/.penthound/cli-config.json</code> on the server.
        </p>
      </header>

      {/* Cleared-reports confirmation is global (no owning card after a clear). */}
      <div
        className="settings-toast-stack"
        aria-live="polite"
        style={{ minHeight: cleared ? undefined : 0, marginBottom: cleared ? undefined : 0 }}
      >
        {cleared && (
          <div className="settings-alert settings-alert--success settings-animate" role="status">
            {cleared}
          </div>
        )}
      </div>

      {loading ? (
        <div className="settings-panel settings-panel--skeleton" aria-hidden>
          <div className="skeleton skeleton--title" />
          <div className="skeleton skeleton--input" />
          <div className="skeleton skeleton--input" />
        </div>
      ) : (
        <div className="settings-layout">
          {/* ── Sticky grouped section rail (scroll-spy) ─────────────── */}
          <aside className="settings-rail" aria-label="Settings sections">
            <nav className="settings-rail__inner">
              {railGroups.map((g) => (
                <div key={g.id} className="settings-rail__group">
                  <span className="settings-rail__group-title">{g.label}</span>
                  {g.items.map((it) => {
                    const variant = it.danger ? "danger" : it.status ?? "muted";
                    const active = activeAnchor === it.anchor;
                    return (
                      <a
                        key={it.anchor}
                        href={`#${it.anchor}`}
                        className={`settings-rail__item${active ? " is-active" : ""}`}
                        aria-current={active ? "true" : undefined}
                      >
                        <span className={`settings-rail__dot settings-rail__dot--${variant}`} aria-hidden />
                        <span className="settings-rail__label">{it.label}</span>
                        {it.status && (
                          <span className="settings-rail__state">{STATUS_LABEL[it.status]}</span>
                        )}
                      </a>
                    );
                  })}
                </div>
              ))}
            </nav>
          </aside>

          {/* ── Content column ───────────────────────────────────────── */}
          <div className="settings-main">
            {/* ── Platform core (required to run any scan) ───────────── */}
            <section className="settings-section" aria-labelledby="sec-platform">
              <div className="settings-section__head">
                <h2 id="sec-platform">Platform core</h2>
                <p>Required to run any scan — the model, credentials, and custom model registry.</p>
              </div>

              <article
                id="card-llm"
                className="settings-panel settings-animate settings-animate--3"
              >
                <div className="settings-panel-header">
                  <div className="settings-panel-header__row">
                    <h3>
                      <span className="settings-panel-icon" aria-hidden>
                        <GlyphCpu />
                      </span>
                      LLM & Git
                    </h3>
                    <span className={`vn-chip vn-chip--${llmStatus} settings-panel-status`}>
                      <span className="vn-chip__dot" />
                      {STATUS_LABEL[llmStatus]}
                    </span>
                  </div>
                  <p>Model and credentials used across the suite.</p>
                </div>
                <form onSubmit={handleSaveLlm}>
                  <div className="settings-panel-body">
                    <div className="form-group">
                      <label htmlFor="llm">
                        Model
                        {hasKey && <span className="settings-label-badge">key set</span>}
                      </label>
                      <input
                        id="llm"
                        value={penthoundLlm}
                        onChange={(e) => setPenthoundLlm(e.target.value)}
                        placeholder="openai/gpt-4o"
                      />
                    </div>
                    <div className="form-group">
                      <label htmlFor="key">API key</label>
                      <input
                        id="key"
                        type="password"
                        value={llmApiKey}
                        onChange={(e) => setLlmApiKey(e.target.value)}
                        placeholder={hasKey ? "Leave blank to keep current key" : "sk-…"}
                      />
                    </div>
                    <div className="form-group">
                      <label htmlFor="base">API base (optional)</label>
                      <input
                        id="base"
                        value={llmApiBase}
                        onChange={(e) => setLlmApiBase(e.target.value)}
                        placeholder="http://localhost:11434"
                      />
                    </div>
                    <div className="settings-field-row">
                      <div className="form-group">
                        <label htmlFor="in-cost">Input cost (USD / 1M tokens)</label>
                        <input
                          id="in-cost"
                          type="number"
                          min="0"
                          step="0.01"
                          value={llmInCost}
                          onChange={(e) => setLlmInCost(e.target.value)}
                          placeholder="e.g. 3.00"
                        />
                      </div>
                      <div className="form-group">
                        <label htmlFor="out-cost">Output cost (USD / 1M tokens)</label>
                        <input
                          id="out-cost"
                          type="number"
                          min="0"
                          step="0.01"
                          value={llmOutCost}
                          onChange={(e) => setLlmOutCost(e.target.value)}
                          placeholder="e.g. 15.00"
                        />
                      </div>
                    </div>
                    <small className="settings-hint settings-hint--tight">
                      Cost is used to estimate scan spend when your provider doesn't return one
                      (most proxy / custom models). Leave blank to disable.
                    </small>
                    <div className="form-group">
                      <label htmlFor="gitpat">
                        Git token
                        {hasGitPat && <span className="settings-label-badge">set</span>}
                        {hasGitPat && (
                          <button
                            type="button"
                            className="settings-label-remove"
                            onClick={handleClearGitPat}
                            disabled={saving}
                          >
                            Remove
                          </button>
                        )}
                      </label>
                      <input
                        id="gitpat"
                        type="password"
                        value={gitPat}
                        autoComplete="off"
                        onChange={(e) => setGitPat(e.target.value)}
                        placeholder={hasGitPat ? "Leave blank to keep · type to replace" : "ghp_…"}
                      />
                      <small className="settings-hint">
                        Private repo access · GitHub <code>repo</code> · GitLab{" "}
                        <code>read_repository</code>. Used by Lymer (repo/PRD fetch) and Penthound
                        (private clones).
                      </small>
                    </div>

                    <CardFooter
                      dirty={llmDirty}
                      saving={saving}
                      onReset={resetLlm}
                      error={llmError}
                      saved={saved}
                      savedLabel="LLM & Git settings saved."
                    />
                  </div>
                </form>
              </article>

              {/* ── Custom models (LLM-adjacent utility) ──────────────── */}
              <ModelsCard />
            </section>

            {/* ── Danger zone (destructive, isolated) ──────────────────── */}
            <section className="settings-section settings-section--danger" aria-labelledby="sec-data">
              <div className="settings-section__head">
                <h2 id="sec-data">Data</h2>
                <p>Destructive operations on the shared store. There is no undo.</p>
              </div>

              <article id="card-danger" className="settings-panel settings-panel--danger settings-animate settings-animate--3">
                <div className="settings-panel-header">
                  <div className="settings-panel-header__row">
                    <h3>
                      <span className="settings-panel-icon" aria-hidden>
                        <GlyphWarning />
                      </span>
                      Danger zone
                    </h3>
                  </div>
                  <p>
                    Clear every report from the shared store — all findings and assets across every
                    module. This cannot be undone.
                  </p>
                </div>
                <div className="settings-panel-body">
                  <small className="settings-hint">
                    Removes everything from <code>~/.penthound/venery.db</code>. Per-scan run artifacts in{" "}
                    <code>penthound_runs/</code> and anything already pushed to DefectDojo are not affected.
                  </small>
                  {clearError && (
                    <div className="settings-card-error" role="alert">
                      {clearError}
                    </div>
                  )}
                  <div className="settings-conncheck">
                    <button
                      type="button"
                      className={`btn btn-danger btn--sm${clearing ? " btn--loading" : ""}`}
                      onClick={handleClearReports}
                      disabled={clearing}
                    >
                      {clearing ? "Clearing…" : "Clear reports"}
                    </button>
                  </div>
                </div>
              </article>
            </section>
          </div>
        </div>
      )}
    </section>
  );
}

// ── Types + hooks ────────────────────────────────────────────────────────

type RailItem = { anchor: string; label: string; status?: CardStatus; danger?: boolean };
type RailGroup = { id: string; label: string; items: RailItem[] };

// Defensive JSON.parse for the dirty-snapshot refs: a corrupt/empty snapshot must
// never throw out of a reset handler and white-screen the whole page (the previous
// bare JSON.parse could). Falls back to the caller's current field values.
function safeParse<T>(raw: string, fallback: T): T {
  try {
    const v = JSON.parse(raw);
    return v && typeof v === "object" ? (v as T) : fallback;
  } catch {
    return fallback;
  }
}

// Highlight the rail item whose card is currently in view. Re-attaches once the
// cards actually render (ready), since the observed elements don't exist while the
// page is in its loading skeleton.
function useScrollSpy(ids: string[], topOffset: number, ready: boolean): string | null {
  const [active, setActive] = useState<string | null>(null);
  const key = ids.join("|");
  useEffect(() => {
    if (!ready || typeof IntersectionObserver === "undefined") return;
    const els = ids
      .map((id) => document.getElementById(id))
      .filter((e): e is HTMLElement => Boolean(e));
    if (!els.length) return;
    const seen = new Map<string, boolean>();
    const obs = new IntersectionObserver(
      (entries) => {
        for (const e of entries) seen.set(e.target.id, e.isIntersecting);
        const firstVisible = ids.find((id) => seen.get(id));
        if (firstVisible) setActive(firstVisible);
      },
      { rootMargin: `-${topOffset}px 0px -55% 0px`, threshold: 0 },
    );
    els.forEach((el) => obs.observe(el));
    return () => obs.disconnect();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [key, topOffset, ready]);
  return active;
}

// ── Presentational helpers ──────────────────────────────────────────────

function CardFooter({
  dirty,
  saving,
  onReset,
  error,
  saved,
  savedLabel,
}: {
  dirty: boolean;
  saving: boolean;
  onReset: () => void;
  error?: string;
  saved: boolean;
  savedLabel: string;
}) {
  return (
    <>
      {error && (
        <div className="settings-card-error" role="alert">
          {error}
        </div>
      )}
      {saved && !dirty && (
        <div className="settings-card-success" role="status">
          {savedLabel}
        </div>
      )}
      <div className="settings-card-footer">
        <p
          className={`settings-card-footer__note${dirty ? " settings-card-footer__note--dirty" : ""}`}
        >
          {dirty ? "Unsaved changes." : "No changes."}
        </p>
        {dirty && (
          <button
            type="button"
            className="btn btn-secondary btn--sm"
            onClick={onReset}
            disabled={saving}
          >
            Cancel
          </button>
        )}
        <button type="submit" className={`btn btn--sm${saving ? " btn--loading" : ""}`} disabled={saving || !dirty}>
          {saving ? "Saving…" : "Save"}
        </button>
      </div>
    </>
  );
}

