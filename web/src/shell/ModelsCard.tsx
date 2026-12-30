import { FormEvent, useEffect, useState } from "react";
import { api, type ModelEntry, type ModelInfo, type ModelLookupResult } from "../api";
import { confirmDialog } from "../components/ConfirmDialog";
import { GlyphModel } from "./glyphs";

// Custom LLM model registration. litellm only knows the capabilities/pricing of
// models in its bundled table; arbitrary openrouter/* ids are usually absent, which
// silently disables reasoning, prompt caching, and cost tracking. This card lets an
// operator register such models — auto-filled from OpenRouter's live catalog when
// possible, or by hand for custom/proxy endpoints. Entries persist server-side
// (~/.penthound/custom_models.json) and apply to every scan.

type DraftForm = {
  litellm_provider: string;
  max_input_tokens: string;
  max_output_tokens: string;
  input_cost_per_m: string; // USD per 1M tokens (converted to per-token on save)
  output_cost_per_m: string;
  cache_read_per_m: string;
  supports_reasoning: boolean;
  supports_function_calling: boolean;
  supports_response_schema: boolean;
  supports_vision: boolean;
  supports_prompt_caching: boolean;
};

// Store keeps per-token costs (tiny numbers); the UI shows USD per 1M tokens, matching
// the LLM card. Convert on the boundary and trim float noise (0.00000093 * 1e6 = 0.93).
const perMillion = (v: number | null | undefined): string =>
  v == null ? "" : String(Number((v * 1_000_000).toPrecision(6)));
const perToken = (s: string): number | undefined => {
  const n = parseFloat(s);
  return Number.isFinite(n) ? n / 1_000_000 : undefined;
};
const asInt = (s: string): number | undefined => {
  const n = parseInt(s, 10);
  return Number.isFinite(n) ? n : undefined;
};

function draftFromInfo(info: ModelInfo): DraftForm {
  return {
    litellm_provider: info.litellm_provider ?? "",
    max_input_tokens: info.max_input_tokens != null ? String(info.max_input_tokens) : "",
    max_output_tokens: info.max_output_tokens != null ? String(info.max_output_tokens) : "",
    input_cost_per_m: perMillion(info.input_cost_per_token),
    output_cost_per_m: perMillion(info.output_cost_per_token),
    cache_read_per_m: perMillion(info.cache_read_input_token_cost),
    supports_reasoning: Boolean(info.supports_reasoning),
    supports_function_calling: Boolean(info.supports_function_calling),
    supports_response_schema: Boolean(info.supports_response_schema),
    supports_vision: Boolean(info.supports_vision),
    supports_prompt_caching: Boolean(info.supports_prompt_caching),
  };
}

function infoFromDraft(d: DraftForm): ModelInfo {
  return {
    litellm_provider: d.litellm_provider || undefined,
    mode: "chat",
    max_input_tokens: asInt(d.max_input_tokens),
    max_output_tokens: asInt(d.max_output_tokens),
    input_cost_per_token: perToken(d.input_cost_per_m),
    output_cost_per_token: perToken(d.output_cost_per_m),
    cache_read_input_token_cost: perToken(d.cache_read_per_m),
    supports_reasoning: d.supports_reasoning,
    supports_function_calling: d.supports_function_calling,
    supports_response_schema: d.supports_response_schema,
    supports_vision: d.supports_vision,
    supports_prompt_caching: d.supports_prompt_caching,
  };
}

const CAP_LABELS: Array<[keyof ModelInfo, string]> = [
  ["supports_reasoning", "reasoning"],
  ["supports_function_calling", "tools"],
  ["supports_vision", "vision"],
  ["supports_prompt_caching", "caching"],
];

export default function ModelsCard() {
  const [models, setModels] = useState<ModelEntry[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState<string | null>(null);

  const [newId, setNewId] = useState("");
  const [looking, setLooking] = useState(false);
  const [source, setSource] = useState<ModelLookupResult["source"] | null>(null);
  const [draft, setDraft] = useState<DraftForm | null>(null);
  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState<string | null>(null);

  async function refresh() {
    try {
      setModels(await api.listModels());
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to load models");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void refresh();
  }, []);

  useEffect(() => {
    if (!saved) return;
    const t = window.setTimeout(() => setSaved(null), 4000);
    return () => window.clearTimeout(t);
  }, [saved]);

  async function handleLookup() {
    const id = newId.trim();
    if (!id) return;
    setLooking(true);
    setError(null);
    try {
      const res = await api.lookupModel(id);
      setSource(res.source);
      setDraft(draftFromInfo(res.model_info));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Lookup failed");
    } finally {
      setLooking(false);
    }
  }

  async function handleRegister(e: FormEvent) {
    e.preventDefault();
    const id = newId.trim();
    if (!id || !draft) return;
    setSaving(true);
    setError(null);
    try {
      await api.registerModel(id, infoFromDraft(draft));
      setSaved(`Registered ${id}.`);
      setNewId("");
      setDraft(null);
      setSource(null);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Register failed");
    } finally {
      setSaving(false);
    }
  }

  async function handleDelete(id: string) {
    const ok = await confirmDialog({
      title: `Remove custom model “${id}”?`,
      body: "It will no longer be registered with litellm.",
      action: "Remove model",
    });
    if (!ok) return;
    setDeleting(id);
    setError(null);
    try {
      await api.deleteModel(id);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Delete failed");
    } finally {
      setDeleting(null);
    }
  }

  const setField = <K extends keyof DraftForm>(key: K, value: DraftForm[K]) =>
    setDraft((d) => (d ? { ...d, [key]: value } : d));

  const sourceNote =
    source === "openrouter"
      ? "Auto-filled from OpenRouter's live catalog — review and Register."
      : source === "registered"
        ? "Already registered — edit and Register to update it."
        : source === "manual"
          ? "Not on OpenRouter — enter capabilities and pricing manually."
          : null;

  return (
    <article
      id="card-models"
      className="settings-panel settings-animate settings-animate--3"
    >
      <div className="settings-panel-header">
        <div className="settings-panel-header__row">
          <h3>
            <span className="settings-panel-icon" aria-hidden>
              <GlyphModel />
            </span>
            Custom models
          </h3>
        </div>
        <p>
          Register models litellm doesn&apos;t ship pricing/capabilities for (most new{" "}
          <code>openrouter/*</code> ids). Without this, reasoning, prompt caching, and cost tracking
          are silently disabled. Stored in <code>~/.penthound/custom_models.json</code>.
        </p>
      </div>

      <div className="settings-panel-body">
        {/* Registered models */}
        {loading ? (
          <div className="skeleton skeleton--input" aria-hidden />
        ) : models.length === 0 ? (
          <small className="settings-hint">No custom models registered yet.</small>
        ) : (
          <div className="settings-models-tablewrap">
            <table className="settings-models-table">
              <thead>
                <tr>
                  <th>Model</th>
                  <th>Capabilities</th>
                  <th className="settings-models-num">$/1M in</th>
                  <th className="settings-models-num">$/1M out</th>
                  <th aria-label="Actions" />
                </tr>
              </thead>
              <tbody>
                {models.map((m) => (
                  <tr key={m.model_id}>
                    <td>
                      <code>{m.model_id}</code>
                      {m.source === "builtin" && <span className="settings-label-badge">built-in</span>}
                    </td>
                    <td>
                      <div className="settings-models-caps">
                        {CAP_LABELS.filter(([k]) => m.model_info[k]).map(([, label]) => (
                          <span key={label} className="settings-cap-chip">
                            {label}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td className="settings-models-num">{perMillion(m.model_info.input_cost_per_token) || "—"}</td>
                    <td className="settings-models-num">{perMillion(m.model_info.output_cost_per_token) || "—"}</td>
                    <td className="settings-models-num">
                      {m.source === "custom" ? (
                        <button
                          type="button"
                          className={`btn btn-secondary btn--sm${deleting === m.model_id ? " btn--loading" : ""}`}
                          onClick={() => handleDelete(m.model_id)}
                          disabled={deleting === m.model_id}
                        >
                          {deleting === m.model_id ? "Removing…" : "Remove"}
                        </button>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {/* Add / register */}
        <form onSubmit={handleRegister} className="settings-models-add">
          <fieldset className="settings-fieldset">
          <legend>Register a model</legend>
          <div className="form-group">
            <label htmlFor="model-id">Model id</label>
            <div className="settings-models-lookup">
              <input
                id="model-id"
                value={newId}
                onChange={(e) => {
                  setNewId(e.target.value);
                  setDraft(null);
                  setSource(null);
                }}
                placeholder="openrouter/z-ai/glm-5.2"
                autoComplete="off"
                disabled={looking}
              />
              <button
                type="button"
                className={`btn btn-secondary btn--sm${looking ? " btn--loading" : ""}`}
                onClick={handleLookup}
                disabled={looking || !newId.trim()}
              >
                {looking ? "Looking up…" : "Auto-fill"}
              </button>
            </div>
            <small className="settings-hint">
              Include the provider prefix (e.g. <code>openrouter/…</code>). Auto-fill pulls pricing and
              capabilities from OpenRouter; edit anything below before saving.
            </small>
          </div>

          {sourceNote && (
            <div
              className={`settings-models-source settings-models-source--${source}`}
              role="status"
            >
              {sourceNote}
            </div>
          )}

          {draft && (
            <>
              <div className="settings-models-grid">
                <div className="form-group">
                  <label htmlFor="m-provider">Provider</label>
                  <input
                    id="m-provider"
                    value={draft.litellm_provider}
                    onChange={(e) => setField("litellm_provider", e.target.value)}
                    placeholder="openrouter"
                  />
                </div>
                <div className="form-group">
                  <label htmlFor="m-in-ctx">Max input tokens</label>
                  <input
                    id="m-in-ctx"
                    type="number"
                    min="0"
                    value={draft.max_input_tokens}
                    onChange={(e) => setField("max_input_tokens", e.target.value)}
                    placeholder="200000"
                  />
                </div>
                <div className="form-group">
                  <label htmlFor="m-out-ctx">Max output tokens</label>
                  <input
                    id="m-out-ctx"
                    type="number"
                    min="0"
                    value={draft.max_output_tokens}
                    onChange={(e) => setField("max_output_tokens", e.target.value)}
                    placeholder="32768"
                  />
                </div>
                <div className="form-group">
                  <label htmlFor="m-in-cost">Input $/1M</label>
                  <input
                    id="m-in-cost"
                    type="number"
                    min="0"
                    step="0.0001"
                    value={draft.input_cost_per_m}
                    onChange={(e) => setField("input_cost_per_m", e.target.value)}
                    placeholder="0.93"
                  />
                </div>
                <div className="form-group">
                  <label htmlFor="m-out-cost">Output $/1M</label>
                  <input
                    id="m-out-cost"
                    type="number"
                    min="0"
                    step="0.0001"
                    value={draft.output_cost_per_m}
                    onChange={(e) => setField("output_cost_per_m", e.target.value)}
                    placeholder="3.00"
                  />
                </div>
                <div className="form-group">
                  <label htmlFor="m-cache-cost">Cache-read $/1M</label>
                  <input
                    id="m-cache-cost"
                    type="number"
                    min="0"
                    step="0.0001"
                    value={draft.cache_read_per_m}
                    onChange={(e) => setField("cache_read_per_m", e.target.value)}
                    placeholder="0.18"
                  />
                </div>
              </div>

              <div className="settings-models-caps-edit">
                {(
                  [
                    ["supports_reasoning", "Reasoning"],
                    ["supports_function_calling", "Function calling"],
                    ["supports_response_schema", "Structured output"],
                    ["supports_vision", "Vision"],
                    ["supports_prompt_caching", "Prompt caching"],
                  ] as Array<[keyof DraftForm, string]>
                ).map(([key, label]) => (
                  <label key={key} className="settings-checkbox">
                    <input
                      type="checkbox"
                      checked={Boolean(draft[key])}
                      onChange={(e) => setField(key, e.target.checked as DraftForm[typeof key])}
                    />
                    {label}
                  </label>
                ))}
              </div>
            </>
          )}

          {error && (
            <div className="settings-card-error" role="alert">
              {error}
            </div>
          )}
          {saved && (
            <div className="settings-card-success" role="status">
              {saved}
            </div>
          )}

          <div className="settings-card-footer">
            <p className="settings-card-footer__note">
              {draft ? "Review the values, then Register." : "Enter a model id and Auto-fill."}
            </p>
            <button
              type="submit"
              className={`btn btn--sm${saving ? " btn--loading" : ""}`}
              disabled={saving || !draft || !newId.trim()}
            >
              {saving ? "Registering…" : "Register"}
            </button>
          </div>
          </fieldset>
        </form>
      </div>
    </article>
  );
}
