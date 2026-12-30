import { FormEvent, useEffect, useMemo, useRef, useState } from "react";
import { Link } from "react-router-dom";
import Toggle from "../components/Toggle";
import { api } from "../api";

function isTruthyFlag(value: string) {
  return value === "1" || value === "true" || value === "yes";
}

type DefectdojoPushMode = "both" | "realtime" | "batch";

function normalizePushMode(value: string | null | undefined): DefectdojoPushMode {
  const raw = (value || "both").trim().toLowerCase();
  if (raw === "realtime" || raw === "batch") return raw;
  return "both";
}

// Penthound-specific integrations. Platform settings (LLM, Git token) live in
// Venery → Settings, shared across modules.
export default function Integrations() {
  const [defectdojoEnabled, setDefectdojoEnabled] = useState("0");
  const [defectdojoUrl, setDefectdojoUrl] = useState("");
  const [defectdojoApiKey, setDefectdojoApiKey] = useState("");
  const [hasDefectdojoApiKey, setHasDefectdojoApiKey] = useState(false);
  const [defectdojoProductId, setDefectdojoProductId] = useState("");
  const [defectdojoEngagementId, setDefectdojoEngagementId] = useState("");
  const [defectdojoTestId, setDefectdojoTestId] = useState("");
  const [defectdojoCloseOld, setDefectdojoCloseOld] = useState("false");
  const [defectdojoMinSeverity, setDefectdojoMinSeverity] = useState("");
  const [defectdojoRedactPoc, setDefectdojoRedactPoc] = useState("0");
  const [defectdojoPushMode, setDefectdojoPushMode] = useState<DefectdojoPushMode>("both");
  const [defectdojoConfigured, setDefectdojoConfigured] = useState(false);
  const [dojoValidating, setDojoValidating] = useState(false);
  const [dojoValidateResult, setDojoValidateResult] = useState<{
    ok: boolean;
    checks: string[];
    errors: string[];
  } | null>(null);

  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [advancedOpen, setAdvancedOpen] = useState(false);

  const snapshot = useRef<string>("");

  useEffect(() => {
    api
      .getConfig()
      .then((c) => {
        setDefectdojoEnabled(c.penthound_defectdojo_enabled || "0");
        setDefectdojoUrl(c.penthound_defectdojo_url || "");
        setHasDefectdojoApiKey(c.has_defectdojo_api_key);
        setDefectdojoProductId(c.penthound_defectdojo_product_id || "");
        setDefectdojoEngagementId(c.penthound_defectdojo_engagement_id || "");
        setDefectdojoTestId(c.penthound_defectdojo_test_id || "");
        setDefectdojoCloseOld(c.penthound_defectdojo_close_old_findings || "false");
        setDefectdojoMinSeverity(c.penthound_defectdojo_minimum_severity || "");
        setDefectdojoRedactPoc(c.penthound_defectdojo_redact_poc || "0");
        setDefectdojoPushMode(normalizePushMode(c.penthound_defectdojo_push_mode));
        setDefectdojoConfigured(c.defectdojo_configured);
        snapshot.current = JSON.stringify({
          defectdojoEnabled: c.penthound_defectdojo_enabled || "0",
          defectdojoUrl: c.penthound_defectdojo_url || "",
          defectdojoProductId: c.penthound_defectdojo_product_id || "",
          defectdojoEngagementId: c.penthound_defectdojo_engagement_id || "",
          defectdojoTestId: c.penthound_defectdojo_test_id || "",
          defectdojoCloseOld: c.penthound_defectdojo_close_old_findings || "false",
          defectdojoMinSeverity: c.penthound_defectdojo_minimum_severity || "",
          defectdojoRedactPoc: c.penthound_defectdojo_redact_poc || "0",
          defectdojoPushMode: normalizePushMode(c.penthound_defectdojo_push_mode),
        });
      })
      .catch((e) => setError(e.message))
      .finally(() => setLoading(false));
  }, []);

  useEffect(() => {
    if (!saved) return;
    const t = window.setTimeout(() => setSaved(false), 4000);
    return () => window.clearTimeout(t);
  }, [saved]);

  const defectdojoOn = isTruthyFlag(defectdojoEnabled);

  const currentSnapshot = JSON.stringify({
    defectdojoEnabled,
    defectdojoUrl,
    defectdojoProductId,
    defectdojoEngagementId,
    defectdojoTestId,
    defectdojoCloseOld,
    defectdojoMinSeverity,
    defectdojoRedactPoc,
    defectdojoPushMode,
  });

  const dirty = !loading && (currentSnapshot !== snapshot.current || Boolean(defectdojoApiKey));

  const dojoProgress = useMemo(() => {
    if (!defectdojoOn) return 0;
    let n = 0;
    if (defectdojoUrl.trim()) n += 25;
    if (hasDefectdojoApiKey || defectdojoApiKey.trim()) n += 25;
    if (defectdojoProductId.trim()) n += 25;
    if (defectdojoEngagementId.trim()) n += 25;
    return n;
  }, [
    defectdojoOn,
    defectdojoUrl,
    hasDefectdojoApiKey,
    defectdojoApiKey,
    defectdojoProductId,
    defectdojoEngagementId,
  ]);

  const dojoLiveReady =
    defectdojoOn &&
    defectdojoUrl.trim() &&
    (hasDefectdojoApiKey || defectdojoApiKey.trim()) &&
    defectdojoProductId.trim() &&
    defectdojoEngagementId.trim();

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSaved(false);
    setSaving(true);
    try {
      await api.updateConfig({
        penthound_defectdojo_enabled: defectdojoEnabled,
        penthound_defectdojo_url: defectdojoUrl || undefined,
        penthound_defectdojo_api_key:
          defectdojoApiKey === "" && hasDefectdojoApiKey ? "" : defectdojoApiKey || undefined,
        penthound_defectdojo_product_id: defectdojoProductId || undefined,
        penthound_defectdojo_engagement_id: defectdojoEngagementId || undefined,
        penthound_defectdojo_test_id: defectdojoTestId || undefined,
        penthound_defectdojo_close_old_findings: defectdojoCloseOld,
        penthound_defectdojo_minimum_severity: defectdojoMinSeverity || undefined,
        penthound_defectdojo_redact_poc: defectdojoRedactPoc,
        penthound_defectdojo_push_mode: defectdojoPushMode,
      });
      setSaved(true);
      setDefectdojoApiKey("");
      // Reflect the actual server state after save — covers set, unchanged, AND
      // cleared (an optimistic "true" left a stale badge + inflated meter when
      // the token was deleted).
      const c = await api.getConfig();
      setHasDefectdojoApiKey(c.has_defectdojo_api_key);
      setDefectdojoConfigured(c.defectdojo_configured);
      snapshot.current = currentSnapshot;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Save failed");
    } finally {
      setSaving(false);
    }
  }

  return (
    <section className="card settings-page">

      <header className="settings-header settings-animate settings-animate--1">
        <div className="settings-header__top">
          <h1>Penthound integrations</h1>
          {dirty && <span className="settings-pill settings-pill--warn">Unsaved changes</span>}
        </div>
        <p>
          Export validated findings to your tracker. The model and Git token are configured in{" "}
          <Link to="/settings">platform settings</Link>.
        </p>
      </header>

      <div
        className={`settings-toast-stack ${error || saved ? "settings-toast-stack--visible" : ""}`}
      >
        {error && (
          <div className="settings-alert settings-alert--error settings-animate">{error}</div>
        )}
        {saved && (
          <div className="settings-alert settings-alert--success settings-animate">
            Configuration saved successfully.
          </div>
        )}
      </div>

      <form onSubmit={handleSubmit}>
        {loading ? (
          <div className="settings-panel settings-panel--skeleton" aria-hidden>
            <div className="skeleton skeleton--title" />
            <div className="skeleton skeleton--line" />
            <div className="skeleton skeleton--input" />
            <div className="skeleton skeleton--input" />
          </div>
        ) : (
          <article
            className={`settings-panel settings-animate settings-animate--2 ${
              defectdojoOn ? "settings-panel--active" : ""
            } ${dojoLiveReady || defectdojoConfigured ? "settings-panel--complete" : ""}`}
          >
            <div className="settings-panel-header settings-panel-header--dojo">
              <div className="settings-panel-header__row">
                <h2>
                  <span className="settings-panel-icon settings-panel-icon--dojo">DD</span>
                  DefectDojo
                </h2>
                <span className="settings-panel-score">
                  {defectdojoOn ? `${dojoProgress}%` : "off"}
                </span>
              </div>
              <div className="settings-progress">
                <div
                  className="settings-progress__bar settings-progress__bar--dojo"
                  style={{ width: `${defectdojoOn ? dojoProgress : 0}%` }}
                />
              </div>
              <p>Push validated findings to your engagement.</p>
              {defectdojoOn && !dojoLiveReady && !defectdojoConfigured && (
                <span className="settings-status settings-status--warn">
                  <span className="settings-status__dot" />
                  Complete required fields below
                </span>
              )}
              {(dojoLiveReady || defectdojoConfigured) && defectdojoOn && (
                <span className="settings-status settings-status--ok">
                  <span className="settings-status__dot" />
                  Ready to export
                </span>
              )}
            </div>
            <div className="settings-panel-body">
              <div className="settings-toggles">
                <Toggle
                  id="dd-enabled"
                  label="Enable integration"
                  hint="Send findings on report & scan end"
                  checked={defectdojoOn}
                  onChange={(on) => setDefectdojoEnabled(on ? "1" : "0")}
                />
                <Toggle
                  id="dd-redact"
                  label="Redact PoC scripts"
                  checked={isTruthyFlag(defectdojoRedactPoc)}
                  onChange={(on) => setDefectdojoRedactPoc(on ? "1" : "0")}
                />
              </div>

              <div
                className={`settings-panel-fields ${
                  defectdojoOn ? "settings-panel-fields--open" : ""
                }`}
              >
                <div className="settings-panel-fields__inner">
                  <p className="form-group">
                    <label htmlFor="dd-url">Instance URL</label>
                    <input
                      id="dd-url"
                      value={defectdojoUrl}
                      onChange={(e) => setDefectdojoUrl(e.target.value)}
                      placeholder="https://defectdojo.example.com"
                      disabled={!defectdojoOn}
                    />
                  </p>
                  <p className="form-group">
                    <label htmlFor="dd-key">
                      API token
                      {hasDefectdojoApiKey && <span className="settings-label-badge">set</span>}
                    </label>
                    <input
                      id="dd-key"
                      type="password"
                      value={defectdojoApiKey}
                      onChange={(e) => setDefectdojoApiKey(e.target.value)}
                      placeholder={
                        hasDefectdojoApiKey ? "Leave blank to keep" : "API token (not Token …)"
                      }
                      disabled={!defectdojoOn}
                    />
                  </p>
                  <div className="settings-field-row">
                    <p className="form-group">
                      <label htmlFor="dd-product">Product ID</label>
                      <input
                        id="dd-product"
                        value={defectdojoProductId}
                        onChange={(e) => setDefectdojoProductId(e.target.value)}
                        placeholder="1"
                        disabled={!defectdojoOn}
                      />
                    </p>
                    <p className="form-group">
                      <label htmlFor="dd-engagement">Engagement ID</label>
                      <input
                        id="dd-engagement"
                        value={defectdojoEngagementId}
                        onChange={(e) => setDefectdojoEngagementId(e.target.value)}
                        placeholder="12"
                        disabled={!defectdojoOn}
                      />
                    </p>
                  </div>

                  <div className="settings-dojo-test">
                    <button
                      type="button"
                      className="btn btn-secondary btn--sm"
                      disabled={!defectdojoOn || dojoValidating || dirty}
                      title={
                        dirty ? "Save settings first — test uses saved configuration" : undefined
                      }
                      onClick={async () => {
                        setDojoValidateResult(null);
                        setDojoValidating(true);
                        setError(null);
                        try {
                          const result = await api.validateDefectdojo();
                          setDojoValidateResult(result);
                        } catch (e) {
                          setError(e instanceof Error ? e.message : "Connection test failed");
                        } finally {
                          setDojoValidating(false);
                        }
                      }}
                    >
                      {dojoValidating ? "Testing…" : "Test connection"}
                    </button>
                    {dirty && defectdojoOn && (
                      <small className="settings-hint">
                        Save changes before testing — the server uses saved config.
                      </small>
                    )}
                    {dojoValidateResult && (
                      <div
                        className={`settings-dojo-test-result ${
                          dojoValidateResult.ok
                            ? "settings-dojo-test-result--ok"
                            : "settings-dojo-test-result--fail"
                        }`}
                      >
                        {dojoValidateResult.ok ? (
                          <ul>
                            {dojoValidateResult.checks.map((c) => (
                              <li key={c}>{c}</li>
                            ))}
                          </ul>
                        ) : (
                          <p>
                            {dojoValidateResult.errors.join(" · ") ||
                              "Connection failed — check URL, token, and IDs"}
                          </p>
                        )}
                      </div>
                    )}
                  </div>

                  <button
                    type="button"
                    className="settings-advanced-toggle"
                    onClick={() => setAdvancedOpen((o) => !o)}
                    aria-expanded={advancedOpen}
                    disabled={!defectdojoOn}
                  >
                    <span>Advanced options</span>
                    <span
                      className={`settings-advanced-toggle__chevron ${
                        advancedOpen ? "settings-advanced-toggle__chevron--open" : ""
                      }`}
                    >
                      ▾
                    </span>
                  </button>

                  <div
                    className={`settings-advanced ${
                      advancedOpen && defectdojoOn ? "settings-advanced--open" : ""
                    }`}
                  >
                    <div className="settings-advanced__inner">
                      <p className="form-group">
                        <label htmlFor="dd-test">Test ID (optional)</label>
                        <input
                          id="dd-test"
                          value={defectdojoTestId}
                          onChange={(e) => setDefectdojoTestId(e.target.value)}
                          placeholder="Reuse one test for all scans"
                        />
                      </p>
                      <p className="form-group">
                        <label htmlFor="dd-push-mode">Push mode</label>
                        <select
                          id="dd-push-mode"
                          value={defectdojoPushMode}
                          onChange={(e) => setDefectdojoPushMode(normalizePushMode(e.target.value))}
                        >
                          <option value="both">Both — live + batch import at scan end</option>
                          <option value="realtime">Realtime — POST each finding as validated</option>
                          <option value="batch">Batch — import-scan once at scan end</option>
                        </select>
                        <small className="settings-hint">
                          Use batch or realtime only to avoid duplicate DefectDojo import activity.
                        </small>
                      </p>
                      <div className="settings-field-row">
                        <Toggle
                          id="dd-close"
                          label="Close old findings"
                          checked={defectdojoCloseOld === "true"}
                          onChange={(on) => setDefectdojoCloseOld(on ? "true" : "false")}
                        />
                        <p className="form-group">
                          <label htmlFor="dd-sev">Min. severity</label>
                          <input
                            id="dd-sev"
                            value={defectdojoMinSeverity}
                            onChange={(e) => setDefectdojoMinSeverity(e.target.value)}
                            placeholder="e.g. Low"
                          />
                        </p>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </article>
        )}

        <footer className="settings-footer settings-animate settings-animate--4">
          <p className="settings-footer-note">
            {dirty
              ? "You have unsaved changes — save before starting a new scan."
              : "Changes apply to new scans immediately after save."}
          </p>
          <button
            type="submit"
            className={`btn ${saving ? "btn--loading" : ""}`}
            disabled={loading || saving || !dirty}
          >
            {saving ? "Saving…" : dirty ? "Save changes" : "Saved"}
          </button>
        </footer>
      </form>
    </section>
  );
}
