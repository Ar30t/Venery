import { FormEvent, useEffect, useState } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { api, type Connector, type ScanMode } from "../api";
import Toggle from "../components/Toggle";
import "./penthound.css";

type SeedThreat = {
  stable_id: string;
  title: string;
  component: string;
  stride: string;
  severity: string;
};
type ScanSeed = {
  fromLymer?: boolean;
  target?: string;
  instructions?: string;
  seed?: SeedThreat[];
};

const SCAN_MODE_LABEL: Record<ScanMode, string> = {
  quick: "Quick",
  standard: "Standard",
  deep: "Deep",
};

export default function NewScan() {
  const navigate = useNavigate();
  const location = useLocation();
  const seed = (location.state ?? null) as ScanSeed | null;
  const seedTarget = (seed?.target ?? "").trim();
  // A repo target goes in the white-box field; anything else is a deployed URL.
  const seedIsRepo = /github\.com|gitlab\.com|bitbucket\.org|\.git$/.test(seedTarget);

  const [repoUrl, setRepoUrl] = useState(seedIsRepo ? seedTarget : "");
  const [deployedUrl, setDeployedUrl] = useState(seedTarget && !seedIsRepo ? seedTarget : "");
  const [branch, setBranch] = useState("");
  const [instructions, setInstructions] = useState(seed?.instructions ?? "");
  const [scanMode, setScanMode] = useState<ScanMode>("deep");
  const [diffScope, setDiffScope] = useState(false);
  const [diffBase, setDiffBase] = useState("");
  const [loading, setLoading] = useState(false);
  const [previewing, setPreviewing] = useState(false);
  const [preview, setPreview] = useState<Record<string, unknown> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [connectors, setConnectors] = useState<Connector[]>([]);
  const [connectorId, setConnectorId] = useState("");

  // Optional: connectors let a scan reach a private target in another account. Absent
  // the connector:read capability this 403s and the picker simply stays hidden.
  useEffect(() => {
    api.listConnectors().then((c) => setConnectors(c.connectors)).catch(() => {});
  }, []);

  const hasRepo = Boolean(repoUrl.trim());
  const hasDeployed = Boolean(deployedUrl.trim());
  const targetCount = (hasRepo ? 1 : 0) + (hasDeployed ? 1 : 0);
  const previewCount = preview ? Number(preview.analyzable_files_count ?? 0) : null;

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);

    const targets: string[] = [];
    const repo = repoUrl.trim();
    const deployed = deployedUrl.trim();
    if (repo) targets.push(repo);
    if (deployed) targets.push(deployed);

    if (targets.length === 0) {
      setError("Provide a repository URL or a deployed application URL");
      setLoading(false);
      return;
    }

    if (diffScope && !repo) {
      setError("Diff scope requires a repository URL");
      setLoading(false);
      return;
    }

    try {
      await api.healthReady();
      const result = await api.createScan({
        targets,
        instructions: instructions || undefined,
        scan_mode: scanMode,
        scope_mode: diffScope && repo ? "diff" : "full",
        diff_base: diffScope && diffBase.trim() ? diffBase.trim() : undefined,
        branch: branch.trim() || undefined,
        connector_id: connectorId || undefined,
        // Forward the Lymer seed so confirmed findings can be stamped with the
        // predicted threats' stable_ids (deterministic correlation).
        seed_threats: seed?.seed?.length ? seed.seed : undefined,
      });
      navigate(`/scan/${result.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start scan");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="page page--newscan">

      <header className="page-header page-animate page-animate--1">
        <div className="page-header__main">
          <Link to="/penthound" className="page-back">
            ← Dashboard
          </Link>
          <h1>New scan</h1>
          <p>Launch an agent-driven penetration test. Only scan targets you are authorized to test.</p>
        </div>
      </header>

      {error && (
        <p className="page-alert page-alert--error page-animate">{error}</p>
      )}
      {seed?.fromLymer && (
        <p className="page-alert page-animate ly-seed-banner">
          ⮑ Seeded from a <strong>Lymer</strong> threat model. Review the target and
          instructions below, then start the scan to validate the predicted threats.
        </p>
      )}

      <form onSubmit={handleSubmit} className="newscan-grid page-animate page-animate--2">
        <section className="card newscan-form-card">
          <p className="newscan-help">
            Source code is cloned on the server when you provide a repository URL. For private
            repositories, add a Git personal access token in{" "}
            <Link to="/settings">Settings</Link>.
          </p>

          <p className="newscan-section-label">White-box · source repository</p>
          <p className="form-group">
            <label htmlFor="repo">Repository URL</label>
            <input
              id="repo"
              type="url"
              value={repoUrl}
              onChange={(e) => {
                const value = e.target.value;
                setRepoUrl(value);
                // Any repo change invalidates a prior diff preview (it's tied to
                // a specific repo/branch/base ref).
                setPreview(null);
                if (!value.trim()) {
                  setDiffScope(false);
                  setDiffBase("");
                }
              }}
              placeholder="https://github.com/org/repo"
            />
          </p>
          <p className="form-group">
            <label htmlFor="branch">Branch (optional)</label>
            <input
              id="branch"
              value={branch}
              onChange={(e) => {
                setBranch(e.target.value);
                setPreview(null);
              }}
              placeholder="main"
            />
          </p>
          {hasRepo && (
            <>
              <Toggle
                id="diff-scope"
                label="Scan changed files only (diff scope)"
                hint="Compares this branch to a base ref and prioritizes added/modified files. Uses a full clone (slower)."
                checked={diffScope}
                onChange={setDiffScope}
              />
              {diffScope && (
                <p className="form-group">
                  <label htmlFor="diff-base">Base ref (optional)</label>
                  <input
                    id="diff-base"
                    value={diffBase}
                    onChange={(e) => {
                      setDiffBase(e.target.value);
                      setPreview(null);
                    }}
                    placeholder="origin/main"
                  />
                  <small className="newscan-diff-hint">
                    Leave blank to auto-detect (e.g. origin/main). The branch field above is
                    checked out before the diff is computed.
                  </small>
                  <div className="newscan-diff-actions">
                    <button
                      type="button"
                      className="btn btn-secondary btn--sm"
                      disabled={previewing || loading || !repoUrl.trim()}
                      onClick={async () => {
                        setPreviewing(true);
                        setError(null);
                        setPreview(null);
                        try {
                          const result = await api.previewDiff({
                            repo_url: repoUrl.trim(),
                            branch: branch.trim() || undefined,
                            diff_base: diffBase.trim() || undefined,
                          });
                          setPreview(result.scope);
                        } catch (err) {
                          setError(err instanceof Error ? err.message : "Diff preview failed");
                        } finally {
                          setPreviewing(false);
                        }
                      }}
                    >
                      {previewing ? "Previewing diff…" : "Preview changed files"}
                    </button>
                  </div>
                  {preview && (
                    <div className="newscan-diff-preview">
                      <span>
                        <span className="newscan-diff-preview__count">
                          {previewCount} analyzable file{previewCount === 1 ? "" : "s"}
                        </span>{" "}
                        vs {String(preview.base_ref ?? "base")}
                      </span>
                      <span className="newscan-diff-preview__meta">
                        merge-base {String(preview.merge_base ?? "—")}
                      </span>
                    </div>
                  )}
                </p>
              )}
            </>
          )}

          <p className="newscan-section-label">Black-box · deployed application</p>
          <p className="form-group">
            <label htmlFor="deployed">Deployed app URL (optional)</label>
            <input
              id="deployed"
              type="url"
              value={deployedUrl}
              onChange={(e) => setDeployedUrl(e.target.value)}
              placeholder="https://staging.example.com"
            />
          </p>

          <p className="newscan-section-label">Scope &amp; instructions</p>
          <p className="form-group">
            <label htmlFor="instructions">Instructions (optional)</label>
            <textarea
              id="instructions"
              rows={3}
              value={instructions}
              onChange={(e) => setInstructions(e.target.value)}
              placeholder="Focus on authentication and IDOR..."
            />
          </p>
          <p className="form-group">
            <label htmlFor="mode">Scan mode</label>
            <select
              id="mode"
              value={scanMode}
              onChange={(e) => setScanMode(e.target.value as ScanMode)}
            >
              <option value="quick">{SCAN_MODE_LABEL.quick}</option>
              <option value="standard">{SCAN_MODE_LABEL.standard}</option>
              <option value="deep">{SCAN_MODE_LABEL.deep}</option>
            </select>
          </p>

          {connectors.length > 0 && (
            <p className="form-group">
              <label htmlFor="connector">Connector (optional)</label>
              <select
                id="connector"
                value={connectorId}
                onChange={(e) => setConnectorId(e.target.value)}
              >
                <option value="">Direct (no relay)</option>
                {connectors.map((c) => (
                  <option key={c.name} value={c.name}>
                    {c.label} — {[...c.scope_cidrs, ...c.scope_hosts].join(", ")}
                  </option>
                ))}
              </select>
              <small className="form-hint">
                Relay this scan's egress into another account. Targets must fall inside the
                connector's scope.
              </small>
            </p>
          )}
        </section>

        <aside className="card newscan-summary">
          <h2>Pre-flight</h2>
          <p className="newscan-summary__sub">
            Confirm scope before launching an autonomous agent.
          </p>
          <ul className="newscan-summary__list">
            <li className="newscan-summary__row">
              <span className="newscan-summary__key">Mode</span>
              <span className="newscan-summary__val">{SCAN_MODE_LABEL[scanMode]}</span>
            </li>
            <li className="newscan-summary__row">
              <span className="newscan-summary__key">Targets</span>
              {targetCount > 0 ? (
                <span className="newscan-summary__val">
                  {targetCount} ({hasRepo ? "repo" : ""}
                  {hasRepo && hasDeployed ? " + " : ""}
                  {hasDeployed ? "URL" : ""})
                </span>
              ) : (
                <span className="newscan-summary__val newscan-summary__val--muted">
                  none yet
                </span>
              )}
            </li>
            <li className="newscan-summary__row">
              <span className="newscan-summary__key">Branch</span>
              <span
                className={`newscan-summary__val ${branch.trim() ? "" : "newscan-summary__val--muted"}`}
              >
                {branch.trim() || "default"}
              </span>
            </li>
            <li className="newscan-summary__row">
              <span className="newscan-summary__key">Scope</span>
              {diffScope && hasRepo ? (
                <span className="newscan-summary__val">
                  diff vs {diffBase.trim() || "auto"}
                  {previewCount != null
                    ? ` · ${previewCount} file${previewCount === 1 ? "" : "s"}`
                    : ""}
                </span>
              ) : (
                <span className="newscan-summary__val">Full</span>
              )}
            </li>
            <li className="newscan-summary__row">
              <span className="newscan-summary__key">Instructions</span>
              <span
                className={`newscan-summary__val ${instructions.trim() ? "" : "newscan-summary__val--muted"}`}
              >
                {instructions.trim() ? "custom" : "default"}
              </span>
            </li>
          </ul>
          <button type="submit" className="btn" disabled={loading || previewing || targetCount === 0}>
            {loading ? (hasRepo ? "Cloning & starting…" : "Starting…") : "Start scan"}
          </button>
          <p className="newscan-summary__note">
            The agent runs autonomously and may incur LLM cost. You can stop it anytime.
          </p>
        </aside>
      </form>
    </div>
  );
}
