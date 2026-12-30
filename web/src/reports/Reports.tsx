import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  api,
  type Asset,
  type Finding,
  type FindingEvent,
  type FindingsSummary,
  type Posture,
} from "../api";
import { useCountUp } from "../shell/useCountUp";
import SeverityPill from "../components/SeverityPill";
import StatCard from "../components/StatCard";
import { GlyphCheck, GlyphDoc, GlyphEye, GlyphWarning } from "../shell/glyphs";
import { useModalA11y } from "../components/useModalA11y";
import "./reports.css";

// Single source of truth for every suite module that can emit a finding.
// label = display name, route = where its originating workflow lives. Keeping the
// full registry here means the rollup can never structurally omit a module again.
type ModuleDef = { label: string; route: string | null };
const MODULES: Record<string, ModuleDef> = {
  lymer: { label: "Lymer", route: "/lymer" },
  penthound: { label: "Penthound", route: "/penthound" },
  manual: { label: "Manual", route: null },
};
const MODULE_KEYS = Object.keys(MODULES);
function moduleLabel(src: string): string {
  return MODULES[src]?.label ?? src;
}

const STATUS_OPTIONS = [
  "predicted",
  "open",
  "confirmed",
  "refuted",
  "mitigated",
  "fixed",
  "retired-pending-review",
];
const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
const SEVERITY_RANK: Record<string, number> = Object.fromEntries(
  SEVERITY_ORDER.map((s, i) => [s, i])
);
// Statuses that no longer count against posture (resolved / dismissed / retired).
const RESOLVED_STATUSES = new Set(["fixed", "mitigated", "refuted", "retired-pending-review"]);

type SortKey = "severity" | "module" | "status" | "updated";
type SortDir = "asc" | "desc";

function timeAgo(iso: string): string {
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return "—";
  const s = Math.max(0, Math.round((Date.now() - then) / 1000));
  if (s < 60) return "just now";
  const m = Math.round(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.round(m / 60);
  if (h < 24) return `${h}h ago`;
  const d = Math.round(h / 24);
  if (d < 30) return `${d}d ago`;
  return new Date(iso).toLocaleDateString();
}

function isRecent(iso: string): boolean {
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return false;
  return Date.now() - then < 7 * 24 * 60 * 60 * 1000; // within 7 days
}

function PostureGauge({ score, grade }: { score: number; grade: string }) {
  const R = 46;
  const C = 2 * Math.PI * R;
  const filled = (score / 100) * C;
  const shownScore = useCountUp(score) ?? score;
  return (
    <div className="rep-gauge">
      <svg viewBox="0 0 120 120" width="120" height="120" role="img" aria-label={`Posture score ${score}, grade ${grade}`}>
        <circle cx="60" cy="60" r={R} className="rep-gauge__track" />
        <circle
          cx="60"
          cy="60"
          r={R}
          className="rep-gauge__arc"
          strokeDasharray={`${filled} ${C - filled}`}
          transform="rotate(-90 60 60)"
        />
        <text x="60" y="58" className="rep-gauge__score">
          {shownScore}
        </text>
        <text x="60" y="78" className="rep-gauge__grade">
          {grade}
        </text>
      </svg>
    </div>
  );
}

export default function Reports() {
  // Deep-links from Home (?severity=critical, ?status=fixed, ?source=…) must land
  // filtered. Seed the filters from the URL on mount and mirror changes back so the
  // view stays shareable and back-button-safe.
  const [searchParams, setSearchParams] = useSearchParams();
  const [summary, setSummary] = useState<FindingsSummary | null>(null);
  const [posture, setPosture] = useState<Posture | null>(null);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [assets, setAssets] = useState<Asset[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const [sourceFilter, setSourceFilter] = useState(() => searchParams.get("source") ?? "");
  const [statusFilter, setStatusFilter] = useState(() => searchParams.get("status") ?? "");
  const [severityFilter, setSeverityFilter] = useState(() => searchParams.get("severity") ?? "");
  const [sortKey, setSortKey] = useState<SortKey>("severity");
  const [sortDir, setSortDir] = useState<SortDir>("asc");
  // ?finding=<id> (from the homepage) opens that finding's drawer once.
  const [selectedId, setSelectedId] = useState<string | null>(() => searchParams.get("finding"));
  const [toast, setToast] = useState<{ text: string; kind: "ok" | "err" } | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [s, p, a, f] = await Promise.all([
        api.findingsSummary(),
        api.posture(),
        api.listAssets(),
        api.listFindings({
          source: sourceFilter || undefined,
          status: statusFilter || undefined,
          severity: severityFilter || undefined,
        }),
      ]);
      setSummary(s);
      setPosture(p);
      setAssets(a);
      setFindings(f);
      setUpdatedAt(Date.now());
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load findings");
    } finally {
      setLoading(false);
    }
  }, [sourceFilter, statusFilter, severityFilter]);

  useEffect(() => {
    void load();
  }, [load]);

  // Mirror the active filters into the URL query (replace, so filter tweaks don't
  // spam history), keeping the view shareable and back-button-safe.
  useEffect(() => {
    const next = new URLSearchParams();
    if (severityFilter) next.set("severity", severityFilter);
    if (statusFilter) next.set("status", statusFilter);
    if (sourceFilter) next.set("source", sourceFilter);
    setSearchParams(next, { replace: true });
  }, [severityFilter, statusFilter, sourceFilter, setSearchParams]);

  // Auto-dismiss toast.
  useEffect(() => {
    if (!toast) return;
    const t = window.setTimeout(() => setToast(null), 3200);
    return () => window.clearTimeout(t);
  }, [toast]);

  const assetById = useMemo(() => new Map(assets.map((a) => [a.id, a])), [assets]);
  const assetName = useCallback(
    (id: string | null) => {
      if (!id) return "";
      const a = assetById.get(id);
      return a ? a.name || a.identifier : "";
    },
    [assetById]
  );

  // Default-sort by severity (worst first) then recency, with clickable headers.
  const sortedFindings = useMemo(() => {
    const dir = sortDir === "asc" ? 1 : -1;
    const byRecency = (a: Finding, b: Finding) =>
      new Date(b.updated_at).getTime() - new Date(a.updated_at).getTime();
    return [...findings].sort((a, b) => {
      let cmp = 0;
      if (sortKey === "severity") {
        cmp = (SEVERITY_RANK[a.severity] ?? 99) - (SEVERITY_RANK[b.severity] ?? 99);
        if (cmp === 0) return byRecency(a, b); // recency always breaks severity ties
      } else if (sortKey === "module") {
        cmp = moduleLabel(a.source).localeCompare(moduleLabel(b.source));
      } else if (sortKey === "status") {
        cmp = a.status.localeCompare(b.status);
      } else {
        cmp = new Date(a.updated_at).getTime() - new Date(b.updated_at).getTime();
      }
      if (cmp === 0) cmp = byRecency(a, b);
      return cmp * dir;
    });
  }, [findings, sortKey, sortDir]);

  const selected = useMemo(
    () => sortedFindings.find((f) => f.id === selectedId) ?? null,
    [sortedFindings, selectedId]
  );

  // Detail drawer modal a11y: Escape / focus trap / focus restore / scroll lock.
  const drawerRef = useRef<HTMLElement | null>(null);
  const closeDrawer = useCallback(() => setSelectedId(null), []);
  useModalA11y(Boolean(selected), drawerRef, closeDrawer);

  const [history, setHistory] = useState<FindingEvent[]>([]);
  const historyId = selected?.id;
  const historyVersion = selected?.updated_at;
  useEffect(() => {
    setHistory([]);
    if (!historyId) return;
    let stale = false;
    api
      .findingHistory(historyId)
      .then((events) => !stale && setHistory(events))
      .catch(() => {
        /* the drawer is still useful without its history */
      });
    return () => {
      stale = true;
    };
  }, [historyId, historyVersion]);

  function toggleSort(key: SortKey) {
    if (sortKey === key) {
      setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    } else {
      setSortKey(key);
      // Severity defaults worst-first (asc by rank); time defaults newest-first.
      setSortDir(key === "updated" ? "desc" : "asc");
    }
  }

  async function changeStatus(id: string, status: string) {
    const prev = findings.find((f) => f.id === id)?.status;
    setFindings((cur) => cur.map((f) => (f.id === id ? { ...f, status } : f)));
    try {
      const updated = await api.updateFindingStatus(id, status);
      setFindings((cur) => cur.map((f) => (f.id === id ? updated : f)));
      setToast({ text: `Marked ${status}`, kind: "ok" });
      // `findings` is fetched server-side filtered by statusFilter. If a status
      // filter is active and the row's new status no longer matches it, drop the
      // row so it doesn't linger contradicting the filter (and the count stays
      // honest). The detail drawer is derived from the list, so it closes itself.
      if (statusFilter && status !== statusFilter) {
        setFindings((cur) => cur.filter((f) => f.id !== id));
      }
      void api.findingsSummary().then(setSummary);
      void api.posture().then(setPosture);
    } catch (err) {
      // Roll back the single row instead of a full silent reload.
      if (prev) setFindings((cur) => cur.map((f) => (f.id === id ? { ...f, status: prev } : f)));
      setToast({
        text: err instanceof Error ? `Update failed: ${err.message}` : "Update failed",
        kind: "err",
      });
    }
  }

  const total = summary?.total.count ?? 0;
  const critHigh = (summary?.severity.critical ?? 0) + (summary?.severity.high ?? 0);
  const confirmed = summary?.status.confirmed ?? 0;
  const predicted = summary?.status.predicted ?? 0;
  // Headline KPIs count up on load (reduced-motion settles instantly).
  const totalN = useCountUp(total) ?? total;
  const critHighN = useCountUp(critHigh) ?? critHigh;
  const confirmedN = useCountUp(confirmed) ?? confirmed;
  const predictedN = useCountUp(predicted) ?? predicted;

  // "What changed" band: count active findings touched in the last 7 days.
  const recentActive = useMemo(
    () => findings.filter((f) => !RESOLVED_STATUSES.has(f.status) && isRecent(f.updated_at)).length,
    [findings]
  );
  const recentCritHigh = useMemo(
    () =>
      findings.filter(
        (f) =>
          (f.severity === "critical" || f.severity === "high") &&
          !RESOLVED_STATUSES.has(f.status) &&
          isRecent(f.updated_at)
      ).length,
    [findings]
  );

  const filtersActive = Boolean(sourceFilter || statusFilter || severityFilter);
  const initialLoading = loading && updatedAt === null;

  function sortIndicator(key: SortKey) {
    if (sortKey !== key) return <span className="rep-th__sort" aria-hidden="true">⇅</span>;
    return (
      <span className="rep-th__sort rep-th__sort--on" aria-hidden="true">
        {sortDir === "asc" ? "▲" : "▼"}
      </span>
    );
  }

  return (
    <main className="main page rep-scope">

      <header className="page-header page-animate page-animate--1">
        <div>
          <h1>
            Reports
            <span className="rep-badge">Posture</span>
          </h1>
          <p>Cross-module findings and security posture across the Venery suite.</p>
        </div>
        <div className="page-header__actions">
          {updatedAt !== null && (
            <span className="rep-updated" title={new Date(updatedAt).toLocaleString()}>
              Updated {timeAgo(new Date(updatedAt).toISOString())}
            </span>
          )}
          <button
            type="button"
            className={`btn btn-secondary btn--sm${loading ? " btn--loading" : ""}`}
            onClick={() => load()}
            disabled={loading}
          >
            Refresh
          </button>
        </div>
      </header>

      {error && <div className="page-alert page-alert--error">{error}</div>}

      {/* Posture command band: gauge + what-changed lead the page. */}
      {initialLoading ? (
        <div className="card rep-posture rep-posture--skeleton page-animate page-animate--2">
          <div className="skeleton rep-gauge-skel" />
          <div className="rep-posture__body">
            <div className="skeleton skeleton--title" />
            <div className="skeleton skeleton--line" />
            <div className="skeleton skeleton--short" />
          </div>
        </div>
      ) : (
        posture && (
          <div
            className={`card rep-posture rep-posture--${posture.grade.toLowerCase()} page-animate page-animate--2`}
          >
            <PostureGauge score={posture.score} grade={posture.grade} />
            <div className="rep-posture__body">
              <h3>Security posture</h3>
              <p>
                {posture.active_findings} active finding{posture.active_findings === 1 ? "" : "s"}{" "}
                across the suite. Resolved (fixed / mitigated / refuted) findings don't count;
                confirmed risks weigh more than predictions.
              </p>
              <div className="rep-changed">
                <span className="rep-changed__chip">
                  <strong>{recentActive}</strong> active in last 7d
                </span>
                <span
                  className={`rep-changed__chip${recentCritHigh > 0 ? " rep-changed__chip--hot" : ""}`}
                >
                  <strong>{recentCritHigh}</strong> new critical / high
                </span>
              </div>
            </div>
          </div>
        )
      )}

      <div className="stats-row page-animate page-animate--2">
        {initialLoading ? (
          [0, 1, 2, 3].map((i) => (
            <div key={i} className="stat-card">
              <div className="skeleton rep-stat-skel" />
              <div className="skeleton skeleton--short" />
            </div>
          ))
        ) : (
          <>
            <StatCard label="Total findings" value={totalN} icon={<GlyphDoc />} />
            <StatCard label="Critical and high" value={critHighN} icon={<GlyphWarning />} />
            <StatCard label="Predicted" value={predictedN} icon={<GlyphEye />} />
            <StatCard label="Confirmed" value={confirmedN} icon={<GlyphCheck />} />
          </>
        )}
      </div>

      <div className="card rep-bysource page-animate page-animate--2">
        <h3 className="page-card__title">By module</h3>
        <div className="rep-chips">
          {initialLoading
            ? [0, 1, 2, 3, 4, 5].map((i) => (
                <span key={i} className="skeleton rep-chip-skel" />
              ))
            : MODULE_KEYS.map((src) => {
                const count = summary?.source[src] ?? 0;
                const active = sourceFilter === src;
                return (
                  <button
                    key={src}
                    type="button"
                    className={`rep-chip rep-chip--src${active ? " rep-chip--active" : ""}`}
                    onClick={() => setSourceFilter((cur) => (cur === src ? "" : src))}
                    aria-pressed={active}
                    title={`Filter findings to ${moduleLabel(src)}`}
                  >
                    {moduleLabel(src)} <strong>{count}</strong>
                  </button>
                );
              })}
          {!initialLoading && (
            <span className="rep-chip rep-chip--assets">
              Assets <strong>{assets.length}</strong>
            </span>
          )}
        </div>
      </div>

      <div className="card">
        <div className="page-card__toolbar">
          <h3 className="page-card__title">
            Findings <span className="rep-count">{findings.length}</span>
          </h3>
          <div className="rep-filters">
            <select
              value={sourceFilter}
              onChange={(e) => setSourceFilter(e.target.value)}
              aria-label="Filter by module"
            >
              <option value="">All modules</option>
              {MODULE_KEYS.map((s) => (
                <option key={s} value={s}>
                  {moduleLabel(s)}
                </option>
              ))}
            </select>
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              aria-label="Filter by severity"
            >
              <option value="">All severities</option>
              {SEVERITY_ORDER.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
              aria-label="Filter by status"
            >
              <option value="">All statuses</option>
              {STATUS_OPTIONS.map((s) => (
                <option key={s} value={s}>
                  {s}
                </option>
              ))}
            </select>
            {filtersActive && (
              <button
                type="button"
                className="rep-clear"
                onClick={() => {
                  setSourceFilter("");
                  setSeverityFilter("");
                  setStatusFilter("");
                }}
              >
                Clear
              </button>
            )}
          </div>
        </div>

        {initialLoading ? (
          <div className="rep-skel-rows">
            {[0, 1, 2, 3, 4].map((i) => (
              <div key={i} className="rep-skel-row">
                <div className="skeleton rep-skel-pill" />
                <div className="skeleton skeleton--line" />
                <div className="skeleton rep-skel-pill" />
              </div>
            ))}
          </div>
        ) : sortedFindings.length === 0 ? (
          <p className="findings-list__empty">
            {filtersActive
              ? "No findings match the current filters."
              : "No findings yet. Run a Lymer model to populate the store."}
          </p>
        ) : (
          <div className="rep-table-scroll">
          <table className="table rep-table entrance-fade-up">
            <thead>
              <tr>
                <th scope="col" className="rep-th rep-th--sortable" aria-sort={sortKey === "severity" ? (sortDir === "asc" ? "ascending" : "descending") : "none"}>
                  <button type="button" className="rep-th__btn" onClick={() => toggleSort("severity")}>
                    Severity {sortIndicator("severity")}
                  </button>
                </th>
                <th scope="col">Finding</th>
                <th scope="col" className="rep-th rep-th--sortable" aria-sort={sortKey === "module" ? (sortDir === "asc" ? "ascending" : "descending") : "none"}>
                  <button type="button" className="rep-th__btn" onClick={() => toggleSort("module")}>
                    Module {sortIndicator("module")}
                  </button>
                </th>
                <th scope="col">Asset</th>
                <th scope="col" className="rep-th rep-th--sortable" aria-sort={sortKey === "status" ? (sortDir === "asc" ? "ascending" : "descending") : "none"}>
                  <button type="button" className="rep-th__btn" onClick={() => toggleSort("status")}>
                    Status {sortIndicator("status")}
                  </button>
                </th>
                <th scope="col" className="rep-th rep-th--sortable" aria-sort={sortKey === "updated" ? (sortDir === "asc" ? "ascending" : "descending") : "none"}>
                  <button type="button" className="rep-th__btn" onClick={() => toggleSort("updated")}>
                    Updated {sortIndicator("updated")}
                  </button>
                </th>
              </tr>
            </thead>
            <tbody>
              {sortedFindings.map((f) => {
                const asset = assetName(f.asset_id);
                return (
                  <tr
                    key={f.id}
                    className={`rep-row rep-row--sev-${f.severity}${selectedId === f.id ? " rep-row--active" : ""}`}
                    onClick={() => setSelectedId(f.id)}
                    tabIndex={0}
                    role="button"
                    aria-label={`Open finding ${f.title}`}
                    onKeyDown={(e) => {
                      if (e.key === "Enter" || e.key === " ") {
                        e.preventDefault();
                        setSelectedId(f.id);
                      }
                    }}
                  >
                    <td>
                      <SeverityPill severity={f.severity} />
                    </td>
                    <td>
                      <strong className="rep-title">{f.title}</strong>
                      {f.category && <span className="rep-cat">{f.category}</span>}
                    </td>
                    <td>
                      <span className="rep-src">{moduleLabel(f.source)}</span>
                    </td>
                    <td className="rep-asset" title={asset || "No asset"}>
                      {asset || <span className="rep-asset--none">No asset</span>}
                    </td>
                    <td>
                      <select
                        className={`rep-status rep-status--${f.status}`}
                        value={f.status}
                        aria-label={`Status for ${f.title}`}
                        onClick={(e) => e.stopPropagation()}
                        onChange={(e) => {
                          e.stopPropagation();
                          changeStatus(f.id, e.target.value);
                        }}
                      >
                        {STATUS_OPTIONS.map((s) => (
                          <option key={s} value={s}>
                            {s}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td className="rep-when">
                      {isRecent(f.updated_at) && <span className="rep-new">New</span>}
                      <span title={new Date(f.updated_at).toLocaleString()}>
                        {timeAgo(f.updated_at)}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
          </div>
        )}
      </div>

      {/* Finding detail drawer — turns the rollup into a triage hub. */}
      {selected && (
        <>
          <div className="rep-drawer__backdrop" onClick={closeDrawer} />
          <aside
            className="rep-drawer"
            role="dialog"
            aria-modal="true"
            aria-label={`Finding detail: ${selected.title}`}
            ref={drawerRef}
            tabIndex={-1}
          >
            <div className="rep-drawer__head">
              <div className="rep-drawer__head-main">
                <SeverityPill severity={selected.severity} />
                <span className="rep-src">{moduleLabel(selected.source)}</span>
              </div>
              <button
                type="button"
                className="rep-drawer__close"
                onClick={closeDrawer}
                aria-label="Close detail"
              >
                ✕
              </button>
            </div>

            <h2 className="rep-drawer__title">{selected.title}</h2>
            {selected.category && <p className="rep-drawer__cat">{selected.category}</p>}

            <dl className="rep-drawer__grid">
              <div>
                <dt>Status</dt>
                <dd>
                  <select
                    className={`rep-status rep-status--${selected.status}`}
                    value={selected.status}
                    aria-label="Change status"
                    onChange={(e) => changeStatus(selected.id, e.target.value)}
                  >
                    {STATUS_OPTIONS.map((s) => (
                      <option key={s} value={s}>
                        {s}
                      </option>
                    ))}
                  </select>
                </dd>
              </div>
              <div>
                <dt>Asset</dt>
                <dd className="rep-drawer__asset" title={assetName(selected.asset_id) || "No asset"}>
                  {assetName(selected.asset_id) || "No linked asset"}
                </dd>
              </div>
              <div>
                <dt>Created</dt>
                <dd title={new Date(selected.created_at).toLocaleString()}>
                  {timeAgo(selected.created_at)}
                </dd>
              </div>
              <div>
                <dt>Updated</dt>
                <dd title={new Date(selected.updated_at).toLocaleString()}>
                  {timeAgo(selected.updated_at)}
                </dd>
              </div>
            </dl>

            <section className="rep-drawer__section">
              <h4>Description</h4>
              <p className="rep-drawer__desc">
                {selected.description || "No description provided for this finding."}
              </p>
            </section>

            {history.length > 0 && (
              <section className="rep-drawer__section">
                <h4>History</h4>
                <dl className="rep-drawer__meta">
                  {[...history].reverse().map((h, i) => (
                    <div key={i} className="rep-drawer__meta-row">
                      <dt title={new Date(h.at).toLocaleString()}>{timeAgo(h.at)}</dt>
                      <dd>
                        {h.event === "status"
                          ? h.detail
                          : h.event === "seen"
                            ? "Seen by scan"
                            : "Not seen by scan"}
                        {h.scan_id && (
                          <>
                            {" · "}
                            <Link to={`/scan/${encodeURIComponent(h.scan_id)}`}>{h.scan_id}</Link>
                          </>
                        )}
                      </dd>
                    </div>
                  ))}
                </dl>
              </section>
            )}

            {Object.keys(selected.metadata ?? {}).length > 0 && (
              <section className="rep-drawer__section">
                <h4>Evidence</h4>
                <dl className="rep-drawer__meta">
                  {Object.entries(selected.metadata).map(([k, v]) => (
                    <div key={k} className="rep-drawer__meta-row">
                      <dt>{k}</dt>
                      <dd>{typeof v === "object" ? JSON.stringify(v) : String(v)}</dd>
                    </div>
                  ))}
                </dl>
              </section>
            )}

            {MODULES[selected.source]?.route && (
              <Link
                to={MODULES[selected.source]!.route!}
                className="btn btn-secondary btn--sm rep-drawer__jump"
              >
                View in {moduleLabel(selected.source)} →
              </Link>
            )}
          </aside>
        </>
      )}

      {toast && (
        <div className={`rep-toast rep-toast--${toast.kind}`} role="status" aria-live="polite">
          {toast.text}
        </div>
      )}
    </main>
  );
}
