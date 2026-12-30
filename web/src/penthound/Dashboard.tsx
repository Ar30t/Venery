import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api, ScanSummary } from "../api";
import { confirmDialog } from "../components/ConfirmDialog";
import { DELETE_SCAN_CONFIRM } from "./deleteScan";
import StatCard from "../components/StatCard";
import {
  GlyphArrow,
  GlyphCheck,
  GlyphDoc,
  GlyphGlobe,
  GlyphPulse,
  GlyphTarget,
} from "../shell/glyphs";
import { useCountUp } from "../shell/useCountUp";
import "./penthound.css";

function relativeTime(from: number, now: number): string {
  const secs = Math.max(0, Math.round((now - from) / 1000));
  if (secs < 5) return "just now";
  if (secs < 60) return `${secs}s ago`;
  const mins = Math.round(secs / 60);
  if (mins < 60) return `${mins}m ago`;
  const hrs = Math.round(mins / 60);
  if (hrs < 24) return `${hrs}h ago`;
  return `${Math.round(hrs / 24)}d ago`;
}

function statusLabel(status: string) {
  return status.replace(/_/g, " ");
}

function isActiveStatus(status: string) {
  return ["running", "starting", "pending"].includes(status);
}

function DashboardSkeleton() {
  return (
    <div aria-hidden>
      {[0, 1, 2].map((i) => (
        <div key={i} className="scan-row scan-row--skeleton">
          <span className="scan-row__icon" />
          <div className="skeleton skeleton--title" />
        </div>
      ))}
    </div>
  );
}

export default function Dashboard() {
  const navigate = useNavigate();
  const [scans, setScans] = useState<ScanSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [filter, setFilter] = useState("all");
  const [rerunningId, setRerunningId] = useState<string | null>(null);
  const [lastUpdated, setLastUpdated] = useState<number | null>(null);
  // Re-render the relative timestamp without refetching.
  const [, setClockTick] = useState(0);
  // Monotonic id so an earlier (slower) poll can't overwrite a newer one's list
  // — otherwise a deleted scan flickers back or counts revert.
  const latestReqRef = useRef(0);

  const loadScans = useCallback(async (quiet = false) => {
    if (!quiet) setLoading(true);
    else setRefreshing(true);
    // Only clear the page-level error on an explicit (non-quiet) load so a
    // transient background-poll failure can't flash a scary banner over the
    // still-good list the operator is reading.
    if (!quiet) setError(null);
    const reqId = ++latestReqRef.current;
    try {
      const data = await api.listScans();
      if (reqId !== latestReqRef.current) return; // superseded by a newer load
      setScans(data);
      setLastUpdated(Date.now());
      // A successful quiet refresh clears any stale error too.
      setError(null);
    } catch (e) {
      if (reqId !== latestReqRef.current) return;
      // Swallow quiet-refresh failures; only surface errors on explicit loads.
      if (!quiet) {
        setError(e instanceof Error ? e.message : "Failed to load scans");
      }
    } finally {
      if (reqId === latestReqRef.current) {
        setLoading(false);
        setRefreshing(false);
      }
    }
  }, []);

  useEffect(() => {
    loadScans();
    const interval = window.setInterval(() => loadScans(true), 15000);
    return () => window.clearInterval(interval);
  }, [loadScans]);

  // Tick the "updated Xs ago" label every 5s without re-fetching.
  useEffect(() => {
    const t = window.setInterval(() => setClockTick((n) => n + 1), 5000);
    return () => window.clearInterval(t);
  }, []);

  const stats = useMemo(() => {
    const running = scans.filter((s) => isActiveStatus(s.status)).length;
    const completed = scans.filter((s) => s.status === "completed").length;
    const findings = scans.reduce((sum, s) => sum + (s.finding_count ?? 0), 0);
    return { total: scans.length, running, completed, findings };
  }, [scans]);

  // Headline KPIs count up on load (reduced-motion settles instantly).
  const totalN = useCountUp(stats.total) ?? stats.total;
  const runningN = useCountUp(stats.running) ?? stats.running;
  const completedN = useCountUp(stats.completed) ?? stats.completed;
  const findingsN = useCountUp(stats.findings) ?? stats.findings;

  const filtered = useMemo(() => {
    if (filter === "all") return scans;
    if (filter === "active")
      return scans.filter((s) => isActiveStatus(s.status));
    return scans.filter((s) => s.status === filter);
  }, [scans, filter]);

  async function handleDeleteScan(scanId: string) {
    if (!(await confirmDialog(DELETE_SCAN_CONFIRM))) return;
    setError(null);
    try {
      await api.deleteScan(scanId);
      setScans((prev) => prev.filter((s) => s.id !== scanId));
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to delete scan");
    }
  }

  async function handleRerunScan(scanId: string, e: React.MouseEvent) {
    e.preventDefault();
    e.stopPropagation();
    setRerunningId(scanId);
    setError(null);
    try {
      await api.healthReady();
      const result = await api.rerunScan(scanId, { scan_mode: "deep" });
      navigate(`/scan/${result.id}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to start rerun");
    } finally {
      setRerunningId(null);
    }
  }

  function canRerunScan(scan: ScanSummary) {
    if (isActiveStatus(scan.status)) return false;
    return (scan.finding_count ?? 0) > 0;
  }

  return (
    <div className="page page--dashboard">

      <header className="page-header page-animate page-animate--1">
        <div className="page-header__main">
          <h1>Scans</h1>
          <p>Monitor penetration tests and jump back into live runs.</p>
        </div>
        <div className="page-header__actions">
          <button
            type="button"
            className={`btn btn-secondary ${refreshing ? "btn--loading" : ""}`}
            onClick={() => loadScans(true)}
            disabled={loading || refreshing}
            title="Refresh scan list"
          >
            {refreshing ? "Refreshing…" : "Refresh"}
          </button>
          <Link to="/scan/new" className="btn">
            New scan
          </Link>
        </div>
      </header>

      {!loading && !error && (
        <div className="stats-row page-animate page-animate--2">
          <StatCard label="Active scans" value={runningN} icon={<GlyphPulse />} />
          <StatCard label="Completed" value={completedN} icon={<GlyphCheck />} />
          <StatCard label="Total runs" value={totalN} icon={<GlyphTarget />} />
          <StatCard label="Findings" value={findingsN} icon={<GlyphDoc />} />
        </div>
      )}

      {error && (
        <div className="page-alert page-alert--error page-animate">{error}</div>
      )}

      <section className="card scan-list page-animate page-animate--3">
        <div className="page-card__toolbar">
          <div className="page-card__title-group">
            <h2 className="page-card__title">Recent runs</h2>
            {!loading && (
              <span
                className={`pwn-live-meta ${refreshing ? "" : "pwn-live-meta--idle"}`}
                title="Scan list auto-refreshes every 15s"
                aria-live="polite"
              >
                <span className="pwn-live-meta__dot" aria-hidden />
                {refreshing
                  ? "Updating…"
                  : lastUpdated
                    ? `Updated ${relativeTime(lastUpdated, Date.now())}`
                    : "Live"}
              </span>
            )}
          </div>
          <div className="filter-pills" role="group" aria-label="Filter scans">
            {(["all", "active", "completed", "failed", "stopped"] as const).map(
              (key) => (
                <button
                  key={key}
                  type="button"
                  aria-pressed={filter === key}
                  className={`filter-pill ${filter === key ? "filter-pill--active" : ""}`}
                  onClick={() => setFilter(key)}
                >
                  {key}
                </button>
              )
            )}
          </div>
        </div>

        {loading ? (
          <DashboardSkeleton />
        ) : filtered.length === 0 ? (
          <div className="empty-state">
            <div className="empty-state__icon">
              <GlyphTarget />
            </div>
            <h3>{scans.length === 0 ? "No scans yet" : "No matching scans"}</h3>
            <p>
              {scans.length === 0
                ? "Launch your first agent-driven penetration test."
                : "Try a different filter or start a new run."}
            </p>
            <Link to="/scan/new" className="btn">
              Start a scan
            </Link>
          </div>
        ) : (
          <div>
            {filtered.map((s) => (
              <Link key={s.id} to={`/scan/${s.id}`} className="scan-row">
                <span className="scan-row__icon">
                  <GlyphGlobe />
                </span>
                <div className="scan-row__main">
                  <span className="scan-row__name" title={s.run_name || s.id}>
                    {s.run_name || s.id}
                  </span>
                  <span className="scan-row__sub">
                    {s.start_time && (
                      <span>
                        {new Date(s.start_time).toLocaleString(undefined, {
                          dateStyle: "medium",
                          timeStyle: "short",
                        })}
                      </span>
                    )}
                    {s.rerun && <span className="scan-row__tag">Rerun</span>}
                    {s.parent_run_id && (
                      <span>
                        of{" "}
                        {/* A navigate button, not a nested <Link> — an <a> inside the
                            row's <a> is invalid HTML and behaves unpredictably. */}
                        <button
                          type="button"
                          className="scan-row__parent"
                          onClick={(e) => {
                            e.preventDefault();
                            e.stopPropagation();
                            navigate(`/scan/${s.parent_run_id}`);
                          }}
                        >
                          {s.parent_run_id}
                        </button>
                      </span>
                    )}
                  </span>
                </div>
                <span className={`scan-row__status status-badge status-${s.status}`}>
                  {statusLabel(s.status)}
                </span>
                <span className="scan-row__count">
                  <strong>{s.finding_count ?? 0}</strong> findings
                  {s.prior_finding_count != null && s.prior_finding_count > 0 && (
                    <>
                      <br />
                      {s.prior_validated_count ?? 0}/{s.prior_finding_count} validated
                    </>
                  )}
                </span>
                <span className="scan-row__actions">
                  {canRerunScan(s) && (
                    <button
                      type="button"
                      className="btn btn-secondary btn--sm"
                      title="Start rerun validation"
                      disabled={rerunningId === s.id}
                      onClick={(e) => void handleRerunScan(s.id, e)}
                    >
                      {rerunningId === s.id ? "Starting…" : "Rerun"}
                    </button>
                  )}
                  {!isActiveStatus(s.status) && (
                    <button
                      type="button"
                      className="btn btn-secondary btn--sm scan-row__delete"
                      title="Delete scan"
                      onClick={(e) => {
                        e.preventDefault();
                        e.stopPropagation();
                        void handleDeleteScan(s.id);
                      }}
                    >
                      Delete
                    </button>
                  )}
                </span>
                <GlyphArrow />
              </Link>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
