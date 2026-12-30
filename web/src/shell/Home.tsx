import { useCallback, useEffect, useState, type CSSProperties } from "react";
import { Link } from "react-router-dom";
import {
  api,
  type Asset,
  type Finding,
  type FindingsSummary,
  type Posture,
  type ScanSummary,
} from "../api";
import { useAuth } from "../auth/AuthContext";
import SeverityPill from "../components/SeverityPill";
import StatCard from "../components/StatCard";
import { GlyphCheck, GlyphDoc, GlyphPulse, GlyphWarning } from "./glyphs";
import "./home.css";

const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
const FIX_FIRST_LIMIT = 6;
const SCAN_LIMIT = 5;
const RUNNING_POLL_MS = 15_000;

// The statuses that count against posture (see venery/posture.py), in the order
// they're listed within one severity: proven, then unvalidated, then predicted.
const ACTIVE_RANK: Record<string, number> = { confirmed: 0, open: 1, predicted: 2 };

// Grade floors (mirrors _grade in venery/posture.py).
const GRADES = [
  { grade: "F", from: 0, to: 40 },
  { grade: "D", from: 40, to: 60 },
  { grade: "C", from: 60, to: 75 },
  { grade: "B", from: 75, to: 90 },
  { grade: "A", from: 90, to: 100 },
];

const LIFECYCLE = [
  { key: "predicted", label: "Predicted", fill: "var(--sev-info-fill)" },
  { key: "open", label: "Open", fill: "var(--sev-medium-fill)" },
  { key: "confirmed", label: "Confirmed", fill: "var(--sev-critical-fill)" },
  { key: "mitigated", label: "Mitigated", fill: "var(--accent)" },
  { key: "fixed", label: "Fixed", fill: "var(--sev-low-fill)" },
  { key: "refuted", label: "Refuted", fill: "var(--border-strong)" },
];

const SOURCE_LABEL: Record<string, string> = {
  lymer: "Lymer",
  penthound: "Penthound",
  manual: "Manual",
};

/** One request's result: "loading" until it settles, "error" if it failed. */
type Load<T> = T | "loading" | "error";
const ready = <T extends object>(v: Load<T>): v is T => typeof v === "object";

type Findings = { posture: Posture; summary: FindingsSummary; top: Finding[]; assets: Asset[] };

async function loadFindings(): Promise<Findings> {
  const [posture, summary] = await Promise.all([api.posture(), api.findingsSummary()]);
  // Fetch only the worst severities needed to fill the list, not the whole store.
  const bands: string[] = [];
  let covered = 0;
  for (const s of SEVERITIES) {
    const n = posture.by_severity[s] ?? 0;
    if (n === 0) continue;
    bands.push(s);
    covered += n;
    if (covered >= FIX_FIRST_LIMIT) break;
  }
  if (bands.length === 0) return { posture, summary, top: [], assets: [] };
  const [assets, ...lists] = await Promise.all([
    api.listAssets(),
    ...bands.map((severity) => api.listFindings({ severity })),
  ]);
  const top = lists
    .flatMap((list) =>
      list
        .filter((f) => f.status in ACTIVE_RANK)
        .sort(
          (a, b) =>
            ACTIVE_RANK[a.status] - ACTIVE_RANK[b.status] ||
            Date.parse(b.updated_at) - Date.parse(a.updated_at)
        )
    )
    .slice(0, FIX_FIRST_LIMIT);
  return { posture, summary, top, assets };
}

const isRunning = (s: ScanSummary) => ["running", "starting", "pending"].includes(s.status);

const SCAN_TONE: Record<string, string> = {
  completed: "ok",
  failed: "bad",
  running: "run",
  starting: "run",
  pending: "run",
};

const plural = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;
const sentence = (s: string) => s.charAt(0).toUpperCase() + s.slice(1).replace(/[-_]/g, " ");

function ago(iso?: string): string {
  const mins = iso ? Math.round((Date.now() - Date.parse(iso)) / 60_000) : NaN;
  if (Number.isNaN(mins)) return "";
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  if (mins < 60 * 24) return `${Math.round(mins / 60)}h ago`;
  return `${Math.round(mins / (60 * 24))}d ago`;
}

function headline(findings: Load<Findings>, firstRun: boolean): string {
  if (!ready(findings)) return "Security overview";
  if (firstRun) return "Nothing scanned yet";
  const { critical = 0, high = 0 } = findings.posture.by_severity;
  const active = findings.posture.active_findings;
  if (critical && high) return `${critical} critical and ${high} high findings to fix`;
  if (critical) return `${plural(critical, "critical finding")} to fix`;
  if (high) return `${plural(high, "high finding")} to fix`;
  if (active) return `${plural(active, "lower-severity finding")} open`;
  return "No open findings";
}

export default function Home() {
  const { canSeeModule, hasCapability } = useAuth();
  const seesReports = canSeeModule("reports");
  const seesScans = canSeeModule("penthound");
  const readsConfig = hasCapability("platform:config_read");

  const [findings, setFindings] = useState<Load<Findings>>("loading");
  const [scans, setScans] = useState<Load<ScanSummary[]>>("loading");
  const [hasModel, setHasModel] = useState<boolean | null>(null); // null = unknown

  const refreshFindings = useCallback(() => {
    loadFindings().then(setFindings, () => setFindings("error"));
  }, []);
  const refreshScans = useCallback(() => {
    api.listScans().then(setScans, () => setScans("error"));
  }, []);

  useEffect(() => {
    if (seesReports) refreshFindings();
  }, [seesReports, refreshFindings]);
  useEffect(() => {
    if (seesScans) refreshScans();
  }, [seesScans, refreshScans]);
  useEffect(() => {
    if (!readsConfig) return;
    api.getConfig().then(
      (c) => setHasModel(Boolean(c.penthound_llm)),
      () => setHasModel(null)
    );
  }, [readsConfig]);

  // Keep a live scan's status current; idle pages don't poll.
  const anyRunning = ready(scans) && scans.some(isRunning);
  useEffect(() => {
    if (!anyRunning) return;
    const id = window.setInterval(refreshScans, RUNNING_POLL_MS);
    return () => window.clearInterval(id);
  }, [anyRunning, refreshScans]);

  const noScans = !seesScans || (ready(scans) && scans.length === 0);
  const firstRun = ready(findings) && findings.summary.total.count === 0 && noScans;
  const lastScan = ready(scans) ? scans.find((s) => !isRunning(s)) : undefined;
  const facts = [
    ready(findings) && !firstRun && `Posture ${findings.posture.score} of 100`,
    anyRunning && `${plural((scans as ScanSummary[]).filter(isRunning).length, "scan")} running`,
    lastScan && `Last scan ${ago(lastScan.end_time ?? lastScan.start_time)}`,
  ].filter(Boolean);

  return (
    <main className="main home">
      <header className="page-header">
        <div>
          <span className="eyebrow">Overview</span>
          <h1>{headline(findings, firstRun)}</h1>
          <p>
            {firstRun
              ? "Your first results will show up here."
              : facts.join(" · ") || "Findings and scans across Venery."}
          </p>
        </div>
        {!firstRun && (
          <div className="page-header__actions">
            {hasCapability("lymer:run") && (
              <Link to="/lymer" className="btn btn-secondary">
                Model threats
              </Link>
            )}
            {hasCapability("penthound:run") && (
              <Link to="/scan/new" className="btn">
                New scan
              </Link>
            )}
          </div>
        )}
      </header>

      {hasModel === false && !firstRun && (
        <p className="home-notice">
          No AI model is set, so new scans and threat models can’t run.{" "}
          <Link to="/settings">Set one up</Link>
        </p>
      )}

      {firstRun ? (
        <GetStarted hasModel={hasModel} />
      ) : (
        <>
          <div className="stats-row">
            {seesReports && <FindingStats findings={findings} />}
            {seesScans && <ScanStats scans={scans} />}
          </div>
          <div className="home-grid">
            {seesReports && (
              <>
                <FixFirst findings={findings} onRetry={refreshFindings} />
                <PostureCard findings={findings} />
              </>
            )}
            {seesScans && <RecentScans scans={scans} onRetry={refreshScans} />}
            {seesReports && <Lifecycle findings={findings} />}
          </div>
        </>
      )}
    </main>
  );
}

function Failed({ what, onRetry }: { what: string; onRetry: () => void }) {
  return (
    <div className="home-empty">
      <p>Couldn’t load {what}.</p>
      <button type="button" className="btn btn-secondary btn--sm" onClick={onRetry}>
        Try again
      </button>
    </div>
  );
}

function Skeleton({ rows }: { rows: number }) {
  return (
    <div className="home-skeleton" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <span key={i} className="skeleton" />
      ))}
    </div>
  );
}

function FindingStats({ findings }: { findings: Load<Findings> }) {
  const posture = ready(findings) ? findings.posture : null;
  const { critical = 0, high = 0 } = posture?.by_severity ?? {};
  return (
    <>
      <StatCard
        label="Open findings"
        value={posture?.active_findings ?? "—"}
        note="Not yet fixed or ruled out"
        icon={<GlyphDoc />}
      />
      <StatCard
        label="Critical and high"
        value={posture ? critical + high : "—"}
        note="Fix these first"
        icon={<GlyphWarning />}
      />
    </>
  );
}

function ScanStats({ scans }: { scans: Load<ScanSummary[]> }) {
  const list = ready(scans) ? scans : null;
  const completed = list?.filter((s) => s.status === "completed").length;
  const running = list?.filter(isRunning).length;
  return (
    <>
      <StatCard
        label="Active scans"
        value={running ?? "—"}
        note="Starting or running now"
        icon={<GlyphPulse />}
      />
      <StatCard
        label="Finished scans"
        value={completed ?? "—"}
        note={
          list
            ? `${list.length - (completed ?? 0) - (running ?? 0)} stopped early or failed`
            : undefined
        }
        icon={<GlyphCheck />}
      />
    </>
  );
}

function FixFirst({ findings, onRetry }: { findings: Load<Findings>; onRetry: () => void }) {
  const assetName = (id: string | null) => {
    const a = ready(findings) ? findings.assets.find((x) => x.id === id) : undefined;
    return a ? a.name || a.identifier : "";
  };
  return (
    <section className="card home-card home-card--main" aria-labelledby="home-fix">
      <div className="home-card__head">
        <h2 id="home-fix">Fix first</h2>
        {ready(findings) && findings.posture.active_findings > 0 && (
          <Link to="/reports">
            {findings.posture.active_findings === 1
              ? "Open in Reports"
              : `All ${findings.posture.active_findings} open findings`}
          </Link>
        )}
      </div>
      {findings === "loading" ? (
        <Skeleton rows={4} />
      ) : findings === "error" ? (
        <Failed what="findings" onRetry={onRetry} />
      ) : findings.top.length === 0 ? (
        <div className="home-empty">
          <p>Nothing open. Findings from scans and threat models show up here, worst first.</p>
        </div>
      ) : (
        <ul className="home-rows">
          {findings.top.map((f) => (
            <li key={f.id}>
              <Link to={`/reports?finding=${encodeURIComponent(f.id)}`} className="home-finding">
                <SeverityPill severity={f.severity} />
                <span className="home-finding__text">
                  <strong>{f.title}</strong>
                  <span>
                    {[assetName(f.asset_id), SOURCE_LABEL[f.source] ?? f.source]
                      .filter(Boolean)
                      .join(" · ")}
                  </span>
                </span>
                <span className="home-finding__status">{sentence(f.status)}</span>
                <time dateTime={f.updated_at}>{ago(f.updated_at)}</time>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function PostureCard({ findings }: { findings: Load<Findings> }) {
  const p = ready(findings) ? findings.posture : null;
  const band = p && GRADES.find((g) => g.grade === p.grade);
  const next = band && GRADES[GRADES.indexOf(band) + 1];
  const worst = p ? Math.max(1, ...SEVERITIES.map((s) => p.by_severity[s] ?? 0)) : 1;
  return (
    <section className="card home-card" aria-labelledby="home-posture">
      <div className="home-card__head">
        <h2 id="home-posture">Posture</h2>
      </div>
      {findings === "loading" ? (
        <Skeleton rows={4} />
      ) : !p ? (
        <div className="home-empty">
          <p>No score available.</p>
        </div>
      ) : (
        <>
          <p className="home-score">
            <strong>{p.score}</strong> of 100
            <span className={`home-grade home-grade--${p.grade.toLowerCase()}`}>Grade {p.grade}</span>
          </p>
          <div
            className="home-scale"
            role="img"
            aria-label={`Score ${p.score} of 100, grade ${p.grade}`}
            style={{ "--score": p.score } as CSSProperties}
          >
            <span className="home-scale__marker" />
            {GRADES.map((g) => (
              <span
                key={g.grade}
                className={`home-scale__band home-grade--${g.grade.toLowerCase()}${
                  g === band ? " is-current" : ""
                }`}
                style={{ flexGrow: g.to - g.from }}
              >
                {g.grade}
              </span>
            ))}
          </div>
          <p className="home-scale__hint">
            {next
              ? `${plural(next.from - p.score, "point")} to grade ${next.grade}`
              : "Top grade. New findings will lower it."}
          </p>
          <ul className="home-sevs" aria-label="Open findings by severity">
            {SEVERITIES.map((s) => {
              const n = p.by_severity[s] ?? 0;
              return (
                <li key={s}>
                  <Link to={`/reports?severity=${s}`} className={`home-sev severity-${s}`}>
                    <span className="home-sev__name">{sentence(s)}</span>
                    <span className="home-sev__track">
                      <span style={{ width: `${(n / worst) * 100}%` }} />
                    </span>
                    <span className="home-sev__n">{n}</span>
                  </Link>
                </li>
              );
            })}
          </ul>
        </>
      )}
    </section>
  );
}

function RecentScans({ scans, onRetry }: { scans: Load<ScanSummary[]>; onRetry: () => void }) {
  // Running scans first; the API already returns newest first.
  const rows = ready(scans)
    ? [...scans].sort((a, b) => Number(isRunning(b)) - Number(isRunning(a))).slice(0, SCAN_LIMIT)
    : [];
  return (
    <section className="card home-card home-card--main" aria-labelledby="home-scans">
      <div className="home-card__head">
        <h2 id="home-scans">Recent scans</h2>
        {rows.length > 0 && <Link to="/penthound">All scans</Link>}
      </div>
      {scans === "loading" ? (
        <Skeleton rows={3} />
      ) : scans === "error" ? (
        <Failed what="scans" onRetry={onRetry} />
      ) : rows.length === 0 ? (
        <div className="home-empty">
          <p>No scans yet. Point one at a repository or a running app to test it.</p>
        </div>
      ) : (
        <ul className="home-rows">
          {rows.map((s) => (
            <li key={s.id}>
              <Link to={`/scan/${s.id}`} className="home-scan">
                <span className={`home-scan__status home-scan__status--${SCAN_TONE[s.status] ?? "idle"}`}>
                  {sentence(s.status)}
                </span>
                <strong>{s.run_name}</strong>
                <span className="home-scan__n">
                  {typeof s.finding_count === "number" ? plural(s.finding_count, "finding") : ""}
                </span>
                <time dateTime={s.end_time ?? s.start_time}>{ago(s.end_time ?? s.start_time)}</time>
              </Link>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function Lifecycle({ findings }: { findings: Load<Findings> }) {
  const status = ready(findings) ? findings.summary.status : {};
  const total = LIFECYCLE.reduce((sum, s) => sum + (status[s.key] ?? 0), 0);
  return (
    <section className="card home-card" aria-labelledby="home-progress">
      <div className="home-card__head">
        <h2 id="home-progress">All findings by status</h2>
      </div>
      {findings === "loading" ? (
        <Skeleton rows={3} />
      ) : findings === "error" || total === 0 ? (
        <div className="home-empty">
          <p>{findings === "error" ? "No counts available." : "No findings recorded."}</p>
        </div>
      ) : (
        <>
          <div className="home-bar" aria-hidden>
            {LIFECYCLE.filter((s) => status[s.key]).map((s) => (
              <span key={s.key} style={{ flexGrow: status[s.key], background: s.fill }} />
            ))}
          </div>
          <ul className="home-legend">
            {LIFECYCLE.map((s) => (
              <li key={s.key}>
                <Link to={`/reports?status=${s.key}`}>
                  <span className="home-legend__dot" style={{ background: s.fill }} />
                  {s.label}
                  <strong>{status[s.key] ?? 0}</strong>
                </Link>
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}

function GetStarted({ hasModel }: { hasModel: boolean | null }) {
  const { hasCapability } = useAuth();
  const steps = [
    hasCapability("platform:config_read") && {
      title: "Set an AI model",
      body: "Scans and threat models both need one. Add the model name and its API key.",
      to: "/settings",
      action: "Open settings",
      done: hasModel === true,
    },
    hasCapability("lymer:run") && {
      title: "Model the threats",
      body: "Describe the system, or give it a repository or PRD. You get a ranked list of what could go wrong.",
      to: "/lymer",
      action: "Model threats",
      done: false,
    },
    hasCapability("penthound:run") && {
      title: "Run a scan",
      body: "Penthound agents test a repository or a live app and report what they can prove.",
      to: "/scan/new",
      action: "New scan",
      done: false,
    },
  ].filter((s) => s !== false);
  if (steps.length === 0) {
    return (
      <div className="card home-empty">
        <p>Your role can view results but not create them. Ask a teammate to run the first scan.</p>
      </div>
    );
  }
  const nextStep = steps.find((s) => !s.done);
  return (
    <ol className="card home-steps">
      {steps.map((s) => (
        <li key={s.to} className={s.done ? "is-done" : undefined}>
          <div>
            <h2>{s.title}</h2>
            <p>{s.body}</p>
          </div>
          {s.done ? (
            <span className="home-steps__done">Done</span>
          ) : (
            <Link to={s.to} className={s === nextStep ? "btn" : "btn btn-secondary"}>
              {s.action}
            </Link>
          )}
        </li>
      ))}
    </ol>
  );
}
