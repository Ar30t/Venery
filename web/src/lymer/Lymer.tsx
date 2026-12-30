import { Fragment, FormEvent, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { createPortal } from "react-dom";
import { Link, useLocation, useNavigate } from "react-router-dom";
import {
  api,
  type Threat,
  type ThreatModelResult,
  type ThreatModelJobStatus,
  type SavedThreatModel,
  type CoverageCell,
  type ModelDiff,
} from "../api";
import Toggle from "../components/Toggle";
import { useModalA11y } from "../components/useModalA11y";
import TrustBoundaryGraph from "./TrustBoundaryGraph";
import "./lymer.css";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"];
const severityRank = (s: string) => {
  const i = SEVERITY_ORDER.indexOf(s);
  return i === -1 ? SEVERITY_ORDER.length : i;
};

// m:ss elapsed clock for the live progress tracker.
function fmtElapsed(ms: number): string {
  const total = Math.floor(ms / 1000);
  return `${Math.floor(total / 60)}:${String(total % 60).padStart(2, "0")}`;
}

// Compact "2h ago" for the recent/saved list. Empty string for missing/bad input.
function relTime(iso: string): string {
  if (!iso) return "";
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return "";
  const s = Math.max(0, Math.floor((Date.now() - then) / 1000));
  if (s < 60) return "just now";
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 24) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}


// STRIDE category metadata for the filter row and labelling. The `stride` field
// is free text, so we match defensively by the leading letter / keyword.
const STRIDE_CATEGORIES: { id: string; label: string; match: RegExp }[] = [
  { id: "spoofing", label: "Spoofing", match: /spoof/i },
  { id: "tampering", label: "Tampering", match: /tamper/i },
  { id: "repudiation", label: "Repudiation", match: /repudiat/i },
  { id: "info", label: "Info disclosure", match: /(information|info).*disclos|disclos/i },
  { id: "dos", label: "Denial of service", match: /denial|dos|availab/i },
  { id: "eop", label: "Elevation of privilege", match: /elevat|privileg/i },
];

const strideCategoryOf = (stride: string): string | null =>
  STRIDE_CATEGORIES.find((c) => c.match.test(stride))?.id ?? null;

/** A stable identity for a threat so open/filter state survives re-sorting. */
// Prefer the engine's stable id (survives rewordings across re-models); fall
// back to a composite key for older payloads that predate stable_id.
const threatKey = (t: Threat) => t.stable_id || `${t.severity}|${t.stride}|${t.component}|${t.title}`;

/** Build Penthound scan instructions from one or more predicted threats. */
function buildInstructions(system: string, threats: Threat[]): string {
  const head =
    `From the Lymer threat model of "${system}", validate ` +
    `${threats.length > 1 ? `these ${threats.length} predicted threats` : "this predicted threat"}. ` +
    `When you confirm one, cite its [#id] tag in the finding so it links back to the threat model:`;
  const body = threats
    .map(
      (t, i) =>
        `${i + 1}. ${t.stable_id ? `[#${t.stable_id}] ` : ""}` +
        `[${t.severity.toUpperCase()} · ${t.stride}] ${t.title} — ` +
        `target: ${t.component}. ${t.attack_scenario || t.description}`
    )
    .join("\n");
  return `${head}\n${body}`;
}

/** Serialize the whole threat model as a Markdown document for export/paste. */
function buildMarkdown(result: ThreatModelResult): string {
  const lines: string[] = [];
  lines.push(`# Threat model — ${result.name}`, "");
  if (result.summary) lines.push(result.summary, "");

  const c: Record<string, number> = {};
  for (const t of result.threats) c[t.severity] = (c[t.severity] ?? 0) + 1;
  const dist = SEVERITY_ORDER.filter((s) => c[s]).map((s) => `${c[s]} ${s}`).join(", ");
  lines.push(
    `**Components:** ${result.components.length} · ` +
      `**Trust boundaries:** ${result.trust_boundaries.length} · ` +
      `**Threats:** ${result.threats.length}${dist ? ` (${dist})` : ""}`,
    ""
  );

  if (result.trust_boundaries.length > 0) {
    lines.push("## Trust boundaries", "");
    for (const b of result.trust_boundaries) {
      lines.push(`- **${b.name}**${b.description ? ` — ${b.description}` : ""}`);
    }
    lines.push("");
  }

  lines.push("## Threat register", "");
  lines.push("| # | Severity | STRIDE | Component | Threat | Likelihood | Impact | Testable |");
  lines.push("|---|---|---|---|---|---|---|---|");
  const sorted = [...result.threats].sort((a, b) => severityRank(a.severity) - severityRank(b.severity));
  sorted.forEach((t, i) => {
    const cell = (s: string) => s.replace(/\|/g, "\\|").replace(/\n/g, " ");
    lines.push(
      `| ${i + 1} | ${t.severity.toUpperCase()} | ${cell(t.stride)} | ${cell(t.component)} | ` +
        `${cell(t.title)} | ${cell(t.likelihood)} | ${cell(t.impact)} | ${t.penthound_testable ? "yes" : "—"} |`
    );
  });
  lines.push("");

  lines.push("## Detail", "");
  sorted.forEach((t, i) => {
    lines.push(`### ${i + 1}. [${t.severity.toUpperCase()} · ${t.stride}] ${t.title}`);
    lines.push(`*Component:* \`${t.component}\` · *Likelihood:* ${t.likelihood} · *Impact:* ${t.impact}`, "");
    lines.push(t.description, "");
    if (t.attack_scenario) lines.push(`**Attack scenario:** ${t.attack_scenario}`, "");
    if (t.mitigations.length > 0) {
      lines.push("**Mitigations:**");
      for (const m of t.mitigations) lines.push(`- ${m}`);
      lines.push("");
    }
  });

  return lines.join("\n").trim() + "\n";
}

type Tab = "describe" | "github" | "prd" | "pdf";

const TABS: { id: Tab; label: string; desc: string }[] = [
  { id: "describe", label: "Describe", desc: "Paste a system description" },
  { id: "github", label: "GitHub repo", desc: "Analyze a codebase" },
  { id: "prd", label: "PRD link", desc: "From a doc or Confluence" },
  { id: "pdf", label: "Upload PDF", desc: "From a PRD file" },
];

const EXAMPLE = `A web banking app: React SPA talks to a Node REST API over HTTPS.
The API authenticates users with JWTs, reads/writes a PostgreSQL database, and
calls a third-party payments provider. Files are uploaded to S3. Admins use a
separate internal dashboard reachable only over the corporate VPN.`;

// One-tap starter prompts for the Describe tab.
const EXAMPLES: { label: string; text: string }[] = [
  { label: "Banking API", text: EXAMPLE },
  {
    label: "File-upload SaaS",
    text: `A file-upload SaaS: the browser uploads files directly to S3 via presigned URLs issued by a Python API. The API stores metadata in DynamoDB, runs antivirus scanning in a Lambda triggered by S3 events, and serves downloads through a CDN with signed cookies. Auth is via Cognito user pools; admins manage tenants from a separate internal console.`,
  },
  {
    label: "Microservices + queue",
    text: `An e-commerce platform: an API gateway routes to order, payment, and inventory microservices over gRPC. Services publish events to Kafka and a worker fleet consumes them. Each service owns its own PostgreSQL. Secrets come from Vault; service-to-service traffic is mTLS inside the cluster, and public traffic terminates TLS at the gateway.`,
  },
];

// Inline line-icons for the source method cards (inherit currentColor).
function methodIcon(id: Tab) {
  switch (id) {
    case "describe":
      return (
        <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" aria-hidden="true">
          <path d="M4 6h16M4 12h16M4 18h10" />
        </svg>
      );
    case "github":
      return (
        <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <circle cx="6" cy="6" r="2.4" />
          <circle cx="6" cy="18" r="2.4" />
          <circle cx="18" cy="8" r="2.4" />
          <path d="M6 8.4v7.2M8.4 6H13a3 3 0 0 1 3 3v.6" />
        </svg>
      );
    case "prd":
      return (
        <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M10 13.5a3.5 3.5 0 0 0 5 0l3-3a3.5 3.5 0 0 0-5-5l-1 1" />
          <path d="M14 10.5a3.5 3.5 0 0 0-5 0l-3 3a3.5 3.5 0 0 0 5 5l1-1" />
        </svg>
      );
    case "pdf":
      return (
        <svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M14 3H7a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V8z" />
          <path d="M14 3v5h5" />
        </svg>
      );
    default:
      return null;
  }
}

/** Collapsible DefectDojo integration settings for Lymer. Reads/writes the
 *  lymer_defectdojo_* config keys; the Dojo URL/token live in the main Settings. */
function DefectDojoSettings() {
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [saved, setSaved] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  const [configured, setConfigured] = useState(false);
  const [form, setForm] = useState({
    enabled: false,
    product_name: "Threat Models",
    engagement_prefix: "Lymer",
    minimum_severity: "Info",
    sync_severity: true,
    verified_on_confirm: true,
  });
  const drawerRef = useRef<HTMLElement>(null);

  const load = useCallback(async (silent = false) => {
    if (!silent) setLoading(true);
    try {
      const c = await api.getConfig();
      setConfigured(Boolean(c.lymer_defectdojo_configured));
      setForm({
        enabled: (c.lymer_defectdojo_enabled ?? "0") === "1",
        product_name: c.lymer_defectdojo_product_name ?? "Threat Models",
        engagement_prefix: c.lymer_defectdojo_engagement_prefix ?? "Lymer",
        minimum_severity: c.lymer_defectdojo_minimum_severity ?? "Info",
        sync_severity: (c.lymer_defectdojo_sync_severity ?? "1") !== "0",
        verified_on_confirm: (c.lymer_defectdojo_verified_on_confirm ?? "1") !== "0",
      });
    } catch {
      /* leave defaults */
    }
    if (!silent) setLoading(false);
  }, []);
  useEffect(() => {
    void load();
  }, [load]);

  const close = useCallback(() => setOpen(false), []);
  useModalA11y(open, drawerRef, close);

  // Re-read server truth and clear transient save state each time the drawer opens,
  // so a stale "Saved" pill or an out-of-band Settings change can't linger.
  useEffect(() => {
    if (!open) return;
    setSaved(false);
    setSaveError(null);
    void load(true);
  }, [open, load]);

  // Any edit invalidates the "Saved" confirmation until the user saves again.
  const update = (patch: Partial<typeof form>) => {
    setSaved(false);
    setSaveError(null);
    setForm((f) => ({ ...f, ...patch }));
  };

  const save = async () => {
    setSaving(true);
    setSaved(false);
    setSaveError(null);
    try {
      await api.updateConfig({
        lymer_defectdojo_enabled: form.enabled ? "1" : "0",
        lymer_defectdojo_product_name: form.product_name,
        lymer_defectdojo_engagement_prefix: form.engagement_prefix,
        lymer_defectdojo_minimum_severity: form.minimum_severity,
        lymer_defectdojo_sync_severity: form.sync_severity ? "1" : "0",
        lymer_defectdojo_verified_on_confirm: form.verified_on_confirm ? "1" : "0",
      });
      await load(true); // re-hydrate from server (picks up `configured` set elsewhere)
      setSaved(true);
    } catch (e) {
      setSaveError(e instanceof Error ? e.message : "Failed to save settings");
    }
    setSaving(false);
  };

  const status = !form.enabled
    ? { cls: "off", label: configured ? "Off" : "Not set up" }
    : configured
      ? { cls: "ok", label: "On" }
      : { cls: "warn", label: "Needs config" };

  const statusPill = (
    <span className={`ly-dd-status ly-dd-status--${status.cls}`}>
      <span className="ly-dd__dot" />
      {status.label}
    </span>
  );

  return (
    <>
      <button
        type="button"
        className="ly-dd-chip"
        onClick={() => setOpen(true)}
        aria-haspopup="dialog"
        aria-expanded={open}
      >
        <span className="ly-dd-chip__icon" aria-hidden>
          DD
        </span>
        <span className="ly-dd-chip__label">DefectDojo</span>
        {statusPill}
      </button>

      {createPortal(
        open ? (
          <div className="ly-dd-overlay" role="presentation">
            <button
              type="button"
              className="ly-dd-scrim"
              aria-label="Close DefectDojo settings"
              onClick={close}
            />
            <aside
              ref={drawerRef}
              tabIndex={-1}
              className="ly-dd-drawer"
              role="dialog"
              aria-modal="true"
              aria-label="DefectDojo integration settings"
            >
              <header className="ly-dd-drawer__head">
                <span className="ly-dd-chip__icon" aria-hidden>
                  DD
                </span>
                <div className="ly-dd-drawer__titles">
                  <h2 className="ly-dd-drawer__title">DefectDojo integration</h2>
                  <p className="ly-dd-drawer__sub">Push the threat register to your engagement</p>
                </div>
                {statusPill}
                <button
                  type="button"
                  className="ly-dd-drawer__close"
                  onClick={close}
                  disabled={saving}
                  aria-label="Close"
                >
                  ×
                </button>
              </header>

              <div className="ly-dd-drawer__body">
                {!configured && (
                  <p className="ly-dd__notice">
                    <span className="ly-dd__notice-dot" />
                    Set the DefectDojo URL and API token in <Link to="/settings">Settings</Link>{" "}
                    first — this integration reuses that same instance.
                  </p>
                )}

                <div className="ly-dd__toggles">
                  <Toggle
                    id="ly-dd-enabled"
                    label="Enable integration"
                    hint="Push threat models to DefectDojo on every re-model"
                    checked={form.enabled}
                    onChange={(on) => update({ enabled: on })}
                  />
                </div>

                <fieldset
                  className={`ly-dd__fields ${form.enabled ? "" : "ly-dd__fields--disabled"}`}
                  disabled={!form.enabled}
                >
                  <p className="form-group">
                    <label htmlFor="ly-dd-product">Product name</label>
                    <input
                      id="ly-dd-product"
                      value={form.product_name}
                      onChange={(e) => update({ product_name: e.target.value })}
                      placeholder="Threat Models"
                    />
                  </p>
                  <div className="ly-dd__field-row">
                    <p className="form-group">
                      <label htmlFor="ly-dd-eng">Engagement prefix</label>
                      <input
                        id="ly-dd-eng"
                        value={form.engagement_prefix}
                        onChange={(e) => update({ engagement_prefix: e.target.value })}
                        placeholder="Lymer"
                      />
                    </p>
                    <p className="form-group">
                      <label htmlFor="ly-dd-sev">Minimum severity</label>
                      <select
                        id="ly-dd-sev"
                        value={form.minimum_severity}
                        onChange={(e) => update({ minimum_severity: e.target.value })}
                      >
                        {["Info", "Low", "Medium", "High", "Critical"].map((s) => (
                          <option key={s} value={s}>
                            {s}
                          </option>
                        ))}
                      </select>
                    </p>
                  </div>
                  <div className="ly-dd__toggles ly-dd__toggles--sub">
                    <Toggle
                      id="ly-dd-sync"
                      label="Sync severity re-rates"
                      hint="Only when the analyst hasn't edited the Dojo finding"
                      checked={form.sync_severity}
                      onChange={(on) => update({ sync_severity: on })}
                    />
                    <Toggle
                      id="ly-dd-verify"
                      label="Mark verified on Penthound confirm"
                      hint="Never reopens closed / risk-accepted findings"
                      checked={form.verified_on_confirm}
                      onChange={(on) => update({ verified_on_confirm: on })}
                    />
                  </div>
                </fieldset>
              </div>

              <footer className="ly-dd-drawer__foot">
                {saveError ? (
                  <span className="ly-dd__pushmsg ly-dd__pushmsg--err" role="alert">
                    {saveError}
                  </span>
                ) : saved ? (
                  <span className="ly-dd__saved">
                    <span className="ly-dd__dot" />
                    Saved
                  </span>
                ) : null}
                <button
                  type="button"
                  className="btn btn-secondary btn--sm"
                  onClick={close}
                  disabled={saving}
                >
                  Close
                </button>
                <button
                  type="button"
                  className="btn btn-primary btn--sm"
                  onClick={save}
                  disabled={saving || loading}
                >
                  {saving ? "Saving…" : "Save changes"}
                </button>
              </footer>
            </aside>
          </div>
        ) : null,
        document.body,
      )}
    </>
  );
}

/** "Push to DefectDojo" action shown on a persisted model when the integration is live. */
function DefectDojoPushButton({ assetId }: { assetId: string }) {
  const [live, setLive] = useState(false);
  const [pushing, setPushing] = useState(false);
  const [msg, setMsg] = useState<{ text: string; ok: boolean } | null>(null);
  const [canForce, setCanForce] = useState(false);
  useEffect(() => {
    let alive = true;
    api
      .getDefectdojoStatus()
      .then((s) => {
        if (alive) setLive(s.enabled && s.configured);
      })
      .catch(() => {});
    return () => {
      alive = false;
    };
  }, []);
  // Let a success/"up to date" message fade so it doesn't linger indefinitely.
  useEffect(() => {
    if (!msg || !msg.ok) return undefined;
    const id = window.setTimeout(() => {
      setMsg(null);
      setCanForce(false);
    }, 6000);
    return () => window.clearTimeout(id);
  }, [msg]);
  if (!live) return null;
  const push = async (force = false) => {
    setPushing(true);
    setMsg(null);
    setCanForce(false);
    try {
      const r = await api.pushThreatModelToDefectdojo(assetId, force);
      setMsg({ text: r.pushed ? `Pushed v${r.version}` : "Up to date", ok: true });
      setCanForce(!r.pushed); // nothing changed → offer a forced re-push
    } catch (e) {
      setMsg({ text: e instanceof Error ? e.message : "Push failed", ok: false });
    }
    setPushing(false);
  };
  return (
    <>
      <button
        type="button"
        className="btn btn-secondary btn--sm"
        onClick={() => push()}
        disabled={pushing}
      >
        {pushing ? "Pushing…" : "Push to DefectDojo"}
      </button>
      {msg && (
        <span className={`ly-dd__pushmsg ly-dd__pushmsg--${msg.ok ? "ok" : "err"}`}>
          {msg.text}
        </span>
      )}
      {canForce && !pushing && (
        <button type="button" className="ly-dd__force" onClick={() => push(true)}>
          Force re-push
        </button>
      )}
    </>
  );
}

export default function Lymer() {
  const navigate = useNavigate();
  const location = useLocation();
  const seed = (location.state ?? null) as { seedDescription?: string } | null;
  const [tab, setTab] = useState<Tab>("describe");
  const [name, setName] = useState("");
  const [description, setDescription] = useState(seed?.seedDescription ?? "");
  const [repoUrl, setRepoUrl] = useState("");
  const [repoRef, setRepoRef] = useState("");
  const [prdSource, setPrdSource] = useState<"github_file" | "confluence">("github_file");
  const [prdUrl, setPrdUrl] = useState("");
  const [pdfFile, setPdfFile] = useState<File | null>(null);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ThreatModelResult | null>(null);
  // Live async-job tracking: POST returns a job id; we poll it for stage + result.
  const [jobId, setJobId] = useState<string | null>(null);
  const [job, setJob] = useState<ThreatModelJobStatus | null>(null);
  const [elapsedMs, setElapsedMs] = useState(0);
  // "Recent & saved" browser: in-flight jobs to reattach to (server memory) and
  // durably persisted models to reopen (survive a restart). See refreshLists.
  const [recentJobs, setRecentJobs] = useState<ThreatModelJobStatus[]>([]);
  const [savedModels, setSavedModels] = useState<SavedThreatModel[]>([]);
  const [openingAssetId, setOpeningAssetId] = useState<string | null>(null);
  // Reattach bookkeeping: `reconnecting` drives the pre-first-poll label; the refs
  // let the async poll fail fast on a ghost job and anchor the elapsed clock to the
  // job's real start (not the reattach moment) — read/written outside render.
  const [reconnecting, setReconnecting] = useState(false);
  const reattachRef = useRef(false);
  const startRef = useRef<number | null>(null);
  // Re-model diff vs the previous persisted version (Phase 4).
  const [diff, setDiff] = useState<ModelDiff | null>(null);
  const [severityFilter, setSeverityFilter] = useState<string>("all");
  const [strideFilter, setStrideFilter] = useState<string>("all");
  const [query, setQuery] = useState("");
  const [testableOnly, setTestableOnly] = useState(false);
  // Open accordion rows keyed by stable threat identity (not filtered index),
  // so the right rows stay open across sort/filter changes.
  const [openKeys, setOpenKeys] = useState<Set<string>>(() => new Set());
  const [copied, setCopied] = useState(false);
  // Target carried over to Penthound (known only when modeling from a repo).
  const [sourceTarget, setSourceTarget] = useState("");
  // Workspace view: once a model exists, collapse the input to a compact bar;
  // the "New model" action re-expands it.
  const [formExpanded, setFormExpanded] = useState(true);

  useEffect(() => {
    if (result) setFormExpanded(false);
  }, [result]);

  // Pull the two browser lists. Best-effort: a failure here must never block the
  // form, so swallow errors (the panel just stays as-is / empty).
  const refreshLists = useCallback(() => {
    api.listThreatModelJobs().then(setRecentJobs).catch(() => {});
    api.listThreatModels().then(setSavedModels).catch(() => {});
  }, []);

  // On mount: load the lists. A job left running server-side is NOT auto-opened
  // into the full processing view (that would trap you on it — e.g. a stuck job —
  // every time you open the page); instead it shows under "In progress" for an
  // explicit, escapable reattach.
  useEffect(() => {
    refreshLists();
  }, [refreshLists]);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    try {
      if (tab === "describe" && !description.trim()) {
        throw new Error("Describe the system you want to threat model.");
      }
      if (tab === "github" && !repoUrl.trim()) {
        throw new Error("Enter a GitHub repository URL.");
      }
      if (tab === "prd" && !prdUrl.trim()) {
        throw new Error("Enter the PRD document URL.");
      }
      if (tab === "pdf" && !pdfFile) {
        throw new Error("Choose a PDF to upload.");
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
      return;
    }

    setLoading(true);
    setOpenKeys(new Set());
    setSeverityFilter("all");
    setStrideFilter("all");
    setQuery("");
    setTestableOnly(false);
    setJob(null);
    setElapsedMs(0);
    try {
      const nm = name.trim() || undefined;
      let res: { job_id: string };
      if (tab === "describe") {
        res = await api.submitThreatModelJob({ mode: "text", description: description.trim(), name: nm });
      } else if (tab === "github") {
        res = await api.submitThreatModelJob({
          mode: "github_repo",
          url: repoUrl.trim(),
          ref: repoRef.trim() || undefined,
          name: nm,
        });
      } else if (tab === "prd") {
        res = await api.submitThreatModelJob({ mode: prdSource, url: prdUrl.trim(), name: nm });
      } else {
        res = await api.submitThreatModelJobFromPdf(pdfFile as File, nm);
      }
      setSourceTarget(tab === "github" ? repoUrl.trim() : "");
      // Hand off to the polling effect; it clears `loading` on done/error.
      reattachRef.current = false; // a fresh job: it exists server-side, poll normally
      setReconnecting(false);
      startRef.current = Date.now();
      setJobId(res.job_id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to model threats");
      setLoading(false);
    }
  }

  // Poll the running job for stage transitions; render the result on completion.
  useEffect(() => {
    if (!jobId) return;
    let cancelled = false;
    let timer = 0;
    let fails = 0;
    let ok = false; // have we reached the job at least once this run?
    const tick = async () => {
      try {
        const s = await api.getThreatModelJob(jobId);
        if (cancelled) return;
        ok = true;
        fails = 0;
        setJob(s);
        setReconnecting(false);
        // Anchor the elapsed clock to the job's true start, not the reattach moment.
        const startedAt = s.created_at ? new Date(s.created_at).getTime() : NaN;
        if (!Number.isNaN(startedAt)) startRef.current = startedAt;
        if (s.status === "done" && s.result) {
          setResult(s.result);
          setJobId(null);
          setLoading(false);
          refreshLists(); // the newly-saved model should appear in the panel
          return;
        }
        if (s.status === "error") {
          setError(s.error || "Failed to model threats");
          setJobId(null);
          setLoading(false);
          refreshLists();
          return;
        }
      } catch {
        // Tolerate transient blips, but give up if the job stays unreachable
        // (e.g. the server restarted and lost the in-memory job record). A reattach
        // to a ghost id (evicted / lost) 404s every tick, so fail fast there (~1.2s)
        // instead of ~6s of "Reconnecting…" — but still allow one blip (limit 2, not
        // 1), since a transient error shouldn't abandon a genuinely-running job.
        if (cancelled) return;
        const limit = reattachRef.current && !ok ? 2 : 5;
        if (++fails >= limit) {
          setError("Lost track of the threat-model job (the server may have restarted). Try again.");
          setJobId(null);
          setLoading(false);
          setReconnecting(false);
          refreshLists(); // drop back to the panel; a persisted model shows under Saved
          return;
        }
      }
      if (!cancelled) timer = window.setTimeout(tick, 1200);
    };
    tick();
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [jobId, refreshLists]);

  // Elapsed-time ticker while a job is in flight. Reads startRef (set by the
  // submit/reattach entry points and corrected to the job's real start by the
  // poll) so a reattached long-running job shows its true age, not 0:00.
  useEffect(() => {
    if (!jobId) return;
    const compute = () =>
      setElapsedMs(startRef.current != null ? Math.max(0, Date.now() - startRef.current) : 0);
    compute();
    const id = window.setInterval(compute, 1000);
    return () => window.clearInterval(id);
  }, [jobId]);

  // Once a model is persisted, fetch what changed vs the previous version.
  const assetId = result?.asset_id;
  useEffect(() => {
    setDiff(null); // clear any stale diff from a previous asset before fetching
    if (!assetId) return;
    let cancelled = false;
    api
      .getThreatModelDiff(assetId)
      .then((r) => {
        if (!cancelled) setDiff(r.available && r.diff ? r.diff : null);
      })
      .catch(() => {
        if (!cancelled) setDiff(null);
      });
    return () => {
      cancelled = true;
    };
  }, [assetId]);

  // Reattach to a job from the panel (running → track it; finished → the poll
  // fetches its full result and renders it). Same machinery as a fresh submit.
  function openJob(id: string, createdAt?: string) {
    setError(null);
    setResult(null);
    setDiff(null);
    setJob(null);
    reattachRef.current = true; // may be a ghost id → poll fails fast on 404
    const started = createdAt ? new Date(createdAt).getTime() : NaN;
    startRef.current = Number.isNaN(started) ? Date.now() : started;
    setReconnecting(true);
    setElapsedMs(0);
    setLoading(true);
    setFormExpanded(false);
    setJobId(id);
  }

  // Stop watching the in-flight job without cancelling it — the work keeps running
  // server-side and stays reopenable from the panel. This is the escape hatch from
  // the processing view (e.g. a slow or stuck job) back to the page.
  function stopWatching() {
    setJobId(null);
    setLoading(false);
    setReconnecting(false);
    refreshLists();
  }

  // Reopen a durably-persisted model from the store (survives restarts). Reads
  // fast from local SQLite, so no full-screen stage tracker — just a per-row hint.
  async function openSaved(saved: SavedThreatModel) {
    setError(null);
    setOpeningAssetId(saved.asset_id);
    try {
      const model = await api.getPersistedThreatModel(saved.asset_id);
      setResult(model);
      // Restore the repo as the Penthound target so "Send to Penthound" carries it (a
      // repo asset's identifier is the source URL). Non-repo sources have no
      // scannable target, matching a fresh submit from a non-github tab.
      setSourceTarget(saved.kind === "repo" ? saved.identifier : "");
      setFormExpanded(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to open the saved model");
    } finally {
      setOpeningAssetId(null);
    }
  }

  function validateInPenthound(threats: Threat[]) {
    if (threats.length === 0) return;
    navigate("/scan/new", {
      state: {
        fromLymer: true,
        target: sourceTarget || undefined,
        instructions: buildInstructions(result?.name ?? "the system", threats),
        seed: threats.map((t) => ({
          stable_id: t.stable_id ?? "",
          title: t.title,
          component: t.component,
          stride: t.stride,
          severity: t.severity,
        })),
      },
    });
  }

  async function copyMarkdown() {
    if (!result) return;
    const md = buildMarkdown(result);
    try {
      await navigator.clipboard.writeText(md);
      setCopied(true);
    } catch {
      // Clipboard can be blocked (insecure context / permissions). Fall back to
      // a download so the export action never silently dead-ends.
      const blob = new Blob([md], { type: "text/markdown" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `${(result.name || "threat-model").replace(/[^\w.-]+/g, "_")}.md`;
      a.click();
      URL.revokeObjectURL(url);
    }
  }

  // Reset the "Copied" affordance shortly after it fires.
  useEffect(() => {
    if (!copied) return;
    const id = window.setTimeout(() => setCopied(false), 2000);
    return () => window.clearTimeout(id);
  }, [copied]);

  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const t of result?.threats ?? []) c[t.severity] = (c[t.severity] ?? 0) + 1;
    return c;
  }, [result]);

  // STRIDE categories actually present, in canonical order, with counts.
  const strideCounts = useMemo(() => {
    const c: Record<string, number> = {};
    for (const t of result?.threats ?? []) {
      const cat = strideCategoryOf(t.stride);
      if (cat) c[cat] = (c[cat] ?? 0) + 1;
    }
    return c;
  }, [result]);

  const visible = useMemo(() => {
    const threats = result?.threats ?? [];
    const q = query.trim().toLowerCase();
    return threats
      .filter((t) => severityFilter === "all" || t.severity === severityFilter)
      .filter((t) => strideFilter === "all" || strideCategoryOf(t.stride) === strideFilter)
      .filter((t) => !testableOnly || t.penthound_testable)
      .filter(
        (t) =>
          !q ||
          t.title.toLowerCase().includes(q) ||
          t.component.toLowerCase().includes(q) ||
          t.stride.toLowerCase().includes(q) ||
          t.description.toLowerCase().includes(q) ||
          (t.attack_scenario ?? "").toLowerCase().includes(q)
      )
      .sort((a, b) => {
        const s = severityRank(a.severity) - severityRank(b.severity);
        return s !== 0 ? s : a.component.localeCompare(b.component);
      });
  }, [result, severityFilter, strideFilter, testableOnly, query]);

  const filtersActive =
    severityFilter !== "all" || strideFilter !== "all" || testableOnly || query.trim() !== "";

  function clearFilters() {
    setSeverityFilter("all");
    setStrideFilter("all");
    setTestableOnly(false);
    setQuery("");
  }

  const highImpact = (counts.critical ?? 0) + (counts.high ?? 0);
  const totalThreats = result?.threats.length ?? 0;

  // Lookup for resolving attack-path steps (stable_ids) back to their threats.
  const threatById = useMemo(
    () => new Map((result?.threats ?? []).map((t) => [t.stable_id, t] as const)),
    [result],
  );

  const highRiskTestable = useMemo(
    () =>
      (result?.threats ?? []).filter(
        (t) => t.penthound_testable && (t.severity === "critical" || t.severity === "high")
      ),
    [result]
  );

  // One-line posture verdict driven by the worst-present severity.
  const verdict = useMemo(() => {
    if (totalThreats === 0) return null;
    if ((counts.critical ?? 0) > 0)
      return { tone: "critical", text: `${counts.critical} critical ${counts.critical === 1 ? "threat" : "threats"} — remediate before ship.` };
    if ((counts.high ?? 0) > 0)
      return { tone: "high", text: `${counts.high} high-severity ${counts.high === 1 ? "threat" : "threats"} — prioritize this sprint.` };
    if ((counts.medium ?? 0) > 0)
      return { tone: "medium", text: "No critical/high threats — medium risks to schedule." };
    return { tone: "low", text: "Only low/info threats identified — posture looks healthy." };
  }, [counts, totalThreats]);

  // Ordered stage tracker shown while a job runs. The PDF path skips source
  // resolution (the document is uploaded directly), so omit that step.
  const stageSteps = useMemo(() => {
    const steps: { id: string; label: string }[] = [{ id: "queued", label: "Queued" }];
    if (tab !== "pdf")
      steps.push({
        id: "resolving_source",
        label: tab === "github" ? "Fetching & analyzing code" : "Resolving source",
      });
    steps.push(
      { id: "modeling", label: "Modeling STRIDE threats" },
      { id: "persisting", label: "Saving the model" },
    );
    return steps;
  }, [tab]);

  // Jobs still working server-side — the ones worth offering to reattach to.
  const activeJobs = useMemo(
    () => recentJobs.filter((j) => j.status === "queued" || j.status === "running"),
    [recentJobs],
  );

  // Finished jobs whose store write failed (asset_id never set): not in "Saved",
  // and not "in progress" — the one surface left to reopen the in-memory result.
  const unsavedFinished = useMemo(
    () => recentJobs.filter((j) => j.status === "done" && !j.asset_id),
    [recentJobs],
  );

  // Map the backend job's status/stage onto the step list to find the live step.
  const currentStage =
    !job || job.status === "queued"
      ? "queued"
      : job.stage && job.stage !== "done"
        ? job.stage
        : "modeling";
  const currentStepIndex = Math.max(
    0,
    stageSteps.findIndex((s) => s.id === currentStage),
  );

  const busyLabel = reconnecting
    ? "Reconnecting…"
    : `${stageSteps[currentStepIndex]?.label ?? "Modeling threats"}…`;
  const busyDetail = reconnecting
    ? "Reconnecting to a threat model already running in the background."
    : currentStage === "queued"
      ? "Queued — waiting for a free modeling slot."
      : currentStage === "resolving_source"
        ? tab === "github"
          ? "Cloning the repo via the GitHub API and inferring architecture & trust boundaries."
          : "Fetching and extracting the source document."
        : currentStage === "persisting"
          ? "Saving the model and ranking threats by severity."
          : "Decomposing the system into components and data flows, then enumerating STRIDE threats.";

  return (
    <main className="main page ly-scope">

      <header className="page-header page-animate page-animate--1">
        <div>
          <h1>
            Lymer
            <span className="ly-badge">STRIDE</span>
          </h1>
          <p>
            AI threat modeling — describe a system, point at a repo, or drop a PRD, and
            get a risk-ranked threat register. Model. Rank. Mitigate.
          </p>
        </div>
        <DefectDojoSettings />
      </header>

      {error && <div className="page-alert page-alert--error">{error}</div>}

      {!loading && (formExpanded || !result) && (
        <>
        <div className={`ly-startup${!result ? " ly-startup--hero" : ""}`}>
          {!result && (
            <aside className="ly-hero__intro page-animate page-animate--1">
              <h2 className="ly-hero__title">Model the threats before they ship</h2>
              <p className="ly-hero__sub">
                Turn a description, GitHub repo, or PRD into a STRIDE threat model —
                components, trust boundaries, and ranked threats — then validate the
                testable ones in Penthound.
              </p>
              <ul className="ly-hero__stride" aria-label="STRIDE categories">
                <li><span>S</span> Spoofing</li>
                <li><span>T</span> Tampering</li>
                <li><span>R</span> Repudiation</li>
                <li><span>I</span> Info disclosure</li>
                <li><span>D</span> Denial of service</li>
                <li><span>E</span> Elevation of privilege</li>
              </ul>
            </aside>
          )}
      <form className="card ly-form page-animate page-animate--2" onSubmit={handleSubmit}>
        <p className="ly-form__lead">Choose a source — we'll model the STRIDE threats.</p>
        <div className="ly-methods" role="group" aria-label="Threat-model source">
          {TABS.map((t) => (
            <button
              key={t.id}
              type="button"
              aria-pressed={tab === t.id}
              className={`ly-method${tab === t.id ? " ly-method--active" : ""}`}
              onClick={() => setTab(t.id)}
              disabled={loading}
            >
              <span className="ly-method__icon" aria-hidden="true">{methodIcon(t.id)}</span>
              <span className="ly-method__label">{t.label}</span>
              <span className="ly-method__desc">{t.desc}</span>
              <span className="ly-method__check" aria-hidden="true">✓</span>
            </button>
          ))}
        </div>

        <div className="form-group">
          <label htmlFor="ly-name">System name (optional)</label>
          <input
            id="ly-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Banking API"
            disabled={loading}
          />
        </div>

        <div className="ly-form__fields" key={tab}>
        {tab === "describe" && (
          <div className="form-group">
            <label htmlFor="ly-desc">System description</label>
            <textarea
              id="ly-desc"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              placeholder={EXAMPLE}
              rows={8}
              disabled={loading}
            />
            <span className="ly-hint">
              Components, data flows, auth, data stores, third parties, trust zones — the
              more detail, the sharper the model.
            </span>
            <div className="ly-examples">
              <span className="ly-examples__label">Try</span>
              {EXAMPLES.map((ex) => (
                <button
                  key={ex.label}
                  type="button"
                  className="ly-chip"
                  onClick={() => setDescription(ex.text)}
                  disabled={loading}
                >
                  {ex.label}
                </button>
              ))}
            </div>
          </div>
        )}

        {tab === "github" && (
          <>
            <div className="form-group">
              <label htmlFor="ly-repo">GitHub repository URL</label>
              <input
                id="ly-repo"
                value={repoUrl}
                onChange={(e) => setRepoUrl(e.target.value)}
                placeholder="https://github.com/owner/repo"
                disabled={loading}
              />
            </div>
            <div className="form-group">
              <label htmlFor="ly-ref">Branch / ref (optional)</label>
              <input
                id="ly-ref"
                value={repoRef}
                onChange={(e) => setRepoRef(e.target.value)}
                placeholder="defaults to the repo's default branch"
                disabled={loading}
              />
              <span className="ly-hint">
                The code is fetched via the GitHub API and analyzed to infer architecture,
                trust boundaries, and threats. Private repos use the Git token from Penthound{" "}
                <Link to="/settings">Settings</Link>.
              </span>
            </div>
          </>
        )}

        {tab === "prd" && (
          <>
            <div className="form-group">
              <label htmlFor="ly-prd-src">PRD source</label>
              <select
                id="ly-prd-src"
                value={prdSource}
                onChange={(e) => setPrdSource(e.target.value as "github_file" | "confluence")}
                disabled={loading}
              >
                <option value="github_file">GitHub file (.md or .pdf)</option>
                <option value="confluence">Confluence page</option>
              </select>
            </div>
            <div className="form-group">
              <label htmlFor="ly-prd-url">Document URL</label>
              <input
                id="ly-prd-url"
                value={prdUrl}
                onChange={(e) => setPrdUrl(e.target.value)}
                placeholder={
                  prdSource === "github_file"
                    ? "https://github.com/owner/repo/blob/main/docs/PRD.md"
                    : "https://your-domain.atlassian.net/wiki/spaces/ENG/pages/12345/PRD"
                }
                disabled={loading}
              />
              <span className="ly-hint">
                {prdSource === "confluence"
                  ? "Requires Confluence credentials configured on the server (base URL, email, API token)."
                  : "Markdown is read directly; PDFs are downloaded and their text extracted."}
              </span>
            </div>
          </>
        )}

        {tab === "pdf" && (
          <div className="form-group">
            <label htmlFor="ly-pdf">PRD PDF</label>
            <input
              id="ly-pdf"
              type="file"
              accept="application/pdf,.pdf"
              onChange={(e) => setPdfFile(e.target.files?.[0] ?? null)}
              disabled={loading}
            />
            <span className="ly-hint">
              {pdfFile ? `Selected: ${pdfFile.name}` : "Up to 15 MB. Text-based PDFs only (not scanned images)."}
            </span>
          </div>
        )}
        </div>

        <div className="ly-form__actions">
          {/* Keep the button as a plain spinner — its label text is forced
              transparent by .btn--loading. Progress copy lives below. */}
          <button
            type="submit"
            className={`btn${loading ? " btn--loading" : ""}`}
            disabled={loading}
            aria-label={loading ? busyLabel : undefined}
          >
            {loading ? "Modeling…" : "Model threats"}
          </button>
        </div>
      </form>
        </div>

        {
          <section className="card ly-recent page-animate page-animate--3" aria-label="Recent and saved threat models">
            <div className="ly-recent__head">
              <h2 className="ly-recent__title">Your threat models</h2>
              <button type="button" className="btn btn-secondary btn--sm" onClick={refreshLists}>
                Refresh
              </button>
            </div>

            {activeJobs.length === 0 && unsavedFinished.length === 0 && savedModels.length === 0 && (
              <p className="ly-recent__empty">
                Models you create show up here — reattach to a run still in progress, or reopen a
                saved model. They persist even if you close this tab.
              </p>
            )}

            {activeJobs.length > 0 && (
              <div className="ly-recent__group">
                <h3 className="ly-recent__grouptitle">In progress</h3>
                <ul className="ly-recent__list">
                  {activeJobs.map((j) => (
                    <li key={j.job_id} className="ly-recent__item">
                      <button type="button" className="ly-recent__open" onClick={() => openJob(j.job_id, j.created_at)}>
                        <span className={`ly-recent__dot ly-recent__dot--${j.status}`} aria-hidden="true" />
                        <span className="ly-recent__name">{j.label || "Threat model"}</span>
                        <span className="ly-recent__meta">
                          {j.status === "queued" ? "Queued" : "Running"}
                          {relTime(j.updated_at) ? ` · updated ${relTime(j.updated_at)}` : ""}
                        </span>
                        <span className="ly-recent__cta">Reattach</span>
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {unsavedFinished.length > 0 && (
              <div className="ly-recent__group">
                <h3 className="ly-recent__grouptitle">Finished — not saved</h3>
                <ul className="ly-recent__list">
                  {unsavedFinished.map((j) => (
                    <li key={j.job_id} className="ly-recent__item">
                      <button type="button" className="ly-recent__open" onClick={() => openJob(j.job_id, j.created_at)}>
                        <span className="ly-recent__name">{j.label || "Threat model"}</span>
                        <span className="ly-recent__meta">
                          Done, but not persisted
                          {relTime(j.updated_at) ? ` · ${relTime(j.updated_at)}` : ""}
                        </span>
                        <span className="ly-recent__cta">Open</span>
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            )}

            {savedModels.length > 0 && (
              <div className="ly-recent__group">
                <h3 className="ly-recent__grouptitle">Saved</h3>
                <ul className="ly-recent__list">
                  {savedModels.map((m) => (
                    <li key={m.asset_id} className="ly-recent__item">
                      <button
                        type="button"
                        className="ly-recent__open"
                        onClick={() => openSaved(m)}
                        disabled={openingAssetId === m.asset_id}
                      >
                        <span className="ly-recent__name">{m.name || m.identifier || "Untitled model"}</span>
                        <span className="ly-recent__meta">
                          {m.threats} threat{m.threats === 1 ? "" : "s"} · {m.kind}
                          {m.latest_version > 1 ? ` · v${m.latest_version}` : ""}
                          {relTime(m.last_modeled_at) ? ` · ${relTime(m.last_modeled_at)}` : ""}
                        </span>
                        <span className="ly-recent__cta">
                          {openingAssetId === m.asset_id ? "Opening…" : "Open"}
                        </span>
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            )}
          </section>
        }
        </>
      )}

      {result && !formExpanded && (
        <div className="ly-collapsed-bar page-animate">
          <span className="ly-collapsed-bar__icon" aria-hidden="true">▸</span>
          <span className="ly-collapsed-bar__label">
            Model: <strong>{result.name}</strong>
          </span>
          <span className="ly-badge">STRIDE</span>
          <button
            type="button"
            className="btn btn-secondary btn--sm ly-collapsed-bar__new"
            onClick={() => setFormExpanded(true)}
          >
            New model
          </button>
        </div>
      )}

      {loading && (
        <section
          className="ly-progress page-animate page-animate--3"
          role="status"
          aria-live="polite"
        >
          <div className="ly-progress__head">
            <span className="ly-progress__spinner" aria-hidden="true" />
            <div className="ly-progress__headtext">
              <h2 className="ly-progress__label">{busyLabel}</h2>
              <p className="ly-progress__detail">{busyDetail}</p>
            </div>
            <span className="ly-progress__elapsed" aria-hidden="true">
              {fmtElapsed(elapsedMs)}
            </span>
            <button
              type="button"
              className="btn btn-secondary btn--sm ly-progress__stop"
              onClick={stopWatching}
              title="Keep it running in the background and go back — you can reopen it from the panel."
            >
              Stop watching
            </button>
          </div>

          <ol className="ly-stages">
            {stageSteps.map((step, i) => {
              const state =
                i < currentStepIndex ? "done" : i === currentStepIndex ? "active" : "todo";
              return (
                <li key={step.id} className={`ly-stage ly-stage--${state}`}>
                  <span className="ly-stage__marker" aria-hidden="true">
                    {state === "done" ? "✓" : ""}
                  </span>
                  <span className="ly-stage__label">{step.label}</span>
                  <span className="ly-stage__state">
                    {state === "done" ? "done" : state === "active" ? "in progress" : "waiting"}
                  </span>
                </li>
              );
            })}
          </ol>

          <div className="ly-skeleton" aria-hidden="true">
            <div className="ly-skeleton__stats">
              <span /> <span /> <span /> <span />
            </div>
            <div className="ly-skeleton__block" />
            <div className="ly-skeleton__rows">
              <span /> <span /> <span /> <span />
            </div>
          </div>
        </section>
      )}

      {result && !loading && (
        <section className="ly-result page-animate page-animate--3">
          <div className="card ly-summary">
            <div className="ly-summary__head">
              <h2>{result.name}</h2>
              <div className="ly-summary__actions">
                <button type="button" className="btn btn-secondary btn--sm ly-export" onClick={copyMarkdown}>
                  {copied ? "Copied Markdown" : "Copy as Markdown"}
                </button>
                {result.asset_id && (
                  <>
                    <a
                      className="btn btn-secondary btn--sm"
                      href={`/api/threatmodel/asset/${encodeURIComponent(result.asset_id)}/export?format=sarif`}
                      download
                    >
                      SARIF
                    </a>
                    <a
                      className="btn btn-secondary btn--sm"
                      href={`/api/threatmodel/asset/${encodeURIComponent(result.asset_id)}/export?format=csv`}
                      download
                    >
                      CSV
                    </a>
                    <DefectDojoPushButton assetId={result.asset_id} />
                  </>
                )}
              </div>
            </div>
            <p className="ly-summary__text">{result.summary}</p>
          </div>

          {diff &&
          (diff.added.length || diff.removed.length || diff.severity_changed.length) ? (
            <div className="card ly-diff">
              <div className="ly-map__head">
                <h3 className="page-card__title">Changes since last model</h3>
                <div className="ly-diff__summary">
                  {diff.added.length > 0 && (
                    <span className="ly-diff__stat ly-diff__stat--added">
                      +{diff.added.length} new
                    </span>
                  )}
                  {diff.severity_changed.length > 0 && (
                    <span className="ly-diff__stat ly-diff__stat--changed">
                      {diff.severity_changed.length} re-rated
                    </span>
                  )}
                  {diff.removed.length > 0 && (
                    <span className="ly-diff__stat ly-diff__stat--removed">
                      −{diff.removed.length} removed
                    </span>
                  )}
                </div>
              </div>
              <ul className="ly-diff__list">
                {diff.added.slice(0, 8).map((d) => (
                  <li key={`a-${d.stable_id}`}>
                    <span className="ly-diff__tag ly-diff__tag--added">NEW</span>
                    <span className={`finding-severity-pill severity-${d.severity}`}>
                      {d.severity}
                    </span>
                    <span className="ly-diff__title">{d.title}</span>
                  </li>
                ))}
                {diff.severity_changed.slice(0, 8).map((c) => (
                  <li key={`c-${c.stable_id}`}>
                    <span className={`ly-diff__tag ly-diff__tag--${c.direction}`}>
                      {c.direction === "up" ? "↑" : "↓"}
                    </span>
                    <span className="ly-diff__title">{c.title}</span>
                    <span className="ly-diff__sev">
                      {c.from_severity} → {c.to_severity}
                    </span>
                  </li>
                ))}
                {diff.removed.slice(0, 8).map((d) => (
                  <li key={`r-${d.stable_id}`}>
                    <span className="ly-diff__tag ly-diff__tag--removed">GONE</span>
                    <span className="ly-diff__title ly-diff__title--muted">{d.title}</span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          <div className="ly-workspace__grid">
            <div className="ly-workspace__aside">
          {/* Posture-led header: dominant Critical/High + severity distribution. */}
          <div className="ly-posture">
            <button
              type="button"
              className={`ly-posture__risk${severityFilter === "all" ? " ly-posture__risk--off" : ""}`}
              onClick={() => {
                clearFilters();
                if (highImpact > 0) setSeverityFilter(counts.critical ? "critical" : "high");
              }}
              disabled={highImpact === 0}
              aria-label={`${highImpact} critical or high threats${highImpact > 0 ? " — filter the register" : ""}`}
            >
              <span className="ly-posture__risk-value">{highImpact}</span>
              <span className="ly-posture__risk-label">Critical / High</span>
            </button>

            <div className="ly-posture__body">
              {verdict && (
                <p className={`ly-posture__verdict ly-posture__verdict--${verdict.tone}`}>
                  <span className="ly-posture__dot" aria-hidden="true" />
                  {verdict.text}
                </p>
              )}
              {totalThreats > 0 ? (
                <div
                  className="ly-distbar"
                  role="img"
                  aria-label={
                    "Severity distribution: " +
                    SEVERITY_ORDER.filter((s) => counts[s])
                      .map((s) => `${counts[s]} ${s}`)
                      .join(", ")
                  }
                >
                  {SEVERITY_ORDER.filter((s) => counts[s]).map((s) => (
                    <span
                      key={s}
                      className={`ly-distbar__seg severity-${s}`}
                      style={{ flexGrow: counts[s] }}
                      title={`${counts[s]} ${s}`}
                    />
                  ))}
                </div>
              ) : (
                <p className="ly-posture__verdict ly-posture__verdict--low">
                  <span className="ly-posture__dot" aria-hidden="true" />
                  No threats identified for the described system.
                </p>
              )}
              <div className="ly-posture__arch">
                <span>
                  <strong>{result.components.length}</strong> components
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  <strong>{result.trust_boundaries.length}</strong> trust boundaries
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  <strong>{totalThreats}</strong> threats
                </span>
              </div>
            </div>
          </div>

          {result.components.length > 0 && (
            <div className="card ly-boundaries">
              <div className="ly-map__head">
                <h3 className="page-card__title">System map</h3>
                <div className="ly-map__legend">
                  <span>
                    <span className="ly-map__swatch" aria-hidden="true" /> data flow
                  </span>
                  <span>
                    <span className="ly-map__swatch ly-map__swatch--cross" aria-hidden="true" /> crosses boundary
                  </span>
                </div>
              </div>
              <TrustBoundaryGraph
                components={result.components}
                boundaries={result.trust_boundaries}
                flows={result.data_flows ?? []}
              />
              {result.trust_boundaries.length > 0 && (
                <details className="ly-boundary-detail">
                  <summary>
                    Trust boundaries ({result.trust_boundaries.length})
                  </summary>
                  <ul className="ly-boundary-list">
                    {result.trust_boundaries.map((b, i) => (
                      <li key={i}>
                        <strong>{b.name}</strong>
                        {b.description ? <span> — {b.description}</span> : null}
                      </li>
                    ))}
                  </ul>
                </details>
              )}
            </div>
          )}

          {result.coverage && result.coverage.length > 0 && (
            <CoverageMatrix coverage={result.coverage} quality={result.model_quality} />
          )}

          {((result.assumptions?.length ?? 0) > 0 || (result.out_of_scope?.length ?? 0) > 0) && (
            <div className="card ly-scope-card">
              <h3 className="page-card__title">Scope &amp; assumptions</h3>
              {(result.assumptions?.length ?? 0) > 0 && (
                <>
                  <h4 className="ly-scope-card__h">Assumptions</h4>
                  <ul className="ly-scope-list">
                    {result.assumptions!.map((a, i) => (
                      <li key={i}>{a}</li>
                    ))}
                  </ul>
                </>
              )}
              {(result.out_of_scope?.length ?? 0) > 0 && (
                <>
                  <h4 className="ly-scope-card__h">Out of scope</h4>
                  <ul className="ly-scope-list ly-scope-list--muted">
                    {result.out_of_scope!.map((a, i) => (
                      <li key={i}>{a}</li>
                    ))}
                  </ul>
                </>
              )}
            </div>
          )}
            </div>
            <div className="ly-workspace__main">

          {result.attack_paths && result.attack_paths.length > 0 && (
            <div className="card ly-paths">
              <h3 className="page-card__title">Attack paths</h3>
              <p className="ly-paths__lead">
                How an attacker could chain these threats end-to-end.
              </p>
              <ol className="ly-paths__list">
                {result.attack_paths.map((p, i) => (
                  <li key={i} className="ly-path">
                    <div className="ly-path__head">
                      <span className="ly-path__name">{p.name}</span>
                      {p.objective && <span className="ly-path__objective">{p.objective}</span>}
                    </div>
                    <div className="ly-path__steps">
                      {p.steps
                        .map((sid) => threatById.get(sid))
                        .filter((th): th is Threat => Boolean(th))
                        .map((th, j) => (
                          // Key by position: a cyclic path (A→B→A) repeats a stable_id.
                          <Fragment key={`${j}-${th.stable_id}`}>
                            {j > 0 && (
                              <span className="ly-path__arrow" aria-hidden="true">
                                →
                              </span>
                            )}
                            <span className="ly-path__step">
                              <span className={`finding-severity-pill severity-${th.severity}`}>
                                {th.severity}
                              </span>
                              <span className="ly-path__step-title">{th.title}</span>
                            </span>
                          </Fragment>
                        ))}
                    </div>
                  </li>
                ))}
              </ol>
            </div>
          )}

          <div className="card">
            <div className="page-card__toolbar">
              <h3 className="page-card__title">Threat register</h3>
              <div className="filter-pills">
                <button
                  type="button"
                  className={`filter-pill${severityFilter === "all" ? " filter-pill--active" : ""}`}
                  onClick={() => setSeverityFilter("all")}
                >
                  all ({totalThreats})
                </button>
                {SEVERITY_ORDER.filter((s) => counts[s]).map((s) => (
                  <button
                    key={s}
                    type="button"
                    className={`filter-pill${severityFilter === s ? " filter-pill--active" : ""}`}
                    onClick={() => setSeverityFilter(s)}
                  >
                    {s} ({counts[s]})
                  </button>
                ))}
              </div>
            </div>

            {/* Search + STRIDE + testable filters. */}
            <div className="ly-register-filters">
              <input
                type="search"
                className="ly-search"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder="Search title, component, or scenario…"
                aria-label="Search the threat register"
              />
              {Object.keys(strideCounts).length > 0 && (
                <div className="filter-pills ly-stride-pills" role="group" aria-label="Filter by STRIDE category">
                  <button
                    type="button"
                    className={`filter-pill${strideFilter === "all" ? " filter-pill--active" : ""}`}
                    onClick={() => setStrideFilter("all")}
                  >
                    all STRIDE
                  </button>
                  {STRIDE_CATEGORIES.filter((c) => strideCounts[c.id]).map((c) => (
                    <button
                      key={c.id}
                      type="button"
                      className={`filter-pill${strideFilter === c.id ? " filter-pill--active" : ""}`}
                      onClick={() => setStrideFilter(strideFilter === c.id ? "all" : c.id)}
                    >
                      {c.label} ({strideCounts[c.id]})
                    </button>
                  ))}
                </div>
              )}
              {highRiskTestable.length > 0 && (
                <label className="ly-toggle">
                  <input
                    type="checkbox"
                    checked={testableOnly}
                    onChange={(e) => setTestableOnly(e.target.checked)}
                  />
                  Testable only
                </label>
              )}
            </div>

            {highRiskTestable.length > 0 && (
              <div className="ly-bulk-cta">
                <button
                  type="button"
                  className="btn btn--sm"
                  onClick={() => validateInPenthound(highRiskTestable)}
                >
                  Send {highRiskTestable.length} high-risk{" "}
                  {highRiskTestable.length === 1 ? "threat" : "threats"} to Penthound{" "}
                  <span aria-hidden="true">→</span>
                </button>
                <span className="ly-bulk-cta__hint">
                  Seeds a Penthound scan to actively validate the critical/high testable threats.
                </span>
              </div>
            )}

            {visible.length === 0 ? (
              <div className="ly-empty">
                <p className="findings-list__empty">
                  {totalThreats === 0
                    ? "No threats identified for the described system."
                    : "No threats match the current filters."}
                </p>
                {filtersActive && totalThreats > 0 && (
                  <button type="button" className="btn btn-secondary btn--sm" onClick={clearFilters}>
                    Clear filters
                  </button>
                )}
              </div>
            ) : (
              <>
                {filtersActive && (
                  <div className="ly-register-meta">
                    <span>
                      Showing {visible.length} of {totalThreats}
                    </span>
                    <button type="button" className="ly-link" onClick={clearFilters}>
                      Clear filters
                    </button>
                  </div>
                )}
                <ul className="ly-threats">
                  {visible.map((t) => {
                    const key = threatKey(t);
                    return (
                      <ThreatRow
                        key={key}
                        rowKey={key}
                        threat={t}
                        open={openKeys.has(key)}
                        onToggle={() =>
                          setOpenKeys((prev) => {
                            const next = new Set(prev);
                            if (next.has(key)) next.delete(key);
                            else next.add(key);
                            return next;
                          })
                        }
                        onValidate={() => validateInPenthound([t])}
                      />
                    );
                  })}
                </ul>
              </>
            )}
          </div>
            </div>
          </div>
        </section>
      )}
    </main>
  );
}

// STRIDE columns for the coverage matrix (abbreviated header, full label on hover).
const STRIDE_COLS: { id: string; abbr: string; label: string }[] = [
  { id: "Spoofing", abbr: "S", label: "Spoofing" },
  { id: "Tampering", abbr: "T", label: "Tampering" },
  { id: "Repudiation", abbr: "R", label: "Repudiation" },
  { id: "Information Disclosure", abbr: "I", label: "Information Disclosure" },
  { id: "Denial of Service", abbr: "D", label: "Denial of Service" },
  { id: "Elevation of Privilege", abbr: "E", label: "Elevation of Privilege" },
];

const COV_SYMBOL: Record<string, string> = { enumerated: "●", gap: "○", not_applicable: "–" };

/** STRIDE-per-element coverage matrix — components × STRIDE, colored by status,
 *  so under-coverage (applicable category with no threat) is visible at a glance. */
function CoverageMatrix({
  coverage,
  quality,
}: {
  coverage: CoverageCell[];
  quality?: Record<string, number>;
}) {
  const rows: string[] = [];
  const byComp = new Map<string, Map<string, CoverageCell>>();
  for (const c of coverage) {
    let row = byComp.get(c.component);
    if (!row) {
      row = new Map();
      byComp.set(c.component, row);
      rows.push(c.component);
    }
    row.set(c.stride, c);
  }
  const gaps = quality?.coverage_gaps ?? coverage.filter((c) => c.status === "gap").length;
  const ungrounded = quality?.ungrounded_threats ?? 0;
  return (
    <div className="card ly-coverage">
      <div className="ly-map__head">
        <h3 className="page-card__title">STRIDE coverage</h3>
        <div className="ly-coverage__badges">
          {ungrounded > 0 && (
            <span
              className="ly-coverage__ungrounded"
              title="Threats that reference a component the model never declared — may inflate the gap count"
            >
              {ungrounded} ungrounded
            </span>
          )}
          <span className={`ly-coverage__gaps${gaps === 0 ? " ly-coverage__gaps--clear" : ""}`}>
            {gaps === 0 ? "no gaps" : `${gaps} gap${gaps === 1 ? "" : "s"}`}
          </span>
        </div>
      </div>
      <table className="ly-cov-table">
        <thead>
          <tr>
            <th className="ly-cov-table__corner" />
            {STRIDE_COLS.map((s) => (
              <th key={s.id} scope="col" title={s.label} aria-label={s.label}>
                <span aria-hidden="true">{s.abbr}</span>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((comp) => (
            <tr key={comp}>
              <th scope="row" className="ly-cov-table__rowhead" title={comp}>
                {comp}
              </th>
              {STRIDE_COLS.map((s) => {
                const cell = byComp.get(comp)?.get(s.id);
                const st = cell?.status ?? "not_applicable";
                return (
                  <td
                    key={s.id}
                    className={`ly-cov-cell ly-cov-cell--${st}`}
                    aria-label={`${comp}, ${s.label}: ${st.replace("_", " ")}`}
                    title={`${comp} · ${s.label}: ${st.replace("_", " ")}${cell?.note ? ` — ${cell.note}` : ""}`}
                  >
                    <span aria-hidden="true">{COV_SYMBOL[st] ?? "–"}</span>
                  </td>
                );
              })}
            </tr>
          ))}
        </tbody>
      </table>
      <div className="ly-cov-legend" aria-hidden="true">
        <span><span className="ly-cov-cell--enumerated">●</span> covered</span>
        <span><span className="ly-cov-cell--gap">○</span> gap</span>
        <span><span className="ly-cov-cell--not_applicable">–</span> n/a</span>
      </div>
    </div>
  );
}

// Standards tag groups + their canonical reference URLs.
const STD_TAGS: { kind: "cwe" | "capec" | "attack" | "owasp" }[] = [
  { kind: "cwe" },
  { kind: "capec" },
  { kind: "attack" },
  { kind: "owasp" },
];

function refUrl(kind: string, id: string): string | null {
  const num = id.replace(/[^0-9]/g, "");
  switch (kind) {
    case "cwe":
      return num ? `https://cwe.mitre.org/data/definitions/${num}.html` : null;
    case "capec":
      return num ? `https://capec.mitre.org/data/definitions/${num}.html` : null;
    case "attack": {
      const m = id.match(/T\d{4}/i);
      return m ? `https://attack.mitre.org/techniques/${m[0].toUpperCase()}/` : null;
    }
    case "owasp":
      return "https://owasp.org/Top10/";
    default:
      return null;
  }
}

/** Standards reference chips (CWE / CAPEC / ATT&CK / OWASP), linked to the canonical source. */
function ThreatTags({ threat }: { threat: Threat }) {
  const chips = STD_TAGS.flatMap(({ kind }) =>
    (threat[kind] ?? []).map((id) => ({ kind, id, url: refUrl(kind, id) })),
  );
  if (chips.length === 0) return null;
  return (
    <div className="ly-threat__tags">
      {chips.map(({ kind, id, url }) =>
        url ? (
          <a
            key={`${kind}-${id}`}
            className={`ly-tag ly-tag--${kind}`}
            href={url}
            target="_blank"
            rel="noreferrer"
            title={`${kind.toUpperCase()} reference`}
          >
            {id}
          </a>
        ) : (
          <span key={`${kind}-${id}`} className={`ly-tag ly-tag--${kind}`}>
            {id}
          </span>
        ),
      )}
    </div>
  );
}

function ThreatRow({
  rowKey,
  threat,
  open,
  onToggle,
  onValidate,
}: {
  rowKey: string;
  threat: Threat;
  open: boolean;
  onToggle: () => void;
  onValidate: () => void;
}) {
  const panelId = `ly-threat-panel-${rowKey.replace(/[^\w-]+/g, "-")}`;
  return (
    <li className={`ly-threat${open ? " ly-threat--open" : ""}`}>
      <button
        type="button"
        className="ly-threat__head"
        onClick={onToggle}
        aria-expanded={open}
        aria-controls={panelId}
      >
        <span className={`finding-severity-pill severity-${threat.severity}`}>
          {threat.severity}
        </span>
        <span className="ly-threat__title">{threat.title}</span>
        <span className="ly-threat__stride">{threat.stride}</span>
        <span className="ly-threat__component">{threat.component}</span>
        <span className="ly-threat__chevron" aria-hidden="true">{open ? "▾" : "▸"}</span>
      </button>
      {open && (
        <div className="ly-threat__detail" id={panelId}>
          <p>{threat.description}</p>
          {threat.attack_scenario && (
            <p className="ly-threat__scenario">
              <span>Attack scenario</span> {threat.attack_scenario}
            </p>
          )}
          <div className="ly-threat__meta">
            <span>Likelihood: <strong>{threat.likelihood}</strong></span>
            <span>Impact: <strong>{threat.impact}</strong></span>
          </div>
          <ThreatTags threat={threat} />
          {threat.mitigations.length > 0 && (
            <>
              <h4>Mitigations</h4>
              <ul className="ly-mitigations">
                {threat.mitigations.map((m, i) => (
                  <li key={i}>{m}</li>
                ))}
              </ul>
            </>
          )}
          {threat.penthound_testable && (
            <button type="button" className="btn btn--sm ly-penthound-cta" onClick={onValidate}>
              Validate in Penthound <span aria-hidden="true">→</span>
            </button>
          )}
        </div>
      )}
    </li>
  );
}
