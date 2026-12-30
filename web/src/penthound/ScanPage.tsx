import {
  FormEvent,
  memo,
  useCallback,
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
} from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { api, PriorValidation, ScanDetail, ScanEvent, ScanMode } from "../api";
import { confirmDialog } from "../components/ConfirmDialog";
import { useModalA11y } from "../components/useModalA11y";
import { DELETE_SCAN_CONFIRM } from "./deleteScan";
import "./penthound.css";

// Fields the modal renders explicitly; everything else scalar is shown under
// "Additional fields" so the dialog truly holds the whole finding.
const FINDING_SHOWN_KEYS = new Set([
  "id",
  "title",
  "severity",
  "cvss",
  "cwe",
  "target",
  "description",
  "verified",
  "verification_evidence",
  "proof_status",
  "judge_verdict",
  "judge_reasons",
  "judge_checks",
  "proof_certificate_id",
  "preconditions",
  "capabilities_gained",
]);

function isNearBottom(el: HTMLElement): boolean {
  return el.scrollHeight - el.scrollTop - el.clientHeight <= 80;
}

type FeedFilter = "all" | "finding" | "tool" | "agent";
type FindingFilter = "all" | "verified" | "crithigh";

const SEVERITY_RANK: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"] as const;

function normalizeSeverity(value: unknown): string {
  const s = String(value ?? "info").toLowerCase();
  return s in SEVERITY_RANK ? s : "info";
}

// Judge gate verdict: independent proof acceptance (accepted / needs evidence / rejected).
function judgeLabel(finding: Record<string, unknown>): string | null {
  const verdict = String(finding.judge_verdict ?? "").toLowerCase();
  if (verdict === "accepted") return "Accepted";
  if (verdict === "needs_evidence") return "Needs evidence";
  if (verdict === "rejected") return "Rejected";
  return null;
}

const numberFmt = new Intl.NumberFormat(undefined, {
  notation: "compact",
  maximumFractionDigits: 1,
});

function formatTokens(value: unknown): string {
  if (value == null || value === "") return "—";
  const n = Number(value);
  if (!Number.isFinite(n)) return String(value);
  return numberFmt.format(n);
}

function formatCost(value: unknown): string {
  if (value == null || value === "") return "—";
  const n = Number(value);
  if (!Number.isFinite(n)) return String(value);
  // Costs are typically small fractions of a dollar; show enough precision.
  return n < 1 ? `$${n.toFixed(3)}` : `$${n.toFixed(2)}`;
}

function formatElapsed(start?: string, end?: string, active = true): string | null {
  if (!start) return null;
  const startMs = new Date(start).getTime();
  if (!Number.isFinite(startMs)) return null;
  let endMs: number;
  if (end) {
    endMs = new Date(end).getTime();
  } else if (active) {
    endMs = Date.now();
  } else {
    // Terminal scan with no recorded end_time: don't show an ever-growing value.
    return null;
  }
  const total = Math.max(0, Math.round((endMs - startMs) / 1000));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = total % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${s}s`;
  return `${s}s`;
}

// Owns its own 1s tick so the live elapsed clock advances during quiet periods
// WITHOUT re-rendering the whole ScanPage every second (the previous page-level
// `nowTick` did). Only ticks while the scan is active and has no end time yet.
const ElapsedValue = memo(function ElapsedValue({
  start,
  end,
  active,
}: {
  start?: string;
  end?: string;
  active: boolean;
}) {
  const [, tick] = useState(0);
  useEffect(() => {
    if (!active || end) return;
    const id = window.setInterval(() => tick((n) => n + 1), 1000);
    return () => window.clearInterval(id);
  }, [active, end]);
  return <>{formatElapsed(start, end, active)}</>;
});

type Agent = {
  id: string;
  name: string;
  status: string;
  isRoot: boolean;
};

type FeedItem = {
  id: string;
  type: string;
  text: string;
  time: string;
  severity?: string;
  verified?: boolean;
  // Full, untruncated content (e.g. a tool's whole command/args) kept so the row
  // can be expanded when the one-line `text` is truncated.
  detail?: string;
};

function isActiveStatus(status: string) {
  return ["running", "starting", "pending"].includes(status);
}

function formatFeedEvent(event: ScanEvent, seq: number): FeedItem | null {
  const id = `${event.type}-${seq}-${event.timestamp ?? ""}`;
  const payload = event.payload ?? {};
  const time = event.timestamp
    ? new Date(event.timestamp).toLocaleTimeString(undefined, {
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
      })
    : "";

  switch (event.type) {
    case "stream.delta":
    case "stream.end":
    case "run.started":
    case "scan.snapshot":
    case "scan.history.complete":
    case "scan.backfill.complete":
    // Consumed as a live agent-panel status signal, not a feed line — otherwise
    // the ~100+ status flips per scan bury the real activity.
    case "agent.status.updated":
      return null;
    case "chat.message": {
      const actor = event.actor as { role?: string } | undefined;
      const role = String(actor?.role ?? "message");
      const content = String((payload as { content?: string }).content ?? "").trim();
      if (!content) return null;
      const truncated = content.length > 500;
      const preview = truncated ? `${content.slice(0, 500)}…` : content;
      return {
        id,
        type: "chat",
        text: `${role}: ${preview}`,
        time,
        detail: truncated ? content : undefined,
      };
    }
    case "finding.created": {
      const report = (payload as { report?: Record<string, unknown> }).report;
      const title = String(report?.title ?? "Vulnerability");
      const verified = report?.verified === true;
      return {
        id,
        type: "finding",
        text: title,
        time,
        severity: normalizeSeverity(report?.severity),
        verified,
      };
    }
    case "prior_finding.validated": {
      const validation = (payload as { validation?: Record<string, unknown> }).validation;
      const pid = String(validation?.prior_finding_id ?? "prior");
      const vstatus = String(validation?.status ?? "");
      return { id, type: "finding", text: `Validated ${pid}: ${vstatus}`, time };
    }
    case "agent.created":
      return {
        id,
        type: "agent",
        text: `Started: ${String((payload as { task?: string }).task ?? "").slice(0, 72)}`,
        time,
      };
    case "agent.stopped": {
      const name = String((payload as { agent_name?: string }).agent_name ?? "agent");
      return { id, type: "agent", text: `Stopped: ${name}`, time };
    }
    case "tool.execution.started":
    case "tool.execution.updated": {
      // tool_name is on the actor; the human-meaningful detail is a value inside
      // payload.args (tool-specific) — real events do not carry payload.summary/
      // target/url, so read the args the agent actually passed.
      const p = payload as { summary?: unknown; args?: Record<string, unknown> };
      const name = String(event.actor?.tool_name ?? "tool");
      const fullDetail = toolDetail(p.summary, p.args);
      const truncated = fullDetail.length > 80;
      const detailStr = truncated ? `${fullDetail.slice(0, 80)}…` : fullDetail;
      return {
        id,
        type: "tool",
        text: detailStr ? `${name} · ${detailStr}` : name,
        time,
        detail: truncated ? fullDetail : undefined,
      };
    }
    case "run.completed":
      return { id, type: "run", text: "Scan completed", time };
    case "run.failed":
      return {
        id,
        type: "run",
        text: `Failed: ${String((payload as { error?: string }).error ?? "unknown")}`,
        time,
      };
    case "run.stopped":
      return { id, type: "run", text: "Scan stopped", time };
    case "sandbox.lost":
      return {
        id,
        type: "run",
        text: `Sandbox lost: ${String((payload as { error?: string }).error ?? "unreachable")}`,
        time,
      };
    default:
      return { id, type: "default", text: event.type, time };
  }
}

// Tools carry their detail under different arg keys (run_command→command,
// think→thought, browser→url, edit→file_path…). Prefer a known key, then a lone
// arg, then a compact JSON of everything — so the row always says something useful.
const TOOL_DETAIL_KEYS = [
  "command",
  "cmd",
  "thought",
  "url",
  "target",
  "target_url",
  "path",
  "file_path",
  "query",
  "content",
  "code",
  "note",
  "message",
  "reason",
  "todos",
  "todo_id",
  "title",
  "name",
];

function toolDetail(summary: unknown, args: Record<string, unknown> | undefined): string {
  if (typeof summary === "string" && summary.trim()) return summary.trim();
  if (!args || typeof args !== "object") return "";
  for (const k of TOOL_DETAIL_KEYS) {
    const v = args[k];
    if (typeof v === "string" && v.trim()) return v.trim();
    if (typeof v === "number" || typeof v === "boolean") return String(v);
  }
  const keys = Object.keys(args);
  if (keys.length === 0) return "";
  if (keys.length === 1) {
    const v = args[keys[0]];
    return typeof v === "string" ? v : JSON.stringify(v);
  }
  return JSON.stringify(args);
}

function agentIdFromEvent(event: ScanEvent): string | undefined {
  return event.actor?.agent_id;
}

// Stable identity for an event so the history backfill and the live tail (which
// briefly overlap) don't produce duplicate feed rows. Returns null for events
// without a timestamp, which we don't dedup (they're rare one-shot controls).
function eventDedupKey(event: ScanEvent): string | null {
  if (!event.timestamp) return null;
  return `${event.type}|${event.timestamp}|${agentIdFromEvent(event) ?? ""}`;
}

const GLOBAL_FEED_EVENTS = new Set([
  "run.started",
  "run.completed",
  "run.failed",
  "run.stopped",
  "sandbox.lost",
  "scan.snapshot",
]);

// Whether an event belongs in the feed for the given focus. `filterAgent` is
// null when unpinned (show all agents); otherwise only that agent's events plus
// scan-level (global) events and events with no agent attribution are shown.
function eventVisible(event: ScanEvent, filterAgent: string | null): boolean {
  if (filterAgent === null) return true;
  if (GLOBAL_FEED_EVENTS.has(event.type)) return true;
  const agentId = agentIdFromEvent(event);
  if (!agentId) return true;
  return agentId === filterAgent;
}

function feedIcon(type: string) {
  switch (type) {
    case "finding":
      return "◆";
    case "tool":
      return "⌘";
    case "agent":
      return "◇";
    case "run":
      return "●";
    case "chat":
      return "›";
    case "error":
      return "!";
    default:
      return "·";
  }
}

// Memoized so a streaming delta / new finding / reconnect re-renders only the
// changed nodes, not all (up to ~800) feed rows. FeedItem objects are stable once
// appended, so shallow prop comparison skips unchanged rows.
const FeedRow = memo(function FeedRow({ item }: { item: FeedItem }) {
  const [expanded, setExpanded] = useState(false);
  const sevClass =
    item.type === "finding" && item.severity ? ` sev-edge--${item.severity}` : "";
  return (
    <div className={`event-row event-row--${item.type}${sevClass}`}>
      <span className="event-row__icon">{feedIcon(item.type)}</span>
      <div className="event-row__body">
        <p className="event-row__text">
          {item.text}
          {item.type === "finding" && item.severity && (
            <span
              className={`finding-severity-pill severity-${item.severity} event-row__inline-pill`}
            >
              {item.severity}
            </span>
          )}
          {item.verified && (
            <span className="finding-card__new" aria-label="verified">
              ✓ verified
            </span>
          )}
          {item.detail && (
            <button
              type="button"
              className="event-row__expand"
              aria-expanded={expanded}
              onClick={() => setExpanded((v) => !v)}
            >
              {expanded ? "Show less" : "Show more"}
            </button>
          )}
        </p>
        {item.detail && expanded && <pre className="event-row__detail">{item.detail}</pre>}
        {item.time && <time className="event-row__time">{item.time}</time>}
      </div>
    </div>
  );
});

function agentStatusDot(status: string) {
  if (["running", "starting"].includes(status)) return "agent-dot agent-dot--live";
  if (["completed", "finished"].includes(status)) return "agent-dot agent-dot--done";
  if (["failed", "error", "stopped", "stopping"].includes(status))
    return "agent-dot agent-dot--off";
  return "agent-dot";
}

function priorValidationStatusClass(status: string) {
  if (!status || status === "pending") return "prior-validation-status prior-validation-status--pending";
  return `prior-validation-status prior-validation-status--${status}`;
}

function truncateText(text: string, maxLen: number) {
  if (text.length <= maxLen) return text;
  return `${text.slice(0, maxLen)}…`;
}

// Stable identity for a finding row so selection survives severity re-sorting.
function findingKey(f: Record<string, unknown>, index: number): string {
  return String(f.id ?? f.title ?? index);
}

function humanizeKey(key: string): string {
  return key.replace(/[_-]+/g, " ").replace(/\b\w/g, (c) => c.toUpperCase());
}

// Render a verification-evidence value as a short readable string; bail to JSON
// only for nested objects/arrays we can't flatten.
function evidenceValue(value: unknown): string {
  if (value == null) return "—";
  if (typeof value === "string") return value;
  if (typeof value === "number" || typeof value === "boolean") return String(value);
  return JSON.stringify(value);
}

export default function ScanPage() {
  const { id } = useParams<{ id: string }>();
  const scanId = id!;
  const navigate = useNavigate();

  const [scanDetail, setScanDetail] = useState<ScanDetail | null>(null);
  const [status, setStatus] = useState("unknown");
  const [loadError, setLoadError] = useState<string | null>(null);
  const [agents, setAgents] = useState<Agent[]>([]);
  const [selectedAgent, setSelectedAgent] = useState<string | null>(null);
  // True once the user pins an agent (clicks it): the feed filters to that agent
  // and the live view stops auto-following. "All agents" clears it.
  const [pinned, setPinned] = useState(false);
  // The agent whose live output the typing line follows when unpinned. Kept
  // separate from selectedAgent (the chat target) so streaming deltas never
  // silently change who a typed message goes to.
  const [followingAgent, setFollowingAgent] = useState<string | null>(null);
  // All feed-worthy events for ALL agents (raw event kept alongside the formatted
  // item) so we can re-derive the per-agent view when the pin changes without a
  // refetch. The displayed list is `visibleFeed`.
  const [feedEntries, setFeedEntries] = useState<{ item: FeedItem; event: ScanEvent }[]>([]);
  const [liveStream, setLiveStream] = useState<string | null>(null);
  const [findings, setFindings] = useState<Record<string, unknown>[]>([]);
  const [selectedFinding, setSelectedFinding] = useState<string | null>(null);
  // Full-finding reader dialog (the inline detail rail is cramped in the narrow
  // right column, so "View details" pops the whole finding into a modal).
  const [detailModalOpen, setDetailModalOpen] = useState(false);
  const detailModalRef = useRef<HTMLDivElement>(null);
  const [feedFilter, setFeedFilter] = useState<FeedFilter>("all");
  const [findingFilter, setFindingFilter] = useState<FindingFilter>("all");
  const [newFindingCount, setNewFindingCount] = useState(0);
  const [message, setMessage] = useState("");
  const [connected, setConnected] = useState(false);
  const [reconnecting, setReconnecting] = useState(false);
  const [loading, setLoading] = useState(true);
  const [actionError, setActionError] = useState<string | null>(null);
  const [showRerunForm, setShowRerunForm] = useState(false);
  const [rerunInstructions, setRerunInstructions] = useState("");
  const [rerunMode, setRerunMode] = useState<ScanMode>("deep");
  const [rerunLoading, setRerunLoading] = useState(false);
  const [priorFindings, setPriorFindings] = useState<Record<string, unknown>[]>([]);
  const [priorValidations, setPriorValidations] = useState<Record<string, PriorValidation>>({});
  const [syncMsg, setSyncMsg] = useState<string | null>(null);
  const [syncing, setSyncing] = useState(false);
  const feedEndRef = useRef<HTMLDivElement>(null);
  const feedContainerRef = useRef<HTMLElement>(null);
  const [activityMaximized, setActivityMaximized] = useState(false);
  const activityPanelRef = useRef<HTMLElement>(null);
  // Whether the feed was following the tail just before the panel was resized.
  const followTailRef = useRef(false);
  const eventSeq = useRef(0);
  const selectedAgentRef = useRef<string | null>(null);
  selectedAgentRef.current = selectedAgent;
  // Mirror of `pinned` for the long-lived WebSocket onmessage closure.
  const pinnedRef = useRef(false);
  pinnedRef.current = pinned;
  // Mirror of `followingAgent` for the onmessage closure.
  const followingAgentRef = useRef<string | null>(null);
  followingAgentRef.current = followingAgent;
  // True while the WebSocket is replaying persisted history on connect; live-only
  // side effects (new-finding badge, typing deltas) are suppressed until done.
  const backfillingRef = useRef(true);
  // Event identities already in the feed, so the history/live overlap on connect
  // doesn't double rows.
  const seenEventKeys = useRef<Set<string>>(new Set());
  // Mirror of feedEntries so the WS effect can reseed the dedup set from rows
  // already shown on a reconnect, without taking feedEntries as an effect dep.
  const feedEntriesRef = useRef(feedEntries);
  feedEntriesRef.current = feedEntries;
  // Coalesce bursty finding.created refetches into one throttled call so a
  // deep scan emitting a burst of findings doesn't thrash the API.
  const findingsRefetchTimer = useRef<number | null>(null);
  // Mirror of status for the long-lived WS onclose closure: decides whether an
  // unexpected drop should reconnect (scan still active) or stay closed (done).
  const statusRef = useRef(status);
  statusRef.current = status;

  const refreshAgents = useCallback(async () => {
    const data = await api.getAgents(scanId);
    const list = Object.entries(data.agents || {}).map(([aid, a]) => ({
      id: aid,
      name: String(a.name || aid),
      status: String(a.status || "unknown"),
      isRoot: a.parent_id == null,
    }));
    setAgents(list);
    // Ensure something is selected (so chat has a target). The live view then
    // auto-follows whichever agent is actively generating — see the stream.delta
    // handler — so the operator never has to hunt for the working agent.
    setSelectedAgent((current) => current ?? (list.length > 0 ? list[0].id : null));
  }, [scanId]);

  const refreshPriorValidations = useCallback(async () => {
    try {
      const data = await api.getPriorValidations(scanId);
      setPriorFindings(data.prior_findings || []);
      setPriorValidations(data.validations || {});
    } catch {
      /* optional for non-rerun scans */
    }
  }, [scanId]);

  useEffect(() => {
    setLoadError(null);
    Promise.all([api.getScan(scanId), api.getFindings(scanId), refreshAgents()])
      .then(async ([detail, findingList]) => {
        setScanDetail(detail);
        const scanStatus = String(detail.status || "unknown");
        setStatus(scanStatus);
        setFindings(findingList);

        if (!isActiveStatus(scanStatus)) {
          try {
            const { events } = await api.getEvents(scanId);
            const entries: { item: FeedItem; event: ScanEvent }[] = [];
            events.forEach((event, i) => {
              const item = formatFeedEvent(event, i);
              if (item) {
                entries.push({ item, event });
              }
            });
            setFeedEntries(entries);
          } catch {
            /* historical events optional */
          }
        }
      })
      .catch((err) => {
        setLoadError(err instanceof Error ? err.message : "Failed to load scan");
      })
      .finally(() => setLoading(false));
  }, [scanId, refreshAgents]);

  useEffect(() => {
    const isRerun =
      Boolean(scanDetail?.scan_config?.rerun) || Boolean(scanDetail?.rerun);
    if (isRerun) {
      refreshPriorValidations();
    }
  }, [scanDetail?.scan_config?.rerun, scanDetail?.rerun, refreshPriorValidations]);

  useEffect(() => {
    // Only auto-scroll when the operator is already near the bottom, so reading
    // earlier history isn't yanked away by new rows / streaming deltas. Use an
    // instant scroll (not smooth): streaming deltas fire many times a second, and
    // queuing back-to-back smooth animations compounds jank and fights scrolling.
    const el = feedContainerRef.current;
    if (el && !isNearBottom(el)) return;
    feedEndRef.current?.scrollIntoView({ behavior: "auto" });
  }, [feedEntries, liveStream]);

  const resizeActivity = useCallback((maximized: boolean) => {
    const el = feedContainerRef.current;
    followTailRef.current = el !== null && isNearBottom(el);
    setActivityMaximized(maximized);
  }, []);
  const restoreActivity = useCallback(() => resizeActivity(false), [resizeActivity]);
  useModalA11y(activityMaximized, activityPanelRef, restoreActivity);

  // Shrinking the panel leaves a feed that was at the bottom short of it, which
  // would silently stop auto-scroll. Put it back before paint.
  useLayoutEffect(() => {
    const el = feedContainerRef.current;
    if (el && followTailRef.current) el.scrollTop = el.scrollHeight;
  }, [activityMaximized]);

  // The sync banner is only ever a success confirmation (failures route to
  // actionError), so let it auto-dismiss instead of lingering forever.
  useEffect(() => {
    if (!syncMsg) return;
    const t = window.setTimeout(() => setSyncMsg(null), 6000);
    return () => window.clearTimeout(t);
  }, [syncMsg]);

  const active = isActiveStatus(status);
  useEffect(() => {
    if (!active) {
      return;
    }

    let ws: WebSocket | null = null;
    let reconnectTimer: number | null = null;
    let attempts = 0;
    let intentionalClose = false;

    const handleMessage = (msg: MessageEvent) => {
      try {
        const event = JSON.parse(msg.data) as ScanEvent;
        const agentId = agentIdFromEvent(event);
        const selected = selectedAgentRef.current;

        // Server keepalive frame (sent during quiet stretches to defeat proxy
        // idle timeouts) — carries no payload; nothing to render.
        if (event.type === "scan.heartbeat") return;

        if (event.type === "scan.backfill.complete") {
          // History replay done — resume live-only handling. Resync findings in
          // case any landed between the initial load and the live tail.
          backfillingRef.current = false;
          api.getFindings(scanId).then((f) => setFindings(f)).catch(() => {});
          return;
        }

        if (event.type === "stream.delta") {
          // Ignore any historical deltas during backfill; only the live tail
          // should drive the typing indicator.
          if (backfillingRef.current) return;
          const content = String((event.payload as { content?: string })?.content ?? "");
          if (!pinnedRef.current) {
            // Follow the generating agent for the live indicator ONLY — never
            // touch selectedAgent (the chat target), so concurrent agents'
            // deltas can't silently redirect a typed message.
            if (agentId && agentId !== followingAgentRef.current) setFollowingAgent(agentId);
            setLiveStream(content);
          } else if (agentId === selected) {
            setLiveStream(content);
          }
          return;
        }

        // The agent whose live stream is currently shown: the pinned agent, or
        // (unpinned) the agent being followed.
        const liveAgent = pinnedRef.current ? selected : followingAgentRef.current;

        if (event.type === "stream.end") {
          if (agentId === liveAgent) {
            setLiveStream(null);
          }
          return;
        }

        if (event.type === "chat.message" && liveAgent && agentId === liveAgent) {
          setLiveStream(null);
        }

        // Store every formattable event for ALL agents (deduped against the
        // history/live overlap). The displayed feed is derived from this and
        // filtered to the pinned agent, if any — see `visibleFeed`.
        const dedupKey = eventDedupKey(event);
        if (dedupKey === null || !seenEventKeys.current.has(dedupKey)) {
          if (dedupKey !== null) seenEventKeys.current.add(dedupKey);
          const item = formatFeedEvent(event, eventSeq.current++);
          if (item) {
            setFeedEntries((prev) => [...prev.slice(-799), { item, event }]);
          }
        }

        if (event.type === "finding.created" && !backfillingRef.current) {
          // Debounce: coalesce a burst of finding events into one refetch, and
          // surface a non-intrusive "new finding" indicator rather than yanking
          // the operator's current selection to the newest card. Skipped during
          // backfill — those findings are historical, not new.
          setNewFindingCount((n) => n + 1);
          if (findingsRefetchTimer.current != null) {
            window.clearTimeout(findingsRefetchTimer.current);
          }
          findingsRefetchTimer.current = window.setTimeout(() => {
            findingsRefetchTimer.current = null;
            api
              .getFindings(scanId)
              .then((f) => setFindings(f))
              .catch(() => {});
          }, 800);
        }
        if (event.type === "prior_finding.validated") {
          refreshPriorValidations();
        }
        if (event.type === "agent.created" || event.type === "agent.stopped") {
          refreshAgents();
        }
        // Agents flip running <-> waiting_for_input many times during a scan, and
        // agent.status.updated (status at the event top level, agent in actor) is
        // the ONLY live signal of it. Patch the one agent's status in place so the
        // panel dots stay live without refetching the whole graph each time. If the
        // agent isn't in the list yet, the preceding agent.created's refreshAgents
        // will pick it up.
        if (event.type === "agent.status.updated" && agentId && event.status) {
          const newStatus = event.status;
          setAgents((prev) =>
            prev.map((a) => (a.id === agentId ? { ...a, status: newStatus } : a))
          );
        }
        if (event.type === "run.completed") {
          refreshAgents();
          setStatus("completed");
          setLiveStream(null);
        }
        if (event.type === "run.failed" || event.type === "sandbox.lost") {
          setStatus("failed");
          setLiveStream(null);
        }
        if (event.type === "run.stopped") {
          setStatus("stopped");
          setLiveStream(null);
        }
        if (
          event.type === "run.completed" ||
          event.type === "run.failed" ||
          event.type === "run.stopped" ||
          event.type === "sandbox.lost"
        ) {
          // Pull the finalized detail so end_time is known and elapsed freezes
          // at the real duration instead of counting against the current time.
          void api
            .getScan(scanId)
            .then((d) => setScanDetail((prev) => (prev ? { ...prev, ...d } : d)))
            .catch(() => {});
          // Findings emitted in the last <800ms before the terminal event have
          // their debounced refetch cancelled by the WS teardown; resync once.
          void api.getFindings(scanId).then((f) => setFindings(f)).catch(() => {});
        }
        if (event.type === "scan.snapshot" && event.payload) {
          const snap = event.payload as ScanDetail;
          setScanDetail((prev) => ({ ...prev, ...snap }));
          setStatus(String(snap.status || "unknown"));
        }
      } catch {
        /* ignore parse errors */
      }
    };

    const connect = async () => {
      // Fresh connection: replay history first, then live-tail. Reset backfill
      // state, and reseed the dedup set from rows already shown so a reconnect (or
      // the backend re-replaying history) never double-appends the feed.
      backfillingRef.current = true;
      seenEventKeys.current = new Set(
        feedEntriesRef.current
          .map((e) => eventDedupKey(e.event))
          .filter((k): k is string => k !== null)
      );

      // Mint a single-use stream ticket first (async). If the effect was torn down
      // while we awaited it, don't open a socket.
      const url = await api.streamUrl(scanId);
      if (intentionalClose) return;
      ws = new WebSocket(url);
      ws.onopen = () => {
        attempts = 0;
        setConnected(true);
        setReconnecting(false);
      };
      // An unexpected drop (proxy idle timeout, laptop sleep/wake, ingress
      // recycle, pod restart, network blip) while the scan is STILL active →
      // reconnect with capped exponential backoff, reusing the backfill+dedup
      // path above. A terminal event flips status → done, which re-runs this
      // effect and tears the socket down via cleanup (intentionalClose), so a
      // finished scan never reconnects.
      const onDrop = () => {
        setConnected(false);
        if (intentionalClose || !isActiveStatus(statusRef.current)) return;
        const delay = Math.min(15_000, 1_000 * 2 ** attempts);
        attempts += 1;
        setReconnecting(true);
        reconnectTimer = window.setTimeout(() => void connect(), delay);
      };
      ws.onclose = onDrop;
      ws.onerror = () => ws?.close();
      ws.onmessage = handleMessage;
    };

    void connect();

    return () => {
      intentionalClose = true;
      if (reconnectTimer != null) window.clearTimeout(reconnectTimer);
      ws?.close();
      if (findingsRefetchTimer.current != null) {
        window.clearTimeout(findingsRefetchTimer.current);
        findingsRefetchTimer.current = null;
      }
    };
  }, [scanId, refreshAgents, refreshPriorValidations, active]);

  async function handleSend(e: FormEvent) {
    e.preventDefault();
    if (!selectedAgent || !message.trim()) return;
    setActionError(null);
    try {
      await api.sendMessage(scanId, selectedAgent, message.trim());
      setMessage("");
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to send message");
    }
  }

  const selectedAgentRecord = agents.find((a) => a.id === selectedAgent);
  const followingAgentRecord = agents.find((a) => a.id === followingAgent);
  const canStopAgent =
    selectedAgentRecord &&
    !selectedAgentRecord.isRoot &&
    !["completed", "error", "failed", "stopped", "stopping"].includes(
      selectedAgentRecord.status
    );
  const canStopScan = isActiveStatus(status);
  const isActive = isActiveStatus(status);
  const diffScope = scanDetail?.scan_config?.diff_scope;
  const llmStats = scanDetail?.stats as
    | { total_tokens?: number; total?: { cost?: number } & Record<string, number> }
    | undefined;
  // Used only to decide whether to show the meter row; the live ticking value is
  // rendered by <ElapsedValue>, which owns its own 1s interval.
  const elapsed = formatElapsed(scanDetail?.start_time, scanDetail?.end_time, isActive);
  const displayName = scanDetail?.run_name || scanId;
  const parentRunId =
    scanDetail?.scan_config?.parent_run_id ?? scanDetail?.parent_run_id;
  const isRerunChild = Boolean(scanDetail?.scan_config?.rerun ?? scanDetail?.rerun);
  const inheritedMemory = scanDetail?.scan_config?.inherited_memory;
  const inheritedNotes = inheritedMemory?.notes_events ?? 0;
  const inheritedWiki = inheritedMemory?.wiki_files?.length ?? 0;
  const inheritedReports = inheritedMemory?.prior_report_files?.length ?? 0;
  const showInheritedBanner =
    isRerunChild && (inheritedNotes > 0 || inheritedWiki > 0 || inheritedReports > 0);
  const priorValidatedCount = Object.keys(priorValidations).length;
  const priorTotalCount = priorFindings.length;

  async function handleRerunScan() {
    setActionError(null);
    setRerunLoading(true);
    try {
      await api.healthReady();
      const result = await api.rerunScan(scanId, {
        instructions: rerunInstructions.trim() || undefined,
        scan_mode: rerunMode,
      });
      navigate(`/scan/${result.id}`);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to start rerun");
    } finally {
      setRerunLoading(false);
    }
  }

  async function handleStopScan() {
    setActionError(null);
    try {
      await api.stopScan(scanId);
      setStatus("stopped");
      setLiveStream(null);
      await refreshAgents();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to stop scan");
    }
  }

  async function handleDeleteScan() {
    if (!(await confirmDialog(DELETE_SCAN_CONFIRM))) return;
    setActionError(null);
    try {
      await api.deleteScan(scanId);
      navigate("/penthound");
    } catch (err) {
      setActionError(err instanceof Error ? err.message : "Failed to delete scan");
    }
  }

  async function handleStopAgent() {
    if (!selectedAgent) return;
    setActionError(null);
    try {
      await api.stopAgent(scanId, selectedAgent);
      refreshAgents().catch(() => {});
    } catch (err) {
      // Route through the dedicated action-error alert (like every other
      // control action) so a failed stop is visible, not buried in the log.
      setActionError(err instanceof Error ? err.message : "Failed to stop agent");
    }
  }

  // Severity-first ordering: critical→info, then verified-first within a level.
  const sortedFindings = useMemo(() => {
    return findings
      .map((f, index) => ({ f, key: findingKey(f, index) }))
      .sort((a, b) => {
        const sa = SEVERITY_RANK[normalizeSeverity(a.f.severity)] ?? 99;
        const sb = SEVERITY_RANK[normalizeSeverity(b.f.severity)] ?? 99;
        if (sa !== sb) return sa - sb;
        const va = a.f.verified === true ? 0 : 1;
        const vb = b.f.verified === true ? 0 : 1;
        return va - vb;
      });
  }, [findings]);

  const severityCounts = useMemo(() => {
    const counts: Record<string, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    findings.forEach((f) => {
      counts[normalizeSeverity(f.severity)] += 1;
    });
    return counts;
  }, [findings]);

  const critHighCount = severityCounts.critical + severityCounts.high;

  const visibleFindings = useMemo(() => {
    if (findingFilter === "verified") {
      return sortedFindings.filter((x) => x.f.verified === true);
    }
    if (findingFilter === "crithigh") {
      return sortedFindings.filter((x) => {
        const s = normalizeSeverity(x.f.severity);
        return s === "critical" || s === "high";
      });
    }
    return sortedFindings;
  }, [sortedFindings, findingFilter]);

  const visibleFeed = useMemo(() => {
    // Unpinned → show all agents; pinned → filter to that agent (+ scan-level
    // events). Then apply the type filter (findings/tools/agent).
    const filterAgent = pinned ? selectedAgent : null;
    return feedEntries
      .filter(
        (e) =>
          eventVisible(e.event, filterAgent) &&
          (feedFilter === "all" || e.item.type === feedFilter)
      )
      .map((e) => e.item);
  }, [feedEntries, pinned, selectedAgent, feedFilter]);

  const activeFinding =
    selectedFinding !== null
      ? sortedFindings.find((x) => x.key === selectedFinding)?.f
      : undefined;

  const closeDetailModal = useCallback(() => setDetailModalOpen(false), []);
  useModalA11y(detailModalOpen, detailModalRef, closeDetailModal);
  // Guard against the open dialog outliving its finding (e.g. a refetch drops it).
  useEffect(() => {
    if (detailModalOpen && !activeFinding) setDetailModalOpen(false);
  }, [detailModalOpen, activeFinding]);

  return (
    <div className="page page--scan">

      <header className="page-header page-header--scan page-animate page-animate--1">
        <div className="page-header__main">
          <Link to="/penthound" className="page-back">
            ← Scans
          </Link>
          <h1>
            <span className="page-header__title">{displayName}</span>
            <span className={`status-badge status-${status}`}>{status}</span>
            {connected && isActive && (
              <span className="live-badge">
                <span className="live-badge__dot" />
                Live
              </span>
            )}
            {isActive && !connected && (
              <span className="live-badge live-badge--muted">
                {reconnecting ? "Reconnecting…" : "Connecting…"}
              </span>
            )}
          </h1>
        </div>
        <div className="page-header__actions">
          {critHighCount > 0 ? (
            <span
              className="scan-header-rollup"
              title={`${severityCounts.critical} critical, ${severityCounts.high} high`}
            >
              {severityCounts.critical > 0 && `${severityCounts.critical}C `}
              {severityCounts.high > 0 && `${severityCounts.high}H `}
              critical/high
            </span>
          ) : findings.length > 0 ? (
            <span className="scan-header-rollup scan-header-rollup--clear">
              No critical/high
            </span>
          ) : null}
          <span className="scan-header-stat">
            <strong>{findings.length}</strong> findings
          </span>
          <span className="scan-header-stat">
            <strong>{agents.length}</strong> agents
          </span>
          {canStopScan && (
            <button
              type="button"
              className="btn btn-danger"
              onClick={handleStopScan}
              title="Stop all agents and end the scan"
            >
              Stop scan
            </button>
          )}
          {!isActive && (
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setShowRerunForm((v) => !v)}
              title="Start a new linked run to validate prior findings"
            >
              Rerun validation
            </button>
          )}
          {!isActive && (
            <button
              type="button"
              className={`btn btn-secondary${syncing ? " btn--loading" : ""}`}
              disabled={syncing}
              title="Persist findings to Reports and confirm matching predicted threats"
              onClick={async () => {
                setSyncing(true);
                setSyncMsg(null);
                setActionError(null);
                try {
                  const r = await api.syncScanFindings(scanId);
                  setSyncMsg(
                    `Synced ${r.synced} finding${r.synced === 1 ? "" : "s"} to Reports` +
                      (r.confirmed_threats
                        ? ` · confirmed ${r.confirmed_threats} predicted threat${
                            r.confirmed_threats === 1 ? "" : "s"
                          }`
                        : "") +
                      (r.reopened ? ` · ${r.reopened} fixed earlier, now reopened` : "") +
                      (r.fixed ? ` · ${r.fixed} marked fixed` : "") +
                      (r.not_seen ? ` · ${r.not_seen} earlier not seen, kept` : "") +
                      "."
                  );
                } catch (e) {
                  setActionError(e instanceof Error ? e.message : "Sync failed");
                } finally {
                  setSyncing(false);
                }
              }}
            >
              Sync to Reports
            </button>
          )}
          {!isActive && (
            <>
              <span className="scan-header-actions__divider" aria-hidden />
              <button
                type="button"
                className="btn btn-danger"
                onClick={handleDeleteScan}
                title="Delete scan and all local artifacts"
              >
                Delete scan
              </button>
            </>
          )}
        </div>
      </header>

      {parentRunId && (
        <p className="page-alert page-animate" style={{ marginBottom: "1rem" }}>
          Rerun of{" "}
          <Link to={`/scan/${parentRunId}`}>{parentRunId}</Link>
          {isRerunChild ? " — validate all prior findings before finish." : ""}
        </p>
      )}
      {showInheritedBanner && parentRunId && (
        <p className="page-alert page-animate inherited-memory-banner" style={{ marginBottom: "1rem" }}>
          Inherited from parent{" "}
          <Link to={`/scan/${parentRunId}`}>{parentRunId}</Link>:{" "}
          {inheritedNotes > 0 && <span>{inheritedNotes} note event(s)</span>}
          {inheritedNotes > 0 && (inheritedWiki > 0 || inheritedReports > 0) && ", "}
          {inheritedWiki > 0 && <span>{inheritedWiki} wiki file(s)</span>}
          {inheritedWiki > 0 && inheritedReports > 0 && ", "}
          {inheritedReports > 0 && <span>{inheritedReports} prior report(s)</span>}
        </p>
      )}
      {showRerunForm && !isActive && (
        <section className="card page-card page-animate" style={{ marginBottom: "1rem" }}>
          <h3 style={{ marginTop: 0 }}>Rerun validation</h3>
          <p style={{ color: "var(--muted)", marginBottom: "1rem" }}>
            Starts a new linked scan. The agent must validate each prior finding and can
            report new issues. Optional instructions name findings to deep-dive.
          </p>
          <p className="form-group">
            <label htmlFor="rerun-instructions">Extra instructions</label>
            <textarea
              id="rerun-instructions"
              rows={3}
              value={rerunInstructions}
              onChange={(e) => setRerunInstructions(e.target.value)}
              placeholder="e.g. Deep-dive vuln-0003 and vuln-0007; check auth regression on /api/login"
            />
          </p>
          <p className="form-group">
            <label htmlFor="rerun-mode">Scan mode</label>
            <select
              id="rerun-mode"
              value={rerunMode}
              onChange={(e) => setRerunMode(e.target.value as ScanMode)}
            >
              <option value="deep">Deep</option>
              <option value="standard">Standard</option>
              <option value="quick">Quick</option>
            </select>
          </p>
          <div style={{ display: "flex", gap: "0.5rem" }}>
            <button
              type="button"
              className="btn"
              disabled={rerunLoading}
              onClick={handleRerunScan}
            >
              {rerunLoading ? "Starting…" : "Start rerun"}
            </button>
            <button
              type="button"
              className="btn btn-secondary"
              onClick={() => setShowRerunForm(false)}
            >
              Cancel
            </button>
          </div>
        </section>
      )}

      {isRerunChild && priorTotalCount > 0 && (
        <section className="card page-card page-animate prior-validations-panel" style={{ marginBottom: "1rem" }}>
          <div className="panel__head">
            <h3 style={{ margin: 0 }}>Prior finding validations</h3>
            <span className="panel__badge">
              {priorValidatedCount}/{priorTotalCount}
            </span>
          </div>
          <p className="prior-validations-panel__progress">
            {priorValidatedCount}/{priorTotalCount} prior findings validated
          </p>
          <div className="prior-validations-table-wrap">
            <table className="prior-validations-table">
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Title</th>
                  <th>Severity</th>
                  <th>Status</th>
                  <th>Notes</th>
                </tr>
              </thead>
              <tbody>
                {priorFindings.map((finding) => {
                  const fid = String(finding.id ?? "");
                  const validation = priorValidations[fid];
                  const vstatus = validation?.status ?? "pending";
                  const notes = validation?.validation_notes ?? "";
                  return (
                    <tr key={fid}>
                      <td className="prior-validations-table__id">{fid}</td>
                      <td>{String(finding.title ?? "Untitled")}</td>
                      <td>
                        <span className={`finding-severity-pill severity-${normalizeSeverity(String(finding.severity ?? "info"))}`}>
                          {String(finding.severity ?? "info")}
                        </span>
                      </td>
                      <td>
                        <span className={priorValidationStatusClass(vstatus)}>{vstatus}</span>
                      </td>
                      <td className="prior-validations-table__notes">
                        {notes ? truncateText(notes, 120) : "—"}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {loadError && (
        <p className="page-alert page-alert--error page-animate">{loadError}</p>
      )}
      {actionError && <p className="page-alert page-alert--error">{actionError}</p>}
      {syncMsg && (
        <p className="page-alert" style={{ color: "var(--success-soft)" }}>
          {syncMsg}
        </p>
      )}
      {diffScope?.active && (
        <p className="page-alert page-animate" style={{ marginBottom: "1rem" }}>
          Diff scope: {diffScope.total_analyzable_files ?? 0} changed file(s)
          {diffScope.mode ? ` (${diffScope.mode})` : ""}
        </p>
      )}
      {scanDetail?.defectdojo_errors && scanDetail.defectdojo_errors.length > 0 && (
        <p className="page-alert page-alert--error">
          DefectDojo: {scanDetail.defectdojo_errors.slice(-3).join(" · ")}
        </p>
      )}
      {(llmStats || elapsed) && (
        <div className="scan-header-meter page-animate" role="group" aria-label="Run cost and progress">
          {elapsed && (
            <span className="scan-header-meter__item">
              <span className="scan-header-meter__label">Elapsed</span>
              <span className="scan-header-meter__value">
                <ElapsedValue
                  start={scanDetail?.start_time}
                  end={scanDetail?.end_time}
                  active={isActive}
                />
              </span>
            </span>
          )}
          {llmStats && (
            <>
              {elapsed && <span className="scan-header-meter__sep" aria-hidden />}
              <span className="scan-header-meter__item">
                <span className="scan-header-meter__label">LLM tokens</span>
                <span className="scan-header-meter__value">
                  {formatTokens(llmStats.total_tokens)}
                </span>
              </span>
              {llmStats.total?.cost != null && (
                <>
                  <span className="scan-header-meter__sep" aria-hidden />
                  <span className="scan-header-meter__item">
                    <span className="scan-header-meter__label">Est. cost</span>
                    <span className="scan-header-meter__value">
                      {formatCost(llmStats.total.cost)}
                    </span>
                  </span>
                </>
              )}
            </>
          )}
        </div>
      )}

      {loading ? (
        <div className="scan-layout scan-layout--loading">
          {[0, 1, 2].map((i) => (
            <div key={i} className="panel panel--skeleton">
              <div className="skeleton skeleton--title" />
              <div className="skeleton skeleton--input" />
              <div className="skeleton skeleton--input" />
            </div>
          ))}
        </div>
      ) : (
        <section className="scan-layout page-animate page-animate--2">
          <aside className="panel panel--agents">
            <div className="panel__head">
              <h3>Agents</h3>
              {canStopAgent && selectedAgent && (
                <button
                  type="button"
                  className="btn btn-danger btn--sm"
                  onClick={handleStopAgent}
                  title="Stop only the selected sub-agent"
                >
                  Stop
                </button>
              )}
            </div>
            <ul className="agent-list">
              {agents.length === 0 ? (
                <li className="agent-list__empty">
                  {isActive ? "Waiting for agents…" : "No agent data saved."}
                </li>
              ) : (
                <>
                  <li className="agent-list__row">
                    <button
                      type="button"
                      className={`agent-list__item ${!pinned ? "active" : ""}`}
                      aria-pressed={!pinned}
                      onClick={() => {
                        // Unpin: feed shows all agents and the live view resumes
                        // auto-following whichever agent is generating.
                        setPinned(false);
                      }}
                    >
                      <span className="agent-dot" aria-hidden />
                      <span className="agent-list__body">
                        <span className="agent-list__name">All agents</span>
                        <span className="agent-list__status">
                          {pinned ? "click to unfilter" : "following active agent"}
                        </span>
                      </span>
                    </button>
                  </li>
                  {agents.map((a) => (
                    <li key={a.id} className="agent-list__row">
                      <button
                        type="button"
                        className={`agent-list__item ${
                          pinned && selectedAgent === a.id ? "active" : ""
                        } ${a.isRoot ? "agent-list__item--root" : ""}`}
                        aria-pressed={pinned && selectedAgent === a.id}
                        onClick={() => {
                          // Pin the feed + live view to this agent.
                          setPinned(true);
                          setSelectedAgent(a.id);
                          setLiveStream(null);
                        }}
                      >
                        <span className={agentStatusDot(a.status)} aria-hidden />
                        <span className="agent-list__body">
                          <span className="agent-list__name">{a.name}</span>
                          <span className="agent-list__status">{a.status}</span>
                        </span>
                        {a.isRoot && <span className="agent-list__tag">root</span>}
                      </button>
                    </li>
                  ))}
                </>
              )}
            </ul>
          </aside>

          <section
            ref={activityPanelRef}
            className={`panel panel--activity${activityMaximized ? " panel--maximized" : ""}`}
            role={activityMaximized ? "dialog" : undefined}
            aria-modal={activityMaximized || undefined}
            aria-label={activityMaximized ? "Activity" : undefined}
            tabIndex={activityMaximized ? -1 : undefined}
          >
            <div className="panel__head">
              <h3>Activity</h3>
              {pinned && selectedAgentRecord ? (
                <span className="panel__sub" title="Feed and live output filtered to this agent">
                  ⊙ {selectedAgentRecord.name}
                </span>
              ) : (
                isActive &&
                followingAgentRecord && (
                  <span className="panel__sub" title="Live output follows the active agent">
                    ▸ {followingAgentRecord.name}
                  </span>
                )
              )}
              <button
                type="button"
                className="btn btn-secondary btn--sm"
                onClick={() => resizeActivity(!activityMaximized)}
                title={
                  activityMaximized
                    ? "Return to the scan layout (Esc)"
                    : "Expand activity to fill the window"
                }
              >
                {activityMaximized ? "Restore" : "Maximize"}
              </button>
            </div>
            <div
              className="feed-filter"
              role="group"
              aria-label="Filter activity feed"
            >
              {(
                [
                  ["all", "All"],
                  ["finding", "Findings"],
                  ["tool", "Tools"],
                  ["agent", "Agent"],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  aria-pressed={feedFilter === key}
                  className={`filter-pill ${feedFilter === key ? "filter-pill--active" : ""}`}
                  onClick={() => setFeedFilter(key)}
                >
                  {label}
                </button>
              ))}
            </div>
            <article
              ref={feedContainerRef}
              className="event-feed"
              role="log"
              aria-live="polite"
              aria-relevant="additions"
            >
              {visibleFeed.length === 0 && liveStream === null && (
                <p className="event-feed__empty">
                  {feedFilter !== "all"
                    ? "No events match this filter."
                    : isActive
                      ? "Events will appear here as the scan runs."
                      : "No event log saved for this run."}
                </p>
              )}
              {visibleFeed.map((item) => (
                <FeedRow key={item.id} item={item} />
              ))}
              {liveStream !== null && (
                <div className="event-row event-row--stream">
                  <span className="event-row__icon">▸</span>
                  <p className="stream-live">
                    {liveStream}
                    <span className="stream-cursor" aria-hidden="true" />
                  </p>
                </div>
              )}
              <div ref={feedEndRef} />
            </article>
            <form className="chat-input-row" onSubmit={handleSend}>
              <input
                value={message}
                onChange={(e) => setMessage(e.target.value)}
                placeholder={
                  selectedAgent
                    ? "Message selected agent…"
                    : "Select an agent to send a message"
                }
                disabled={!selectedAgent || !isActive}
              />
              <button
                type="submit"
                className="btn"
                disabled={!selectedAgent || !message.trim() || !isActive}
              >
                Send
              </button>
            </form>
          </section>

          <aside className="panel panel--findings">
            <div className="panel__head">
              <h3>Findings</h3>
              {findings.length > 0 ? (
                <span className="sev-distribution" aria-label="Severity breakdown">
                  {SEVERITY_ORDER.map((sev) =>
                    severityCounts[sev] > 0 ? (
                      <span
                        key={sev}
                        className={`sev-chip sev-chip--${sev}`}
                        title={`${severityCounts[sev]} ${sev}`}
                      >
                        <span className="sev-chip__count">{severityCounts[sev]}</span>
                        {sev.charAt(0).toUpperCase()}
                      </span>
                    ) : null
                  )}
                </span>
              ) : (
                <span className="panel__badge">0</span>
              )}
            </div>
            {findings.length > 0 && (
              <div
                className="findings-filter"
                role="group"
                aria-label="Filter findings"
              >
                {(
                  [
                    ["all", "All"],
                    ["crithigh", "Critical + High"],
                    ["verified", "Verified"],
                  ] as const
                ).map(([key, label]) => (
                  <button
                    key={key}
                    type="button"
                    aria-pressed={findingFilter === key}
                    className={`filter-pill ${findingFilter === key ? "filter-pill--active" : ""}`}
                    onClick={() => setFindingFilter(key)}
                  >
                    {label}
                  </button>
                ))}
              </div>
            )}
            {newFindingCount > 0 && (
              <button
                type="button"
                className="findings-new-banner"
                onClick={() => setNewFindingCount(0)}
              >
                {newFindingCount} new finding{newFindingCount === 1 ? "" : "s"} arrived ·
                tap to dismiss
              </button>
            )}
            <div className="findings-list">
              {findings.length === 0 ? (
                <p className="findings-list__empty">
                  {isActive ? "No findings reported yet." : "No findings reported for this scan."}
                </p>
              ) : visibleFindings.length === 0 ? (
                <p className="findings-list__empty">No findings match this filter.</p>
              ) : (
                visibleFindings.map(({ f, key }) => {
                  const sev = normalizeSeverity(f.severity);
                  const selected = selectedFinding === key;
                  return (
                    <button
                      type="button"
                      key={key}
                      className={`finding-card sev-edge--${sev} ${selected ? "finding-card--active" : ""}`}
                      aria-pressed={selected}
                      onClick={() => setSelectedFinding((prev) => (prev === key ? null : key))}
                    >
                      <div className="finding-card__head">
                        <strong className={`severity-${sev}`}>
                          {String(f.title || f.id || "Finding")}
                        </strong>
                        <span className={`finding-severity-pill severity-${sev}`}>
                          {sev}
                        </span>
                      </div>
                      <p className="finding-card__meta">
                        {judgeLabel(f)
                          ? `Judge: ${judgeLabel(f)}`
                          : f.verified === true
                            ? "Verified"
                            : "Unverified"}
                        {" · CVSS "}
                        {String(f.cvss ?? "—")}
                        {f.cwe ? ` · ${String(f.cwe)}` : ""}
                      </p>
                    </button>
                  );
                })
              )}
            </div>
            {findings.length > 0 && !activeFinding && (
              <div className="finding-detail__prompt">
                Select a finding to view its details and verification evidence.
              </div>
            )}
            {activeFinding && (
              <div className="finding-detail">
                <div className="finding-detail__head">
                  <h4>Details</h4>
                  <button
                    type="button"
                    className="btn btn-secondary btn--sm"
                    onClick={() => setDetailModalOpen(true)}
                    title="Open the full finding in a dialog"
                  >
                    View details
                  </button>
                </div>
                <p className="finding-detail__text">
                  {String(activeFinding.description || "No description.")}
                </p>
                {activeFinding.target != null && String(activeFinding.target) !== "" && (
                  <p className="finding-detail__meta">
                    <span>Target</span> {String(activeFinding.target)}
                  </p>
                )}
                <p className="finding-detail__meta">
                  <span>PoC status</span>{" "}
                  {activeFinding.verified === true ? "Machine verified" : "Agent claimed (unverified)"}
                </p>
                {judgeLabel(activeFinding) && (
                  <p className="finding-detail__meta">
                    <span>Judge gate</span> {judgeLabel(activeFinding)}
                  </p>
                )}
                {activeFinding.proof_status != null && String(activeFinding.proof_status) !== "" && (
                  <p className="finding-detail__meta">
                    <span>Proof</span> {String(activeFinding.proof_status)}
                  </p>
                )}
                {activeFinding.verification_evidence != null &&
                  typeof activeFinding.verification_evidence === "object" && (
                    <div className="finding-detail__text">
                      <strong>Verification evidence</strong>
                      <div className="finding-evidence">
                        {Object.entries(
                          activeFinding.verification_evidence as Record<string, unknown>
                        ).map(([k, v]) => (
                          <div key={k} className="finding-evidence__row">
                            <span className="finding-evidence__key">{humanizeKey(k)}</span>
                            <span className="finding-evidence__val">{evidenceValue(v)}</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
              </div>
            )}
          </aside>
        </section>
      )}

      {detailModalOpen && activeFinding && (
        <div className="pwn-modal-backdrop" onClick={closeDetailModal}>
          <div
            className="pwn-modal"
            role="dialog"
            aria-modal="true"
            aria-label={`Finding detail: ${String(activeFinding.title ?? "Finding")}`}
            ref={detailModalRef}
            tabIndex={-1}
            onClick={(e) => e.stopPropagation()}
          >
            <div className="pwn-modal__head">
              <div className="pwn-modal__head-main">
                <span
                  className={`finding-severity-pill severity-${normalizeSeverity(activeFinding.severity)}`}
                >
                  {normalizeSeverity(activeFinding.severity)}
                </span>
                {activeFinding.verified === true && (
                  <span className="finding-card__new" aria-label="verified">
                    ✓ verified
                  </span>
                )}
              </div>
              <button
                type="button"
                className="pwn-modal__close"
                onClick={closeDetailModal}
                aria-label="Close finding detail"
              >
                ✕
              </button>
            </div>

            <h2 className="pwn-modal__title">
              {String(activeFinding.title ?? activeFinding.id ?? "Finding")}
            </h2>

            <dl className="pwn-modal__grid">
              <div>
                <dt>PoC status</dt>
                <dd>
                  {activeFinding.verified === true
                    ? "Machine verified"
                    : "Agent claimed (unverified)"}
                </dd>
              </div>
              {judgeLabel(activeFinding) ? (
                <div>
                  <dt>Judge gate</dt>
                  <dd>{judgeLabel(activeFinding)}</dd>
                </div>
              ) : null}
              {activeFinding.proof_status != null &&
              String(activeFinding.proof_status) !== "" ? (
                <div>
                  <dt>Proof status</dt>
                  <dd>{String(activeFinding.proof_status)}</dd>
                </div>
              ) : null}
              <div>
                <dt>CVSS</dt>
                <dd>{String(activeFinding.cvss ?? "—")}</dd>
              </div>
              {activeFinding.cwe ? (
                <div>
                  <dt>CWE</dt>
                  <dd>{String(activeFinding.cwe)}</dd>
                </div>
              ) : null}
              {activeFinding.target != null && String(activeFinding.target) !== "" ? (
                <div>
                  <dt>Target</dt>
                  <dd className="pwn-modal__target">{String(activeFinding.target)}</dd>
                </div>
              ) : null}
            </dl>

            <section className="pwn-modal__section">
              <h4>Description</h4>
              <p className="pwn-modal__desc">
                {String(activeFinding.description || "No description provided for this finding.")}
              </p>
            </section>

            {Array.isArray(activeFinding.judge_reasons) &&
              activeFinding.judge_reasons.length > 0 && (
                <section className="pwn-modal__section">
                  <h4>Judge gate</h4>
                  <ul className="pwn-modal__desc">
                    {(activeFinding.judge_reasons as unknown[]).map((reason, index) => (
                      <li key={index}>{String(reason)}</li>
                    ))}
                  </ul>
                </section>
              )}

            {activeFinding.verification_evidence != null &&
              typeof activeFinding.verification_evidence === "object" &&
              Object.keys(activeFinding.verification_evidence as Record<string, unknown>).length >
                0 && (
                <section className="pwn-modal__section">
                  <h4>Verification evidence</h4>
                  <div className="finding-evidence">
                    {Object.entries(
                      activeFinding.verification_evidence as Record<string, unknown>
                    ).map(([k, v]) => (
                      <div key={k} className="finding-evidence__row">
                        <span className="finding-evidence__key">{humanizeKey(k)}</span>
                        <span className="finding-evidence__val">{evidenceValue(v)}</span>
                      </div>
                    ))}
                  </div>
                </section>
              )}

            {(() => {
              const extras = Object.entries(activeFinding).filter(
                ([k, v]) =>
                  !FINDING_SHOWN_KEYS.has(k) &&
                  v != null &&
                  v !== "" &&
                  (typeof v === "string" || typeof v === "number" || typeof v === "boolean")
              );
              if (extras.length === 0) return null;
              return (
                <section className="pwn-modal__section">
                  <h4>Additional fields</h4>
                  <div className="finding-evidence">
                    {extras.map(([k, v]) => (
                      <div key={k} className="finding-evidence__row">
                        <span className="finding-evidence__key">{humanizeKey(k)}</span>
                        <span className="finding-evidence__val">{String(v)}</span>
                      </div>
                    ))}
                  </div>
                </section>
              );
            })()}
          </div>
        </div>
      )}
    </div>
  );
}
