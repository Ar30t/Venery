import { useMemo } from "react";
import type { DataFlow, ThreatModelComponent, TrustBoundary } from "../api";

// Deterministic SVG layout — zones stacked vertically, component nodes laid out
// in a centered grid within each zone, data flows drawn as edges. Flows that
// cross a trust boundary are highlighted (the threat-relevant ones).
const W = 760;
const NODE_W = 150;
const NODE_H = 44;
const GAP_X = 18;
const GAP_Y = 16;
const ZONE_PAD_TOP = 34;
const ZONE_PAD_BOTTOM = 16;
const ZONE_GAP = 22;
const MARGIN = 10;
const UNZONED = "Unzoned";

const norm = (s: string) => s.trim().toLowerCase();
const truncate = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s);

type Node = {
  name: string;
  kind: string;
  zone: string;
  x: number;
  y: number;
  cx: number;
  cy: number;
};

function borderPoint(cx: number, cy: number, towardX: number, towardY: number) {
  const dx = towardX - cx;
  const dy = towardY - cy;
  if (dx === 0 && dy === 0) return { x: cx, y: cy };
  const f = 1 / Math.max(Math.abs(dx) / (NODE_W / 2 + 4), Math.abs(dy) / (NODE_H / 2 + 4));
  return { x: cx + dx * f, y: cy + dy * f };
}

export default function TrustBoundaryGraph({
  components,
  boundaries,
  flows,
}: {
  components: ThreatModelComponent[];
  boundaries: TrustBoundary[];
  flows: DataFlow[];
}) {
  const layout = useMemo(() => {
    const boundaryNames = boundaries.map((b) => b.name);
    const zoneFor = (c: ThreatModelComponent): string => {
      const z = (c.zone || "").trim();
      if (!z) return UNZONED;
      const m = boundaryNames.find(
        (n) => norm(n) === norm(z) || norm(n).includes(norm(z)) || norm(z).includes(norm(n))
      );
      return m ?? z;
    };

    const order: string[] = [];
    const groups = new Map<string, ThreatModelComponent[]>();
    for (const c of components) {
      const z = zoneFor(c);
      if (!groups.has(z)) {
        groups.set(z, []);
        order.push(z);
      }
      groups.get(z)!.push(c);
    }
    const zones = order.sort((a, b) => (a === UNZONED ? 1 : 0) - (b === UNZONED ? 1 : 0));

    const perRow = Math.max(
      1,
      Math.floor((W - 2 * MARGIN + GAP_X) / (NODE_W + GAP_X))
    );
    const nodes: Node[] = [];
    const zoneRects: { name: string; x: number; y: number; w: number; h: number }[] = [];
    let y = MARGIN;

    for (const zone of zones) {
      const comps = groups.get(zone)!;
      const rows = Math.ceil(comps.length / perRow);
      const zoneH = ZONE_PAD_TOP + rows * NODE_H + (rows - 1) * GAP_Y + ZONE_PAD_BOTTOM;
      const zoneW = W - 2 * MARGIN;
      zoneRects.push({ name: zone, x: MARGIN, y, w: zoneW, h: zoneH });

      comps.forEach((c, i) => {
        const row = Math.floor(i / perRow);
        const col = i % perRow;
        const rowCount = Math.min(perRow, comps.length - row * perRow);
        const rowWidth = rowCount * NODE_W + (rowCount - 1) * GAP_X;
        const startX = MARGIN + (zoneW - rowWidth) / 2;
        const nx = startX + col * (NODE_W + GAP_X);
        const ny = y + ZONE_PAD_TOP + row * (NODE_H + GAP_Y);
        nodes.push({
          name: c.name,
          kind: c.kind,
          zone,
          x: nx,
          y: ny,
          cx: nx + NODE_W / 2,
          cy: ny + NODE_H / 2,
        });
      });
      y += zoneH + ZONE_GAP;
    }
    const height = Math.max(y - ZONE_GAP + MARGIN, MARGIN * 2 + NODE_H);

    const byName = new Map<string, Node>();
    for (const n of nodes) byName.set(norm(n.name), n);
    const findNode = (name: string): Node | undefined => {
      const k = norm(name);
      if (byName.has(k)) return byName.get(k);
      return nodes.find((n) => norm(n.name).includes(k) || k.includes(norm(n.name)));
    };

    const edges = flows
      .map((f) => {
        const s = findNode(f.source);
        const t = findNode(f.target);
        if (!s || !t || s === t) return null;
        const start = borderPoint(s.cx, s.cy, t.cx, t.cy);
        const end = borderPoint(t.cx, t.cy, s.cx, s.cy);
        // Trust the engine's crossing flag only when it actually resolved the
        // endpoint zones; otherwise fall back to the graph's own (fuzzy) zone
        // comparison so a hard `false` from an unresolved endpoint can't hide a
        // real boundary crossing.
        const cross =
          f.source_zone || f.target_zone ? Boolean(f.crosses_boundary) : s.zone !== t.zone;
        return { start, end, label: f.label ?? "", cross, s, t };
      })
      .filter(Boolean) as {
      start: { x: number; y: number };
      end: { x: number; y: number };
      label: string;
      cross: boolean;
      s: Node;
      t: Node;
    }[];

    return { nodes, zoneRects, edges, height };
  }, [components, boundaries, flows]);

  if (layout.nodes.length === 0) return null;

  return (
    <svg
      className="ly-graph"
      viewBox={`0 0 ${W} ${layout.height}`}
      role="img"
      aria-label="System trust-boundary map"
    >
      <defs>
        <marker id="ly-arrow-x" markerWidth="9" markerHeight="9" refX="7" refY="4" orient="auto">
          <path d="M0 0 L8 4 L0 8 z" className="ly-graph__arrow-x" />
        </marker>
        <marker id="ly-arrow-m" markerWidth="9" markerHeight="9" refX="7" refY="4" orient="auto">
          <path d="M0 0 L8 4 L0 8 z" className="ly-graph__arrow-m" />
        </marker>
      </defs>

      {layout.zoneRects.map((z, i) => (
        <g key={`z${i}`}>
          <rect className="ly-graph__zone" x={z.x} y={z.y} width={z.w} height={z.h} rx="14" />
          <text className="ly-graph__zone-label" x={z.x + 13} y={z.y + 21}>
            {z.name}
          </text>
        </g>
      ))}

      {layout.edges.map((e, i) => (
        <path
          key={`e${i}`}
          d={`M ${e.start.x} ${e.start.y} L ${e.end.x} ${e.end.y}`}
          className={`ly-graph__edge${e.cross ? " ly-graph__edge--cross" : ""}`}
          markerEnd={`url(#${e.cross ? "ly-arrow-x" : "ly-arrow-m"})`}
        >
          <title>
            {e.s.name} → {e.t.name}
            {e.label ? ` (${e.label})` : ""}
            {e.cross ? " · crosses trust boundary" : ""}
          </title>
        </path>
      ))}

      {layout.nodes.map((n, i) => {
        const truncated = truncate(n.name, 18);
        // Group is focusable so keyboard/touch users get the full name via the
        // <title> tooltip and a visible focus highlight (no mouse required).
        return (
          <g
            key={`n${i}`}
            className="ly-graph__node-g"
            tabIndex={0}
            role="img"
            aria-label={`${n.name} (${n.kind})${n.zone ? `, ${n.zone}` : ""}`}
          >
            <title>
              {n.name} · {n.kind}
              {n.zone ? ` · ${n.zone}` : ""}
            </title>
            <rect className="ly-graph__node" x={n.x} y={n.y} width={NODE_W} height={NODE_H} rx="10" />
            <text className="ly-graph__node-name" x={n.cx} y={n.cy - 1} textAnchor="middle">
              {truncated}
            </text>
            <text className="ly-graph__node-kind" x={n.cx} y={n.cy + 12} textAnchor="middle">
              {n.kind}
            </text>
          </g>
        );
      })}
    </svg>
  );
}
