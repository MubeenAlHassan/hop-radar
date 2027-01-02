import { forceCollide, forceSimulation, forceX, forceY, type SimulationNodeDatum } from 'd3-force';
import { scaleLinear, scaleLog } from 'd3-scale';
import type { HopEdge, Scan, TopologyNode } from '@hop-radar/parser';

export type LayoutMode = 'hop' | 'latency';
export type LatencyScale = 'log' | 'linear';
export type NodeStyle = 'dots' | 'icons';
export type ZoomBucket = 'far' | 'normal' | 'close' | 'detail';

export interface RingSpec {
  id: string;
  radius: number;
  label: string;
  subtitle?: string;
  dashed: boolean;
  kind: 'hop' | 'latency' | 'unplaced' | 'no-rtt' | 'cap';
  labelAngleRad: number;
}

export interface PillSize {
  width: number;
  height: number;
}

export interface ExpandedPillInput {
  clusterId: string;
  label: string;
  text: string;
  width: number;
  height: number;
  memberIds: string[];
}

export interface ExpandedPillPosition {
  clusterId: string;
  label: string;
  text: string;
  x: number;
  y: number;
  width: number;
  height: number;
  theta: number;
  ringRadius: number;
}

export interface NodePosition {
  id: string;
  x: number;
  y: number;
  r: number;
  outerR: number;
  ringRadius: number;
  theta: number;
  isOuterRing: boolean;
  isLoopback: boolean;
  isInterpolatedSilent: boolean;
  isClusteredFast: boolean;
  isCappedOutlier: boolean;
  pillWidth?: number;
  pillHeight?: number;
  labelX: number;
  labelY: number;
  labelAnchor: 'start' | 'middle' | 'end';
  labelPriority: number;
}

export interface LayoutBounds {
  minX: number;
  minY: number;
  maxX: number;
  maxY: number;
  width: number;
  height: number;
}

export interface LayoutResult {
  mode: LayoutMode;
  latencyScale: LatencyScale;
  p95CapActive: boolean;
  p95Value: number | null;
  linearDomainMax: number;
  rMin: number;
  originClearance: number;
  outerRadius: number;
  rings: RingSpec[];
  positions: Record<string, NodePosition>;
  bounds: LayoutBounds;
  linearClusterCount: number;
  hasHop1LocalSubtitle: boolean;
  leafRadius: number;
  maxHopCount: number;
  maxRttMs: number;
  outerRingCount: number;
  expandedPills: ExpandedPillPosition[];
}

export interface EdgePath {
  id: string;
  sourceId: string;
  targetId: string;
  d: string;
  ctrlX: number;
  ctrlY: number;
  startX: number;
  startY: number;
  arrowTipX: number;
  arrowTipY: number;
  arrowAngleDeg: number;
  midX: number;
  midY: number;
  isOriginAvoided: boolean;
  isLoopBowed: boolean;
  isSyntheticGap: boolean;
}

export interface LayoutOptions {
  mode: LayoutMode;
  latencyScale?: LatencyScale;
  useP95Cap?: boolean;
  nodeStyle?: NodeStyle;
  pillSizes?: Record<string, PillSize>;
  expandedPills?: ExpandedPillInput[];
}

export interface EdgePathOptions {
  edges?: HopEdge[];
  syntheticGapEdges?: HopEdge[];
}

export interface LabelCullOptions {
  zoomK: number;
  visibleNodeIds: Set<string>;
  hoveredId?: string | null;
  selectedId?: string | null;
  searchMatchIds?: Set<string>;
}

const TWO_PI = Math.PI * 2;
const TOP_ANGLE = -Math.PI / 2;
const LATENCY_R_MIN = 56;
const LOOPBACK_ORBIT_R = 26;
const HOP_UNPLACED_FALLBACK_R = 170;
const MIN_ORIGIN_CLEARANCE = 48;

export function getZoomBucket(k: number): ZoomBucket {
  if (k < 0.7) return 'far';
  if (k < 1.15) return 'normal';
  if (k < 2.0) return 'close';
  return 'detail';
}

function normalizeAngle(theta: number): number {
  let a = theta % TWO_PI;
  if (a < -Math.PI) a += TWO_PI;
  if (a > Math.PI) a -= TWO_PI;
  return a;
}

function shortestAngleDiff(a: number, b: number): number {
  let d = (b - a) % TWO_PI;
  if (d > Math.PI) d -= TWO_PI;
  if (d < -Math.PI) d += TWO_PI;
  return d;
}

function isLoopbackNode(node: TopologyNode): boolean {
  if (node.isOrigin || node.roles.silentHop) return false;
  return node.hopCount === 0 || node.hopCountSource === 'localhost';
}

function getNodeVisualRadii(
  node: TopologyNode,
  totalNonOrigin: number,
  isClusteredFast: boolean,
  nodeStyle: NodeStyle = 'dots',
  pillSizes?: Record<string, PillSize>,
): { r: number; outerR: number; pillWidth?: number; pillHeight?: number } {
  const pill = pillSizes?.[node.id];
  if (pill) {
    const r = Math.max(pill.height / 2, 11);
    const outerR = Math.max(pill.width / 2, r + 4);
    return { r, outerR, pillWidth: pill.width, pillHeight: pill.height };
  }
  const isIcons = nodeStyle === 'icons';
  if (node.isOrigin) {
    return isIcons ? { r: 14, outerR: 18 } : { r: 12, outerR: 16 };
  }
  if (node.roles.silentHop) {
    return isIcons ? { r: 5.5, outerR: 7 } : { r: 4.5, outerR: 6 };
  }
  const isDense = totalNonOrigin > 100;
  const isMerged = node.roles.targetHost && node.roles.transitRouter;
  if (isIcons) {
    if (isMerged) {
      const r = isDense ? 10 : 12.5;
      return { r, outerR: r + 4 };
    }
    if (node.roles.transitRouter) {
      const r = isDense ? 10.5 : 13;
      return { r, outerR: r + 3 };
    }
    if (isClusteredFast) {
      return { r: 7.5, outerR: 9 };
    }
    const r = isDense ? 8.5 : 11.5;
    return { r, outerR: r + 1.5 };
  }
  if (isMerged) {
    const r = isDense ? 6.5 : 8.5;
    return { r, outerR: r + 5 };
  }
  if (node.roles.transitRouter) {
    const r = isDense ? 5.5 : 7.5;
    return { r, outerR: r + 3 };
  }
  if (isClusteredFast) {
    return { r: 4, outerR: 5.5 };
  }
  const r = isDense ? 4.5 : 7;
  return { r, outerR: r + 1.5 };
}

function getLabelPriority(node: TopologyNode): number {
  if (node.isOrigin) return 300;
  if (node.roles.transitRouter) return 200;
  if (node.roles.targetHost) return 100;
  return 10;
}

function computeLabelOffset(
  x: number,
  y: number,
  theta: number,
  outerR: number,
  isLoopback: boolean,
  isOrigin: boolean,
): { labelX: number; labelY: number; labelAnchor: 'start' | 'middle' | 'end' } {
  if (isOrigin) {
    return { labelX: x, labelY: y + outerR + 13, labelAnchor: 'middle' };
  }
  const offset = isLoopback ? outerR + 6 : outerR + 5;
  const cos = Math.cos(theta);
  const sin = Math.sin(theta);
  const labelX = x + cos * offset;
  const labelY = y + sin * offset + 3.5;
  const labelAnchor: 'start' | 'middle' | 'end' =
    Math.abs(cos) < 0.18 ? 'middle' : cos > 0 ? 'start' : 'end';
  return { labelX, labelY, labelAnchor };
}

interface Segment2D {
  x1: number;
  y1: number;
  x2: number;
  y2: number;
  sourceId: string;
  targetId: string;
}

function pointInExpandedBox(px: number, py: number, box: Box2D, pad: number): boolean {
  return (
    px >= box.minX - pad &&
    px <= box.maxX + pad &&
    py >= box.minY - pad &&
    py <= box.maxY + pad
  );
}

/** Fast Liang-Barsky segment vs expanded AABB intersection test. */
function segmentIntersectsBox(seg: Segment2D, box: Box2D, pad: number): boolean {
  const minX = box.minX - pad;
  const maxX = box.maxX + pad;
  const minY = box.minY - pad;
  const maxY = box.maxY + pad;

  const segMinX = Math.min(seg.x1, seg.x2);
  const segMaxX = Math.max(seg.x1, seg.x2);
  const segMinY = Math.min(seg.y1, seg.y2);
  const segMaxY = Math.max(seg.y1, seg.y2);
  if (segMaxX < minX || segMinX > maxX || segMaxY < minY || segMinY > maxY) {
    return false;
  }

  const dx = seg.x2 - seg.x1;
  const dy = seg.y2 - seg.y1;
  let t0 = 0;
  let t1 = 1;

  const p = [-dx, dx, -dy, dy];
  const q = [seg.x1 - minX, maxX - seg.x1, seg.y1 - minY, maxY - seg.y1];

  for (let i = 0; i < 4; i++) {
    if (p[i] === 0) {
      if (q[i] < 0) return false;
    } else {
      const t = q[i] / p[i];
      if (p[i] < 0) {
        if (t > t1) return false;
        if (t > t0) t0 = t;
      } else {
        if (t < t0) return false;
        if (t < t1) t1 = t;
      }
    }
  }
  return t0 <= t1;
}

function circleIntersectsBox(cx: number, cy: number, r: number, box: Box2D): boolean {
  const closestX = Math.max(box.minX, Math.min(cx, box.maxX));
  const closestY = Math.max(box.minY, Math.min(cy, box.maxY));
  const dx = cx - closestX;
  const dy = cy - closestY;
  return dx * dx + dy * dy <= r * r;
}

function computeLabelBox(
  labelX: number,
  labelY: number,
  labelAnchor: 'start' | 'middle' | 'end',
  textWidth: number,
  padX = 3,
  padY = 2,
): Box2D {
  const textHeight = 13;
  const minX =
    labelAnchor === 'middle'
      ? labelX - textWidth / 2
      : labelAnchor === 'end'
        ? labelX - textWidth
        : labelX;
  return {
    minX: minX - padX,
    maxX: minX + textWidth + padX,
    minY: labelY - textHeight * 0.85 - padY,
    maxY: labelY + textHeight * 0.35 + padY,
  };
}

function estimateLabelWidth(text: string): number {
  // Generous width estimate for 10.5px sans (incl. 600 weight + 3px halo stroke)
  return Math.min(text.length, 28) * 6.7;
}

function overlapArea(a: Box2D, b: Box2D): number {
  const ox = Math.min(a.maxX, b.maxX) - Math.max(a.minX, b.minX);
  const oy = Math.min(a.maxY, b.maxY) - Math.max(a.minY, b.minY);
  return ox > 0 && oy > 0 ? ox * oy : 0;
}

function tessellateEdgePaths(paths: EdgePath[], steps = 6): Segment2D[] {
  const segs: Segment2D[] = [];
  for (const ep of paths) {
    let prevX = ep.startX;
    let prevY = ep.startY;
    for (let i = 1; i <= steps; i++) {
      const pt = quadPoint(ep.startX, ep.startY, ep.ctrlX, ep.ctrlY, ep.arrowTipX, ep.arrowTipY, i / steps);
      segs.push({
        x1: prevX,
        y1: prevY,
        x2: pt.x,
        y2: pt.y,
        sourceId: ep.sourceId,
        targetId: ep.targetId,
      });
      prevX = pt.x;
      prevY = pt.y;
    }
  }
  return segs;
}

interface PlacedLabelEntry {
  id: string;
  box: Box2D;
  score: number;
}

/**
 * Intelligent multi-ring, curve-aware inline label solver:
 * - Uses actual rendered quadratic Bézier edge paths (from computeEdgePaths)
 * - Keeps every label 100% horizontal and upright (no head-tilting rotation)
 * - Prefers ±90° perpendicular to connecting edges close to each node
 * - Progressively expands outward when dense regions collide (labels, nodes, edges, ring pills)
 * - Runs a second relaxation pass for any node that still had a conflict
 */
function refinePerpendicularLabels(
  scan: Scan,
  positions: Record<string, NodePosition>,
  rings: RingSpec[],
  originClearance: number,
): void {
  // Build real rendered Bézier paths so collision checks match what SVG draws
  const edgePaths = computeEdgePaths(scan, {
    mode: 'hop',
    latencyScale: 'log',
    p95CapActive: false,
    p95Value: null,
    linearDomainMax: 10,
    rMin: LOOPBACK_ORBIT_R,
    originClearance,
    outerRadius: 150,
    rings,
    positions,
    bounds: { minX: 0, minY: 0, maxX: 0, maxY: 0, width: 0, height: 0 },
    linearClusterCount: 0,
    hasHop1LocalSubtitle: false,
    leafRadius: 7,
    maxHopCount: 0,
    maxRttMs: 0,
    outerRingCount: 0,
    expandedPills: [],
  });

  const isLargeGraph = scan.nodeOrder.length > 80;
  const segments = tessellateEdgePaths(edgePaths, isLargeGraph ? 3 : 6);
  const incidentByNode = new Map<string, Segment2D[]>();
  const incidentEdgeDirByNode = new Map<string, { x: number; y: number }>();

  for (const seg of segments) {
    let srcList = incidentByNode.get(seg.sourceId);
    if (!srcList) {
      srcList = [];
      incidentByNode.set(seg.sourceId, srcList);
    }
    srcList.push(seg);
    let dstList = incidentByNode.get(seg.targetId);
    if (!dstList) {
      dstList = [];
      incidentByNode.set(seg.targetId, dstList);
    }
    dstList.push(seg);
  }

  // Average chord directions from full EdgePath curves for stable perpendicular angles
  for (const ep of edgePaths) {
    const dx = ep.arrowTipX - ep.startX;
    const dy = ep.arrowTipY - ep.startY;
    const len = Math.hypot(dx, dy);
    if (len < 0.01) continue;
    const ux = dx / len;
    const uy = dy / len;
    for (const nodeId of [ep.sourceId, ep.targetId]) {
      const cur = incidentEdgeDirByNode.get(nodeId) ?? { x: 0, y: 0 };
      cur.x += ux;
      cur.y += uy;
      incidentEdgeDirByNode.set(nodeId, cur);
    }
  }

  const ringBoxes: Box2D[] = rings.map((ring) => {
    const lx = Math.cos(ring.labelAngleRad) * ring.radius;
    const ly = Math.sin(ring.labelAngleRad) * ring.radius;
    const text = ring.subtitle ? `${ring.label} · ${ring.subtitle}` : ring.label;
    const pillW = Math.max(46, text.length * 6.6 + 16);
    return {
      minX: lx - pillW / 2,
      maxX: lx + pillW / 2,
      minY: ly - 10,
      maxY: ly + 10,
    };
  });

  const nodeCircles = scan.nodeOrder
    .map((id) => positions[id])
    .filter((p): p is NodePosition => Boolean(p && !(p.pillWidth && p.pillHeight)));

  const placedById = new Map<string, PlacedLabelEntry>();

  // Helper to evaluate candidates for one node against current placed labels
  const solveNode = (id: string, ringsExtraPads: number[], includeOriginDownFirst: boolean) => {
    const node = scan.nodes[id];
    const pos = positions[id];
    if (!node || !pos) return;

    const labelText = node.displayLabel || node.ip || id;
    const textWidth = estimateLabelWidth(labelText);
    const incident = incidentByNode.get(id) ?? [];
    const segsToCheck = isLargeGraph ? incident : segments;

    let edgeAngle = pos.theta;
    const edgeDir = incidentEdgeDirByNode.get(id);
    if (edgeDir && Math.hypot(edgeDir.x, edgeDir.y) > 0.05) {
      edgeAngle = Math.atan2(edgeDir.y, edgeDir.x);
    }

    // Build ordered direction set: ±90° perpendicular first, then diagonals, then full circle
    const dirOffsets: Array<{ angle: number; bonus: number }> = [
      { angle: edgeAngle + Math.PI / 2, bonus: -28 },
      { angle: edgeAngle - Math.PI / 2, bonus: -28 },
      { angle: edgeAngle + (Math.PI * 2) / 3, bonus: -10 },
      { angle: edgeAngle - (Math.PI * 2) / 3, bonus: -10 },
      { angle: edgeAngle + Math.PI / 3, bonus: -10 },
      { angle: edgeAngle - Math.PI / 3, bonus: -10 },
      { angle: Math.PI / 2, bonus: includeOriginDownFirst ? -40 : 0 }, // directly below
      { angle: -Math.PI / 2, bonus: 0 }, // directly above
      { angle: 0, bonus: 2 },
      { angle: Math.PI, bonus: 2 },
      { angle: Math.PI / 4, bonus: 4 },
      { angle: -Math.PI / 4, bonus: 4 },
      { angle: (3 * Math.PI) / 4, bonus: 4 },
      { angle: (-3 * Math.PI) / 4, bonus: 4 },
      { angle: pos.theta, bonus: 6 },
      { angle: pos.theta + Math.PI, bonus: 12 },
    ];

    let bestScore = Infinity;
    let bestLabelX = pos.labelX;
    let bestLabelY = pos.labelY;
    let bestAnchor: 'start' | 'middle' | 'end' = pos.labelAnchor;
    let bestBox: Box2D = computeLabelBox(pos.labelX, pos.labelY, pos.labelAnchor, textWidth);

    for (const extraPad of ringsExtraPads) {
      // Early exit as soon as we find a completely collision-free slot on a closer ring!
      if (bestScore < 100) break;

      for (const dir of dirOffsets) {
        const cos = Math.cos(dir.angle);
        const sin = Math.sin(dir.angle);
        const labelAnchor: 'start' | 'middle' | 'end' =
          Math.abs(cos) < 0.32 ? 'middle' : cos > 0 ? 'start' : 'end';

        const baseOffset = pos.outerR + 6 + extraPad;
        const labelX = pos.x + cos * baseOffset;
        const verticalOffset =
          labelAnchor === 'middle'
            ? sin < 0
              ? -(pos.outerR + 8 + extraPad)
              : pos.outerR + 14 + extraPad
            : sin * baseOffset + 3.5;
        const labelY = pos.y + verticalOffset;
        const box = computeLabelBox(labelX, labelY, labelAnchor, textWidth);

        let score = dir.bonus + extraPad * 2.2;
        if (Math.cos(dir.angle - pos.theta) > 0.2) score -= 4;

        // Hard penalty: overlapping any other placed label
        for (const [otherId, entry] of placedById) {
          if (otherId === id) continue;
          const area = overlapArea(box, entry.box);
          if (area > 0) {
            score += 1200 + area * 0.5;
          }
        }

        // Hard penalty: overlapping any node glyph circle
        for (const other of nodeCircles) {
          if (other === pos) continue;
          if (circleIntersectsBox(other.x, other.y, other.outerR + 3, box)) {
            score += 900;
          }
        }

        // Strong penalty: crossing curved edge segments (especially incident ones)
        for (const seg of segsToCheck) {
          const isIncident = seg.sourceId === id || seg.targetId === id;
          const pad = isIncident ? 3.5 : 2;
          if (
            segmentIntersectsBox(seg, box, pad) ||
            (isIncident && pointInExpandedBox(seg.x1, seg.y1, box, 0))
          ) {
            score += isIncident ? 500 : 360;
          }
        }

        // Penalty: overlapping ring label pills
        for (const rb of ringBoxes) {
          if (boxesOverlap(box, rb)) {
            score += 220;
          }
        }

        if (score < bestScore) {
          bestScore = score;
          bestLabelX = labelX;
          bestLabelY = labelY;
          bestAnchor = labelAnchor;
          bestBox = box;
        }
      }
    }

    pos.labelX = bestLabelX;
    pos.labelY = bestLabelY;
    pos.labelAnchor = bestAnchor;
    placedById.set(id, { id, box: bestBox, score: bestScore });
  };

  // Reserve Origin first (preferring centered below Origin, flipping above if blocked)
  if (positions[scan.originId]) {
    solveNode(scan.originId, [0, 10], true);
  }

  // Only refine nodes that render inline text (skip Origin, silent hops, pills, outer ring)
  const targetIds = scan.nodeOrder
    .filter((id) => {
      const node = scan.nodes[id];
      const pos = positions[id];
      if (!node || !pos) return false;
      if (node.isOrigin || node.roles.silentHop) return false;
      if (pos.pillWidth && pos.pillHeight) return false;
      if (pos.isOuterRing) return false;
      return true;
    })
    .sort((a, b) => {
      const pa = positions[a]?.labelPriority ?? 0;
      const pb = positions[b]?.labelPriority ?? 0;
      if (pb !== pa) return pb - pa;
      return a.localeCompare(b);
    });

  const primaryRings = isLargeGraph ? [0, 14] : [0, 14, 28, 44];
  for (const id of targetIds) {
    solveNode(id, primaryRings, false);
  }

  // Second relaxation pass: give any conflicting label extra reach against the settled set
  if (!isLargeGraph) {
    const relaxedRings = [0, 12, 24, 38, 54, 72];
    for (const id of targetIds) {
      const entry = placedById.get(id);
      if (entry && entry.score >= 220) {
        solveNode(id, relaxedRings, false);
      }
    }
  }
}

/**
 * Deterministic BFS spanning-tree angular sector allocation rooted at Origin.
 */
function computeSpanningTreeAngles(scan: Scan): Map<string, number> {
  const angles = new Map<string, number>();
  angles.set(scan.originId, TOP_ANGLE);

  const adj = new Map<string, string[]>();
  const addEdge = (u: string, v: string) => {
    if (u === v) return;
    let list = adj.get(u);
    if (!list) {
      list = [];
      adj.set(u, list);
    }
    if (!list.includes(v)) list.push(v);
  };

  // Prefer trace ordering for cohesive branches
  for (const trace of scan.traces) {
    let prev: string = scan.originId;
    for (const hop of trace.hops) {
      if (scan.nodes[hop.nodeId]) {
        addEdge(prev, hop.nodeId);
        prev = hop.nodeId;
      }
    }
  }
  for (const edgeId of scan.edgeOrder) {
    const edge = scan.edges[edgeId];
    if (edge && scan.nodes[edge.sourceId] && scan.nodes[edge.targetId]) {
      addEdge(edge.sourceId, edge.targetId);
    }
  }

  // BFS tree rooted at Origin
  const children = new Map<string, string[]>();
  const visited = new Set<string>([scan.originId]);
  const queue: string[] = [scan.originId];

  while (queue.length > 0) {
    const u = queue.shift()!;
    const neighbors = adj.get(u) ?? [];
    for (const v of neighbors) {
      if (!visited.has(v) && scan.nodes[v]) {
        visited.add(v);
        let cList = children.get(u);
        if (!cList) {
          cList = [];
          children.set(u, cList);
        }
        cList.push(v);
        queue.push(v);
      }
    }
  }

  // Sort children deterministically by (ip/id)
  for (const cList of children.values()) {
    cList.sort((a, b) => {
      const na = scan.nodes[a];
      const nb = scan.nodes[b];
      const ka = na?.ip ?? na?.displayLabel ?? a;
      const kb = nb?.ip ?? nb?.displayLabel ?? b;
      return ka.localeCompare(kb);
    });
  }

  const leafWeight = new Map<string, number>();
  const computeWeight = (u: string): number => {
    const cList = children.get(u);
    if (!cList || cList.length === 0) {
      leafWeight.set(u, 1);
      return 1;
    }
    let sum = 0;
    for (const v of cList) sum += computeWeight(v);
    leafWeight.set(u, sum);
    return sum;
  };
  computeWeight(scan.originId);

  // Include disconnected non-origin nodes in deterministic order
  const disconnected = scan.nodeOrder.filter((id) => !visited.has(id) && scan.nodes[id]);
  disconnected.sort((a, b) => {
    const na = scan.nodes[a];
    const nb = scan.nodes[b];
    const ha = na?.hopCount ?? 9999;
    const hb = nb?.hopCount ?? 9999;
    if (ha !== hb) return ha - hb;
    return (na?.ip ?? a).localeCompare(nb?.ip ?? b);
  });

  const totalTreeWeight = Math.max(leafWeight.get(scan.originId) ?? 1, 1);
  const totalWeight = totalTreeWeight + disconnected.length;
  const startAngle = TOP_ANGLE + 0.12; // Slight shift so first branch avoids 12 o'clock pill

  const assignSector = (u: string, lo: number, hi: number) => {
    if (u !== scan.originId) {
      angles.set(u, normalizeAngle((lo + hi) / 2));
    }
    const cList = children.get(u);
    if (!cList || cList.length === 0) return;
    const span = hi - lo;
    const sumW = cList.reduce((acc, v) => acc + (leafWeight.get(v) ?? 1), 0);
    let cursor = lo;
    for (const v of cList) {
      const w = leafWeight.get(v) ?? 1;
      const childSpan = span * (w / sumW);
      assignSector(v, cursor, cursor + childSpan);
      cursor += childSpan;
    }
  };

  const treeSpan = TWO_PI * (totalTreeWeight / Math.max(totalWeight, 1));
  assignSector(scan.originId, startAngle, startAngle + treeSpan);

  if (disconnected.length > 0) {
    const remStart = startAngle + treeSpan;
    const remSpan = TWO_PI - treeSpan;
    disconnected.forEach((id, idx) => {
      angles.set(id, normalizeAngle(remStart + remSpan * ((idx + 0.5) / disconnected.length)));
    });
  }

  // Fallback for any missed node
  for (const id of scan.nodeOrder) {
    if (!angles.has(id)) angles.set(id, TOP_ANGLE + Math.PI / 4);
  }
  return angles;
}

/**
 * Fix #2: Place ring-0 loopback nodes on diagonal angles (±45° / ±135°) at r ≈ 26px.
 */
function assignLoopbackPositions(
  loopbacks: TopologyNode[],
  totalNonOrigin: number,
  positions: Record<string, NodePosition>,
  nodeStyle: NodeStyle = 'dots',
): void {
  if (loopbacks.length === 0) return;
  const diagonalSlots = [Math.PI / 4, -Math.PI / 4, (3 * Math.PI) / 4, (-3 * Math.PI) / 4];
  const sorted = [...loopbacks].sort((a, b) => a.id.localeCompare(b.id));
  sorted.forEach((node, i) => {
    const theta =
      sorted.length <= 4
        ? diagonalSlots[i]
        : normalizeAngle(Math.PI / 4 + (TWO_PI * i) / sorted.length);
    const { r, outerR } = getNodeVisualRadii(node, totalNonOrigin, false, nodeStyle);
    const orbitR = nodeStyle === 'icons' ? 38 : LOOPBACK_ORBIT_R;
    const x = Math.cos(theta) * orbitR;
    const y = Math.sin(theta) * orbitR;
    const lbl = computeLabelOffset(x, y, theta, outerR, true, false);
    positions[node.id] = {
      id: node.id,
      x,
      y,
      r,
      outerR,
      ringRadius: orbitR,
      theta,
      isOuterRing: false,
      isLoopback: true,
      isInterpolatedSilent: false,
      isClusteredFast: false,
      isCappedOutlier: false,
      ...lbl,
      labelPriority: getLabelPriority(node),
    };
  });
}

/**
 * Fix #1: Place outer-ring nodes (Unplaced / No RTT) starting at half-step -π/2 + π/N
 * so no node lands at 12 o'clock underneath the ring label pill.
 */
function placeOuterRingNodes(
  nodes: TopologyNode[],
  radius: number,
  totalNonOrigin: number,
  positions: Record<string, NodePosition>,
  nodeStyle: NodeStyle = 'dots',
  pillSizes?: Record<string, PillSize>,
): void {
  if (nodes.length === 0) return;
  const sorted = [...nodes].sort((a, b) => {
    const ka = a.ip ?? a.displayLabel ?? a.id;
    const kb = b.ip ?? b.displayLabel ?? b.id;
    return ka.localeCompare(kb);
  });
  const n = sorted.length;
  sorted.forEach((node, i) => {
    const theta = normalizeAngle(TOP_ANGLE + Math.PI / n + (TWO_PI * i) / n);
    const { r, outerR, pillWidth, pillHeight } = getNodeVisualRadii(
      node,
      totalNonOrigin,
      false,
      nodeStyle,
      pillSizes,
    );
    const x = Math.cos(theta) * radius;
    const y = Math.sin(theta) * radius;
    const lbl = computeLabelOffset(x, y, theta, outerR, false, false);
    positions[node.id] = {
      id: node.id,
      x,
      y,
      r,
      outerR,
      ringRadius: radius,
      theta,
      isOuterRing: true,
      isLoopback: false,
      isInterpolatedSilent: false,
      isClusteredFast: false,
      isCappedOutlier: false,
      pillWidth,
      pillHeight,
      ...lbl,
      labelPriority: getLabelPriority(node),
    };
  });
}

interface ForceRingNode extends SimulationNodeDatum {
  id: string;
  targetTheta: number;
  targetX: number;
  targetY: number;
  outerR: number;
  theta: number;
}

/**
 * Deterministic circular separation guaranteeing zero overlaps on a fixed ring radius.
 * Unwraps angles, enforces strictly monotonic minimum chord gaps around [0, 2π),
 * and handles wrap-around without crossing neighbors.
 */
function separateAnglesOnRing(
  items: Array<{ id: string; theta: number; outerR: number }>,
  ringR: number,
  minGap: number,
): void {
  if (items.length <= 1 || ringR <= 0) return;

  const ordered = items
    .map((item) => ({ item, angle: ((item.theta % TWO_PI) + TWO_PI) % TWO_PI }))
    .sort((a, b) => a.angle - b.angle);

  const n = ordered.length;
  const gaps: number[] = new Array(n);
  let totalNeeded = 0;
  for (let i = 0; i < n; i++) {
    const a = ordered[i];
    const b = ordered[(i + 1) % n];
    const minDist = a.item.outerR + b.item.outerR + minGap;
    const ratio = Math.min(0.999, minDist / (2 * ringR));
    gaps[i] = 2 * Math.asin(ratio);
    totalNeeded += gaps[i];
  }

  // If ring circumference is fully saturated, distribute proportionally around 2π
  if (totalNeeded >= TWO_PI) {
    const scale = TWO_PI / totalNeeded;
    let cursor = ordered[0].angle;
    for (let i = 0; i < n; i++) {
      ordered[i].angle = cursor;
      cursor += gaps[i] * scale;
    }
  } else {
    // Iterative symmetric relaxation preserving circular wrap-around order
    for (let iter = 0; iter < 80; iter++) {
      let moved = false;
      for (let i = 0; i < n; i++) {
        const nextIdx = (i + 1) % n;
        const a = ordered[i];
        const b = ordered[nextIdx];
        const needed = gaps[i];
        const diff = nextIdx === 0 ? b.angle + TWO_PI - a.angle : b.angle - a.angle;
        if (diff < needed) {
          const push = (needed - diff) * 0.5;
          a.angle -= push;
          b.angle += push;
          moved = true;
        }
      }
      if (!moved) break;
    }

    // Final deterministic forward sweep guaranteeing every pair satisfies its gap
    const base = ordered[0].angle;
    const rel: number[] = ordered.map((o, i) => {
      let d = o.angle - base;
      if (i > 0) {
        while (d < 0) d += TWO_PI;
      }
      return d;
    });
    for (let i = 1; i < n; i++) {
      const minPos = rel[i - 1] + gaps[i - 1];
      if (rel[i] < minPos) rel[i] = minPos;
    }
    const maxLast = TWO_PI - gaps[n - 1];
    if (rel[n - 1] > maxLast) {
      let cursor = maxLast;
      rel[n - 1] = cursor;
      for (let i = n - 2; i >= 0; i--) {
        cursor = Math.min(rel[i], cursor - gaps[i]);
        rel[i] = cursor;
      }
    }
    for (let i = 0; i < n; i++) {
      ordered[i].angle = base + rel[i];
    }
  }

  for (const entry of ordered) {
    entry.item.theta = normalizeAngle(entry.angle);
  }
}

/**
 * Compute p95 value from sorted numeric samples.
 */
function computePercentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  if (sorted.length === 1) return sorted[0];
  const idx = (sorted.length - 1) * p;
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  if (lo === hi) return sorted[lo];
  return sorted[lo] + (sorted[hi] - sorted[lo]) * (idx - lo);
}

/**
 * Fix #3: Final pairwise tangential separation pass along tight radial bands.
 * Never distorts a node's RTT radius (`targetR`); only nudges `theta`.
 */
function separateTangentiallyInBands(
  items: Array<{
    targetR: number;
    theta: number;
    outerR: number;
    pillWidth?: number;
    pillHeight?: number;
  }>,
  minGap: number,
  iterations = 18,
): void {
  const n = items.length;
  if (n <= 1) return;

  for (let iter = 0; iter < iterations; iter++) {
    let anyMoved = false;
    for (let i = 0; i < n; i++) {
      const a = items[i];
      for (let j = i + 1; j < n; j++) {
        const b = items[j];
        const hasPill = Boolean(a.pillWidth || b.pillWidth);
        if (hasPill) {
          const ax = Math.cos(a.theta) * a.targetR;
          const ay = Math.sin(a.theta) * a.targetR;
          const bx = Math.cos(b.theta) * b.targetR;
          const by = Math.sin(b.theta) * b.targetR;
          const ahw = (a.pillWidth ? a.pillWidth / 2 : a.outerR) + minGap * 0.5;
          const ahh = (a.pillHeight ? a.pillHeight / 2 : a.outerR) + minGap * 0.5;
          const bhw = (b.pillWidth ? b.pillWidth / 2 : b.outerR) + minGap * 0.5;
          const bhh = (b.pillHeight ? b.pillHeight / 2 : b.outerR) + minGap * 0.5;
          if (Math.abs(ax - bx) >= ahw + bhw || Math.abs(ay - by) >= ahh + bhh) {
            continue;
          }
          const dTheta = shortestAngleDiff(a.theta, b.theta);
          const sign = dTheta === 0 ? (i % 2 === 0 ? 1 : -1) : Math.sign(dTheta);
          const step = 0.08;
          a.theta = normalizeAngle(a.theta - sign * step);
          b.theta = normalizeAngle(b.theta + sign * step);
          anyMoved = true;
          continue;
        }
        const minDist = a.outerR + b.outerR + minGap;
        const dr = Math.abs(a.targetR - b.targetR);
        if (dr >= minDist) continue;

        const dTheta = shortestAngleDiff(a.theta, b.theta);
        const ax = Math.cos(a.theta) * a.targetR;
        const ay = Math.sin(a.theta) * a.targetR;
        const bx = Math.cos(b.theta) * b.targetR;
        const by = Math.sin(b.theta) * b.targetR;
        const dist = Math.hypot(bx - ax, by - ay);
        if (dist >= minDist) continue;

        // Required angular separation using law of cosines:
        // dist^2 = r1^2 + r2^2 - 2*r1*r2*cos(d)
        const r1 = Math.max(a.targetR, 1);
        const r2 = Math.max(b.targetR, 1);
        const cosReq = (r1 * r1 + r2 * r2 - minDist * minDist) / (2 * r1 * r2);
        const clampedCos = Math.max(-1, Math.min(1, cosReq));
        const reqTheta = Math.acos(clampedCos);
        const curAbs = Math.abs(dTheta);
        const delta = Math.max(0.015, (reqTheta - curAbs) * 0.55);
        const sign = dTheta === 0 ? (i % 2 === 0 ? 1 : -1) : Math.sign(dTheta);

        a.theta = normalizeAngle(a.theta - sign * delta);
        b.theta = normalizeAngle(b.theta + sign * delta);
        anyMoved = true;
      }
    }
    if (!anyMoved) break;
  }
}

function formatTickMs(ms: number): string {
  if (ms < 1) return `${Number(ms.toFixed(2))} ms`;
  if (ms < 10) return `${Number(ms.toFixed(1))} ms`;
  return `${Math.round(ms)} ms`;
}

function computeBounds(
  positions: Record<string, NodePosition>,
  rings: RingSpec[],
  expandedPills: ExpandedPillPosition[] = [],
): LayoutBounds {
  let maxR = 120;
  for (const ring of rings) {
    if (ring.radius > maxR) maxR = ring.radius;
  }
  let minX = -maxR;
  let maxX = maxR;
  let minY = -maxR;
  let maxY = maxR;

  for (const pos of Object.values(positions)) {
    const padX = (pos.pillWidth ? pos.pillWidth / 2 : pos.outerR) + 28;
    const padY = (pos.pillHeight ? pos.pillHeight / 2 : pos.outerR) + 28;
    if (pos.x - padX < minX) minX = pos.x - padX;
    if (pos.x + padX > maxX) maxX = pos.x + padX;
    if (pos.y - padY < minY) minY = pos.y - padY;
    if (pos.y + padY > maxY) maxY = pos.y + padY;
  }

  for (const ep of expandedPills) {
    const padX = ep.width / 2 + 20;
    const padY = ep.height / 2 + 20;
    if (ep.x - padX < minX) minX = ep.x - padX;
    if (ep.x + padX > maxX) maxX = ep.x + padX;
    if (ep.y - padY < minY) minY = ep.y - padY;
    if (ep.y + padY > maxY) maxY = ep.y + padY;
  }

  const margin = 48;
  minX -= margin;
  maxX += margin;
  minY -= margin;
  maxY += margin;

  return {
    minX,
    minY,
    maxX,
    maxY,
    width: maxX - minX,
    height: maxY - minY,
  };
}

function boxFromCenter(cx: number, cy: number, w: number, h: number, pad = 0): Box2D {
  return {
    minX: cx - w / 2 - pad,
    maxX: cx + w / 2 + pad,
    minY: cy - h / 2 - pad,
    maxY: cy + h / 2 + pad,
  };
}

function computeExpandedPillPositions(
  inputs: ExpandedPillInput[] | undefined,
  positions: Record<string, NodePosition>,
  rings: RingSpec[],
): ExpandedPillPosition[] {
  if (!inputs || inputs.length === 0) return [];

  const obstacles: Box2D[] = [];
  for (const pos of Object.values(positions)) {
    const w = pos.pillWidth ?? pos.outerR * 2;
    const h = pos.pillHeight ?? pos.outerR * 2;
    obstacles.push(boxFromCenter(pos.x, pos.y, w, h, 4));
  }
  for (const ring of rings) {
    const lx = Math.cos(ring.labelAngleRad) * ring.radius;
    const ly = Math.sin(ring.labelAngleRad) * ring.radius;
    const fullText = ring.subtitle ? `${ring.label} · ${ring.subtitle}` : ring.label;
    const pillW = Math.max(46, fullText.length * 6.4 + 14);
    obstacles.push(boxFromCenter(lx, ly, pillW, 18, 6));
  }

  const placed: ExpandedPillPosition[] = [];
  const angleOffsets = [0, 0.16, -0.16, 0.32, -0.32, 0.5, -0.5, 0.72, -0.72, 1.0, -1.0, Math.PI];

  const sorted = [...inputs].sort((a, b) => a.clusterId.localeCompare(b.clusterId));
  for (const input of sorted) {
    const members = input.memberIds
      .map((id) => positions[id])
      .filter((p): p is NodePosition => Boolean(p));
    if (members.length === 0) continue;

    let sumSin = 0;
    let sumCos = 0;
    let maxMemberR = 0;
    for (const m of members) {
      sumSin += Math.sin(m.theta);
      sumCos += Math.cos(m.theta);
      if (m.ringRadius > maxMemberR) maxMemberR = m.ringRadius;
    }

    const concentration = Math.hypot(sumSin, sumCos) / members.length;
    // When members wrap all the way around a ring, anchor the Collapse pill at 6 o'clock
    let baseTheta = concentration < 0.2 ? Math.PI / 2 : Math.atan2(sumSin, sumCos);
    if (Math.abs(shortestAngleDiff(baseTheta, TOP_ANGLE)) < 0.32) {
      baseTheta = normalizeAngle(TOP_ANGLE + 0.38);
    }

    const baseR = maxMemberR + 36;
    const radialSteps = [baseR, baseR + 26, baseR + 52];
    let chosenX = Math.cos(baseTheta) * baseR;
    let chosenY = Math.sin(baseTheta) * baseR;
    let chosenTheta = baseTheta;
    let chosenR = baseR;
    let found = false;

    for (const r of radialSteps) {
      for (const dTheta of angleOffsets) {
        const theta = normalizeAngle(baseTheta + dTheta);
        if (Math.abs(shortestAngleDiff(theta, TOP_ANGLE)) < 0.22) continue;
        const x = Math.cos(theta) * r;
        const y = Math.sin(theta) * r;
        const candidate = boxFromCenter(x, y, input.width, input.height, 4);
        if (!obstacles.some((ob) => boxesOverlap(ob, candidate))) {
          chosenX = x;
          chosenY = y;
          chosenTheta = theta;
          chosenR = r;
          found = true;
          break;
        }
      }
      if (found) break;
    }

    obstacles.push(boxFromCenter(chosenX, chosenY, input.width, input.height, 4));
    placed.push({
      clusterId: input.clusterId,
      label: input.label,
      text: input.text,
      x: chosenX,
      y: chosenY,
      width: input.width,
      height: input.height,
      theta: chosenTheta,
      ringRadius: chosenR,
    });
  }

  return placed;
}

/**
 * Computes pure-math coordinates, ring specs, and label anchor points for a Scan
 * in either Hop-Count mode or Latency mode (Log or Linear). Zero DOM access.
 */
export function computeLayout(scan: Scan, options: LayoutOptions): LayoutResult {
  const mode = options.mode;
  const latencyScale: LatencyScale = options.latencyScale ?? 'log';
  const useP95Cap = Boolean(options.useP95Cap);
  const nodeStyle: NodeStyle = options.nodeStyle ?? 'dots';
  const pillSizes = options.pillSizes;
  const expandedPillInputs = options.expandedPills;

  const positions: Record<string, NodePosition> = {};
  const rings: RingSpec[] = [];

  const allNodes = scan.nodeOrder
    .map((id) => scan.nodes[id])
    .filter((n): n is TopologyNode => Boolean(n));
  const originNode = scan.nodes[scan.originId];
  const nonOriginNodes = allNodes.filter((n) => !n.isOrigin);
  const totalNonOrigin = nonOriginNodes.length;
  const isDense = totalNonOrigin > 100;
  const leafRadius = nodeStyle === 'icons' ? (isDense ? 8.5 : 11.5) : isDense ? 4.5 : 7;

  // Origin pinned at (0, 0)
  if (originNode) {
    const { r, outerR } = getNodeVisualRadii(originNode, totalNonOrigin, false, nodeStyle);
    positions[originNode.id] = {
      id: originNode.id,
      x: 0,
      y: 0,
      r,
      outerR,
      ringRadius: 0,
      theta: 0,
      isOuterRing: false,
      isLoopback: false,
      isInterpolatedSilent: false,
      isClusteredFast: false,
      isCappedOutlier: false,
      labelX: 0,
      labelY: outerR + 13,
      labelAnchor: 'middle',
      labelPriority: getLabelPriority(originNode),
    };
  }

  const baseAngles = computeSpanningTreeAngles(scan);
  const loopbacks = nonOriginNodes.filter(isLoopbackNode);
  const regularNodes = nonOriginNodes.filter((n) => !isLoopbackNode(n));

  assignLoopbackPositions(loopbacks, totalNonOrigin, positions, nodeStyle);

  // Compute Hop-1 subtitle eligibility across whole scan
  const hasHop1LocalSubtitle = regularNodes.some(
    (n) => n.hopCount === 1 && (n.mac !== null || n.roles.transitRouter),
  );

  // Max stats
  let maxHopCount = 0;
  let maxRttMs = 0;
  for (const node of regularNodes) {
    if (node.hopCount !== null && node.hopCount > maxHopCount) {
      maxHopCount = node.hopCount;
    }
    if (!node.roles.silentHop && node.rttMs !== null && Number.isFinite(node.rttMs) && node.rttMs > maxRttMs) {
      maxRttMs = node.rttMs;
    }
  }

  if (mode === 'hop') {
    const byHop = new Map<number, TopologyNode[]>();
    const unplaced: TopologyNode[] = [];

    for (const node of regularNodes) {
      if (node.hopCount === null || !Number.isFinite(node.hopCount) || node.hopCount < 1) {
        unplaced.push(node);
      } else {
        const h = Math.round(node.hopCount);
        let list = byHop.get(h);
        if (!list) {
          list = [];
          byHop.set(h, list);
        }
        list.push(node);
      }
    }

    const hopLevels = [...byHop.keys()].sort((a, b) => a - b);
    const minStep = isDense ? 62 : 76;
    const minRingGap = isDense ? 3.5 : 6;
    const padPerNode = isDense ? 4.5 : totalNonOrigin > 40 ? 6 : 9;

    let prevRadius = 0;
    let firstRingRadius = 86;

    for (const h of hopLevels) {
      const group = byHop.get(h)!;
      const radii = group.map((node) =>
        getNodeVisualRadii(node, totalNonOrigin, false, nodeStyle, pillSizes),
      );
      const maxPillHalfW = radii.reduce(
        (acc, rr) => (rr.pillWidth ? Math.max(acc, rr.pillWidth / 2) : acc),
        0,
      );
      const sumArc = radii.reduce((acc, rr) => acc + 2 * (rr.outerR + padPerNode), 0);
      const demandRadius = sumArc / TWO_PI;
      const ring1Floor = maxPillHalfW > 0 ? Math.max(86, maxPillHalfW + 40) : 86;
      const baseFloor = prevRadius === 0 ? ring1Floor : prevRadius + minStep;
      const ringR = Math.max(baseFloor, demandRadius);
      if (prevRadius === 0) firstRingRadius = ringR;
      prevRadius = ringR;

      const demandRatio = demandRadius / Math.max(ringR, 1);

      rings.push({
        id: `hop-${h}`,
        radius: ringR,
        label: `Hop ${h}`,
        subtitle: h === 1 && hasHop1LocalSubtitle ? 'Local / Gateway' : undefined,
        dashed: false,
        kind: 'hop',
        labelAngleRad: TOP_ANGLE,
      });

      // Fix #4: Drop the 0.08 anchor spring when ring approaches 2π capacity
      const anchorStrength = demandRatio > 0.72 ? 0 : 0.08;

      const simNodes: ForceRingNode[] = group.map((node, idx) => {
        let theta = baseAngles.get(node.id) ?? normalizeAngle(TOP_ANGLE + (TWO_PI * idx) / group.length);
        // Keep a lone collapsed pill out from under the 12 o'clock ring label
        if (
          group.length === 1 &&
          radii[idx].pillWidth &&
          Math.abs(shortestAngleDiff(theta, TOP_ANGLE)) < 0.35
        ) {
          theta = Math.PI / 2;
        }
        const targetX = Math.cos(theta) * ringR;
        const targetY = Math.sin(theta) * ringR;
        return {
          id: node.id,
          x: targetX,
          y: targetY,
          targetTheta: theta,
          targetX,
          targetY,
          outerR: radii[idx].outerR,
          theta,
        };
      });

      if (simNodes.length > 1) {
        const sim = forceSimulation(simNodes)
          .alphaDecay(0.06)
          .velocityDecay(0.45)
          .force(
            'collide',
            forceCollide<ForceRingNode>((d) => d.outerR + minRingGap).iterations(3),
          );
        if (anchorStrength > 0) {
          sim
            .force('x', forceX<ForceRingNode>((d) => d.targetX).strength(anchorStrength))
            .force('y', forceY<ForceRingNode>((d) => d.targetY).strength(anchorStrength));
        }
        sim.stop();
        const ticks = isDense ? 45 : 65;
        for (let t = 0; t < ticks; t++) sim.tick();

        for (const sn of simNodes) {
          sn.theta = normalizeAngle(Math.atan2(sn.y ?? sn.targetY, sn.x ?? sn.targetX));
        }
        separateAnglesOnRing(simNodes, ringR, minRingGap);
      }

      simNodes.forEach((sn, idx) => {
        const node = group[idx];
        const { r, outerR, pillWidth, pillHeight } = radii[idx];
        const x = Math.cos(sn.theta) * ringR;
        const y = Math.sin(sn.theta) * ringR;
        const lbl = computeLabelOffset(x, y, sn.theta, outerR, false, false);
        positions[node.id] = {
          id: node.id,
          x,
          y,
          r,
          outerR,
          ringRadius: ringR,
          theta: sn.theta,
          isOuterRing: false,
          isLoopback: false,
          isInterpolatedSilent: false,
          isClusteredFast: false,
          isCappedOutlier: false,
          pillWidth,
          pillHeight,
          ...lbl,
          labelPriority: getLabelPriority(node),
        };
      });
    }

    let outerRadius = prevRadius;
    if (unplaced.length > 0) {
      const sumArc = unplaced.reduce(
        (acc, node) =>
          acc +
          2 *
            (getNodeVisualRadii(node, totalNonOrigin, false, nodeStyle, pillSizes).outerR +
              padPerNode),
        0,
      );
      const demandR = sumArc / TWO_PI;
      // Safe fallback radius (>= 155px) when maxHopCount === 0
      outerRadius =
        maxHopCount === 0
          ? Math.max(HOP_UNPLACED_FALLBACK_R, demandR)
          : Math.max(prevRadius + minStep, demandR);

      rings.push({
        id: 'unplaced',
        radius: outerRadius,
        label: 'Unplaced / Unknown Distance',
        dashed: true,
        kind: 'unplaced',
        labelAngleRad: TOP_ANGLE,
      });
      placeOuterRingNodes(unplaced, outerRadius, totalNonOrigin, positions, nodeStyle, pillSizes);
    } else if (outerRadius === 0) {
      outerRadius = HOP_UNPLACED_FALLBACK_R;
    }

    const originClearance = Math.max(MIN_ORIGIN_CLEARANCE, Math.min(firstRingRadius * 0.55, 64));
    refinePerpendicularLabels(scan, positions, rings, originClearance);
    const expandedPills = computeExpandedPillPositions(expandedPillInputs, positions, rings);

    return {
      mode,
      latencyScale,
      p95CapActive: false,
      p95Value: null,
      linearDomainMax: Math.max(maxRttMs, 10),
      rMin: LOOPBACK_ORBIT_R,
      originClearance,
      outerRadius,
      rings,
      positions,
      bounds: computeBounds(positions, rings, expandedPills),
      linearClusterCount: 0,
      hasHop1LocalSubtitle,
      leafRadius,
      maxHopCount,
      maxRttMs,
      outerRingCount: unplaced.length,
      expandedPills,
    };
  }

  // ── Latency Mode (scaleLog primary default, scaleLinear toggleable) ──
  const responsiveNodes = regularNodes.filter(
    (n) => !n.roles.silentHop && n.rttMs !== null && Number.isFinite(n.rttMs),
  );
  const silentNodes = regularNodes.filter((n) => n.roles.silentHop);
  // Strictly non-silent nodes with rttMs === null go on the outer No RTT ring
  const noRttNodes = regularNodes.filter(
    (n) => !n.roles.silentHop && (n.rttMs === null || !Number.isFinite(n.rttMs)),
  );

  const sortedRtts = responsiveNodes
    .map((n) => n.rttMs!)
    .sort((a, b) => a - b);
  const p95Value = sortedRtts.length > 0 ? computePercentile(sortedRtts, 0.95) : null;
  const p95CapActive =
    latencyScale === 'linear' &&
    useP95Cap &&
    p95Value !== null &&
    sortedRtts.length >= 4 &&
    p95Value < maxRttMs;

  const domainCeiling = Math.max(maxRttMs, 10);
  const linearDomainMax = p95CapActive && p95Value !== null ? Math.max(p95Value, 1) : domainCeiling;

  const outerDataRadius = Math.max(
    LATENCY_R_MIN + 180,
    Math.min(480, 220 + Math.sqrt(Math.max(responsiveNodes.length + silentNodes.length, 1)) * 18),
  );

  const logScale = scaleLog()
    .domain([0.1, domainCeiling])
    .range([LATENCY_R_MIN, outerDataRadius])
    .clamp(true);

  const linearScaleFn = scaleLinear()
    .domain([0, linearDomainMax])
    .range([LATENCY_R_MIN, outerDataRadius])
    .clamp(true);

  const mapRttToRadius = (rttMs: number): number => {
    const safeRtt = Number.isFinite(rttMs) ? Math.max(0, rttMs) : 0;
    if (latencyScale === 'log') {
      return logScale(Math.max(safeRtt, 0.1));
    }
    return linearScaleFn(safeRtt);
  };

  // Fix #6: Linear inner-band clustering count (< 5 ms)
  const fastClusterNodes = responsiveNodes.filter((n) => (n.rttMs ?? Infinity) < 5);
  const linearClusterCount = latencyScale === 'linear' ? fastClusterNodes.length : 0;
  const shrinkFastLeaves = latencyScale === 'linear' && linearClusterCount >= 3;
  const fastClusterIdSet = new Set(shrinkFastLeaves ? fastClusterNodes.map((n) => n.id) : []);

  // Build latency reference rings
  if (latencyScale === 'log') {
    const candidateTicks = [0.5, 1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500];
    const ticks = candidateTicks.filter((t) => t >= 0.1 && t <= domainCeiling * 1.01);
    const chosen: number[] = [];
    for (const t of ticks) {
      const rr = logScale(t);
      if (chosen.length === 0 || rr - logScale(chosen[chosen.length - 1]) >= 34) {
        chosen.push(t);
      }
    }
    if (chosen.length === 0) chosen.push(1, 5, 10);
    for (const t of chosen) {
      rings.push({
        id: `lat-${t}`,
        radius: logScale(t),
        label: formatTickMs(t),
        dashed: false,
        kind: 'latency',
        labelAngleRad: TOP_ANGLE,
      });
    }
  } else {
    const tickValues = linearScaleFn.ticks(5).filter((t) => t > 0 && t <= linearDomainMax);
    let lastR = 0;
    for (const t of tickValues) {
      const rr = linearScaleFn(t);
      if (rr - lastR >= 30) {
        rings.push({
          id: `lat-${t}`,
          radius: rr,
          label: formatTickMs(t),
          dashed: false,
          kind: 'latency',
          labelAngleRad: TOP_ANGLE,
        });
        lastR = rr;
      }
    }
  }

  // Track cap ring if p95 cap is active
  let hasCappedOutliers = false;
  const cappedOutlierR = outerDataRadius + 24;

  // Prepare responsive node targets
  interface LatencyWorkItem {
    node: TopologyNode;
    targetR: number;
    theta: number;
    outerR: number;
    r: number;
    pillWidth?: number;
    pillHeight?: number;
    isInterpolatedSilent: boolean;
    isClusteredFast: boolean;
    isCappedOutlier: boolean;
  }

  const workById = new Map<string, LatencyWorkItem>();
  const workItems: LatencyWorkItem[] = [];

  for (const node of responsiveNodes) {
    const rtt = node.rttMs!;
    const isCappedOutlier = p95CapActive && rtt > linearDomainMax;
    if (isCappedOutlier) hasCappedOutliers = true;
    const isClusteredFast = fastClusterIdSet.has(node.id);
    const { r, outerR, pillWidth, pillHeight } = getNodeVisualRadii(
      node,
      totalNonOrigin,
      isClusteredFast,
      nodeStyle,
      pillSizes,
    );
    const targetR = isCappedOutlier ? cappedOutlierR : mapRttToRadius(rtt);
    const theta = baseAngles.get(node.id) ?? TOP_ANGLE + Math.PI / 4;
    const item: LatencyWorkItem = {
      node,
      targetR,
      theta,
      outerR,
      r,
      pillWidth,
      pillHeight,
      isInterpolatedSilent: false,
      isClusteredFast,
      isCappedOutlier,
    };
    workById.set(node.id, item);
    workItems.push(item);
  }

  if (p95CapActive && hasCappedOutliers) {
    rings.push({
      id: 'p95-cap',
      radius: outerDataRadius,
      label: `> ${formatTickMs(linearDomainMax)} (p95 cap)`,
      dashed: true,
      kind: 'cap',
      labelAngleRad: TOP_ANGLE,
    });
  }

  // Interpolate Silent Hops strictly between adjacent responsive hops along their trace
  // (NEVER pushed to the outer No RTT ring!)
  const placedSilentIds = new Set<string>();
  for (const trace of scan.traces) {
    const hops = trace.hops;
    let i = 0;
    while (i < hops.length) {
      if (!hops[i].isSilent) {
        i++;
        continue;
      }
      const runStart = i;
      while (i < hops.length && hops[i].isSilent) i++;
      const runEnd = i - 1;
      const runLen = runEnd - runStart + 1;

      const prevHop = runStart > 0 ? hops[runStart - 1] : null;
      const nextHop = i < hops.length ? hops[i] : null;

      const prevItem = prevHop ? workById.get(prevHop.nodeId) : undefined;
      const nextItem = nextHop ? workById.get(nextHop.nodeId) : undefined;

      const prevR = prevItem
        ? prevItem.targetR
        : prevHop?.rttMs != null
          ? mapRttToRadius(prevHop.rttMs)
          : LATENCY_R_MIN;
      const nextR = nextItem
        ? nextItem.targetR
        : nextHop?.rttMs != null
          ? mapRttToRadius(nextHop.rttMs)
          : Math.min(outerDataRadius, prevR + 40);

      const prevTheta = prevItem?.theta ?? (prevHop ? baseAngles.get(prevHop.nodeId) : undefined);
      const nextTheta = nextItem?.theta ?? (nextHop ? baseAngles.get(nextHop.nodeId) : undefined);

      for (let k = 0; k < runLen; k++) {
        const hop = hops[runStart + k];
        const node = scan.nodes[hop.nodeId];
        if (!node || !node.roles.silentHop || placedSilentIds.has(node.id)) continue;
        const frac = (k + 1) / (runLen + 1);
        const interpR = Math.max(LATENCY_R_MIN, prevR + (nextR - prevR) * frac);

        let interpTheta = baseAngles.get(node.id) ?? TOP_ANGLE + Math.PI / 4;
        if (prevTheta !== undefined && nextTheta !== undefined) {
          interpTheta = normalizeAngle(prevTheta + shortestAngleDiff(prevTheta, nextTheta) * frac);
        } else if (nextTheta !== undefined) {
          interpTheta = nextTheta;
        } else if (prevTheta !== undefined) {
          interpTheta = prevTheta;
        }

        const { r, outerR } = getNodeVisualRadii(node, totalNonOrigin, false, nodeStyle);
        const item: LatencyWorkItem = {
          node,
          targetR: interpR,
          theta: interpTheta,
          outerR,
          r,
          isInterpolatedSilent: true,
          isClusteredFast: false,
          isCappedOutlier: false,
        };
        workById.set(node.id, item);
        workItems.push(item);
        placedSilentIds.add(node.id);
      }
    }
  }

  // Fallback for any Silent Hop not referenced in traces — still interpolated inside data rings!
  const denomHops = Math.max(maxHopCount, 1);
  for (const node of silentNodes) {
    if (placedSilentIds.has(node.id)) continue;
    const h = node.hopCount !== null && Number.isFinite(node.hopCount) ? Math.max(1, node.hopCount) : 1;
    const frac = Math.min(1, h / (denomHops + 1));
    const interpR = LATENCY_R_MIN + (outerDataRadius - LATENCY_R_MIN) * frac;
    const { r, outerR } = getNodeVisualRadii(node, totalNonOrigin, false, nodeStyle);
    const theta = baseAngles.get(node.id) ?? TOP_ANGLE + Math.PI / 3;
    const item: LatencyWorkItem = {
      node,
      targetR: interpR,
      theta,
      outerR,
      r,
      isInterpolatedSilent: true,
      isClusteredFast: false,
      isCappedOutlier: false,
    };
    workById.set(node.id, item);
    workItems.push(item);
    placedSilentIds.add(node.id);
  }

  // Bounded synchronous d3-force nudge anchored to spanning-tree theta
  const minGap = isDense ? 3 : 4;
  interface LatSimNode extends SimulationNodeDatum {
    idx: number;
    targetR: number;
    targetX: number;
    targetY: number;
    outerR: number;
  }

  if (workItems.length > 1) {
    const simNodes: LatSimNode[] = workItems.map((it, idx) => {
      const tx = Math.cos(it.theta) * it.targetR;
      const ty = Math.sin(it.theta) * it.targetR;
      return {
        idx,
        x: tx,
        y: ty,
        targetR: it.targetR,
        targetX: tx,
        targetY: ty,
        outerR: it.outerR,
      };
    });

    const sim = forceSimulation(simNodes)
      .alphaDecay(0.06)
      .velocityDecay(0.45)
      .force('collide', forceCollide<LatSimNode>((d) => d.outerR + minGap).iterations(3))
      .force('x', forceX<LatSimNode>((d) => d.targetX).strength(0.12))
      .force('y', forceY<LatSimNode>((d) => d.targetY).strength(0.12))
      .stop();

    const ticks = isDense ? 45 : 70;
    for (let t = 0; t < ticks; t++) sim.tick();

    // Update theta ONLY, keeping exact targetR so RTT distance is never distorted
    for (const sn of simNodes) {
      workItems[sn.idx].theta = normalizeAngle(
        Math.atan2(sn.y ?? sn.targetY, sn.x ?? sn.targetX),
      );
    }

    // Fix #3: Final pairwise tangential separation pass along tight radial bands
    separateTangentiallyInBands(workItems, minGap, 24);
  }

  for (const it of workItems) {
    const x = Math.cos(it.theta) * it.targetR;
    const y = Math.sin(it.theta) * it.targetR;
    const lbl = computeLabelOffset(x, y, it.theta, it.outerR, false, false);
    positions[it.node.id] = {
      id: it.node.id,
      x,
      y,
      r: it.r,
      outerR: it.outerR,
      ringRadius: it.targetR,
      theta: it.theta,
      isOuterRing: false,
      isLoopback: false,
      isInterpolatedSilent: it.isInterpolatedSilent,
      isClusteredFast: it.isClusteredFast,
      isCappedOutlier: it.isCappedOutlier,
      pillWidth: it.pillWidth,
      pillHeight: it.pillHeight,
      ...lbl,
      labelPriority: getLabelPriority(it.node),
    };
  }

  // Outer No RTT ring strictly for non-silent nodes with rttMs === null
  let outerRadius = hasCappedOutliers ? cappedOutlierR : outerDataRadius;
  if (noRttNodes.length > 0) {
    const sumArc = noRttNodes.reduce(
      (acc, node) =>
        acc +
        2 *
          (getNodeVisualRadii(node, totalNonOrigin, false, nodeStyle, pillSizes).outerR + 8),
      0,
    );
    const demandR = sumArc / TWO_PI;
    outerRadius = Math.max(outerRadius + 52, demandR);
    rings.push({
      id: 'no-rtt',
      radius: outerRadius,
      label: 'No RTT',
      dashed: true,
      kind: 'no-rtt',
      labelAngleRad: TOP_ANGLE,
    });
    placeOuterRingNodes(noRttNodes, outerRadius, totalNonOrigin, positions, nodeStyle, pillSizes);
  }

  refinePerpendicularLabels(scan, positions, rings, LATENCY_R_MIN);
  const expandedPills = computeExpandedPillPositions(expandedPillInputs, positions, rings);

  return {
    mode,
    latencyScale,
    p95CapActive,
    p95Value,
    linearDomainMax,
    rMin: LATENCY_R_MIN,
    originClearance: LATENCY_R_MIN,
    outerRadius,
    rings,
    positions,
    bounds: computeBounds(positions, rings, expandedPills),
    linearClusterCount,
    hasHop1LocalSubtitle,
    leafRadius: shrinkFastLeaves ? 4 : leafRadius,
    maxHopCount,
    maxRttMs,
    outerRingCount: noRttNodes.length,
    expandedPills,
  };
}

function quadPoint(
  p0x: number,
  p0y: number,
  cx: number,
  cy: number,
  p1x: number,
  p1y: number,
  t: number,
): { x: number; y: number } {
  const mt = 1 - t;
  return {
    x: mt * mt * p0x + 2 * mt * t * cx + t * t * p1x,
    y: mt * mt * p0y + 2 * mt * t * cy + t * t * p1y,
  };
}

function minQuadDistToOrigin(
  p0x: number,
  p0y: number,
  cx: number,
  cy: number,
  p1x: number,
  p1y: number,
): number {
  let minD = Infinity;
  for (let i = 1; i <= 15; i++) {
    const pt = quadPoint(p0x, p0y, cx, cy, p1x, p1y, i / 16);
    const d = Math.hypot(pt.x, pt.y);
    if (d < minD) minD = d;
  }
  return minD;
}

function trimPointToNode(
  cx: number,
  cy: number,
  dirX: number,
  dirY: number,
  pos: NodePosition,
  extraPad = 0,
): { x: number; y: number } {
  const len = Math.hypot(dirX, dirY) || 1;
  const ux = dirX / len;
  const uy = dirY / len;
  if (pos.pillWidth && pos.pillHeight) {
    const hw = pos.pillWidth / 2 + extraPad;
    const hh = pos.pillHeight / 2 + extraPad;
    const tx = Math.abs(ux) > 1e-6 ? hw / Math.abs(ux) : Infinity;
    const ty = Math.abs(uy) > 1e-6 ? hh / Math.abs(uy) : Infinity;
    const dist = Math.min(tx, ty);
    return { x: cx + ux * dist, y: cy + uy * dist };
  }
  const dist = pos.outerR + extraPad;
  return { x: cx + ux * dist, y: cy + uy * dist };
}

/**
 * Computes radial quadratic Bézier edge paths trimmed to each node's full visual
 * outer radius (including merged halo or rounded pill border), with Origin-avoidance
 * bowing in both modes and offset warning arcs for intra-trace loop edges.
 */
export function computeEdgePaths(
  scan: Scan,
  layout: LayoutResult,
  options: EdgePathOptions = {},
): EdgePath[] {
  const baseEdges: Array<{ edge: HopEdge; isSyntheticGap: boolean }> = [];
  const sourceEdges =
    options.edges ??
    scan.edgeOrder.map((id) => scan.edges[id]).filter((e): e is HopEdge => Boolean(e));

  for (const edge of sourceEdges) {
    baseEdges.push({ edge, isSyntheticGap: false });
  }
  if (options.syntheticGapEdges) {
    for (const edge of options.syntheticGapEdges) {
      baseEdges.push({ edge, isSyntheticGap: true });
    }
  }

  const results: EdgePath[] = [];
  const originClearance = Math.max(layout.originClearance, MIN_ORIGIN_CLEARANCE);

  for (const { edge, isSyntheticGap } of baseEdges) {
    const src = layout.positions[edge.sourceId];
    const tgt = layout.positions[edge.targetId];
    if (!src || !tgt) continue;
    if (edge.sourceId === edge.targetId) continue;

    const dx = tgt.x - src.x;
    const dy = tgt.y - src.y;
    const dist = Math.hypot(dx, dy);
    if (dist < 1e-3) continue;

    const ux = dx / dist;
    const uy = dy / dist;
    // Unit normal perpendicular to chord
    const nx = -uy;
    const ny = ux;

    const isLoopBowed = edge.kind === 'loop' || edge.hasLoop;
    const isFromOrToOrigin =
      edge.sourceId === scan.originId || edge.targetId === scan.originId;

    // Default slight radial curvature
    const midX0 = (src.x + tgt.x) / 2;
    const midY0 = (src.y + tgt.y) / 2;
    const defaultBow = isLoopBowed ? Math.max(26, dist * 0.28) : isFromOrToOrigin ? dist * 0.04 : dist * 0.08;

    // Pick normal sign that bows away from origin when chord is off-origin
    const dotOriginNormal = midX0 * nx + midY0 * ny;
    let bowSign = dotOriginNormal >= 0 ? 1 : -1;
    if (isLoopBowed && dotOriginNormal === 0) bowSign = 1;

    let ctrlX = midX0 + nx * bowSign * defaultBow;
    let ctrlY = midY0 + ny * bowSign * defaultBow;

    let isOriginAvoided = false;
    if (!isFromOrToOrigin) {
      const minD = minQuadDistToOrigin(src.x, src.y, ctrlX, ctrlY, tgt.x, tgt.y);
      if (minD < originClearance) {
        isOriginAvoided = true;
        // Bow radially outward from (0, 0) until midpoint clears originClearance
        let dirX = midX0;
        let dirY = midY0;
        const midLen = Math.hypot(dirX, dirY);
        if (midLen < 1) {
          dirX = nx * bowSign;
          dirY = ny * bowSign;
        } else {
          dirX /= midLen;
          dirY /= midLen;
        }
        // Check perpendicular push first so curves stay smooth and symmetric
        let push = Math.max(defaultBow, originClearance * 1.35);
        for (let step = 0; step < 8; step++) {
          const cx = midX0 + nx * bowSign * push;
          const cy = midY0 + ny * bowSign * push;
          if (minQuadDistToOrigin(src.x, src.y, cx, cy, tgt.x, tgt.y) >= originClearance) {
            ctrlX = cx;
            ctrlY = cy;
            break;
          }
          const cx2 = dirX * (originClearance * 1.8 + step * 22);
          const cy2 = dirY * (originClearance * 1.8 + step * 22);
          if (minQuadDistToOrigin(src.x, src.y, cx2, cy2, tgt.x, tgt.y) >= originClearance) {
            ctrlX = cx2;
            ctrlY = cy2;
            break;
          }
          push += originClearance * 0.45;
        }
      }
    }

    // Trim endpoints to each node's FULL visual outer radius (or rounded pill border)
    const startDirX = ctrlX - src.x;
    const startDirY = ctrlY - src.y;
    const startPt = trimPointToNode(src.x, src.y, startDirX, startDirY, src, 0);
    const startX = startPt.x;
    const startY = startPt.y;

    const endDirX = tgt.x - ctrlX;
    const endDirY = tgt.y - ctrlY;
    const tipPt = trimPointToNode(tgt.x, tgt.y, -endDirX, -endDirY, tgt, 2);
    const arrowTipX = tipPt.x;
    const arrowTipY = tipPt.y;

    const arrowAngleDeg = (Math.atan2(endDirY, endDirX) * 180) / Math.PI;
    const midPt = quadPoint(startX, startY, ctrlX, ctrlY, arrowTipX, arrowTipY, 0.5);

    const d = `M ${startX.toFixed(2)} ${startY.toFixed(2)} Q ${ctrlX.toFixed(2)} ${ctrlY.toFixed(2)} ${arrowTipX.toFixed(2)} ${arrowTipY.toFixed(2)}`;

    results.push({
      id: edge.id,
      sourceId: edge.sourceId,
      targetId: edge.targetId,
      d,
      ctrlX,
      ctrlY,
      startX,
      startY,
      arrowTipX,
      arrowTipY,
      arrowAngleDeg,
      midX: midPt.x,
      midY: midPt.y,
      isOriginAvoided,
      isLoopBowed,
      isSyntheticGap,
    });
  }

  return results;
}

interface Box2D {
  minX: number;
  maxX: number;
  minY: number;
  maxY: number;
}

function boxesOverlap(a: Box2D, b: Box2D): boolean {
  return !(a.maxX < b.minX || a.minX > b.maxX || a.maxY < b.minY || a.minY > b.maxY);
}

/**
 * Priority-ordered AABB label culling:
 * - Unconditional non-silent labels when total non-silent nodes <= 40 (at zoomK >= 0.7)
 * - Priority: Hovered/Selected/Search > Origin > Transit Routers > Target Hosts
 * - Fix #5: Increases AABB padding at zoomK < 1.15 so dense Hop-1 arcs don't crowd at 1× zoom
 */
export function computeVisibleLabels(
  scan: Scan,
  layout: LayoutResult,
  options: LabelCullOptions,
): Set<string> {
  const { zoomK, visibleNodeIds, hoveredId, selectedId, searchMatchIds } = options;
  const visibleLabels = new Set<string>();

  const nonSilentVisible = scan.nodeOrder.filter((id) => {
    const n = scan.nodes[id];
    const pos = layout.positions[id];
    return n && pos && !n.roles.silentHop && !(pos.pillWidth && pos.pillHeight) && visibleNodeIds.has(id);
  });

  // Always show interactive focus labels (hovered, selected, search matches) unless rendered inside a pill
  if (
    hoveredId &&
    visibleNodeIds.has(hoveredId) &&
    layout.positions[hoveredId] &&
    !(layout.positions[hoveredId].pillWidth && layout.positions[hoveredId].pillHeight)
  ) {
    visibleLabels.add(hoveredId);
  }
  if (
    selectedId &&
    visibleNodeIds.has(selectedId) &&
    layout.positions[selectedId] &&
    !(layout.positions[selectedId].pillWidth && layout.positions[selectedId].pillHeight)
  ) {
    visibleLabels.add(selectedId);
  }

  // Unconditional non-silent labels for small scans (<= 40 non-silent nodes)
  if (nonSilentVisible.length <= 40 && zoomK >= 0.6) {
    for (const id of nonSilentVisible) {
      if (layout.positions[id]) visibleLabels.add(id);
    }
    return visibleLabels;
  }

  // Fix #5: Larger padding at 1× zoom (zoomK < 1.15), progressively revealing labels as user zooms in
  const padX = zoomK < 1.15 ? 14 : zoomK < 2.0 ? 6 : 2;
  const padY = zoomK < 1.15 ? 7 : zoomK < 2.0 ? 3.5 : 1.5;
  const invScale = 1 / Math.max(zoomK, 0.35);

  const candidates = scan.nodeOrder
    .map((id) => {
      const node = scan.nodes[id];
      const pos = layout.positions[id];
      if (!node || !pos || !visibleNodeIds.has(id)) return null;
      if (pos.pillWidth && pos.pillHeight) return null;
      const isInteractive =
        id === hoveredId || id === selectedId || Boolean(searchMatchIds?.has(id));
      if (node.roles.silentHop && !isInteractive) return null;

      let priority = pos.labelPriority;
      if (id === hoveredId) priority = 1000;
      else if (id === selectedId) priority = 900;
      else if (searchMatchIds?.has(id)) priority = 800;

      const labelText = node.displayLabel || node.ip || node.id;
      const textWidth = Math.min(labelText.length, 24) * 6.4 * invScale;
      const textHeight = 13 * invScale;

      let minX: number;
      if (pos.labelAnchor === 'middle') {
        minX = pos.labelX - textWidth / 2;
      } else if (pos.labelAnchor === 'end') {
        minX = pos.labelX - textWidth;
      } else {
        minX = pos.labelX;
      }

      const box: Box2D = {
        minX: minX - padX * invScale,
        maxX: minX + textWidth + padX * invScale,
        minY: pos.labelY - textHeight * 0.8 - padY * invScale,
        maxY: pos.labelY + textHeight * 0.35 + padY * invScale,
      };

      return { id, priority, box, isMustShow: id === hoveredId || id === selectedId };
    })
    .filter((c): c is NonNullable<typeof c> => c !== null)
    .sort((a, b) => {
      if (b.priority !== a.priority) return b.priority - a.priority;
      return a.id.localeCompare(b.id);
    });

  const placed: Box2D[] = [];
  for (const c of candidates) {
    if (c.isMustShow) {
      visibleLabels.add(c.id);
      placed.push(c.box);
      continue;
    }
    const collides = placed.some((p) => boxesOverlap(p, c.box));
    if (!collides) {
      visibleLabels.add(c.id);
      placed.push(c.box);
    }
  }

  return visibleLabels;
}

export function getFitTransform(
  bounds: LayoutBounds,
  viewportWidth: number,
  viewportHeight: number,
  padding = 32,
): { x: number; y: number; k: number } {
  const vw = Math.max(viewportWidth - padding * 2, 100);
  const vh = Math.max(viewportHeight - padding * 2, 100);
  const bw = Math.max(bounds.width, 1);
  const bh = Math.max(bounds.height, 1);
  const k = Math.max(0.15, Math.min(2.5, Math.min(vw / bw, vh / bh)));
  const cx = (bounds.minX + bounds.maxX) / 2;
  const cy = (bounds.minY + bounds.maxY) / 2;
  return {
    x: viewportWidth / 2 - cx * k,
    y: viewportHeight / 2 - cy * k,
    k,
  };
}
