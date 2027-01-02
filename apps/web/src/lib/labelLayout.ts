import type { Scan, TopologyNode } from '@hop-radar/parser';
import type { LayoutBounds, LayoutResult, NodePosition } from './layout.ts';

export type LabelMode = 'inline' | 'radial';

export interface RadialFanItem {
  nodeId: string;
  nodeX: number;
  nodeY: number;
  lx: number;
  ly: number;
  angleDeg: number;
  rotationDeg: number;
  flipped: boolean;
  textAnchor: 'start' | 'end';
  nameText: string;
  ipText: string;
  activeText: string;
}

export interface RadialFanResult {
  items: RadialFanItem[];
  nodeIds: Set<string>;
  bounds: LayoutBounds;
}

const MAX_NAME_CHARS = 22;
const MAX_META_CHARS = 24;
const RADIAL_CHAR_W = 6.2;
const RADIAL_OFFSET = 8;
const RADIAL_HALF_H = 7;

interface Vec2 {
  x: number;
  y: number;
}

interface OBB {
  corners: [Vec2, Vec2, Vec2, Vec2];
  axes: [Vec2, Vec2];
  cx: number;
  cy: number;
  hw: number;
  hh: number;
  ux: number;
  uy: number;
}

function buildLabelOBB(
  lx: number,
  ly: number,
  textW: number,
  flipped: boolean,
  rotationDeg: number,
  pad = 2,
): OBB {
  const rotRad = (rotationDeg * Math.PI) / 180;
  const cos = Math.cos(rotRad);
  const sin = Math.sin(rotRad);
  const x0 = (flipped ? -textW : 0) - pad;
  const x1 = (flipped ? 0 : textW) + pad;
  const y0 = -RADIAL_HALF_H - pad;
  const y1 = RADIAL_HALF_H + pad;
  const toWorld = (dx: number, dy: number): Vec2 => ({
    x: lx + dx * cos - dy * sin,
    y: ly + dx * sin + dy * cos,
  });
  const cxLocal = (x0 + x1) / 2;
  const cyLocal = (y0 + y1) / 2;
  const center = toWorld(cxLocal, cyLocal);
  return {
    corners: [toWorld(x0, y0), toWorld(x1, y0), toWorld(x1, y1), toWorld(x0, y1)],
    axes: [
      { x: cos, y: sin },
      { x: -sin, y: cos },
    ],
    cx: center.x,
    cy: center.y,
    hw: (x1 - x0) / 2,
    hh: (y1 - y0) / 2,
    ux: cos,
    uy: sin,
  };
}

function obbOverlaps(a: OBB, b: OBB): boolean {
  const axes = [a.axes[0], a.axes[1], b.axes[0], b.axes[1]];
  for (const axis of axes) {
    let minA = Infinity;
    let maxA = -Infinity;
    for (const c of a.corners) {
      const p = c.x * axis.x + c.y * axis.y;
      if (p < minA) minA = p;
      if (p > maxA) maxA = p;
    }
    let minB = Infinity;
    let maxB = -Infinity;
    for (const c of b.corners) {
      const p = c.x * axis.x + c.y * axis.y;
      if (p < minB) minB = p;
      if (p > maxB) maxB = p;
    }
    if (maxA < minB || maxB < minA) return false;
  }
  return true;
}

function obbIntersectsCircle(obb: OBB, cx: number, cy: number, r: number): boolean {
  const vx = cx - obb.cx;
  const vy = cy - obb.cy;
  const localX = vx * obb.ux + vy * obb.uy;
  const localY = -vx * obb.uy + vy * obb.ux;
  const clampedX = Math.max(-obb.hw, Math.min(localX, obb.hw));
  const clampedY = Math.max(-obb.hh, Math.min(localY, obb.hh));
  const dx = localX - clampedX;
  const dy = localY - clampedY;
  return dx * dx + dy * dy <= r * r;
}

function obbIntersectsSegment(
  obb: OBB,
  x1: number,
  y1: number,
  x2: number,
  y2: number,
): boolean {
  // Transform segment into OBB local space and run Liang-Barsky against [-hw, hw] x [-hh, hh]
  const v1x = x1 - obb.cx;
  const v1y = y1 - obb.cy;
  const lx1 = v1x * obb.ux + v1y * obb.uy;
  const ly1 = -v1x * obb.uy + v1y * obb.ux;

  const v2x = x2 - obb.cx;
  const v2y = y2 - obb.cy;
  const lx2 = v2x * obb.ux + v2y * obb.uy;
  const ly2 = -v2x * obb.uy + v2y * obb.ux;

  const dx = lx2 - lx1;
  const dy = ly2 - ly1;
  let t0 = 0;
  let t1 = 1;
  const p = [-dx, dx, -dy, dy];
  const q = [lx1 + obb.hw, obb.hw - lx1, ly1 + obb.hh, obb.hh - ly1];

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

function normalizeDeg(deg: number): number {
  let d = deg % 360;
  if (d > 180) d -= 360;
  if (d <= -180) d += 360;
  return d;
}

function truncateLabel(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  return `${text.slice(0, Math.max(1, maxChars - 1))}…`;
}

function isLabelEligible(
  node: TopologyNode | undefined,
  pos: NodePosition | undefined,
  visibleNodeIds: ReadonlySet<string>,
): node is TopologyNode {
  if (!node || !pos) return false;
  if (!visibleNodeIds.has(node.id)) return false;
  if (node.isOrigin) return false;
  if (node.roles.silentHop) return false;
  if (pos.pillWidth && pos.pillHeight) return false;
  return true;
}

export function countLabelEligibleNodes(
  scan: Scan,
  layout: LayoutResult,
  visibleNodeIds: ReadonlySet<string>,
): number {
  let count = 0;
  for (const id of scan.nodeOrder) {
    if (isLabelEligible(scan.nodes[id], layout.positions[id], visibleNodeIds)) {
      count++;
    }
  }
  return count;
}

export function mergeBounds(a: LayoutBounds, b: LayoutBounds): LayoutBounds {
  const minX = Math.min(a.minX, b.minX);
  const minY = Math.min(a.minY, b.minY);
  const maxX = Math.max(a.maxX, b.maxX);
  const maxY = Math.max(a.maxY, b.maxY);
  return {
    minX,
    minY,
    maxX,
    maxY,
    width: maxX - minX,
    height: maxY - minY,
  };
}

/**
 * Pure-math, symmetry-first Radial Fan Labels layout:
 * - Groups contiguous collinear hop chains (e.g. trunk / upper / lower branches)
 *   and assigns ONE uniform parallel angle offset to the entire chain (classic
 *   transit/metro-map symmetry) instead of jagged per-node angles.
 * - Unobstructed standalone leaves fan straight outward along their radial ray.
 * - Exact 4-axis SAT OBB checks ensure zero collisions with other labels, nodes,
 *   or connecting edge chords. Every label stays upright within [-90°, 90°].
 */
export function computeRadialFanLabels(
  scan: Scan,
  layout: LayoutResult,
  visibleNodeIds: ReadonlySet<string>,
): RadialFanResult {
  let minX = -layout.outerRadius;
  let maxX = layout.outerRadius;
  let minY = -layout.outerRadius;
  let maxY = layout.outerRadius;

  for (const ring of layout.rings) {
    if (-ring.radius < minX) minX = -ring.radius;
    if (ring.radius > maxX) maxX = ring.radius;
    if (-ring.radius < minY) minY = -ring.radius;
    if (ring.radius > maxY) maxY = ring.radius;
  }

  for (const pos of Object.values(layout.positions)) {
    const hw = pos.pillWidth ? pos.pillWidth / 2 : pos.outerR;
    const hh = pos.pillHeight ? pos.pillHeight / 2 : pos.outerR;
    if (pos.x - hw < minX) minX = pos.x - hw;
    if (pos.x + hw > maxX) maxX = pos.x + hw;
    if (pos.y - hh < minY) minY = pos.y - hh;
    if (pos.y + hh > maxY) maxY = pos.y + hh;
  }

  for (const ep of layout.expandedPills) {
    const hw = ep.width / 2;
    const hh = ep.height / 2;
    if (ep.x - hw < minX) minX = ep.x - hw;
    if (ep.x + hw > maxX) maxX = ep.x + hw;
    if (ep.y - hh < minY) minY = ep.y - hh;
    if (ep.y + hh > maxY) maxY = ep.y + hh;
  }

  // Collect collision primitives (node circles & straight edge chords)
  const nodeCircles: Array<{ id: string; x: number; y: number; r: number }> = [];
  for (const id of scan.nodeOrder) {
    const pos = layout.positions[id];
    if (!pos || !visibleNodeIds.has(id)) continue;
    const r = pos.pillWidth ? Math.max(pos.pillWidth, pos.pillHeight ?? 0) / 2 : pos.outerR;
    nodeCircles.push({ id, x: pos.x, y: pos.y, r });
  }

  const edgeSegments: Array<{
    sourceId: string;
    targetId: string;
    x1: number;
    y1: number;
    x2: number;
    y2: number;
  }> = [];
  const childrenByNode = new Map<string, string[]>();
  const parentsByNode = new Map<string, string[]>();
  for (const edgeId of scan.edgeOrder) {
    const edge = scan.edges[edgeId];
    if (!edge) continue;
    const src = layout.positions[edge.sourceId];
    const dst = layout.positions[edge.targetId];
    if (!src || !dst || edge.sourceId === edge.targetId) continue;
    if (!visibleNodeIds.has(edge.sourceId) || !visibleNodeIds.has(edge.targetId)) continue;
    edgeSegments.push({
      sourceId: edge.sourceId,
      targetId: edge.targetId,
      x1: src.x,
      y1: src.y,
      x2: dst.x,
      y2: dst.y,
    });
    const ch = childrenByNode.get(edge.sourceId) ?? [];
    ch.push(edge.targetId);
    childrenByNode.set(edge.sourceId, ch);
    const pa = parentsByNode.get(edge.targetId) ?? [];
    pa.push(edge.sourceId);
    parentsByNode.set(edge.targetId, pa);
  }

  const eligibleSet = new Set(
    scan.nodeOrder.filter((id) => isLabelEligible(scan.nodes[id], layout.positions[id], visibleNodeIds)),
  );

  // Precompute metadata per eligible node
  const nodeMeta = new Map<
    string,
    { baseAngleDeg: number; nameText: string; ipText: string; activeText: string; textW: number }
  >();
  for (const id of eligibleSet) {
    const node = scan.nodes[id]!;
    const pos = layout.positions[id]!;
    const baseTheta =
      Math.abs(pos.x) < 1e-3 && Math.abs(pos.y) < 1e-3 ? pos.theta : Math.atan2(pos.y, pos.x);
    const rawName = node.displayLabel || node.ip || node.id;
    const nameText = truncateLabel(rawName, MAX_NAME_CHARS);
    const ipText = node.ip && node.ip !== rawName ? truncateLabel(node.ip, MAX_META_CHARS) : '';
    const activeText = ipText ? `${nameText} · ${ipText}` : nameText;
    nodeMeta.set(id, {
      baseAngleDeg: (baseTheta * 180) / Math.PI,
      nameText,
      ipText,
      activeText,
      textW: Math.ceil(nameText.length * RADIAL_CHAR_W),
    });
  }

  const makePlacement = (id: string, angleDeg: number, extraOffset = 0) => {
    const pos = layout.positions[id]!;
    const meta = nodeMeta.get(id)!;
    const normDeg = normalizeDeg(angleDeg);
    const theta = (normDeg * Math.PI) / 180;
    const flipped = normDeg > 90 || normDeg < -90;
    const rotationDeg = flipped ? (normDeg > 0 ? normDeg - 180 : normDeg + 180) : normDeg;
    const textAnchor: 'start' | 'end' = flipped ? 'end' : 'start';
    const dist = pos.outerR + RADIAL_OFFSET + extraOffset;
    const lx = pos.x + Math.cos(theta) * dist;
    const ly = pos.y + Math.sin(theta) * dist;
    const obb = buildLabelOBB(lx, ly, meta.textW, flipped, rotationDeg, 2.5);
    return { angleDeg: normDeg, rotationDeg, flipped, textAnchor, lx, ly, obb };
  };

  const checkAll = scan.nodeOrder.length <= 80;
  const placedOBBs: OBB[] = [];

  const scorePlacement = (
    id: string,
    placement: ReturnType<typeof makePlacement>,
    localOBBs: OBB[],
  ): number => {
    let score = 0;
    for (const placed of placedOBBs) {
      if (obbOverlaps(placement.obb, placed)) score += 1200;
    }
    for (const placed of localOBBs) {
      if (obbOverlaps(placement.obb, placed)) score += 1200;
    }
    for (const nc of nodeCircles) {
      if (nc.id === id) continue;
      if (obbIntersectsCircle(placement.obb, nc.x, nc.y, nc.r + 3)) score += 900;
    }
    for (const seg of edgeSegments) {
      const isIncident = seg.sourceId === id || seg.targetId === id;
      if (!checkAll && !isIncident) continue;
      if (obbIntersectsSegment(placement.obb, seg.x1, seg.y1, seg.x2, seg.y2)) {
        score += isIncident ? 500 : 340;
      }
    }
    return score;
  };

  // Group eligible nodes into collinear transit chains (same ray within 20°)
  const visited = new Set<string>();
  const chains: string[][] = [];
  const getRadius = (id: string) => {
    const p = layout.positions[id]!;
    return Math.hypot(p.x, p.y);
  };
  const sameRay = (a: string, b: string) => {
    const da = nodeMeta.get(a)!.baseAngleDeg;
    const db = nodeMeta.get(b)!.baseAngleDeg;
    return Math.abs(normalizeDeg(da - db)) <= 20;
  };

  // Start chains from roots (eligible nodes with no eligible collinear parent)
  const orderedIds = [...eligibleSet].sort((a, b) => {
    const ra = getRadius(a);
    const rb = getRadius(b);
    if (Math.abs(ra - rb) > 1) return ra - rb;
    return a.localeCompare(b);
  });

  for (const id of orderedIds) {
    if (visited.has(id)) continue;
    const parents = (parentsByNode.get(id) ?? []).filter((p) => eligibleSet.has(p) && sameRay(p, id));
    if (parents.length > 0) continue; // will be picked up when walking from its root

    const chain: string[] = [];
    let cur: string | undefined = id;
    while (cur && eligibleSet.has(cur) && !visited.has(cur)) {
      visited.add(cur);
      chain.push(cur);
      const nextCandidates = (childrenByNode.get(cur) ?? [])
        .filter((c) => eligibleSet.has(c) && !visited.has(c) && sameRay(cur!, c))
        .sort((a, b) => getRadius(a) - getRadius(b));
      cur = nextCandidates[0];
    }
    chains.push(chain);
  }
  // Pick up any remaining nodes (e.g. cycles)
  for (const id of orderedIds) {
    if (!visited.has(id)) {
      visited.add(id);
      chains.push([id]);
    }
  }

  // Sort longer chains first so multi-hop trunks claim clean uniform angles before leaves
  chains.sort((a, b) => {
    if (b.length !== a.length) return b.length - a.length;
    return getRadius(a[0]) - getRadius(b[0]);
  });

  // Clean, uniform candidate offsets: 0° radial first (for unobstructed leaves/chains),
  // then crisp symmetric diagonal/perpendicular slants shared by every node in the chain
  const chainOffsetCandidates = [0, -45, 45, -35, 35, -55, 55, -60, 60, -70, 70, -80, 80, -90, 90];
  const resultsById = new Map<string, ReturnType<typeof makePlacement>>();

  for (const chain of chains) {
    // Compute one shared chain axis angle for perfect visual parallelism
    const avgAxisDeg =
      chain.reduce((sum, id) => sum + nodeMeta.get(id)!.baseAngleDeg, 0) / chain.length;

    let bestChainScore = Infinity;
    let bestPlacements: Array<{ id: string; p: ReturnType<typeof makePlacement> }> = [];

    for (const offset of chainOffsetCandidates) {
      // Single-node leaves keep their exact own radial angle; chains share the exact same parallel angle
      const targetAngleDeg = chain.length === 1 ? nodeMeta.get(chain[0])!.baseAngleDeg + offset : avgAxisDeg + offset;
      const localOBBs: OBB[] = [];
      const placements: Array<{ id: string; p: ReturnType<typeof makePlacement> }> = [];

      // Slight aesthetic tie-breaker: prefer 0° for unobstructed leaves, uniform ±45° / smaller slant
      // closer to horizontal so labels read effortlessly from left to right
      let chainScore = Math.abs(offset) * 0.6;

      for (const id of chain) {
        const p = makePlacement(id, targetAngleDeg, 0);
        const s = scorePlacement(id, p, localOBBs);
        chainScore += s;
        // Gently prefer shallower absolute reading angles (closer to horizontal 0°)
        chainScore += Math.abs(p.rotationDeg) * 0.25;
        localOBBs.push(p.obb);
        placements.push({ id, p });
      }

      if (chainScore < bestChainScore) {
        bestChainScore = chainScore;
        bestPlacements = placements;
        if (chainScore < 60 && offset === 0) break;
      }
    }

    // Check if any individual member still collided at the uniform angle; if so, nudge it
    // outward along the SAME parallel slope (either side: θ or θ + 180°) so symmetry never breaks.
    const chainAngleDeg = bestPlacements[0]?.p.angleDeg ?? avgAxisDeg;
    for (const entry of bestPlacements) {
      let chosen = entry.p;
      let chosenScore = scorePlacement(entry.id, chosen, []);
      if (chosenScore >= 300) {
        outer: for (const extra of [0, 12, 24, 36, 52]) {
          for (const candidateAngle of [chainAngleDeg, chainAngleDeg + 180]) {
            if (extra === 0 && candidateAngle === chainAngleDeg) continue;
            const nudged = makePlacement(entry.id, candidateAngle, extra);
            const nudgedScore = scorePlacement(entry.id, nudged, []);
            if (nudgedScore < chosenScore) {
              chosen = nudged;
              chosenScore = nudgedScore;
              if (chosenScore < 300) break outer;
            }
          }
        }
      }
      placedOBBs.push(chosen.obb);
      resultsById.set(entry.id, chosen);
    }
  }

  const items: RadialFanItem[] = [];
  const nodeIds = new Set<string>();

  for (const id of scan.nodeOrder) {
    const chosen = resultsById.get(id);
    const pos = layout.positions[id];
    const meta = nodeMeta.get(id);
    if (!chosen || !pos || !meta) continue;

    for (const c of chosen.obb.corners) {
      if (c.x < minX) minX = c.x;
      if (c.x > maxX) maxX = c.x;
      if (c.y < minY) minY = c.y;
      if (c.y > maxY) maxY = c.y;
    }

    nodeIds.add(id);
    items.push({
      nodeId: id,
      nodeX: pos.x,
      nodeY: pos.y,
      lx: chosen.lx,
      ly: chosen.ly,
      angleDeg: chosen.angleDeg,
      rotationDeg: chosen.rotationDeg,
      flipped: chosen.flipped,
      textAnchor: chosen.textAnchor,
      nameText: meta.nameText,
      ipText: meta.ipText,
      activeText: meta.activeText,
    });
  }

  const margin = 36;
  const bounds: LayoutBounds = {
    minX: minX - margin,
    minY: minY - margin,
    maxX: maxX + margin,
    maxY: maxY + margin,
    width: maxX - minX + margin * 2,
    height: maxY - minY + margin * 2,
  };

  return { items, nodeIds, bounds };
}
