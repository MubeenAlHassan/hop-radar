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
const RADIAL_CHAR_W = 5.95;
const RADIAL_OFFSET = 8;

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
 * Pure-math Radial Fan Labels layout:
 * Places each visible non-origin, non-silent, non-pill node's label extending outward
 * along its radial angle from Origin, flipping left-hemisphere labels so rotation stays
 * within [-90°, 90°] (never upside down).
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

  const items: RadialFanItem[] = [];
  const nodeIds = new Set<string>();

  for (const id of scan.nodeOrder) {
    const node = scan.nodes[id];
    const pos = layout.positions[id];
    if (!isLabelEligible(node, pos, visibleNodeIds)) continue;

    const theta =
      Math.abs(pos.x) < 1e-3 && Math.abs(pos.y) < 1e-3
        ? pos.theta
        : Math.atan2(pos.y, pos.x);
    const angleDeg = (theta * 180) / Math.PI;
    const flipped = angleDeg > 90 || angleDeg < -90;
    const rotationDeg = flipped ? (angleDeg > 0 ? angleDeg - 180 : angleDeg + 180) : angleDeg;
    const textAnchor: 'start' | 'end' = flipped ? 'end' : 'start';

    const dist = pos.outerR + RADIAL_OFFSET;
    const lx = pos.x + Math.cos(theta) * dist;
    const ly = pos.y + Math.sin(theta) * dist;

    const rawName = node.displayLabel || node.ip || node.id;
    const nameText = truncateLabel(rawName, MAX_NAME_CHARS);
    const ipText = node.ip && node.ip !== rawName ? truncateLabel(node.ip, MAX_META_CHARS) : '';
    const activeText = ipText ? `${nameText} · ${ipText}` : nameText;

    const textW = Math.ceil(nameText.length * RADIAL_CHAR_W);
    const x0 = flipped ? -textW : 0;
    const x1 = flipped ? 0 : textW;
    const y0 = -7;
    const y1 = 6;
    const rotRad = (rotationDeg * Math.PI) / 180;
    const cos = Math.cos(rotRad);
    const sin = Math.sin(rotRad);
    for (const [dx, dy] of [
      [x0, y0],
      [x1, y0],
      [x1, y1],
      [x0, y1],
    ]) {
      const rx = lx + dx * cos - dy * sin;
      const ry = ly + dx * sin + dy * cos;
      if (rx < minX) minX = rx;
      if (rx > maxX) maxX = rx;
      if (ry < minY) minY = ry;
      if (ry > maxY) maxY = ry;
    }

    nodeIds.add(id);
    items.push({
      nodeId: id,
      nodeX: pos.x,
      nodeY: pos.y,
      lx,
      ly,
      angleDeg,
      rotationDeg,
      flipped,
      textAnchor,
      nameText,
      ipText,
      activeText,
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
