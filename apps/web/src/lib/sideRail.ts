import { classifyNodeZone, type Scan, type TopologyNode } from '@hop-radar/parser';
import { getDeviceIconMeta } from './deviceIcons.ts';
import { getEffectiveDeviceInfo, type DeviceOverrideMap } from './deviceOverrides.ts';

export type SideRailSortKey = 'hop' | 'rtt' | 'name' | 'ip';
export type SortDirection = 'asc' | 'desc';

export interface SideRailNodeEntry {
  node: TopologyNode;
  deviceInfo: ReturnType<typeof getEffectiveDeviceInfo>;
  deviceLabel: string;
  zoneLabel: string;
  isDimmed: boolean;
  isInCollapsedPill: boolean;
}

export interface FilterAndSortRailOptions {
  visibleNodeIds: ReadonlySet<string>;
  dimmedNodeIds: ReadonlySet<string>;
  collapsedMemberIds?: ReadonlySet<string>;
  deviceOverrides: DeviceOverrideMap;
  query: string;
  sortKey: SideRailSortKey;
  sortDir: SortDirection;
}

function parseIpv4Sortable(ip: string | null | undefined): number | null {
  if (!ip) return null;
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    value = value * 256 + n;
  }
  return value;
}

function compareIp(a: TopologyNode, b: TopologyNode): number {
  const ai = a.ip;
  const bi = b.ip;
  if (!ai && !bi) return a.id.localeCompare(b.id);
  if (!ai) return 1;
  if (!bi) return -1;
  const av4 = parseIpv4Sortable(ai);
  const bv4 = parseIpv4Sortable(bi);
  if (av4 !== null && bv4 !== null && av4 !== bv4) return av4 - bv4;
  return ai.localeCompare(bi);
}

function compareNullableNumbers(
  a: number | null | undefined,
  b: number | null | undefined,
  dir: SortDirection,
): number {
  const aValid = a !== null && a !== undefined && Number.isFinite(a);
  const bValid = b !== null && b !== undefined && Number.isFinite(b);
  if (!aValid && !bValid) return 0;
  // Keep null/missing values at the end regardless of sort direction
  if (!aValid) return 1;
  if (!bValid) return -1;
  const diff = (a as number) - (b as number);
  return dir === 'asc' ? diff : -diff;
}

export function filterAndSortRailNodes(
  scan: Scan,
  options: FilterAndSortRailOptions,
): SideRailNodeEntry[] {
  const {
    visibleNodeIds,
    dimmedNodeIds,
    collapsedMemberIds,
    deviceOverrides,
    query,
    sortKey,
    sortDir,
  } = options;
  const q = query.trim().toLowerCase();

  const entries: SideRailNodeEntry[] = [];
  for (const id of scan.nodeOrder) {
    if (!visibleNodeIds.has(id)) continue;
    const node = scan.nodes[id];
    if (!node || node.isOrigin || node.roles.silentHop) continue;

    const deviceInfo = getEffectiveDeviceInfo(node, deviceOverrides);
    const deviceLabel = getDeviceIconMeta(deviceInfo.category).shortLabel;
    const zoneLabel = classifyNodeZone(node).shortLabel;

    if (q) {
      const hay = [
        node.displayLabel,
        node.ip,
        node.mac?.address,
        node.mac?.vendor,
        ...(node.os?.matches.map((m) => m.name) ?? []),
        ...node.hostnames.map((h) => h.name),
        deviceLabel,
        zoneLabel,
      ]
        .filter(Boolean)
        .join(' ')
        .toLowerCase();
      if (!hay.includes(q)) continue;
    }

    entries.push({
      node,
      deviceInfo,
      deviceLabel,
      zoneLabel,
      isDimmed: dimmedNodeIds.has(id),
      isInCollapsedPill: Boolean(collapsedMemberIds?.has(id)),
    });
  }

  entries.sort((ea, eb) => {
    const a = ea.node;
    const b = eb.node;
    let cmp = 0;

    if (sortKey === 'hop') {
      cmp = compareNullableNumbers(a.hopCount, b.hopCount, sortDir);
      if (cmp === 0) cmp = compareIp(a, b);
    } else if (sortKey === 'rtt') {
      cmp = compareNullableNumbers(a.rttMs, b.rttMs, sortDir);
      if (cmp === 0) cmp = compareIp(a, b);
    } else if (sortKey === 'name') {
      const na = (a.displayLabel || a.ip || a.id).toLowerCase();
      const nb = (b.displayLabel || b.ip || b.id).toLowerCase();
      cmp = na.localeCompare(nb);
      if (sortDir === 'desc') cmp = -cmp;
      if (cmp === 0) cmp = compareIp(a, b);
    } else {
      cmp = compareIp(a, b);
      if (sortDir === 'desc') cmp = -cmp;
    }

    return cmp !== 0 ? cmp : a.id.localeCompare(b.id);
  });

  return entries;
}
