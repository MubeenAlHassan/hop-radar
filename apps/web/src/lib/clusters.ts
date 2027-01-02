import {
  canonicalizeIp,
  classifyNodeZone,
  type HopEdge,
  type HostStatus,
  type Scan,
  type TopologyNode,
  type TraceRecord,
} from '@hop-radar/parser';
import { getDeviceIconMeta } from './deviceIcons.ts';
import { getEffectiveDeviceInfo, type DeviceOverrideMap } from './deviceOverrides.ts';
import type { FilterEvaluation } from './filters.ts';
import type { ExpandedPillInput, LayoutMode, PillSize } from './layout.ts';
import { getRttTier } from './tokens.ts';

export type ClusterMode = 'auto' | 'on' | 'off';
export type ClusterGroupBy = 'subnet' | 'zone' | 'device';

export const AUTO_CLUSTER_THRESHOLD = 60;
export const DEFAULT_MIN_CLUSTER_SIZE = 3;
export const CLUSTER_PILL_PREFIX = 'cluster:pill:';
export const CLUSTER_PILL_HEIGHT = 22;

export interface ClusterOptions {
  mode: ClusterMode;
  groupBy: ClusterGroupBy;
  expandedClusterIds: ReadonlySet<string>;
  layoutMode: LayoutMode;
  deviceOverrides?: DeviceOverrideMap;
  minClusterSize?: number;
  autoThreshold?: number;
}

export interface ClusterStatusBreakdown {
  up: number;
  down: number;
  unknown: number;
  skipped: number;
}

export interface ClusterPillMeta {
  clusterId: string;
  pillNodeId: string;
  groupKey: string;
  groupBy: ClusterGroupBy;
  label: string;
  collapsedText: string;
  expandedText: string;
  collapsedWidth: number;
  expandedWidth: number;
  height: number;
  ringBucket: string;
  ringLabel: string;
  hopCount: number | null;
  memberIds: string[];
  memberCount: number;
  matchedMemberCount: number;
  isExpanded: boolean;
  isAllDimmed: boolean;
  hasLoop: boolean;
  hiddenSilentCount: number;
  minRttMs: number | null;
  medianRttMs: number | null;
  maxRttMs: number | null;
  statusCounts: ClusterStatusBreakdown;
  topDeviceLabels: Array<{ label: string; count: number }>;
  sampleLabels: string[];
}

export interface ClusteredView {
  isActive: boolean;
  autoTriggered: boolean;
  eligibleCount: number;
  projectedScan: Scan;
  projectedFilterEval: FilterEvaluation;
  clusters: ClusterPillMeta[];
  collapsedCount: number;
  expandedCount: number;
  pillMetaByNodeId: Record<string, ClusterPillMeta>;
  pillMetaByClusterId: Record<string, ClusterPillMeta>;
  pillSizes: Record<string, PillSize>;
  expandedPillInputs: ExpandedPillInput[];
  clusterEdgeIds: Set<string>;
  memberToClusterId: Map<string, string>;
  collapsedMemberToClusterId: Map<string, string>;
  collapsedMemberIds: Set<string>;
}

export function isClusterPillId(nodeId: string): boolean {
  return nodeId.startsWith(CLUSTER_PILL_PREFIX);
}

/**
 * Extracts an IPv4 `/24` prefix from a raw IP address (handles IPv4-mapped IPv6 via canonicalizeIp).
 */
export function extractIpv4Subnet24(rawIp: string | null | undefined): string | null {
  if (!rawIp) return null;
  const canon = canonicalizeIp(rawIp);
  if (!canon) return null;
  if (canon.family === 'ipv4') {
    const parts = canon.ip.split('.');
    if (parts.length !== 4) return null;
    return `${parts[0]}.${parts[1]}.${parts[2]}.0/24`;
  }
  return null;
}

/**
 * Extracts an IPv6 `/64` prefix in canonical RFC 5952 compressed form (zone ID stripped).
 */
export function extractIpv6Prefix64(rawIp: string | null | undefined): string | null {
  if (!rawIp) return null;
  const canon = canonicalizeIp(rawIp);
  if (!canon || canon.family !== 'ipv6') return null;

  const bare = canon.ip.split('%')[0] ?? canon.ip;
  // Handle embedded IPv4 tail if present (e.g. ::ffff:192.0.2.1)
  if (bare.includes('.')) {
    const lastColon = bare.lastIndexOf(':');
    const v4 = bare.slice(lastColon + 1);
    const octets = v4.split('.');
    if (octets.length === 4) {
      return `${octets[0]}.${octets[1]}.${octets[2]}.0/24`;
    }
  }

  const halves = bare.split('::');
  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = halves.length === 2 ? Math.max(0, 8 - left.length - right.length) : 0;
  const groups = [...left, ...new Array<string>(missing).fill('0'), ...right];
  if (groups.length !== 8) return null;

  // Handle canonical hex IPv4-mapped IPv6 (e.g. ::ffff:c000:20f -> 192.0.2.0/24)
  const normGroups = groups.map((g) => g.replace(/^0+/, '') || '0');
  if (
    normGroups[0] === '0' &&
    normGroups[1] === '0' &&
    normGroups[2] === '0' &&
    normGroups[3] === '0' &&
    normGroups[4] === '0' &&
    normGroups[5] === 'ffff'
  ) {
    const hi = parseInt(normGroups[6], 16);
    const lo = parseInt(normGroups[7], 16);
    if (Number.isFinite(hi) && Number.isFinite(lo)) {
      return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.0/24`;
    }
  }

  const prefixGroups = normGroups.slice(0, 4);
  // Trim trailing zero groups in the /64 prefix for compact display
  let end = prefixGroups.length;
  while (end > 0 && prefixGroups[end - 1] === '0') end--;
  if (end === 0) return '::/64';
  if (end === 4) return `${prefixGroups.join(':')}::/64`;
  return `${prefixGroups.slice(0, end).join(':')}::/64`;
}

function getClusterGroup(
  node: TopologyNode,
  groupBy: ClusterGroupBy,
  deviceOverrides: DeviceOverrideMap,
): { groupKey: string; label: string } {
  if (groupBy === 'zone') {
    const info = classifyNodeZone(node);
    return {
      groupKey: `zone:${info.zone}`,
      label: info.shortLabel,
    };
  }
  if (groupBy === 'device') {
    const info = getEffectiveDeviceInfo(node, deviceOverrides);
    return {
      groupKey: `device:${info.category}`,
      label: getDeviceIconMeta(info.category).shortLabel,
    };
  }
  // Default: subnet (/24 IPv4, /64 IPv6)
  const v4 = extractIpv4Subnet24(node.ip);
  if (v4) {
    return { groupKey: `subnet:${v4}`, label: v4 };
  }
  const v6 = extractIpv6Prefix64(node.ip);
  if (v6) {
    return { groupKey: `subnet:${v6}`, label: v6 };
  }
  return { groupKey: 'subnet:unknown', label: 'Unknown IP' };
}

function getRingBucket(
  node: TopologyNode,
  layoutMode: LayoutMode,
): { ringBucket: string; ringLabel: string; hopCount: number | null } {
  if (layoutMode === 'hop') {
    if (node.hopCount === null || !Number.isFinite(node.hopCount) || node.hopCount < 1) {
      return { ringBucket: 'unplaced', ringLabel: 'Unplaced', hopCount: null };
    }
    const h = Math.round(node.hopCount);
    return { ringBucket: `hop:${h}`, ringLabel: `Hop ${h}`, hopCount: h };
  }
  // Latency mode: bucket by inclusive RTT tier so pill median RTT never blends <5ms with >50ms
  const tier = getRttTier(node.rttMs);
  if (tier === 'none') {
    return { ringBucket: 'lat:no-rtt', ringLabel: 'No RTT', hopCount: null };
  }
  const label = tier === 'fast' ? '< 5 ms' : tier === 'moderate' ? '5–50 ms' : '> 50 ms';
  return { ringBucket: `lat:${tier}`, ringLabel: label, hopCount: null };
}

function isLoopbackNode(node: TopologyNode): boolean {
  if (node.isOrigin || node.roles.silentHop) return false;
  return node.hopCount === 0 || node.hopCountSource === 'localhost';
}

function isClusterEligibleLeaf(node: TopologyNode): boolean {
  if (node.isOrigin) return false;
  if (node.roles.silentHop) return false;
  if (node.roles.transitRouter) return false;
  if (!node.roles.targetHost) return false;
  if (isLoopbackNode(node)) return false;
  return true;
}

export function estimatePillWidth(text: string): number {
  return Math.max(66, Math.ceil(text.length * 6.3 + 22));
}

function computeMedian(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid];
  return (sorted[mid - 1] + sorted[mid]) / 2;
}

function createEmptyResult(
  scan: Scan,
  filterEval: FilterEvaluation,
  eligibleCount: number,
  autoTriggered: boolean,
): ClusteredView {
  return {
    isActive: false,
    autoTriggered,
    eligibleCount,
    projectedScan: scan,
    projectedFilterEval: filterEval,
    clusters: [],
    collapsedCount: 0,
    expandedCount: 0,
    pillMetaByNodeId: {},
    pillMetaByClusterId: {},
    pillSizes: {},
    expandedPillInputs: [],
    clusterEdgeIds: new Set(),
    memberToClusterId: new Map(),
    collapsedMemberToClusterId: new Map(),
    collapsedMemberIds: new Set(),
  };
}

/**
 * Pure clustering projection layered on top of `filterEval` without mutating `scan`.
 * - Never clusters Origin, Transit Routers (including merged nodes), Silent Hops, or Loopbacks.
 * - Groups leaf Target Hosts by `(ringBucket, groupKey)`.
 * - Folds orphaned Silent Hops whose downstream targets are all inside collapsed clusters.
 */
export function buildClusteredView(
  scan: Scan,
  filterEval: FilterEvaluation,
  options: ClusterOptions,
): ClusteredView {
  const {
    mode,
    groupBy,
    expandedClusterIds,
    layoutMode,
    deviceOverrides = {},
    minClusterSize = DEFAULT_MIN_CLUSTER_SIZE,
    autoThreshold = AUTO_CLUSTER_THRESHOLD,
  } = options;

  let eligibleCount = 0;
  for (const id of scan.nodeOrder) {
    if (!filterEval.visibleNodeIds.has(id)) continue;
    const node = scan.nodes[id];
    if (!node || node.isOrigin || node.roles.silentHop) continue;
    eligibleCount++;
  }

  const autoTriggered = mode === 'auto' && eligibleCount >= autoThreshold;
  const shouldCluster = mode === 'on' || autoTriggered;

  if (!shouldCluster) {
    return createEmptyResult(scan, filterEval, eligibleCount, false);
  }

  interface Bucket {
    clusterId: string;
    groupKey: string;
    label: string;
    ringBucket: string;
    ringLabel: string;
    hopCount: number | null;
    memberIds: string[];
  }

  const buckets = new Map<string, Bucket>();
  for (const id of scan.nodeOrder) {
    if (!filterEval.visibleNodeIds.has(id)) continue;
    const node = scan.nodes[id];
    if (!node || !isClusterEligibleLeaf(node)) continue;

    const { groupKey, label } = getClusterGroup(node, groupBy, deviceOverrides);
    const { ringBucket, ringLabel, hopCount } = getRingBucket(node, layoutMode);
    const clusterId = `${ringBucket}|${groupKey}`;

    let bucket = buckets.get(clusterId);
    if (!bucket) {
      bucket = {
        clusterId,
        groupKey,
        label,
        ringBucket,
        ringLabel,
        hopCount,
        memberIds: [],
      };
      buckets.set(clusterId, bucket);
    }
    bucket.memberIds.push(id);
  }

  // Keep only buckets meeting minClusterSize
  const qualifiedBuckets = [...buckets.values()]
    .filter((b) => b.memberIds.length >= minClusterSize)
    .sort((a, b) => {
      if (a.hopCount !== b.hopCount) {
        if (a.hopCount === null) return 1;
        if (b.hopCount === null) return -1;
        return a.hopCount - b.hopCount;
      }
      if (b.memberIds.length !== a.memberIds.length) {
        return b.memberIds.length - a.memberIds.length;
      }
      return a.label.localeCompare(b.label);
    });

  if (qualifiedBuckets.length === 0) {
    return createEmptyResult(scan, filterEval, eligibleCount, autoTriggered);
  }

  const memberToClusterId = new Map<string, string>();
  const collapsedMemberToClusterId = new Map<string, string>();
  const collapsedMemberIds = new Set<string>();
  const pillMetaByNodeId: Record<string, ClusterPillMeta> = {};
  const pillMetaByClusterId: Record<string, ClusterPillMeta> = {};
  const pillSizes: Record<string, PillSize> = {};
  const expandedPillInputs: ExpandedPillInput[] = [];
  const clusters: ClusterPillMeta[] = [];

  const allDisplayEdges: HopEdge[] = [
    ...filterEval.visibleEdges,
    ...filterEval.syntheticGapEdges,
  ];
  const incomingByNode = new Map<string, HopEdge[]>();
  const outgoingByNode = new Map<string, HopEdge[]>();
  for (const edge of allDisplayEdges) {
    let inc = incomingByNode.get(edge.targetId);
    if (!inc) {
      inc = [];
      incomingByNode.set(edge.targetId, inc);
    }
    inc.push(edge);

    let out = outgoingByNode.get(edge.sourceId);
    if (!out) {
      out = [];
      outgoingByNode.set(edge.sourceId, out);
    }
    out.push(edge);
  }

  // Identify loop status per member for warning propagation
  let collapsedCount = 0;
  let expandedCount = 0;

  for (const bucket of qualifiedBuckets) {
    const isExpanded = expandedClusterIds.has(bucket.clusterId);
    if (isExpanded) expandedCount++;
    else collapsedCount++;

    const pillNodeId = `${CLUSTER_PILL_PREFIX}${bucket.clusterId}`;
    const statusCounts: ClusterStatusBreakdown = { up: 0, down: 0, unknown: 0, skipped: 0 };
    const deviceCountMap = new Map<string, number>();
    const rtts: number[] = [];
    let matchedMemberCount = 0;
    let dimmedCount = 0;
    let hasLoop = false;

    for (const mid of bucket.memberIds) {
      memberToClusterId.set(mid, bucket.clusterId);
      if (!isExpanded) {
        collapsedMemberToClusterId.set(mid, bucket.clusterId);
        collapsedMemberIds.add(mid);
      }

      const node = scan.nodes[mid];
      if (!node) continue;
      const st: HostStatus = node.status ?? 'unknown';
      statusCounts[st]++;
      if (filterEval.dimmedNodeIds.has(mid)) dimmedCount++;
      else matchedMemberCount++;
      if (node.rttMs !== null && Number.isFinite(node.rttMs)) {
        rtts.push(node.rttMs);
      }
      if (node.anomalies.hasIntraTraceLoop) hasLoop = true;
      const inc = incomingByNode.get(mid) ?? [];
      if (inc.some((e) => e.hasLoop || e.kind === 'loop')) hasLoop = true;

      const cat = getEffectiveDeviceInfo(node, deviceOverrides).category;
      const catLabel = getDeviceIconMeta(cat).shortLabel;
      deviceCountMap.set(catLabel, (deviceCountMap.get(catLabel) ?? 0) + 1);
    }

    const sortedRtts = [...rtts].sort((a, b) => a - b);
    const minRttMs = sortedRtts.length > 0 ? sortedRtts[0] : null;
    const maxRttMs = sortedRtts.length > 0 ? sortedRtts[sortedRtts.length - 1] : null;
    const medianRttMs = computeMedian(sortedRtts);

    const topDeviceLabels = [...deviceCountMap.entries()]
      .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
      .slice(0, 4)
      .map(([label, count]) => ({ label, count }));

    const sampleLabels = bucket.memberIds
      .slice(0, 5)
      .map((mid) => {
        const n = scan.nodes[mid];
        return n?.displayLabel || n?.ip || mid;
      });

    const collapsedText = `+${bucket.memberIds.length} ${bucket.label}`;
    const expandedText = `Collapse ${bucket.label}`;
    const collapsedWidth = estimatePillWidth(collapsedText);
    const expandedWidth = estimatePillWidth(expandedText);

    const meta: ClusterPillMeta = {
      clusterId: bucket.clusterId,
      pillNodeId,
      groupKey: bucket.groupKey,
      groupBy,
      label: bucket.label,
      collapsedText,
      expandedText,
      collapsedWidth,
      expandedWidth,
      height: CLUSTER_PILL_HEIGHT,
      ringBucket: bucket.ringBucket,
      ringLabel: bucket.ringLabel,
      hopCount: bucket.hopCount,
      memberIds: bucket.memberIds,
      memberCount: bucket.memberIds.length,
      matchedMemberCount,
      isExpanded,
      isAllDimmed: dimmedCount === bucket.memberIds.length,
      hasLoop,
      hiddenSilentCount: 0,
      minRttMs,
      medianRttMs,
      maxRttMs,
      statusCounts,
      topDeviceLabels,
      sampleLabels,
    };

    clusters.push(meta);
    pillMetaByClusterId[bucket.clusterId] = meta;
    pillMetaByNodeId[pillNodeId] = meta;

    if (isExpanded) {
      expandedPillInputs.push({
        clusterId: bucket.clusterId,
        label: bucket.label,
        text: expandedText,
        width: expandedWidth,
        height: CLUSTER_PILL_HEIGHT,
        memberIds: bucket.memberIds,
      });
    } else {
      pillSizes[pillNodeId] = {
        width: collapsedWidth,
        height: CLUSTER_PILL_HEIGHT,
      };
    }
  }

  // Fast path: all qualified clusters are currently expanded!
  if (collapsedCount === 0) {
    return {
      isActive: true,
      autoTriggered,
      eligibleCount,
      projectedScan: scan,
      projectedFilterEval: filterEval,
      clusters,
      collapsedCount: 0,
      expandedCount,
      pillMetaByNodeId,
      pillMetaByClusterId,
      pillSizes: {},
      expandedPillInputs,
      clusterEdgeIds: new Set(),
      memberToClusterId,
      collapsedMemberToClusterId,
      collapsedMemberIds,
    };
  }

  // Identify orphaned Silent Hops whose only reachable downstream nodes are collapsed members
  const hiddenSilentIds = new Set<string>();
  const silentCheckMemo = new Map<string, boolean>();
  const isSilentOnlyLeadingToCollapsed = (nodeId: string, visiting: Set<string>): boolean => {
    const cached = silentCheckMemo.get(nodeId);
    if (cached !== undefined) return cached;
    if (visiting.has(nodeId)) return true;
    const node = scan.nodes[nodeId];
    if (!node || !node.roles.silentHop) return false;
    visiting.add(nodeId);
    const out = outgoingByNode.get(nodeId) ?? [];
    let onlyCollapsed = true;
    for (const e of out) {
      const tid = e.targetId;
      if (collapsedMemberIds.has(tid)) continue;
      if (scan.nodes[tid]?.roles.silentHop && isSilentOnlyLeadingToCollapsed(tid, visiting)) {
        continue;
      }
      onlyCollapsed = false;
      break;
    }
    visiting.delete(nodeId);
    silentCheckMemo.set(nodeId, onlyCollapsed);
    return onlyCollapsed;
  };

  for (const id of filterEval.visibleNodeIds) {
    if (scan.nodes[id]?.roles.silentHop && isSilentOnlyLeadingToCollapsed(id, new Set())) {
      hiddenSilentIds.add(id);
    }
  }

  // Build projected nodes
  const projectedNodes: Record<string, TopologyNode> = {};
  const projectedNodeOrder: string[] = [];
  const projectedVisibleNodeIds = new Set<string>();
  const projectedDimmedNodeIds = new Set<string>();
  const projectedMatchedNodeIds = new Set<string>();
  const projectedStructuralNodeIds = new Set<string>();

  for (const id of scan.nodeOrder) {
    if (collapsedMemberIds.has(id) || hiddenSilentIds.has(id)) continue;
    const node = scan.nodes[id];
    if (!node) continue;
    projectedNodes[id] = node;
    projectedNodeOrder.push(id);
    if (filterEval.visibleNodeIds.has(id)) projectedVisibleNodeIds.add(id);
    if (filterEval.dimmedNodeIds.has(id)) projectedDimmedNodeIds.add(id);
    if (filterEval.matchedNodeIds.has(id)) projectedMatchedNodeIds.add(id);
    if (filterEval.structuralNodeIds.has(id)) projectedStructuralNodeIds.add(id);
  }

  // Add synthetic collapsed pill nodes
  for (const meta of clusters) {
    if (meta.isExpanded) continue;
    const firstMember = scan.nodes[meta.memberIds[0]];
    const pillNode: TopologyNode = {
      id: meta.pillNodeId,
      isOrigin: false,
      roles: {
        targetHost: true,
        transitRouter: false,
        silentHop: false,
      },
      silentForTargetId: null,
      ip: null,
      addressFamily: firstMember?.addressFamily ?? null,
      displayLabel: meta.collapsedText,
      hostnames: [],
      status: meta.statusCounts.up > 0 ? 'up' : 'down',
      statusReason: null,
      statusReasonTtl: null,
      timedOut: false,
      mac: null,
      hopCount: meta.hopCount,
      hopCountSource: meta.hopCount !== null ? 'traceroute' : 'unknown',
      observedTtls: meta.hopCount !== null ? [meta.hopCount] : [],
      rttMs: meta.medianRttMs,
      rttSource: meta.medianRttMs !== null ? 'transit-median' : 'none',
      rttDetails: {
        probeMs: null,
        probeVarMs: null,
        timeoutMs: null,
        finalHopMs: null,
        transitMinMs: meta.minRttMs,
        transitMedianMs: meta.medianRttMs,
        transitMaxMs: meta.maxRttMs,
        transitSamplesMs: [],
      },
      ports: [],
      extraPorts: [],
      os: null,
      anomalies: {
        hasIntraTraceLoop: meta.hasLoop,
        hasDuplicateTtl: false,
        hasIncompleteTrace: false,
      },
    };
    projectedNodes[meta.pillNodeId] = pillNode;
    projectedNodeOrder.push(meta.pillNodeId);
    projectedVisibleNodeIds.add(meta.pillNodeId);
    if (meta.isAllDimmed) {
      projectedDimmedNodeIds.add(meta.pillNodeId);
    } else {
      projectedMatchedNodeIds.add(meta.pillNodeId);
    }
  }

  // Helper to resolve nearest non-hidden upstream ancestor (skipping hidden silent hops)
  const collectVisibleAncestors = (
    memberId: string,
    outSources: Set<string>,
    seenSilent: Set<string>,
    loopFlag: { hasLoop: boolean },
  ) => {
    const queue = [memberId];
    const visited = new Set<string>([memberId]);
    while (queue.length > 0) {
      const curr = queue.shift()!;
      const inc = incomingByNode.get(curr) ?? [];
      for (const e of inc) {
        if (e.hasLoop || e.kind === 'loop') loopFlag.hasLoop = true;
        const sid = e.sourceId;
        if (collapsedMemberIds.has(sid)) continue;
        if (hiddenSilentIds.has(sid)) {
          seenSilent.add(sid);
          if (!visited.has(sid)) {
            visited.add(sid);
            queue.push(sid);
          }
          continue;
        }
        if (projectedVisibleNodeIds.has(sid)) {
          outSources.add(sid);
        }
      }
    }
  };

  // Build projected edges
  const projectedEdges: Record<string, HopEdge> = {};
  const projectedEdgeOrder: string[] = [];
  const projectedVisibleEdges: HopEdge[] = [];
  const projectedSyntheticGapEdges: HopEdge[] = [];
  const projectedDimmedEdgeIds = new Set<string>();
  const clusterEdgeIds = new Set<string>();

  for (const edge of filterEval.visibleEdges) {
    if (
      collapsedMemberIds.has(edge.sourceId) ||
      collapsedMemberIds.has(edge.targetId) ||
      hiddenSilentIds.has(edge.sourceId) ||
      hiddenSilentIds.has(edge.targetId)
    ) {
      continue;
    }
    projectedEdges[edge.id] = edge;
    projectedEdgeOrder.push(edge.id);
    projectedVisibleEdges.push(edge);
    if (filterEval.dimmedEdgeIds.has(edge.id)) {
      projectedDimmedEdgeIds.add(edge.id);
    }
  }

  for (const ge of filterEval.syntheticGapEdges) {
    if (
      collapsedMemberIds.has(ge.sourceId) ||
      collapsedMemberIds.has(ge.targetId) ||
      hiddenSilentIds.has(ge.sourceId) ||
      hiddenSilentIds.has(ge.targetId)
    ) {
      continue;
    }
    projectedSyntheticGapEdges.push(ge);
    if (filterEval.dimmedEdgeIds.has(ge.id)) {
      projectedDimmedEdgeIds.add(ge.id);
    }
  }

  // Synthesize deduplicated parent -> collapsedPill edges
  for (const meta of clusters) {
    if (meta.isExpanded) continue;
    const sources = new Set<string>();
    const seenSilent = new Set<string>();
    const loopFlag = { hasLoop: meta.hasLoop };

    for (const mid of meta.memberIds) {
      collectVisibleAncestors(mid, sources, seenSilent, loopFlag);
    }
    meta.hiddenSilentCount = seenSilent.size;

    // Fallback: if no explicit edge exists (e.g. unplaced/disconnected targets), leave unconnected
    for (const srcId of sources) {
      if (srcId === meta.pillNodeId) continue;
      const edgeId = `cluster-edge:${srcId}->${meta.pillNodeId}`;
      const edge: HopEdge = {
        id: edgeId,
        sourceId: srcId,
        targetId: meta.pillNodeId,
        kind: loopFlag.hasLoop ? 'loop' : 'trace',
        hasLoop: loopFlag.hasLoop,
        targetHostIds: meta.memberIds,
        protocols: [],
        rttSamplesMs: meta.medianRttMs !== null ? [meta.medianRttMs] : [],
        medianRttMs: meta.medianRttMs,
      };
      projectedEdges[edgeId] = edge;
      projectedEdgeOrder.push(edgeId);
      projectedVisibleEdges.push(edge);
      clusterEdgeIds.add(edgeId);
      if (
        projectedDimmedNodeIds.has(srcId) ||
        projectedDimmedNodeIds.has(meta.pillNodeId)
      ) {
        projectedDimmedEdgeIds.add(edgeId);
      }
    }
  }

  // Project traces so spanning-tree angular sector allocation keeps collapsed pills with their branches
  const projectedTraces: TraceRecord[] = [];
  for (const trace of scan.traces) {
    const mappedTargetId = collapsedMemberToClusterId.has(trace.targetHostId)
      ? `${CLUSTER_PILL_PREFIX}${collapsedMemberToClusterId.get(trace.targetHostId)!}`
      : trace.targetHostId;
    if (!projectedNodes[mappedTargetId]) continue;
    const hops = trace.hops
      .filter((h) => !hiddenSilentIds.has(h.nodeId))
      .map((h) => {
        const cid = collapsedMemberToClusterId.get(h.nodeId);
        if (!cid) return h;
        const pillId = `${CLUSTER_PILL_PREFIX}${cid}`;
        return { ...h, nodeId: pillId };
      })
      .filter((h) => Boolean(projectedNodes[h.nodeId]));
    projectedTraces.push({
      ...trace,
      targetHostId: mappedTargetId,
      hops,
    });
  }

  const projectedScan: Scan = {
    ...scan,
    nodes: projectedNodes,
    nodeOrder: projectedNodeOrder,
    edges: projectedEdges,
    edgeOrder: projectedEdgeOrder,
    traces: projectedTraces,
  };

  return {
    isActive: true,
    autoTriggered,
    eligibleCount,
    projectedScan,
    projectedFilterEval: {
      matchedNodeIds: projectedMatchedNodeIds,
      structuralNodeIds: projectedStructuralNodeIds,
      visibleNodeIds: projectedVisibleNodeIds,
      dimmedNodeIds: projectedDimmedNodeIds,
      visibleEdges: projectedVisibleEdges,
      dimmedEdgeIds: projectedDimmedEdgeIds,
      syntheticGapEdges: projectedSyntheticGapEdges,
    },
    clusters,
    collapsedCount,
    expandedCount,
    pillMetaByNodeId,
    pillMetaByClusterId,
    pillSizes,
    expandedPillInputs,
    clusterEdgeIds,
    memberToClusterId,
    collapsedMemberToClusterId,
    collapsedMemberIds,
  };
}

/**
 * Maps raw search match node IDs onto visible canvas IDs by replacing any member
 * inside a collapsed cluster with its collapsed pill node ID.
 */
export function remapSearchMatchIds(
  searchMatchIds: ReadonlySet<string>,
  clusteredView: ClusteredView,
): Set<string> {
  if (clusteredView.collapsedCount === 0 || searchMatchIds.size === 0) {
    return new Set(searchMatchIds);
  }
  const out = new Set<string>();
  for (const id of searchMatchIds) {
    const cid = clusteredView.collapsedMemberToClusterId.get(id);
    if (cid) {
      out.add(`${CLUSTER_PILL_PREFIX}${cid}`);
    } else {
      out.add(id);
    }
  }
  return out;
}
