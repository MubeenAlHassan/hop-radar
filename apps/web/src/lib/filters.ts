import { matchesCidr, parseCidr, type ParsedCidr } from '@hop-radar/parser';
import type { HopEdge, HostStatus, Scan, TopologyNode } from '@hop-radar/parser';

export type FilterMode = 'dim' | 'hide';

export const ALL_HOST_STATUSES: HostStatus[] = ['up', 'down', 'unknown', 'skipped'];

export interface FilterState {
  minRtt: number | null;
  maxRtt: number | null;
  includeNoRtt: boolean;
  minHop: number | null;
  maxHop: number | null;
  includeUnplaced: boolean;
  cidrText: string;
  activeCidr: ParsedCidr | null;
  cidrError: string | null;
  statuses: Record<HostStatus, boolean>;
  showSilentHops: boolean;
  mode: FilterMode;
}

export function createDefaultFilters(): FilterState {
  return {
    minRtt: null,
    maxRtt: null,
    includeNoRtt: true,
    minHop: null,
    maxHop: null,
    includeUnplaced: true,
    cidrText: '',
    activeCidr: null,
    cidrError: null,
    statuses: {
      up: true,
      down: true,
      unknown: true,
      skipped: true,
    },
    showSilentHops: true,
    mode: 'dim',
  };
}

/**
 * Non-destructive CIDR input handler:
 * - Empty text clears activeCidr and cidrError
 * - Valid IPv4/IPv6 CIDR (or bare IP treated as /32 or /128) activates filter
 * - Partial/invalid input KEEPS previous valid activeCidr and surfaces inline error
 */
export function applyCidrInput(state: FilterState, rawText: string): FilterState {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return {
      ...state,
      cidrText: rawText,
      activeCidr: null,
      cidrError: null,
    };
  }
  const parsed = parseCidr(trimmed);
  if (parsed.ok) {
    return {
      ...state,
      cidrText: rawText,
      activeCidr: parsed.cidr,
      cidrError: null,
    };
  }
  return {
    ...state,
    cidrText: rawText,
    cidrError: parsed.error,
  };
}

export function hasActiveFilters(filters: FilterState): boolean {
  if (filters.minRtt !== null || filters.maxRtt !== null) return true;
  if (!filters.includeNoRtt) return true;
  if (filters.minHop !== null || filters.maxHop !== null) return true;
  if (!filters.includeUnplaced) return true;
  if (filters.activeCidr !== null) return true;
  if (!filters.showSilentHops) return true;
  for (const s of ALL_HOST_STATUSES) {
    if (!filters.statuses[s]) return true;
  }
  return false;
}

export function describeActiveFilters(filters: FilterState): string[] {
  const parts: string[] = [];
  if (filters.minRtt !== null || filters.maxRtt !== null) {
    const lo = filters.minRtt !== null ? `${filters.minRtt}` : '0';
    const hi = filters.maxRtt !== null ? `${filters.maxRtt}` : '∞';
    parts.push(`RTT ${lo}–${hi} ms`);
  }
  if (!filters.includeNoRtt) parts.push('Exclude No RTT');
  if (filters.minHop !== null || filters.maxHop !== null) {
    const lo = filters.minHop !== null ? `${filters.minHop}` : '0';
    const hi = filters.maxHop !== null ? `${filters.maxHop}` : '∞';
    parts.push(`Hop ${lo}–${hi}`);
  }
  if (!filters.includeUnplaced) parts.push('Exclude Unplaced');
  if (filters.activeCidr) parts.push(`CIDR ${filters.activeCidr.normalized}`);
  const disabledStatuses = ALL_HOST_STATUSES.filter((s) => !filters.statuses[s]);
  if (disabledStatuses.length > 0) {
    parts.push(`Hide status: ${disabledStatuses.join(', ')}`);
  }
  if (!filters.showSilentHops) parts.push('Silent hops bridged');
  if (parts.length > 0) {
    parts.push(`Mode: ${filters.mode}`);
  }
  return parts;
}

export interface FilterEvaluation {
  matchedNodeIds: Set<string>;
  structuralNodeIds: Set<string>;
  visibleNodeIds: Set<string>;
  dimmedNodeIds: Set<string>;
  visibleEdges: HopEdge[];
  dimmedEdgeIds: Set<string>;
  syntheticGapEdges: HopEdge[];
}

function nodeMatchesDirectFilters(node: TopologyNode, filters: FilterState): boolean {
  if (node.isOrigin) return true;
  if (node.roles.silentHop) return false; // Kept structurally when needed

  // Status filter applies to Target Host nodes
  if (node.roles.targetHost && node.status !== null) {
    if (!filters.statuses[node.status]) return false;
  }

  // RTT filter
  if (node.rttMs === null || !Number.isFinite(node.rttMs)) {
    if (!filters.includeNoRtt) return false;
  } else {
    if (filters.minRtt !== null && node.rttMs < filters.minRtt) return false;
    if (filters.maxRtt !== null && node.rttMs > filters.maxRtt) return false;
  }

  // Hop filter
  if (node.hopCount === null || !Number.isFinite(node.hopCount)) {
    if (!filters.includeUnplaced) return false;
  } else {
    if (filters.minHop !== null && node.hopCount < filters.minHop) return false;
    if (filters.maxHop !== null && node.hopCount > filters.maxHop) return false;
  }

  // CIDR filter (non-destructive, uses activeCidr only)
  if (filters.activeCidr !== null) {
    if (!matchesCidr(node.ip, filters.activeCidr)) return false;
  }

  return true;
}

/**
 * Evaluates active filters with path integrity and silent-hop `'gap'` bridging.
 * - Origin is always visible and un-dimmed
 * - Ancestor Transit Routers (and Silent Hops when showSilentHops is on) along paths to
 *   matching nodes remain structurally connected & un-dimmed
 * - When showSilentHops is false, hides Silent Hops and emits synthetic muted dashed 'gap' edges
 */
export function evaluateFilters(scan: Scan, filters: FilterState): FilterEvaluation {
  const matchedNodeIds = new Set<string>([scan.originId]);
  const structuralNodeIds = new Set<string>([scan.originId]);

  for (const id of scan.nodeOrder) {
    const node = scan.nodes[id];
    if (!node) continue;
    if (nodeMatchesDirectFilters(node, filters)) {
      matchedNodeIds.add(id);
    }
  }

  // Build parent lookup from traces (primary) and edges (secondary)
  const parentsByNode = new Map<string, Set<string>>();
  const addParent = (childId: string, parentId: string) => {
    if (childId === parentId) return;
    let s = parentsByNode.get(childId);
    if (!s) {
      s = new Set();
      parentsByNode.set(childId, s);
    }
    s.add(parentId);
  };

  for (const trace of scan.traces) {
    let prev: string = scan.originId;
    for (const hop of trace.hops) {
      if (scan.nodes[hop.nodeId]) {
        addParent(hop.nodeId, prev);
        prev = hop.nodeId;
      }
    }
  }
  for (const edgeId of scan.edgeOrder) {
    const edge = scan.edges[edgeId];
    if (edge && scan.nodes[edge.sourceId] && scan.nodes[edge.targetId]) {
      addParent(edge.targetId, edge.sourceId);
    }
  }

  // Keep ancestors structurally connected for every matched node
  const walkStack = [...matchedNodeIds];
  const walked = new Set<string>(matchedNodeIds);
  while (walkStack.length > 0) {
    const curr = walkStack.pop()!;
    const parents = parentsByNode.get(curr);
    if (!parents) continue;
    for (const p of parents) {
      const pNode = scan.nodes[p];
      if (!pNode) continue;
      if (pNode.roles.silentHop && !filters.showSilentHops) {
        // Still traverse through the hidden silent hop to keep upstream routers connected!
        if (!walked.has(p)) {
          walked.add(p);
          walkStack.push(p);
        }
        continue;
      }
      structuralNodeIds.add(p);
      if (!walked.has(p)) {
        walked.add(p);
        walkStack.push(p);
      }
    }
  }

  // In Dim mode, silent hops are kept visible (when showSilentHops=true) so topology stays faithful
  const activeKeepIds = new Set<string>([...matchedNodeIds, ...structuralNodeIds]);

  const visibleNodeIds = new Set<string>();
  const dimmedNodeIds = new Set<string>();

  for (const id of scan.nodeOrder) {
    const node = scan.nodes[id];
    if (!node) continue;
    if (node.roles.silentHop && !filters.showSilentHops) {
      continue;
    }
    if (filters.mode === 'hide') {
      if (activeKeepIds.has(id)) {
        visibleNodeIds.add(id);
      }
    } else {
      visibleNodeIds.add(id);
      if (!activeKeepIds.has(id)) {
        dimmedNodeIds.add(id);
      }
    }
  }

  // Build synthetic 'gap' edges when showSilentHops is disabled
  const syntheticGapEdges: HopEdge[] = [];
  if (!filters.showSilentHops) {
    const seenPairs = new Set<string>();
    for (const trace of scan.traces) {
      let lastVisibleId: string = scan.originId;
      let passedHiddenSilent = false;
      for (const hop of trace.hops) {
        const node = scan.nodes[hop.nodeId];
        if (!node) continue;
        if (node.roles.silentHop) {
          passedHiddenSilent = true;
          continue;
        }
        if (passedHiddenSilent && lastVisibleId !== hop.nodeId) {
          if (visibleNodeIds.has(lastVisibleId) && visibleNodeIds.has(hop.nodeId)) {
            const pairKey = `${lastVisibleId}->${hop.nodeId}`;
            if (!seenPairs.has(pairKey)) {
              seenPairs.add(pairKey);
              syntheticGapEdges.push({
                id: `synthetic-gap:${pairKey}`,
                sourceId: lastVisibleId,
                targetId: hop.nodeId,
                kind: 'gap',
                hasLoop: false,
                targetHostIds: [trace.targetHostId],
                protocols: trace.proto ? [{ proto: trace.proto, port: trace.port }] : [],
                rttSamplesMs: hop.rttMs !== null ? [hop.rttMs] : [],
                medianRttMs: hop.rttMs,
              });
            }
          }
        }
        lastVisibleId = hop.nodeId;
        passedHiddenSilent = false;
      }
    }
  }

  const visibleEdges: HopEdge[] = [];
  const dimmedEdgeIds = new Set<string>();

  for (const edgeId of scan.edgeOrder) {
    const edge = scan.edges[edgeId];
    if (!edge) continue;
    if (!visibleNodeIds.has(edge.sourceId) || !visibleNodeIds.has(edge.targetId)) {
      continue;
    }
    visibleEdges.push(edge);
    if (
      filters.mode === 'dim' &&
      (dimmedNodeIds.has(edge.sourceId) || dimmedNodeIds.has(edge.targetId))
    ) {
      dimmedEdgeIds.add(edge.id);
    }
  }

  // Dim synthetic gap edges in Dim mode when either endpoint is dimmed
  if (filters.mode === 'dim') {
    for (const ge of syntheticGapEdges) {
      if (dimmedNodeIds.has(ge.sourceId) || dimmedNodeIds.has(ge.targetId)) {
        dimmedEdgeIds.add(ge.id);
      }
    }
  }

  return {
    matchedNodeIds,
    structuralNodeIds,
    visibleNodeIds,
    dimmedNodeIds,
    visibleEdges,
    dimmedEdgeIds,
    syntheticGapEdges,
  };
}

export interface SearchMatch {
  nodeId: string;
  label: string;
  ip: string | null;
  matchedField: string;
  isHidden: boolean;
  isDimmed: boolean;
}

/**
 * Case-insensitive substring search across:
 * ip, displayLabel, hostnames[], mac.address, mac.vendor,
 * ports (portId, service, product), and os.matches[].name.
 */
export function searchNodes(
  scan: Scan,
  query: string,
  filterEval?: FilterEvaluation,
): SearchMatch[] {
  const q = query.trim().toLowerCase();
  if (!q) return [];

  const matches: SearchMatch[] = [];
  for (const id of scan.nodeOrder) {
    const node = scan.nodes[id];
    if (!node) continue;
    let matchedField: string | null = null;

    if (node.displayLabel && node.displayLabel.toLowerCase().includes(q)) {
      matchedField = 'label';
    } else if (node.ip && node.ip.toLowerCase().includes(q)) {
      matchedField = 'ip';
    } else if (node.hostnames.some((h) => h.name.toLowerCase().includes(q))) {
      matchedField = 'hostname';
    } else if (node.mac?.address.toLowerCase().includes(q)) {
      matchedField = 'mac';
    } else if (node.mac?.vendor && node.mac.vendor.toLowerCase().includes(q)) {
      matchedField = 'vendor';
    } else if (
      node.ports.some(
        (p) =>
          String(p.portId).includes(q) ||
          (p.service?.toLowerCase().includes(q) ?? false) ||
          (p.product?.toLowerCase().includes(q) ?? false),
      )
    ) {
      matchedField = 'port';
    } else if (node.os?.matches.some((m) => m.name.toLowerCase().includes(q))) {
      matchedField = 'os';
    }

    if (matchedField) {
      matches.push({
        nodeId: id,
        label: node.displayLabel || node.ip || id,
        ip: node.ip,
        matchedField,
        isHidden: filterEval ? !filterEval.visibleNodeIds.has(id) : false,
        isDimmed: filterEval ? filterEval.dimmedNodeIds.has(id) : false,
      });
    }
  }

  return matches.sort((a, b) => {
    // Visible matches first, then alphabetical
    if (a.isHidden !== b.isHidden) return a.isHidden ? 1 : -1;
    return a.label.localeCompare(b.label);
  });
}

export interface HighlightSubgraph {
  nodeIds: Set<string>;
  edgeIds: Set<string>;
}

/**
 * Computes the highlight subgraph for a focused node:
 * - Ancestor path(s) back to Origin
 * - If focused node is a Transit Router, also includes downstream traversing edges & targets
 */
export function computeHighlightSubgraph(
  scan: Scan,
  focusNodeId: string | null,
  syntheticGapEdges: HopEdge[] = [],
): HighlightSubgraph {
  const nodeIds = new Set<string>();
  const edgeIds = new Set<string>();
  if (!focusNodeId || !scan.nodes[focusNodeId]) return { nodeIds, edgeIds };

  const focusNode = scan.nodes[focusNodeId];
  nodeIds.add(focusNodeId);
  nodeIds.add(scan.originId);

  const allEdges = [
    ...scan.edgeOrder.map((id) => scan.edges[id]).filter((e): e is HopEdge => Boolean(e)),
    ...syntheticGapEdges,
  ];

  // Reverse adjacency for ancestor walk back to Origin
  const incoming = new Map<string, HopEdge[]>();
  const outgoing = new Map<string, HopEdge[]>();
  for (const edge of allEdges) {
    let inc = incoming.get(edge.targetId);
    if (!inc) {
      inc = [];
      incoming.set(edge.targetId, inc);
    }
    inc.push(edge);

    let out = outgoing.get(edge.sourceId);
    if (!out) {
      out = [];
      outgoing.set(edge.sourceId, out);
    }
    out.push(edge);
  }

  // Ancestor walk back to Origin
  const upQueue = [focusNodeId];
  const upSeen = new Set<string>([focusNodeId]);
  while (upQueue.length > 0) {
    const curr = upQueue.shift()!;
    const incEdges = incoming.get(curr) ?? [];
    for (const e of incEdges) {
      edgeIds.add(e.id);
      nodeIds.add(e.sourceId);
      if (!upSeen.has(e.sourceId)) {
        upSeen.add(e.sourceId);
        upQueue.push(e.sourceId);
      }
    }
  }

  // Downstream traversing edges & targets when focusing a Transit Router
  if (focusNode.roles.transitRouter) {
    const downQueue = [focusNodeId];
    const downSeen = new Set<string>([focusNodeId]);
    while (downQueue.length > 0) {
      const curr = downQueue.shift()!;
      const outEdges = outgoing.get(curr) ?? [];
      for (const e of outEdges) {
        edgeIds.add(e.id);
        nodeIds.add(e.targetId);
        if (!downSeen.has(e.targetId)) {
          downSeen.add(e.targetId);
          downQueue.push(e.targetId);
        }
      }
    }
  }

  return { nodeIds, edgeIds };
}

/**
 * Returns traversing target host node IDs for a Transit Router node.
 */
export function getTraversingTargetIds(scan: Scan, routerNodeId: string): string[] {
  const ids = new Set<string>();
  for (const trace of scan.traces) {
    if (trace.targetHostId === routerNodeId) continue;
    if (trace.hops.some((h) => h.nodeId === routerNodeId)) {
      if (scan.nodes[trace.targetHostId]) {
        ids.add(trace.targetHostId);
      }
    }
  }
  return [...ids].sort((a, b) => {
    const na = scan.nodes[a];
    const nb = scan.nodes[b];
    return (na?.displayLabel ?? a).localeCompare(nb?.displayLabel ?? b);
  });
}
