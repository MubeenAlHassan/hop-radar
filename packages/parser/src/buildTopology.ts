import { canonicalizeIp } from './cidr.js';
import {
  computeDisplayLabel,
  median,
  mergeHostnameEntries,
  type RawHost,
  type RawScanData,
} from './intermediate.js';
import type {
  AddressFamily,
  HopCountSource,
  HopEdge,
  HopEdgeKind,
  HostnameEntry,
  ParseWarning,
  RttDetails,
  RttSource,
  Scan,
  ScanSummary,
  TopologyNode,
  TraceHop,
  TraceRecord,
} from './types.js';

function emptyRttDetails(): RttDetails {
  return {
    probeMs: null,
    probeVarMs: null,
    timeoutMs: null,
    finalHopMs: null,
    transitMinMs: null,
    transitMedianMs: null,
    transitMaxMs: null,
    transitSamplesMs: [],
  };
}

function createOriginNode(): TopologyNode {
  return {
    id: 'origin',
    isOrigin: true,
    roles: { targetHost: false, transitRouter: false, silentHop: false },
    silentForTargetId: null,
    ip: null,
    addressFamily: null,
    displayLabel: 'Origin',
    hostnames: [],
    status: null,
    statusReason: null,
    statusReasonTtl: null,
    timedOut: false,
    mac: null,
    hopCount: 0,
    hopCountSource: 'origin',
    observedTtls: [0],
    rttMs: null,
    rttSource: 'none',
    rttDetails: emptyRttDetails(),
    ports: [],
    extraPorts: [],
    os: null,
    anomalies: {
      hasIntraTraceLoop: false,
      hasDuplicateTtl: false,
      hasIncompleteTrace: false,
    },
  };
}

interface EdgeAccumulator {
  id: string;
  sourceId: string;
  targetId: string;
  nonLoopKinds: Set<'trace' | 'gap' | 'inferred'>;
  hasLoop: boolean;
  targetHostIds: Set<string>;
  protocols: Map<string, { proto: string; port: number | null }>;
  rttSamplesMs: number[];
}

interface NodeTraceStats {
  ownTraceTtls: Set<number>;
  transitTtls: Set<number>;
  finalHopMs: number | null;
  transitSamplesMs: number[];
}

interface ResolvedTarget {
  canonicalIp: string;
  family: AddressFamily;
  nodeId: string;
  raw: RawHost;
  mac: { address: string; vendor: string | null } | null;
}

const EDGE_KIND_RANK: Record<'trace' | 'gap' | 'inferred', number> = {
  trace: 3,
  gap: 2,
  inferred: 1,
};

function selectPrimaryKind(nonLoopKinds: Set<'trace' | 'gap' | 'inferred'>): HopEdgeKind {
  if (nonLoopKinds.size === 0) return 'loop';
  let best: 'trace' | 'gap' | 'inferred' = 'inferred';
  for (const kind of nonLoopKinds) {
    if (EDGE_KIND_RANK[kind] > EDGE_KIND_RANK[best]) {
      best = kind;
    }
  }
  return best;
}

function resolveHostPrimaryIp(
  raw: RawHost,
  warnings: ParseWarning[],
): { canonicalIp: string; family: AddressFamily; mac: { address: string; vendor: string | null } | null } | null {
  let mac: { address: string; vendor: string | null } | null = null;
  let primary: { ip: string; family: AddressFamily } | null = null;

  for (const addr of raw.addresses) {
    if (addr.addrType === 'mac') {
      if (!mac) {
        mac = { address: addr.addr.toUpperCase(), vendor: addr.vendor };
      }
      continue;
    }
    const canon = canonicalizeIp(addr.addr);
    if (!canon) {
      warnings.push({
        code: 'INVALID_IP',
        message: `Skipping invalid IP address "${addr.addr}".`,
      });
      continue;
    }
    if (!primary) {
      primary = canon;
    }
  }

  if (!primary) return null;
  return { canonicalIp: primary.ip, family: primary.family, mac };
}

function roleRank(node: TopologyNode): number {
  if (node.isOrigin) return 0;
  if (node.roles.targetHost) return 1;
  if (node.roles.transitRouter) return 2;
  return 3;
}

export function buildTopology(raw: RawScanData): { scan: Scan; warnings: ParseWarning[] } {
  const warnings: ParseWarning[] = [...raw.warnings];
  const nodes = new Map<string, TopologyNode>();
  const traceStats = new Map<string, NodeTraceStats>();
  const edges = new Map<string, EdgeAccumulator>();
  const targetsById = new Map<string, ResolvedTarget>();
  const rawDistanceById = new Map<string, number | null>();
  const traces: TraceRecord[] = [];

  nodes.set('origin', createOriginNode());

  const getStats = (nodeId: string): NodeTraceStats => {
    let s = traceStats.get(nodeId);
    if (!s) {
      s = {
        ownTraceTtls: new Set(),
        transitTtls: new Set(),
        finalHopMs: null,
        transitSamplesMs: [],
      };
      traceStats.set(nodeId, s);
    }
    return s;
  };

  const ensureTransitNode = (canonicalIp: string, family: AddressFamily, hostname: string | null): TopologyNode => {
    const id = `ip:${canonicalIp}`;
    let node = nodes.get(id);
    if (!node) {
      const hostnames: HostnameEntry[] = hostname ? [{ name: hostname, type: 'PTR' }] : [];
      node = {
        id,
        isOrigin: false,
        roles: { targetHost: false, transitRouter: true, silentHop: false },
        silentForTargetId: null,
        ip: canonicalIp,
        addressFamily: family,
        displayLabel: computeDisplayLabel(hostnames, canonicalIp),
        hostnames,
        status: null,
        statusReason: null,
        statusReasonTtl: null,
        timedOut: false,
        mac: null,
        hopCount: null,
        hopCountSource: 'unknown',
        observedTtls: [],
        rttMs: null,
        rttSource: 'none',
        rttDetails: emptyRttDetails(),
        ports: [],
        extraPorts: [],
        os: null,
        anomalies: {
          hasIntraTraceLoop: false,
          hasDuplicateTtl: false,
          hasIncompleteTrace: false,
        },
      };
      nodes.set(id, node);
    } else {
      node.roles.transitRouter = true;
      if (hostname) {
        node.hostnames = mergeHostnameEntries(node.hostnames, [{ name: hostname, type: 'PTR' }]);
        node.displayLabel = computeDisplayLabel(node.hostnames, node.ip);
      }
    }
    return node;
  };

  const ensureSilentNode = (targetIp: string, targetNodeId: string, ttl: number): TopologyNode => {
    const id = `silent:${targetIp}:${ttl}`;
    let node = nodes.get(id);
    if (!node) {
      node = {
        id,
        isOrigin: false,
        roles: { targetHost: false, transitRouter: false, silentHop: true },
        silentForTargetId: targetNodeId,
        ip: null,
        addressFamily: null,
        displayLabel: `Silent hop ${ttl}`,
        hostnames: [],
        status: null,
        statusReason: null,
        statusReasonTtl: null,
        timedOut: false,
        mac: null,
        hopCount: ttl,
        hopCountSource: 'traceroute',
        observedTtls: [ttl],
        rttMs: null,
        rttSource: 'none',
        rttDetails: emptyRttDetails(),
        ports: [],
        extraPorts: [],
        os: null,
        anomalies: {
          hasIntraTraceLoop: false,
          hasDuplicateTtl: false,
          hasIncompleteTrace: false,
        },
      };
      nodes.set(id, node);
    }
    return node;
  };

  const addEdge = (
    sourceId: string,
    targetId: string,
    kind: 'trace' | 'gap' | 'inferred',
    isLoopTraversal: boolean,
    targetHostId: string,
    proto: string | null,
    port: number | null,
    rttMs: number | null,
  ) => {
    const id = `${sourceId}->${targetId}`;
    let acc = edges.get(id);
    if (!acc) {
      acc = {
        id,
        sourceId,
        targetId,
        nonLoopKinds: new Set(),
        hasLoop: false,
        targetHostIds: new Set(),
        protocols: new Map(),
        rttSamplesMs: [],
      };
      edges.set(id, acc);
    }
    if (isLoopTraversal) {
      acc.hasLoop = true;
    } else {
      acc.nonLoopKinds.add(kind);
    }
    acc.targetHostIds.add(targetHostId);
    if (proto !== null) {
      const pKey = `${proto}:${port ?? ''}`;
      if (!acc.protocols.has(pKey)) {
        acc.protocols.set(pKey, { proto, port });
      }
    }
    if ((kind === 'trace' || isLoopTraversal) && rttMs !== null) {
      acc.rttSamplesMs.push(rttMs);
    }
  };

  // Pass 1: Materialize all Target Host nodes
  for (const rawHost of raw.hosts) {
    const resolved = resolveHostPrimaryIp(rawHost, warnings);
    if (!resolved) {
      warnings.push({
        code: 'SKIPPED_HOST_LINE',
        message: 'Skipped host entry with no valid IPv4 or IPv6 address.',
      });
      continue;
    }

    const nodeId = `ip:${resolved.canonicalIp}`;
    const existing = nodes.get(nodeId);
    if (!existing) {
      const node: TopologyNode = {
        id: nodeId,
        isOrigin: false,
        roles: { targetHost: true, transitRouter: false, silentHop: false },
        silentForTargetId: null,
        ip: resolved.canonicalIp,
        addressFamily: resolved.family,
        displayLabel: computeDisplayLabel(rawHost.hostnames, resolved.canonicalIp),
        hostnames: mergeHostnameEntries([], rawHost.hostnames),
        status: rawHost.status,
        statusReason: rawHost.statusReason,
        statusReasonTtl: rawHost.statusReasonTtl,
        timedOut: rawHost.timedOut,
        mac: resolved.mac,
        hopCount: null,
        hopCountSource: 'unknown',
        observedTtls: [],
        rttMs: null,
        rttSource: 'none',
        rttDetails: {
          ...emptyRttDetails(),
          probeMs: rawHost.probeMs,
          probeVarMs: rawHost.probeVarMs,
          timeoutMs: rawHost.timeoutMs,
        },
        ports: rawHost.ports,
        extraPorts: rawHost.extraPorts,
        os: rawHost.os,
        anomalies: {
          hasIntraTraceLoop: false,
          hasDuplicateTtl: false,
          hasIncompleteTrace: false,
        },
      };
      nodes.set(nodeId, node);
      rawDistanceById.set(nodeId, rawHost.distance);
      targetsById.set(nodeId, {
        canonicalIp: resolved.canonicalIp,
        family: resolved.family,
        nodeId,
        raw: rawHost,
        mac: resolved.mac,
      });
    } else {
      // Duplicate target entry for same canonical IP: merge non-destructively
      existing.hostnames = mergeHostnameEntries(existing.hostnames, rawHost.hostnames);
      existing.displayLabel = computeDisplayLabel(existing.hostnames, existing.ip);
      if (!existing.mac && resolved.mac) existing.mac = resolved.mac;
      if (existing.rttDetails.probeMs === null && rawHost.probeMs !== null) {
        existing.rttDetails.probeMs = rawHost.probeMs;
        existing.rttDetails.probeVarMs = rawHost.probeVarMs;
        existing.rttDetails.timeoutMs = rawHost.timeoutMs;
      }
      if (existing.ports.length === 0 && rawHost.ports.length > 0) existing.ports = rawHost.ports;
      if (existing.extraPorts.length === 0 && rawHost.extraPorts.length > 0) {
        existing.extraPorts = rawHost.extraPorts;
      }
      if (!existing.os && rawHost.os) existing.os = rawHost.os;
      if (rawDistanceById.get(nodeId) === null && rawHost.distance !== null) {
        rawDistanceById.set(nodeId, rawHost.distance);
      }
      const prev = targetsById.get(nodeId);
      if (prev && !prev.raw.trace && rawHost.trace) {
        prev.raw = { ...prev.raw, trace: rawHost.trace };
      }
    }
  }

  // Track which target hosts got reached by their own trace
  const targetTraceReached = new Map<string, boolean>();
  const targetShortTraceLastIds = new Map<string, string[]>();

  // Pass 2: Process traces deterministically in sorted target ID order
  const sortedTargetIds = [...targetsById.keys()].sort();
  for (const targetId of sortedTargetIds) {
    const target = targetsById.get(targetId)!;
    const rawTrace = target.raw.trace;
    if (!rawTrace) continue;

    const targetNode = nodes.get(targetId)!;

    // Collect valid responsive hops grouped by TTL (preserving raw order within each TTL)
    const responsiveByTtl = new Map<
      number,
      Array<{ ttl: number; ip: string; family: AddressFamily; hostname: string | null; rttMs: number | null }>
    >();

    for (const hop of rawTrace.hops) {
      if (hop.ttl <= 0) continue;
      if (hop.isSilent || hop.ip === null) continue;
      const canon = canonicalizeIp(hop.ip);
      if (!canon) {
        warnings.push({
          code: 'INVALID_IP',
          message: `Skipping trace hop with invalid IP "${hop.ip}" at TTL ${hop.ttl}.`,
          hostIp: target.canonicalIp,
        });
        continue;
      }
      let bucket = responsiveByTtl.get(hop.ttl);
      if (!bucket) {
        bucket = [];
        responsiveByTtl.set(hop.ttl, bucket);
      }
      bucket.push({
        ttl: hop.ttl,
        ip: canon.ip,
        family: canon.family,
        hostname: hop.hostname,
        rttMs: hop.rttMs,
      });
    }

    const responsiveTtls = [...responsiveByTtl.keys()].sort((a, b) => a - b);
    const maxResponsiveTtl = responsiveTtls.length > 0 ? responsiveTtls[responsiveTtls.length - 1] : 0;

    // Zero responsive hops safeguard: emit NO Silent Hops, record empty trace
    if (maxResponsiveTtl === 0) {
      targetNode.anomalies.hasIncompleteTrace = rawTrace.incomplete;
      traces.push({
        targetHostId: targetId,
        proto: rawTrace.proto,
        port: rawTrace.port,
        hops: [],
        hasIntraTraceLoop: false,
        hasDuplicateTtl: false,
        hasIncompleteTrace: rawTrace.incomplete,
      });
      targetTraceReached.set(targetId, false);
      continue;
    }

    let hasDuplicateTtl = false;
    let hasIntraTraceLoop = false;
    const seenIpsInTrace = new Set<string>();
    const traceHops: TraceHop[] = [];
    let targetSeenInOwnTrace = false;

    interface LayerEntry {
      nodeId: string;
      isSilent: boolean;
      isLoop: boolean;
      rttMs: number | null;
    }

    let prevLayer: LayerEntry[] = [
      { nodeId: 'origin', isSilent: false, isLoop: false, rttMs: null },
    ];

    for (let ttl = 1; ttl <= maxResponsiveTtl; ttl++) {
      const bucket = responsiveByTtl.get(ttl);
      const currentLayer: LayerEntry[] = [];

      if (!bucket || bucket.length === 0) {
        // Per-branch Silent Hop strictly between origin and maxResponsiveTtl
        const silentNode = ensureSilentNode(target.canonicalIp, targetId, ttl);
        currentLayer.push({ nodeId: silentNode.id, isSilent: true, isLoop: false, rttMs: null });
        traceHops.push({
          ttl,
          nodeId: silentNode.id,
          ip: null,
          hostname: null,
          rttMs: null,
          isSilent: true,
          isLoop: false,
        });
      } else {
        if (bucket.length > 1) {
          hasDuplicateTtl = true;
          warnings.push({
            code: 'DUPLICATE_TTL',
            message: `Trace for ${target.canonicalIp} has ${bucket.length} responsive hops at TTL ${ttl}.`,
            hostIp: target.canonicalIp,
          });
        }

        const newIpsAtTtl: string[] = [];
        const seenInBucket = new Set<string>();
        for (const hop of bucket) {
          const isLoop = seenIpsInTrace.has(hop.ip) || seenInBucket.has(hop.ip);
          seenInBucket.add(hop.ip);
          if (isLoop) {
            hasIntraTraceLoop = true;
            warnings.push({
              code: 'INTRA_TRACE_LOOP',
              message: `Intra-trace routing loop detected for ${target.canonicalIp}: ${hop.ip} repeated at TTL ${ttl}.`,
              hostIp: target.canonicalIp,
            });
          } else {
            newIpsAtTtl.push(hop.ip);
          }

          const hopNodeId = `ip:${hop.ip}`;
          const stats = getStats(hopNodeId);
          if (hop.ip === target.canonicalIp) {
            targetSeenInOwnTrace = true;
            stats.ownTraceTtls.add(ttl);
            if (hop.rttMs !== null) {
              stats.finalHopMs = hop.rttMs;
            }
            // Also preserve hostname if target didn't have it
            if (hop.hostname) {
              targetNode.hostnames = mergeHostnameEntries(targetNode.hostnames, [
                { name: hop.hostname, type: 'PTR' },
              ]);
              targetNode.displayLabel = computeDisplayLabel(targetNode.hostnames, targetNode.ip);
            }
          } else {
            const routerNode = ensureTransitNode(hop.ip, hop.family, hop.hostname);
            stats.transitTtls.add(ttl);
            if (hop.rttMs !== null) {
              stats.transitSamplesMs.push(hop.rttMs);
            }
            if (isLoop) {
              routerNode.anomalies.hasIntraTraceLoop = true;
            }
          }

          currentLayer.push({
            nodeId: hopNodeId,
            isSilent: false,
            isLoop,
            rttMs: hop.rttMs,
          });
          traceHops.push({
            ttl,
            nodeId: hopNodeId,
            ip: hop.ip,
            hostname: hop.hostname,
            rttMs: hop.rttMs,
            isSilent: false,
            isLoop,
          });
        }

        // Wait to add IPs from this TTL into seenIpsInTrace until after processing
        // all entries in this TTL bucket so duplicate TTL ECMP hops aren't false loops
        // unless the same IP literally appears twice at the same TTL (checked above).
        for (const ip of newIpsAtTtl) {
          seenIpsInTrace.add(ip);
        }
      }

      // Connect every node in prevLayer -> every node in currentLayer
      for (const src of prevLayer) {
        for (const dst of currentLayer) {
          if (src.isSilent || dst.isSilent) {
            addEdge(src.nodeId, dst.nodeId, 'gap', false, targetId, rawTrace.proto, rawTrace.port, null);
          } else {
            addEdge(
              src.nodeId,
              dst.nodeId,
              'trace',
              dst.isLoop,
              targetId,
              rawTrace.proto,
              rawTrace.port,
              dst.rttMs,
            );
          }
        }
      }

      prevLayer = currentLayer;
    }

    const hasIncompleteTrace = rawTrace.incomplete || !targetSeenInOwnTrace;
    if (hasIntraTraceLoop) targetNode.anomalies.hasIntraTraceLoop = true;
    if (hasDuplicateTtl) targetNode.anomalies.hasDuplicateTtl = true;
    if (hasIncompleteTrace) targetNode.anomalies.hasIncompleteTrace = true;

    targetTraceReached.set(targetId, targetSeenInOwnTrace);
    if (!targetSeenInOwnTrace) {
      targetShortTraceLastIds.set(
        targetId,
        prevLayer.map((e) => e.nodeId),
      );
    }

    traces.push({
      targetHostId: targetId,
      proto: rawTrace.proto,
      port: rawTrace.port,
      hops: traceHops,
      hasIntraTraceLoop,
      hasDuplicateTtl,
      hasIncompleteTrace,
    });
  }

  // Pass 3: Resolve hopCount, hopCountSource, observedTtls, rttMs, rttSource, rttDetails
  for (const [nodeId, node] of nodes) {
    if (node.isOrigin || node.roles.silentHop) continue;

    const stats = traceStats.get(nodeId);
    const allTtls = new Set<number>();
    if (stats) {
      for (const t of stats.ownTraceTtls) allTtls.add(t);
      for (const t of stats.transitTtls) allTtls.add(t);
    }
    node.observedTtls = [...allTtls].sort((a, b) => a - b);

    // Hop Count fallback chain with provenance
    const rawDistance = rawDistanceById.get(nodeId) ?? null;
    let hopCount: number | null = null;
    let hopCountSource: HopCountSource = 'unknown';

    if (node.roles.targetHost && (node.statusReason === 'localhost-response' || rawDistance === 0)) {
      hopCount = 0;
      hopCountSource = 'localhost';
    } else if (node.roles.transitRouter && stats && stats.transitTtls.size > 0) {
      // Shared transit router (or pure transit router): min observed TTL across all observations
      hopCount = Math.min(...node.observedTtls);
      hopCountSource = 'traceroute';
    } else if (stats && stats.ownTraceTtls.size > 0) {
      // Pure Target Host safeguard: ONLY use traceroute hop index when own IP appeared in own trace
      hopCount = Math.min(...stats.ownTraceTtls);
      hopCountSource = 'traceroute';
    } else if (rawDistance !== null && rawDistance > 0) {
      hopCount = rawDistance;
      hopCountSource = 'distance';
    } else if (node.mac !== null) {
      hopCount = 1;
      hopCountSource = 'mac';
    } else {
      hopCount = null;
      hopCountSource = 'unknown';
    }

    node.hopCount = hopCount;
    node.hopCountSource = hopCountSource;

    // RTT normalization & precedence: host-probe -> final-hop -> transit-median -> none
    if (stats) {
      node.rttDetails.finalHopMs = stats.finalHopMs;
      if (stats.transitSamplesMs.length > 0) {
        const sorted = [...stats.transitSamplesMs].sort((a, b) => a - b);
        node.rttDetails.transitSamplesMs = sorted;
        node.rttDetails.transitMinMs = sorted[0];
        node.rttDetails.transitMaxMs = sorted[sorted.length - 1];
        node.rttDetails.transitMedianMs = median(sorted);
      }
    }

    let rttMs: number | null = null;
    let rttSource: RttSource = 'none';
    if (node.rttDetails.probeMs !== null) {
      rttMs = node.rttDetails.probeMs;
      rttSource = 'host-probe';
    } else if (node.rttDetails.finalHopMs !== null) {
      rttMs = node.rttDetails.finalHopMs;
      rttSource = 'final-hop';
    } else if (node.rttDetails.transitMedianMs !== null) {
      rttMs = node.rttDetails.transitMedianMs;
      rttSource = 'transit-median';
    }
    node.rttMs = rttMs;
    node.rttSource = rttSource;
  }

  // Pass 4: Add inferred edges for short traces and non-traced targets with distance/mac
  const nodesWithIncomingEdge = new Set<string>();
  for (const edge of edges.values()) {
    nodesWithIncomingEdge.add(edge.targetId);
  }

  for (const targetId of sortedTargetIds) {
    const node = nodes.get(targetId)!;
    // Loopback (hopCount 0) must NEVER have a self-edge to origin
    if (node.hopCount === 0) continue;

    const shortLastIds = targetShortTraceLastIds.get(targetId);
    if (shortLastIds && shortLastIds.length > 0) {
      const target = targetsById.get(targetId)!;
      const proto = target.raw.trace?.proto ?? null;
      const port = target.raw.trace?.port ?? null;
      for (const lastId of shortLastIds) {
        if (lastId === targetId) continue;
        addEdge(lastId, targetId, 'inferred', false, targetId, proto, port, null);
        nodesWithIncomingEdge.add(targetId);
      }
      continue;
    }

    // No trace or zero responsive hops: inferred edge from Origin ONLY if distance or mac resolved
    if (
      !nodesWithIncomingEdge.has(targetId) &&
      (node.hopCountSource === 'distance' || node.hopCountSource === 'mac')
    ) {
      addEdge('origin', targetId, 'inferred', false, targetId, null, null, null);
      nodesWithIncomingEdge.add(targetId);
    }
  }

  // Materialize plain JSON nodes, edges, orders, and summary
  const nodeOrder = [...nodes.keys()].sort((a, b) => {
    const na = nodes.get(a)!;
    const nb = nodes.get(b)!;
    if (na.isOrigin !== nb.isOrigin) return na.isOrigin ? -1 : 1;
    const ha = na.hopCount ?? Number.MAX_SAFE_INTEGER;
    const hb = nb.hopCount ?? Number.MAX_SAFE_INTEGER;
    if (ha !== hb) return ha - hb;
    const ra = roleRank(na);
    const rb = roleRank(nb);
    if (ra !== rb) return ra - rb;
    return a.localeCompare(b);
  });

  const plainNodes: Record<string, TopologyNode> = {};
  const summary: ScanSummary = {
    up: 0,
    down: 0,
    unknown: 0,
    skipped: 0,
    total: 0,
    transitRouters: 0,
    silentHops: 0,
    edges: 0,
  };

  for (const id of nodeOrder) {
    const node = nodes.get(id)!;
    plainNodes[id] = node;
    if (node.roles.targetHost) {
      summary.total += 1;
      if (node.status === 'up') summary.up += 1;
      else if (node.status === 'down') summary.down += 1;
      else if (node.status === 'skipped') summary.skipped += 1;
      else summary.unknown += 1;
    }
    if (node.roles.transitRouter) {
      summary.transitRouters += 1;
    }
    if (node.roles.silentHop) {
      summary.silentHops += 1;
    }
  }

  const edgeOrder = [...edges.keys()].sort((a, b) => a.localeCompare(b));
  const plainEdges: Record<string, HopEdge> = {};
  for (const id of edgeOrder) {
    const acc = edges.get(id)!;
    const sortedSamples = [...acc.rttSamplesMs].sort((a, b) => a - b);
    const sortedProtocols = [...acc.protocols.values()].sort((a, b) => {
      const pCmp = a.proto.localeCompare(b.proto);
      if (pCmp !== 0) return pCmp;
      return (a.port ?? -1) - (b.port ?? -1);
    });
    plainEdges[id] = {
      id: acc.id,
      sourceId: acc.sourceId,
      targetId: acc.targetId,
      kind: selectPrimaryKind(acc.nonLoopKinds),
      hasLoop: acc.hasLoop,
      targetHostIds: [...acc.targetHostIds].sort((a, b) => a.localeCompare(b)),
      protocols: sortedProtocols,
      rttSamplesMs: sortedSamples,
      medianRttMs: median(sortedSamples),
    };
  }
  summary.edges = edgeOrder.length;

  const scan: Scan = {
    schemaVersion: 1,
    metadata: {
      sourceFormat: raw.sourceFormat,
      scannerVersion: raw.scannerVersion,
      xmlOutputVersion: raw.xmlOutputVersion,
      args: raw.args,
      startedAt: raw.startedAt,
      finishedAt: raw.finishedAt,
      elapsedSec: raw.elapsedSec,
      complete: raw.complete,
      exitStatus: raw.exitStatus,
      errorMessage: raw.errorMessage,
      summary,
    },
    originId: 'origin',
    nodes: plainNodes,
    nodeOrder,
    edges: plainEdges,
    edgeOrder,
    traces,
  };

  return { scan, warnings };
}
