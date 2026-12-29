import type {
  HopEdge,
  Scan,
  TopologyNode,
  TraceRecord,
} from '@hop-radar/parser';

export function makeNode(overrides: Partial<TopologyNode> & { id: string }): TopologyNode {
  const isOrigin = overrides.isOrigin ?? overrides.id === 'origin';
  return {
    isOrigin,
    roles: overrides.roles ?? {
      targetHost: !isOrigin,
      transitRouter: false,
      silentHop: false,
    },
    silentForTargetId: null,
    ip: isOrigin ? null : '192.0.2.1',
    addressFamily: isOrigin ? null : 'ipv4',
    displayLabel: overrides.displayLabel ?? (isOrigin ? 'Origin' : overrides.id),
    hostnames: [],
    status: isOrigin ? null : 'up',
    statusReason: null,
    statusReasonTtl: null,
    timedOut: false,
    mac: null,
    hopCount: isOrigin ? 0 : 1,
    hopCountSource: isOrigin ? 'origin' : 'traceroute',
    observedTtls: isOrigin ? [] : [1],
    rttMs: isOrigin ? null : 10,
    rttSource: isOrigin ? 'none' : 'host-probe',
    rttDetails: {
      probeMs: null,
      probeVarMs: null,
      timeoutMs: null,
      finalHopMs: null,
      transitMinMs: null,
      transitMedianMs: null,
      transitMaxMs: null,
      transitSamplesMs: [],
    },
    ports: [],
    extraPorts: [],
    os: null,
    anomalies: {
      hasIntraTraceLoop: false,
      hasDuplicateTtl: false,
      hasIncompleteTrace: false,
    },
    ...overrides,
  };
}

export function makeEdge(
  sourceId: string,
  targetId: string,
  overrides: Partial<HopEdge> = {},
): HopEdge {
  return {
    id: overrides.id ?? `${sourceId}->${targetId}`,
    sourceId,
    targetId,
    kind: overrides.kind ?? 'trace',
    hasLoop: overrides.hasLoop ?? false,
    targetHostIds: overrides.targetHostIds ?? [targetId],
    protocols: overrides.protocols ?? [{ proto: 'icmp', port: null }],
    rttSamplesMs: overrides.rttSamplesMs ?? [],
    medianRttMs: overrides.medianRttMs ?? null,
    ...overrides,
  };
}

export function makeScan(
  nodesList: TopologyNode[],
  edgesList: HopEdge[] = [],
  traces: TraceRecord[] = [],
): Scan {
  const hasOrigin = nodesList.some((n) => n.id === 'origin');
  const fullNodes = hasOrigin
    ? nodesList
    : [makeNode({ id: 'origin', isOrigin: true, displayLabel: 'Origin' }), ...nodesList];

  const nodes: Record<string, TopologyNode> = {};
  const nodeOrder: string[] = [];
  for (const n of fullNodes) {
    nodes[n.id] = n;
    nodeOrder.push(n.id);
  }

  const edges: Record<string, HopEdge> = {};
  const edgeOrder: string[] = [];
  for (const e of edgesList) {
    edges[e.id] = e;
    edgeOrder.push(e.id);
  }

  const targets = fullNodes.filter((n) => n.roles.targetHost);
  return {
    schemaVersion: 1,
    metadata: {
      sourceFormat: 'xml',
      scannerVersion: '7.98',
      xmlOutputVersion: '1.05',
      args: 'nmap -sS -sV -O --traceroute -oX test.xml',
      startedAt: 1798550899,
      finishedAt: 1798550910,
      elapsedSec: 11,
      complete: true,
      exitStatus: 'success',
      errorMessage: null,
      summary: {
        up: targets.filter((t) => t.status === 'up').length,
        down: targets.filter((t) => t.status === 'down').length,
        unknown: targets.filter((t) => t.status === 'unknown').length,
        skipped: targets.filter((t) => t.status === 'skipped').length,
        total: targets.length,
        transitRouters: fullNodes.filter((n) => n.roles.transitRouter).length,
        silentHops: fullNodes.filter((n) => n.roles.silentHop).length,
        edges: edgeOrder.length,
      },
    },
    originId: 'origin',
    nodes,
    nodeOrder,
    edges,
    edgeOrder,
    traces,
  };
}

export function makeFlagshipScan(): Scan {
  const origin = makeNode({ id: 'origin', isOrigin: true, displayLabel: 'Origin' });
  const loopback = makeNode({
    id: 'host:127.0.0.1',
    ip: '127.0.0.1',
    displayLabel: 'localhost',
    hostnames: [{ name: 'localhost', type: 'PTR' }],
    hopCount: 0,
    hopCountSource: 'localhost',
    rttMs: 0.08,
    rttSource: 'host-probe',
  });
  const gw = makeNode({
    id: 'host:192.168.1.1',
    ip: '192.168.1.1',
    displayLabel: 'gateway.lan',
    hostnames: [{ name: 'gateway.lan', type: 'PTR' }],
    roles: { targetHost: true, transitRouter: true, silentHop: false },
    mac: { address: 'AA:BB:CC:11:22:33', vendor: 'MikroTik' },
    hopCount: 1,
    hopCountSource: 'traceroute',
    observedTtls: [1],
    rttMs: 1.4,
    rttSource: 'host-probe',
    ports: [
      {
        protocol: 'tcp',
        portId: 53,
        state: 'open',
        reason: 'syn-ack',
        service: 'domain',
        product: 'dnsmasq',
        version: '2.90',
        extrainfo: null,
        tunnel: null,
      },
    ],
  });
  const silent1 = makeNode({
    id: 'silent:t1:2',
    ip: null,
    addressFamily: null,
    displayLabel: 'Silent hop (TTL 2)',
    roles: { targetHost: false, transitRouter: false, silentHop: true },
    silentForTargetId: 'host:198.51.100.10',
    status: null,
    hopCount: 2,
    hopCountSource: 'traceroute',
    observedTtls: [2],
    rttMs: null,
    rttSource: 'none',
  });
  const isp = makeNode({
    id: 'router:10.0.0.1',
    ip: '10.0.0.1',
    displayLabel: 'isp-core.example',
    roles: { targetHost: false, transitRouter: true, silentHop: false },
    status: null,
    hopCount: 3,
    hopCountSource: 'traceroute',
    observedTtls: [3],
    rttMs: 18.5,
    rttSource: 'transit-median',
  });
  const targetA = makeNode({
    id: 'host:198.51.100.10',
    ip: '198.51.100.10',
    displayLabel: 'api.example',
    hostnames: [{ name: 'api.example', type: 'PTR' }],
    hopCount: 4,
    hopCountSource: 'traceroute',
    observedTtls: [4],
    rttMs: 42.1,
    rttSource: 'host-probe',
    os: {
      matches: [
        {
          name: 'Linux 6.1',
          accuracy: 98,
          vendor: 'Linux',
          family: 'Linux',
          type: 'general purpose',
          osgen: '6.X',
          cpes: [],
        },
      ],
      deviceTypes: ['general purpose'],
      cpes: [],
      uptimeSeconds: 864000,
      uptimeLastBoot: null,
      fingerprint: null,
    },
    ports: [
      {
        protocol: 'tcp',
        portId: 443,
        state: 'open',
        reason: 'syn-ack',
        service: 'https',
        product: 'nginx',
        version: '1.26',
        extrainfo: null,
        tunnel: 'ssl',
      },
    ],
  });
  const targetB = makeNode({
    id: 'host:198.51.100.11',
    ip: '198.51.100.11',
    displayLabel: 'edge.example',
    hopCount: 4,
    hopCountSource: 'traceroute',
    observedTtls: [4],
    rttMs: 42.2, // Nearly identical RTT as targetA to test tangential separation
    rttSource: 'host-probe',
  });
  const downHost = makeNode({
    id: 'host:192.168.1.99',
    ip: '192.168.1.99',
    displayLabel: 'offline-nas',
    status: 'down',
    hopCount: null,
    hopCountSource: 'unknown',
    rttMs: null,
    rttSource: 'none',
  });
  const v6Host = makeNode({
    id: 'host:2001:db8::42',
    ip: '2001:db8::42',
    addressFamily: 'ipv6',
    displayLabel: 'v6-node.example',
    hopCount: 2,
    hopCountSource: 'distance',
    rttMs: 85.0,
    rttSource: 'host-probe',
  });

  const edges: HopEdge[] = [
    makeEdge('origin', 'host:192.168.1.1', { targetHostIds: ['host:198.51.100.10', 'host:198.51.100.11'] }),
    makeEdge('host:192.168.1.1', 'silent:t1:2', { kind: 'gap', targetHostIds: ['host:198.51.100.10'] }),
    makeEdge('silent:t1:2', 'router:10.0.0.1', { kind: 'gap', targetHostIds: ['host:198.51.100.10'] }),
    makeEdge('host:192.168.1.1', 'router:10.0.0.1', { kind: 'trace', targetHostIds: ['host:198.51.100.11'] }),
    makeEdge('router:10.0.0.1', 'host:198.51.100.10', { targetHostIds: ['host:198.51.100.10'] }),
    makeEdge('router:10.0.0.1', 'host:198.51.100.11', { targetHostIds: ['host:198.51.100.11'], hasLoop: true, kind: 'loop' }),
  ];

  const traces: TraceRecord[] = [
    {
      targetHostId: 'host:198.51.100.10',
      proto: 'icmp',
      port: null,
      hasIntraTraceLoop: false,
      hasDuplicateTtl: false,
      hasIncompleteTrace: false,
      hops: [
        { ttl: 1, nodeId: 'host:192.168.1.1', ip: '192.168.1.1', hostname: 'gateway.lan', rttMs: 1.4, isSilent: false, isLoop: false },
        { ttl: 2, nodeId: 'silent:t1:2', ip: null, hostname: null, rttMs: null, isSilent: true, isLoop: false },
        { ttl: 3, nodeId: 'router:10.0.0.1', ip: '10.0.0.1', hostname: 'isp-core.example', rttMs: 18.5, isSilent: false, isLoop: false },
        { ttl: 4, nodeId: 'host:198.51.100.10', ip: '198.51.100.10', hostname: 'api.example', rttMs: 42.1, isSilent: false, isLoop: false },
      ],
    },
    {
      targetHostId: 'host:198.51.100.11',
      proto: 'icmp',
      port: null,
      hasIntraTraceLoop: true,
      hasDuplicateTtl: false,
      hasIncompleteTrace: false,
      hops: [
        { ttl: 1, nodeId: 'host:192.168.1.1', ip: '192.168.1.1', hostname: 'gateway.lan', rttMs: 1.4, isSilent: false, isLoop: false },
        { ttl: 3, nodeId: 'router:10.0.0.1', ip: '10.0.0.1', hostname: 'isp-core.example', rttMs: 18.5, isSilent: false, isLoop: false },
        { ttl: 4, nodeId: 'host:198.51.100.11', ip: '198.51.100.11', hostname: 'edge.example', rttMs: 42.2, isSilent: false, isLoop: true },
      ],
    },
  ];

  return makeScan(
    [origin, loopback, gw, silent1, isp, targetA, targetB, downHost, v6Host],
    edges,
    traces,
  );
}

export function makeDense250Scan(): Scan {
  const nodes: TopologyNode[] = [makeNode({ id: 'origin', isOrigin: true, displayLabel: 'Origin' })];
  const edges: HopEdge[] = [];
  // 250 non-origin hosts distributed heavily across hops 1..3
  for (let i = 0; i < 250; i++) {
    const hop = i < 90 ? 1 : i < 190 ? 2 : 3;
    const id = `host:10.${hop}.${Math.floor(i / 256)}.${i % 256}`;
    nodes.push(
      makeNode({
        id,
        ip: `10.${hop}.0.${i % 255}`,
        displayLabel: `h-${i}`,
        hopCount: hop,
        hopCountSource: 'traceroute',
        rttMs: hop === 1 ? 0.5 + (i % 4) * 0.4 : hop === 2 ? 12 + (i % 30) : 65 + (i % 80),
        roles: { targetHost: true, transitRouter: false, silentHop: false },
      }),
    );
    edges.push(makeEdge('origin', id, { targetHostIds: [id] }));
  }
  return makeScan(nodes, edges, []);
}
