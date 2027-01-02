import { describe, expect, it } from 'vitest';
import {
  AUTO_CLUSTER_THRESHOLD,
  buildClusteredView,
  CLUSTER_PILL_PREFIX,
  extractIpv4Subnet24,
  extractIpv6Prefix64,
  remapSearchMatchIds,
} from '../src/lib/clusters.ts';
import { getDeviceOverrideKey } from '../src/lib/deviceOverrides.ts';
import { buildExportSvg } from '../src/lib/exportSvg.ts';
import { createDefaultFilters, evaluateFilters } from '../src/lib/filters.ts';
import {
  computeEdgePaths,
  computeLayout,
  computeVisibleLabels,
} from '../src/lib/layout.ts';
import { makeDense250Scan, makeEdge, makeNode, makeScan } from './fixtures.ts';

function makeMixedSubnetScan() {
  const origin = makeNode({ id: 'origin', isOrigin: true, displayLabel: 'Origin' });
  const gw = makeNode({
    id: 'host:192.168.1.1',
    ip: '192.168.1.1',
    displayLabel: 'gateway',
    roles: { targetHost: true, transitRouter: true, silentHop: false },
    hopCount: 1,
    rttMs: 1.0,
  });
  const loopback = makeNode({
    id: 'host:127.0.0.1',
    ip: '127.0.0.1',
    displayLabel: 'localhost',
    hopCount: 0,
    hopCountSource: 'localhost',
    rttMs: 0.1,
  });
  const silentA = makeNode({
    id: 'silent:a:2',
    ip: null,
    addressFamily: null,
    displayLabel: 'Silent A',
    roles: { targetHost: false, transitRouter: false, silentHop: true },
    silentForTargetId: 'host:192.168.1.10',
    status: null,
    hopCount: 2,
    rttMs: null,
  });
  const leavesA = [10, 11, 12, 13].map((last, idx) =>
    makeNode({
      id: `host:192.168.1.${last}`,
      ip: `192.168.1.${last}`,
      displayLabel: `cam-${idx}`,
      mac: { address: `00:1A:2B:3C:4D:0${idx}`, vendor: 'Hikvision' },
      hopCount: 1,
      rttMs: 1.5 + idx * 0.4,
      status: idx === 3 ? 'down' : 'up',
    }),
  );
  const wanLeaves = [1, 2, 3].map((last, idx) =>
    makeNode({
      id: `host:198.51.100.${last}`,
      ip: `198.51.100.${last}`,
      displayLabel: `wan-${idx}`,
      hopCount: 3,
      rttMs: 65 + idx * 5,
    }),
  );
  const v6Leaves = [1, 2, 3].map((last) =>
    makeNode({
      id: `host:2001:db8:abcd::${last}`,
      ip: `2001:db8:abcd::${last}`,
      addressFamily: 'ipv6',
      displayLabel: `v6-${last}`,
      hopCount: 2,
      rttMs: 18 + last,
    }),
  );

  const nodes = [origin, gw, loopback, silentA, ...leavesA, ...wanLeaves, ...v6Leaves];
  const edges = [
    makeEdge('origin', gw.id),
    ...leavesA.map((l) => makeEdge(gw.id, l.id)),
    makeEdge(gw.id, silentA.id, { kind: 'gap' }),
    makeEdge(silentA.id, wanLeaves[0].id, { kind: 'loop', hasLoop: true }),
    makeEdge(gw.id, wanLeaves[1].id),
    makeEdge(gw.id, wanLeaves[2].id),
    ...v6Leaves.map((l) => makeEdge(gw.id, l.id)),
  ];

  const traces = [
    {
      targetHostId: wanLeaves[0].id,
      proto: 'icmp',
      port: null,
      hasIntraTraceLoop: true,
      hasDuplicateTtl: false,
      hasIncompleteTrace: false,
      hops: [
        { ttl: 1, nodeId: gw.id, ip: gw.ip, hostname: 'gateway', rttMs: 1.0, isSilent: false, isLoop: false },
        { ttl: 2, nodeId: silentA.id, ip: null, hostname: null, rttMs: null, isSilent: true, isLoop: false },
        { ttl: 3, nodeId: wanLeaves[0].id, ip: wanLeaves[0].ip, hostname: null, rttMs: 65, isSilent: false, isLoop: true },
      ],
    },
  ];

  return makeScan(nodes, edges, traces);
}

describe('subnet prefix extraction', () => {
  it('extracts IPv4 /24 and canonical IPv6 /64 prefixes', () => {
    expect(extractIpv4Subnet24('192.168.1.42')).toBe('192.168.1.0/24');
    expect(extractIpv4Subnet24('10.0.5.255')).toBe('10.0.5.0/24');
    expect(extractIpv4Subnet24('2001:db8::1')).toBeNull();
    expect(extractIpv4Subnet24(null)).toBeNull();

    expect(extractIpv6Prefix64('2001:0db8:0000:0000::42')).toBe('2001:db8::/64');
    expect(extractIpv6Prefix64('fe80::1%eth0')).toBe('fe80::/64');
    expect(extractIpv6Prefix64('2001:db8:abcd:0001::9')).toBe('2001:db8:abcd:1::/64');
    expect(extractIpv6Prefix64('::ffff:192.0.2.15')).toBe('192.0.2.0/24');
  });
});

describe('buildClusteredView', () => {
  it('auto-triggers at >= AUTO_CLUSTER_THRESHOLD and stays off below threshold', () => {
    const small = makeMixedSubnetScan();
    const smallEval = evaluateFilters(small, createDefaultFilters());
    const smallAuto = buildClusteredView(small, smallEval, {
      mode: 'auto',
      groupBy: 'subnet',
      expandedClusterIds: new Set(),
      layoutMode: 'hop',
    });
    expect(smallAuto.eligibleCount).toBeLessThan(AUTO_CLUSTER_THRESHOLD);
    expect(smallAuto.isActive).toBe(false);
    expect(smallAuto.autoTriggered).toBe(false);
    expect(smallAuto.projectedScan).toBe(small);

    const dense = makeDense250Scan();
    const denseEval = evaluateFilters(dense, createDefaultFilters());
    const denseAuto = buildClusteredView(dense, denseEval, {
      mode: 'auto',
      groupBy: 'subnet',
      expandedClusterIds: new Set(),
      layoutMode: 'hop',
    });
    expect(denseAuto.isActive).toBe(true);
    expect(denseAuto.autoTriggered).toBe(true);
    expect(denseAuto.collapsedCount).toBe(3); // 10.1.0.0/24, 10.2.0.0/24, 10.3.0.0/24
    expect(denseAuto.projectedScan.nodeOrder.length).toBe(4); // origin + 3 pills

    const denseOff = buildClusteredView(dense, denseEval, {
      mode: 'off',
      groupBy: 'subnet',
      expandedClusterIds: new Set(),
      layoutMode: 'hop',
    });
    expect(denseOff.isActive).toBe(false);
    expect(denseOff.projectedScan).toBe(dense);
  });

  it('never clusters Origin, Transit Routers, or Loopback hosts and folds orphaned silent hops', () => {
    const scan = makeMixedSubnetScan();
    const filterEval = evaluateFilters(scan, createDefaultFilters());
    const view = buildClusteredView(scan, filterEval, {
      mode: 'on',
      groupBy: 'subnet',
      expandedClusterIds: new Set(),
      layoutMode: 'hop',
    });

    expect(view.isActive).toBe(true);
    expect(view.collapsedCount).toBe(3); // 192.168.1.0/24 (4), 198.51.100.0/24 (3), 2001:db8:abcd::/64 (3)
    expect(view.projectedScan.nodes['origin']).toBeDefined();
    expect(view.projectedScan.nodes['host:192.168.1.1']).toBeDefined(); // Transit Router
    expect(view.projectedScan.nodes['host:127.0.0.1']).toBeDefined(); // Loopback
    expect(view.projectedScan.nodes['silent:a:2']).toBeUndefined(); // Folded orphan silent hop

    const wanMeta = view.pillMetaByClusterId['hop:3|subnet:198.51.100.0/24'];
    expect(wanMeta).toBeDefined();
    expect(wanMeta.memberCount).toBe(3);
    expect(wanMeta.hasLoop).toBe(true);
    expect(wanMeta.hiddenSilentCount).toBe(1);

    // Expanding WAN restores its 3 hosts AND the silent hop
    const expandedView = buildClusteredView(scan, filterEval, {
      mode: 'on',
      groupBy: 'subnet',
      expandedClusterIds: new Set(['hop:3|subnet:198.51.100.0/24']),
      layoutMode: 'hop',
    });
    expect(expandedView.projectedScan.nodes['silent:a:2']).toBeDefined();
    expect(expandedView.projectedScan.nodes['host:198.51.100.1']).toBeDefined();
    expect(expandedView.expandedPillInputs).toHaveLength(1);
    expect(expandedView.collapsedCount).toBe(2);
  });

  it('groups by networkZone and device category (honoring device overrides)', () => {
    const scan = makeMixedSubnetScan();
    const filterEval = evaluateFilters(scan, createDefaultFilters());

    const byZone = buildClusteredView(scan, filterEval, {
      mode: 'on',
      groupBy: 'zone',
      expandedClusterIds: new Set(),
      layoutMode: 'hop',
    });
    expect(byZone.clusters.map((c) => c.groupKey)).toEqual(
      expect.arrayContaining(['zone:lan', 'zone:wan']),
    );

    const overrides: Record<string, 'camera_nvr'> = {};
    for (let i = 0; i < 4; i++) {
      const node = scan.nodes[`host:192.168.1.${10 + i}`];
      const key = getDeviceOverrideKey(node)!;
      overrides[key] = 'camera_nvr';
    }
    const byDevice = buildClusteredView(scan, filterEval, {
      mode: 'on',
      groupBy: 'device',
      expandedClusterIds: new Set(),
      layoutMode: 'hop',
      deviceOverrides: overrides,
    });
    const camCluster = byDevice.pillMetaByClusterId['hop:1|device:camera_nvr'];
    expect(camCluster).toBeDefined();
    expect(camCluster.memberCount).toBe(4);
    expect(camCluster.label).toBe('Camera');
  });

  it('buckets by inclusive RTT tier in latency mode and computes median RTT', () => {
    const scan = makeMixedSubnetScan();
    const filterEval = evaluateFilters(scan, createDefaultFilters());
    const latView = buildClusteredView(scan, filterEval, {
      mode: 'on',
      groupBy: 'subnet',
      expandedClusterIds: new Set(),
      layoutMode: 'latency',
    });

    const fast = latView.pillMetaByClusterId['lat:fast|subnet:192.168.1.0/24'];
    const slow = latView.pillMetaByClusterId['lat:slow|subnet:198.51.100.0/24'];
    expect(fast).toBeDefined();
    expect(fast.medianRttMs).toBeCloseTo(2.1, 2);
    expect(slow).toBeDefined();
    expect(slow.medianRttMs).toBe(70);
  });

  it('remaps search match IDs to collapsed pill IDs and preserves dimming semantics', () => {
    const scan = makeMixedSubnetScan();
    const filters = { ...createDefaultFilters(), minRtt: 50, mode: 'dim' as const };
    const filterEval = evaluateFilters(scan, filters);
    const view = buildClusteredView(scan, filterEval, {
      mode: 'on',
      groupBy: 'subnet',
      expandedClusterIds: new Set(),
      layoutMode: 'hop',
    });

    const lanPillId = `${CLUSTER_PILL_PREFIX}hop:1|subnet:192.168.1.0/24`;
    const wanPillId = `${CLUSTER_PILL_PREFIX}hop:3|subnet:198.51.100.0/24`;
    expect(view.projectedFilterEval.dimmedNodeIds.has(lanPillId)).toBe(true);
    expect(view.projectedFilterEval.dimmedNodeIds.has(wanPillId)).toBe(false);

    const remapped = remapSearchMatchIds(new Set(['host:192.168.1.10', 'host:192.168.1.1']), view);
    expect(remapped.has(lanPillId)).toBe(true);
    expect(remapped.has('host:192.168.1.1')).toBe(true);
    expect(remapped.has('host:192.168.1.10')).toBe(false);
  });
});

describe('cluster pill layout and pure-vector export', () => {
  it('places collapsed pills with trimmed edges, skips duplicate labels, and places expanded pills outside ring label', () => {
    const scan = makeDense250Scan();
    const filterEval = evaluateFilters(scan, createDefaultFilters());
    const view = buildClusteredView(scan, filterEval, {
      mode: 'auto',
      groupBy: 'subnet',
      expandedClusterIds: new Set(['hop:1|subnet:10.1.0.0/24']),
      layoutMode: 'hop',
    });

    const layout = computeLayout(view.projectedScan, {
      mode: 'hop',
      pillSizes: view.pillSizes,
      expandedPills: view.expandedPillInputs,
    });

    const hop2PillId = `${CLUSTER_PILL_PREFIX}hop:2|subnet:10.2.0.0/24`;
    const pillPos = layout.positions[hop2PillId];
    expect(pillPos).toBeDefined();
    expect(pillPos.pillWidth).toBeGreaterThan(60);
    expect(pillPos.pillHeight).toBe(22);

    // Floating node labels must skip collapsed pills (their label is inside the pill)
    const labels = computeVisibleLabels(view.projectedScan, layout, {
      zoomK: 1.0,
      visibleNodeIds: view.projectedFilterEval.visibleNodeIds,
    });
    expect(labels.has(hop2PillId)).toBe(false);

    // Expanded pill placed outside Hop 1 ring and not at 12 o'clock (-π/2)
    expect(layout.expandedPills).toHaveLength(1);
    const ep = layout.expandedPills[0];
    let diffFromTop = Math.abs(ep.theta - -Math.PI / 2);
    if (diffFromTop > Math.PI) diffFromTop = 2 * Math.PI - diffFromTop;
    expect(diffFromTop).toBeGreaterThan(0.2);

    // Edge paths trim to the pill border without NaN
    const edgePaths = computeEdgePaths(view.projectedScan, layout, {
      edges: view.projectedFilterEval.visibleEdges,
    });
    const toPill = edgePaths.find((e) => e.targetId === hop2PillId)!;
    expect(toPill).toBeDefined();
    const dx = Math.abs(toPill.arrowTipX - pillPos.x);
    const dy = Math.abs(toPill.arrowTipY - pillPos.y);
    expect(dx <= pillPos.pillWidth! / 2 + 3 || dy <= pillPos.pillHeight! / 2 + 3).toBe(true);

    // Export SVG in both dark and light modes with zero forbidden constructs
    for (const theme of ['dark', 'light'] as const) {
      const { svg } = buildExportSvg({
        scan: view.projectedScan,
        layout,
        filters: createDefaultFilters(),
        filterEval: view.projectedFilterEval,
        theme,
        clusterPillMeta: view.pillMetaByNodeId,
        clusterEdgeIds: view.clusterEdgeIds,
        clusterSummaryStamp: 'Clusters: 2 collapsed (/24)',
      });
      expect(svg).toContain('+100 10.2.0.0/24');
      expect(svg).toContain('Collapse 10.1.0.0/24');
      expect(svg).toContain('Clusters: 2 collapsed (/24)');
      expect(svg).not.toContain('var(--');
      expect(svg).not.toContain('<foreignObject');
      expect(svg).not.toContain('<filter');
      if (theme === 'light') {
        expect(svg).toContain('#0f766e');
      } else {
        expect(svg).toContain('#5eead4');
      }
    }
  });
});
