import { describe, expect, it } from 'vitest';
import {
  computeEdgePaths,
  computeLayout,
  computeVisibleLabels,
  getZoomBucket,
} from '../src/lib/layout.ts';
import { getRttTier } from '../src/lib/tokens.ts';
import { makeDense250Scan, makeEdge, makeFlagshipScan, makeNode, makeScan } from './fixtures.ts';

function assertFiniteCoords(positions: Record<string, { x: number; y: number; r: number; outerR: number }>) {
  for (const pos of Object.values(positions)) {
    expect(Number.isFinite(pos.x)).toBe(true);
    expect(Number.isFinite(pos.y)).toBe(true);
    expect(Number.isFinite(pos.r)).toBe(true);
    expect(Number.isFinite(pos.outerR)).toBe(true);
  }
}

describe('tokens RTT tier boundaries', () => {
  it('classifies inclusive 5–50 ms tier correctly', () => {
    expect(getRttTier(null)).toBe('none');
    expect(getRttTier(undefined)).toBe('none');
    expect(getRttTier(Number.NaN)).toBe('none');
    expect(getRttTier(0)).toBe('fast');
    expect(getRttTier(4.99)).toBe('fast');
    expect(getRttTier(5)).toBe('moderate');
    expect(getRttTier(50)).toBe('moderate');
    expect(getRttTier(50.01)).toBe('slow');
  });
});

describe('layout engine pure math', () => {
  it('handles maxHopCount === 0 with safe fallback radius >= 155 and safe scaleLog', () => {
    const scan = makeScan([
      makeNode({ id: 'u1', ip: '192.0.2.10', hopCount: null, hopCountSource: 'unknown', rttMs: null, rttSource: 'none' }),
      makeNode({ id: 'u2', ip: '192.0.2.11', hopCount: null, hopCountSource: 'unknown', rttMs: 0, rttSource: 'host-probe' }),
    ]);

    const hop = computeLayout(scan, { mode: 'hop' });
    assertFiniteCoords(hop.positions);
    expect(hop.maxHopCount).toBe(0);
    expect(hop.outerRadius).toBeGreaterThanOrEqual(155);
    const unplacedRing = hop.rings.find((r) => r.kind === 'unplaced');
    expect(unplacedRing).toBeDefined();
    expect(unplacedRing!.radius).toBeGreaterThanOrEqual(155);

    const lat = computeLayout(scan, { mode: 'latency', latencyScale: 'log' });
    assertFiniteCoords(lat.positions);
    expect(lat.rMin).toBeGreaterThanOrEqual(48);
  });

  it('keeps Silent Hops interpolated inside Latency rings (NEVER on outer No RTT ring)', () => {
    const scan = makeFlagshipScan();
    const lat = computeLayout(scan, { mode: 'latency', latencyScale: 'log' });
    assertFiniteCoords(lat.positions);

    const silentPos = lat.positions['silent:t1:2'];
    const noRttPos = lat.positions['host:192.168.1.99'];
    const noRttRing = lat.rings.find((r) => r.kind === 'no-rtt');

    expect(noRttRing).toBeDefined();
    expect(noRttPos.isOuterRing).toBe(true);
    expect(Math.hypot(noRttPos.x, noRttPos.y)).toBeCloseTo(noRttRing!.radius, 1);

    expect(silentPos.isOuterRing).toBe(false);
    expect(silentPos.isInterpolatedSilent).toBe(true);
    const silentDist = Math.hypot(silentPos.x, silentPos.y);
    expect(silentDist).toBeGreaterThanOrEqual(lat.rMin - 0.5);
    expect(silentDist).toBeLessThan(noRttRing!.radius - 10);
  });

  it('offsets outer-ring nodes by half-step (-π/2 + π/N) away from 12 o’clock label', () => {
    const scan = makeScan([
      makeNode({ id: 'u1', ip: '192.0.2.1', hopCount: null, hopCountSource: 'unknown', rttMs: null, rttSource: 'none' }),
      makeNode({ id: 'u2', ip: '192.0.2.2', hopCount: null, hopCountSource: 'unknown', rttMs: null, rttSource: 'none' }),
      makeNode({ id: 'u3', ip: '192.0.2.3', hopCount: null, hopCountSource: 'unknown', rttMs: null, rttSource: 'none' }),
    ]);

    const hop = computeLayout(scan, { mode: 'hop' });
    const angles = ['u1', 'u2', 'u3'].map((id) => hop.positions[id].theta);
    // Closest angle to -π/2 (12 o'clock) must be at least π/3 away
    for (const a of angles) {
      let diff = Math.abs(a - -Math.PI / 2);
      if (diff > Math.PI) diff = 2 * Math.PI - diff;
      expect(diff).toBeGreaterThan(0.5);
    }

    // Single outer-ring node lands at +π/2 (6 o'clock), opposite 12 o'clock
    const single = makeScan([
      makeNode({ id: 'only', ip: '192.0.2.9', hopCount: null, hopCountSource: 'unknown', rttMs: null, rttSource: 'none' }),
    ]);
    const singleHop = computeLayout(single, { mode: 'hop' });
    expect(singleHop.positions['only'].theta).toBeCloseTo(Math.PI / 2, 4);
  });

  it('places ring-0 loopback hosts diagonally inside Latency rMin clearance', () => {
    const scan = makeFlagshipScan();
    const hop = computeLayout(scan, { mode: 'hop' });
    const lat = computeLayout(scan, { mode: 'latency', latencyScale: 'log' });

    for (const layout of [hop, lat]) {
      const lb = layout.positions['host:127.0.0.1'];
      expect(lb.isLoopback).toBe(true);
      const r = Math.hypot(lb.x, lb.y);
      expect(r).toBeCloseTo(26, 1);
      expect(r).toBeLessThan(lat.rMin);
      expect(Math.abs(Math.abs(lb.theta) - Math.PI / 4)).toBeLessThan(0.05);
    }
  });

  it('computes zero node overlaps across 250 nodes in Hop-Count mode', () => {
    const scan = makeDense250Scan();
    const hop = computeLayout(scan, { mode: 'hop' });
    assertFiniteCoords(hop.positions);

    const leafPos = hop.positions['host:10.1.0.0'];
    expect(leafPos.r).toBeLessThanOrEqual(5);

    const ids = scan.nodeOrder.filter((id) => id !== 'origin');
    for (let i = 0; i < ids.length; i++) {
      const a = hop.positions[ids[i]];
      for (let j = i + 1; j < ids.length; j++) {
        const b = hop.positions[ids[j]];
        const dist = Math.hypot(b.x - a.x, b.y - a.y);
        expect(dist).toBeGreaterThanOrEqual(a.r + b.r - 0.1);
      }
    }
  });

  it('separates near-identical (r, θ) nodes tangentially in Latency mode without distorting RTT', () => {
    const scan = makeFlagshipScan();
    const lat = computeLayout(scan, { mode: 'latency', latencyScale: 'log' });
    assertFiniteCoords(lat.positions);

    const a = lat.positions['host:198.51.100.10'];
    const b = lat.positions['host:198.51.100.11'];
    const dist = Math.hypot(b.x - a.x, b.y - a.y);
    expect(dist).toBeGreaterThanOrEqual(a.outerR + b.outerR);

    // Radii preserved close to their log RTT values (42.1 vs 42.2 ms)
    const ra = Math.hypot(a.x, a.y);
    const rb = Math.hypot(b.x, b.y);
    expect(Math.abs(ra - rb)).toBeLessThan(2);
  });

  it('applies Origin-avoidance bowing in both Hop and Latency modes', () => {
    const scan = makeScan(
      [
        makeNode({ id: 'n1', ip: '192.0.2.1', hopCount: 2, rttMs: 25 }),
        makeNode({ id: 'n2', ip: '192.0.2.2', hopCount: 2, rttMs: 25 }),
      ],
      [makeEdge('n1', 'n2')],
    );

    for (const mode of ['hop', 'latency'] as const) {
      const layout = computeLayout(scan, { mode, latencyScale: 'log' });
      // Force opposite sides so straight line goes straight through (0,0)
      layout.positions['n1'].x = -150;
      layout.positions['n1'].y = 0;
      layout.positions['n2'].x = 150;
      layout.positions['n2'].y = 0;

      const paths = computeEdgePaths(scan, layout);
      expect(paths).toHaveLength(1);
      expect(paths[0].isOriginAvoided).toBe(true);
      expect(Math.hypot(paths[0].midX, paths[0].midY)).toBeGreaterThanOrEqual(48);
    }
  });

  it('prioritizes interactive/router labels and increases padding at zoomK < 1.15', () => {
    const scan = makeDense250Scan();
    const hop = computeLayout(scan, { mode: 'hop' });
    const visibleIds = new Set(scan.nodeOrder);

    const labels1x = computeVisibleLabels(scan, hop, {
      zoomK: 1.0,
      visibleNodeIds: visibleIds,
      selectedId: 'host:10.1.0.5',
    });
    const labelsZoomed = computeVisibleLabels(scan, hop, {
      zoomK: 2.5,
      visibleNodeIds: visibleIds,
      selectedId: 'host:10.1.0.5',
    });

    expect(labels1x.has('origin')).toBe(true);
    expect(labels1x.has('host:10.1.0.5')).toBe(true);
    expect(labelsZoomed.size).toBeGreaterThan(labels1x.size);
    expect(getZoomBucket(0.5)).toBe('far');
    expect(getZoomBucket(1.0)).toBe('normal');
    expect(getZoomBucket(1.5)).toBe('close');
    expect(getZoomBucket(2.2)).toBe('detail');
  });

  it('counts Linear inner-band clustered hosts (< 5 ms) and shrinks leaf dots', () => {
    const scan = makeScan([
      makeNode({ id: 'a', ip: '10.0.0.1', hopCount: 1, rttMs: 0.4 }),
      makeNode({ id: 'b', ip: '10.0.0.2', hopCount: 1, rttMs: 1.2 }),
      makeNode({ id: 'c', ip: '10.0.0.3', hopCount: 1, rttMs: 2.8 }),
      makeNode({ id: 'd', ip: '10.0.0.4', hopCount: 1, rttMs: 4.5 }),
      makeNode({ id: 'far', ip: '10.0.0.5', hopCount: 3, rttMs: 120 }),
    ]);

    const linear = computeLayout(scan, { mode: 'latency', latencyScale: 'linear' });
    expect(linear.linearClusterCount).toBe(4);
    expect(linear.positions['a'].isClusteredFast).toBe(true);
    expect(linear.positions['a'].r).toBe(4);
    expect(linear.positions['far'].isClusteredFast).toBe(false);

    const log = computeLayout(scan, { mode: 'latency', latencyScale: 'log' });
    expect(log.linearClusterCount).toBe(0);
  });

  it('keeps loopback nodes clear of Origin in icons mode and avoids inline label overlaps on dense chains', () => {
    const nodes = [
      makeNode({ id: 'origin', isOrigin: true, displayLabel: 'Origin' }),
      makeNode({ id: 'lb1', ip: '192.0.2.101', hopCount: 0, rttMs: 0.2 }),
      makeNode({ id: 'lb2', ip: '192.0.2.102', hopCount: 0, rttMs: 0.3 }),
      makeNode({ id: 'lb3', ip: '192.0.2.103', hopCount: 0, rttMs: 0.4 }),
      makeNode({ id: 'lb4', ip: '192.0.2.104', hopCount: 0, rttMs: 0.5 }),
      makeNode({
        id: 'gw',
        ip: '192.0.2.1',
        hopCount: 1,
        rttMs: 1.0,
        roles: { targetHost: true, transitRouter: true, silentHop: false },
      }),
      makeNode({
        id: 'r2',
        ip: '198.51.100.1',
        displayLabel: 'isp-core-gateway.example.net',
        hopCount: 2,
        rttMs: 12.0,
        roles: { targetHost: false, transitRouter: true, silentHop: false },
      }),
      makeNode({
        id: 'r3',
        ip: '198.51.100.2',
        hopCount: 3,
        rttMs: 25.0,
        roles: { targetHost: false, transitRouter: true, silentHop: false },
      }),
      makeNode({
        id: 'leaf',
        ip: '203.0.113.10',
        displayLabel: 'api.example.net',
        hopCount: 4,
        rttMs: 42.0,
      }),
    ];
    const edges = [
      makeEdge('origin', 'gw'),
      makeEdge('gw', 'r2'),
      makeEdge('r2', 'r3'),
      makeEdge('r3', 'leaf'),
    ];
    const scan = makeScan(nodes, edges, []);

    for (const mode of ['hop', 'latency'] as const) {
      const layout = computeLayout(scan, { mode, latencyScale: 'log', nodeStyle: 'icons' });
      assertFiniteCoords(layout.positions);

      // All 4 loopback nodes must clear Origin's visual radius in icons mode
      const origin = layout.positions['origin'];
      for (const lbId of ['lb1', 'lb2', 'lb3', 'lb4']) {
        const lb = layout.positions[lbId];
        expect(Math.hypot(lb.x - origin.x, lb.y - origin.y)).toBeGreaterThanOrEqual(
          origin.outerR + lb.outerR + 4,
        );
      }

      // Check zero pairwise overlap across all inline label AABBs
      const boxes = scan.nodeOrder.map((id) => {
        const n = scan.nodes[id]!;
        const p = layout.positions[id]!;
        const text = n.displayLabel || n.ip || id;
        const w = Math.min(text.length, 28) * 6.0;
        const minX =
          p.labelAnchor === 'middle' ? p.labelX - w / 2 : p.labelAnchor === 'end' ? p.labelX - w : p.labelX;
        return { id, minX, maxX: minX + w, minY: p.labelY - 9, maxY: p.labelY + 3 };
      });
      const overlaps: Array<[string, string]> = [];
      for (let i = 0; i < boxes.length; i++) {
        for (let j = i + 1; j < boxes.length; j++) {
          const a = boxes[i];
          const b = boxes[j];
          if (!(a.maxX < b.minX || a.minX > b.maxX || a.maxY < b.minY || a.minY > b.maxY)) {
            overlaps.push([a.id, b.id]);
          }
        }
      }
      expect(overlaps, `${mode}/icons inline label overlaps`).toEqual([]);
    }
  });
});
