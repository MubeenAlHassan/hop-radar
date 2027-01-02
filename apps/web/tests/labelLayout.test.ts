import { describe, expect, it } from 'vitest';
import { buildClusteredView } from '../src/lib/clusters.ts';
import { buildExportSvg } from '../src/lib/exportSvg.ts';
import { createDefaultFilters, evaluateFilters } from '../src/lib/filters.ts';
import { computeLayout } from '../src/lib/layout.ts';
import {
  computeRadialFanLabels,
  countLabelEligibleNodes,
} from '../src/lib/labelLayout.ts';
import { makeEdge, makeNode, makeScan } from './fixtures.ts';

function makeMediumScan(hostCount: number) {
  const nodes = [
    makeNode({ id: 'origin', isOrigin: true, displayLabel: 'Origin' }),
    makeNode({
      id: 'silent:1:2',
      ip: null,
      addressFamily: null,
      displayLabel: 'Silent hop',
      roles: { targetHost: false, transitRouter: false, silentHop: true },
      status: null,
      hopCount: 2,
      rttMs: null,
    }),
  ];
  const edges = [];
  for (let i = 0; i < hostCount; i++) {
    const hop = i % 3 === 0 ? 1 : i % 3 === 1 ? 2 : 3;
    const id = `host:10.0.${hop}.${i + 1}`;
    const hasHostname = i % 2 === 0;
    nodes.push(
      makeNode({
        id,
        ip: `10.0.${hop}.${i + 1}`,
        displayLabel: hasHostname ? `dev-${i + 1}.lan` : `10.0.${hop}.${i + 1}`,
        hopCount: hop,
        rttMs: hop === 1 ? 1.2 + i * 0.1 : hop === 2 ? 12 + i * 0.3 : 45 + i * 0.5,
      }),
    );
    edges.push(makeEdge('origin', id));
  }
  return makeScan(nodes, edges, []);
}

describe('computeRadialFanLabels', () => {
  it('excludes Origin, Silent Hops, and collapsed pills and keeps rotation upright in [-90, 90]', () => {
    const scan = makeMediumScan(24);
    const filterEval = evaluateFilters(scan, createDefaultFilters());
    const layout = computeLayout(scan, { mode: 'hop' });

    expect(countLabelEligibleNodes(scan, layout, filterEval.visibleNodeIds)).toBe(24);

    const radial = computeRadialFanLabels(scan, layout, filterEval.visibleNodeIds);
    expect(radial.items).toHaveLength(24);
    expect(radial.nodeIds.has('origin')).toBe(false);
    expect(radial.nodeIds.has('silent:1:2')).toBe(false);

    let sawFlipped = false;
    let sawUpright = false;
    for (const item of radial.items) {
      expect(item.rotationDeg).toBeGreaterThanOrEqual(-90);
      expect(item.rotationDeg).toBeLessThanOrEqual(90);
      if (item.flipped) {
        sawFlipped = true;
        expect(item.textAnchor).toBe('end');
      } else {
        sawUpright = true;
        expect(item.textAnchor).toBe('start');
      }
      expect(item.lx).toBeGreaterThanOrEqual(radial.bounds.minX);
      expect(item.lx).toBeLessThanOrEqual(radial.bounds.maxX);
      expect(item.ly).toBeGreaterThanOrEqual(radial.bounds.minY);
      expect(item.ly).toBeLessThanOrEqual(radial.bounds.maxY);
    }
    expect(sawFlipped).toBe(true);
    expect(sawUpright).toBe(true);

    const hostNamed = radial.items.find((it) => it.nodeId === 'host:10.0.1.1')!;
    expect(hostNamed.nameText).toBe('dev-1.lan');
    expect(hostNamed.ipText).toBe('10.0.1.1');
    expect(hostNamed.activeText).toBe('dev-1.lan · 10.0.1.1');

    const ipOnly = radial.items.find((it) => it.nodeId === 'host:10.0.2.2')!;
    expect(ipOnly.ipText).toBe('');
    expect(ipOnly.activeText).toBe('10.0.2.2');
  });

  it('skips collapsed cluster pills and includes expanded members', () => {
    const scan = makeMediumScan(20);
    const filterEval = evaluateFilters(scan, createDefaultFilters());
    const view = buildClusteredView(scan, filterEval, {
      mode: 'on',
      groupBy: 'subnet',
      expandedClusterIds: new Set(['hop:1|subnet:10.0.1.0/24']),
      layoutMode: 'hop',
    });
    const layout = computeLayout(view.projectedScan, {
      mode: 'hop',
      pillSizes: view.pillSizes,
      expandedPills: view.expandedPillInputs,
    });
    const radial = computeRadialFanLabels(
      view.projectedScan,
      layout,
      view.projectedFilterEval.visibleNodeIds,
    );

    expect([...radial.nodeIds].every((id) => !id.startsWith('cluster:pill:'))).toBe(true);
    expect(radial.nodeIds.has('host:10.0.1.1')).toBe(true);
    expect(radial.items.length).toBeGreaterThan(0);
    expect(radial.items.length).toBeLessThan(20);
  });

  it('exports pure-vector SVG with rotated radial labels and zero forbidden constructs', () => {
    const scan = makeMediumScan(18);
    const filterEval = evaluateFilters(scan, createDefaultFilters());
    const layout = computeLayout(scan, { mode: 'hop' });
    const radial = computeRadialFanLabels(scan, layout, filterEval.visibleNodeIds);

    for (const theme of ['dark', 'light'] as const) {
      const { svg } = buildExportSvg({
        scan,
        layout,
        filters: createDefaultFilters(),
        filterEval,
        theme,
        selectedId: 'host:10.0.1.1',
        radialLayout: radial,
      });
      expect(svg).toContain('transform="rotate(');
      expect(svg).toContain('dev-1.lan · 10.0.1.1');
      expect(svg).toContain('Labels: Radial fan (18)');
      expect(svg).not.toContain('var(--');
      expect(svg).not.toContain('<foreignObject');
      expect(svg).not.toContain('<filter');
    }
  });
});

// Exact 4-axis SAT overlap helper mirroring labelLayout.ts
function getItemOBB(item: {
  lx: number;
  ly: number;
  nameText: string;
  flipped: boolean;
  rotationDeg: number;
}) {
  const w = Math.ceil(item.nameText.length * 6.0);
  const rad = (item.rotationDeg * Math.PI) / 180;
  const cos = Math.cos(rad);
  const sin = Math.sin(rad);
  const x0 = item.flipped ? -w : 0;
  const x1 = item.flipped ? 0 : w;
  const y0 = -5.5;
  const y1 = 5.5;
  const pts = [
    [x0, y0],
    [x1, y0],
    [x1, y1],
    [x0, y1],
  ].map(([dx, dy]) => ({
    x: item.lx + dx * cos - dy * sin,
    y: item.ly + dx * sin + dy * cos,
  }));
  return pts;
}

function obbPairsOverlap(
  items: ReturnType<typeof computeRadialFanLabels>['items'],
): Array<[string, string]> {
  const polys = items.map((it) => ({ id: it.nodeId, pts: getItemOBB(it) }));
  const hits: Array<[string, string]> = [];
  for (let i = 0; i < polys.length; i++) {
    for (let j = i + 1; j < polys.length; j++) {
      const a = polys[i].pts;
      const b = polys[j].pts;
      let separated = false;
      for (const poly of [a, b]) {
        for (let k = 0; k < 2; k++) {
          const ax = -(poly[(k + 1) % 4].y - poly[k].y);
          const ay = poly[(k + 1) % 4].x - poly[k].x;
          let minA = Infinity;
          let maxA = -Infinity;
          let minB = Infinity;
          let maxB = -Infinity;
          for (const p of a) {
            const v = p.x * ax + p.y * ay;
            if (v < minA) minA = v;
            if (v > maxA) maxA = v;
          }
          for (const p of b) {
            const v = p.x * ax + p.y * ay;
            if (v < minB) minB = v;
            if (v > maxB) maxB = v;
          }
          if (maxA < minB || maxB < minA) {
            separated = true;
            break;
          }
        }
        if (separated) break;
      }
      if (!separated) hits.push([polys[i].id, polys[j].id]);
    }
  }
  return hits;
}

function makeYBranchScan() {
  const nodes = [
    makeNode({ id: 'origin', isOrigin: true, displayLabel: 'Origin' }),
    makeNode({ id: 'lb', ip: '192.0.2.105', hopCount: 0, rttMs: 0.2 }),
    makeNode({ id: 'leaf-w', ip: '192.0.2.102', hopCount: 1, rttMs: 2.1 }),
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
      rttMs: 8.4,
      roles: { targetHost: false, transitRouter: true, silentHop: false },
    }),
    makeNode({
      id: 'r3',
      ip: '198.51.100.2',
      hopCount: 3,
      rttMs: 15.2,
      roles: { targetHost: false, transitRouter: true, silentHop: false },
    }),
    makeNode({
      id: 'r4',
      ip: '198.51.100.3',
      hopCount: 4,
      rttMs: 22.8,
      roles: { targetHost: false, transitRouter: true, silentHop: false },
    }),
    makeNode({
      id: 'r5',
      ip: '198.51.100.4',
      hopCount: 5,
      rttMs: 31.1,
      roles: { targetHost: false, transitRouter: true, silentHop: false },
    }),
  ];
  const edges = [
    makeEdge('origin', 'gw'),
    makeEdge('origin', 'leaf-w'),
    makeEdge('gw', 'r2'),
    makeEdge('r2', 'r3'),
    makeEdge('r3', 'r4'),
    makeEdge('r4', 'r5'),
  ];
  // Two symmetric branches off r5
  for (const [prefix, baseRtt] of [
    ['up', 40],
    ['dn', 42],
  ] as const) {
    let prev = 'r5';
    for (let h = 6; h <= 9; h++) {
      const id = `${prefix}-${h}`;
      nodes.push(
        makeNode({
          id,
          ip: `203.0.113.${prefix === 'up' ? h : h + 20}`,
          displayLabel:
            h === 8
              ? `very-long-transit-node-hostname-${prefix}.example.org`
              : h === 9
                ? `dest-${prefix}.example.net`
                : `203.0.113.${prefix === 'up' ? h : h + 20}`,
          hopCount: h,
          rttMs: baseRtt + (h - 6) * 14,
          roles: { targetHost: h === 9, transitRouter: h < 9, silentHop: false },
        }),
      );
      edges.push(makeEdge(prev, id));
      prev = id;
    }
  }
  return makeScan(nodes, edges, []);
}

function makeEightSpokeStarScan() {
  const nodes = [makeNode({ id: 'origin', isOrigin: true, displayLabel: 'Origin' })];
  const edges = [];
  for (let s = 0; s < 8; s++) {
    let prev = 'origin';
    for (let h = 1; h <= 3; h++) {
      const id = `s${s}-h${h}`;
      nodes.push(
        makeNode({
          id,
          ip: `10.${s}.0.${h}`,
          displayLabel: `spoke-${s}-hop-${h}.net`,
          hopCount: h,
          rttMs: h === 1 ? 1.5 + s * 0.1 : h === 2 ? 12 + s * 0.2 : 48 + s * 0.5,
          roles: { targetHost: h === 3, transitRouter: h < 3, silentHop: false },
        }),
      );
      edges.push(makeEdge(prev, id));
      prev = id;
    }
  }
  return makeScan(nodes, edges, []);
}

function makeTenHopChainScan() {
  const nodes = [makeNode({ id: 'origin', isOrigin: true, displayLabel: 'Origin' })];
  const edges = [];
  let prev = 'origin';
  for (let h = 1; h <= 10; h++) {
    const id = `c-${h}`;
    nodes.push(
      makeNode({
        id,
        ip: `10.99.0.${h}`,
        displayLabel: h % 2 === 0 ? `router-hop-node-${h}.example.net` : `10.99.0.${h}`,
        hopCount: h,
        rttMs: h * 8,
        roles: { targetHost: h === 10, transitRouter: h < 10, silentHop: false },
      }),
    );
    edges.push(makeEdge(prev, id));
    prev = id;
  }
  return makeScan(nodes, edges, []);
}

describe('computeRadialFanLabels collision & symmetry stress tests', () => {
  it('assigns uniform parallel angles and zero OBB overlaps across a Y-branch topology in all modes', () => {
    const scan = makeYBranchScan();
    const visible = evaluateFilters(scan, createDefaultFilters()).visibleNodeIds;
    for (const mode of ['hop', 'latency'] as const) {
      for (const nodeStyle of ['icons', 'dots'] as const) {
        const layout = computeLayout(scan, { mode, latencyScale: 'log', nodeStyle });
        const radial = computeRadialFanLabels(scan, layout, visible);
        const overlaps = obbPairsOverlap(radial.items);
        expect(overlaps, `${mode}/${nodeStyle} overlaps`).toEqual([]);

        // Verify trunk routers share one exact parallel slope (θ or θ + 180° metro-map symmetry)
        const trunkRotations = ['gw', 'r2', 'r3', 'r4', 'r5'].map(
          (id) => radial.items.find((it) => it.nodeId === id)!.rotationDeg,
        );
        for (const r of trunkRotations) {
          expect(Math.abs(r - trunkRotations[0]), `${mode}/${nodeStyle} trunk symmetry`).toBeLessThan(0.5);
        }

        // Verify every rotation stays upright in [-90, 90]
        for (const it of radial.items) {
          expect(it.rotationDeg).toBeGreaterThanOrEqual(-90);
          expect(it.rotationDeg).toBeLessThanOrEqual(90);
        }
      }
    }
  });

  it('produces zero OBB overlaps across a 10-hop collinear chain with uniform parallel slats', () => {
    const scan = makeTenHopChainScan();
    const visible = evaluateFilters(scan, createDefaultFilters()).visibleNodeIds;
    const layout = computeLayout(scan, { mode: 'hop', nodeStyle: 'icons' });
    const radial = computeRadialFanLabels(scan, layout, visible);

    expect(obbPairsOverlap(radial.items)).toEqual([]);
    const refAngle = radial.items[0].angleDeg;
    for (const it of radial.items) {
      expect(Math.abs(it.angleDeg - refAngle)).toBeLessThan(0.5);
    }
  });

  it('handles an 8-spoke 360° star topology with zero overlaps and upright flipping in left hemisphere', () => {
    const scan = makeEightSpokeStarScan();
    const visible = evaluateFilters(scan, createDefaultFilters()).visibleNodeIds;
    for (const mode of ['hop', 'latency'] as const) {
      const layout = computeLayout(scan, { mode, latencyScale: 'log', nodeStyle: 'icons' });
      const radial = computeRadialFanLabels(scan, layout, visible);
      expect(obbPairsOverlap(radial.items), `${mode} 8-spoke overlaps`).toEqual([]);
      for (const it of radial.items) {
        expect(it.rotationDeg).toBeGreaterThanOrEqual(-90);
        expect(it.rotationDeg).toBeLessThanOrEqual(90);
        expect(Number.isFinite(it.lx) && Number.isFinite(it.ly)).toBe(true);
      }
    }
  });
});
