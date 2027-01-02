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
