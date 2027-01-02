import { describe, expect, it } from 'vitest';
import { filterAndSortRailNodes } from '../src/lib/sideRail.ts';
import { makeEdge, makeNode, makeScan } from './fixtures.ts';

function makeRailScan() {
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
    makeNode({
      id: 'h10',
      ip: '192.168.1.10',
      displayLabel: 'nas.lan',
      hopCount: 2,
      rttMs: 12.5,
      mac: { address: '00:11:32:AA:BB:CC', vendor: 'Synology' },
    }),
    makeNode({
      id: 'h2',
      ip: '192.168.1.2',
      displayLabel: 'ap.lan',
      hopCount: 1,
      rttMs: 1.8,
      roles: { targetHost: true, transitRouter: true, silentHop: false },
    }),
    makeNode({
      id: 'h-null',
      ip: '192.168.1.20',
      displayLabel: 'printer.lan',
      hopCount: null,
      rttMs: null,
    }),
  ];
  return makeScan(nodes, [makeEdge('origin', 'h2')], []);
}

describe('filterAndSortRailNodes', () => {
  it('excludes Origin and Silent Hops and sorts nulls last for hop and RTT', () => {
    const scan = makeRailScan();
    const visible = new Set(scan.nodeOrder);

    const byHopAsc = filterAndSortRailNodes(scan, {
      visibleNodeIds: visible,
      dimmedNodeIds: new Set(['h10']),
      collapsedMemberIds: new Set(['h10']),
      deviceOverrides: {},
      query: '',
      sortKey: 'hop',
      sortDir: 'asc',
    });
    expect(byHopAsc.map((e) => e.node.id)).toEqual(['h2', 'h10', 'h-null']);
    expect(byHopAsc[1].isDimmed).toBe(true);
    expect(byHopAsc[1].isInCollapsedPill).toBe(true);

    const byHopDesc = filterAndSortRailNodes(scan, {
      visibleNodeIds: visible,
      dimmedNodeIds: new Set(),
      deviceOverrides: {},
      query: '',
      sortKey: 'hop',
      sortDir: 'desc',
    });
    expect(byHopDesc.map((e) => e.node.id)).toEqual(['h10', 'h2', 'h-null']);

    const byRttDesc = filterAndSortRailNodes(scan, {
      visibleNodeIds: visible,
      dimmedNodeIds: new Set(),
      deviceOverrides: {},
      query: '',
      sortKey: 'rtt',
      sortDir: 'desc',
    });
    expect(byRttDesc.map((e) => e.node.id)).toEqual(['h10', 'h2', 'h-null']);
  });

  it('sorts IPv4 numerically and filters across name, IP, and vendor', () => {
    const scan = makeRailScan();
    const visible = new Set(scan.nodeOrder);

    const byIp = filterAndSortRailNodes(scan, {
      visibleNodeIds: visible,
      dimmedNodeIds: new Set(),
      deviceOverrides: {},
      query: '',
      sortKey: 'ip',
      sortDir: 'asc',
    });
    expect(byIp.map((e) => e.node.id)).toEqual(['h2', 'h10', 'h-null']);

    const filtered = filterAndSortRailNodes(scan, {
      visibleNodeIds: visible,
      dimmedNodeIds: new Set(),
      deviceOverrides: {},
      query: 'synology',
      sortKey: 'name',
      sortDir: 'asc',
    });
    expect(filtered.map((e) => e.node.id)).toEqual(['h10']);
  });
});
