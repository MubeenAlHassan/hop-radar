import { describe, expect, it } from 'vitest';
import {
  applyCidrInput,
  computeHighlightSubgraph,
  createDefaultFilters,
  evaluateFilters,
  searchNodes,
} from '../src/lib/filters.ts';
import { makeFlagshipScan } from './fixtures.ts';

describe('filters & path integrity', () => {
  it('defaults all 4 host statuses checked and mode=dim', () => {
    const f = createDefaultFilters();
    expect(f.mode).toBe('dim');
    expect(f.showSilentHops).toBe(true);
    expect(f.statuses).toEqual({
      up: true,
      down: true,
      unknown: true,
      skipped: true,
    });
  });

  it('keeps ancestor routers structurally connected in Hide mode', () => {
    const scan = makeFlagshipScan();
    const f = {
      ...createDefaultFilters(),
      mode: 'hide' as const,
      minRtt: 40,
      maxRtt: 45,
      includeNoRtt: false,
    };

    const res = evaluateFilters(scan, f);
    expect(res.visibleNodeIds.has('origin')).toBe(true);
    expect(res.visibleNodeIds.has('host:198.51.100.10')).toBe(true);
    expect(res.visibleNodeIds.has('host:198.51.100.11')).toBe(true);
    // Ancestors kept structurally connected!
    expect(res.visibleNodeIds.has('router:10.0.0.1')).toBe(true);
    expect(res.visibleNodeIds.has('host:192.168.1.1')).toBe(true);
    expect(res.visibleNodeIds.has('silent:t1:2')).toBe(true);
    // Non-matching leaf excluded in Hide mode
    expect(res.visibleNodeIds.has('host:2001:db8::42')).toBe(false);
    expect(res.visibleNodeIds.has('host:192.168.1.99')).toBe(false);
  });

  it('dims non-matching nodes without removing them in Dim mode', () => {
    const scan = makeFlagshipScan();
    const f = {
      ...createDefaultFilters(),
      mode: 'dim' as const,
      statuses: { up: true, down: false, unknown: true, skipped: true },
    };

    const res = evaluateFilters(scan, f);
    expect(res.visibleNodeIds.has('host:192.168.1.99')).toBe(true);
    expect(res.dimmedNodeIds.has('host:192.168.1.99')).toBe(true);
    expect(res.dimmedNodeIds.has('origin')).toBe(false);
    expect(res.dimmedNodeIds.has('host:198.51.100.10')).toBe(false);
  });

  it('bridges across hidden Silent Hops with synthetic gap edges when showSilentHops is false', () => {
    const scan = makeFlagshipScan();
    const f = { ...createDefaultFilters(), showSilentHops: false };
    const res = evaluateFilters(scan, f);

    expect(res.visibleNodeIds.has('silent:t1:2')).toBe(false);
    expect(res.syntheticGapEdges.length).toBeGreaterThan(0);
    const bridge = res.syntheticGapEdges.find(
      (e) => e.sourceId === 'host:192.168.1.1' && e.targetId === 'router:10.0.0.1',
    );
    expect(bridge).toBeDefined();
    expect(bridge!.kind).toBe('gap');
  });

  it('handles non-destructive IPv4 & IPv6 CIDR validation', () => {
    let f = createDefaultFilters();
    f = applyCidrInput(f, '198.51.100.0/24');
    expect(f.cidrError).toBeNull();
    expect(f.activeCidr?.normalized).toBe('198.51.100.0/24');

    // Typing invalid/partial text keeps previous activeCidr intact!
    f = applyCidrInput(f, '198.51.100.0/99');
    expect(f.cidrError).not.toBeNull();
    expect(f.activeCidr?.normalized).toBe('198.51.100.0/24');

    // Bare IPv6 treated as /128
    f = applyCidrInput(f, '2001:DB8::42');
    expect(f.cidrError).toBeNull();
    expect(f.activeCidr?.normalized).toBe('2001:db8::42/128');

    const scan = makeFlagshipScan();
    const res = evaluateFilters(scan, { ...f, mode: 'hide' });
    expect(res.visibleNodeIds.has('host:2001:db8::42')).toBe(true);
    expect(res.visibleNodeIds.has('host:198.51.100.10')).toBe(false);

    // Clearing text clears filter & error
    f = applyCidrInput(f, '   ');
    expect(f.activeCidr).toBeNull();
    expect(f.cidrError).toBeNull();
  });

  it('searches across IP, hostname, MAC, vendor, ports, service, product, and OS', () => {
    const scan = makeFlagshipScan();
    const evalAll = evaluateFilters(scan, createDefaultFilters());

    expect(searchNodes(scan, '198.51.100.10', evalAll).some((m) => m.nodeId === 'host:198.51.100.10')).toBe(true);
    expect(searchNodes(scan, 'gateway.lan', evalAll).some((m) => m.nodeId === 'host:192.168.1.1')).toBe(true);
    expect(searchNodes(scan, 'aa:bb:cc', evalAll).some((m) => m.nodeId === 'host:192.168.1.1')).toBe(true);
    expect(searchNodes(scan, 'mikrotik', evalAll).some((m) => m.nodeId === 'host:192.168.1.1')).toBe(true);
    expect(searchNodes(scan, '443', evalAll).some((m) => m.nodeId === 'host:198.51.100.10')).toBe(true);
    expect(searchNodes(scan, 'nginx', evalAll).some((m) => m.nodeId === 'host:198.51.100.10')).toBe(true);
    expect(searchNodes(scan, 'linux 6.1', evalAll).some((m) => m.nodeId === 'host:198.51.100.10')).toBe(true);

    // In Hide mode, hidden matches are marked isHidden: true
    const evalHide = evaluateFilters(scan, {
      ...createDefaultFilters(),
      mode: 'hide',
      statuses: { up: true, down: false, unknown: true, skipped: true },
    });
    const hiddenMatches = searchNodes(scan, 'offline-nas', evalHide);
    expect(hiddenMatches).toHaveLength(1);
    expect(hiddenMatches[0].isHidden).toBe(true);
  });

  it('computes ancestor path to origin and downstream traversing edges for routers', () => {
    const scan = makeFlagshipScan();
    const sub = computeHighlightSubgraph(scan, 'router:10.0.0.1');
    expect(sub.nodeIds.has('origin')).toBe(true);
    expect(sub.nodeIds.has('host:192.168.1.1')).toBe(true);
    expect(sub.nodeIds.has('host:198.51.100.10')).toBe(true);
    expect(sub.nodeIds.has('host:198.51.100.11')).toBe(true);
  });
});
