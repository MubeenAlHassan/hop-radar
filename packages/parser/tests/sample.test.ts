import { describe, expect, it } from 'vitest';
import { parseScan } from '../src/index.js';
import { SAMPLE_SCAN_XML } from '../src/sample.js';

describe('SAMPLE_SCAN_XML flagship sample', () => {
  it('parses cleanly and covers all required topology archetypes within 12–18 nodes', () => {
    const res = parseScan(SAMPLE_SCAN_XML);
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    const { scan, warnings } = res;
    expect(scan.metadata.complete).toBe(true);
    expect(scan.metadata.exitStatus).toBe('success');
    expect(scan.metadata.scannerVersion).toBe('7.98');
    expect(scan.metadata.xmlOutputVersion).toBe('1.05');

    // Compact 12–18 nodes
    expect(scan.nodeOrder.length).toBeGreaterThanOrEqual(12);
    expect(scan.nodeOrder.length).toBeLessThanOrEqual(18);

    // Loopback at hop 0, NO self-edge
    const lo = scan.nodes['ip:127.0.0.1'];
    expect(lo?.hopCount).toBe(0);
    expect(lo?.hopCountSource).toBe('localhost');
    expect(scan.edges['origin->ip:127.0.0.1']).toBeUndefined();

    // 1-hop LAN (<5ms, MAC/vendor, PTR, ports/OS)
    const lan = scan.nodes['ip:192.168.1.24'];
    expect(lan?.hopCount).toBe(1);
    expect(lan?.rttMs).not.toBeNull();
    expect(lan!.rttMs!).toBeLessThan(5);
    expect(lan?.mac?.vendor).toBeTruthy();
    expect(lan?.hostnames.some((h) => h.type === 'PTR')).toBe(true);
    expect(lan?.ports.length).toBeGreaterThan(0);
    expect(lan?.os?.matches.length).toBeGreaterThan(0);

    // Shared hop-1 gateway with composable roles (Target Host + Transit Router)
    const gw = scan.nodes['ip:192.168.1.1'];
    expect(gw?.roles).toEqual({ targetHost: true, transitRouter: true, silentHop: false });

    // Multi-hop WAN target (15–150ms)
    const wan = scan.nodes['ip:203.0.113.10'];
    expect(wan?.hopCount).toBeGreaterThanOrEqual(3);
    expect(wan?.rttMs).toBeGreaterThanOrEqual(15);
    expect(wan?.rttMs).toBeLessThanOrEqual(150);

    // Multi-TTL silent hop gap (>= 2 silent hops for a single target)
    expect(scan.metadata.summary.silentHops).toBeGreaterThanOrEqual(2);

    // Short trace with 'inferred' edge
    expect(scan.edgeOrder.some((id) => scan.edges[id].kind === 'inferred')).toBe(true);

    // Down host
    expect(scan.metadata.summary.down).toBeGreaterThanOrEqual(1);

    // Up host with no RTT/distance (unlinked)
    const noDist = scan.nodeOrder
      .map((id) => scan.nodes[id])
      .find((n) => n.roles.targetHost && n.status === 'up' && n.rttMs === null && n.hopCount === null);
    expect(noDist).toBeDefined();
    expect(scan.edgeOrder.some((id) => scan.edges[id].targetId === noDist!.id)).toBe(false);

    // IPv6 target
    const v6 = scan.nodes['ip:2001:db8::42'];
    expect(v6).toBeDefined();
    expect(v6.addressFamily).toBe('ipv6');

    // Intra-trace routing loop
    expect(warnings.some((w) => w.code === 'INTRA_TRACE_LOOP')).toBe(true);
    expect(scan.traces.some((t) => t.hasIntraTraceLoop)).toBe(true);

    // Plain JSON invariant
    expect(JSON.parse(JSON.stringify(scan))).toEqual(scan);
  });
});
