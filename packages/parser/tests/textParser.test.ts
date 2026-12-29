import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseScan } from '../src/index.js';

const fixturesDir = join(import.meta.dirname, '..', 'fixtures');
const readFixture = (name: string) => readFileSync(join(fixturesDir, name), 'utf8');

describe('Normal stdout / -oN parser', () => {
  it('parses full stdout fixture with latency scaling, ports, OS, traceroute, prefix collapse, silent hops, and warnings', () => {
    const res = parseScan(readFixture('stdout-full.txt'));
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    const { scan, warnings } = res;
    expect(scan.metadata.sourceFormat).toBe('text');
    expect(scan.metadata.scannerVersion).toBe('7.98');
    expect(scan.metadata.elapsedSec).toBe(14.25);
    expect(scan.metadata.complete).toBe(true);
    expect(scan.metadata.exitStatus).toBe('success');

    // Warning/Note lines captured, collapsed `... 2` emits NMAP_WARNING, unresolved trace ref emits UNRESOLVED_TRACE_REF
    expect(warnings.filter((w) => w.code === 'NMAP_WARNING').length).toBeGreaterThanOrEqual(3);
    expect(warnings.some((w) => w.code === 'UNRESOLVED_TRACE_REF')).toBe(true);

    // 192.168.1.1: latency 0.00042s -> 0.42ms, MAC, ports with REASON & ssl/, OS, distance
    const gw = scan.nodes['ip:192.168.1.1'];
    expect(gw.status).toBe('up');
    expect(gw.rttMs).toBeCloseTo(0.42, 5);
    expect(gw.rttSource).toBe('host-probe');
    expect(gw.mac).toEqual({ address: '02:AA:BB:CC:DD:01', vendor: 'ExampleNet' });
    expect(gw.extraPorts[0]).toMatchObject({ state: 'closed', count: 998, reason: 'reset', proto: 'tcp' });
    expect(gw.ports.find((p) => p.portId === 443)).toMatchObject({
      service: 'http',
      tunnel: 'ssl',
      reason: 'syn-ack ttl 64',
    });
    expect(gw.os?.deviceTypes).toEqual(['general purpose', 'router']);
    expect(gw.os?.cpes).toContain('cpe:/o:linux:linux_kernel:5');
    expect(gw.os?.matches.length).toBeGreaterThanOrEqual(2);
    expect(gw.os?.uptimeSeconds).toBe(Math.round(12.5 * 86400));

    // 203.0.113.10: `Hop 1 is the same as for 192.168.1.1` resolved, `2 ...` and `3 ... 2` are single silent hops
    const edge = scan.nodes['ip:203.0.113.10'];
    expect(edge.status).toBe('up');
    expect(edge.rttMs).toBeCloseTo(25, 5); // 0.025s -> 25ms
    expect(edge.statusReason).toBe('echo-reply');
    expect(edge.statusReasonTtl).toBe(57);
    expect(edge.hostnames.some((h) => h.name === 'edge-alt.example.net' && h.type === 'PTR')).toBe(true);
    expect(edge.ports[0].service).toBe('http?');
    expect(scan.nodes['silent:203.0.113.10:2']).toBeDefined();
    expect(scan.nodes['silent:203.0.113.10:3']).toBeDefined();
    expect(scan.nodes['ip:192.168.1.1'].roles.transitRouter).toBe(true);
    expect(edge.hopCount).toBe(5);
    expect(edge.hopCountSource).toBe('traceroute');

    const edgeTrace = scan.traces.find((t) => t.targetHostId === 'ip:203.0.113.10');
    expect(edgeTrace?.proto).toBe('icmp');
    expect(edgeTrace?.port).toBeNull();

    // 203.0.113.50: MAC Unknown -> vendor null, bare TRACEROUTE, unresolved Hops 1-2 ref, `*` silent hop
    const silentTarget = scan.nodes['ip:203.0.113.50'];
    expect(silentTarget.mac).toEqual({ address: '02:AA:BB:CC:DD:99', vendor: null });
    expect(silentTarget.hopCount).toBe(4);
    expect(scan.nodes['silent:203.0.113.50:1']).toBeDefined();
    expect(scan.nodes['silent:203.0.113.50:2']).toBeDefined();
    expect(scan.nodes['silent:203.0.113.50:3']).toBeDefined();

    // Down host with bracketed reason
    const down = scan.nodes['ip:192.168.1.99'];
    expect(down.status).toBe('down');
    expect(down.statusReason).toBe('no-response');
    expect(down.statusReasonTtl).toBe(0);

    // IPv6 host
    const v6 = scan.nodes['ip:2001:db8::42'];
    expect(v6.addressFamily).toBe('ipv6');
    expect(v6.rttMs).toBeCloseTo(15, 5);
    expect(v6.hopCount).toBe(2);
    expect(v6.hopCountSource).toBe('distance');
  });

  it('rejects grepable (-oG) output in both auto and text modes', () => {
    const gnmap = readFixture('grepable.gnmap');
    for (const format of ['auto', 'text'] as const) {
      const res = parseScan(gnmap, { format });
      expect(res.ok).toBe(false);
      if (!res.ok) {
        expect(res.error.code).toBe('UNSUPPORTED_FORMAT');
      }
    }
  });

  it('returns FATAL_NMAP_ERROR when fatal lines occur with zero hosts', () => {
    const res = parseScan(readFixture('stdout-fatal.txt'));
    expect(res.ok).toBe(false);
    if (!res.ok) {
      expect(res.error.code).toBe('FATAL_NMAP_ERROR');
      expect(res.error.message).toContain('Traceroute has to be run as root');
    }
  });

  it('resolves "Hops 1-N are the same as for <ip>" prefix collapsing', () => {
    const txt = `Starting Nmap 7.98 ( https://nmap.org ) at 2026-12-29 18:28 +0500
Nmap scan report for 192.0.2.1
Host is up (0.010s latency).
TRACEROUTE (using port 80/tcp)
HOP RTT ADDRESS
1 1.00 ms 192.168.1.1
2 5.00 ms 198.51.100.1
3 10.00 ms 192.0.2.1

Nmap scan report for 192.0.2.2
Host is up (0.012s latency).
TRACEROUTE (using port 80/tcp)
HOP RTT ADDRESS
Hops 1-2 are the same as for 192.0.2.1
3 12.00 ms 192.0.2.2
Nmap done: 2 IP addresses (2 hosts up) scanned in 2.00 seconds`;
    const res = parseScan(txt);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.warnings.some((w) => w.code === 'UNRESOLVED_TRACE_REF')).toBe(false);
    expect(res.scan.edges['origin->ip:192.168.1.1'].targetHostIds).toEqual([
      'ip:192.0.2.1',
      'ip:192.0.2.2',
    ]);
    expect(res.scan.edges['ip:192.168.1.1->ip:198.51.100.1'].targetHostIds).toEqual([
      'ip:192.0.2.1',
      'ip:192.0.2.2',
    ]);
  });
});
