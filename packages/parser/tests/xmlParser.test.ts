import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseScan } from '../src/index.js';

const fixturesDir = join(import.meta.dirname, '..', 'fixtures');
const readFixture = (name: string) => readFileSync(join(fixturesDir, name), 'utf8');

describe('XML parser & topology builder', () => {
  it('parses full Nmap 1.05 XML cleanly with silent ignores, units, roles, and entities', () => {
    const res = parseScan(readFixture('xml-105-full.xml'));
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    const { scan, warnings } = res;
    // No UNSUPPORTED_ELEMENT warning spam for stylesheet, NSE scripts, hosthint, progress tags
    expect(warnings.some((w) => w.code === 'UNSUPPORTED_ELEMENT')).toBe(false);

    // Metadata
    expect(scan.schemaVersion).toBe(1);
    expect(scan.originId).toBe('origin');
    expect(scan.metadata.sourceFormat).toBe('xml');
    expect(scan.metadata.scannerVersion).toBe('7.98');
    expect(scan.metadata.xmlOutputVersion).toBe('1.05');
    expect(scan.metadata.elapsedSec).toBe(13.45);
    expect(scan.metadata.complete).toBe(true);
    expect(scan.metadata.exitStatus).toBe('success');

    // Summary recomputed from nodes (NOT trusting <hosts down="1">)
    expect(scan.metadata.summary.up).toBe(3);
    expect(scan.metadata.summary.down).toBe(0);
    expect(scan.metadata.summary.unknown).toBe(1);
    expect(scan.metadata.summary.skipped).toBe(0);
    expect(scan.metadata.summary.total).toBe(4);
    expect(scan.metadata.summary.transitRouters).toBe(2); // 192.168.1.1 (merged) + 198.51.100.1
    expect(scan.metadata.summary.silentHops).toBe(2); // silent:203.0.113.10:3 and :4

    // Loopback: hopCount 0, localhost provenance, NO self-edge, XML entity decoding (&amp; last)
    const loopback = scan.nodes['ip:127.0.0.1'];
    expect(loopback).toBeDefined();
    expect(loopback.hopCount).toBe(0);
    expect(loopback.hopCountSource).toBe('localhost');
    expect(loopback.rttMs).toBeCloseTo(0.12, 5); // 120 us -> 0.12 ms
    expect(loopback.rttDetails.probeVarMs).toBeCloseTo(0.045, 5);
    expect(loopback.rttDetails.timeoutMs).toBe(100);
    expect(loopback.rttSource).toBe('host-probe');
    expect(loopback.ports[0].extrainfo).toBe('dev & local <test>');
    expect(loopback.extraPorts[0]).toEqual({
      state: 'closed',
      count: 999,
      reason: 'conn-refused',
      proto: 'tcp',
    });
    expect(scan.edges['origin->ip:127.0.0.1']).toBeUndefined();

    // Shared hop-1 gateway: merged Target Host + Transit Router, user hostname precedence
    const gw = scan.nodes['ip:192.168.1.1'];
    expect(gw.roles).toEqual({ targetHost: true, transitRouter: true, silentHop: false });
    expect(gw.displayLabel).toBe('core-gateway');
    expect(gw.hostnames).toHaveLength(2);
    expect(gw.mac).toEqual({ address: '02:AA:BB:CC:DD:01', vendor: 'ExampleNet' });
    expect(gw.status).toBe('up');
    expect(gw.hopCount).toBe(1);
    expect(gw.hopCountSource).toBe('traceroute');
    expect(gw.rttSource).toBe('host-probe');
    expect(gw.rttMs).toBeCloseTo(1.5, 5);
    expect(gw.rttDetails.finalHopMs).toBeCloseTo(1.2, 5);
    expect(gw.rttDetails.transitSamplesMs).toEqual([1.4]);
    expect(gw.rttDetails.transitMedianMs).toBeCloseTo(1.4, 5);
    expect(gw.ports.find((p) => p.portId === 443)?.tunnel).toBe('ssl');
    expect(gw.os?.matches[0]).toMatchObject({
      name: 'OpenWrt 23.05',
      accuracy: 96,
      vendor: 'Linux',
      family: 'Linux',
      type: 'WAP',
      osgen: '5.X',
      cpes: ['cpe:/o:linux:linux_kernel:5'],
    });

    // Pure Transit Router with rtt="--" -> null status, null rttMs
    const router = scan.nodes['ip:198.51.100.1'];
    expect(router.roles).toEqual({ targetHost: false, transitRouter: true, silentHop: false });
    expect(router.status).toBeNull();
    expect(router.rttMs).toBeNull();
    expect(router.rttSource).toBe('none');
    expect(router.hopCount).toBe(2);

    // Per-branch Silent Hops at TTL 3 and 4 for 203.0.113.10
    const s3 = scan.nodes['silent:203.0.113.10:3'];
    const s4 = scan.nodes['silent:203.0.113.10:4'];
    expect(s3.roles.silentHop).toBe(true);
    expect(s3.silentForTargetId).toBe('ip:203.0.113.10');
    expect(s3.status).toBeNull();
    expect(s4.roles.silentHop).toBe(true);
    expect(scan.edges['ip:198.51.100.1->silent:203.0.113.10:3'].kind).toBe('gap');
    expect(scan.edges['ip:198.51.100.1->silent:203.0.113.10:3'].rttSamplesMs).toEqual([]);
    expect(scan.edges['ip:198.51.100.1->silent:203.0.113.10:3'].medianRttMs).toBeNull();
    expect(scan.edges['silent:203.0.113.10:4->ip:203.0.113.10'].kind).toBe('gap');

    // Proto-only trace (no @port)
    const wanTrace = scan.traces.find((t) => t.targetHostId === 'ip:203.0.113.10');
    expect(wanTrace?.proto).toBe('icmp');
    expect(wanTrace?.port).toBeNull();

    // Unknown status host with no distance/trace/mac -> unlinked hopCount null
    const unk = scan.nodes['ip:198.51.100.200'];
    expect(unk.status).toBe('unknown');
    expect(unk.hopCount).toBeNull();
    expect(unk.hopCountSource).toBe('unknown');
    expect(scan.edgeOrder.some((id) => scan.edges[id].targetId === unk.id)).toBe(false);

    // Ensure strictly plain JSON (no Map/Set anywhere)
    expect(JSON.parse(JSON.stringify(scan))).toEqual(scan);
  });

  it('handles intra-trace loops, cross-trace asymmetry, duplicate TTLs, invalid RTT, short traces, and unknown status', () => {
    const res = parseScan(readFixture('xml-anomalies.xml'));
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    const { scan, warnings } = res;
    expect(warnings.some((w) => w.code === 'INTRA_TRACE_LOOP')).toBe(true);
    expect(warnings.some((w) => w.code === 'DUPLICATE_TTL')).toBe(true);
    expect(warnings.some((w) => w.code === 'INVALID_RTT')).toBe(true);
    expect(warnings.some((w) => w.code === 'UNKNOWN_HOST_STATUS')).toBe(true);

    // Intra-trace loop: 192.0.2.10 hits 198.51.100.1 at TTL 1 and TTL 3
    const loopTarget = scan.nodes['ip:192.0.2.10'];
    expect(loopTarget.anomalies.hasIntraTraceLoop).toBe(true);
    const loopRouter = scan.nodes['ip:198.51.100.1'];
    expect(loopRouter.hopCount).toBe(1); // min observed TTL
    expect(loopRouter.anomalies.hasIntraTraceLoop).toBe(true);

    // Edge 198.51.100.2 -> 198.51.100.1 is traversed normally by 192.0.2.20 (TTL 1 -> 2)
    // AND as a loop by 192.0.2.10 (TTL 2 -> 3) -> merged kind 'trace' with hasLoop: true!
    const mergedEdge = scan.edges['ip:198.51.100.2->ip:198.51.100.1'];
    expect(mergedEdge.kind).toBe('trace');
    expect(mergedEdge.hasLoop).toBe(true);

    // Duplicate TTL at TTL 2 for 192.0.2.20 fans out to both 198.51.100.1 and 198.51.100.3
    const dupTarget = scan.nodes['ip:192.0.2.20'];
    expect(dupTarget.anomalies.hasDuplicateTtl).toBe(true);
    expect(scan.edges['ip:198.51.100.2->ip:198.51.100.3']).toBeDefined();
    expect(scan.edges['ip:198.51.100.3->ip:192.0.2.20']).toBeDefined();

    // Invalid RTT mapped to null
    const badRttNode = scan.nodes['ip:198.51.100.3'];
    expect(badRttNode.rttMs).toBeNull();

    // Short trace: 192.0.2.30 stops at TTL 2 (198.51.100.9), distance=5
    // Must NOT use TTL 2 as hopCount (safeguard), must use distance=5 and link via 'inferred' edge
    const shortTarget = scan.nodes['ip:192.0.2.30'];
    expect(shortTarget.hopCount).toBe(5);
    expect(shortTarget.hopCountSource).toBe('distance');
    expect(shortTarget.anomalies.hasIncompleteTrace).toBe(true);
    expect(scan.edges['ip:198.51.100.9->ip:192.0.2.30'].kind).toBe('inferred');
    expect(scan.edges['ip:198.51.100.9->ip:192.0.2.30'].rttSamplesMs).toEqual([]);
    expect(scan.edges['ip:198.51.100.9->ip:192.0.2.30'].medianRttMs).toBeNull();

    // Unknown status mapped to 'unknown'; multi-address IPv6 canonicalized w/ zone ID & PTR label
    const v6Host = scan.nodes['ip:2001:db8::1%eth0'];
    expect(v6Host).toBeDefined();
    expect(v6Host.status).toBe('unknown');
    expect(v6Host.addressFamily).toBe('ipv6');
    expect(v6Host.displayLabel).toBe('ptr-only.example.org');
  });

  it('recovers complete hosts from truncated XML and marks complete=false', () => {
    const res = parseScan(readFixture('xml-truncated.xml'));
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    expect(res.scan.metadata.complete).toBe(false);
    expect(res.scan.metadata.scannerVersion).toBe('7.98');
    expect(res.scan.nodes['ip:192.168.1.1']).toBeDefined();
    expect(res.scan.nodes['ip:192.168.1.2']).toBeUndefined();
    expect(res.warnings.some((w) => w.code === 'TRUNCATED_XML')).toBe(true);
  });

  it('handles zero-host valid XML with EMPTY_SCAN warning and BOM prefix', () => {
    const xml = `\uFEFF<?xml version="1.0"?>\r\n<nmaprun scanner="nmap" version="7.98" xmloutputversion="1.05"><runstats><finished time="1" elapsed="0.1" exit="success"/><hosts up="0" down="0" total="0"/></runstats></nmaprun>`;
    const res = parseScan(xml);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.scan.metadata.summary.total).toBe(0);
    expect(res.warnings.some((w) => w.code === 'EMPTY_SCAN')).toBe(true);
  });

  it('decodes &amp; last so &amp;lt; becomes &lt; rather than <', () => {
    const xml = `<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.98" xmloutputversion="1.05">
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="192.0.2.5" addrtype="ipv4"/>
    <hostnames><hostname name="a&amp;lt;b&amp;amp;c" type="user"/></hostnames>
  </host>
</nmaprun>`;
    const res = parseScan(xml);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.scan.nodes['ip:192.0.2.5'].displayLabel).toBe('a&lt;b&amp;c');
  });

  it('handles <finished exit="error"> with 0 hosts vs >= 1 host', () => {
    const zeroHosts = `<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.98" xmloutputversion="1.05">
  <runstats><finished time="1" elapsed="0.1" exit="error" errormsg="Requires root"/></runstats>
</nmaprun>`;
    const r0 = parseScan(zeroHosts);
    expect(r0.ok).toBe(false);
    if (!r0.ok) {
      expect(r0.error.code).toBe('FATAL_NMAP_ERROR');
      expect(r0.error.message).toContain('Requires root');
    }

    const withHost = `<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.98" xmloutputversion="1.05">
  <host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/></host>
  <runstats><finished time="1" elapsed="0.1" exit="error" errormsg="Partial abort"/></runstats>
</nmaprun>`;
    const r1 = parseScan(withHost);
    expect(r1.ok).toBe(true);
    if (r1.ok) {
      expect(r1.scan.metadata.exitStatus).toBe('error');
      expect(r1.scan.metadata.errorMessage).toBe('Partial abort');
      expect(r1.warnings.some((w) => w.code === 'NMAP_WARNING')).toBe(true);
    }
  });

  it('rejects DTD entities, internal DTD subsets, multiple DOCTYPEs, empty/large/malformed inputs', () => {
    const xxe = parseScan(readFixture('xml-xxe.xml'));
    expect(xxe.ok).toBe(false);
    if (!xxe.ok) expect(xxe.error.code).toBe('DTD_FORBIDDEN');

    const multiDoc = parseScan('<!DOCTYPE nmaprun><!DOCTYPE other><nmaprun></nmaprun>');
    expect(multiDoc.ok).toBe(false);
    if (!multiDoc.ok) expect(multiDoc.error.code).toBe('DTD_FORBIDDEN');

    const empty = parseScan('   \r\n\t  ');
    expect(empty.ok).toBe(false);
    if (!empty.ok) expect(empty.error.code).toBe('EMPTY_INPUT');

    const tooLarge = parseScan('<nmaprun></nmaprun>', { maxInputBytes: 5 });
    expect(tooLarge.ok).toBe(false);
    if (!tooLarge.ok) expect(tooLarge.error.code).toBe('INPUT_TOO_LARGE');

    const malformed = parseScan('<nmaprun><host><broken');
    expect(malformed.ok).toBe(false);
    if (!malformed.ok) expect(malformed.error.code).toBe('MALFORMED_XML');

    const unknown = parseScan('hello world, not an nmap scan');
    expect(unknown.ok).toBe(false);
    if (!unknown.ok) expect(unknown.error.code).toBe('UNKNOWN_FORMAT');
  });

  it('marks an edge as kind="loop" when all traversals are intra-trace loops', () => {
    const xml = `<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.98" xmloutputversion="1.05">
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="192.0.2.9" addrtype="ipv4"/>
    <trace proto="icmp">
      <hop ttl="1" ipaddr="198.51.100.1" rtt="2.00"/>
      <hop ttl="2" ipaddr="198.51.100.2" rtt="5.00"/>
      <hop ttl="3" ipaddr="198.51.100.1" rtt="9.00"/>
      <hop ttl="4" ipaddr="192.0.2.9" rtt="12.00"/>
    </trace>
  </host>
</nmaprun>`;
    const res = parseScan(xml);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const loopEdge = res.scan.edges['ip:198.51.100.2->ip:198.51.100.1'];
    expect(loopEdge.kind).toBe('loop');
    expect(loopEdge.hasLoop).toBe(true);
    expect(res.scan.traces[0].hops.map((h) => [h.ttl, h.ip, h.isLoop])).toEqual([
      [1, '198.51.100.1', false],
      [2, '198.51.100.2', false],
      [3, '198.51.100.1', true],
      [4, '192.0.2.9', false],
    ]);
  });

  it('emits no silent hops and falls back to inferred edge when trace has zero responsive hops', () => {
    const xml = `<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.98" xmloutputversion="1.05">
  <host>
    <status state="up" reason="echo-reply"/>
    <address addr="192.0.2.55" addrtype="ipv4"/>
    <distance value="4"/>
    <trace proto="icmp"/>
  </host>
</nmaprun>`;
    const res = parseScan(xml);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.scan.metadata.summary.silentHops).toBe(0);
    expect(res.scan.nodes['ip:192.0.2.55'].hopCount).toBe(4);
    expect(res.scan.nodes['ip:192.0.2.55'].hopCountSource).toBe('distance');
    expect(res.scan.edges['origin->ip:192.0.2.55'].kind).toBe('inferred');
  });

  it('computes even-count standard median for shared transit routers', () => {
    const xml = `<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.98" xmloutputversion="1.05">
  <host>
    <status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/>
    <trace proto="icmp">
      <hop ttl="1" ipaddr="198.51.100.1" rtt="10.00"/>
      <hop ttl="2" ipaddr="192.0.2.1" rtt="20.00"/>
    </trace>
  </host>
  <host>
    <status state="up"/><address addr="192.0.2.2" addrtype="ipv4"/>
    <trace proto="icmp">
      <hop ttl="1" ipaddr="198.51.100.1" rtt="20.00"/>
      <hop ttl="2" ipaddr="192.0.2.2" rtt="30.00"/>
    </trace>
  </host>
</nmaprun>`;
    const res = parseScan(xml);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    const r = res.scan.nodes['ip:198.51.100.1'];
    expect(r.rttMs).toBe(15);
    expect(r.rttSource).toBe('transit-median');
    expect(r.rttDetails.transitMinMs).toBe(10);
    expect(r.rttDetails.transitMaxMs).toBe(20);
    expect(r.rttDetails.transitSamplesMs).toEqual([10, 20]);
  });
});
