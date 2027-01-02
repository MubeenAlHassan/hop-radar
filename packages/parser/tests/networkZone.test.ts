import { describe, expect, it } from 'vitest';
import {
  classifyIpZone,
  classifyNodeZone,
  computeNodeHopDeltas,
  computeTraceHopDeltas,
  parseScan,
  type TopologyNode,
  type TraceHop,
} from '../src/index.js';
import { SAMPLE_SCAN_XML } from '../src/sample.js';

function makeNode(overrides: Partial<TopologyNode> = {}): TopologyNode {
  return {
    id: 'n1',
    isOrigin: false,
    roles: { targetHost: true, transitRouter: false, silentHop: false },
    silentForTargetId: null,
    ip: '192.168.1.10',
    addressFamily: 'ipv4',
    displayLabel: '192.168.1.10',
    hostnames: [],
    status: 'up',
    statusReason: null,
    statusReasonTtl: null,
    timedOut: false,
    mac: null,
    hopCount: 1,
    hopCountSource: 'traceroute',
    observedTtls: [1],
    rttMs: 1.5,
    rttSource: 'host-probe',
    rttDetails: {
      probeMs: 1.5,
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

describe('classifyIpZone', () => {
  it('classifies IPv4 loopback, link-local, CGNAT, RFC 1918 LAN, public WAN, and non-routable ranges', () => {
    expect(classifyIpZone('127.0.0.1')).toBe('loopback');
    expect(classifyIpZone('169.254.10.5')).toBe('link_local');
    expect(classifyIpZone('100.64.0.1')).toBe('cgnat');
    expect(classifyIpZone('100.127.255.254')).toBe('cgnat');
    expect(classifyIpZone('100.128.0.1')).toBe('wan');
    expect(classifyIpZone('10.0.0.1')).toBe('lan');
    expect(classifyIpZone('172.16.5.4')).toBe('lan');
    expect(classifyIpZone('172.31.255.1')).toBe('lan');
    expect(classifyIpZone('172.32.0.1')).toBe('wan');
    expect(classifyIpZone('192.168.1.1')).toBe('lan');
    expect(classifyIpZone('1.1.1.1')).toBe('wan');
    expect(classifyIpZone('198.51.100.1')).toBe('wan');
    expect(classifyIpZone('203.0.113.10')).toBe('wan');
    expect(classifyIpZone('0.0.0.0')).toBe('unknown');
    expect(classifyIpZone('224.0.0.251')).toBe('unknown');
    expect(classifyIpZone('198.18.0.1')).toBe('unknown');
    expect(classifyIpZone(null)).toBe('unknown');
    expect(classifyIpZone('not-an-ip')).toBe('unknown');
  });

  it('classifies IPv6 loopback, link-local (with zone ID), ULA, public WAN, multicast, and IPv4-mapped addresses', () => {
    expect(classifyIpZone('::1')).toBe('loopback');
    expect(classifyIpZone('fe80::1%eth0')).toBe('link_local');
    expect(classifyIpZone('fd12:3456:789a::1')).toBe('lan');
    expect(classifyIpZone('2606:4700:4700::1111')).toBe('wan');
    expect(classifyIpZone('2001:db8::42')).toBe('wan');
    expect(classifyIpZone('ff02::1')).toBe('unknown');
    expect(classifyIpZone('::')).toBe('unknown');
    expect(classifyIpZone('::ffff:192.168.1.1')).toBe('lan');
    expect(classifyIpZone('::ffff:100.64.1.1')).toBe('cgnat');
    expect(classifyIpZone('::ffff:1.1.1.1')).toBe('wan');
  });
});

describe('classifyNodeZone', () => {
  it('handles origin and silent hops', () => {
    expect(classifyNodeZone(makeNode({ isOrigin: true, ip: null })).zone).toBe('origin');
    expect(
      classifyNodeZone(
        makeNode({ roles: { targetHost: false, transitRouter: false, silentHop: true }, ip: null }),
      ).zone,
    ).toBe('silent');
  });

  it('flags private transit routers at hop >= 2 as double_nat while keeping hop-1 routers and non-transit hosts as lan', () => {
    expect(
      classifyNodeZone(
        makeNode({
          ip: '192.168.1.1',
          roles: { targetHost: true, transitRouter: true, silentHop: false },
          hopCount: 1,
        }),
      ).zone,
    ).toBe('lan');

    expect(
      classifyNodeZone(
        makeNode({
          ip: '10.0.0.1',
          roles: { targetHost: false, transitRouter: true, silentHop: false },
          hopCount: 2,
        }),
      ).zone,
    ).toBe('double_nat');

    expect(
      classifyNodeZone(
        makeNode({
          ip: '192.168.2.50',
          roles: { targetHost: true, transitRouter: false, silentHop: false },
          hopCount: 2,
        }),
      ).zone,
    ).toBe('lan');

    expect(
      classifyNodeZone(
        makeNode({
          ip: '100.64.10.1',
          roles: { targetHost: false, transitRouter: true, silentHop: false },
          hopCount: 2,
        }),
      ).zone,
    ).toBe('cgnat');
  });
});

describe('computeTraceHopDeltas & computeNodeHopDeltas', () => {
  it('computes per-hop deltas from Origin, spans silent gaps, and preserves negative RTT drops', () => {
    const hops: TraceHop[] = [
      { ttl: 1, nodeId: 'r1', ip: '192.168.1.1', hostname: null, rttMs: 1.2, isSilent: false, isLoop: false },
      { ttl: 2, nodeId: 'r2', ip: '100.64.0.1', hostname: null, rttMs: 14.6, isSilent: false, isLoop: false },
      { ttl: 3, nodeId: 's3', ip: null, hostname: null, rttMs: null, isSilent: true, isLoop: false },
      { ttl: 4, nodeId: 's4', ip: null, hostname: null, rttMs: null, isSilent: true, isLoop: false },
      { ttl: 5, nodeId: 't1', ip: '1.1.1.1', hostname: null, rttMs: 12.1, isSilent: false, isLoop: false },
    ];

    const annotated = computeTraceHopDeltas(hops);
    expect(annotated[0]!.deltaRttMs).toBeCloseTo(1.2, 5);
    expect(annotated[0]!.previousResponsiveTtl).toBe(0);
    expect(annotated[0]!.ttlGap).toBe(1);
    expect(annotated[0]!.isRttDrop).toBe(false);

    expect(annotated[1]!.deltaRttMs).toBeCloseTo(13.4, 5);
    expect(annotated[1]!.previousResponsiveTtl).toBe(1);
    expect(annotated[1]!.ttlGap).toBe(1);

    expect(annotated[2]!.deltaRttMs).toBeNull();
    expect(annotated[3]!.deltaRttMs).toBeNull();

    expect(annotated[4]!.deltaRttMs).toBeCloseTo(-2.5, 5);
    expect(annotated[4]!.previousResponsiveTtl).toBe(2);
    expect(annotated[4]!.ttlGap).toBe(3);
    expect(annotated[4]!.isRttDrop).toBe(true);
  });

  it('aggregates non-loop hop deltas across all traces in the sample scan', () => {
    const parsed = parseScan(SAMPLE_SCAN_XML, { format: 'xml' });
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;

    const ispDelta = computeNodeHopDeltas(parsed.scan, 'ip:198.51.100.1');
    // Observed in 4 non-loop hops across the sample scan (ttl 2 in 4 traces); loop revisit at ttl 4 is excluded.
    expect(ispDelta.sampleCount).toBe(4);
    expect(ispDelta.medianDeltaMs).not.toBeNull();
    expect(ispDelta.medianDeltaMs!).toBeGreaterThan(13);
    expect(ispDelta.medianDeltaMs!).toBeLessThan(15);

    const apiDelta = computeNodeHopDeltas(parsed.scan, 'ip:203.0.113.10');
    expect(apiDelta.sampleCount).toBe(1);
    expect(apiDelta.medianDeltaMs).toBeCloseTo(47.1 - 14.6, 5);
  });
});
