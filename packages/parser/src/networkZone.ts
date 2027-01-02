import { canonicalizeIp, matchesCidr, parseCidr, type ParsedCidr } from './cidr.js';
import type { Scan, TopologyNode, TraceHop } from './types.js';

export type IpZone = 'loopback' | 'lan' | 'cgnat' | 'link_local' | 'wan' | 'unknown';

export type NetworkZone =
  | 'origin'
  | 'silent'
  | 'loopback'
  | 'lan'
  | 'double_nat'
  | 'cgnat'
  | 'link_local'
  | 'wan'
  | 'unknown';

export interface NetworkZoneInfo {
  zone: NetworkZone;
  label: string;
  shortLabel: string;
  description: string;
}

export interface TraceHopWithDelta extends TraceHop {
  /** Latency delta (ms) vs. the previous responsive hop (or Origin=0 ms for the first responsive hop). */
  deltaRttMs: number | null;
  /** TTL of the previous responsive hop (0 for Origin when this is the first responsive hop). */
  previousResponsiveTtl: number | null;
  /** RTT (ms) of the previous responsive hop (0 for Origin when this is the first responsive hop). */
  previousResponsiveRttMs: number | null;
  /** TTL gap since the previous responsive hop (> 1 indicates silent hops in between). */
  ttlGap: number | null;
  /** True when the hop responded faster than the prior responsive hop (jitter/asymmetry/rate-limiting). */
  isRttDrop: boolean;
}

export interface NodeHopDeltaSummary {
  medianDeltaMs: number | null;
  minDeltaMs: number | null;
  maxDeltaMs: number | null;
  sampleCount: number;
}

function mustCidr(raw: string): ParsedCidr {
  const parsed = parseCidr(raw);
  if (!parsed.ok) {
    throw new Error(`Invalid built-in CIDR "${raw}": ${parsed.error}`);
  }
  return parsed.cidr;
}

const IPV4_LOOPBACK = mustCidr('127.0.0.0/8');
const IPV4_LINK_LOCAL = mustCidr('169.254.0.0/16');
const IPV4_CGNAT = mustCidr('100.64.0.0/10');
const IPV4_PRIVATE_RANGES: readonly ParsedCidr[] = [
  mustCidr('10.0.0.0/8'),
  mustCidr('172.16.0.0/12'),
  mustCidr('192.168.0.0/16'),
];
const IPV4_NON_PUBLIC_RANGES: readonly ParsedCidr[] = [
  mustCidr('0.0.0.0/8'),
  mustCidr('192.0.0.0/24'),
  mustCidr('198.18.0.0/15'),
  mustCidr('224.0.0.0/4'),
  mustCidr('240.0.0.0/4'),
];

const IPV6_UNSPECIFIED = mustCidr('::/128');
const IPV6_LOOPBACK = mustCidr('::1/128');
const IPV6_LINK_LOCAL = mustCidr('fe80::/10');
const IPV6_ULA = mustCidr('fc00::/7');
const IPV6_MULTICAST = mustCidr('ff00::/8');
const IPV6_MAPPED_V4 = mustCidr('::ffff:0:0/96');

const ZONE_META: Readonly<Record<NetworkZone, Omit<NetworkZoneInfo, 'zone'>>> = {
  origin: {
    label: 'Origin',
    shortLabel: 'Origin',
    description: 'Scanner host where probes and traceroutes originate.',
  },
  silent: {
    label: 'Silent Hop',
    shortLabel: 'Silent',
    description: 'Unresponsive TTL gap placeholder along this trace path.',
  },
  loopback: {
    label: 'Loopback',
    shortLabel: 'Loopback',
    description: 'Local loopback address (127.0.0.0/8 or ::1).',
  },
  lan: {
    label: 'LAN',
    shortLabel: 'LAN',
    description: 'Private RFC 1918 IPv4 or Unique Local IPv6 (fc00::/7) address.',
  },
  double_nat: {
    label: 'Double-NAT',
    shortLabel: 'Double-NAT',
    description:
      'Private RFC 1918 or ULA transit router at hop 2 or beyond — typically indicates an upstream second router or double-NAT.',
  },
  cgnat: {
    label: 'CGNAT',
    shortLabel: 'CGNAT',
    description: 'Carrier-Grade NAT shared address space (RFC 6598, 100.64.0.0/10) managed by your ISP.',
  },
  link_local: {
    label: 'Link-local',
    shortLabel: 'Link-local',
    description: 'Link-local address (169.254.0.0/16 or fe80::/10) confined to the local segment.',
  },
  wan: {
    label: 'Public WAN',
    shortLabel: 'WAN',
    description: 'Publicly routable IP address outside your local network (ISP or internet hop).',
  },
  unknown: {
    label: 'Unknown',
    shortLabel: 'Unknown',
    description: 'Non-routable, multicast, benchmarking, or missing IP address.',
  },
};

function extractMappedIpv4(canonicalIpv6: string): string | null {
  const withoutZone = canonicalIpv6.split('%')[0] ?? canonicalIpv6;
  if (!matchesCidr(withoutZone, IPV6_MAPPED_V4)) return null;
  const lastColon = withoutZone.lastIndexOf(':');
  const tail = withoutZone.slice(lastColon + 1);
  if (tail.includes('.')) {
    return tail;
  }
  const parts = withoutZone.split('::');
  const left = parts[0] ? parts[0].split(':').filter(Boolean) : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  const groups =
    parts.length === 2 ? [...left, ...new Array<string>(Math.max(0, missing)).fill('0'), ...right] : left;
  if (groups.length !== 8) return null;
  const hi = parseInt(groups[6]!, 16);
  const lo = parseInt(groups[7]!, 16);
  if (!Number.isFinite(hi) || !Number.isFinite(lo)) return null;
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

/**
 * Classifies a raw IPv4 or IPv6 address (including RFC 5952 IPv6 with optional zone ID
 * and IPv4-mapped IPv6 addresses) into its routing zone.
 */
export function classifyIpZone(rawIp: string | null | undefined): IpZone {
  if (!rawIp) return 'unknown';
  const canon = canonicalizeIp(rawIp);
  if (!canon) return 'unknown';

  if (canon.family === 'ipv6') {
    const mappedV4 = extractMappedIpv4(canon.ip);
    if (mappedV4) {
      return classifyIpZone(mappedV4);
    }
    const bare = canon.ip.split('%')[0] ?? canon.ip;
    if (matchesCidr(bare, IPV6_LOOPBACK)) return 'loopback';
    if (matchesCidr(bare, IPV6_UNSPECIFIED) || matchesCidr(bare, IPV6_MULTICAST)) return 'unknown';
    if (matchesCidr(bare, IPV6_LINK_LOCAL)) return 'link_local';
    if (matchesCidr(bare, IPV6_ULA)) return 'lan';
    return 'wan';
  }

  const ip = canon.ip;
  if (matchesCidr(ip, IPV4_LOOPBACK)) return 'loopback';
  if (matchesCidr(ip, IPV4_LINK_LOCAL)) return 'link_local';
  if (matchesCidr(ip, IPV4_CGNAT)) return 'cgnat';
  if (IPV4_PRIVATE_RANGES.some((cidr) => matchesCidr(ip, cidr))) return 'lan';
  if (IPV4_NON_PUBLIC_RANGES.some((cidr) => matchesCidr(ip, cidr))) return 'unknown';
  return 'wan';
}

/**
 * Classifies a topology node's network zone, elevating private transit routers
 * whose minimum observed hop count is >= 2 to `'double_nat'`.
 */
export function classifyNodeZone(node: TopologyNode): NetworkZoneInfo {
  if (node.isOrigin) {
    return { zone: 'origin', ...ZONE_META.origin };
  }
  if (node.roles.silentHop) {
    return { zone: 'silent', ...ZONE_META.silent };
  }

  const ipZone = classifyIpZone(node.ip);
  if (
    ipZone === 'lan' &&
    node.roles.transitRouter &&
    node.hopCount !== null &&
    node.hopCount >= 2
  ) {
    return { zone: 'double_nat', ...ZONE_META.double_nat };
  }

  return { zone: ipZone, ...ZONE_META[ipZone] };
}

function isValidRtt(value: number | null | undefined): value is number {
  return value !== null && value !== undefined && Number.isFinite(value) && value >= 0;
}

function computeMedian(values: readonly number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid]!;
  return (sorted[mid - 1]! + sorted[mid]!) / 2;
}

/**
 * Annotates each hop in a traceroute record with its per-hop latency delta (`Δ RTT`).
 * Uses Origin (ttl 0, rtt 0 ms) as baseline for the first responsive hop.
 * Preserves negative deltas (common with ICMP rate-limiting or asymmetric routing).
 */
export function computeTraceHopDeltas(hops: readonly TraceHop[]): TraceHopWithDelta[] {
  let prevTtl = 0;
  let prevRttMs = 0;
  let hasPrev = true;

  return hops.map((hop) => {
    if (hop.isSilent || !isValidRtt(hop.rttMs)) {
      return {
        ...hop,
        deltaRttMs: null,
        previousResponsiveTtl: null,
        previousResponsiveRttMs: null,
        ttlGap: null,
        isRttDrop: false,
      };
    }

    const deltaRttMs = hasPrev ? hop.rttMs - prevRttMs : null;
    const ttlGap = hasPrev ? hop.ttl - prevTtl : null;
    const result: TraceHopWithDelta = {
      ...hop,
      deltaRttMs,
      previousResponsiveTtl: hasPrev ? prevTtl : null,
      previousResponsiveRttMs: hasPrev ? prevRttMs : null,
      ttlGap,
      isRttDrop: deltaRttMs !== null && deltaRttMs < 0,
    };

    prevTtl = hop.ttl;
    prevRttMs = hop.rttMs;
    hasPrev = true;
    return result;
  });
}

/**
 * Computes median, min, and max per-hop latency deltas observed for a node
 * across all non-loop hops in the scan's traceroutes.
 */
export function computeNodeHopDeltas(scan: Scan, nodeId: string): NodeHopDeltaSummary {
  const samples: number[] = [];
  for (const trace of scan.traces) {
    const annotated = computeTraceHopDeltas(trace.hops);
    for (const hop of annotated) {
      if (hop.nodeId === nodeId && !hop.isSilent && !hop.isLoop && hop.deltaRttMs !== null) {
        samples.push(hop.deltaRttMs);
      }
    }
  }

  if (samples.length === 0) {
    return {
      medianDeltaMs: null,
      minDeltaMs: null,
      maxDeltaMs: null,
      sampleCount: 0,
    };
  }

  return {
    medianDeltaMs: computeMedian(samples),
    minDeltaMs: Math.min(...samples),
    maxDeltaMs: Math.max(...samples),
    sampleCount: samples.length,
  };
}
