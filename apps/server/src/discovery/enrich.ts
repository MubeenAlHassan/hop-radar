import net from 'node:net';
import {
  canonicalizeIp,
  mergeDiscoveryInfo,
  type NodeDiscoveryInfo,
} from '@hop-radar/parser';
import { MAX_EXPANDED_HOSTS } from '../validateTargets.js';
import { probeTargetApps, type AppProbeTarget } from './appProbes.js';
import { runMdnsProbe } from './mdns.js';
import { runNbnsProbe } from './nbns.js';
import { runSsdpProbe } from './ssdp.js';
import { runWsDiscoveryProbe } from './wsDiscovery.js';

export type { AppProbeTarget };

export interface EnrichStats {
  mdns: number;
  ssdp: number;
  onvif: number;
  nbns: number;
  probes: number;
  totalHosts: number;
}

export interface EnrichResult {
  byIp: Record<string, NodeDiscoveryInfo>;
  stats: EnrichStats;
  durationMs: number;
}

export interface EnrichOptions {
  timeoutMs?: number;
  includeAppProbes?: boolean;
  appProbeTargets?: readonly AppProbeTarget[];
}

function isPrivateLanIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    if (a === 10) return true;
    if (a === 172 && b !== undefined && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    return false;
  }
  const lower = ip.toLowerCase();
  return lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80:');
}

/**
 * Validates and canonicalizes an explicit list of target IP literals for LAN enrichment.
 * Strictly capped at MAX_EXPANDED_HOSTS (256), rejects hostnames, zone IDs, loopback,
 * link-local metadata (169.254.x.x), and non-private public internet IPs.
 */
export function validateEnrichTargets(rawTargets: unknown):
  | { ok: true; ips: string[]; allowedSet: Set<string>; ipv4s: string[] }
  | { ok: false; message: string } {
  if (!Array.isArray(rawTargets) || rawTargets.length === 0) {
    return { ok: false, message: 'targets must be a non-empty array of IP addresses.' };
  }
  if (rawTargets.length > MAX_EXPANDED_HOSTS) {
    return {
      ok: false,
      message: `At most ${MAX_EXPANDED_HOSTS} target IP addresses are allowed per enrich request.`,
    };
  }

  const allowedSet = new Set<string>();
  const ips: string[] = [];
  const ipv4s: string[] = [];

  for (const item of rawTargets) {
    if (typeof item !== 'string') {
      return { ok: false, message: 'Each target must be an IP address string.' };
    }
    const trimmed = item.trim();
    if (trimmed.includes('%') || net.isIP(trimmed) === 0) {
      return { ok: false, message: `Invalid IP literal target: ${trimmed}` };
    }
    if (!isPrivateLanIp(trimmed)) {
      continue;
    }
    const canon = canonicalizeIp(trimmed);
    if (!canon || allowedSet.has(canon.ip)) continue;
    allowedSet.add(canon.ip);
    ips.push(canon.ip);
    if (net.isIPv4(canon.ip)) {
      ipv4s.push(canon.ip);
    }
  }

  if (ips.length === 0) {
    return { ok: false, message: 'No eligible private LAN IP addresses to enrich.' };
  }

  return { ok: true, ips, allowedSet, ipv4s };
}

/**
 * Runs Tier 1 unprivileged LAN discovery protocols concurrently inside a bounded window:
 * - mDNS / DNS-SD (UDP 5353, QU unicast replies)
 * - SSDP / UPnP (UDP 1900 + SSRF/XXE-hardened HTTP XML fetch)
 * - WS-Discovery / ONVIF (UDP 3702)
 * - NBNS NBSTAT (UDP 137 unicast)
 */
export async function runTier1Enrichment(
  allowedSet: Set<string>,
  ipv4s: readonly string[],
  options: EnrichOptions = {},
): Promise<EnrichResult> {
  const start = Date.now();
  const timeoutMs = Math.min(Math.max(options.timeoutMs ?? 3200, 500), 6000);

  const shouldRunAppProbes =
    options.includeAppProbes === true &&
    Array.isArray(options.appProbeTargets) &&
    options.appProbeTargets.length > 0;

  const [mdnsRes, ssdpRes, onvifRes, nbnsRes, appProbesRes] = await Promise.all([
    runMdnsProbe({ allowedIps: allowedSet, timeoutMs }).catch(
      () => ({}) as Awaited<ReturnType<typeof runMdnsProbe>>,
    ),
    runSsdpProbe({ allowedIps: allowedSet, timeoutMs: Math.max(timeoutMs - 400, 500) }).catch(
      () => ({}) as Awaited<ReturnType<typeof runSsdpProbe>>,
    ),
    runWsDiscoveryProbe({
      allowedIps: allowedSet,
      timeoutMs: Math.max(timeoutMs - 400, 500),
    }).catch(() => ({}) as Awaited<ReturnType<typeof runWsDiscoveryProbe>>),
    runNbnsProbe({
      targetIpv4s: ipv4s,
      allowedIps: allowedSet,
      timeoutMs: Math.min(timeoutMs, 2200),
    }).catch(() => ({}) as Awaited<ReturnType<typeof runNbnsProbe>>),
    shouldRunAppProbes
      ? probeTargetApps(options.appProbeTargets!, allowedSet, {
          timeoutMs: Math.min(timeoutMs, 2000),
        }).catch(() => ({}) as Awaited<ReturnType<typeof probeTargetApps>>)
      : Promise.resolve({} as Awaited<ReturnType<typeof probeTargetApps>>),
  ]);

  const byIp: Record<string, NodeDiscoveryInfo> = {};
  const attach = (ip: string, patch: NodeDiscoveryInfo) => {
    byIp[ip] = mergeDiscoveryInfo(byIp[ip], patch);
  };

  for (const [ip, mdns] of Object.entries(mdnsRes)) {
    attach(ip, { mdns });
  }
  for (const [ip, ssdp] of Object.entries(ssdpRes)) {
    attach(ip, { ssdp });
  }
  for (const [ip, onvif] of Object.entries(onvifRes)) {
    attach(ip, { onvif });
  }
  for (const [ip, nbns] of Object.entries(nbnsRes)) {
    attach(ip, { nbns });
  }
  for (const [ip, probes] of Object.entries(appProbesRes)) {
    attach(ip, { probes });
  }

  return {
    byIp,
    stats: {
      mdns: Object.keys(mdnsRes).length,
      ssdp: Object.keys(ssdpRes).length,
      onvif: Object.keys(onvifRes).length,
      nbns: Object.keys(nbnsRes).length,
      probes: Object.keys(appProbesRes).length,
      totalHosts: Object.keys(byIp).length,
    },
    durationMs: Date.now() - start,
  };
}
