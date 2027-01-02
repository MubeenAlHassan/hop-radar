import { XMLParser, XMLValidator } from 'fast-xml-parser';
import { canonicalizeIp } from './cidr.js';
import type {
  DhcpDiscoveryInfo,
  NodeDiscoveryInfo,
  OnvifDiscoveryInfo,
  Scan,
  SsdpDiscoveryInfo,
  TopologyNode,
} from './types.js';

const MAX_DISCOVERY_XML_BYTES = 128 * 1024;
const MAX_FIELD_LENGTH = 200;

function hasForbiddenDtd(xml: string): boolean {
  if (/<!ENTITY\b/i.test(xml)) return true;
  if (/<!DOCTYPE\s[^>]*\[/i.test(xml)) return true;
  return false;
}

function capText(val: unknown): string | undefined {
  if (typeof val !== 'string') return undefined;
  const trimmed = val.trim().replace(/[\x00-\x1f\x7f]/g, ' ').replace(/\s+/g, ' ');
  if (!trimmed) return undefined;
  return trimmed.length > MAX_FIELD_LENGTH ? trimmed.slice(0, MAX_FIELD_LENGTH) : trimmed;
}

function createSafeXmlParser(): XMLParser {
  return new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: '@_',
    removeNSPrefix: true,
    parseAttributeValue: false,
    parseTagValue: false,
    trimValues: true,
    processEntities: false,
    ignoreDeclaration: true,
    ignorePiTags: true,
  });
}

function asRecord(val: unknown): Record<string, unknown> | null {
  return val !== null && typeof val === 'object' && !Array.isArray(val)
    ? (val as Record<string, unknown>)
    : null;
}

function readText(val: unknown): string | undefined {
  if (typeof val === 'string') return capText(val);
  const rec = asRecord(val);
  if (rec && typeof rec['#text'] === 'string') return capText(rec['#text']);
  return undefined;
}

/**
 * Parses a UPnP/SSDP device description XML document safely (no entities, bounded size).
 */
export function parseSsdpDeviceXml(xml: string): SsdpDiscoveryInfo | null {
  if (!xml || xml.length > MAX_DISCOVERY_XML_BYTES || hasForbiddenDtd(xml)) {
    return null;
  }
  if (XMLValidator.validate(xml) !== true) {
    return null;
  }
  let parsed: Record<string, unknown> | null;
  try {
    parsed = asRecord(createSafeXmlParser().parse(xml));
  } catch {
    return null;
  }
  const root = asRecord(parsed?.root);
  const device = asRecord(root?.device) ?? asRecord(parsed?.device);
  if (!device) return null;

  const info: SsdpDiscoveryInfo = {};
  const deviceType = readText(device.deviceType);
  const manufacturer = readText(device.manufacturer);
  const modelName = readText(device.modelName);
  const modelNumber = readText(device.modelNumber);
  const friendlyName = readText(device.friendlyName);
  const presentationUrl = readText(device.presentationURL);

  if (deviceType) info.deviceType = deviceType;
  if (manufacturer) info.manufacturer = manufacturer;
  if (modelName) info.modelName = modelName;
  if (modelNumber) info.modelNumber = modelNumber;
  if (friendlyName) info.friendlyName = friendlyName;
  if (presentationUrl) info.presentationUrl = presentationUrl;

  if (Object.keys(info).length === 0) return null;
  return info;
}

/**
 * Parses a WS-Discovery SOAP ProbeMatch XML response safely (ONVIF cameras/NVRs & Windows WSD).
 */
export function parseWsDiscoveryProbeMatch(xml: string): OnvifDiscoveryInfo | null {
  if (!xml || xml.length > MAX_DISCOVERY_XML_BYTES || hasForbiddenDtd(xml)) {
    return null;
  }
  if (XMLValidator.validate(xml) !== true) {
    return null;
  }
  let parsed: Record<string, unknown> | null;
  try {
    parsed = asRecord(createSafeXmlParser().parse(xml));
  } catch {
    return null;
  }
  const env = asRecord(parsed?.Envelope);
  const body = asRecord(env?.Body);
  const probeMatches = asRecord(body?.ProbeMatches);
  const rawMatch = probeMatches?.ProbeMatch;
  const match = Array.isArray(rawMatch) ? asRecord(rawMatch[0]) : asRecord(rawMatch);
  if (!match) return null;

  const typesRaw = readText(match.Types) ?? '';
  const scopesRaw = readText(match.Scopes) ?? '';

  const typeSet = new Set<string>();
  let isWsdPrinter = false;

  for (const token of typesRaw.split(/\s+/)) {
    if (!token) continue;
    const short = token.includes(':') ? token.slice(token.lastIndexOf(':') + 1) : token;
    if (short) typeSet.add(short);
    if (/PrintDeviceType|Printer/i.test(short)) {
      isWsdPrinter = true;
    }
  }

  let hardware: string | undefined;
  let name: string | undefined;

  for (const rawScope of scopesRaw.split(/\s+/)) {
    if (!rawScope) continue;
    let decoded = rawScope;
    try {
      decoded = decodeURIComponent(rawScope);
    } catch {
      // Keep raw scope
    }
    const typeMatch = /^onvif:\/\/www\.onvif\.org\/type\/(.+)$/i.exec(decoded);
    if (typeMatch?.[1]) {
      typeSet.add(capText(typeMatch[1]) ?? typeMatch[1]);
      continue;
    }
    const hwMatch = /^onvif:\/\/www\.onvif\.org\/hardware\/(.+)$/i.exec(decoded);
    if (hwMatch?.[1] && !hardware) {
      hardware = capText(hwMatch[1]);
      continue;
    }
    const nameMatch = /^onvif:\/\/www\.onvif\.org\/name\/(.+)$/i.exec(decoded);
    if (nameMatch?.[1] && !name) {
      name = capText(nameMatch[1]);
    }
  }

  if (typeSet.size === 0 && !hardware && !name && !isWsdPrinter) {
    return null;
  }

  return {
    types: [...typeSet],
    ...(hardware ? { hardware } : {}),
    ...(name ? { name } : {}),
    ...(isWsdPrinter ? { isWsdPrinter: true } : {}),
  };
}

export type DhcpLeaseFormat = 'dnsmasq' | 'kea-csv' | 'isc-dhcpd' | 'unknown';

export interface ParsedDhcpLeasesResult {
  format: DhcpLeaseFormat;
  byIp: Record<string, DhcpDiscoveryInfo>;
  count: number;
}

function normalizeMac(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const cleaned = raw.trim().toUpperCase().replace(/-/g, ':');
  if (!/^([0-9A-F]{2}:){5}[0-9A-F]{2}$/.test(cleaned)) return undefined;
  return cleaned;
}

function cleanDhcpHostname(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim().replace(/^"|"$/g, '');
  if (!trimmed || trimmed === '*' || trimmed === '-' || trimmed.toLowerCase() === 'unknown') {
    return undefined;
  }
  return capText(trimmed);
}

function normalizeKeyIp(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const trimmed = raw.trim();
  const canon = canonicalizeIp(trimmed);
  return canon?.ip ?? undefined;
}

/**
 * Pure parser for common router DHCP lease files:
 * - dnsmasq / OpenWrt (`<expiry> <mac> <ip> <hostname> <clientid>`)
 * - Kea DHCPv4 CSV (`address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,...`)
 * - ISC dhcpd (`lease <ip> { hardware ethernet <mac>; client-hostname "<name>"; }`)
 */
export function parseDhcpLeases(input: string): ParsedDhcpLeasesResult {
  const byIp: Record<string, DhcpDiscoveryInfo> = {};
  if (!input || !input.trim()) {
    return { format: 'unknown', byIp, count: 0 };
  }

  const text = input.replace(/\r\n/g, '\n');

  // 1. ISC dhcpd.leases format
  if (/\blease\s+[0-9a-fA-F.:]+\s*\{/.test(text)) {
    const blockRe = /lease\s+([0-9a-fA-F.:]+)\s*\{([^}]*)\}/g;
    let m: RegExpExecArray | null;
    while ((m = blockRe.exec(text)) !== null) {
      const ip = normalizeKeyIp(m[1]);
      if (!ip) continue;
      const body = m[2] ?? '';
      const macMatch = /hardware\s+ethernet\s+([0-9a-fA-F:.-]+)\s*;/i.exec(body);
      const hostMatch = /client-hostname\s+"([^"]+)"\s*;/i.exec(body);
      const mac = normalizeMac(macMatch?.[1]);
      const hostname = cleanDhcpHostname(hostMatch?.[1]);
      if (!mac && !hostname) continue;
      const prev = byIp[ip];
      byIp[ip] = {
        ...(prev ?? {}),
        ...(hostname ? { hostname } : {}),
        ...(mac ? { mac } : {}),
      };
    }
    return { format: 'isc-dhcpd', byIp, count: Object.keys(byIp).length };
  }

  const lines = text
    .split('\n')
    .map((l) => l.trim())
    .filter((l) => l.length > 0 && !l.startsWith('#'));

  if (lines.length === 0) {
    return { format: 'unknown', byIp, count: 0 };
  }

  // 2. Kea CSV format (header starts with address,hwaddr)
  const firstLower = lines[0]!.toLowerCase();
  if (firstLower.startsWith('address,') && firstLower.includes('hwaddr')) {
    const headers = lines[0]!.split(',').map((h) => h.trim().toLowerCase());
    const ipIdx = headers.indexOf('address');
    const macIdx = headers.indexOf('hwaddr');
    const hostIdx = headers.indexOf('hostname');
    for (let i = 1; i < lines.length; i += 1) {
      const cols = lines[i]!.split(',').map((c) => c.trim());
      const ip = ipIdx >= 0 ? normalizeKeyIp(cols[ipIdx]) : undefined;
      if (!ip) continue;
      const mac = macIdx >= 0 ? normalizeMac(cols[macIdx]) : undefined;
      const hostname = hostIdx >= 0 ? cleanDhcpHostname(cols[hostIdx]) : undefined;
      if (!mac && !hostname) continue;
      byIp[ip] = {
        ...(hostname ? { hostname } : {}),
        ...(mac ? { mac } : {}),
      };
    }
    return { format: 'kea-csv', byIp, count: Object.keys(byIp).length };
  }

  // 3. dnsmasq.leases format (`<expiry> <mac> <ip> <hostname> [client-id]`)
  let matchedDnsmasq = 0;
  for (const line of lines) {
    const parts = line.split(/\s+/);
    if (parts.length < 4) continue;
    if (!/^[0-9]+$/.test(parts[0]!)) continue;
    const mac = normalizeMac(parts[1]);
    const ip = normalizeKeyIp(parts[2]);
    if (!ip) continue;
    const hostname = cleanDhcpHostname(parts[3]);
    if (!mac && !hostname) continue;
    matchedDnsmasq += 1;
    byIp[ip] = {
      ...(hostname ? { hostname } : {}),
      ...(mac ? { mac } : {}),
    };
  }

  if (matchedDnsmasq > 0) {
    return { format: 'dnsmasq', byIp, count: Object.keys(byIp).length };
  }

  return { format: 'unknown', byIp, count: 0 };
}

function mergeStringArray(a?: readonly string[], b?: readonly string[]): string[] {
  const set = new Set<string>();
  if (a) for (const s of a) if (s) set.add(s);
  if (b) for (const s of b) if (s) set.add(s);
  return [...set];
}

export function mergeDiscoveryInfo(
  existing: NodeDiscoveryInfo | undefined,
  incoming: NodeDiscoveryInfo,
): NodeDiscoveryInfo {
  const out: NodeDiscoveryInfo = { ...(existing ?? {}) };

  if (incoming.mdns) {
    const prev = existing?.mdns;
    out.mdns = {
      ...(prev ?? {}),
      ...incoming.mdns,
      services: mergeStringArray(prev?.services, incoming.mdns.services),
    };
  }
  if (incoming.ssdp) {
    out.ssdp = { ...(existing?.ssdp ?? {}), ...incoming.ssdp };
  }
  if (incoming.onvif) {
    const prev = existing?.onvif;
    out.onvif = {
      ...(prev ?? {}),
      ...incoming.onvif,
      types: mergeStringArray(prev?.types, incoming.onvif.types),
      ...(prev?.isWsdPrinter || incoming.onvif.isWsdPrinter ? { isWsdPrinter: true } : {}),
    };
  }
  if (incoming.nbns) {
    const prev = existing?.nbns;
    out.nbns = {
      ...(prev ?? {}),
      ...incoming.nbns,
      roles: mergeStringArray(prev?.roles, incoming.nbns.roles),
    };
  }
  if (incoming.dhcp) {
    out.dhcp = { ...(existing?.dhcp ?? {}), ...incoming.dhcp };
  }
  if (incoming.probes && incoming.probes.length > 0) {
    const byKey = new Map<string, NonNullable<NodeDiscoveryInfo['probes']>[number]>();
    for (const p of existing?.probes ?? []) {
      byKey.set(`${p.protocol}:${p.port}:${p.kind}`, p);
    }
    for (const p of incoming.probes) {
      const k = `${p.protocol}:${p.port}:${p.kind}`;
      const prev = byKey.get(k);
      byKey.set(k, prev ? { ...prev, ...p } : p);
    }
    out.probes = [...byKey.values()];
  }

  return out;
}

/**
 * Immutably merges a map of canonical IP -> NodeDiscoveryInfo into a Scan.
 */
export function mergeDiscoveryIntoScan(
  scan: Scan,
  byIp: Record<string, NodeDiscoveryInfo>,
): { scan: Scan; matchedCount: number } {
  const normalized = new Map<string, NodeDiscoveryInfo>();
  for (const [rawIp, info] of Object.entries(byIp)) {
    const key = normalizeKeyIp(rawIp);
    if (!key) continue;
    normalized.set(key, mergeDiscoveryInfo(normalized.get(key), info));
  }

  if (normalized.size === 0) {
    return { scan, matchedCount: 0 };
  }

  let matchedCount = 0;
  const nextNodes: Record<string, TopologyNode> = { ...scan.nodes };

  for (const id of scan.nodeOrder) {
    const node = scan.nodes[id];
    if (!node || !node.ip || node.isOrigin || node.roles.silentHop) continue;
    const key = normalizeKeyIp(node.ip);
    const info = key ? normalized.get(key) : undefined;
    if (!info) continue;
    nextNodes[id] = {
      ...node,
      discovery: mergeDiscoveryInfo(node.discovery, info),
    };
    matchedCount += 1;
  }

  if (matchedCount === 0) {
    return { scan, matchedCount: 0 };
  }

  return {
    scan: { ...scan, nodes: nextNodes },
    matchedCount,
  };
}

/**
 * Immutably merges DHCP lease entries into a Scan by matching canonical IP or MAC address.
 */
export function mergeDhcpLeasesIntoScan(
  scan: Scan,
  byIp: Record<string, DhcpDiscoveryInfo>,
): { scan: Scan; matchedCount: number } {
  const byIpNorm = new Map<string, DhcpDiscoveryInfo>();
  const byMacNorm = new Map<string, DhcpDiscoveryInfo>();

  for (const [rawIp, info] of Object.entries(byIp)) {
    const ip = normalizeKeyIp(rawIp);
    if (ip) byIpNorm.set(ip, info);
    const mac = normalizeMac(info.mac);
    if (mac) byMacNorm.set(mac, info);
  }

  let matchedCount = 0;
  const nextNodes: Record<string, TopologyNode> = { ...scan.nodes };

  for (const id of scan.nodeOrder) {
    const node = scan.nodes[id];
    if (!node || node.isOrigin || node.roles.silentHop) continue;
    const ipKey = node.ip ? normalizeKeyIp(node.ip) : undefined;
    const macKey = node.mac?.address ? normalizeMac(node.mac.address) : undefined;
    const info =
      (ipKey ? byIpNorm.get(ipKey) : undefined) ??
      (macKey ? byMacNorm.get(macKey) : undefined);
    if (!info) continue;
    nextNodes[id] = {
      ...node,
      discovery: mergeDiscoveryInfo(node.discovery, { dhcp: info }),
    };
    matchedCount += 1;
  }

  if (matchedCount === 0) {
    return { scan, matchedCount: 0 };
  }

  return {
    scan: { ...scan, nodes: nextNodes },
    matchedCount,
  };
}
