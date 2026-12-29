import type {
  DetectedFormat,
  ExtraPortsSummary,
  HostnameEntry,
  HostStatus,
  OsInfo,
  ParseWarning,
  PortInfo,
} from './types.js';

export interface RawAddress {
  addr: string;
  addrType: 'ipv4' | 'ipv6' | 'mac';
  vendor: string | null;
}

export interface RawTraceHop {
  ttl: number;
  ip: string | null;
  hostname: string | null;
  rttMs: number | null;
  isSilent: boolean;
}

export interface RawTrace {
  proto: string | null;
  port: number | null;
  hops: RawTraceHop[];
  incomplete: boolean;
}

export interface RawHost {
  addresses: RawAddress[];
  hostnames: HostnameEntry[];
  status: HostStatus;
  statusReason: string | null;
  statusReasonTtl: number | null;
  timedOut: boolean;
  probeMs: number | null;
  probeVarMs: number | null;
  timeoutMs: number | null;
  distance: number | null;
  ports: PortInfo[];
  extraPorts: ExtraPortsSummary[];
  os: OsInfo | null;
  trace: RawTrace | null;
}

export interface RawScanData {
  sourceFormat: DetectedFormat;
  scannerVersion: string | null;
  xmlOutputVersion: string | null;
  args: string | null;
  startedAt: number | null;
  finishedAt: number | null;
  elapsedSec: number | null;
  complete: boolean;
  exitStatus: 'success' | 'error' | 'unknown';
  errorMessage: string | null;
  hosts: RawHost[];
  warnings: ParseWarning[];
}

/**
 * Decodes only the 5 predefined XML entities.
 * `&amp;` is decoded last so `&amp;lt;` becomes `&lt;`, not `<`.
 */
export function decodeXmlEntities(value: string): string {
  if (!value.includes('&')) return value;
  return value
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&');
}

export function utf8ByteLength(value: string): number {
  return new TextEncoder().encode(value).byteLength;
}

export function median(values: number[]): number | null {
  if (values.length === 0) return null;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) {
    return sorted[mid];
  }
  return (sorted[mid - 1] + sorted[mid]) / 2;
}

export function computeDisplayLabel(
  hostnames: HostnameEntry[],
  fallbackIp: string | null,
): string {
  const userEntry = hostnames.find((h) => h.type === 'user' && h.name.length > 0);
  if (userEntry) return userEntry.name;
  const ptrEntry = hostnames.find((h) => h.type === 'PTR' && h.name.length > 0);
  if (ptrEntry) return ptrEntry.name;
  if (fallbackIp) return fallbackIp;
  return 'Unknown';
}

export function parseStrictFiniteNumber(raw: string): number | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (!/^-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?$/.test(trimmed)) return null;
  const num = Number(trimmed);
  return Number.isFinite(num) ? num : null;
}

export function parseNonNegativeInt(raw: string): number | null {
  const trimmed = raw.trim();
  if (!/^\d+$/.test(trimmed)) return null;
  const num = Number(trimmed);
  return Number.isSafeInteger(num) ? num : null;
}

export function normalizeHostStatus(
  raw: string,
  warnings: ParseWarning[],
  hostIp?: string,
  line?: number,
): HostStatus {
  const s = raw.trim().toLowerCase();
  if (s === 'up' || s === 'down' || s === 'unknown' || s === 'skipped') {
    return s;
  }
  warnings.push({
    code: 'UNKNOWN_HOST_STATUS',
    message: `Unrecognized host status "${raw}", mapped to "unknown".`,
    ...(hostIp ? { hostIp } : {}),
    ...(line !== undefined ? { line } : {}),
  });
  return 'unknown';
}

export function mergeHostnameEntries(
  existing: HostnameEntry[],
  incoming: HostnameEntry[],
): HostnameEntry[] {
  const seen = new Set(existing.map((h) => `${h.type}:${h.name}`));
  const result = [...existing];
  for (const entry of incoming) {
    const key = `${entry.type}:${entry.name}`;
    if (!seen.has(key)) {
      seen.add(key);
      result.push(entry);
    }
  }
  return result;
}
