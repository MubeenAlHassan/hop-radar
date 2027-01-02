import { canonicalizeIp, type NodeDiscoveryInfo, type Scan } from '@hop-radar/parser';

export type ProfileId =
  | 'ping-trace'
  | 'service-trace'
  | 'os-trace'
  | 'unpriv-discovery'
  | 'unpriv-service';

export type ScanTiming = 'T3' | 'T4';

export const UPSTREAM_PROBE_TARGETS_IPV4 = ['1.1.1.1', '8.8.8.8'] as const;
export const UPSTREAM_PROBE_TARGETS_IPV6 = [
  '2606:4700:4700::1111',
  '2001:4860:4860::8888',
] as const;

export interface ScanProfileMeta {
  id: ProfileId;
  label: string;
  description: string;
  requiresRaw: boolean;
  isPingOnly: boolean;
  supportsUpstream: boolean;
  flags: string[];
}

export const CURATED_PROFILES: ScanProfileMeta[] = [
  {
    id: 'ping-trace',
    label: 'Discovery + Traceroute',
    description: 'Host discovery with hop-by-hop traceroute (-sn --traceroute)',
    requiresRaw: true,
    isPingOnly: true,
    supportsUpstream: true,
    flags: ['-sn', '--traceroute'],
  },
  {
    id: 'service-trace',
    label: 'Service & Version + Traceroute',
    description: 'SYN top-ports scan with version detection and traceroute (-sS -sV --top-ports 100 --traceroute)',
    requiresRaw: true,
    isPingOnly: false,
    supportsUpstream: true,
    flags: ['-sS', '-sV', '--top-ports', '100', '--traceroute'],
  },
  {
    id: 'os-trace',
    label: 'OS & Service + Traceroute',
    description: 'SYN scan with version, OS detection, and traceroute (-sS -sV -O --top-ports 100 --traceroute)',
    requiresRaw: true,
    isPingOnly: false,
    supportsUpstream: true,
    flags: ['-sS', '-sV', '-O', '--top-ports', '100', '--traceroute'],
  },
  {
    id: 'unpriv-discovery',
    label: 'Unprivileged Discovery',
    description: 'TCP ping discovery without raw sockets (-sn)',
    requiresRaw: false,
    isPingOnly: true,
    supportsUpstream: false,
    flags: ['-sn'],
  },
  {
    id: 'unpriv-service',
    label: 'Unprivileged Service Scan',
    description: 'TCP connect top-ports + version detection (-sT -sV --top-ports 100)',
    requiresRaw: false,
    isPingOnly: false,
    supportsUpstream: false,
    flags: ['-sT', '-sV', '--top-ports', '100'],
  },
];

export interface CapabilitiesResponse {
  nmapAvailable: boolean;
  nmapVersion: string | null;
  nmapPath?: string | null;
  rawPrivileged: boolean;
  privilegeReason?: string | null;
  checkedAt?: string;
  profiles?: Array<{
    id: string;
    label?: string;
    description?: string;
    requiresRaw?: boolean;
    available?: boolean;
  }>;
}

export type LiveScanStatus = 'running' | 'completed' | 'failed' | 'cancelled' | 'idle';

export interface LiveScanInfo {
  id: string;
  status: LiveScanStatus;
  profileId?: string;
  targets?: string[];
  progress?: number | null;
  phase?: string | null;
  message?: string | null;
  startedAt?: number | null;
  finishedAt?: number | null;
  elapsedSec?: number | null;
  error?: string | null;
  hasResult?: boolean;
  hasXml?: boolean;
}

export interface StartScanRequest {
  profileId: ProfileId;
  targets: string[];
  noDns?: boolean;
  skipDiscovery?: boolean;
  includeUpstream?: boolean;
  timing?: ScanTiming;
  ipv6?: boolean;
}

export interface ApiError {
  status: number;
  code: string;
  message: string;
}

export type ApiResult<T> = { ok: true; data: T } | { ok: false; error: ApiError };

async function readJsonSafe(res: Response): Promise<unknown> {
  const text = await res.text();
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

function toApiError(status: number, body: unknown, fallback: string): ApiError {
  if (body && typeof body === 'object') {
    const obj = body as Record<string, unknown>;
    const errObj = obj.error && typeof obj.error === 'object' ? (obj.error as Record<string, unknown>) : obj;
    const code = typeof errObj.code === 'string' ? errObj.code : `HTTP_${status}`;
    const message =
      typeof errObj.message === 'string'
        ? errObj.message
        : typeof obj.message === 'string'
          ? obj.message
          : fallback;
    return { status, code, message };
  }
  return { status, code: `HTTP_${status}`, message: fallback };
}

export async function fetchCapabilities(refresh = false): Promise<ApiResult<CapabilitiesResponse>> {
  const url = refresh ? '/api/capabilities?refresh=1' : '/api/capabilities';
  try {
    const res = await fetch(url, { headers: { Accept: 'application/json' } });
    const body = await readJsonSafe(res);
    if (!res.ok) {
      return { ok: false, error: toApiError(res.status, body, 'Failed to check live-scan capabilities.') };
    }
    const obj = (body ?? {}) as Record<string, unknown>;
    return {
      ok: true,
      data: {
        nmapAvailable: Boolean(obj.nmapAvailable),
        nmapVersion: typeof obj.nmapVersion === 'string' ? obj.nmapVersion : null,
        nmapPath: typeof obj.nmapPath === 'string' ? obj.nmapPath : null,
        rawPrivileged: Boolean(obj.rawPrivileged),
        privilegeReason:
          typeof obj.privilegeReason === 'string'
            ? obj.privilegeReason
            : typeof obj.reason === 'string'
              ? obj.reason
              : null,
        checkedAt:
          typeof obj.checkedAt === 'number' || typeof obj.checkedAt === 'string'
            ? String(obj.checkedAt)
            : undefined,
        profiles: Array.isArray(obj.profiles) ? (obj.profiles as CapabilitiesResponse['profiles']) : undefined,
      },
    };
  } catch (err) {
    return {
      ok: false,
      error: {
        status: 0,
        code: 'BACKEND_UNREACHABLE',
        message: err instanceof Error ? err.message : 'Backend server is unreachable.',
      },
    };
  }
}

export async function fetchCurrentScan(): Promise<ApiResult<LiveScanInfo | null>> {
  try {
    const res = await fetch('/api/scans/current', { headers: { Accept: 'application/json' } });
    if (res.status === 204 || res.status === 404) {
      return { ok: true, data: null };
    }
    const body = await readJsonSafe(res);
    if (!res.ok) {
      return { ok: false, error: toApiError(res.status, body, 'Failed to check current scan.') };
    }
    if (!body || typeof body !== 'object') return { ok: true, data: null };
    const obj = body as Record<string, unknown>;
    const current = obj.current;
    if (!current || typeof current !== 'object') return { ok: true, data: null };
    const scanObj = current as Record<string, unknown>;
    if (typeof scanObj.scanId !== 'string' || !scanObj.scanId) return { ok: true, data: null };
    return { ok: true, data: normalizeLiveScanInfo(scanObj) };
  } catch (err) {
    return {
      ok: false,
      error: {
        status: 0,
        code: 'BACKEND_UNREACHABLE',
        message: err instanceof Error ? err.message : 'Backend server is unreachable.',
      },
    };
  }
}

function normalizeLiveScanInfo(obj: Record<string, unknown>): LiveScanInfo {
  const rawStatus = typeof obj.status === 'string' ? obj.status : 'running';
  const status: LiveScanStatus =
    rawStatus === 'running' || rawStatus === 'cancelling'
      ? 'running'
      : rawStatus === 'completed' || rawStatus === 'failed' || rawStatus === 'cancelled' || rawStatus === 'idle'
        ? rawStatus
        : 'running';

  const id = typeof obj.scanId === 'string' ? obj.scanId : String(obj.id ?? '');
  const summary = obj.summary && typeof obj.summary === 'object' ? obj.summary : null;
  const errField =
    typeof obj.error === 'string'
      ? obj.error
      : obj.error && typeof obj.error === 'object' && typeof (obj.error as Record<string, unknown>).message === 'string'
        ? String((obj.error as Record<string, unknown>).message)
        : null;

  return {
    id,
    status,
    profileId: typeof obj.profileId === 'string' ? obj.profileId : undefined,
    targets: Array.isArray(obj.targets) ? obj.targets.map(String) : undefined,
    progress: typeof obj.progress === 'number' && Number.isFinite(obj.progress) ? obj.progress : null,
    phase: typeof obj.phase === 'string' ? obj.phase : null,
    message: typeof obj.message === 'string' ? obj.message : null,
    startedAt: typeof obj.startedAt === 'number' ? obj.startedAt : null,
    finishedAt: typeof obj.finishedAt === 'number' ? obj.finishedAt : null,
    elapsedSec:
      typeof obj.elapsedSec === 'number'
        ? obj.elapsedSec
        : typeof obj.startedAt === 'number' && typeof obj.finishedAt === 'number'
          ? Math.max(0, (obj.finishedAt - obj.startedAt) / 1000)
          : null,
    error: errField,
    hasResult:
      typeof obj.hasResult === 'boolean'
        ? obj.hasResult
        : status === 'completed' || (status === 'cancelled' && summary !== null),
    hasXml:
      typeof obj.hasXml === 'boolean'
        ? obj.hasXml
        : status === 'completed',
  };
}

export async function startLiveScan(req: StartScanRequest): Promise<ApiResult<LiveScanInfo>> {
  try {
    const res = await fetch('/api/scans', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-HopRadar-Request': '1',
      },
      body: JSON.stringify(req),
    });
    const body = await readJsonSafe(res);
    if (!res.ok) {
      return { ok: false, error: toApiError(res.status, body, 'Failed to start live scan.') };
    }
    const obj = (body ?? {}) as Record<string, unknown>;
    return {
      ok: true,
      data: normalizeLiveScanInfo({
        ...obj,
        profileId: req.profileId,
        targets: req.targets,
        status: typeof obj.status === 'string' ? obj.status : 'running',
      }),
    };
  } catch (err) {
    return {
      ok: false,
      error: {
        status: 0,
        code: 'BACKEND_UNREACHABLE',
        message: err instanceof Error ? err.message : 'Backend server is unreachable.',
      },
    };
  }
}

export async function cancelLiveScan(scanId: string): Promise<ApiResult<{ status: string }>> {
  try {
    const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/cancel`, {
      method: 'POST',
      headers: {
        'X-HopRadar-Request': '1',
      },
    });
    const body = await readJsonSafe(res);
    if (!res.ok) {
      return { ok: false, error: toApiError(res.status, body, 'Failed to cancel live scan.') };
    }
    const obj = (body ?? {}) as Record<string, unknown>;
    return { ok: true, data: { status: typeof obj.status === 'string' ? obj.status : 'cancelled' } };
  } catch (err) {
    return {
      ok: false,
      error: {
        status: 0,
        code: 'BACKEND_UNREACHABLE',
        message: err instanceof Error ? err.message : 'Backend server is unreachable.',
      },
    };
  }
}

export async function fetchScanResult(scanId: string): Promise<ApiResult<{ scan: Scan; warnings?: unknown[] }>> {
  try {
    const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/result`, {
      headers: { Accept: 'application/json' },
    });
    const body = await readJsonSafe(res);
    if (!res.ok) {
      return { ok: false, error: toApiError(res.status, body, 'Failed to fetch scan result.') };
    }
    const obj = (body ?? {}) as Record<string, unknown>;
    const scan = (obj.scan ?? obj) as Scan;
    if (!scan || typeof scan !== 'object' || !('nodes' in scan)) {
      return {
        ok: false,
        error: { status: 500, code: 'INVALID_RESULT', message: 'Server returned an unexpected scan format.' },
      };
    }
    return {
      ok: true,
      data: {
        scan,
        warnings: Array.isArray(obj.warnings) ? obj.warnings : undefined,
      },
    };
  } catch (err) {
    return {
      ok: false,
      error: {
        status: 0,
        code: 'BACKEND_UNREACHABLE',
        message: err instanceof Error ? err.message : 'Backend server is unreachable.',
      },
    };
  }
}

export function getScanXmlUrl(scanId: string): string {
  return `/api/scans/${encodeURIComponent(scanId)}/xml`;
}

export interface EnrichStats {
  mdns: number;
  ssdp: number;
  onvif: number;
  nbns: number;
  probes: number;
  totalHosts: number;
}

export interface AppProbeTarget {
  ip: string;
  ports: Array<{
    port: number;
    protocol: 'tcp';
    service?: string | null;
    tunnel?: 'ssl' | null;
  }>;
}

export interface EnrichLanOptions {
  includeAppProbes?: boolean;
  appProbeTargets?: AppProbeTarget[];
}

export interface EnrichResponse {
  byIp: Record<string, NodeDiscoveryInfo>;
  stats: EnrichStats;
  durationMs: number;
}

export async function enrichLanTargets(
  targets: string[],
  options?: EnrichLanOptions,
): Promise<ApiResult<EnrichResponse>> {
  try {
    const res = await fetch('/api/enrich', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'X-HopRadar-Request': '1',
      },
      body: JSON.stringify({
        targets,
        ...(options?.includeAppProbes
          ? {
              includeAppProbes: true,
              appProbeTargets: options.appProbeTargets ?? [],
            }
          : {}),
      }),
    });
    const body = await readJsonSafe(res);
    if (!res.ok) {
      return { ok: false, error: toApiError(res.status, body, 'LAN discovery enrichment failed.') };
    }
    const obj = (body ?? {}) as Record<string, unknown>;
    if (!obj || typeof obj.byIp !== 'object' || obj.byIp === null) {
      return {
        ok: false,
        error: { status: 500, code: 'INVALID_RESULT', message: 'Unexpected enrichment response.' },
      };
    }
    return { ok: true, data: obj as unknown as EnrichResponse };
  } catch (err) {
    return {
      ok: false,
      error: {
        status: 0,
        code: 'BACKEND_UNREACHABLE',
        message: err instanceof Error ? err.message : 'Backend server is unreachable.',
      },
    };
  }
}

export interface ScanEventHandlers {
  onProgress?: (data: {
    progress: number | null;
    phase: string | null;
    message: string | null;
    elapsedSec: number | null;
    eventId?: string;
  }) => void;
  onComplete?: (data: {
    scanId: string;
    status: LiveScanStatus;
    error?: string | null;
    hasResult?: boolean;
    hasXml?: boolean;
    eventId?: string;
  }) => void;
  onError?: (err: Event) => void;
}

export function subscribeScanEvents(
  scanId: string,
  handlers: ScanEventHandlers,
  lastEventId?: string,
): () => void {
  const qs = lastEventId ? `?lastEventId=${encodeURIComponent(lastEventId)}` : '';
  const url = `/api/scans/${encodeURIComponent(scanId)}/events${qs}`;
  const es = new EventSource(url);

  const handlePayload = (ev: MessageEvent, fallbackType: string) => {
    let parsed: Record<string, unknown> = {};
    try {
      parsed = JSON.parse(ev.data) as Record<string, unknown>;
    } catch {
      parsed = { message: String(ev.data) };
    }

    const type = typeof parsed.type === 'string' ? parsed.type : fallbackType;
    if (type === 'complete' || type === 'completed' || type === 'failed' || type === 'cancelled' || type === 'done') {
      const status: LiveScanStatus =
        parsed.status === 'failed' || type === 'failed'
          ? 'failed'
          : parsed.status === 'cancelled' || type === 'cancelled'
            ? 'cancelled'
            : 'completed';
      const errMsg =
        typeof parsed.error === 'string'
          ? parsed.error
          : parsed.error && typeof parsed.error === 'object' && typeof (parsed.error as Record<string, unknown>).message === 'string'
            ? String((parsed.error as Record<string, unknown>).message)
            : null;
      handlers.onComplete?.({
        scanId,
        status,
        error: errMsg,
        hasResult: typeof parsed.hasResult === 'boolean' ? parsed.hasResult : undefined,
        hasXml: typeof parsed.hasXml === 'boolean' ? parsed.hasXml : undefined,
        eventId: ev.lastEventId || undefined,
      });
      es.close();
      return;
    }

    const percent =
      typeof parsed.percent === 'number' && Number.isFinite(parsed.percent)
        ? parsed.percent
        : typeof parsed.progress === 'number' && Number.isFinite(parsed.progress)
          ? parsed.progress
          : null;
    const task =
      typeof parsed.task === 'string'
        ? parsed.task
        : typeof parsed.phase === 'string'
          ? parsed.phase
          : null;

    handlers.onProgress?.({
      progress: percent,
      phase: task,
      message: typeof parsed.message === 'string' ? parsed.message : null,
      elapsedSec:
        typeof parsed.elapsedSec === 'number' && Number.isFinite(parsed.elapsedSec) ? parsed.elapsedSec : null,
      eventId: ev.lastEventId || undefined,
    });
  };

  es.addEventListener('started', (e) => handlePayload(e as MessageEvent, 'started'));
  es.addEventListener('progress', (e) => handlePayload(e as MessageEvent, 'progress'));
  es.addEventListener('status', (e) => handlePayload(e as MessageEvent, 'progress'));
  es.addEventListener('log', (e) => handlePayload(e as MessageEvent, 'progress'));
  es.addEventListener('complete', (e) => handlePayload(e as MessageEvent, 'complete'));
  es.addEventListener('completed', (e) => handlePayload(e as MessageEvent, 'complete'));
  es.addEventListener('done', (e) => handlePayload(e as MessageEvent, 'complete'));
  es.addEventListener('failed', (e) => handlePayload(e as MessageEvent, 'failed'));
  es.addEventListener('cancelled', (e) => handlePayload(e as MessageEvent, 'cancelled'));
  es.onmessage = (e) => handlePayload(e, 'progress');
  es.onerror = (err) => {
    handlers.onError?.(err);
  };

  return () => {
    es.close();
  };
}

export function buildOfflineNmapCommand(
  profileId: ProfileId,
  targetsRaw: string,
  options: {
    noDns: boolean;
    skipDiscovery: boolean;
    includeUpstream?: boolean;
    timing: ScanTiming;
    ipv6: boolean;
  },
): string {
  const selected = CURATED_PROFILES.find((p) => p.id === profileId) ?? CURATED_PROFILES[0];
  // The offline command is executed manually with sudo, so promote discovery-only or
  // unprivileged profiles to os-trace to populate ports, -sV metadata/CPEs, -O OS hints,
  // traceroute hops, and open TCP targets for active app fingerprinting.
  const profile =
    selected.id === 'service-trace' || selected.id === 'os-trace'
      ? selected
      : (CURATED_PROFILES.find((p) => p.id === 'os-trace') ?? selected);
  const args: string[] = ['sudo', 'nmap'];
  if (options.ipv6) args.push('-6');
  args.push(...profile.flags);
  if (options.noDns) args.push('-n');
  if (options.skipDiscovery && !profile.isPingOnly) args.push('-Pn');
  args.push(`-${options.timing}`, '-oX', 'scan.xml');

  const tokens = targetsRaw
    .split(/[\s,]+/)
    .map((t) => t.trim())
    .filter(Boolean);
  const finalTargets =
    tokens.length > 0 ? [...tokens] : [options.ipv6 ? '2001:db8::/120' : '192.168.1.0/24'];
  if (options.includeUpstream) {
    const existing = new Set(
      finalTargets.map((t) => canonicalizeIp(t)?.ip ?? t.toLowerCase()),
    );
    const probes = options.ipv6 ? UPSTREAM_PROBE_TARGETS_IPV6 : UPSTREAM_PROBE_TARGETS_IPV4;
    for (const probe of probes) {
      const key = canonicalizeIp(probe)?.ip ?? probe.toLowerCase();
      if (!existing.has(key)) {
        existing.add(key);
        finalTargets.push(probe);
      }
    }
  }
  args.push('--', ...finalTargets);
  return args.join(' ');
}

export function parseTargetList(raw: string): string[] {
  return raw
    .split(/[\s,]+/)
    .map((t) => t.trim())
    .filter(Boolean);
}

export function validateLiveTargets(raw: string, ipv6: boolean): { ok: true; targets: string[] } | { ok: false; error: string } {
  const targets = parseTargetList(raw);
  if (targets.length === 0) {
    return { ok: false, error: 'Enter at least one target IP, CIDR, or hostname (max 16).' };
  }
  if (targets.length > 16) {
    return { ok: false, error: `Too many targets (${targets.length}). Maximum is 16.` };
  }
  for (const t of targets) {
    if (t.startsWith('-')) {
      return { ok: false, error: `Target "${t}" cannot start with "-".` };
    }
    if (t.includes('%')) {
      return { ok: false, error: `IPv6 zone IDs (e.g. "%eth0") in "${t}" are not allowed for live scans.` };
    }
    if (!/^[a-zA-Z0-9.:/\-]+$/.test(t)) {
      return { ok: false, error: `Target "${t}" contains invalid characters.` };
    }
    const looksV6 = t.includes(':');
    if (ipv6 && !looksV6 && /^\d{1,3}(\.\d{1,3}){3}(\/\d+)?$/.test(t)) {
      return { ok: false, error: `IPv4 target "${t}" cannot be mixed with IPv6 mode.` };
    }
    if (!ipv6 && looksV6) {
      return { ok: false, error: `IPv6 target "${t}" requires toggling IPv6 mode on.` };
    }
  }
  return { ok: true, targets };
}
