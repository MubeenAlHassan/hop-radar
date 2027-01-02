import { canonicalizeIp } from '@hop-radar/parser';
import { ApiError } from './errors.js';
import { validateTargets, type AddressFamily } from './validateTargets.js';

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

export interface ProfileDefinition {
  readonly id: ProfileId;
  readonly requiresRaw: boolean;
  readonly supportsSkipDiscovery: boolean;
  readonly supportsUpstream: boolean;
  readonly flags: readonly string[];
}

export const PROFILES: Readonly<Record<ProfileId, ProfileDefinition>> = {
  'ping-trace': {
    id: 'ping-trace',
    requiresRaw: true,
    supportsSkipDiscovery: false,
    supportsUpstream: true,
    flags: ['-sn', '--traceroute'],
  },
  'service-trace': {
    id: 'service-trace',
    requiresRaw: true,
    supportsSkipDiscovery: true,
    supportsUpstream: true,
    flags: ['-sS', '-sV', '--top-ports', '100', '--traceroute'],
  },
  'os-trace': {
    id: 'os-trace',
    requiresRaw: true,
    supportsSkipDiscovery: true,
    supportsUpstream: true,
    flags: ['-sS', '-sV', '-O', '--top-ports', '100', '--traceroute'],
  },
  'unpriv-discovery': {
    id: 'unpriv-discovery',
    requiresRaw: false,
    supportsSkipDiscovery: false,
    supportsUpstream: false,
    flags: ['-sn'],
  },
  'unpriv-service': {
    id: 'unpriv-service',
    requiresRaw: false,
    supportsSkipDiscovery: true,
    supportsUpstream: false,
    flags: ['-sT', '-sV', '--top-ports', '100'],
  },
};

const ALLOWED_REQUEST_KEYS = new Set([
  'profileId',
  'targets',
  'noDns',
  'skipDiscovery',
  'includeUpstream',
  'timing',
  'ipv6',
]);

export interface ValidatedScanRequest {
  profileId: ProfileId;
  profile: ProfileDefinition;
  targets: string[];
  family: AddressFamily;
  expandedCount: number;
  noDns: boolean;
  skipDiscovery: boolean;
  includeUpstream: boolean;
  timing: ScanTiming;
  ipv6: boolean;
}

export function isProfileId(value: unknown): value is ProfileId {
  return typeof value === 'string' && Object.prototype.hasOwnProperty.call(PROFILES, value);
}

export function parseScanRequest(body: unknown): ValidatedScanRequest {
  if (typeof body !== 'object' || body === null || Array.isArray(body)) {
    throw new ApiError(400, 'INVALID_REQUEST', 'Request body must be a JSON object.');
  }

  const record = body as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!ALLOWED_REQUEST_KEYS.has(key)) {
      throw new ApiError(400, 'INVALID_REQUEST', `Unknown field: ${key}`);
    }
  }

  if (!isProfileId(record.profileId)) {
    throw new ApiError(400, 'UNKNOWN_PROFILE', 'Unknown or missing scan profile.');
  }
  const profile = PROFILES[record.profileId];

  if (record.noDns !== undefined && typeof record.noDns !== 'boolean') {
    throw new ApiError(400, 'INVALID_REQUEST', 'noDns must be a boolean.');
  }
  if (record.skipDiscovery !== undefined && typeof record.skipDiscovery !== 'boolean') {
    throw new ApiError(400, 'INVALID_REQUEST', 'skipDiscovery must be a boolean.');
  }
  if (record.includeUpstream !== undefined && typeof record.includeUpstream !== 'boolean') {
    throw new ApiError(400, 'INVALID_REQUEST', 'includeUpstream must be a boolean.');
  }
  if (record.ipv6 !== undefined && typeof record.ipv6 !== 'boolean') {
    throw new ApiError(400, 'INVALID_REQUEST', 'ipv6 must be a boolean.');
  }
  if (record.timing !== undefined && record.timing !== 'T3' && record.timing !== 'T4') {
    throw new ApiError(400, 'INVALID_REQUEST', 'timing must be "T3" or "T4".');
  }

  const skipDiscovery = record.skipDiscovery ?? false;
  if (skipDiscovery && !profile.supportsSkipDiscovery) {
    throw new ApiError(
      400,
      'UNSUPPORTED_OPTION',
      `skipDiscovery (-Pn) is not supported with profile "${profile.id}".`,
    );
  }

  const includeUpstream = record.includeUpstream ?? false;
  if (includeUpstream && !profile.supportsUpstream) {
    throw new ApiError(
      400,
      'UNSUPPORTED_OPTION',
      `includeUpstream is only supported with --traceroute profiles, not "${profile.id}".`,
    );
  }

  const targetsResult = validateTargets(record.targets, record.ipv6);
  if (!targetsResult.ok) {
    throw new ApiError(400, targetsResult.code, targetsResult.message, targetsResult.details);
  }

  return {
    profileId: profile.id,
    profile,
    targets: targetsResult.targets,
    family: targetsResult.family,
    expandedCount: targetsResult.expandedCount,
    noDns: record.noDns ?? false,
    skipDiscovery,
    includeUpstream,
    timing: record.timing ?? 'T3',
    ipv6: targetsResult.family === 'ipv6',
  };
}

export function resolveFinalTargets(request: ValidatedScanRequest): string[] {
  const finalTargets = [...request.targets];
  if (request.includeUpstream && request.profile.supportsUpstream) {
    const existing = new Set(
      finalTargets.map((t) => canonicalizeIp(t)?.ip ?? t.toLowerCase()),
    );
    const probes =
      request.family === 'ipv6' ? UPSTREAM_PROBE_TARGETS_IPV6 : UPSTREAM_PROBE_TARGETS_IPV4;
    for (const probe of probes) {
      const key = canonicalizeIp(probe)?.ip ?? probe.toLowerCase();
      if (!existing.has(key)) {
        existing.add(key);
        finalTargets.push(probe);
      }
    }
  }
  return finalTargets;
}

export function buildNmapArgs(
  request: ValidatedScanRequest,
  capability: { rawPrivileged: boolean; needsPrivilegedFlag: boolean },
): string[] {
  const args: string[] = [];

  if (!request.profile.requiresRaw) {
    args.push('--unprivileged');
  } else if (capability.rawPrivileged && capability.needsPrivilegedFlag) {
    // Nmap 7.98 requires --privileged before all privileged flags when running non-root with caps.
    args.push('--privileged');
  } else if (!capability.rawPrivileged) {
    args.push('--unprivileged');
  }

  args.push('--noninteractive', '--no-stylesheet', '--stats-every', '2s');
  args.push(request.family === 'ipv6' ? '-6' : '-4');
  args.push(...request.profile.flags);

  if (request.noDns) {
    args.push('-n');
  }
  if (request.skipDiscovery) {
    args.push('-Pn');
  }
  args.push(request.timing === 'T4' ? '-T4' : '-T3');

  args.push('-oX', '-');
  args.push('--', ...resolveFinalTargets(request));

  return args;
}
