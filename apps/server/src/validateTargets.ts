import net from 'node:net';
import type { ApiErrorCode } from './errors.js';

export const MAX_TARGETS = 16;
export const MAX_EXPANDED_HOSTS = 256;
export const MIN_IPV4_PREFIX = 24;
export const MIN_IPV6_PREFIX = 120;
export const MAX_HOSTNAME_LENGTH = 253;

export type AddressFamily = 'ipv4' | 'ipv6';

export type ValidatedTargetsResult =
  | {
      ok: true;
      targets: string[];
      family: AddressFamily;
      expandedCount: number;
    }
  | {
      ok: false;
      code: ApiErrorCode;
      message: string;
      details?: Record<string, unknown>;
    };

const UNICODE_DASH_RE = /[\u2010-\u2015\u0096\u0097]/;
const FORBIDDEN_CHAR_RE = /[\s,;*%\\\x00-\x1f\x7f]/;
const STRICT_IPV4_RE = /^(?:0|[1-9][0-9]{0,2})(?:\.(?:0|[1-9][0-9]{0,2})){3}$/;
const STRICT_PREFIX_RE = /^(?:0|[1-9][0-9]*)$/;
const RFC1123_HOSTNAME_RE =
  /^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$/;
const IPV4_RANGE_RE = /^(?:[0-9]+(?:-[0-9]+)?)(?:\.(?:[0-9]+(?:-[0-9]+)?)){1,3}$/;
const NUMERIC_OR_HEX_LABEL_RE = /^(?:0[xX][0-9a-fA-F]+|[0-9]+)$/;
const ALL_NUMERIC_RE = /^[0-9]+$/;

function isStrictIpv4(value: string): boolean {
  if (!STRICT_IPV4_RE.test(value)) {
    return false;
  }
  const parts = value.split('.');
  if (parts.length !== 4) {
    return false;
  }
  for (const part of parts) {
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) {
      return false;
    }
  }
  return net.isIPv4(value);
}

function isStrictIpv6(value: string): boolean {
  if (value.includes('%')) {
    return false;
  }
  return net.isIPv6(value);
}

function isStrictHostname(value: string): boolean {
  if (value.length === 0 || value.length > MAX_HOSTNAME_LENGTH) {
    return false;
  }
  if (!RFC1123_HOSTNAME_RE.test(value)) {
    return false;
  }
  // Reject IPv4 octet ranges like 10.0.0.1-50 and shorthand numeric forms like 127.1 or 2130706433.
  if (IPV4_RANGE_RE.test(value)) {
    return false;
  }
  const labels = value.split('.');
  // Reject alternate IPv4 encodings (all decimal/octal/hex labels, e.g. 0x7f000001, 0x7f.0.0.1, 0177.0.0.1).
  if (labels.every((label) => NUMERIC_OR_HEX_LABEL_RE.test(label))) {
    return false;
  }
  // RFC 3696: top-level DNS labels must not be all-numeric.
  if (ALL_NUMERIC_RE.test(labels[labels.length - 1] ?? '')) {
    return false;
  }
  return true;
}

type ClassifiedTarget =
  | { ok: true; kind: 'ipv4' | 'ipv6' | 'hostname'; size: bigint }
  | { ok: false; code: ApiErrorCode; message: string };

function classifyTarget(target: string): ClassifiedTarget {
  if (target.length === 0) {
    return { ok: false, code: 'INVALID_TARGET', message: 'Target cannot be empty.' };
  }
  if (target.startsWith('-')) {
    return {
      ok: false,
      code: 'INVALID_TARGET',
      message: 'Targets cannot start with a hyphen.',
    };
  }
  if (UNICODE_DASH_RE.test(target)) {
    return {
      ok: false,
      code: 'INVALID_TARGET',
      message: 'Targets cannot contain Unicode dash characters.',
    };
  }
  if (FORBIDDEN_CHAR_RE.test(target)) {
    return {
      ok: false,
      code: 'INVALID_TARGET',
      message:
        'Targets cannot contain whitespace, commas, semicolons, wildcards, zone IDs, or control characters.',
    };
  }

  const slashIndex = target.indexOf('/');
  if (slashIndex !== -1) {
    if (target.indexOf('/', slashIndex + 1) !== -1) {
      return { ok: false, code: 'INVALID_TARGET', message: `Invalid CIDR target: ${target}` };
    }
    const addr = target.slice(0, slashIndex);
    const prefixStr = target.slice(slashIndex + 1);
    if (!STRICT_PREFIX_RE.test(prefixStr)) {
      return { ok: false, code: 'INVALID_TARGET', message: `Invalid CIDR prefix in: ${target}` };
    }
    const prefix = Number(prefixStr);

    if (isStrictIpv4(addr)) {
      if (prefix > 32) {
        return {
          ok: false,
          code: 'INVALID_TARGET',
          message: `IPv4 CIDR prefix out of range: /${prefix}`,
        };
      }
      if (prefix < MIN_IPV4_PREFIX) {
        return {
          ok: false,
          code: 'TARGET_LIMIT_EXCEEDED',
          message: `IPv4 CIDR prefix /${prefix} is too broad; minimum allowed is /${MIN_IPV4_PREFIX}.`,
        };
      }
      return {
        ok: true,
        kind: 'ipv4',
        size: 1n << BigInt(32 - prefix),
      };
    }

    if (isStrictIpv6(addr)) {
      if (prefix > 128) {
        return {
          ok: false,
          code: 'INVALID_TARGET',
          message: `IPv6 CIDR prefix out of range: /${prefix}`,
        };
      }
      if (prefix < MIN_IPV6_PREFIX) {
        return {
          ok: false,
          code: 'TARGET_LIMIT_EXCEEDED',
          message: `IPv6 CIDR prefix /${prefix} is too broad; minimum allowed is /${MIN_IPV6_PREFIX}.`,
        };
      }
      return {
        ok: true,
        kind: 'ipv6',
        size: 1n << BigInt(128 - prefix),
      };
    }

    return { ok: false, code: 'INVALID_TARGET', message: `Invalid CIDR address: ${target}` };
  }

  if (isStrictIpv4(target)) {
    return { ok: true, kind: 'ipv4', size: 1n };
  }
  if (isStrictIpv6(target)) {
    return { ok: true, kind: 'ipv6', size: 1n };
  }
  if (isStrictHostname(target)) {
    return { ok: true, kind: 'hostname', size: 1n };
  }

  return { ok: false, code: 'INVALID_TARGET', message: `Invalid target: ${target}` };
}

export function validateTargets(
  rawTargets: unknown,
  ipv6Option?: boolean,
): ValidatedTargetsResult {
  if (!Array.isArray(rawTargets)) {
    return {
      ok: false,
      code: 'INVALID_TARGET',
      message: 'targets must be an array of target strings.',
    };
  }
  if (rawTargets.length === 0) {
    return {
      ok: false,
      code: 'INVALID_TARGET',
      message: 'At least 1 target is required.',
    };
  }
  if (rawTargets.length > MAX_TARGETS) {
    return {
      ok: false,
      code: 'TARGET_LIMIT_EXCEEDED',
      message: `At most ${MAX_TARGETS} targets are allowed per scan.`,
      details: { count: rawTargets.length, max: MAX_TARGETS },
    };
  }

  const targets: string[] = [];
  let hasIpv4 = false;
  let hasIpv6 = false;
  let expandedCount = 0n;

  for (let i = 0; i < rawTargets.length; i += 1) {
    const item = rawTargets[i];
    if (typeof item !== 'string') {
      return {
        ok: false,
        code: 'INVALID_TARGET',
        message: `Target at index ${i} must be a string.`,
      };
    }
    const classified = classifyTarget(item);
    if (!classified.ok) {
      return {
        ok: false,
        code: classified.code,
        message: classified.message,
        details: { index: i },
      };
    }
    if (classified.kind === 'ipv4') {
      hasIpv4 = true;
    } else if (classified.kind === 'ipv6') {
      hasIpv6 = true;
    }
    expandedCount += classified.size;
    if (expandedCount > BigInt(MAX_EXPANDED_HOSTS)) {
      return {
        ok: false,
        code: 'TARGET_LIMIT_EXCEEDED',
        message: `Expanded target count exceeds the maximum of ${MAX_EXPANDED_HOSTS} hosts.`,
        details: { maxExpandedHosts: MAX_EXPANDED_HOSTS },
      };
    }
    targets.push(item);
  }

  if (hasIpv4 && hasIpv6) {
    return {
      ok: false,
      code: 'MIXED_ADDRESS_FAMILY',
      message: 'IPv4 and IPv6 targets cannot be mixed in the same scan.',
    };
  }
  if (hasIpv4 && ipv6Option === true) {
    return {
      ok: false,
      code: 'MIXED_ADDRESS_FAMILY',
      message: 'ipv6 cannot be enabled when IPv4 targets are specified.',
    };
  }
  if (hasIpv6 && ipv6Option === false) {
    return {
      ok: false,
      code: 'MIXED_ADDRESS_FAMILY',
      message: 'ipv6 cannot be disabled when IPv6 targets are specified.',
    };
  }

  const family: AddressFamily = hasIpv6 ? 'ipv6' : hasIpv4 ? 'ipv4' : ipv6Option ? 'ipv6' : 'ipv4';

  return {
    ok: true,
    targets,
    family,
    expandedCount: Number(expandedCount),
  };
}
