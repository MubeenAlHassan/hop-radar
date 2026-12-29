import type { AddressFamily } from './types.js';

export interface ParsedCidr {
  family: AddressFamily;
  network: bigint;
  prefix: number;
  mask: bigint;
  normalized: string;
}

export type CidrParseResult =
  | { ok: true; cidr: ParsedCidr }
  | { ok: false; error: string };

function parseIpv4BigInt(input: string): bigint | null {
  const parts = input.split('.');
  if (parts.length !== 4) return null;
  let value = 0n;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = (value << 8n) | BigInt(n);
  }
  return value;
}

function parseIpv6Groups(input: string): { groups: number[]; zoneId: string | null } | null {
  const zoneIdx = input.indexOf('%');
  const addr = zoneIdx >= 0 ? input.slice(0, zoneIdx) : input;
  const zoneId = zoneIdx >= 0 ? input.slice(zoneIdx + 1) : null;
  if (zoneId !== null && zoneId.length === 0) return null;
  if (!addr || !addr.includes(':')) return null;

  const halves = addr.split('::');
  if (halves.length > 2) return null;

  const parseSeg = (seg: string): number[] | null => {
    if (!seg) return [];
    const tokens = seg.split(':');
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4BigInt(tok);
        if (v4 === null) return null;
        out.push(Number((v4 >> 16n) & 0xffffn), Number(v4 & 0xffffn));
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };

  const left = parseSeg(halves[0]);
  if (!left) return null;

  let groups: number[];
  if (halves.length === 2) {
    const right = parseSeg(halves[1]);
    if (!right) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...new Array<number>(missing).fill(0), ...right];
  } else {
    if (left.length !== 8) return null;
    groups = left;
  }

  return { groups, zoneId };
}

/**
 * Formats IPv6 groups according to RFC 5952 (lowercase, longest run of >= 2 zeros compressed as `::`).
 */
function formatIpv6Rfc5952(groups: number[]): string {
  let bestStart = -1;
  let bestLen = 0;
  let currStart = -1;
  let currLen = 0;

  for (let i = 0; i < 8; i++) {
    if (groups[i] === 0) {
      if (currStart === -1) {
        currStart = i;
        currLen = 1;
      } else {
        currLen++;
      }
      if (currLen > bestLen) {
        bestStart = currStart;
        bestLen = currLen;
      }
    } else {
      currStart = -1;
      currLen = 0;
    }
  }

  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(':');
  }

  const left = groups.slice(0, bestStart).map((g) => g.toString(16)).join(':');
  const right = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(':');
  return `${left}::${right}`;
}

/**
 * Canonicalizes IPv4 (trimmed dotted-quad) and IPv6 (RFC 5952 lowercase compressed
 * address with zone ID preserved verbatim).
 */
export function canonicalizeIp(
  raw: string,
): { ip: string; family: AddressFamily } | null {
  const s = raw.trim();
  if (!s) return null;
  if (s.includes(':')) {
    const parsed = parseIpv6Groups(s);
    if (!parsed) return null;
    const base = formatIpv6Rfc5952(parsed.groups);
    const ip = parsed.zoneId !== null ? `${base}%${parsed.zoneId}` : base;
    return { ip, family: 'ipv6' };
  }
  const v4 = parseIpv4BigInt(s);
  if (v4 === null) return null;
  const ip = [24n, 16n, 8n, 0n].map((shift) => String((v4 >> shift) & 0xffn)).join('.');
  return { ip, family: 'ipv4' };
}

function ipToBigInt(raw: string): { value: bigint; family: AddressFamily } | null {
  if (raw.includes(':')) {
    const parsed = parseIpv6Groups(raw);
    if (!parsed) return null;
    let value = 0n;
    for (const g of parsed.groups) value = (value << 16n) | BigInt(g);
    return { value, family: 'ipv6' };
  }
  const v4 = parseIpv4BigInt(raw);
  if (v4 === null) return null;
  return { value: v4, family: 'ipv4' };
}

export function parseCidr(raw: string): CidrParseResult {
  const s = raw.trim();
  if (!s) return { ok: false, error: 'Empty CIDR' };
  const slashParts = s.split('/');
  if (slashParts.length > 2) {
    return { ok: false, error: 'Use IP or IP/prefix (e.g. 192.168.0.0/24)' };
  }

  const addrPart = slashParts[0];
  const prefixPart = slashParts[1];
  const canon = canonicalizeIp(addrPart);
  if (!canon) {
    return { ok: false, error: `Invalid ${addrPart.includes(':') ? 'IPv6' : 'IPv4'} address` };
  }

  const bits = canon.family === 'ipv6' ? 128 : 32;
  let prefix = bits;
  if (prefixPart !== undefined) {
    if (!/^\d{1,3}$/.test(prefixPart)) {
      return { ok: false, error: `Prefix must be 0–${bits}` };
    }
    prefix = Number(prefixPart);
    if (prefix < 0 || prefix > bits) {
      return { ok: false, error: `Prefix must be 0–${bits}` };
    }
  }

  const numeric = ipToBigInt(canon.ip);
  if (!numeric) return { ok: false, error: 'Invalid address' };

  const fullMask = (1n << BigInt(bits)) - 1n;
  const mask = prefix === 0 ? 0n : (fullMask << BigInt(bits - prefix)) & fullMask;
  const network = numeric.value & mask;

  return {
    ok: true,
    cidr: {
      family: canon.family,
      network,
      prefix,
      mask,
      normalized: `${canon.ip}/${prefix}`,
    },
  };
}

export function matchesCidr(ip: string | null, cidr: ParsedCidr): boolean {
  if (!ip) return false;
  const parsed = ipToBigInt(ip.trim());
  if (!parsed || parsed.family !== cidr.family) return false;
  return (parsed.value & cidr.mask) === cidr.network;
}
