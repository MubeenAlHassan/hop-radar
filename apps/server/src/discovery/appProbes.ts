import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import { canonicalizeIp, type AppProbeInfo } from '@hop-radar/parser';

const DEFAULT_TIMEOUT_MS = 2000;
const DEFAULT_MAX_BODY_BYTES = 64 * 1024;
const DEFAULT_MAX_PORTS_PER_HOST = 12;
const DEFAULT_CONCURRENCY = 10;
const MAX_SSH_BANNER_BYTES = 256;
const MAX_RTSP_BYTES = 2048;
const MAX_FIELD_LEN = 200;
const MAX_COOKIE_NAME_LEN = 64;
const MAX_COOKIE_NAMES = 20;
const MAX_SAN_ENTRIES = 10;
const MAX_FAVICON_PATH_LEN = 256;

const HTTP_PORTS = new Set([
  80, 81, 443, 591, 3000, 3001, 5000, 5001, 7878, 8000, 8006, 8008, 8060,
  8080, 8081, 8096, 8123, 8200, 8384, 8443, 8880, 8843, 8920, 8989, 9000,
  9001, 9090, 9443, 10000, 11434, 19999, 2283, 32400,
]);

const TLS_PORTS = new Set([443, 5001, 8006, 8443, 8843, 8920, 9443]);

const HTTP_SERVICE_RE = /http|https|ssl|web|mgmt|proxy/i;
const SSH_SERVICE_RE = /\bssh\b/i;
const RTSP_SERVICE_RE = /\brtsp\b/i;
const COOKIE_NAME_RE = /^[A-Za-z0-9!#$%&'*+\-.^_`|~]+$/;

export interface AppProbePort {
  port: number;
  protocol: 'tcp';
  service?: string | null;
  tunnel?: 'ssl' | null;
}

export interface AppProbeTarget {
  ip: string;
  ports: readonly AppProbePort[];
}

export interface AppProbeOptions {
  timeoutMs?: number;
  maxBodyBytes?: number;
  maxPortsPerHost?: number;
  concurrency?: number;
  /** Internal test-only override to allow loopback servers; NEVER expose via HTTP API. */
  allowLoopbackForTests?: boolean;
}

/**
 * Pure-TS MurmurHash3 x86 32-bit hash matching Python's `mmh3.hash()` (signed 32-bit int).
 */
export function murmurHash3X86_32(input: string | Buffer, seed = 0): number {
  const data = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  const len = data.length;
  const c1 = 0xcc9e2d51;
  const c2 = 0x1b873593;

  let h1 = seed | 0;
  const roundedEnd = len & ~0x3;

  for (let i = 0; i < roundedEnd; i += 4) {
    let k1 =
      (data[i]! & 0xff) |
      ((data[i + 1]! & 0xff) << 8) |
      ((data[i + 2]! & 0xff) << 16) |
      ((data[i + 3]! & 0xff) << 24);

    k1 = Math.imul(k1, c1);
    k1 = (k1 << 15) | (k1 >>> 17);
    k1 = Math.imul(k1, c2);

    h1 ^= k1;
    h1 = (h1 << 13) | (h1 >>> 19);
    h1 = (Math.imul(h1, 5) + 0xe6546b64) | 0;
  }

  let k1 = 0;
  const rem = len & 3;
  if (rem === 3) {
    k1 ^= (data[roundedEnd + 2]! & 0xff) << 16;
  }
  if (rem >= 2) {
    k1 ^= (data[roundedEnd + 1]! & 0xff) << 8;
  }
  if (rem >= 1) {
    k1 ^= data[roundedEnd]! & 0xff;
    k1 = Math.imul(k1, c1);
    k1 = (k1 << 15) | (k1 >>> 17);
    k1 = Math.imul(k1, c2);
    h1 ^= k1;
  }

  h1 ^= len;
  h1 ^= h1 >>> 16;
  h1 = Math.imul(h1, 0x85ebca6b);
  h1 ^= h1 >>> 13;
  h1 = Math.imul(h1, 0xc2b2ae35);
  h1 ^= h1 >>> 16;

  return h1 | 0;
}

/**
 * Shodan-compatible favicon hash: Base64 wrapped at 76 chars joined by LF (`\n`)
 * with trailing `\n` (matching Python `base64.encodebytes()`), then signed 32-bit
 * MurmurHash3 x86_32 with seed 0.
 */
export function computeShodanFaviconHash(iconBytes: Buffer): number {
  if (iconBytes.length === 0) {
    return murmurHash3X86_32('', 0);
  }
  const b64 = iconBytes.toString('base64');
  const lines: string[] = [];
  for (let i = 0; i < b64.length; i += 76) {
    lines.push(b64.slice(i, i + 76));
  }
  return murmurHash3X86_32(`${lines.join('\n')}\n`, 0);
}

function sanitizeText(raw: string | undefined, maxLen = MAX_FIELD_LEN): string | undefined {
  if (!raw) return undefined;
  const cleaned = raw.replace(/[\x00-\x1f\x7f]/g, ' ').replace(/\s+/g, ' ').trim();
  if (!cleaned) return undefined;
  return cleaned.length > maxLen ? cleaned.slice(0, maxLen) : cleaned;
}

function decodeHtmlEntities(input: string): string {
  return input.replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z]+);/g, (full, entity: string) => {
    const lower = entity.toLowerCase();
    if (lower === 'amp') return '&';
    if (lower === 'lt') return '<';
    if (lower === 'gt') return '>';
    if (lower === 'quot') return '"';
    if (lower === 'apos' || lower === '#39') return "'";
    if (lower === 'nbsp') return ' ';
    if (lower.startsWith('#x')) {
      const code = Number.parseInt(lower.slice(2), 16);
      if (Number.isFinite(code) && code >= 0 && code <= 0x10ffff) {
        return String.fromCodePoint(code);
      }
      return full;
    }
    if (lower.startsWith('#')) {
      const code = Number.parseInt(lower.slice(1), 10);
      if (Number.isFinite(code) && code >= 0 && code <= 0x10ffff) {
        return String.fromCodePoint(code);
      }
      return full;
    }
    return full;
  });
}

export function extractHtmlTitle(html: string): string | undefined {
  const match = /<title\b[^>]*>([\s\S]*?)<\/title>/i.exec(html);
  if (!match?.[1]) return undefined;
  const decoded = decodeHtmlEntities(match[1]);
  return sanitizeText(decoded, MAX_FIELD_LEN);
}

export function extractCookieNames(
  setCookieHeaders: string | string[] | undefined,
): string[] {
  if (!setCookieHeaders) return [];
  const rawList = Array.isArray(setCookieHeaders)
    ? setCookieHeaders
    : [setCookieHeaders];
  const seen = new Set<string>();
  const out: string[] = [];

  for (const header of rawList) {
    if (typeof header !== 'string') continue;
    const semi = header.indexOf(';');
    const pair = (semi >= 0 ? header.slice(0, semi) : header).trim();
    const eq = pair.indexOf('=');
    if (eq <= 0) continue;
    const name = pair.slice(0, eq).trim();
    if (!name || name.length > MAX_COOKIE_NAME_LEN) continue;
    if (!COOKIE_NAME_RE.test(name)) continue;
    if (seen.has(name)) continue;
    seen.add(name);
    out.push(name);
    if (out.length >= MAX_COOKIE_NAMES) break;
  }

  return out;
}

export function extractAuthRealm(wwwAuthenticate: string | undefined): string | undefined {
  if (!wwwAuthenticate) return undefined;
  const quoted = /realm\s*=\s*"([^"]*)"/i.exec(wwwAuthenticate);
  if (quoted?.[1] !== undefined) {
    return sanitizeText(quoted[1], MAX_FIELD_LEN);
  }
  const unquoted = /realm\s*=\s*([^\s,]+)/i.exec(wwwAuthenticate);
  if (unquoted?.[1]) {
    return sanitizeText(unquoted[1], MAX_FIELD_LEN);
  }
  return undefined;
}

function getHtmlAttr(tag: string, attrName: string): string | undefined {
  const re = new RegExp(
    `\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>` + '`]+))',
    'i',
  );
  const m = re.exec(tag);
  return m ? (m[1] ?? m[2] ?? m[3]) : undefined;
}

/**
 * Extracts a safe same-origin root-relative favicon path from HTML `<link rel="icon">`.
 * Rejects absolute URLs, protocol-relative (`//`), `data:`, `javascript:`, backslashes,
 * and control/whitespace characters.
 */
export function extractFaviconPath(html: string): string | null {
  const linkRe = /<link\b[^>]*>/gi;
  let match: RegExpExecArray | null;

  while ((match = linkRe.exec(html)) !== null) {
    const tag = match[0];
    const relRaw = getHtmlAttr(tag, 'rel');
    if (!relRaw) continue;
    const relTokens = relRaw.trim().toLowerCase().split(/\s+/);
    if (!relTokens.includes('icon')) continue;

    const hrefRaw = getHtmlAttr(tag, 'href');
    if (!hrefRaw) continue;
    const href = decodeHtmlEntities(hrefRaw).trim();
    if (!href || href.length > MAX_FAVICON_PATH_LEN) continue;
    if (/[\x00-\x20\x7f\\]/.test(href)) continue;
    // Must be a single-slash root-relative path (reject //evil.com, http://, data:, javascript:, etc.)
    if (!href.startsWith('/') || href.startsWith('//')) continue;

    const lower = href.toLowerCase();
    if (lower.startsWith('/data:') || lower.startsWith('/javascript:')) continue;

    try {
      const parsed = new URL(href, 'http://hopradar.invalid');
      if (parsed.origin !== 'http://hopradar.invalid') continue;
      if (!parsed.pathname.startsWith('/') || parsed.pathname.startsWith('//')) continue;
      const candidate = `${parsed.pathname}${parsed.search}`;
      if (candidate.length > MAX_FAVICON_PATH_LEN) continue;
      return candidate;
    } catch {
      continue;
    }
  }

  return null;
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

function isLoopbackIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    return ip.startsWith('127.');
  }
  const lower = ip.toLowerCase();
  return lower === '::1';
}

function isValidTargetIp(
  rawIp: string,
  allowedSet: Set<string>,
  allowLoopbackForTests: boolean,
): string | null {
  if (typeof rawIp !== 'string') return null;
  const trimmed = rawIp.trim();
  if (!trimmed || trimmed.includes('%') || net.isIP(trimmed) === 0) return null;
  const canon = canonicalizeIp(trimmed);
  if (!canon) return null;
  if (!allowedSet.has(canon.ip)) return null;
  if (isPrivateLanIp(canon.ip)) return canon.ip;
  if (allowLoopbackForTests && isLoopbackIp(canon.ip)) return canon.ip;
  return null;
}

function isSshPort(p: AppProbePort): boolean {
  return p.port === 22 || (p.service ? SSH_SERVICE_RE.test(p.service) : false);
}

function isRtspPort(p: AppProbePort): boolean {
  return p.port === 554 || (p.service ? RTSP_SERVICE_RE.test(p.service) : false);
}

function isHttpPort(p: AppProbePort): boolean {
  return (
    HTTP_PORTS.has(p.port) ||
    p.tunnel === 'ssl' ||
    (p.service ? HTTP_SERVICE_RE.test(p.service) : false)
  );
}

function firstCertField(val: string | string[] | undefined): string | undefined {
  if (typeof val === 'string') return sanitizeText(val, MAX_FIELD_LEN);
  if (Array.isArray(val) && typeof val[0] === 'string') {
    return sanitizeText(val[0], MAX_FIELD_LEN);
  }
  return undefined;
}

function extractTlsMetadata(socket: net.Socket): {
  tlsCn?: string;
  tlsOrg?: string;
  tlsSan?: string[];
  tlsIssuer?: string;
} {
  if (!(socket instanceof tls.TLSSocket)) return {};
  let cert: tls.PeerCertificate;
  try {
    cert = socket.getPeerCertificate(false);
  } catch {
    return {};
  }
  if (!cert || Object.keys(cert).length === 0) return {};

  const tlsCn = firstCertField(cert.subject?.CN);
  const tlsOrg = firstCertField(cert.subject?.O);
  const tlsIssuer =
    firstCertField(cert.issuer?.CN) ?? firstCertField(cert.issuer?.O);

  const sanSet = new Set<string>();
  if (typeof cert.subjectaltname === 'string') {
    for (const part of cert.subjectaltname.split(',')) {
      const cleaned = sanitizeText(part, MAX_FIELD_LEN);
      if (cleaned) sanSet.add(cleaned);
      if (sanSet.size >= MAX_SAN_ENTRIES) break;
    }
  }
  const tlsSan = sanSet.size > 0 ? [...sanSet] : undefined;

  return {
    ...(tlsCn ? { tlsCn } : {}),
    ...(tlsOrg ? { tlsOrg } : {}),
    ...(tlsSan ? { tlsSan } : {}),
    ...(tlsIssuer ? { tlsIssuer } : {}),
  };
}

interface HttpRawResult {
  statusCode?: number;
  headers: http.IncomingHttpHeaders;
  body: Buffer;
  truncated: boolean;
  tlsMeta: ReturnType<typeof extractTlsMetadata>;
}

function formatHostHeader(ip: string, port: number, useTls: boolean): string {
  const hostPart = net.isIPv6(ip) ? `[${ip}]` : ip;
  const defaultPort = useTls ? 443 : 80;
  return port === defaultPort ? hostPart : `${hostPart}:${port}`;
}

function httpGetOnce(
  ip: string,
  port: number,
  path: string,
  useTls: boolean,
  timeoutMs: number,
  maxBodyBytes: number,
  captureBodyOnOverflow: boolean,
): Promise<HttpRawResult | null> {
  return new Promise((resolve) => {
    let settled = false;
    let req: http.ClientRequest | null = null;
    let timer: NodeJS.Timeout | null = null;

    const finish = (value: HttpRawResult | null) => {
      if (settled) return;
      settled = true;
      if (timer) clearTimeout(timer);
      if (req && !req.destroyed) {
        req.destroy();
      }
      resolve(value);
    };

    timer = setTimeout(() => finish(null), timeoutMs);

    const requestOptions: https.RequestOptions = {
      protocol: useTls ? 'https:' : 'http:',
      hostname: ip,
      port,
      path,
      method: 'GET',
      agent: false,
      timeout: timeoutMs,
      headers: {
        Host: formatHostHeader(ip, port, useTls),
        Accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.1',
        Connection: 'close',
        'User-Agent': 'HopRadar/1.0',
      },
      ...(useTls ? { rejectUnauthorized: false } : {}),
    };

    const client = useTls ? https : http;
    try {
      req = client.request(requestOptions, (res) => {
        const statusCode = res.statusCode;
        const headers = res.headers;
        const tlsMeta = useTls ? extractTlsMetadata(res.socket) : {};

        // Never follow redirects — capture Location header and finish immediately.
        if (statusCode !== undefined && statusCode >= 300 && statusCode < 400) {
          res.destroy();
          finish({
            statusCode,
            headers,
            body: Buffer.alloc(0),
            truncated: false,
            tlsMeta,
          });
          return;
        }

        const chunks: Buffer[] = [];
        let total = 0;
        let truncated = false;

        res.on('data', (chunk: Buffer) => {
          if (settled) return;
          if (total + chunk.byteLength > maxBodyBytes) {
            truncated = true;
            if (!captureBodyOnOverflow) {
              finish(null);
              return;
            }
            const remaining = maxBodyBytes - total;
            if (remaining > 0) {
              chunks.push(chunk.subarray(0, remaining));
              total += remaining;
            }
            res.destroy();
            finish({
              statusCode,
              headers,
              body: Buffer.concat(chunks),
              truncated: true,
              tlsMeta,
            });
            return;
          }
          chunks.push(chunk);
          total += chunk.byteLength;
        });

        res.on('end', () => {
          finish({
            statusCode,
            headers,
            body: Buffer.concat(chunks),
            truncated,
            tlsMeta,
          });
        });

        res.on('error', () => {
          if (chunks.length > 0 && captureBodyOnOverflow) {
            finish({
              statusCode,
              headers,
              body: Buffer.concat(chunks),
              truncated: true,
              tlsMeta,
            });
          } else {
            finish(null);
          }
        });
      });
    } catch {
      finish(null);
      return;
    }

    req.on('timeout', () => finish(null));
    req.on('error', () => finish(null));
    req.end();
  });
}

function headerToString(val: string | string[] | undefined): string | undefined {
  if (typeof val === 'string') return val;
  if (Array.isArray(val) && typeof val[0] === 'string') return val[0];
  return undefined;
}

async function probeHttpPort(
  ip: string,
  portInfo: AppProbePort,
  timeoutMs: number,
  maxBodyBytes: number,
): Promise<AppProbeInfo | null> {
  const useTls =
    portInfo.tunnel === 'ssl' ||
    TLS_PORTS.has(portInfo.port) ||
    (portInfo.service ? /https/i.test(portInfo.service) : false);

  const rootRes = await httpGetOnce(
    ip,
    portInfo.port,
    '/',
    useTls,
    timeoutMs,
    maxBodyBytes,
    true,
  );
  if (!rootRes) return null;

  const html = rootRes.body.toString('utf8');
  const title = extractHtmlTitle(html);
  const serverHeader = sanitizeText(headerToString(rootRes.headers.server));
  const poweredBy = sanitizeText(headerToString(rootRes.headers['x-powered-by']));
  const authRealm = extractAuthRealm(
    headerToString(rootRes.headers['www-authenticate']),
  );
  const locationHeader = sanitizeText(
    headerToString(rootRes.headers.location),
    MAX_FAVICON_PATH_LEN,
  );
  const cookieNames = extractCookieNames(rootRes.headers['set-cookie']);

  let faviconMmh3: number | undefined;
  if (rootRes.statusCode === 200) {
    const faviconPath = extractFaviconPath(html) ?? '/favicon.ico';
    const iconRes = await httpGetOnce(
      ip,
      portInfo.port,
      faviconPath,
      useTls,
      timeoutMs,
      maxBodyBytes,
      false,
    );
    if (
      iconRes &&
      iconRes.statusCode === 200 &&
      !iconRes.truncated &&
      iconRes.body.length > 0
    ) {
      const contentType = headerToString(iconRes.headers['content-type']) ?? '';
      if (!/^\s*text\/html\b/i.test(contentType)) {
        faviconMmh3 = computeShodanFaviconHash(iconRes.body);
      }
    }
  }

  const info: AppProbeInfo = {
    port: portInfo.port,
    protocol: 'tcp',
    kind: 'http',
    ...(rootRes.statusCode !== undefined ? { statusCode: rootRes.statusCode } : {}),
    ...(title ? { title } : {}),
    ...(serverHeader ? { serverHeader } : {}),
    ...(poweredBy ? { poweredBy } : {}),
    ...(authRealm ? { authRealm } : {}),
    ...(locationHeader ? { locationHeader } : {}),
    ...(cookieNames.length > 0 ? { cookieNames } : {}),
    ...(faviconMmh3 !== undefined ? { faviconMmh3 } : {}),
    ...rootRes.tlsMeta,
  };

  return info;
}

function probeSshPort(
  ip: string,
  port: number,
  timeoutMs: number,
): Promise<AppProbeInfo | null> {
  return new Promise((resolve) => {
    let settled = false;
    let total = 0;
    const chunks: Buffer[] = [];

    const socket = net.createConnection({ host: ip, port });
    const timer = setTimeout(() => finish(null), timeoutMs);

    const finish = (value: AppProbeInfo | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (!socket.destroyed) socket.destroy();
      resolve(value);
    };

    const parseBanner = () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      const newlineIdx = raw.search(/[\r\n]/);
      const firstLine = newlineIdx >= 0 ? raw.slice(0, newlineIdx) : raw;
      const banner = sanitizeText(firstLine, MAX_FIELD_LEN);
      if (!banner) return null;
      return {
        port,
        protocol: 'tcp' as const,
        kind: 'ssh' as const,
        banner,
      };
    };

    socket.on('data', (chunk: Buffer) => {
      if (settled) return;
      const remaining = MAX_SSH_BANNER_BYTES - total;
      if (remaining > 0) {
        const slice = chunk.subarray(0, remaining);
        chunks.push(slice);
        total += slice.byteLength;
      }
      if (chunk.includes(0x0a) || total >= MAX_SSH_BANNER_BYTES) {
        finish(parseBanner());
      }
    });

    socket.on('end', () => finish(parseBanner()));
    socket.on('error', () => finish(null));
  });
}

function probeRtspPort(
  ip: string,
  port: number,
  timeoutMs: number,
): Promise<AppProbeInfo | null> {
  return new Promise((resolve) => {
    let settled = false;
    let total = 0;
    const chunks: Buffer[] = [];

    const socket = net.createConnection({ host: ip, port });
    const timer = setTimeout(() => finish(null), timeoutMs);

    const finish = (value: AppProbeInfo | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (!socket.destroyed) socket.destroy();
      resolve(value);
    };

    const parseResponse = () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw.trim()) return null;
      const lines = raw.split(/\r?\n/);
      const banner = sanitizeText(lines[0], MAX_FIELD_LEN);
      let serverHeader: string | undefined;
      for (let i = 1; i < lines.length; i += 1) {
        const line = lines[i]!;
        if (!line.trim()) break;
        const colon = line.indexOf(':');
        if (colon <= 0) continue;
        const key = line.slice(0, colon).trim().toLowerCase();
        if (key === 'server') {
          serverHeader = sanitizeText(line.slice(colon + 1), MAX_FIELD_LEN);
          break;
        }
      }
      if (!banner && !serverHeader) return null;
      return {
        port,
        protocol: 'tcp' as const,
        kind: 'rtsp' as const,
        ...(serverHeader ? { serverHeader } : {}),
        ...(banner ? { banner } : {}),
      };
    };

    socket.on('connect', () => {
      if (settled) return;
      socket.write('OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n');
    });

    socket.on('data', (chunk: Buffer) => {
      if (settled) return;
      const remaining = MAX_RTSP_BYTES - total;
      if (remaining > 0) {
        const slice = chunk.subarray(0, remaining);
        chunks.push(slice);
        total += slice.byteLength;
      }
      const text = Buffer.concat(chunks).toString('utf8');
      if (text.includes('\r\n\r\n') || text.includes('\n\n') || total >= MAX_RTSP_BYTES) {
        finish(parseResponse());
      }
    });

    socket.on('end', () => finish(parseResponse()));
    socket.on('error', () => finish(null));
  });
}

/**
 * Runs bounded, read-only Tier 2 application probes against explicitly open TCP ports
 * on allowlisted private LAN hosts (ADR 0003 compliant).
 */
export async function probeTargetApps(
  targets: readonly AppProbeTarget[],
  allowedSet: Set<string>,
  options: AppProbeOptions = {},
): Promise<Record<string, AppProbeInfo[]>> {
  const timeoutMs = Math.min(
    Math.max(options.timeoutMs ?? DEFAULT_TIMEOUT_MS, 100),
    5000,
  );
  const maxBodyBytes = Math.min(
    Math.max(options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES, 1024),
    256 * 1024,
  );
  const maxPortsPerHost = Math.min(
    Math.max(options.maxPortsPerHost ?? DEFAULT_MAX_PORTS_PER_HOST, 1),
    32,
  );
  const concurrency = Math.min(
    Math.max(options.concurrency ?? DEFAULT_CONCURRENCY, 1),
    32,
  );
  const allowLoopbackForTests = options.allowLoopbackForTests === true;

  const canonicalAllowed = new Set<string>();
  for (const raw of allowedSet) {
    const canon = canonicalizeIp(raw);
    if (canon) canonicalAllowed.add(canon.ip);
  }

  interface ProbeTask {
    ip: string;
    portInfo: AppProbePort;
    probeKind: 'ssh' | 'rtsp' | 'http';
  }

  const tasks: ProbeTask[] = [];
  const seenHosts = new Set<string>();

  for (const target of targets) {
    const ip = isValidTargetIp(target.ip, canonicalAllowed, allowLoopbackForTests);
    if (!ip || seenHosts.has(ip)) continue;
    seenHosts.add(ip);

    const seenPorts = new Set<number>();
    let hostCount = 0;

    for (const p of target.ports) {
      if (hostCount >= maxPortsPerHost) break;
      if (p.protocol !== 'tcp') continue;
      if (!Number.isInteger(p.port) || p.port < 1 || p.port > 65535) continue;
      if (seenPorts.has(p.port)) continue;

      let probeKind: 'ssh' | 'rtsp' | 'http' | null = null;
      if (isSshPort(p)) probeKind = 'ssh';
      else if (isRtspPort(p)) probeKind = 'rtsp';
      else if (isHttpPort(p)) probeKind = 'http';
      if (!probeKind) continue;

      seenPorts.add(p.port);
      hostCount += 1;
      tasks.push({ ip, portInfo: p, probeKind });
    }
  }

  if (tasks.length === 0) return {};

  const out: Record<string, AppProbeInfo[]> = {};
  let nextIdx = 0;

  const worker = async () => {
    while (true) {
      const idx = nextIdx;
      if (idx >= tasks.length) return;
      nextIdx += 1;

      const task = tasks[idx]!;
      let result: AppProbeInfo | null = null;
      try {
        if (task.probeKind === 'ssh') {
          result = await probeSshPort(task.ip, task.portInfo.port, timeoutMs);
        } else if (task.probeKind === 'rtsp') {
          result = await probeRtspPort(task.ip, task.portInfo.port, timeoutMs);
        } else {
          result = await probeHttpPort(
            task.ip,
            task.portInfo,
            timeoutMs,
            maxBodyBytes,
          );
        }
      } catch {
        result = null;
      }

      if (result) {
        const list = out[task.ip] ?? [];
        list.push(result);
        out[task.ip] = list;
      }
    }
  };

  const workerCount = Math.min(concurrency, tasks.length);
  await Promise.all(Array.from({ length: workerCount }, () => worker()));

  for (const list of Object.values(out)) {
    list.sort((a, b) => a.port - b.port);
  }

  return out;
}
