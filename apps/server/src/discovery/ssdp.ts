import dgram from 'node:dgram';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import {
  canonicalizeIp,
  parseSsdpDeviceXml,
  type SsdpDiscoveryInfo,
} from '@hop-radar/parser';

const SSDP_MULTICAST_ADDR = '239.255.255.250';
const SSDP_PORT = 1900;
const MAX_SSDP_XML_BYTES = 64 * 1024;
const SSDP_FETCH_TIMEOUT_MS = 2000;

export interface ParsedSsdpHeaders {
  location?: string;
  server?: string;
  st?: string;
}

export function parseSsdpHeaders(raw: string): ParsedSsdpHeaders {
  const out: ParsedSsdpHeaders = {};
  const lines = raw.split(/\r?\n/);
  for (let i = 1; i < lines.length; i += 1) {
    const line = lines[i]!;
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim().toLowerCase();
    const val = line.slice(colon + 1).trim();
    if (!val) continue;
    if (key === 'location') out.location = val;
    else if (key === 'server') out.server = val.slice(0, 200);
    else if (key === 'st') out.st = val.slice(0, 200);
  }
  return out;
}

/**
 * Strict SSRF validator for untrusted SSDP LOCATION URLs:
 * - Only http: or https:
 * - Hostname must be a literal IP matching the exact UDP responder IP
 * - IP must be in the validated scan target allowlist (never loopback/metadata/external)
 */
export function isAllowedSsdpLocation(
  locationUrl: string,
  responderIp: string,
  allowedIps: Set<string>,
): URL | null {
  let parsed: URL;
  try {
    parsed = new URL(locationUrl);
  } catch {
    return null;
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    return null;
  }
  if (parsed.username || parsed.password) {
    return null;
  }
  const hostBare = parsed.hostname.replace(/^\[|\]$/g, '');
  if (net.isIP(hostBare) === 0) {
    return null;
  }
  const hostCanon = canonicalizeIp(hostBare);
  const respCanon = canonicalizeIp(responderIp);
  if (!hostCanon || !respCanon) return null;
  if (hostCanon.ip !== respCanon.ip) return null;
  if (!allowedIps.has(hostCanon.ip)) return null;
  return parsed;
}

function fetchSsdpXml(url: URL): Promise<string | null> {
  return new Promise((resolve) => {
    const client = url.protocol === 'https:' ? https : http;
    const req = client.request(
      {
        protocol: url.protocol,
        hostname: url.hostname.replace(/^\[|\]$/g, ''),
        port: url.port ? Number(url.port) : url.protocol === 'https:' ? 443 : 80,
        path: `${url.pathname}${url.search}`,
        method: 'GET',
        timeout: SSDP_FETCH_TIMEOUT_MS,
        headers: {
          Accept: 'text/xml, application/xml',
          Connection: 'close',
        },
        // Refuse self-signed only? Local IoT often uses http; for https stay strict (default).
      },
      (res) => {
        const status = res.statusCode ?? 0;
        // Reject redirects and non-2xx responses (SSRF hardening)
        if (status < 200 || status >= 300) {
          res.resume();
          resolve(null);
          return;
        }
        const chunks: Buffer[] = [];
        let total = 0;
        res.on('data', (chunk: Buffer) => {
          total += chunk.byteLength;
          if (total > MAX_SSDP_XML_BYTES) {
            req.destroy();
            resolve(null);
            return;
          }
          chunks.push(chunk);
        });
        res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        res.on('error', () => resolve(null));
      },
    );
    req.on('timeout', () => {
      req.destroy();
      resolve(null);
    });
    req.on('error', () => resolve(null));
    req.end();
  });
}

function buildMSearchPacket(st: string): Buffer {
  return Buffer.from(
    [
      'M-SEARCH * HTTP/1.1',
      `HOST: ${SSDP_MULTICAST_ADDR}:${SSDP_PORT}`,
      'MAN: "ssdp:discover"',
      'MX: 2',
      `ST: ${st}`,
      '',
      '',
    ].join('\r\n'),
    'utf8',
  );
}

export interface SsdpProbeOptions {
  allowedIps: Set<string>;
  timeoutMs?: number;
}

export async function runSsdpProbe(
  options: SsdpProbeOptions,
): Promise<Record<string, SsdpDiscoveryInfo>> {
  const { allowedIps, timeoutMs = 2800 } = options;
  const responderHeaders = new Map<string, ParsedSsdpHeaders>();

  await new Promise<void>((resolve) => {
    const socket = dgram.createSocket({ type: 'udp4', reuseAddr: true });
    let closed = false;
    const timers: NodeJS.Timeout[] = [];

    const finish = () => {
      if (closed) return;
      closed = true;
      for (const t of timers) clearTimeout(t);
      try {
        socket.close();
      } catch {
        // Ignore
      }
      resolve();
    };

    socket.on('error', () => finish());

    socket.on('message', (msg, rinfo) => {
      const canon = canonicalizeIp(rinfo.address);
      if (!canon || !allowedIps.has(canon.ip)) return;
      const parsed = parseSsdpHeaders(msg.toString('utf8'));
      const prev = responderHeaders.get(canon.ip);
      responderHeaders.set(canon.ip, {
        location: prev?.location ?? parsed.location,
        server: prev?.server ?? parsed.server,
        st: prev?.st ?? parsed.st,
      });
    });

    socket.bind(0, () => {
      if (closed) return;
      try {
        socket.setMulticastTTL(2);
      } catch {
        // Non-fatal
      }
      const send = () => {
        if (closed) return;
        socket.send(buildMSearchPacket('upnp:rootdevice'), SSDP_PORT, SSDP_MULTICAST_ADDR);
        socket.send(buildMSearchPacket('ssdp:all'), SSDP_PORT, SSDP_MULTICAST_ADDR);
      };
      send();
      timers.push(setTimeout(send, 450));
      timers.push(setTimeout(finish, timeoutMs));
    });
  });

  // Fetch device description XMLs concurrently with strict SSRF & XXE checks
  const out: Record<string, SsdpDiscoveryInfo> = {};
  const entries = [...responderHeaders.entries()];
  const CONCURRENCY = 8;

  for (let i = 0; i < entries.length; i += CONCURRENCY) {
    const batch = entries.slice(i, i + CONCURRENCY);
    await Promise.all(
      batch.map(async ([ip, headers]) => {
        const info: SsdpDiscoveryInfo = {};
        if (headers.server) info.server = headers.server;

        if (headers.location) {
          const safeUrl = isAllowedSsdpLocation(headers.location, ip, allowedIps);
          if (safeUrl) {
            const xml = await fetchSsdpXml(safeUrl);
            if (xml) {
              const parsed = parseSsdpDeviceXml(xml);
              if (parsed) {
                Object.assign(info, parsed);
              }
            }
          }
        }

        if (Object.keys(info).length > 0) {
          out[ip] = info;
        }
      }),
    );
  }

  return out;
}
