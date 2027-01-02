import { describe, expect, it } from 'vitest';
import { createApp } from '../src/app.js';
import { validateEnrichTargets } from '../src/discovery/enrich.js';
import {
  decodeMdnsPacket,
  encodeDnsName,
  encodeMdnsQuery,
} from '../src/discovery/mdns.js';
import {
  buildNbnsStatQuery,
  decodeNbnsStatResponse,
} from '../src/discovery/nbns.js';
import {
  isAllowedSsdpLocation,
  parseSsdpHeaders,
} from '../src/discovery/ssdp.js';

describe('mDNS wire codec', () => {
  it('encodes RFC 6762 QU queries and decodes PTR + TXT answers', () => {
    const query = encodeMdnsQuery(['_device-info._tcp.local'], 0);
    expect(query.readUInt16BE(4)).toBe(1);
    // Last 2 bytes are QCLASS with QU bit 0x8001
    expect(query.readUInt16BE(query.length - 2)).toBe(0x8001);

    // Craft a minimal mDNS response with 1 TXT answer: model=MacBookPro18,1
    const header = Buffer.alloc(12);
    header.writeUInt16BE(0x8400, 2); // QR response
    header.writeUInt16BE(1, 6); // ANCOUNT = 1

    const owner = encodeDnsName('Alice._device-info._tcp.local');
    const txtEntry = Buffer.from('model=MacBookPro18,1', 'utf8');
    const rdata = Buffer.concat([Buffer.from([txtEntry.length]), txtEntry]);
    const meta = Buffer.alloc(10);
    meta.writeUInt16BE(16, 0); // TXT
    meta.writeUInt16BE(1, 2); // IN
    meta.writeUInt32BE(120, 4); // TTL
    meta.writeUInt16BE(rdata.length, 8);

    const records = decodeMdnsPacket(Buffer.concat([header, owner, meta, rdata]));
    expect(records).toHaveLength(1);
    expect(records[0]?.name).toBe('Alice._device-info._tcp.local');
    expect(records[0]?.txt?.model).toBe('MacBookPro18,1');
  });
});

describe('SSDP SSRF hardening', () => {
  it('parses headers and strictly validates LOCATION against responder IP & allowlist', () => {
    const headers = parseSsdpHeaders(
      'HTTP/1.1 200 OK\r\nLOCATION: http://192.168.1.1:49152/rootDesc.xml\r\nSERVER: Linux UPnP/1.0\r\n\r\n',
    );
    expect(headers.location).toBe('http://192.168.1.1:49152/rootDesc.xml');
    expect(headers.server).toBe('Linux UPnP/1.0');

    const allow = new Set(['192.168.1.1', '192.168.1.20']);
    expect(isAllowedSsdpLocation('http://192.168.1.1:49152/desc.xml', '192.168.1.1', allow)).not.toBeNull();
    // Reject mismatched responder IP
    expect(isAllowedSsdpLocation('http://192.168.1.20:80/desc.xml', '192.168.1.1', allow)).toBeNull();
    // Reject loopback & cloud metadata
    expect(isAllowedSsdpLocation('http://127.0.0.1:8080/admin', '127.0.0.1', allow)).toBeNull();
    expect(isAllowedSsdpLocation('http://169.254.169.254/latest/meta-data/', '169.254.169.254', allow)).toBeNull();
    // Reject hostname (DNS rebinding), credentials, and non-http schemes
    expect(isAllowedSsdpLocation('http://evil.local/desc.xml', '192.168.1.1', allow)).toBeNull();
    expect(isAllowedSsdpLocation('http://user:pass@192.168.1.1/desc.xml', '192.168.1.1', allow)).toBeNull();
    expect(isAllowedSsdpLocation('file:///etc/passwd', '192.168.1.1', allow)).toBeNull();
  });
});

describe('NBNS NBSTAT codec', () => {
  it('builds wildcard NBSTAT query and decodes name, workgroup, and file-server role', () => {
    const q = buildNbnsStatQuery();
    expect(q.byteLength).toBe(50);
    expect(q.readUInt16BE(46)).toBe(0x0021); // NBSTAT

    const hdr = Buffer.alloc(12);
    hdr.writeUInt16BE(0x8400, 2); // QR response
    hdr.writeUInt16BE(1, 6); // ANCOUNT
    const nameEnc = q.subarray(12, 46); // length 32 + encoded wildcard + 0
    const meta = Buffer.alloc(10);
    meta.writeUInt16BE(0x0021, 0);
    meta.writeUInt16BE(0x0001, 2);
    const numNames = Buffer.from([3]);

    const mkEntry = (label: string, suffix: number, isGroup: boolean) => {
      const b = Buffer.alloc(18, 0x20);
      b.write(label, 0, 'latin1');
      b[15] = suffix;
      b.writeUInt16BE(isGroup ? 0x8000 : 0x0000, 16);
      return b;
    };

    const body = Buffer.concat([
      numNames,
      mkEntry('WIN-PC', 0x00, false),
      mkEntry('WORKGROUP', 0x00, true),
      mkEntry('WIN-PC', 0x20, false),
      Buffer.alloc(6), // trailing unit MAC (ignored)
    ]);
    meta.writeUInt16BE(body.length, 8);

    const decoded = decodeNbnsStatResponse(Buffer.concat([hdr, nameEnc, meta, body]));
    expect(decoded).toEqual({
      name: 'WIN-PC',
      workgroup: 'WORKGROUP',
      roles: ['file-server'],
    });
  });
});

describe('validateEnrichTargets & POST /api/enrich', () => {
  it('filters to private RFC1918/ULA LAN IPs and rejects hostnames/zone IDs', () => {
    const res = validateEnrichTargets(['192.168.1.10', '127.0.0.1', '169.254.169.254', '8.8.8.8']);
    expect(res.ok).toBe(true);
    if (!res.ok) return;
    expect(res.ips).toEqual(['192.168.1.10']);

    expect(validateEnrichTargets(['example.com']).ok).toBe(false);
    expect(validateEnrichTargets(['fe80::1%eth0']).ok).toBe(false);
    expect(validateEnrichTargets([]).ok).toBe(false);
  });

  it('enforces CSRF header / Origin and returns enrichment results from enrichRunner', async () => {
    let seenIncludeAppProbes: boolean | undefined;
    let seenProbeIps: string[] = [];

    const app = createApp({
      port: 3001,
      enrichRunner: async (allowed, _ipv4s, options) => {
        seenIncludeAppProbes = options?.includeAppProbes;
        seenProbeIps = (options?.appProbeTargets ?? []).map((t) => t.ip);
        return {
          byIp: allowed.has('192.168.1.10')
            ? { '192.168.1.10': { mdns: { model: 'MacBookPro18,1', services: ['_device-info._tcp.local'] } } }
            : {},
          stats: { mdns: 1, ssdp: 0, onvif: 0, nbns: 0, probes: 0, totalHosts: 1 },
          durationMs: 12,
        };
      },
    });

    const missingCsrf = await app.request('http://127.0.0.1:3001/api/enrich', {
      method: 'POST',
      headers: {
        Host: '127.0.0.1:3001',
        Origin: 'http://127.0.0.1:3001',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({ targets: ['192.168.1.10'] }),
    });
    expect(missingCsrf.status).toBe(403);

    const okRes = await app.request('http://127.0.0.1:3001/api/enrich', {
      method: 'POST',
      headers: {
        Host: '127.0.0.1:3001',
        Origin: 'http://127.0.0.1:3001',
        'X-HopRadar-Request': '1',
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        targets: ['192.168.1.10'],
        includeAppProbes: true,
        appProbeTargets: [
          { ip: '192.168.1.10', ports: [{ port: 80, protocol: 'tcp', service: 'http', tunnel: null }] },
          // Must be stripped because it's not in targets allowlist
          { ip: '192.168.1.99', ports: [{ port: 80, protocol: 'tcp' }] },
        ],
      }),
    });
    expect(okRes.status).toBe(200);
    expect(seenIncludeAppProbes).toBe(true);
    expect(seenProbeIps).toEqual(['192.168.1.10']);
    const json = (await okRes.json()) as { stats: { totalHosts: number; mdns: number; probes: number } };
    expect(json.stats.totalHosts).toBe(1);
    expect(json.stats.mdns).toBe(1);
    expect(json.stats.probes).toBe(0);
  });
});
