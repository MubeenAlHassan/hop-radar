import http from 'node:http';
import net from 'node:net';
import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import {
  computeShodanFaviconHash,
  extractAuthRealm,
  extractCookieNames,
  extractFaviconPath,
  extractHtmlTitle,
  murmurHash3X86_32,
  probeTargetApps,
} from '../src/discovery/appProbes.js';

const openServers: Array<{ close: (cb?: () => void) => void }> = [];

afterEach(async () => {
  await Promise.all(
    openServers.splice(0).map(
      (srv) =>
        new Promise<void>((resolve) => {
          srv.close(() => resolve());
        }),
    ),
  );
});

function listenOnLoopback<T extends http.Server | net.Server>(srv: T): Promise<number> {
  openServers.push(srv);
  return new Promise((resolve, reject) => {
    srv.on('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address() as AddressInfo;
      resolve(addr.port);
    });
  });
}

describe('MurmurHash3 & Shodan favicon hash', () => {
  it('matches known MurmurHash3 x86_32 reference vectors (signed 32-bit)', () => {
    // Official SMHasher / Python mmh3.hash() vectors
    expect(murmurHash3X86_32('', 0)).toBe(0);
    expect(murmurHash3X86_32('', 42)).toBe(142593372);
    expect(murmurHash3X86_32('hello', 0)).toBe(613153351);
    expect(murmurHash3X86_32('hello', 42)).toBe(-488910111);
    expect(murmurHash3X86_32('The quick brown fox jumps over the lazy dog', 0)).toBe(
      776992547,
    );
    expect(murmurHash3X86_32('foobar', 0)).toBe(-1530604355);
  });

  it('computes Shodan favicon hash using 76-char LF-wrapped Base64 with trailing newline', () => {
    expect(computeShodanFaviconHash(Buffer.alloc(0))).toBe(0);

    const small = Buffer.from('\x00\x00\x01\x00\x01\x00\x10\x10\x00\x00\x01\x00 \x00', 'binary');
    // base64.encodebytes(small) === b'AAABAAEAEBAAAAEAIAA=\n'
    expect(computeShodanFaviconHash(small)).toBe(379049530);

    // 120 bytes -> 160 Base64 chars -> wraps into 76 + 76 + 8 chars joined by '\n' + trailing '\n'
    const large = Buffer.from(Array.from({ length: 120 }, (_, i) => i));
    const expectedLfWrapped = 2070964735;
    const unwrappedHash = 1215124437;
    const crlfHash = -673100618;

    const actual = computeShodanFaviconHash(large);
    expect(actual).toBe(expectedLfWrapped);
    expect(actual).not.toBe(unwrappedHash);
    expect(actual).not.toBe(crlfHash);
  });
});

describe('HTML & header parsing helpers', () => {
  it('extractHtmlTitle decodes entities, collapses whitespace, and strips control chars', () => {
    expect(extractHtmlTitle('<html><head><title>  Proxmox &amp; Lab\n\tNode\x00 </title></head></html>')).toBe(
      'Proxmox & Lab Node',
    );
    expect(extractHtmlTitle('<TITLE lang="en">Home &#39;Assistant&#39;</TITLE>')).toBe(
      "Home 'Assistant'",
    );
    expect(extractHtmlTitle('<html><body>No title</body></html>')).toBeUndefined();
    const longTitle = `<title>${'A'.repeat(250)}</title>`;
    expect(extractHtmlTitle(longTitle)?.length).toBe(200);
  });

  it('extractCookieNames extracts deduplicated valid cookie names only', () => {
    expect(
      extractCookieNames([
        'PVEAuthCookie=secret123; Path=/; HttpOnly; Secure',
        'grafana_sess=abc; Max-Age=3600',
        'PVEAuthCookie=duplicate',
        'bad name=1',
        '=missingname',
      ]),
    ).toEqual(['PVEAuthCookie', 'grafana_sess']);

    expect(extractCookieNames('unifises=xyz; Path=/')).toEqual(['unifises']);
    expect(extractCookieNames(undefined)).toEqual([]);
  });

  it('extractAuthRealm handles quoted and unquoted realm directives', () => {
    expect(extractAuthRealm('Basic realm="UniFi OS Console", charset="UTF-8"')).toBe(
      'UniFi OS Console',
    );
    expect(extractAuthRealm('Digest realm=RouterAdmin, nonce="abc"')).toBe('RouterAdmin');
    expect(extractAuthRealm('Bearer error="invalid_token"')).toBeUndefined();
    expect(extractAuthRealm(undefined)).toBeUndefined();
  });

  it('extractFaviconPath permits only same-origin root-relative paths and rejects XSS/SSRF URLs', () => {
    expect(extractFaviconPath('<link rel="icon" href="/favicon.ico">')).toBe('/favicon.ico');
    expect(
      extractFaviconPath('<link rel="shortcut icon" href="/static/app.png?v=2#frag">'),
    ).toBe('/static/app.png?v=2');
    expect(extractFaviconPath('<link rel="icon" href="https://evil.example/a.ico">')).toBeNull();
    expect(extractFaviconPath('<link rel="icon" href="http://169.254.169.254/latest">')).toBeNull();
    expect(extractFaviconPath('<link rel="icon" href="//evil.example/a.ico">')).toBeNull();
    expect(extractFaviconPath('<link rel="icon" href="data:image/svg+xml,<svg/>">')).toBeNull();
    expect(extractFaviconPath('<link rel="icon" href="javascript:alert(1)">')).toBeNull();
    expect(extractFaviconPath('<link rel="icon" href="\\evil\\icon.ico">')).toBeNull();
    expect(extractFaviconPath('<link rel="icon" href="relative/icon.ico">')).toBeNull();
    expect(extractFaviconPath('<link rel="stylesheet" href="/app.css">')).toBeNull();
  });
});

describe('probeTargetApps live loopback integration tests', () => {
  it('captures HTTP metadata and Shodan favicon hash on 200 OK', async () => {
    const iconBytes = Buffer.from('fake-ico-payload', 'utf8');
    let iconHits = 0;

    const srv = http.createServer((req, res) => {
      if (req.url === '/') {
        res.writeHead(200, {
          'Content-Type': 'text/html; charset=utf-8',
          Server: 'pve-api-daemon/3.0',
          'X-Powered-By': 'HopTest',
          'WWW-Authenticate': 'Basic realm="Homelab Admin"',
          'Set-Cookie': ['PVEAuthCookie=tok; Path=/; HttpOnly', 'SID=123; Path=/'],
        });
        res.end(
          '<!doctype html><html><head><title>Proxmox Virtual Environment</title><link rel="icon" href="/assets/custom.ico"></head><body>ok</body></html>',
        );
        return;
      }
      if (req.url === '/assets/custom.ico') {
        iconHits += 1;
        res.writeHead(200, { 'Content-Type': 'image/x-icon' });
        res.end(iconBytes);
        return;
      }
      res.writeHead(404);
      res.end();
    });

    const port = await listenOnLoopback(srv);
    const res = await probeTargetApps(
      [{ ip: '127.0.0.1', ports: [{ port, protocol: 'tcp', service: 'http' }] }],
      new Set(['127.0.0.1']),
      { allowLoopbackForTests: true, timeoutMs: 2000 },
    );

    expect(iconHits).toBe(1);
    expect(res['127.0.0.1']).toEqual([
      {
        port,
        protocol: 'tcp',
        kind: 'http',
        statusCode: 200,
        title: 'Proxmox Virtual Environment',
        serverHeader: 'pve-api-daemon/3.0',
        poweredBy: 'HopTest',
        authRealm: 'Homelab Admin',
        cookieNames: ['PVEAuthCookie', 'SID'],
        faviconMmh3: computeShodanFaviconHash(iconBytes),
      },
    ]);
  });

  it('captures 302 Location header without following redirects', async () => {
    let followedRedirect = false;

    const srv = http.createServer((req, res) => {
      if (req.url === '/') {
        res.writeHead(302, {
          Location: '/web/index.html',
          Server: 'nginx',
        });
        res.end();
        return;
      }
      followedRedirect = true;
      res.writeHead(200, { 'Content-Type': 'text/html' });
      res.end('<title>Should Not Follow</title>');
    });

    const port = await listenOnLoopback(srv);
    const res = await probeTargetApps(
      [{ ip: '127.0.0.1', ports: [{ port, protocol: 'tcp', service: 'http' }] }],
      new Set(['127.0.0.1']),
      { allowLoopbackForTests: true },
    );

    expect(followedRedirect).toBe(false);
    expect(res['127.0.0.1']).toEqual([
      {
        port,
        protocol: 'tcp',
        kind: 'http',
        statusCode: 302,
        serverHeader: 'nginx',
        locationHeader: '/web/index.html',
      },
    ]);
  });

  it('truncates oversized HTTP bodies (> 64 KiB) safely without crashing', async () => {
    const padding = 'x'.repeat(128 * 1024);
    const srv = http.createServer((req, res) => {
      if (req.url === '/') {
        res.writeHead(200, { 'Content-Type': 'text/html', Server: 'big-server' });
        res.end(`<html><head><title>Large Page</title></head><body>${padding}</body></html>`);
        return;
      }
      // Oversized favicon (> 64 KiB) should be skipped rather than hashed truncated
      if (req.url === '/favicon.ico') {
        res.writeHead(200, { 'Content-Type': 'image/x-icon' });
        res.end(Buffer.alloc(96 * 1024, 0x41));
        return;
      }
      res.writeHead(404);
      res.end();
    });

    const port = await listenOnLoopback(srv);
    const res = await probeTargetApps(
      [{ ip: '127.0.0.1', ports: [{ port, protocol: 'tcp', service: 'http' }] }],
      new Set(['127.0.0.1']),
      { allowLoopbackForTests: true },
    );

    expect(res['127.0.0.1']).toHaveLength(1);
    const probe = res['127.0.0.1']![0]!;
    expect(probe.statusCode).toBe(200);
    expect(probe.title).toBe('Large Page');
    expect(probe.serverHeader).toBe('big-server');
    expect(probe.faviconMmh3).toBeUndefined();
  });

  it('never probes non-allowlisted IPs or loopback without test override', async () => {
    let hitCount = 0;
    const srv = http.createServer((_req, res) => {
      hitCount += 1;
      res.writeHead(200);
      res.end('<title>Secret</title>');
    });

    const port = await listenOnLoopback(srv);

    // Not in allowlist
    const blocked = await probeTargetApps(
      [{ ip: '127.0.0.1', ports: [{ port, protocol: 'tcp', service: 'http' }] }],
      new Set(['192.168.1.10']),
      { allowLoopbackForTests: true },
    );
    expect(blocked).toEqual({});

    // In allowlist, but loopback rejected by default (no allowLoopbackForTests)
    const loopbackDenied = await probeTargetApps(
      [{ ip: '127.0.0.1', ports: [{ port, protocol: 'tcp', service: 'http' }] }],
      new Set(['127.0.0.1']),
    );
    expect(loopbackDenied).toEqual({});
    expect(hitCount).toBe(0);
  });

  it('extracts single-line SSH banner over raw TCP', async () => {
    const srv = net.createServer((socket) => {
      socket.write('SSH-2.0-ROSSSH\r\nExtra ignored line\r\n');
    });

    const port = await listenOnLoopback(srv);
    const res = await probeTargetApps(
      [{ ip: '127.0.0.1', ports: [{ port, protocol: 'tcp', service: 'ssh' }] }],
      new Set(['127.0.0.1']),
      { allowLoopbackForTests: true },
    );

    expect(res['127.0.0.1']).toEqual([
      {
        port,
        protocol: 'tcp',
        kind: 'ssh',
        banner: 'SSH-2.0-ROSSSH',
      },
    ]);
  });

  it('sends OPTIONS * RTSP/1.0 and extracts Server header', async () => {
    let receivedRequest = '';
    const srv = net.createServer((socket) => {
      socket.on('data', (chunk) => {
        receivedRequest += chunk.toString('utf8');
        if (receivedRequest.includes('\r\n\r\n')) {
          socket.write(
            'RTSP/1.0 200 OK\r\nCSeq: 1\r\nServer: Dahua Rtsp Server 1.0\r\nPublic: OPTIONS, DESCRIBE\r\n\r\n',
          );
        }
      });
    });

    const port = await listenOnLoopback(srv);
    const res = await probeTargetApps(
      [{ ip: '127.0.0.1', ports: [{ port, protocol: 'tcp', service: 'rtsp' }] }],
      new Set(['127.0.0.1']),
      { allowLoopbackForTests: true },
    );

    expect(receivedRequest).toContain('OPTIONS * RTSP/1.0\r\nCSeq: 1\r\n\r\n');
    expect(res['127.0.0.1']).toEqual([
      {
        port,
        protocol: 'tcp',
        kind: 'rtsp',
        banner: 'RTSP/1.0 200 OK',
        serverHeader: 'Dahua Rtsp Server 1.0',
      },
    ]);
  });
});
