import { EventEmitter } from 'node:events';
import { mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import type { ChildProcess } from 'node:child_process';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { Scan } from '@hop-radar/parser';
import { createApp, MAX_SCAN_REQUEST_BYTES, resolveSafeStaticFile } from '../src/app.js';
import type { CapabilityStatus } from '../src/capabilities.js';
import type { SpawnFn } from '../src/scanManager.js';

const PORT = 3001;
const VALID_HOST = `127.0.0.1:${PORT}`;
const VALID_ORIGIN = `http://127.0.0.1:${PORT}`;

function makeCaps(overrides: Partial<CapabilityStatus> = {}): CapabilityStatus {
  return {
    platform: 'linux',
    nmapAvailable: true,
    nmapPath: '/usr/bin/nmap',
    nmapVersion: '7.98',
    rawPrivileged: true,
    needsPrivilegedFlag: true,
    isRoot: false,
    mode: 'ambient',
    reason: 'Verified ambient CAP_NET_RAW.',
    warnings: [],
    checkedAt: 1000,
    ...overrides,
  };
}

function makeMockScan(): Scan {
  return {
    schemaVersion: 1,
    metadata: {
      sourceFormat: 'xml',
      scannerVersion: '7.98',
      xmlOutputVersion: '1.05',
      args: 'nmap -sn 192.168.1.1',
      startedAt: 1000,
      finishedAt: 1002,
      elapsedSec: 2,
      complete: true,
      exitStatus: 'success',
      errorMessage: null,
      summary: {
        up: 1,
        down: 0,
        unknown: 0,
        skipped: 0,
        total: 1,
        transitRouters: 0,
        silentHops: 0,
        edges: 0,
      },
    },
    originId: 'origin',
    nodes: {},
    nodeOrder: [],
    edges: {},
    edgeOrder: [],
    traces: [],
  };
}

class MockChild extends EventEmitter {
  pid = 9999;
  stdout = new PassThrough();
  stderr = new PassThrough();
}

function postHeaders(overrides: Record<string, string> = {}): Record<string, string> {
  return {
    host: VALID_HOST,
    origin: VALID_ORIGIN,
    'x-hopradar-request': '1',
    'content-type': 'application/json; charset=utf-8',
    ...overrides,
  };
}

describe('Hono loopback API', () => {
  let staticDir: string;

  beforeAll(async () => {
    staticDir = await mkdtemp(path.join(os.tmpdir(), 'hopradar-static-'));
    await writeFile(path.join(staticDir, 'index.html'), '<!doctype html><div id="root"></div>');
    await writeFile(path.join(staticDir, 'app.js'), 'console.log("ok");');
  });

  afterAll(async () => {
    await rm(staticDir, { recursive: true, force: true });
  });

  it('enforces Host allowlist, security headers, and no wildcard CORS', async () => {
    const app = createApp({
      port: PORT,
      capabilityProbe: { getCapabilities: async () => makeCaps() },
    });

    const badHost = await app.request('http://evil.example/api/capabilities', {
      headers: { host: 'evil.example' },
    });
    expect(badHost.status).toBe(403);
    expect((await badHost.json()).error.code).toBe('INVALID_HOST');
    expect(badHost.headers.get('cache-control')).toBe('no-store');
    expect(badHost.headers.get('x-content-type-options')).toBe('nosniff');
    expect(badHost.headers.get('referrer-policy')).toBe('no-referrer');
    expect(badHost.headers.get('access-control-allow-origin')).toBeNull();

    const ok = await app.request('http://127.0.0.1:3001/api/capabilities', {
      headers: { host: VALID_HOST },
    });
    expect(ok.status).toBe(200);
    expect(ok.headers.get('access-control-allow-origin')).toBeNull();

    const ipv6Ok = await app.request('http://[::1]:3001/api/capabilities', {
      headers: { host: '[::1]:3001' },
    });
    expect(ipv6Ok.status).toBe(200);
  });

  it('enforces Sec-Fetch-Site on reads, Origin and CSRF header on POST, and devOrigin exact match', async () => {
    const app = createApp({
      port: PORT,
      devOrigin: 'http://localhost:5173',
      capabilityProbe: { getCapabilities: async () => makeCaps() },
      spawn: () => new MockChild() as unknown as ChildProcess,
    });

    const crossRead = await app.request('http://127.0.0.1:3001/api/scans/current', {
      headers: { host: VALID_HOST, 'sec-fetch-site': 'cross-site' },
    });
    expect(crossRead.status).toBe(403);
    expect((await crossRead.json()).error.code).toBe('FORBIDDEN_ORIGIN');

    const sameSiteRead = await app.request('http://127.0.0.1:3001/api/scans/current', {
      headers: { host: VALID_HOST, 'sec-fetch-site': 'same-site' },
    });
    expect(sameSiteRead.status).toBe(403);
    expect((await sameSiteRead.json()).error.code).toBe('FORBIDDEN_ORIGIN');

    const sameOriginRead = await app.request('http://127.0.0.1:3001/api/scans/current', {
      headers: { host: VALID_HOST, 'sec-fetch-site': 'same-origin' },
    });
    expect(sameOriginRead.status).toBe(200);
    expect(await sameOriginRead.json()).toEqual({ current: null });

    const missingOrigin = await app.request('http://127.0.0.1:3001/api/scans', {
      method: 'POST',
      headers: {
        host: VALID_HOST,
        'x-hopradar-request': '1',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ profileId: 'unpriv-discovery', targets: ['192.168.1.1'] }),
    });
    expect(missingOrigin.status).toBe(403);
    expect((await missingOrigin.json()).error.code).toBe('FORBIDDEN_ORIGIN');

    const evilOrigin = await app.request('http://127.0.0.1:3001/api/scans', {
      method: 'POST',
      headers: postHeaders({ origin: 'http://localhost:5173.evil.com' }),
      body: JSON.stringify({ profileId: 'unpriv-discovery', targets: ['192.168.1.1'] }),
    });
    expect(evilOrigin.status).toBe(403);
    expect((await evilOrigin.json()).error.code).toBe('FORBIDDEN_ORIGIN');

    const missingCsrf = await app.request('http://127.0.0.1:3001/api/scans', {
      method: 'POST',
      headers: {
        host: VALID_HOST,
        origin: 'http://localhost:5173',
        'content-type': 'application/json',
      },
      body: JSON.stringify({ profileId: 'unpriv-discovery', targets: ['192.168.1.1'] }),
    });
    expect(missingCsrf.status).toBe(403);
    expect((await missingCsrf.json()).error.code).toBe('MISSING_CSRF_HEADER');
  });

  it('enforces 415 Content-Type, 413 body cap, strict schema, -Pn restriction, and 403 PRIVILEGE_REQUIRED', async () => {
    const app = createApp({
      port: PORT,
      capabilityProbe: { getCapabilities: async () => makeCaps({ rawPrivileged: false, mode: 'unprivileged' }) },
      spawn: () => new MockChild() as unknown as ChildProcess,
    });

    const wrongType = await app.request('http://127.0.0.1:3001/api/scans', {
      method: 'POST',
      headers: postHeaders({ 'content-type': 'text/plain' }),
      body: '{}',
    });
    expect(wrongType.status).toBe(415);
    expect((await wrongType.json()).error.code).toBe('UNSUPPORTED_MEDIA_TYPE');

    const hugeBody = JSON.stringify({
      profileId: 'unpriv-discovery',
      targets: ['a'.repeat(MAX_SCAN_REQUEST_BYTES + 100)],
    });
    const tooLarge = await app.request('http://127.0.0.1:3001/api/scans', {
      method: 'POST',
      headers: postHeaders(),
      body: hugeBody,
    });
    expect(tooLarge.status).toBe(413);
    expect((await tooLarge.json()).error.code).toBe('BODY_TOO_LARGE');

    const unknownKey = await app.request('http://127.0.0.1:3001/api/scans', {
      method: 'POST',
      headers: postHeaders(),
      body: JSON.stringify({
        profileId: 'unpriv-discovery',
        targets: ['192.168.1.1'],
        extraFlags: ['-A'],
      }),
    });
    expect(unknownKey.status).toBe(400);
    expect((await unknownKey.json()).error.code).toBe('INVALID_REQUEST');

    const badPn = await app.request('http://127.0.0.1:3001/api/scans', {
      method: 'POST',
      headers: postHeaders(),
      body: JSON.stringify({
        profileId: 'unpriv-discovery',
        targets: ['192.168.1.1'],
        skipDiscovery: true,
      }),
    });
    expect(badPn.status).toBe(400);
    expect((await badPn.json()).error.code).toBe('UNSUPPORTED_OPTION');

    const privDenied = await app.request('http://127.0.0.1:3001/api/scans', {
      method: 'POST',
      headers: postHeaders(),
      body: JSON.stringify({
        profileId: 'ping-trace',
        targets: ['192.168.1.1'],
      }),
    });
    expect(privDenied.status).toBe(403);
    expect((await privDenied.json()).error.code).toBe('PRIVILEGE_REQUIRED');
  });

  it('handles full scan lifecycle: 409 already running, 409 not ready, SSE Last-Event-ID replay, result/xml, and idempotent cancel', async () => {
    const child = new MockChild();
    const spawn: SpawnFn = () => child as unknown as ChildProcess;

    const app = createApp({
      port: PORT,
      capabilityProbe: { getCapabilities: async () => makeCaps() },
      spawn,
      parseScan: () => ({ ok: true, scan: makeMockScan(), warnings: [] }),
      generateId: () => 'scan-abc',
      killProcessGroup: () => {},
    });

    const startRes = await app.request('http://127.0.0.1:3001/api/scans', {
      method: 'POST',
      headers: postHeaders(),
      body: JSON.stringify({ profileId: 'ping-trace', targets: ['192.168.1.1'] }),
    });
    expect(startRes.status).toBe(202);
    expect((await startRes.json()).scanId).toBe('scan-abc');

    // Second concurrent scan rejected
    const secondRes = await app.request('http://127.0.0.1:3001/api/scans', {
      method: 'POST',
      headers: postHeaders(),
      body: JSON.stringify({ profileId: 'ping-trace', targets: ['192.168.1.1'] }),
    });
    expect(secondRes.status).toBe(409);
    expect((await secondRes.json()).error.code).toBe('SCAN_ALREADY_RUNNING');

    // /result and /xml return 409 while running
    const runningResult = await app.request('http://127.0.0.1:3001/api/scans/scan-abc/result', {
      headers: { host: VALID_HOST },
    });
    expect(runningResult.status).toBe(409);
    expect((await runningResult.json()).error.code).toBe('SCAN_NOT_READY');

    const runningXml = await app.request('http://127.0.0.1:3001/api/scans/scan-abc/xml', {
      headers: { host: VALID_HOST },
    });
    expect(runningXml.status).toBe(409);
    expect((await runningXml.json()).error.code).toBe('SCAN_NOT_READY');

    // Complete scan BEFORE EventSource connects
    child.stdout.write('<nmaprun><taskprogress task="Ping" percent="80.0"/></nmaprun>');
    child.stdout.end();
    child.emit('close', 0);

    // Replay all events (Last-Event-ID omitted)
    const sseAll = await app.request('http://127.0.0.1:3001/api/scans/scan-abc/events', {
      headers: { host: VALID_HOST },
    });
    expect(sseAll.status).toBe(200);
    const sseAllText = await sseAll.text();
    expect(sseAllText).toContain('id: 1\nevent: started');
    expect(sseAllText).toContain('id: 2\nevent: progress');
    expect(sseAllText).toContain('id: 3\nevent: completed');
    expect(sseAllText).not.toContain('"nodeOrder"');

    // Replay only events after id 2
    const sseReplay = await app.request('http://127.0.0.1:3001/api/scans/scan-abc/events', {
      headers: { host: VALID_HOST, 'last-event-id': '2' },
    });
    const sseReplayText = await sseReplay.text();
    expect(sseReplayText).not.toContain('event: started');
    expect(sseReplayText).not.toContain('event: progress');
    expect(sseReplayText).toContain('id: 3\nevent: completed');

    // Result and XML download work
    const resJson = await app.request('http://127.0.0.1:3001/api/scans/scan-abc/result', {
      headers: { host: VALID_HOST },
    });
    expect(resJson.status).toBe(200);
    expect((await resJson.json()).metadata.complete).toBe(true);

    const xmlRes = await app.request('http://127.0.0.1:3001/api/scans/scan-abc/xml', {
      headers: { host: VALID_HOST },
    });
    expect(xmlRes.status).toBe(200);
    expect(xmlRes.headers.get('content-disposition')).toMatch(
      /^attachment; filename="hopradar-live-.*\.xml"$/,
    );
    expect(xmlRes.headers.get('x-content-type-options')).toBe('nosniff');

    // Empty-body cancel without Content-Type is idempotent on terminal scan
    const cancelRes = await app.request('http://127.0.0.1:3001/api/scans/scan-abc/cancel', {
      method: 'POST',
      headers: {
        host: VALID_HOST,
        origin: VALID_ORIGIN,
        'x-hopradar-request': '1',
      },
    });
    expect(cancelRes.status).toBe(200);
    expect(await cancelRes.json()).toEqual({ scanId: 'scan-abc', status: 'completed' });
  });

  it('returns JSON 404 for unknown /api/* even with SPA static fallback, and blocks path traversal and symlink escapes', async () => {
    const outsideDir = await mkdtemp(path.join(os.tmpdir(), 'hopradar-outside-'));
    const secretFile = path.join(outsideDir, 'secret.txt');
    await writeFile(secretFile, 'TOP_SECRET');
    await symlink(secretFile, path.join(staticDir, 'leak.txt'));

    try {
      const app = createApp({
        port: PORT,
        serveStaticDir: staticDir,
        capabilityProbe: { getCapabilities: async () => makeCaps() },
      });

      const api404 = await app.request('http://127.0.0.1:3001/api/does-not-exist', {
        headers: { host: VALID_HOST },
      });
      expect(api404.status).toBe(404);
      expect(api404.headers.get('content-type')).toContain('application/json');
      expect((await api404.json()).error.code).toBe('INVALID_REQUEST');

      const spaFallback = await app.request('http://127.0.0.1:3001/topology/view', {
        headers: { host: VALID_HOST },
      });
      expect(spaFallback.status).toBe(200);
      expect(await spaFallback.text()).toContain('id="root"');

      const asset = await app.request('http://127.0.0.1:3001/app.js', {
        headers: { host: VALID_HOST },
      });
      expect(asset.status).toBe(200);
      expect(asset.headers.get('content-type')).toContain('javascript');

      // Direct resolver checks (before WHATWG URL dot-segment normalization)
      expect(await resolveSafeStaticFile(staticDir, '/../etc/passwd')).toEqual({
        ok: false,
        status: 403,
      });
      expect(await resolveSafeStaticFile(staticDir, '/%2e%2e/etc/passwd')).toEqual({
        ok: false,
        status: 403,
      });
      expect(await resolveSafeStaticFile(staticDir, '/%2e%2e%5csecret')).toEqual({
        ok: false,
        status: 400,
      });
      expect(await resolveSafeStaticFile(staticDir, '/bad\0path')).toEqual({
        ok: false,
        status: 400,
      });

      // Symlink escaping staticDir must never be served
      const symlinkRes = await app.request('http://127.0.0.1:3001/leak.txt', {
        headers: { host: VALID_HOST },
      });
      const symlinkBody = await symlinkRes.text();
      expect(symlinkBody).not.toContain('TOP_SECRET');
      expect(symlinkBody).toContain('id="root"');

      // HTTP-level %2e%2e path must never leak outside content
      const traversal = await app.request('http://127.0.0.1:3001/%2e%2e/etc/passwd', {
        headers: { host: VALID_HOST },
      });
      expect(await traversal.text()).not.toContain('root:');
    } finally {
      await rm(outsideDir, { recursive: true, force: true });
    }
  });
});
