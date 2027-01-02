import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import type { ChildProcess } from 'node:child_process';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Scan } from '@hop-radar/parser';
import { buildNmapArgs, parseScanRequest } from '../src/profiles.js';
import {
  createScanManager,
  createTaskProgressExtractor,
  type SpawnFn,
} from '../src/scanManager.js';

function makeMockScan(): Scan {
  return {
    schemaVersion: 1,
    metadata: {
      sourceFormat: 'xml',
      scannerVersion: '7.98',
      xmlOutputVersion: '1.05',
      args: 'nmap -sn 192.168.1.1',
      startedAt: 1000,
      finishedAt: 1005,
      elapsedSec: 5,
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
  pid = 4242;
  stdout = new PassThrough();
  stderr = new PassThrough();
}

describe('buildNmapArgs', () => {
  it('places --privileged before flags, keeps -oX and - separate, and ends with -- before targets', () => {
    const req = parseScanRequest({
      profileId: 'service-trace',
      targets: ['192.168.1.1', 'router.local'],
      noDns: true,
      skipDiscovery: true,
      timing: 'T4',
    });

    const args = buildNmapArgs(req, { rawPrivileged: true, needsPrivilegedFlag: true });
    expect(args).toEqual([
      '--privileged',
      '--noninteractive',
      '--no-stylesheet',
      '--stats-every',
      '2s',
      '-4',
      '-sS',
      '-sV',
      '--top-ports',
      '100',
      '--traceroute',
      '-n',
      '-Pn',
      '-T4',
      '-oX',
      '-',
      '--',
      '192.168.1.1',
      'router.local',
    ]);
  });

  it('uses --unprivileged for unpriv profiles and never includes -A, -sC, or --script', () => {
    const req = parseScanRequest({
      profileId: 'unpriv-service',
      targets: ['2001:db8::1'],
    });
    const args = buildNmapArgs(req, { rawPrivileged: false, needsPrivilegedFlag: false });
    expect(args[0]).toBe('--unprivileged');
    expect(args).toContain('-6');
    expect(args).toContain('-sT');
    expect(args).not.toContain('--traceroute');
    expect(args).not.toContain('-A');
    expect(args).not.toContain('-sC');
    expect(args.some((a) => a.startsWith('--script'))).toBe(false);
    expect(args.slice(-3)).toEqual(['-', '--', '2001:db8::1']);
  });

  it('appends curated IPv4/IPv6 upstream probe targets when includeUpstream is enabled on traceroute profiles', () => {
    const fullLanReq = parseScanRequest({
      profileId: 'ping-trace',
      targets: ['192.168.1.0/24'],
      includeUpstream: true,
    });
    const fullLanArgs = buildNmapArgs(fullLanReq, { rawPrivileged: true, needsPrivilegedFlag: true });
    expect(fullLanArgs.slice(-4)).toEqual(['--', '192.168.1.0/24', '1.1.1.1', '8.8.8.8']);

    const v4Req = parseScanRequest({
      profileId: 'ping-trace',
      targets: ['192.168.1.0/25', '1.1.1.1'],
      includeUpstream: true,
    });
    const v4Args = buildNmapArgs(v4Req, { rawPrivileged: true, needsPrivilegedFlag: true });
    expect(v4Args.slice(-4)).toEqual(['--', '192.168.1.0/25', '1.1.1.1', '8.8.8.8']);

    const v6Req = parseScanRequest({
      profileId: 'os-trace',
      targets: ['2001:db8::/121', '2606:4700:4700:0::1111'],
      includeUpstream: true,
    });
    const v6Args = buildNmapArgs(v6Req, { rawPrivileged: true, needsPrivilegedFlag: false });
    expect(v6Args.slice(-4)).toEqual([
      '--',
      '2001:db8::/121',
      '2606:4700:4700:0::1111',
      '2001:4860:4860::8888',
    ]);
  });

  it('rejects includeUpstream on unprivileged profiles and non-boolean values', () => {
    expect(() =>
      parseScanRequest({
        profileId: 'unpriv-discovery',
        targets: ['192.168.1.1'],
        includeUpstream: true,
      }),
    ).toThrow(/--traceroute/);

    expect(() =>
      parseScanRequest({
        profileId: 'ping-trace',
        targets: ['192.168.1.1'],
        includeUpstream: 'yes',
      }),
    ).toThrow(/boolean/);
  });
});

describe('createTaskProgressExtractor', () => {
  it('extracts <taskprogress .../> split across chunks without re-emitting tags', () => {
    const extractor = createTaskProgressExtractor();
    const part1 = extractor.push(
      Buffer.from('<nmaprun><taskprogress task="SYN Stealth Scan" time="10" per'),
    );
    expect(part1).toEqual([]);

    const part2 = extractor.push(
      Buffer.from('cent="42.5" remaining="12" etc="22"/>noise<taskprogress task="Traceroute" percent="100.0"/>'),
    );
    expect(part2).toEqual([
      { task: 'SYN Stealth Scan', percent: 42.5, remaining: 12, etc: 22, time: 10 },
      { task: 'Traceroute', percent: 100, remaining: null, etc: null, time: null },
    ]);

    const part3 = extractor.push(Buffer.from('<host/>'));
    expect(part3).toEqual([]);
  });
});

describe('scanManager', () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  it('spawns with shell:false, detached:true, minimal env, streams progress, and completes', () => {
    const child = new MockChild();
    let capturedArgs: readonly string[] = [];
    let capturedOpts: Parameters<SpawnFn>[2] | null = null;
    const spawn: SpawnFn = (_cmd, args, opts) => {
      capturedArgs = args;
      capturedOpts = opts;
      return child as unknown as ChildProcess;
    };

    const manager = createScanManager({
      spawn,
      parseScan: () => ({ ok: true, scan: makeMockScan(), warnings: [] }),
      generateId: () => 'scan-1',
    });

    const req = parseScanRequest({
      profileId: 'ping-trace',
      targets: ['192.168.1.1'],
      includeUpstream: true,
    });
    const started = manager.start(req, {
      nmapPath: '/usr/bin/nmap',
      rawPrivileged: true,
      needsPrivilegedFlag: true,
    });

    expect(started.scanId).toBe('scan-1');
    expect(capturedOpts?.shell).toBe(false);
    expect(capturedOpts?.detached).toBe(true);
    expect(capturedOpts?.stdio).toEqual(['ignore', 'pipe', 'pipe']);
    expect(capturedOpts?.env).toEqual({ PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C' });
    expect(capturedArgs[0]).toBe('--privileged');
    expect(capturedArgs.slice(-4)).toEqual(['--', '192.168.1.1', '1.1.1.1', '8.8.8.8']);
    expect(manager.getCurrent()?.targets).toEqual(['192.168.1.1', '1.1.1.1', '8.8.8.8']);

    const events: string[] = [];
    manager.subscribe('scan-1', 0, (ev) => {
      events.push(`${ev.id}:${ev.event}`);
    });

    child.stdout.write('<nmaprun><taskprogress task="Ping Scan" percent="50.0"/></nmaprun>');
    child.stdout.end();
    child.emit('close', 0);

    expect(events).toEqual(['1:started', '2:progress', '3:completed']);
    expect(manager.getResult('scan-1').metadata.summary.up).toBe(1);
    expect(manager.getXml('scan-1').filename).toMatch(/^hopradar-live-.*\.xml$/);
  });

  it('escalates SIGTERM to SIGKILL on timeout and preserves partial XML', () => {
    vi.useFakeTimers();
    const child = new MockChild();
    const kills: Array<{ pid: number; signal: NodeJS.Signals }> = [];

    const manager = createScanManager({
      spawn: () => child as unknown as ChildProcess,
      parseScan: () => ({ ok: false, error: { code: 'MALFORMED_XML', message: 'truncated' }, warnings: [] }),
      killProcessGroup: (pid, signal) => kills.push({ pid, signal }),
      generateId: () => 'scan-timeout',
      defaultTimeoutMs: 1000,
      cancelGraceMs: 5000,
    });

    const req = parseScanRequest({ profileId: 'unpriv-discovery', targets: ['192.168.1.1'] });
    manager.start(req, {
      nmapPath: '/usr/bin/nmap',
      rawPrivileged: false,
      needsPrivilegedFlag: false,
    });

    child.stdout.write('<nmaprun><partial/>');

    vi.advanceTimersByTime(1000);
    expect(kills).toEqual([{ pid: 4242, signal: 'SIGTERM' }]);

    vi.advanceTimersByTime(5000);
    expect(kills).toEqual([
      { pid: 4242, signal: 'SIGTERM' },
      { pid: 4242, signal: 'SIGKILL' },
    ]);

    child.emit('close', null);
    expect(manager.getCurrent()?.status).toBe('failed');
    expect(manager.getCurrent()?.error?.code).toBe('SCAN_TIMEOUT');
    expect(manager.getXml('scan-timeout').xml).toBe('<nmaprun><partial/>');
  });

  it('enforces stdout and stderr UTF-8 byte caps', () => {
    const child1 = new MockChild();
    const kill1 = vi.fn();
    const manager1 = createScanManager({
      spawn: () => child1 as unknown as ChildProcess,
      killProcessGroup: kill1,
      generateId: () => 'scan-big-out',
      maxStdoutBytes: 10,
    });
    const req = parseScanRequest({ profileId: 'unpriv-discovery', targets: ['192.168.1.1'] });
    manager1.start(req, {
      nmapPath: '/usr/bin/nmap',
      rawPrivileged: false,
      needsPrivilegedFlag: false,
    });

    child1.stdout.write('0123456789abcdef');
    expect(kill1).toHaveBeenCalledWith(4242, 'SIGTERM');
    child1.emit('close', null);
    expect(manager1.getCurrent()?.error?.code).toBe('SCAN_OUTPUT_LIMIT');

    const child2 = new MockChild();
    const kill2 = vi.fn();
    const manager2 = createScanManager({
      spawn: () => child2 as unknown as ChildProcess,
      killProcessGroup: kill2,
      generateId: () => 'scan-big-err',
      maxStderrBytes: 5,
    });
    manager2.start(req, {
      nmapPath: '/usr/bin/nmap',
      rawPrivileged: false,
      needsPrivilegedFlag: false,
    });

    // Multi-byte UTF-8 string (2 bytes per char = 6 bytes > 5)
    child2.stderr.write('ééé');
    expect(kill2).toHaveBeenCalledWith(4242, 'SIGTERM');
    child2.emit('close', null);
    expect(manager2.getCurrent()?.error?.code).toBe('SCAN_OUTPUT_LIMIT');
  });
});
