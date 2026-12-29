import { describe, expect, it, vi } from 'vitest';
import {
  CAP_NET_RAW,
  createCapabilityProbe,
  parseGetcapOutput,
  parseProcSelfStatus,
} from '../src/capabilities.js';

function statusText(opts: {
  capInh?: bigint;
  capAmb?: bigint;
  capBnd?: bigint;
  noNewPrivs?: number;
}): string {
  const hex = (v: bigint) => v.toString(16).padStart(16, '0');
  return [
    'Name:\tnode',
    `CapInh:\t${hex(opts.capInh ?? 0n)}`,
    `CapPrm:\t${hex(0n)}`,
    `CapEff:\t${hex(0n)}`,
    `CapBnd:\t${hex(opts.capBnd ?? 0n)}`,
    `CapAmb:\t${hex(opts.capAmb ?? 0n)}`,
    `NoNewPrivs:\t${opts.noNewPrivs ?? 0}`,
  ].join('\n');
}

function makeDeps(overrides: Partial<Parameters<typeof createCapabilityProbe>[0]> = {}) {
  return {
    platform: 'linux' as NodeJS.Platform,
    geteuid: () => 1000,
    access: vi.fn(async (p: string) => {
      if (p === '/usr/bin/nmap' || p === '/usr/sbin/getcap') return;
      throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
    }),
    stat: vi.fn(async () => ({ mode: 0o100755, uid: 0 })),
    readFile: vi.fn(async () => statusText({})),
    execFile: vi.fn(async (cmd: string) => {
      if (cmd === '/usr/bin/nmap') {
        return { stdout: 'Nmap version 7.98 ( https://nmap.org )\n', stderr: '', code: 0 };
      }
      if (cmd === '/usr/sbin/getcap') {
        return { stdout: '', stderr: '', code: 0 };
      }
      throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
    }),
    ...overrides,
  };
}

describe('capabilities probe', () => {
  it('parses /proc/self/status masks with BigInt including bit 13 (CAP_NET_RAW)', () => {
    const parsed = parseProcSelfStatus(
      statusText({
        capInh: CAP_NET_RAW,
        capAmb: CAP_NET_RAW | (1n << 40n),
        capBnd: 0x000001ffffffffffn,
        noNewPrivs: 1,
      }),
    );
    expect(parsed).not.toBeNull();
    expect((parsed!.capInh & CAP_NET_RAW) !== 0n).toBe(true);
    expect((parsed!.capAmb & (1n << 40n)) !== 0n).toBe(true);
    expect((parsed!.capBnd & CAP_NET_RAW) !== 0n).toBe(true);
    expect(parsed!.noNewPrivs).toBe(1);
  });

  it('parses both legacy (+ep) and modern (=ep) getcap formats', () => {
    expect(parseGetcapOutput('/usr/bin/nmap cap_net_raw=ep\n', '/usr/bin/nmap')).toEqual({
      hasFileCaps: true,
      hasNetRawEP: true,
    });
    expect(parseGetcapOutput('/usr/bin/nmap = cap_net_raw+ep\n', '/usr/bin/nmap')).toEqual({
      hasFileCaps: true,
      hasNetRawEP: true,
    });
    expect(parseGetcapOutput('/usr/bin/nmap cap_net_admin=ep\n', '/usr/bin/nmap')).toEqual({
      hasFileCaps: true,
      hasNetRawEP: false,
    });
    expect(parseGetcapOutput('/usr/bin/nmap cap_net_raw=p\n', '/usr/bin/nmap')).toEqual({
      hasFileCaps: true,
      hasNetRawEP: false,
    });
    expect(parseGetcapOutput('', '/usr/bin/nmap')).toEqual({
      hasFileCaps: false,
      hasNetRawEP: false,
    });
  });

  it('reports root without needing --privileged', async () => {
    const probe = createCapabilityProbe(makeDeps({ geteuid: () => 0 }));
    const res = await probe.getCapabilities();
    expect(res.nmapAvailable).toBe(true);
    expect(res.nmapPath).toBe('/usr/bin/nmap');
    expect(res.nmapVersion).toBe('7.98');
    expect(res.rawPrivileged).toBe(true);
    expect(res.needsPrivilegedFlag).toBe(false);
    expect(res.isRoot).toBe(true);
    expect(res.mode).toBe('root');
  });

  it('grants ambient CAP_NET_RAW with --privileged when getcap is cleanly empty and binary is not setuid', async () => {
    const probe = createCapabilityProbe(
      makeDeps({
        readFile: vi.fn(async () =>
          statusText({ capInh: CAP_NET_RAW, capAmb: CAP_NET_RAW, capBnd: CAP_NET_RAW }),
        ),
      }),
    );
    const res = await probe.getCapabilities();
    expect(res.rawPrivileged).toBe(true);
    expect(res.needsPrivilegedFlag).toBe(true);
    expect(res.mode).toBe('ambient');
  });

  it('detects ambient CAP_NET_RAW cleared by file caps and falls back to file-caps check', async () => {
    const probe = createCapabilityProbe(
      makeDeps({
        readFile: vi.fn(async () =>
          statusText({ capInh: CAP_NET_RAW, capAmb: CAP_NET_RAW, capBnd: CAP_NET_RAW, noNewPrivs: 0 }),
        ),
        execFile: vi.fn(async (cmd: string) => {
          if (cmd === '/usr/bin/nmap') {
            return { stdout: 'Nmap version 7.98\n', stderr: '', code: 0 };
          }
          // Unrelated file cap clears ambient caps and lacks cap_net_raw=ep
          return { stdout: '/usr/bin/nmap cap_net_admin=ep\n', stderr: '', code: 0 };
        }),
      }),
    );
    const res = await probe.getCapabilities();
    expect(res.rawPrivileged).toBe(false);
    expect(res.warnings.some((w) => w.includes('cleared on execve'))).toBe(true);
  });

  it('grants file-caps with --privileged when NoNewPrivs=0, CapBnd has bit 13, and getcap shows cap_net_raw=ep', async () => {
    const probe = createCapabilityProbe(
      makeDeps({
        readFile: vi.fn(async () => statusText({ capBnd: CAP_NET_RAW, noNewPrivs: 0 })),
        execFile: vi.fn(async (cmd: string) => {
          if (cmd === '/usr/bin/nmap') {
            return { stdout: 'Nmap version 7.98\n', stderr: '', code: 0 };
          }
          return { stdout: '/usr/bin/nmap cap_net_raw=ep\n', stderr: '', code: 0 };
        }),
      }),
    );
    const res = await probe.getCapabilities();
    expect(res.rawPrivileged).toBe(true);
    expect(res.needsPrivilegedFlag).toBe(true);
    expect(res.mode).toBe('file-caps');
  });

  it('detects ambient CAP_NET_RAW cleared by setuid root and respects NoNewPrivs', async () => {
    const blocked = createCapabilityProbe(
      makeDeps({
        stat: vi.fn(async () => ({ mode: 0o104755, uid: 0 })),
        readFile: vi.fn(async () =>
          statusText({ capInh: CAP_NET_RAW, capAmb: CAP_NET_RAW, capBnd: CAP_NET_RAW, noNewPrivs: 1 }),
        ),
      }),
    );
    const blockedRes = await blocked.getCapabilities();
    expect(blockedRes.rawPrivileged).toBe(false);
    expect(blockedRes.warnings.some((w) => w.includes('setuid root'))).toBe(true);

    const allowed = createCapabilityProbe(
      makeDeps({
        stat: vi.fn(async () => ({ mode: 0o104755, uid: 0 })),
        readFile: vi.fn(async () =>
          statusText({ capInh: CAP_NET_RAW, capAmb: CAP_NET_RAW, capBnd: CAP_NET_RAW, noNewPrivs: 0 }),
        ),
      }),
    );
    const allowedRes = await allowed.getCapabilities();
    expect(allowedRes.rawPrivileged).toBe(true);
    expect(allowedRes.needsPrivilegedFlag).toBe(false);
    expect(allowedRes.mode).toBe('setuid');
  });

  it('fails closed when NoNewPrivs=1 or CapBnd misses bit 13 even with file caps', async () => {
    const noNewPrivsProbe = createCapabilityProbe(
      makeDeps({
        readFile: vi.fn(async () => statusText({ capBnd: CAP_NET_RAW, noNewPrivs: 1 })),
        execFile: vi.fn(async (cmd: string) =>
          cmd === '/usr/bin/nmap'
            ? { stdout: 'Nmap version 7.98\n', stderr: '', code: 0 }
            : { stdout: '/usr/bin/nmap cap_net_raw=ep\n', stderr: '', code: 0 },
        ),
      }),
    );
    expect((await noNewPrivsProbe.getCapabilities()).rawPrivileged).toBe(false);

    const missingBndProbe = createCapabilityProbe(
      makeDeps({
        readFile: vi.fn(async () => statusText({ capBnd: 0n, noNewPrivs: 0 })),
        execFile: vi.fn(async (cmd: string) =>
          cmd === '/usr/bin/nmap'
            ? { stdout: 'Nmap version 7.98\n', stderr: '', code: 0 }
            : { stdout: '/usr/bin/nmap cap_net_raw=ep\n', stderr: '', code: 0 },
        ),
      }),
    );
    expect((await missingBndProbe.getCapabilities()).rawPrivileged).toBe(false);
  });

  it('fails closed when getcap is missing (ENOENT) or errors', async () => {
    const noGetcapProbe = createCapabilityProbe(
      makeDeps({
        access: vi.fn(async (p: string) => {
          if (p === '/usr/bin/nmap') return;
          throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
        }),
        readFile: vi.fn(async () =>
          statusText({ capInh: CAP_NET_RAW, capAmb: CAP_NET_RAW, capBnd: CAP_NET_RAW }),
        ),
      }),
    );
    const res1 = await noGetcapProbe.getCapabilities();
    expect(res1.rawPrivileged).toBe(false);
    expect(res1.warnings.some((w) => w.includes('getcap'))).toBe(true);

    const errorGetcapProbe = createCapabilityProbe(
      makeDeps({
        readFile: vi.fn(async () =>
          statusText({ capInh: CAP_NET_RAW, capAmb: CAP_NET_RAW, capBnd: CAP_NET_RAW }),
        ),
        execFile: vi.fn(async (cmd: string) => {
          if (cmd === '/usr/bin/nmap') {
            return { stdout: 'Nmap version 7.98\n', stderr: '', code: 0 };
          }
          throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
        }),
      }),
    );
    const res2 = await errorGetcapProbe.getCapabilities();
    expect(res2.rawPrivileged).toBe(false);
    expect(res2.warnings.some((w) => w.includes('ENOENT'))).toBe(true);
  });

  it('handles missing nmap and non-Linux hosts gracefully', async () => {
    const missingNmap = createCapabilityProbe(
      makeDeps({
        access: vi.fn(async () => {
          throw Object.assign(new Error('ENOENT'), { code: 'ENOENT' });
        }),
      }),
    );
    const res1 = await missingNmap.getCapabilities();
    expect(res1.nmapAvailable).toBe(false);
    expect(res1.rawPrivileged).toBe(false);
    expect(res1.mode).toBe('unavailable');

    const mac = createCapabilityProbe(makeDeps({ platform: 'darwin' }));
    const res2 = await mac.getCapabilities();
    expect(res2.nmapAvailable).toBe(true);
    expect(res2.rawPrivileged).toBe(false);
    expect(res2.mode).toBe('unprivileged');
  });

  it('caches for 30s, coalesces in-flight probes, and respects refresh + cooldown', async () => {
    let time = 1_000_000;
    let resolveProbe!: (v: { stdout: string; stderr: string; code: number }) => void;
    const execFile = vi.fn(
      (cmd: string) =>
        new Promise<{ stdout: string; stderr: string; code: number }>((resolve) => {
          if (cmd === '/usr/bin/nmap') {
            resolveProbe = resolve;
          } else {
            resolve({ stdout: '', stderr: '', code: 0 });
          }
        }),
    );

    const probe = createCapabilityProbe(
      makeDeps({
        geteuid: () => 0,
        now: () => time,
        execFile,
      }),
    );

    // Coalesce two concurrent probes
    const p1 = probe.getCapabilities();
    const p2 = probe.getCapabilities();
    await new Promise((r) => setTimeout(r, 5));
    expect(execFile).toHaveBeenCalledTimes(1);
    resolveProbe({ stdout: 'Nmap version 7.98\n', stderr: '', code: 0 });
    const [r1, r2] = await Promise.all([p1, p2]);
    expect(r1).toBe(r2);

    // Cached within 30s
    time += 29_000;
    await probe.getCapabilities();
    expect(execFile).toHaveBeenCalledTimes(1);

    // Cooldown blocks rapid refresh
    time = 1_001_000;
    await probe.getCapabilities({ refresh: true });
    expect(execFile).toHaveBeenCalledTimes(1);

    // Refresh works after cooldown
    time = 1_003_000;
    const p3 = probe.getCapabilities({ refresh: true });
    await new Promise((r) => setTimeout(r, 5));
    expect(execFile).toHaveBeenCalledTimes(2);
    resolveProbe({ stdout: 'Nmap version 7.98\n', stderr: '', code: 0 });
    await p3;

    // Cache expires after 30s
    time += 30_001;
    const p4 = probe.getCapabilities();
    await new Promise((r) => setTimeout(r, 5));
    expect(execFile).toHaveBeenCalledTimes(3);
    resolveProbe({ stdout: 'Nmap version 7.98\n', stderr: '', code: 0 });
    await p4;
  });
});
