import { spawn } from 'node:child_process';
import { constants } from 'node:fs';
import { access, readFile, stat } from 'node:fs/promises';

export const CAP_NET_RAW = 1n << 13n;
export const NMAP_ALLOWLIST = ['/usr/bin/nmap', '/usr/local/bin/nmap'] as const;
export const GETCAP_ALLOWLIST = ['/usr/sbin/getcap', '/sbin/getcap', '/usr/bin/getcap'] as const;
export const DEFAULT_CACHE_TTL_MS = 30_000;
export const DEFAULT_REFRESH_COOLDOWN_MS = 2_000;
export const DEFAULT_PROBE_TIMEOUT_MS = 3_000;

export type CapabilityMode =
  | 'root'
  | 'ambient'
  | 'file-caps'
  | 'setuid'
  | 'unprivileged'
  | 'unavailable';

export interface CapabilityStatus {
  platform: string;
  nmapAvailable: boolean;
  nmapPath: string | null;
  nmapVersion: string | null;
  rawPrivileged: boolean;
  needsPrivilegedFlag: boolean;
  isRoot: boolean;
  mode: CapabilityMode;
  reason: string;
  warnings: string[];
  checkedAt: number;
}

export interface ExecFileResult {
  stdout: string;
  stderr: string;
  code: number | null;
}

export interface CapabilityProbeDeps {
  platform?: NodeJS.Platform;
  geteuid?: () => number;
  access?: (filePath: string, mode: number) => Promise<void>;
  stat?: (filePath: string) => Promise<{ mode: number; uid: number }>;
  readFile?: (filePath: string, encoding: 'utf8') => Promise<string>;
  execFile?: (cmd: string, args: string[], timeoutMs: number) => Promise<ExecFileResult>;
  now?: () => number;
  cacheTtlMs?: number;
  refreshCooldownMs?: number;
  probeTimeoutMs?: number;
}

export interface CapabilityProbe {
  getCapabilities(options?: { refresh?: boolean }): Promise<CapabilityStatus>;
}

interface ParsedProcStatus {
  capInh: bigint;
  capAmb: bigint;
  capBnd: bigint;
  noNewPrivs: number;
}

type GetcapResult =
  | { state: 'empty' }
  | { state: 'caps'; hasNetRawEP: boolean; raw: string }
  | { state: 'error'; message: string };

const MINIMAL_ENV: NodeJS.ProcessEnv = {
  PATH: '/usr/bin:/bin',
  LANG: 'C',
  LC_ALL: 'C',
};

function defaultExecFile(cmd: string, args: string[], timeoutMs: number): Promise<ExecFileResult> {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, {
      shell: false,
      stdio: ['ignore', 'pipe', 'pipe'],
      env: MINIMAL_ENV,
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let settled = false;
    let totalStdout = 0;
    let totalStderr = 0;
    const cap = 64 * 1024;

    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill('SIGKILL');
      reject(new Error(`Command timed out after ${timeoutMs}ms`));
    }, timeoutMs);

    child.stdout?.on('data', (chunk: Buffer) => {
      if (totalStdout < cap) {
        stdoutChunks.push(chunk.subarray(0, cap - totalStdout));
        totalStdout += chunk.byteLength;
      }
    });
    child.stderr?.on('data', (chunk: Buffer) => {
      if (totalStderr < cap) {
        stderrChunks.push(chunk.subarray(0, cap - totalStderr));
        totalStderr += chunk.byteLength;
      }
    });

    child.once('error', (err) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(err);
    });

    child.once('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve({
        stdout: Buffer.concat(stdoutChunks).toString('utf8'),
        stderr: Buffer.concat(stderrChunks).toString('utf8'),
        code,
      });
    });
  });
}

export function parseProcSelfStatus(content: string): ParsedProcStatus | null {
  const fields = new Map<string, string>();
  for (const line of content.split(/\r?\n/)) {
    const idx = line.indexOf(':');
    if (idx === -1) continue;
    const key = line.slice(0, idx).trim();
    const val = line.slice(idx + 1).trim();
    fields.set(key, val);
  }

  const capInhHex = fields.get('CapInh');
  const capAmbHex = fields.get('CapAmb');
  const capBndHex = fields.get('CapBnd');
  const noNewPrivsStr = fields.get('NoNewPrivs');

  if (
    capInhHex === undefined ||
    capAmbHex === undefined ||
    capBndHex === undefined ||
    noNewPrivsStr === undefined
  ) {
    return null;
  }

  const hexRe = /^[0-9a-fA-F]+$/;
  if (!hexRe.test(capInhHex) || !hexRe.test(capAmbHex) || !hexRe.test(capBndHex)) {
    return null;
  }
  if (!/^[0-9]+$/.test(noNewPrivsStr)) {
    return null;
  }

  return {
    capInh: BigInt(`0x${capInhHex}`),
    capAmb: BigInt(`0x${capAmbHex}`),
    capBnd: BigInt(`0x${capBndHex}`),
    noNewPrivs: Number(noNewPrivsStr),
  };
}

/**
 * Parses `getcap <nmapPath>` output supporting both older (`cap_net_raw+ep`)
 * and newer (`cap_net_raw=ep`) libcap output formats.
 */
export function parseGetcapOutput(stdout: string, nmapPath: string): {
  hasFileCaps: boolean;
  hasNetRawEP: boolean;
} {
  const trimmed = stdout.trim();
  if (trimmed.length === 0) {
    return { hasFileCaps: false, hasNetRawEP: false };
  }

  let hasFileCaps = false;
  let hasNetRawEP = false;

  for (const rawLine of trimmed.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;

    // Output lines look like:
    //   /usr/bin/nmap cap_net_raw=ep
    //   /usr/bin/nmap = cap_net_raw+ep
    //   /usr/bin/nmap cap_net_raw,cap_net_admin=eip
    if (!line.startsWith(`${nmapPath} `) && !line.startsWith(`${nmapPath}=`)) {
      continue;
    }

    let spec = line.slice(nmapPath.length).trim();
    if (spec.startsWith('=')) {
      spec = spec.slice(1).trim();
    }
    if (!spec) continue;

    hasFileCaps = true;

    for (const token of spec.split(/\s+/)) {
      const match = /^([a-z0-9_,]+)([=+])([eip]+)$/i.exec(token);
      if (!match) continue;
      const capNames = match[1]!.toLowerCase().split(',');
      const flags = match[3]!.toLowerCase();
      if (
        (capNames.includes('cap_net_raw') || capNames.includes('all')) &&
        flags.includes('e') &&
        flags.includes('p')
      ) {
        hasNetRawEP = true;
      }
    }
  }

  return { hasFileCaps, hasNetRawEP };
}

function extractNmapVersion(stdout: string): string | null {
  const match = /Nmap version\s+([\w.-]+)/i.exec(stdout);
  if (match?.[1]) {
    return match[1];
  }
  const firstLine = stdout.split(/\r?\n/, 1)[0]?.trim();
  return firstLine ? firstLine.slice(0, 80) : null;
}

export function createCapabilityProbe(deps: CapabilityProbeDeps = {}): CapabilityProbe {
  const platform = deps.platform ?? process.platform;
  const geteuid = deps.geteuid ?? (() => (typeof process.geteuid === 'function' ? process.geteuid() : -1));
  const fsAccess = deps.access ?? access;
  const fsStat = deps.stat ?? (async (p: string) => {
    const s = await stat(p);
    return { mode: s.mode, uid: s.uid };
  });
  const fsReadFile = deps.readFile ?? ((p: string, enc: 'utf8') => readFile(p, enc));
  const execFile = deps.execFile ?? defaultExecFile;
  const now = deps.now ?? Date.now;
  const cacheTtlMs = deps.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS;
  const refreshCooldownMs = deps.refreshCooldownMs ?? DEFAULT_REFRESH_COOLDOWN_MS;
  const probeTimeoutMs = deps.probeTimeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;

  let cached: CapabilityStatus | null = null;
  let inFlight: Promise<CapabilityStatus> | null = null;

  async function findExecutable(candidates: readonly string[]): Promise<string | null> {
    for (const candidate of candidates) {
      try {
        await fsAccess(candidate, constants.X_OK);
        return candidate;
      } catch {
        // Continue checking allowlist.
      }
    }
    return null;
  }

  async function runGetcap(nmapPath: string): Promise<GetcapResult> {
    const getcapPath = await findExecutable(GETCAP_ALLOWLIST);
    if (!getcapPath) {
      return {
        state: 'error',
        message: 'getcap binary not found; failing closed for CAP_NET_RAW verification.',
      };
    }
    try {
      const res = await execFile(getcapPath, [nmapPath], probeTimeoutMs);
      if (res.code !== 0) {
        return {
          state: 'error',
          message: `getcap exited with code ${res.code ?? 'unknown'}; failing closed.`,
        };
      }
      const parsed = parseGetcapOutput(res.stdout, nmapPath);
      if (!parsed.hasFileCaps) {
        return { state: 'empty' };
      }
      return {
        state: 'caps',
        hasNetRawEP: parsed.hasNetRawEP,
        raw: res.stdout.trim(),
      };
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      return {
        state: 'error',
        message:
          code === 'ENOENT'
            ? 'getcap binary not found (ENOENT); failing closed.'
            : 'getcap probe failed; failing closed.',
      };
    }
  }

  async function probe(): Promise<CapabilityStatus> {
    const checkedAt = now();
    const warnings: string[] = [];

    const nmapPath = await findExecutable(NMAP_ALLOWLIST);
    if (!nmapPath) {
      return {
        platform,
        nmapAvailable: false,
        nmapPath: null,
        nmapVersion: null,
        rawPrivileged: false,
        needsPrivilegedFlag: false,
        isRoot: false,
        mode: 'unavailable',
        reason: 'Nmap was not found in /usr/bin/nmap or /usr/local/bin/nmap.',
        warnings,
        checkedAt,
      };
    }

    let nmapVersion: string | null = null;
    try {
      const ver = await execFile(nmapPath, ['-V'], probeTimeoutMs);
      if (ver.code === 0) {
        nmapVersion = extractNmapVersion(ver.stdout);
      } else {
        warnings.push(`nmap -V exited with code ${ver.code ?? 'unknown'}.`);
      }
    } catch {
      warnings.push('Failed to read Nmap version via nmap -V.');
    }

    if (platform !== 'linux') {
      return {
        platform,
        nmapAvailable: true,
        nmapPath,
        nmapVersion,
        rawPrivileged: false,
        needsPrivilegedFlag: false,
        isRoot: false,
        mode: 'unprivileged',
        reason: `Automatic CAP_NET_RAW detection is only supported on Linux (current platform: ${platform}).`,
        warnings,
        checkedAt,
      };
    }

    const euid = geteuid();
    if (euid === 0) {
      return {
        platform,
        nmapAvailable: true,
        nmapPath,
        nmapVersion,
        rawPrivileged: true,
        needsPrivilegedFlag: false,
        isRoot: true,
        mode: 'root',
        reason: 'Running as root (euid=0).',
        warnings,
        checkedAt,
      };
    }

    let isSetuidRoot = false;
    try {
      const st = await fsStat(nmapPath);
      isSetuidRoot = (st.mode & 0o4000) !== 0 && st.uid === 0;
    } catch {
      warnings.push('Failed to stat Nmap binary; failing closed.');
      return {
        platform,
        nmapAvailable: true,
        nmapPath,
        nmapVersion,
        rawPrivileged: false,
        needsPrivilegedFlag: false,
        isRoot: false,
        mode: 'unprivileged',
        reason: 'Unable to inspect Nmap binary permissions.',
        warnings,
        checkedAt,
      };
    }

    let status: ParsedProcStatus | null = null;
    try {
      const rawStatus = await fsReadFile('/proc/self/status', 'utf8');
      status = parseProcSelfStatus(rawStatus);
    } catch {
      status = null;
    }

    if (!status) {
      warnings.push('Failed to read or parse /proc/self/status; failing closed.');
      return {
        platform,
        nmapAvailable: true,
        nmapPath,
        nmapVersion,
        rawPrivileged: false,
        needsPrivilegedFlag: false,
        isRoot: false,
        mode: 'unprivileged',
        reason: 'Unable to verify Linux process capability masks.',
        warnings,
        checkedAt,
      };
    }

    const getcapResult = await runGetcap(nmapPath);
    if (getcapResult.state === 'error') {
      warnings.push(getcapResult.message);
    }

    const ambientHasRaw =
      (status.capInh & CAP_NET_RAW) !== 0n && (status.capAmb & CAP_NET_RAW) !== 0n;

    if (ambientHasRaw) {
      if (getcapResult.state === 'empty' && !isSetuidRoot) {
        return {
          platform,
          nmapAvailable: true,
          nmapPath,
          nmapVersion,
          rawPrivileged: true,
          needsPrivilegedFlag: true,
          isRoot: false,
          mode: 'ambient',
          reason: 'Verified ambient CAP_NET_RAW with no file capabilities or setuid bit on Nmap.',
          warnings,
          checkedAt,
        };
      }
      if (getcapResult.state === 'caps') {
        warnings.push(
          'Ambient CAP_NET_RAW is cleared on execve(2) because the Nmap binary has file capabilities.',
        );
      } else if (isSetuidRoot) {
        warnings.push(
          'Ambient CAP_NET_RAW is cleared on execve(2) because the Nmap binary is setuid root.',
        );
      }
    }

    const bndHasRaw = (status.capBnd & CAP_NET_RAW) !== 0n;
    if (
      status.noNewPrivs === 0 &&
      bndHasRaw &&
      getcapResult.state === 'caps' &&
      getcapResult.hasNetRawEP
    ) {
      return {
        platform,
        nmapAvailable: true,
        nmapPath,
        nmapVersion,
        rawPrivileged: true,
        needsPrivilegedFlag: true,
        isRoot: false,
        mode: 'file-caps',
        reason: 'Verified cap_net_raw=ep file capability on Nmap binary.',
        warnings,
        checkedAt,
      };
    }

    if (isSetuidRoot) {
      if (status.noNewPrivs === 0) {
        warnings.push(
          'Nmap binary is setuid root; this grants broader privileges than CAP_NET_RAW alone.',
        );
        return {
          platform,
          nmapAvailable: true,
          nmapPath,
          nmapVersion,
          rawPrivileged: true,
          needsPrivilegedFlag: false,
          isRoot: false,
          mode: 'setuid',
          reason: 'Nmap binary is setuid root and NoNewPrivs is 0.',
          warnings,
          checkedAt,
        };
      }
      warnings.push('NoNewPrivs=1 prevents setuid-root privilege elevation on Nmap.');
    }

    if (status.noNewPrivs !== 0) {
      warnings.push('NoNewPrivs=1 prevents gaining file capabilities or setuid privileges.');
    }
    if (!bndHasRaw) {
      warnings.push('CAP_NET_RAW is absent from the bounding set (CapBnd).');
    }

    return {
      platform,
      nmapAvailable: true,
      nmapPath,
      nmapVersion,
      rawPrivileged: false,
      needsPrivilegedFlag: false,
      isRoot: false,
      mode: 'unprivileged',
      reason: 'CAP_NET_RAW is not available for live raw-socket Nmap scans.',
      warnings,
      checkedAt,
    };
  }

  return {
    async getCapabilities(options?: { refresh?: boolean }): Promise<CapabilityStatus> {
      const refresh = options?.refresh === true;
      const currentTime = now();

      if (cached) {
        const age = currentTime - cached.checkedAt;
        if (!refresh && age < cacheTtlMs) {
          return cached;
        }
        if (refresh && age < refreshCooldownMs) {
          return cached;
        }
      }

      if (inFlight) {
        return inFlight;
      }

      inFlight = probe()
        .then((result) => {
          cached = result;
          return result;
        })
        .finally(() => {
          inFlight = null;
        });

      return inFlight;
    },
  };
}
