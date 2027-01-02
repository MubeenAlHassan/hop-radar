import { spawn as nodeSpawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import { StringDecoder } from 'node:string_decoder';
import {
  parseScan as defaultParseScan,
  type ParseScanOptions,
  type ParseScanResult,
  type ParseWarning,
  type Scan,
  type ScanSummary,
} from '@hop-radar/parser';
import { ApiError, type ApiErrorCode } from './errors.js';
import {
  buildNmapArgs,
  resolveFinalTargets,
  type ProfileId,
  type ValidatedScanRequest,
} from './profiles.js';

export const DEFAULT_MAX_STDOUT_BYTES = 25 * 1024 * 1024;
export const DEFAULT_MAX_STDERR_BYTES = 64 * 1024;
export const DEFAULT_SCAN_TIMEOUT_MS = 5 * 60 * 1000;
export const MAX_SCAN_TIMEOUT_MS = 10 * 60 * 1000;
export const DEFAULT_CANCEL_GRACE_MS = 5_000;
export const PROGRESS_TAIL_MAX_CHARS = 4 * 1024;
export const MAX_RETAINED_PROGRESS_EVENTS = 200;

export type ScanStatus = 'running' | 'cancelling' | 'completed' | 'cancelled' | 'failed';

export interface ScanEventRecord {
  id: number;
  event: 'started' | 'progress' | 'completed' | 'cancelled' | 'failed';
  data: string;
}

export interface ScanErrorSummary {
  code: ApiErrorCode;
  message: string;
}

export interface CurrentScanSnapshot {
  scanId: string;
  status: ScanStatus;
  profileId: ProfileId;
  targets: string[];
  startedAt: number;
  finishedAt: number | null;
  summary: ScanSummary | null;
  warningCount: number;
  hasResult: boolean;
  hasXml: boolean;
  error: ScanErrorSummary | null;
}

export type SpawnFn = (
  command: string,
  args: readonly string[],
  options: {
    shell: false;
    detached: true;
    stdio: ['ignore', 'pipe', 'pipe'];
    env: NodeJS.ProcessEnv;
  },
) => ChildProcess;

export interface ScanManagerDeps {
  spawn?: SpawnFn;
  parseScan?: (input: string, options?: ParseScanOptions) => ParseScanResult;
  now?: () => number;
  generateId?: () => string;
  killProcessGroup?: (pid: number, signal: NodeJS.Signals) => void;
  maxStdoutBytes?: number;
  maxStderrBytes?: number;
  defaultTimeoutMs?: number;
  maxTimeoutMs?: number;
  cancelGraceMs?: number;
}

export interface ProgressPayload {
  scanId: string;
  task: string | null;
  percent: number | null;
  remaining: number | null;
  etc: number | null;
  time: number | null;
  bytesReceived: number;
}

export interface TaskProgressExtractor {
  push(chunk: Buffer): Omit<ProgressPayload, 'scanId' | 'bytesReceived'>[];
  flush(): void;
}

const TASKPROGRESS_RE = /<taskprogress\b[^>]*\/>/g;
const ATTR_RE = /([a-zA-Z0-9_:-]+)\s*=\s*"([^"]*)"/g;

function parseFiniteNumber(raw: string | undefined): number | null {
  if (raw === undefined || raw.length === 0) return null;
  const n = Number(raw);
  return Number.isFinite(n) ? n : null;
}

export function createTaskProgressExtractor(): TaskProgressExtractor {
  const decoder = new StringDecoder('utf8');
  let tail = '';

  function extract(input: string): Omit<ProgressPayload, 'scanId' | 'bytesReceived'>[] {
    const windowText = tail + input;
    const events: Omit<ProgressPayload, 'scanId' | 'bytesReceived'>[] = [];
    let lastEnd = 0;

    TASKPROGRESS_RE.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = TASKPROGRESS_RE.exec(windowText)) !== null) {
      const tag = match[0];
      lastEnd = match.index + tag.length;

      const attrs = new Map<string, string>();
      ATTR_RE.lastIndex = 0;
      let attrMatch: RegExpExecArray | null;
      while ((attrMatch = ATTR_RE.exec(tag)) !== null) {
        attrs.set(attrMatch[1]!, attrMatch[2]!);
      }

      events.push({
        task: attrs.get('task') ?? null,
        percent: parseFiniteNumber(attrs.get('percent')),
        remaining: parseFiniteNumber(attrs.get('remaining')),
        etc: parseFiniteNumber(attrs.get('etc')),
        time: parseFiniteNumber(attrs.get('time')),
      });
    }

    const remainder = windowText.slice(lastEnd);
    tail =
      remainder.length > PROGRESS_TAIL_MAX_CHARS
        ? remainder.slice(remainder.length - PROGRESS_TAIL_MAX_CHARS)
        : remainder;

    return events;
  }

  return {
    push(chunk: Buffer) {
      const text = decoder.write(chunk);
      return text.length > 0 ? extract(text) : [];
    },
    flush() {
      const rest = decoder.end();
      if (rest.length > 0) {
        extract(rest);
      }
      tail = '';
    },
  };
}

function isTerminal(status: ScanStatus): boolean {
  return status === 'completed' || status === 'cancelled' || status === 'failed';
}

function defaultKillProcessGroup(pid: number, signal: NodeJS.Signals): void {
  if (pid <= 0) return;
  try {
    process.kill(-pid, signal);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code !== 'ESRCH') {
      throw err;
    }
  }
}

function sanitizeMessage(raw: string, maxLen = 240): string {
  const collapsed = raw.replace(/\s+/g, ' ').trim();
  if (collapsed.length === 0) return '';
  return collapsed.length > maxLen ? `${collapsed.slice(0, maxLen)}…` : collapsed;
}

const MINIMAL_SPAWN_ENV: NodeJS.ProcessEnv = {
  PATH: '/usr/bin:/bin',
  LANG: 'C',
  LC_ALL: 'C',
};

interface ManagedScan {
  scanId: string;
  profileId: ProfileId;
  targets: string[];
  startedAt: number;
  finishedAt: number | null;
  status: ScanStatus;
  rawXml: string | null;
  parsedScan: Scan | null;
  warnings: ParseWarning[];
  error: ScanErrorSummary | null;
  nextEventId: number;
  startedEvent: ScanEventRecord | null;
  progressEvents: ScanEventRecord[];
  terminalEvent: ScanEventRecord | null;
  subscribers: Set<(event: ScanEventRecord, closed: boolean) => void>;
  abortController: AbortController;
  child: ChildProcess | null;
  timeoutTimer: ReturnType<typeof setTimeout> | null;
  killGraceTimer: ReturnType<typeof setTimeout> | null;
  terminating: boolean;
  cancelRequested: boolean;
  timedOut: boolean;
  outputLimitExceeded: boolean;
  outputLimitReason: string | null;
  finalized: boolean;
}

export interface StartScanResult {
  scanId: string;
  status: ScanStatus;
  profileId: ProfileId;
  targets: string[];
  startedAt: number;
  family: 'ipv4' | 'ipv6';
  expandedCount: number;
}

export interface CancelScanResult {
  scanId: string;
  status: ScanStatus;
}

export interface ScanManager {
  start(
    request: ValidatedScanRequest,
    capability: { nmapPath: string; rawPrivileged: boolean; needsPrivilegedFlag: boolean },
    options?: { timeoutMs?: number },
  ): StartScanResult;
  getCurrent(): CurrentScanSnapshot | null;
  getResult(scanId: string): Scan;
  getXml(scanId: string): { xml: string; filename: string };
  cancel(scanId: string): CancelScanResult;
  subscribe(
    scanId: string,
    lastEventId: number,
    onEvent: (event: ScanEventRecord, done: boolean) => void,
  ): (() => void) | null;
  shutdown(): void;
}

function formatXmlFilename(startedAt: number): string {
  const iso = new Date(startedAt).toISOString().replace(/[-:]/g, '').replace(/\.\d+Z$/, 'Z');
  return `hopradar-live-${iso}.xml`;
}

export function createScanManager(deps: ScanManagerDeps = {}): ScanManager {
  const spawnFn: SpawnFn = deps.spawn ?? (nodeSpawn as unknown as SpawnFn);
  const parseScanFn = deps.parseScan ?? defaultParseScan;
  const now = deps.now ?? Date.now;
  const generateId = deps.generateId ?? (() => crypto.randomUUID());
  const killProcessGroup = deps.killProcessGroup ?? defaultKillProcessGroup;
  const maxStdoutBytes = deps.maxStdoutBytes ?? DEFAULT_MAX_STDOUT_BYTES;
  const maxStderrBytes = deps.maxStderrBytes ?? DEFAULT_MAX_STDERR_BYTES;
  const defaultTimeoutMs = deps.defaultTimeoutMs ?? DEFAULT_SCAN_TIMEOUT_MS;
  const maxTimeoutMs = deps.maxTimeoutMs ?? MAX_SCAN_TIMEOUT_MS;
  const cancelGraceMs = deps.cancelGraceMs ?? DEFAULT_CANCEL_GRACE_MS;

  let current: ManagedScan | null = null;

  function emitEvent(
    scan: ManagedScan,
    event: ScanEventRecord['event'],
    payload: Record<string, unknown>,
    closeSubscribers = false,
  ): void {
    const record: ScanEventRecord = {
      id: scan.nextEventId++,
      event,
      data: JSON.stringify(payload),
    };

    if (event === 'started') {
      scan.startedEvent = record;
    } else if (event === 'progress') {
      scan.progressEvents.push(record);
      if (scan.progressEvents.length > MAX_RETAINED_PROGRESS_EVENTS) {
        scan.progressEvents.shift();
      }
    } else {
      scan.terminalEvent = record;
    }

    const listeners = Array.from(scan.subscribers);
    for (const listener of listeners) {
      listener(record, closeSubscribers);
    }
    if (closeSubscribers) {
      scan.subscribers.clear();
    }
  }

  function safeKill(pid: number | undefined, signal: NodeJS.Signals): void {
    if (typeof pid !== 'number' || pid <= 0) {
      return;
    }
    try {
      killProcessGroup(pid, signal);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code !== 'ESRCH') {
        // Never crash the server during teardown or escalation.
      }
    }
  }

  function clearTimers(scan: ManagedScan): void {
    if (scan.timeoutTimer !== null) {
      clearTimeout(scan.timeoutTimer);
      scan.timeoutTimer = null;
    }
    if (scan.killGraceTimer !== null) {
      clearTimeout(scan.killGraceTimer);
      scan.killGraceTimer = null;
    }
  }

  function terminateScan(scan: ManagedScan): void {
    if (scan.terminating || scan.finalized) {
      return;
    }
    scan.terminating = true;
    scan.abortController.abort();

    const pid = scan.child?.pid;
    safeKill(pid, 'SIGTERM');

    if (typeof pid === 'number' && pid > 0) {
      scan.killGraceTimer = setTimeout(() => {
        scan.killGraceTimer = null;
        if (!scan.finalized) {
          safeKill(pid, 'SIGKILL');
        }
      }, cancelGraceMs);
      scan.killGraceTimer.unref?.();
    }
  }

  function getSnapshot(scan: ManagedScan): CurrentScanSnapshot {
    const done = isTerminal(scan.status);
    return {
      scanId: scan.scanId,
      status: scan.status,
      profileId: scan.profileId,
      targets: [...scan.targets],
      startedAt: scan.startedAt,
      finishedAt: scan.finishedAt,
      summary: scan.parsedScan?.metadata.summary ?? null,
      warningCount: scan.warnings.length,
      hasResult: done && scan.parsedScan !== null,
      hasXml: done && scan.rawXml !== null && scan.rawXml.length > 0,
      error: scan.error ? { ...scan.error } : null,
    };
  }

  function requireScan(scanId: string): ManagedScan {
    if (!current || current.scanId !== scanId) {
      throw new ApiError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
    }
    return current;
  }

  function start(
    request: ValidatedScanRequest,
    capability: { nmapPath: string; rawPrivileged: boolean; needsPrivilegedFlag: boolean },
    options?: { timeoutMs?: number },
  ): StartScanResult {
    if (current && !isTerminal(current.status)) {
      throw new ApiError(409, 'SCAN_ALREADY_RUNNING', 'A live scan is already running.');
    }

    const scanId = generateId();
    const startedAt = now();
    const timeoutMs = Math.min(Math.max(1, options?.timeoutMs ?? defaultTimeoutMs), maxTimeoutMs);
    const args = buildNmapArgs(request, capability);

    const finalTargets = resolveFinalTargets(request);

    const scan: ManagedScan = {
      scanId,
      profileId: request.profileId,
      targets: finalTargets,
      startedAt,
      finishedAt: null,
      status: 'running',
      rawXml: null,
      parsedScan: null,
      warnings: [],
      error: null,
      nextEventId: 1,
      startedEvent: null,
      progressEvents: [],
      terminalEvent: null,
      subscribers: new Set(),
      abortController: new AbortController(),
      child: null,
      timeoutTimer: null,
      killGraceTimer: null,
      terminating: false,
      cancelRequested: false,
      timedOut: false,
      outputLimitExceeded: false,
      outputLimitReason: null,
      finalized: false,
    };

    // Replace previous scan slot immediately so only the latest scan is retained in memory.
    current = scan;

    emitEvent(scan, 'started', {
      scanId,
      status: 'running',
      profileId: scan.profileId,
      targets: scan.targets,
      startedAt,
    });

    const stdoutChunks: Buffer[] = [];
    const stderrChunks: Buffer[] = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    const progressExtractor = createTaskProgressExtractor();

    function finalize(exitCode: number | null, spawnError?: NodeJS.ErrnoException): void {
      if (scan.finalized) return;
      scan.finalized = true;
      clearTimers(scan);
      progressExtractor.flush();
      scan.finishedAt = now();

      const rawXml = stdoutChunks.length > 0 ? Buffer.concat(stdoutChunks).toString('utf8') : '';
      const stderrText =
        stderrChunks.length > 0 ? Buffer.concat(stderrChunks).toString('utf8') : '';

      if (spawnError) {
        const code: ApiErrorCode =
          spawnError.code === 'ENOENT' ? 'NMAP_NOT_INSTALLED' : 'NMAP_FAILED';
        scan.status = 'failed';
        scan.error = {
          code,
          message:
            code === 'NMAP_NOT_INSTALLED'
              ? 'Nmap executable could not be found.'
              : 'Failed to launch Nmap process.',
        };
        emitEvent(
          scan,
          'failed',
          {
            scanId: scan.scanId,
            status: 'failed',
            summary: null,
            complete: false,
            warningCount: 0,
            error: scan.error,
          },
          true,
        );
        return;
      }

      if (scan.outputLimitExceeded) {
        scan.rawXml = rawXml.length > 0 ? rawXml : null;
        scan.status = 'failed';
        scan.error = {
          code: 'SCAN_OUTPUT_LIMIT',
          message: scan.outputLimitReason ?? 'Nmap output exceeded the configured byte limit.',
        };
        emitEvent(
          scan,
          'failed',
          {
            scanId: scan.scanId,
            status: 'failed',
            summary: null,
            complete: false,
            warningCount: 0,
            error: scan.error,
          },
          true,
        );
        return;
      }

      if (scan.timedOut) {
        scan.rawXml = rawXml.length > 0 ? rawXml : null;
        if (rawXml.length > 0) {
          const parsed = parseScanFn(rawXml, { format: 'xml' });
          scan.warnings = parsed.warnings;
          if (parsed.ok) {
            scan.parsedScan = parsed.scan;
          }
        }
        scan.status = 'failed';
        scan.error = {
          code: 'SCAN_TIMEOUT',
          message: `Scan exceeded timeout of ${timeoutMs}ms and was terminated.`,
        };
        emitEvent(
          scan,
          'failed',
          {
            scanId: scan.scanId,
            status: 'failed',
            summary: scan.parsedScan?.metadata.summary ?? null,
            complete: false,
            warningCount: scan.warnings.length,
            hasResult: scan.parsedScan !== null,
            hasXml: scan.rawXml !== null && scan.rawXml.length > 0,
            error: scan.error,
          },
          true,
        );
        return;
      }

      if (scan.cancelRequested) {
        scan.rawXml = rawXml.length > 0 ? rawXml : null;
        if (rawXml.length > 0) {
          const parsed = parseScanFn(rawXml, { format: 'xml' });
          scan.warnings = parsed.warnings;
          if (parsed.ok) {
            scan.parsedScan = parsed.scan;
          }
        }
        scan.status = 'cancelled';
        emitEvent(
          scan,
          'cancelled',
          {
            scanId: scan.scanId,
            status: 'cancelled',
            summary: scan.parsedScan?.metadata.summary ?? null,
            complete: false,
            warningCount: scan.warnings.length,
            hasResult: scan.parsedScan !== null,
            hasXml: scan.rawXml !== null && scan.rawXml.length > 0,
          },
          true,
        );
        return;
      }

      if (exitCode !== 0) {
        scan.rawXml = rawXml.length > 0 ? rawXml : null;
        const sanitized = sanitizeMessage(stderrText);
        const isPrivilegeDenial =
          /requires root|has to be run as root|operation not permitted|permission denied|raw socket/i.test(
            stderrText,
          );
        scan.status = 'failed';
        scan.error = {
          code: isPrivilegeDenial ? 'PRIVILEGE_REQUIRED' : 'NMAP_FAILED',
          message: sanitized
            ? `Nmap exited with code ${exitCode ?? 'unknown'}: ${sanitized}`
            : `Nmap exited with code ${exitCode ?? 'unknown'}.`,
        };
        emitEvent(
          scan,
          'failed',
          {
            scanId: scan.scanId,
            status: 'failed',
            summary: null,
            complete: false,
            warningCount: 0,
            hasResult: false,
            hasXml: scan.rawXml !== null && scan.rawXml.length > 0,
            error: scan.error,
          },
          true,
        );
        return;
      }

      scan.rawXml = rawXml;
      const parsed = parseScanFn(rawXml, { format: 'xml' });
      scan.warnings = parsed.warnings;

      if (!parsed.ok) {
        scan.status = 'failed';
        scan.error = {
          code: 'PARSE_FAILED',
          message: sanitizeMessage(parsed.error.message) || 'Failed to parse Nmap XML output.',
        };
        emitEvent(
          scan,
          'failed',
          {
            scanId: scan.scanId,
            status: 'failed',
            summary: null,
            complete: false,
            warningCount: scan.warnings.length,
            hasResult: false,
            hasXml: scan.rawXml.length > 0,
            error: scan.error,
          },
          true,
        );
        return;
      }

      scan.parsedScan = parsed.scan;
      scan.status = 'completed';
      emitEvent(
        scan,
        'completed',
        {
          scanId: scan.scanId,
          status: 'completed',
          summary: parsed.scan.metadata.summary,
          complete: parsed.scan.metadata.complete,
          warningCount: scan.warnings.length,
          hasResult: true,
          hasXml: true,
        },
        true,
      );
    }

    let child: ChildProcess;
    try {
      child = spawnFn(capability.nmapPath, args, {
        shell: false,
        detached: true,
        stdio: ['ignore', 'pipe', 'pipe'],
        env: MINIMAL_SPAWN_ENV,
      });
    } catch (err) {
      finalize(null, err as NodeJS.ErrnoException);
      return {
        scanId,
        status: scan.status,
        profileId: scan.profileId,
        targets: [...scan.targets],
        startedAt,
        family: request.family,
        expandedCount: request.expandedCount,
      };
    }

    scan.child = child;

    scan.timeoutTimer = setTimeout(() => {
      scan.timeoutTimer = null;
      if (!scan.finalized) {
        scan.timedOut = true;
        terminateScan(scan);
      }
    }, timeoutMs);
    scan.timeoutTimer.unref?.();

    child.stdout?.on('data', (chunk: Buffer | string) => {
      if (scan.finalized || scan.outputLimitExceeded) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
      stdoutBytes += buf.byteLength;
      if (stdoutBytes > maxStdoutBytes) {
        scan.outputLimitExceeded = true;
        scan.outputLimitReason = `Nmap stdout exceeded maximum limit of ${maxStdoutBytes} bytes.`;
        terminateScan(scan);
        return;
      }
      stdoutChunks.push(buf);

      const updates = progressExtractor.push(buf);
      for (const update of updates) {
        emitEvent(scan, 'progress', {
          scanId: scan.scanId,
          ...update,
          bytesReceived: stdoutBytes,
        });
      }
    });

    child.stderr?.on('data', (chunk: Buffer | string) => {
      if (scan.finalized || scan.outputLimitExceeded) return;
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
      stderrBytes += buf.byteLength;
      if (stderrBytes > maxStderrBytes) {
        scan.outputLimitExceeded = true;
        scan.outputLimitReason = `Nmap stderr exceeded maximum limit of ${maxStderrBytes} bytes.`;
        terminateScan(scan);
        return;
      }
      stderrChunks.push(buf);
    });

    child.once('error', (err) => {
      finalize(null, err as NodeJS.ErrnoException);
    });

    child.once('close', (code) => {
      finalize(code);
    });

    return {
      scanId,
      status: scan.status,
      profileId: scan.profileId,
      targets: [...scan.targets],
      startedAt,
      family: request.family,
      expandedCount: request.expandedCount,
    };
  }

  function getCurrent(): CurrentScanSnapshot | null {
    return current ? getSnapshot(current) : null;
  }

  function getResult(scanId: string): Scan {
    const scan = requireScan(scanId);
    if (!isTerminal(scan.status)) {
      throw new ApiError(409, 'SCAN_NOT_READY', 'Scan is still running.');
    }
    if (scan.parsedScan) {
      return scan.parsedScan;
    }
    if (scan.error) {
      const status =
        scan.error.code === 'SCAN_TIMEOUT'
          ? 504
          : scan.error.code === 'SCAN_OUTPUT_LIMIT'
            ? 413
            : scan.error.code === 'NMAP_NOT_INSTALLED'
              ? 503
              : 500;
      throw new ApiError(status, scan.error.code, scan.error.message);
    }
    throw new ApiError(409, 'SCAN_NOT_READY', 'Scan did not produce a parseable result.');
  }

  function getXml(scanId: string): { xml: string; filename: string } {
    const scan = requireScan(scanId);
    if (!isTerminal(scan.status)) {
      throw new ApiError(409, 'SCAN_NOT_READY', 'Scan is still running.');
    }
    if (scan.rawXml === null || scan.rawXml.length === 0) {
      throw new ApiError(409, 'SCAN_NOT_READY', 'No XML output is available for this scan.');
    }
    return {
      xml: scan.rawXml,
      filename: formatXmlFilename(scan.startedAt),
    };
  }

  function cancel(scanId: string): CancelScanResult {
    const scan = requireScan(scanId);
    if (isTerminal(scan.status)) {
      return { scanId: scan.scanId, status: scan.status };
    }
    scan.cancelRequested = true;
    scan.status = 'cancelling';
    terminateScan(scan);
    return { scanId: scan.scanId, status: scan.status };
  }

  function subscribe(
    scanId: string,
    lastEventId: number,
    onEvent: (event: ScanEventRecord, done: boolean) => void,
  ): (() => void) | null {
    if (!current || current.scanId !== scanId) {
      return null;
    }
    const scan = current;

    const replay: ScanEventRecord[] = [];
    if (scan.startedEvent && scan.startedEvent.id > lastEventId) {
      replay.push(scan.startedEvent);
    }
    for (const ev of scan.progressEvents) {
      if (ev.id > lastEventId) {
        replay.push(ev);
      }
    }
    if (scan.terminalEvent && scan.terminalEvent.id > lastEventId) {
      replay.push(scan.terminalEvent);
    }

    const alreadyTerminal = isTerminal(scan.status);

    for (let i = 0; i < replay.length; i += 1) {
      const ev = replay[i]!;
      const isLastTerminal = alreadyTerminal && i === replay.length - 1;
      onEvent(ev, isLastTerminal);
    }

    if (alreadyTerminal) {
      // Nothing left to stream.
      if (replay.length === 0) {
        // Still signal caller to close immediately.
        return () => {};
      }
      return () => {};
    }

    scan.subscribers.add(onEvent);
    return () => {
      scan.subscribers.delete(onEvent);
    };
  }

  function shutdown(): void {
    if (current && !current.finalized) {
      current.cancelRequested = true;
      terminateScan(current);
    }
  }

  return {
    start,
    getCurrent,
    getResult,
    getXml,
    cancel,
    subscribe,
    shutdown,
  };
}
