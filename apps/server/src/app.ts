import { readFile, realpath, stat } from 'node:fs/promises';
import path from 'node:path';
import { Hono, type Context } from 'hono';
import type { ContentfulStatusCode } from 'hono/utils/http-status';
import type { ParseScanOptions, ParseScanResult } from '@hop-radar/parser';
import {
  createCapabilityProbe,
  type CapabilityProbe,
  type CapabilityProbeDeps,
} from './capabilities.js';
import {
  runTier1Enrichment,
  validateEnrichTargets,
  type AppProbeTarget,
  type EnrichOptions,
  type EnrichResult,
} from './discovery/enrich.js';
import { canonicalizeIp } from '@hop-radar/parser';
import { ApiError, errorBody } from './errors.js';
import { parseScanRequest } from './profiles.js';
import {
  createScanManager,
  type ScanEventRecord,
  type ScanManager,
  type SpawnFn,
} from './scanManager.js';

export const DEFAULT_PORT = 3001;
export const MAX_SCAN_REQUEST_BYTES = 16 * 1024;

export interface AppDeps {
  port?: number;
  devOrigin?: string;
  allowedHosts?: readonly string[];
  allowedOrigins?: readonly string[];
  serveStaticDir?: string;
  capabilityProbe?: CapabilityProbe;
  capabilityProbeDeps?: CapabilityProbeDeps;
  spawn?: SpawnFn;
  parseScan?: (input: string, options?: ParseScanOptions) => ParseScanResult;
  scanManager?: ScanManager;
  scanTimeoutMs?: number;
  maxStdoutBytes?: number;
  maxStderrBytes?: number;
  cancelGraceMs?: number;
  now?: () => number;
  generateId?: () => string;
  killProcessGroup?: (pid: number, signal: NodeJS.Signals) => void;
  enrichRunner?: (
    allowedSet: Set<string>,
    ipv4s: readonly string[],
    options?: EnrichOptions,
  ) => Promise<EnrichResult>;
}

export interface ServerAppHandle {
  app: Hono;
  scanManager: ScanManager;
  capabilityProbe: CapabilityProbe;
}

const MIME_TYPES: Readonly<Record<string, string>> = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
  '.woff': 'font/woff',
  '.wasm': 'application/wasm',
  '.txt': 'text/plain; charset=utf-8',
  '.map': 'application/json; charset=utf-8',
};

function defaultAllowedHosts(port: number): string[] {
  return [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`];
}

function defaultAllowedOrigins(port: number, devOrigin?: string): string[] {
  const origins = [
    `http://127.0.0.1:${port}`,
    `http://localhost:${port}`,
    `http://[::1]:${port}`,
  ];
  if (devOrigin && devOrigin.length > 0) {
    origins.push(devOrigin);
  }
  return origins;
}

function isApiPath(pathname: string): boolean {
  return pathname === '/api' || pathname.startsWith('/api/');
}

function isJsonContentType(headerValue: string | undefined): boolean {
  if (!headerValue) return false;
  const parts = headerValue.split(';').map((p) => p.trim().toLowerCase());
  if (parts[0] !== 'application/json') {
    return false;
  }
  for (let i = 1; i < parts.length; i += 1) {
    const param = parts[i]!;
    if (param.length === 0) continue;
    if (param.startsWith('charset=')) {
      const charset = param.slice('charset='.length).replace(/^"|"$/g, '').trim();
      if (charset !== 'utf-8') {
        return false;
      }
    }
  }
  return true;
}

async function readBoundedBody(c: Context, maxBytes: number): Promise<string> {
  const contentLengthHeader = c.req.header('content-length');
  if (contentLengthHeader !== undefined) {
    if (/^[0-9]+$/.test(contentLengthHeader.trim())) {
      const declared = Number(contentLengthHeader.trim());
      if (declared > maxBytes) {
        throw new ApiError(
          413,
          'BODY_TOO_LARGE',
          `Request body exceeds the maximum size of ${maxBytes} bytes.`,
        );
      }
    }
  }

  const stream = c.req.raw.body;
  if (!stream) {
    return '';
  }

  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          throw new ApiError(
            413,
            'BODY_TOO_LARGE',
            `Request body exceeds the maximum size of ${maxBytes} bytes.`,
          );
        }
        chunks.push(value);
      }
    }
  } finally {
    reader.releaseLock();
  }

  return Buffer.concat(chunks).toString('utf8');
}

function parseLastEventId(headerValue: string | undefined): number {
  if (!headerValue) return 0;
  const trimmed = headerValue.trim();
  if (!/^[0-9]+$/.test(trimmed)) return 0;
  const n = Number(trimmed);
  return Number.isSafeInteger(n) && n >= 0 ? n : 0;
}

function formatSseMessage(record: ScanEventRecord): string {
  return `id: ${record.id}\nevent: ${record.event}\ndata: ${record.data}\n\n`;
}

function applyApiSecurityHeaders(c: Context): void {
  c.header('Cache-Control', 'no-store');
  c.header('X-Content-Type-Options', 'nosniff');
  c.header('Referrer-Policy', 'no-referrer');
}

export async function resolveSafeStaticFile(
  rootDir: string,
  requestPath: string,
): Promise<{ ok: true; filePath: string; contentType: string } | { ok: false; status: 400 | 403 | 404 }> {
  if (requestPath.includes('\0')) {
    return { ok: false, status: 400 };
  }

  let decoded: string;
  try {
    decoded = decodeURIComponent(requestPath);
  } catch {
    return { ok: false, status: 400 };
  }

  if (decoded.includes('\0') || decoded.includes('\\')) {
    return { ok: false, status: 400 };
  }

  let resolvedRoot: string;
  try {
    resolvedRoot = await realpath(path.resolve(rootDir));
  } catch {
    return { ok: false, status: 404 };
  }

  const relativePath = decoded.replace(/^\/+/, '');
  const candidate = path.resolve(resolvedRoot, relativePath);

  if (candidate !== resolvedRoot && !candidate.startsWith(`${resolvedRoot}${path.sep}`)) {
    return { ok: false, status: 403 };
  }

  const tryServe = async (target: string): Promise<string | null> => {
    try {
      const real = await realpath(target);
      if (real !== resolvedRoot && !real.startsWith(`${resolvedRoot}${path.sep}`)) {
        return null;
      }
      const s = await stat(real);
      return s.isFile() ? real : null;
    } catch {
      return null;
    }
  };

  if (relativePath.length > 0) {
    const direct = await tryServe(candidate);
    if (direct) {
      const ext = path.extname(direct).toLowerCase();
      return {
        ok: true,
        filePath: direct,
        contentType: MIME_TYPES[ext] ?? 'application/octet-stream',
      };
    }
  }

  // Fall back to index.html for SPA client routes.
  const indexFile = await tryServe(path.join(resolvedRoot, 'index.html'));
  if (indexFile) {
    return {
      ok: true,
      filePath: indexFile,
      contentType: 'text/html; charset=utf-8',
    };
  }

  return { ok: false, status: 404 };
}

export function createServerApp(deps: AppDeps = {}): ServerAppHandle {
  const port = deps.port ?? DEFAULT_PORT;
  const allowedHosts = new Set(
    (deps.allowedHosts ?? defaultAllowedHosts(port)).map((h) => h.toLowerCase()),
  );
  const allowedOrigins = new Set(
    deps.allowedOrigins ?? defaultAllowedOrigins(port, deps.devOrigin),
  );

  const capabilityProbe =
    deps.capabilityProbe ?? createCapabilityProbe(deps.capabilityProbeDeps);
  const scanManager =
    deps.scanManager ??
    createScanManager({
      spawn: deps.spawn,
      parseScan: deps.parseScan,
      now: deps.now,
      generateId: deps.generateId,
      killProcessGroup: deps.killProcessGroup,
      maxStdoutBytes: deps.maxStdoutBytes,
      maxStderrBytes: deps.maxStderrBytes,
      defaultTimeoutMs: deps.scanTimeoutMs,
      cancelGraceMs: deps.cancelGraceMs,
    });

  const app = new Hono();

  app.onError((err, c) => {
    if (isApiPath(c.req.path)) {
      applyApiSecurityHeaders(c);
    }
    if (err instanceof ApiError) {
      return c.json(
        errorBody(err.code, err.message, err.details),
        err.status as ContentfulStatusCode,
      );
    }
    return c.json(errorBody('INVALID_REQUEST', 'Internal server error.'), 500);
  });

  // Loopback security middleware for all /api and /api/* routes (including unknown /api/* paths).
  const securityMiddleware = async (c: Context, next: () => Promise<void>) => {
    applyApiSecurityHeaders(c);

    const hostHeader = c.req.header('host')?.trim().toLowerCase();
    if (!hostHeader || !allowedHosts.has(hostHeader)) {
      throw new ApiError(403, 'INVALID_HOST', 'Invalid Host header.');
    }

    const method = c.req.method.toUpperCase();
    if (method === 'GET' || method === 'HEAD') {
      const fetchSite = c.req.header('sec-fetch-site')?.trim().toLowerCase();
      if (fetchSite !== undefined && fetchSite !== 'same-origin' && fetchSite !== 'none') {
        throw new ApiError(403, 'FORBIDDEN_ORIGIN', 'Cross-site API reads are forbidden.');
      }
    } else {
      const origin = c.req.header('origin');
      if (!origin || !allowedOrigins.has(origin)) {
        throw new ApiError(403, 'FORBIDDEN_ORIGIN', 'Origin is missing or not allowed.');
      }
      const csrfHeader = c.req.header('x-hopradar-request');
      if (csrfHeader !== '1') {
        throw new ApiError(
          403,
          'MISSING_CSRF_HEADER',
          'Missing or invalid X-HopRadar-Request header.',
        );
      }
    }

    await next();
  };

  app.use('/api', securityMiddleware);
  app.use('/api/*', securityMiddleware);

  app.get('/api/capabilities', async (c) => {
    const refresh = c.req.query('refresh') === '1';
    const capabilities = await capabilityProbe.getCapabilities({ refresh });
    return c.json(capabilities, 200);
  });

  app.get('/api/scans/current', (c) => {
    return c.json({ current: scanManager.getCurrent() }, 200);
  });

  app.post('/api/scans', async (c) => {
    if (!isJsonContentType(c.req.header('content-type'))) {
      throw new ApiError(
        415,
        'UNSUPPORTED_MEDIA_TYPE',
        'Content-Type must be application/json.',
      );
    }

    const rawText = await readBoundedBody(c, MAX_SCAN_REQUEST_BYTES);
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawText);
    } catch {
      throw new ApiError(400, 'INVALID_REQUEST', 'Request body must be valid JSON.');
    }

    const validated = parseScanRequest(parsedJson);
    const caps = await capabilityProbe.getCapabilities();

    if (!caps.nmapAvailable || !caps.nmapPath) {
      throw new ApiError(
        503,
        'NMAP_NOT_INSTALLED',
        'Nmap is not installed on this system.',
      );
    }

    if (validated.profile.requiresRaw && !caps.rawPrivileged) {
      throw new ApiError(
        403,
        'PRIVILEGE_REQUIRED',
        `Profile "${validated.profileId}" requires CAP_NET_RAW privilege.`,
        { mode: caps.mode, reason: caps.reason },
      );
    }

    const started = scanManager.start(
      validated,
      {
        nmapPath: caps.nmapPath,
        rawPrivileged: caps.rawPrivileged,
        needsPrivilegedFlag: caps.needsPrivilegedFlag,
      },
      deps.scanTimeoutMs !== undefined ? { timeoutMs: deps.scanTimeoutMs } : undefined,
    );

    return c.json(started, 202);
  });

  app.get('/api/scans/:scanId/events', (c) => {
    const scanId = c.req.param('scanId');
    const lastEventId = parseLastEventId(
      c.req.header('last-event-id') ?? c.req.query('lastEventId'),
    );

    // Check existence before opening SSE stream so unknown IDs return 404 JSON.
    const current = scanManager.getCurrent();
    if (!current || current.scanId !== scanId) {
      throw new ApiError(404, 'SCAN_NOT_FOUND', 'Scan not found.');
    }

    const encoder = new TextEncoder();
    let unsubscribe: (() => void) | null = null;
    let streamClosed = false;

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        let abortHandler: (() => void) | null = null;
        const closeSafe = () => {
          if (streamClosed) return;
          streamClosed = true;
          if (abortHandler) {
            c.req.raw.signal.removeEventListener('abort', abortHandler);
            abortHandler = null;
          }
          unsubscribe?.();
          unsubscribe = null;
          try {
            controller.close();
          } catch {
            // Stream already closed or aborted.
          }
        };

        const alreadyDone =
          current.status === 'completed' ||
          current.status === 'cancelled' ||
          current.status === 'failed';

        unsubscribe = scanManager.subscribe(scanId, lastEventId, (record, done) => {
          if (streamClosed) return;
          try {
            controller.enqueue(encoder.encode(formatSseMessage(record)));
          } catch {
            closeSafe();
            return;
          }
          if (done) {
            closeSafe();
          }
        });

        if (unsubscribe === null || alreadyDone) {
          closeSafe();
          return;
        }

        abortHandler = () => {
          closeSafe();
        };
        if (c.req.raw.signal.aborted) {
          closeSafe();
        } else {
          c.req.raw.signal.addEventListener('abort', abortHandler, { once: true });
        }
      },
      cancel() {
        streamClosed = true;
        unsubscribe?.();
        unsubscribe = null;
      },
    });

    return new Response(stream, {
      status: 200,
      headers: {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-store',
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        Connection: 'keep-alive',
        'X-Accel-Buffering': 'no',
      },
    });
  });

  app.get('/api/scans/:scanId/result', (c) => {
    const scanId = c.req.param('scanId');
    const scan = scanManager.getResult(scanId);
    return c.json(scan, 200);
  });

  app.get('/api/scans/:scanId/xml', (c) => {
    const scanId = c.req.param('scanId');
    const { xml, filename } = scanManager.getXml(scanId);
    return new Response(xml, {
      status: 200,
      headers: {
        'Content-Type': 'application/xml; charset=utf-8',
        'Content-Disposition': `attachment; filename="${filename}"`,
        'X-Content-Type-Options': 'nosniff',
        'Referrer-Policy': 'no-referrer',
        'Cache-Control': 'no-store',
      },
    });
  });

  app.post('/api/scans/:scanId/cancel', (c) => {
    const scanId = c.req.param('scanId');
    const result = scanManager.cancel(scanId);
    return c.json(result, 200);
  });

  // Explicit, unprivileged Tier 1 LAN discovery enrichment (mDNS, SSDP, WS-Discovery/ONVIF, NBNS).
  // Protected by the same loopback Host / Origin / X-HopRadar-Request middleware.
  let enrichInFlight = false;
  app.post('/api/enrich', async (c) => {
    if (!isJsonContentType(c.req.header('content-type'))) {
      throw new ApiError(
        415,
        'UNSUPPORTED_MEDIA_TYPE',
        'Content-Type must be application/json.',
      );
    }

    if (enrichInFlight) {
      throw new ApiError(409, 'SCAN_ALREADY_RUNNING', 'A LAN discovery enrichment is already running.');
    }

    const rawText = await readBoundedBody(c, 128 * 1024);
    let parsedJson: unknown;
    try {
      parsedJson = JSON.parse(rawText);
    } catch {
      throw new ApiError(400, 'INVALID_REQUEST', 'Request body must be valid JSON.');
    }

    const bodyObj =
      parsedJson && typeof parsedJson === 'object' && !Array.isArray(parsedJson)
        ? (parsedJson as Record<string, unknown>)
        : {};
    const validated = validateEnrichTargets(bodyObj.targets);
    if (!validated.ok) {
      throw new ApiError(400, 'INVALID_TARGET', validated.message);
    }

    // Sanitize optional Phase B read-only app probe targets strictly against validated.allowedSet
    const includeAppProbes = bodyObj.includeAppProbes === true;
    const appProbeTargets: AppProbeTarget[] = [];
    if (includeAppProbes && Array.isArray(bodyObj.appProbeTargets)) {
      for (const rawEntry of bodyObj.appProbeTargets) {
        if (!rawEntry || typeof rawEntry !== 'object' || Array.isArray(rawEntry)) continue;
        const entry = rawEntry as Record<string, unknown>;
        if (typeof entry.ip !== 'string') continue;
        const canon = canonicalizeIp(entry.ip.trim());
        if (!canon || !validated.allowedSet.has(canon.ip)) continue;
        if (!Array.isArray(entry.ports)) continue;
        const ports: Array<AppProbeTarget['ports'][number]> = [];
        const seenPorts = new Set<number>();
        for (const rawPort of entry.ports) {
          if (ports.length >= 12) break;
          if (!rawPort || typeof rawPort !== 'object' || Array.isArray(rawPort)) continue;
          const p = rawPort as Record<string, unknown>;
          if (p.protocol !== 'tcp') continue;
          const portNum = p.port;
          if (
            typeof portNum !== 'number' ||
            !Number.isInteger(portNum) ||
            portNum < 1 ||
            portNum > 65535 ||
            seenPorts.has(portNum)
          ) {
            continue;
          }
          seenPorts.add(portNum);
          ports.push({
            port: portNum,
            protocol: 'tcp',
            service: typeof p.service === 'string' ? p.service.slice(0, 64) : null,
            tunnel: p.tunnel === 'ssl' ? 'ssl' : null,
          });
        }
        if (ports.length > 0) {
          appProbeTargets.push({ ip: canon.ip, ports });
        }
      }
    }

    enrichInFlight = true;
    try {
      const runner = deps.enrichRunner ?? runTier1Enrichment;
      const result = await runner(validated.allowedSet, validated.ipv4s, {
        includeAppProbes,
        appProbeTargets,
      });
      return c.json(result, 200);
    } finally {
      enrichInFlight = false;
    }
  });

  // Explicit 404 JSON for unknown /api and /api/* routes.
  app.all('/api', (c) => {
    applyApiSecurityHeaders(c);
    return c.json(errorBody('INVALID_REQUEST', 'API route not found.'), 404);
  });
  app.all('/api/*', (c) => {
    applyApiSecurityHeaders(c);
    return c.json(errorBody('INVALID_REQUEST', 'API route not found.'), 404);
  });

  if (deps.serveStaticDir) {
    const staticDir = deps.serveStaticDir;
    app.get('*', async (c) => {
      if (isApiPath(c.req.path)) {
        applyApiSecurityHeaders(c);
        return c.json(errorBody('INVALID_REQUEST', 'API route not found.'), 404);
      }

      const resolved = await resolveSafeStaticFile(staticDir, c.req.path);
      if (!resolved.ok) {
        return c.json(errorBody('INVALID_REQUEST', 'Not found.'), resolved.status);
      }

      const body = await readFile(resolved.filePath);
      return new Response(body, {
        status: 200,
        headers: {
          'Content-Type': resolved.contentType,
          'X-Content-Type-Options': 'nosniff',
          'Referrer-Policy': 'no-referrer',
        },
      });
    });
  }

  app.notFound((c) => {
    if (isApiPath(c.req.path)) {
      applyApiSecurityHeaders(c);
      return c.json(errorBody('INVALID_REQUEST', 'API route not found.'), 404);
    }
    return c.json(errorBody('INVALID_REQUEST', 'Not found.'), 404);
  });

  return { app, scanManager, capabilityProbe };
}

export function createApp(deps?: AppDeps): Hono {
  return createServerApp(deps).app;
}
