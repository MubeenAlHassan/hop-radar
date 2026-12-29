import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { serve } from '@hono/node-server';
import { createApp, createServerApp, DEFAULT_PORT } from './app.js';

export { createApp, createServerApp, DEFAULT_PORT };
export type { AppDeps, ServerAppHandle } from './app.js';
export type { ApiErrorBody, ApiErrorCode } from './errors.js';
export type {
  CapabilityMode,
  CapabilityProbe,
  CapabilityProbeDeps,
  CapabilityStatus,
} from './capabilities.js';
export type { ProfileDefinition, ProfileId, ScanTiming, ValidatedScanRequest } from './profiles.js';
export type {
  CurrentScanSnapshot,
  ScanEventRecord,
  ScanManager,
  ScanManagerDeps,
  ScanStatus,
} from './scanManager.js';

function parsePort(raw: string | undefined): number {
  if (!raw || raw.trim().length === 0) {
    return DEFAULT_PORT;
  }
  const trimmed = raw.trim();
  if (!/^[0-9]+$/.test(trimmed)) {
    throw new Error(`Invalid PORT value: ${raw}`);
  }
  const port = Number(trimmed);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`PORT must be between 1 and 65535 (got ${port})`);
  }
  return port;
}

function startServer(): void {
  const port = parsePort(process.env.PORT);
  const devOrigin = process.env.HOPRADAR_DEV_ORIGIN?.trim() || undefined;
  const webDistDir = path.resolve(import.meta.dirname, '../../web/dist');

  const { app, scanManager } = createServerApp({
    port,
    devOrigin,
    serveStaticDir: webDistDir,
  });

  const server = serve(
    {
      fetch: app.fetch,
      hostname: '127.0.0.1',
      port,
    },
    (info) => {
      console.log(`HopRadar server listening on http://127.0.0.1:${info.port}`);
    },
  );

  let shuttingDown = false;
  const handleSignal = (signal: NodeJS.Signals) => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`Received ${signal}; shutting down HopRadar server.`);
    scanManager.shutdown();
    server.close(() => {
      process.exit(0);
    });
    const forceExit = setTimeout(() => {
      process.exit(0);
    }, 6_000);
    forceExit.unref?.();
  };

  process.on('SIGINT', () => handleSignal('SIGINT'));
  process.on('SIGTERM', () => handleSignal('SIGTERM'));
}

const isEntrypoint =
  typeof process.argv[1] === 'string' &&
  pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isEntrypoint) {
  startServer();
}
