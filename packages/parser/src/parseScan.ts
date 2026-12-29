import type { ParseScanOptions, ParseScanResult } from './types.js';

/**
 * Placeholder entry point replaced by the parser worker track.
 */
export function parseScan(_input: string, _options?: ParseScanOptions): ParseScanResult {
  return {
    ok: false,
    error: { code: 'UNKNOWN_FORMAT', message: 'Parser not yet implemented' },
    warnings: [],
  };
}
