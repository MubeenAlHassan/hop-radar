import { utf8ByteLength } from './intermediate.js';
import { parseNmapText } from './textParser.js';
import {
  DEFAULT_MAX_INPUT_BYTES,
  type DetectedFormat,
  type ParseScanOptions,
  type ParseScanResult,
} from './types.js';
import { parseNmapXml } from './xmlParser.js';

function isGrepableOutput(normalized: string): boolean {
  return (
    /^# Nmap /m.test(normalized) &&
    /^Host:\s+\S+.*(?:Ports:|Status:)/m.test(normalized)
  );
}

function detectFormat(normalized: string): DetectedFormat | null {
  const trimmed = normalized.trimStart();
  if (
    trimmed.startsWith('<?xml') ||
    trimmed.startsWith('<!DOCTYPE nmaprun') ||
    trimmed.startsWith('<!-- Nmap') ||
    trimmed.startsWith('<nmaprun')
  ) {
    return 'xml';
  }

  const first20Lines = normalized.split('\n', 20).join('\n');
  if (first20Lines.includes('<nmaprun')) {
    return 'xml';
  }

  if (
    normalized.includes('Starting Nmap') ||
    normalized.includes('# Nmap ') ||
    normalized.includes('Nmap scan report for ') ||
    normalized.includes('TRACEROUTE') ||
    normalized.includes('Host is up')
  ) {
    return 'text';
  }

  return null;
}

export function parseScan(input: string, options?: ParseScanOptions): ParseScanResult {
  const format = options?.format ?? 'auto';
  const maxInputBytes = options?.maxInputBytes ?? DEFAULT_MAX_INPUT_BYTES;

  // Enforce maxInputBytes against raw input (before CRLF->LF normalization)
  const rawBytes = utf8ByteLength(input);
  if (rawBytes > maxInputBytes) {
    return {
      ok: false,
      error: {
        code: 'INPUT_TOO_LARGE',
        message: `Scan input (${rawBytes} bytes) exceeds maxInputBytes (${maxInputBytes}).`,
      },
      warnings: [],
    };
  }

  // Strip leading UTF-8 BOM and normalize line endings
  const withoutBom = input.startsWith('\uFEFF') ? input.slice(1) : input;
  const normalized = withoutBom.replace(/\r\n?/g, '\n');

  if (normalized.trim().length === 0) {
    return {
      ok: false,
      error: { code: 'EMPTY_INPUT', message: 'Scan input is empty.' },
      warnings: [],
    };
  }

  // Always reject grepable (-oG) output even in 'auto' or 'text' mode
  if ((format === 'auto' || format === 'text') && isGrepableOutput(normalized)) {
    return {
      ok: false,
      error: {
        code: 'UNSUPPORTED_FORMAT',
        message: 'Nmap grepable (-oG) output is not supported; use -oX XML or normal stdout.',
      },
      warnings: [],
    };
  }

  const resolvedFormat = format === 'auto' ? detectFormat(normalized) : format;
  if (resolvedFormat === null) {
    return {
      ok: false,
      error: {
        code: 'UNKNOWN_FORMAT',
        message: 'Unrecognized input format. Provide Nmap XML (-oX) or normal stdout output.',
      },
      warnings: [],
    };
  }

  if (resolvedFormat === 'xml') {
    return parseNmapXml(normalized);
  }

  return parseNmapText(normalized);
}
