import type { HopCountSource, RttSource, TopologyNode } from '@hop-radar/parser';

const NUMBER_2 = new Intl.NumberFormat(undefined, {
  minimumFractionDigits: 2,
  maximumFractionDigits: 2,
});
const NUMBER_1 = new Intl.NumberFormat(undefined, {
  minimumFractionDigits: 1,
  maximumFractionDigits: 1,
});
const NUMBER_0 = new Intl.NumberFormat(undefined, {
  maximumFractionDigits: 0,
});
const UTC_TIMESTAMP_FORMAT = new Intl.DateTimeFormat(undefined, {
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
  timeZone: 'UTC',
});

export function formatRtt(rttMs: number | null | undefined): string {
  if (rttMs === null || rttMs === undefined || !Number.isFinite(rttMs)) return '—';
  if (rttMs < 1) return `${NUMBER_2.format(rttMs)} ms`;
  if (rttMs < 100) return `${NUMBER_1.format(rttMs)} ms`;
  return `${NUMBER_0.format(Math.round(rttMs))} ms`;
}

export function formatRttDelta(deltaMs: number | null | undefined): string {
  if (deltaMs === null || deltaMs === undefined || !Number.isFinite(deltaMs)) return '—';
  if (Math.abs(deltaMs) < 0.005) return `${NUMBER_2.format(0)} ms`;
  const sign = deltaMs > 0 ? '+' : '-';
  const abs = Math.abs(deltaMs);
  if (abs < 1) return `${sign}${NUMBER_2.format(abs)} ms`;
  if (abs < 100) return `${sign}${NUMBER_1.format(abs)} ms`;
  return `${sign}${NUMBER_0.format(Math.round(abs))} ms`;
}

export function formatHopSource(source: HopCountSource): string {
  switch (source) {
    case 'origin':
      return 'Origin';
    case 'localhost':
      return 'Localhost';
    case 'traceroute':
      return 'Traceroute hop';
    case 'distance':
      return 'Nmap distance';
    case 'mac':
      return 'L2 MAC';
    case 'unknown':
      return 'Unknown';
  }
}

export function formatRttSource(source: RttSource): string {
  switch (source) {
    case 'host-probe':
      return 'Host probe';
    case 'final-hop':
      return 'Final hop';
    case 'transit-median':
      return 'Transit median';
    case 'none':
      return 'No RTT';
  }
}

export function getRoleLabel(node: TopologyNode): string {
  if (node.isOrigin) return 'Origin';
  if (node.roles.silentHop) return 'Silent Hop';
  if (node.roles.targetHost && node.roles.transitRouter) {
    return 'Target Host + Transit Router';
  }
  if (node.roles.transitRouter) return 'Transit Router';
  return 'Target Host';
}

export function formatTimestamp(epochSeconds: number | null | undefined): string {
  if (!epochSeconds || !Number.isFinite(epochSeconds)) return '—';
  const d = new Date(epochSeconds * 1000);
  if (Number.isNaN(d.getTime())) return '—';
  return `${UTC_TIMESTAMP_FORMAT.format(d)} UTC`;
}

export function formatElapsed(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) return '—';
  if (seconds < 60) return `${NUMBER_1.format(seconds)} s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  return `${NUMBER_0.format(m)}m ${NUMBER_0.format(s)}s`;
}

export async function copyToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fall through to legacy textarea copy
  }
  try {
    const el = document.createElement('textarea');
    el.value = text;
    el.setAttribute('readonly', '');
    el.style.position = 'fixed';
    el.style.left = '-9999px';
    document.body.appendChild(el);
    el.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(el);
    return ok;
  } catch {
    return false;
  }
}
