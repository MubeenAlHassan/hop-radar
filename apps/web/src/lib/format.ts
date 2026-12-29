import type { HopCountSource, RttSource, TopologyNode } from '@hop-radar/parser';

export function formatRtt(rttMs: number | null | undefined): string {
  if (rttMs === null || rttMs === undefined || !Number.isFinite(rttMs)) return '—';
  if (rttMs < 1) return `${rttMs.toFixed(2)} ms`;
  if (rttMs < 10) return `${rttMs.toFixed(1)} ms`;
  if (rttMs < 100) return `${rttMs.toFixed(1)} ms`;
  return `${Math.round(rttMs)} ms`;
}

export function formatHopSource(source: HopCountSource): string {
  switch (source) {
    case 'origin':
      return 'Origin';
    case 'localhost':
      return 'Localhost';
    case 'traceroute':
      return 'Traceroute TTL';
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
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function formatElapsed(seconds: number | null | undefined): string {
  if (seconds === null || seconds === undefined || !Number.isFinite(seconds)) return '—';
  if (seconds < 60) return `${seconds.toFixed(1)} s`;
  const m = Math.floor(seconds / 60);
  const s = Math.round(seconds % 60);
  return `${m}m ${s}s`;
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
