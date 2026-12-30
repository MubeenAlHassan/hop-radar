export type ThemeMode = 'dark' | 'light';

export type RttTier = 'fast' | 'moderate' | 'slow' | 'none';

export interface Palette {
  background: string;
  surface: string;
  surfaceAlt: string;
  border: string;
  ring: string;
  ringOuter: string;
  ringLabel: string;
  ringLabelMuted: string;
  ringLabelPill: string;
  ringLabelPillBorder: string;
  text: string;
  textMuted: string;
  halo: string;
  origin: string;
  silent: string;
  nonUp: string;
  tiers: Record<RttTier, string>;
  edges: {
    trace: string;
    gap: string;
    inferred: string;
    loop: string;
    highlight: string;
  };
  search: string;
  selection: string;
  mergedHalo: string;
}

export const DARK_PALETTE: Palette = {
  background: '#09090b',
  surface: '#111113',
  surfaceAlt: '#18181b',
  border: '#27272a',
  ring: '#27272a',
  ringOuter: '#52525b',
  ringLabel: '#e4e4e7',
  ringLabelMuted: '#a1a1aa',
  ringLabelPill: '#18181b',
  ringLabelPillBorder: '#3f3f46',
  text: '#fafafa',
  textMuted: '#a1a1aa',
  halo: '#09090b',
  origin: '#38bdf8',
  silent: '#71717a',
  nonUp: '#71717a',
  tiers: {
    fast: '#2dd4bf',
    moderate: '#fbbf24',
    slow: '#fb7185',
    none: '#71717a',
  },
  edges: {
    trace: '#52525b',
    gap: '#3f3f46',
    inferred: '#60a5fa',
    loop: '#f97316',
    highlight: '#38bdf8',
  },
  search: '#a78bfa',
  selection: '#38bdf8',
  mergedHalo: '#a1a1aa',
};

export const LIGHT_PALETTE: Palette = {
  background: '#ffffff',
  surface: '#f8fafc',
  surfaceAlt: '#f1f5f9',
  border: '#cbd5e1',
  ring: '#cbd5e1',
  ringOuter: '#64748b',
  ringLabel: '#0f172a',
  ringLabelMuted: '#475569',
  ringLabelPill: '#f8fafc',
  ringLabelPillBorder: '#cbd5e1',
  text: '#0f172a',
  textMuted: '#475569',
  halo: '#ffffff',
  origin: '#0284c7',
  silent: '#94a3b8',
  nonUp: '#94a3b8',
  tiers: {
    fast: '#0d9488',
    moderate: '#b45309',
    slow: '#be123c',
    none: '#64748b',
  },
  edges: {
    trace: '#64748b',
    gap: '#94a3b8',
    inferred: '#2563eb',
    loop: '#c2410c',
    highlight: '#0284c7',
  },
  search: '#6d28d9',
  selection: '#0284c7',
  mergedHalo: '#475569',
};

export function getPalette(theme: ThemeMode): Palette {
  return theme === 'light' ? LIGHT_PALETTE : DARK_PALETTE;
}

/**
 * Inclusive RTT latency tier classification:
 * - `< 5 ms` -> `'fast'`
 * - `5–50 ms` (inclusive) -> `'moderate'`
 * - `> 50 ms` -> `'slow'`
 * - `null` / non-finite -> `'none'`
 */
export function getRttTier(rttMs: number | null | undefined): RttTier {
  if (rttMs === null || rttMs === undefined || !Number.isFinite(rttMs)) {
    return 'none';
  }
  if (rttMs < 5) return 'fast';
  if (rttMs <= 50) return 'moderate';
  return 'slow';
}

export function getTierColor(rttMs: number | null | undefined, palette: Palette): string {
  return palette.tiers[getRttTier(rttMs)];
}

export function getTierLabel(tier: RttTier): string {
  switch (tier) {
    case 'fast':
      return '< 5 ms';
    case 'moderate':
      return '5–50 ms';
    case 'slow':
      return '> 50 ms';
    case 'none':
      return 'No RTT';
  }
}

export const SYSTEM_FONT_FAMILY =
  'ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif';

export const SYSTEM_MONO_FONT_FAMILY =
  'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace';
