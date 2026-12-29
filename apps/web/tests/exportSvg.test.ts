import { describe, expect, it } from 'vitest';
import {
  buildExportSvg,
  formatExportFilename,
} from '../src/lib/exportSvg.ts';
import { createDefaultFilters, evaluateFilters } from '../src/lib/filters.ts';
import { computeLayout } from '../src/lib/layout.ts';
import { makeFlagshipScan } from './fixtures.ts';

describe('pure-vector SVG export', () => {
  it('generates standalone dark and light SVGs free of CSS vars, foreignObject, and filters', () => {
    const scan = makeFlagshipScan();
    const layout = computeLayout(scan, { mode: 'latency', latencyScale: 'log' });
    const filters = createDefaultFilters();
    const filterEval = evaluateFilters(scan, filters);

    for (const theme of ['dark', 'light'] as const) {
      const { svg, width, height } = buildExportSvg({
        scan,
        layout,
        filters,
        filterEval,
        theme,
        timestamp: new Date('2026-12-29T19:50:00Z'),
      });

      expect(width).toBeGreaterThan(0);
      expect(height).toBeGreaterThan(0);
      expect(svg).toContain(`width="${width}"`);
      expect(svg).toContain(`height="${height}"`);
      expect(svg).toContain('viewBox="');
      expect(svg).toContain('font-family="');
      expect(svg).toContain('ui-sans-serif');
      // Zero forbidden constructs
      expect(svg).not.toContain('var(--');
      expect(svg).not.toContain('<foreignObject');
      expect(svg).not.toContain('<filter');
      // Ring-label opaque background pill
      expect(svg).toContain('rx="9"');
      // Legend & metadata stamp
      expect(svg).toContain('HopRadar');
      expect(svg).toContain('Latency (Log)');
      expect(svg).toContain('5–50 ms');
      expect(svg).toContain('marker-end="url(#hr-arrow-');
      // Concrete palette differentiation (not just swapping background!)
      if (theme === 'light') {
        expect(svg).toContain('#0d9488');
        expect(svg).toContain('#ffffff');
      } else {
        expect(svg).toContain('#2dd4bf');
        expect(svg).toContain('#0b1020');
      }
    }
  });

  it('formats filenames with mode, optional scale, and timestamp', () => {
    const d = new Date(2026, 11, 29, 19, 50, 0);
    expect(formatExportFilename('latency', 'log', 'svg', d)).toBe(
      'hopradar-latency-log-20261229-195000.svg',
    );
    expect(formatExportFilename('latency', 'linear', 'png', d)).toBe(
      'hopradar-latency-linear-20261229-195000.png',
    );
    expect(formatExportFilename('hop', 'log', 'svg', d)).toBe(
      'hopradar-hop-20261229-195000.svg',
    );
  });

  it('respects viewport-only viewBox cropping and active-filter stamp', () => {
    const scan = makeFlagshipScan();
    const layout = computeLayout(scan, { mode: 'hop' });
    const filters = { ...createDefaultFilters(), showSilentHops: false };
    const filterEval = evaluateFilters(scan, filters);

    const { svg } = buildExportSvg({
      scan,
      layout,
      filters,
      filterEval,
      theme: 'light',
      viewportOnly: true,
      viewport: { x: 400, y: 300, k: 2, width: 800, height: 600 },
    });

    expect(svg).toContain('viewBox="-200.00 -150.00 400.00 ');
    expect(svg).toContain('Silent hops bridged');
  });
});
