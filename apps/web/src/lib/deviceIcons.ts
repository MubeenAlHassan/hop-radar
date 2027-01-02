import type { DeviceCategory } from '@hop-radar/parser';

export type IconPrimitive =
  | { tag: 'path'; d: string; fill?: boolean }
  | { tag: 'rect'; x: number; y: number; width: number; height: number; rx?: number }
  | { tag: 'circle'; cx: number; cy: number; r: number; fill?: boolean }
  | { tag: 'line'; x1: number; y1: number; x2: number; y2: number };

export interface DeviceIconMeta {
  category: DeviceCategory;
  label: string;
  shortLabel: string;
  primitives: readonly IconPrimitive[];
}

export const DEVICE_OVERRIDE_CATEGORIES: readonly DeviceCategory[] = [
  'computer',
  'laptop',
  'phone',
  'server',
  'router_gateway',
  'switch_ap',
  'camera_nvr',
  'printer',
  'iot',
  'storage_nas',
  'tv_media',
  'unknown',
] as const;

/**
 * Pure SVG primitive definitions on a 24x24 viewBox (Lucide-style single-color stroke icons).
 * Shared verbatim by RadarCanvas (React SVG), exportSvg (standalone pure-vector SVG/PNG),
 * and InspectionDrawer (UI badges & override picker).
 */
export const DEVICE_ICONS: Record<DeviceCategory, DeviceIconMeta> = {
  origin: {
    category: 'origin',
    label: 'Origin (Scanner)',
    shortLabel: 'Origin',
    primitives: [
      { tag: 'circle', cx: 12, cy: 12, r: 8 },
      { tag: 'line', x1: 12, y1: 2, x2: 12, y2: 6 },
      { tag: 'line', x1: 12, y1: 18, x2: 12, y2: 22 },
      { tag: 'line', x1: 2, y1: 12, x2: 6, y2: 12 },
      { tag: 'line', x1: 18, y1: 12, x2: 22, y2: 12 },
      { tag: 'circle', cx: 12, cy: 12, r: 2, fill: true },
    ],
  },
  silent_hop: {
    category: 'silent_hop',
    label: 'Silent Hop',
    shortLabel: 'Silent',
    primitives: [
      { tag: 'path', d: 'M9.09 9a3 3 0 0 1 5.83 1c0 2-3 3-3 3' },
      { tag: 'circle', cx: 12, cy: 17, r: 0.75, fill: true },
    ],
  },
  computer: {
    category: 'computer',
    label: 'Computer / Desktop',
    shortLabel: 'Computer',
    primitives: [
      { tag: 'rect', x: 2, y: 3, width: 20, height: 14, rx: 2 },
      { tag: 'line', x1: 8, y1: 21, x2: 16, y2: 21 },
      { tag: 'line', x1: 12, y1: 17, x2: 12, y2: 21 },
    ],
  },
  laptop: {
    category: 'laptop',
    label: 'Laptop',
    shortLabel: 'Laptop',
    primitives: [
      { tag: 'path', d: 'M20 16V7a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v9' },
      { tag: 'path', d: 'M2 16h20l-1.5 3h-17z' },
    ],
  },
  phone: {
    category: 'phone',
    label: 'Phone / Mobile',
    shortLabel: 'Phone',
    primitives: [
      { tag: 'rect', x: 6, y: 2, width: 12, height: 20, rx: 2 },
      { tag: 'circle', cx: 12, cy: 18, r: 0.75, fill: true },
    ],
  },
  server: {
    category: 'server',
    label: 'Server',
    shortLabel: 'Server',
    primitives: [
      { tag: 'rect', x: 3, y: 3, width: 18, height: 7, rx: 1.5 },
      { tag: 'rect', x: 3, y: 14, width: 18, height: 7, rx: 1.5 },
      { tag: 'circle', cx: 7, cy: 6.5, r: 0.75, fill: true },
      { tag: 'circle', cx: 7, cy: 17.5, r: 0.75, fill: true },
    ],
  },
  router_gateway: {
    category: 'router_gateway',
    label: 'Router / Gateway',
    shortLabel: 'Router',
    primitives: [
      { tag: 'rect', x: 2, y: 14, width: 20, height: 6, rx: 2 },
      { tag: 'circle', cx: 6, cy: 17, r: 0.75, fill: true },
      { tag: 'circle', cx: 10, cy: 17, r: 0.75, fill: true },
      { tag: 'line', x1: 16, y1: 14, x2: 16, y2: 10 },
      { tag: 'path', d: 'M12.5 7.5a5 5 0 0 1 7 0' },
      { tag: 'path', d: 'M14.5 9.5a2.2 2.2 0 0 1 3 0' },
    ],
  },
  switch_ap: {
    category: 'switch_ap',
    label: 'Switch / Access Point',
    shortLabel: 'Switch / AP',
    primitives: [
      { tag: 'path', d: 'M4.9 10.9a10 10 0 0 1 14.2 0' },
      { tag: 'path', d: 'M8.5 14.5a5 5 0 0 1 7 0' },
      { tag: 'circle', cx: 12, cy: 18, r: 1.25, fill: true },
    ],
  },
  camera_nvr: {
    category: 'camera_nvr',
    label: 'Camera / NVR',
    shortLabel: 'Camera',
    primitives: [
      { tag: 'path', d: 'M15 10l5-3v10l-5-3' },
      { tag: 'rect', x: 2, y: 7, width: 13, height: 10, rx: 2 },
    ],
  },
  printer: {
    category: 'printer',
    label: 'Printer',
    shortLabel: 'Printer',
    primitives: [
      { tag: 'path', d: 'M6 9V3h12v6' },
      { tag: 'path', d: 'M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2' },
      { tag: 'rect', x: 6, y: 14, width: 12, height: 7, rx: 1 },
    ],
  },
  iot: {
    category: 'iot',
    label: 'IoT / Smart Device',
    shortLabel: 'IoT',
    primitives: [
      { tag: 'rect', x: 6, y: 6, width: 12, height: 12, rx: 2 },
      { tag: 'rect', x: 10, y: 10, width: 4, height: 4 },
      { tag: 'line', x1: 9, y1: 2, x2: 9, y2: 6 },
      { tag: 'line', x1: 15, y1: 2, x2: 15, y2: 6 },
      { tag: 'line', x1: 9, y1: 18, x2: 9, y2: 22 },
      { tag: 'line', x1: 15, y1: 18, x2: 15, y2: 22 },
      { tag: 'line', x1: 2, y1: 9, x2: 6, y2: 9 },
      { tag: 'line', x1: 2, y1: 15, x2: 6, y2: 15 },
      { tag: 'line', x1: 18, y1: 9, x2: 22, y2: 9 },
      { tag: 'line', x1: 18, y1: 15, x2: 22, y2: 15 },
    ],
  },
  storage_nas: {
    category: 'storage_nas',
    label: 'Storage / NAS',
    shortLabel: 'NAS',
    primitives: [
      { tag: 'line', x1: 2, y1: 12, x2: 22, y2: 12 },
      { tag: 'path', d: 'M5.5 5h13L22 12v6a2 2 0 0 1-2 2H4a2 2 0 0 1-2-2v-6z' },
      { tag: 'circle', cx: 6.5, cy: 16, r: 0.75, fill: true },
      { tag: 'circle', cx: 10.5, cy: 16, r: 0.75, fill: true },
    ],
  },
  tv_media: {
    category: 'tv_media',
    label: 'TV / Media',
    shortLabel: 'TV / Media',
    primitives: [
      { tag: 'rect', x: 2, y: 7, width: 20, height: 14, rx: 2 },
      { tag: 'path', d: 'M17 2l-5 5-5-5' },
    ],
  },
  unknown: {
    category: 'unknown',
    label: 'Generic / Unknown Host',
    shortLabel: 'Unknown',
    primitives: [
      { tag: 'circle', cx: 12, cy: 12, r: 9 },
      { tag: 'circle', cx: 12, cy: 12, r: 2.5, fill: true },
    ],
  },
};

export function getDeviceIconMeta(category: DeviceCategory): DeviceIconMeta {
  return DEVICE_ICONS[category] ?? DEVICE_ICONS.unknown;
}

/**
 * Serializes a device icon as a pure-vector SVG `<g>` string positioned at (cx, cy)
 * with explicit stroke/fill colors (zero CSS vars, zero `<foreignObject>`, zero `<filter>`).
 */
export function renderDeviceIconSvgString(
  category: DeviceCategory,
  cx: number,
  cy: number,
  size: number,
  color: string,
  strokeWidth: number = 2,
): string {
  const meta = getDeviceIconMeta(category);
  const scale = size / 24;
  const tx = cx - size / 2;
  const ty = cy - size / 2;
  const parts: string[] = [
    `<g transform="translate(${tx.toFixed(2)} ${ty.toFixed(2)}) scale(${scale.toFixed(4)})" fill="none" stroke="${color}" stroke-width="${strokeWidth}" stroke-linecap="round" stroke-linejoin="round">`,
  ];

  for (const p of meta.primitives) {
    if (p.tag === 'path') {
      const fillAttr = p.fill ? ` fill="${color}"` : '';
      parts.push(`<path d="${p.d}"${fillAttr} />`);
    } else if (p.tag === 'rect') {
      const rxAttr = p.rx !== undefined ? ` rx="${p.rx}"` : '';
      parts.push(
        `<rect x="${p.x}" y="${p.y}" width="${p.width}" height="${p.height}"${rxAttr} />`,
      );
    } else if (p.tag === 'circle') {
      const fillAttr = p.fill ? ` fill="${color}"` : '';
      parts.push(`<circle cx="${p.cx}" cy="${p.cy}" r="${p.r}"${fillAttr} />`);
    } else if (p.tag === 'line') {
      parts.push(`<line x1="${p.x1}" y1="${p.y1}" x2="${p.x2}" y2="${p.y2}" />`);
    }
  }

  parts.push('</g>');
  return parts.join('');
}
