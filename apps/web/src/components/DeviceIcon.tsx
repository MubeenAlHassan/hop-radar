import type { DeviceCategory } from '@hop-radar/parser';
import { getDeviceIconMeta, type IconPrimitive } from '../lib/deviceIcons.ts';

function renderPrimitive(p: IconPrimitive, idx: number, color?: string) {
  switch (p.tag) {
    case 'path':
      return <path key={idx} d={p.d} fill={p.fill ? (color ?? 'currentColor') : undefined} />;
    case 'rect':
      return (
        <rect
          key={idx}
          x={p.x}
          y={p.y}
          width={p.width}
          height={p.height}
          rx={p.rx}
        />
      );
    case 'circle':
      return (
        <circle
          key={idx}
          cx={p.cx}
          cy={p.cy}
          r={p.r}
          fill={p.fill ? (color ?? 'currentColor') : undefined}
        />
      );
    case 'line':
      return <line key={idx} x1={p.x1} y1={p.y1} x2={p.x2} y2={p.y2} />;
  }
}

export interface DeviceIconProps {
  category: DeviceCategory;
  size?: number;
  className?: string;
  strokeWidth?: number;
}

/** Standalone HTML `<svg>` device icon for UI surfaces (drawer header, pickers, legends). */
export function DeviceIcon({
  category,
  size = 16,
  className,
  strokeWidth = 2,
}: DeviceIconProps) {
  const meta = getDeviceIconMeta(category);
  return (
    <svg
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      className={className}
      aria-hidden="true"
    >
      {meta.primitives.map((p, i) => renderPrimitive(p, i))}
    </svg>
  );
}

export interface SvgDeviceIconProps {
  category: DeviceCategory;
  cx: number;
  cy: number;
  size: number;
  color: string;
  strokeWidth?: number;
}

/** Inline SVG `<g>` device icon positioned at `(cx, cy)` inside the RadarCanvas `<svg>`. */
export function SvgDeviceIcon({
  category,
  cx,
  cy,
  size,
  color,
  strokeWidth = 2,
}: SvgDeviceIconProps) {
  const meta = getDeviceIconMeta(category);
  const scale = size / 24;
  const tx = cx - size / 2;
  const ty = cy - size / 2;
  return (
    <g
      transform={`translate(${tx.toFixed(2)} ${ty.toFixed(2)}) scale(${scale.toFixed(4)})`}
      fill="none"
      stroke={color}
      strokeWidth={strokeWidth}
      strokeLinecap="round"
      strokeLinejoin="round"
      pointerEvents="none"
      aria-hidden="true"
    >
      {meta.primitives.map((p, i) => renderPrimitive(p, i, color))}
    </g>
  );
}
