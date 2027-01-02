import type { HopEdge, Scan, TopologyNode } from '@hop-radar/parser';
import {
  computeEdgePaths,
  computeVisibleLabels,
  type EdgePath,
  type LatencyScale,
  type LayoutMode,
  type LayoutResult,
  type NodePosition,
  type NodeStyle,
} from './layout.ts';
import {
  describeActiveFilters,
  type FilterEvaluation,
  type FilterState,
} from './filters.ts';
import type { ClusterPillMeta } from './clusters.ts';
import {
  mergeBounds,
  type RadialFanResult,
} from './labelLayout.ts';
import {
  getDeviceIconMeta,
  renderDeviceIconSvgString,
} from './deviceIcons.ts';
import {
  getEffectiveDeviceInfo,
  type DeviceOverrideMap,
} from './deviceOverrides.ts';
import {
  getPalette,
  getTierColor,
  SYSTEM_FONT_FAMILY,
  type Palette,
  type ThemeMode,
} from './tokens.ts';
import type { DeviceCategory } from '@hop-radar/parser';

export interface ExportViewport {
  x: number;
  y: number;
  k: number;
  width: number;
  height: number;
}

export interface ExportSvgOptions {
  scan: Scan;
  layout: LayoutResult;
  filters: FilterState;
  filterEval: FilterEvaluation;
  theme: ThemeMode;
  viewportOnly?: boolean;
  viewport?: ExportViewport;
  searchMatchIds?: Set<string>;
  selectedId?: string | null;
  edgePaths?: EdgePath[];
  nodeStyle?: NodeStyle;
  deviceOverrides?: DeviceOverrideMap;
  clusterPillMeta?: Record<string, ClusterPillMeta>;
  clusterEdgeIds?: Set<string>;
  clusterSummaryStamp?: string;
  radialLayout?: RadialFanResult | null;
  timestamp?: Date;
}

function escapeXml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

function pad2(n: number): string {
  return String(n).padStart(2, '0');
}

/**
 * Generates export filename:
 * `hopradar-<mode>[-<scale>]-<YYYYMMDD-HHmmss>.(svg|png)`
 */
export function formatExportFilename(
  mode: LayoutMode,
  latencyScale: LatencyScale,
  ext: 'svg' | 'png',
  date: Date = new Date(),
): string {
  const stamp =
    `${date.getFullYear()}${pad2(date.getMonth() + 1)}${pad2(date.getDate())}` +
    `-${pad2(date.getHours())}${pad2(date.getMinutes())}${pad2(date.getSeconds())}`;
  const scalePart = mode === 'latency' ? `-${latencyScale}` : '';
  return `hopradar-${mode}${scalePart}-${stamp}.${ext}`;
}

function getEdgeStrokeColor(edge: HopEdge, palette: Palette, isClusterEdge: boolean): string {
  if (edge.kind === 'loop' || edge.hasLoop) return palette.edges.loop;
  if (isClusterEdge) return palette.cluster.edge;
  if (edge.kind === 'inferred') return palette.edges.inferred;
  if (edge.kind === 'gap') return palette.edges.gap;
  return palette.edges.trace;
}

function getEdgeMarkerId(edge: HopEdge, isClusterEdge: boolean): string {
  if (edge.kind === 'loop' || edge.hasLoop) return 'hr-arrow-loop';
  if (isClusterEdge) return 'hr-arrow-cluster';
  if (edge.kind === 'inferred') return 'hr-arrow-inferred';
  if (edge.kind === 'gap') return 'hr-arrow-gap';
  return 'hr-arrow-trace';
}

function diamondPoints(cx: number, cy: number, r: number): string {
  return `${cx.toFixed(2)},${(cy - r).toFixed(2)} ${(cx + r).toFixed(2)},${cy.toFixed(2)} ${cx.toFixed(2)},${(cy + r).toFixed(2)} ${(cx - r).toFixed(2)},${cy.toFixed(2)}`;
}

function renderNodeShapeSvg(
  node: TopologyNode,
  pos: NodePosition,
  palette: Palette,
  dimmed: boolean,
  isSearchMatch: boolean,
  isSelected: boolean,
  nodeStyle: NodeStyle,
  category: DeviceCategory,
): string {
  const opacity = dimmed ? '0.22' : '1';
  const parts: string[] = [];
  parts.push(`<g opacity="${opacity}">`);

  // Search/Selection ring
  if (isSelected) {
    parts.push(
      `<circle cx="${pos.x.toFixed(2)}" cy="${pos.y.toFixed(2)}" r="${(pos.outerR + 4).toFixed(2)}" fill="none" stroke="${palette.selection}" stroke-width="2" />`,
    );
  } else if (isSearchMatch) {
    parts.push(
      `<circle cx="${pos.x.toFixed(2)}" cy="${pos.y.toFixed(2)}" r="${(pos.outerR + 4).toFixed(2)}" fill="none" stroke="${palette.search}" stroke-width="2" stroke-dasharray="3 2" />`,
    );
  }

  if (node.isOrigin) {
    parts.push(
      `<circle cx="${pos.x.toFixed(2)}" cy="${pos.y.toFixed(2)}" r="${pos.r.toFixed(2)}" fill="${palette.halo}" stroke="${palette.origin}" stroke-width="2.5" />`,
      `<line x1="${(pos.x - pos.outerR).toFixed(2)}" y1="${pos.y.toFixed(2)}" x2="${(pos.x + pos.outerR).toFixed(2)}" y2="${pos.y.toFixed(2)}" stroke="${palette.origin}" stroke-width="1.5" />`,
      `<line x1="${pos.x.toFixed(2)}" y1="${(pos.y - pos.outerR).toFixed(2)}" x2="${pos.x.toFixed(2)}" y2="${(pos.y + pos.outerR).toFixed(2)}" stroke="${palette.origin}" stroke-width="1.5" />`,
      `<circle cx="${pos.x.toFixed(2)}" cy="${pos.y.toFixed(2)}" r="3.5" fill="${palette.origin}" />`,
    );
  } else if (node.roles.silentHop) {
    parts.push(
      `<circle cx="${pos.x.toFixed(2)}" cy="${pos.y.toFixed(2)}" r="${pos.r.toFixed(2)}" fill="${palette.halo}" stroke="${palette.silent}" stroke-width="1.5" stroke-dasharray="2.5 2" />`,
      `<text x="${pos.x.toFixed(2)}" y="${(pos.y + 3).toFixed(2)}" text-anchor="middle" font-size="8" font-weight="600" fill="${palette.silent}">?</text>`,
    );
  } else {
    const isNonUp = node.roles.targetHost && node.status !== null && node.status !== 'up';
    const isMerged = node.roles.targetHost && node.roles.transitRouter;
    const tierColor = getTierColor(node.rttMs, palette);
    const iconColor = isNonUp ? palette.nonUp : tierColor;

    if (nodeStyle === 'icons') {
      const dash = isNonUp ? ' stroke-dasharray="3 2"' : '';
      if (isMerged) {
        parts.push(
          `<circle cx="${pos.x.toFixed(2)}" cy="${pos.y.toFixed(2)}" r="${(pos.outerR - 0.5).toFixed(2)}" fill="${palette.halo}" stroke="${palette.mergedHalo}" stroke-width="1.5" />`,
          `<circle cx="${pos.x.toFixed(2)}" cy="${pos.y.toFixed(2)}" r="${pos.r.toFixed(2)}" fill="${palette.halo}" stroke="${iconColor}" stroke-width="1.75"${dash} />`,
          renderDeviceIconSvgString(category, pos.x, pos.y, pos.r * 1.15, iconColor, 2),
        );
      } else if (node.roles.transitRouter) {
        parts.push(
          `<polygon points="${diamondPoints(pos.x, pos.y, pos.r + 1.5)}" fill="${palette.halo}" stroke="${iconColor}" stroke-width="1.75" />`,
          renderDeviceIconSvgString(category, pos.x, pos.y, pos.r * 1.02, iconColor, 2),
        );
      } else {
        parts.push(
          `<circle cx="${pos.x.toFixed(2)}" cy="${pos.y.toFixed(2)}" r="${pos.r.toFixed(2)}" fill="${palette.halo}" stroke="${iconColor}" stroke-width="1.75"${dash} />`,
          renderDeviceIconSvgString(category, pos.x, pos.y, pos.r * 1.18, iconColor, 2),
        );
      }
    } else if (isMerged) {
      parts.push(
        `<circle cx="${pos.x.toFixed(2)}" cy="${pos.y.toFixed(2)}" r="${(pos.outerR - 0.5).toFixed(2)}" fill="${palette.halo}" stroke="${palette.mergedHalo}" stroke-width="1.5" />`,
      );
      if (isNonUp) {
        parts.push(
          `<circle cx="${pos.x.toFixed(2)}" cy="${pos.y.toFixed(2)}" r="${pos.r.toFixed(2)}" fill="${palette.halo}" stroke="${palette.nonUp}" stroke-width="2" />`,
        );
      } else {
        parts.push(
          `<circle cx="${pos.x.toFixed(2)}" cy="${pos.y.toFixed(2)}" r="${pos.r.toFixed(2)}" fill="${tierColor}" stroke="${palette.halo}" stroke-width="1.5" />`,
        );
      }
    } else if (node.roles.transitRouter) {
      parts.push(
        `<polygon points="${diamondPoints(pos.x, pos.y, pos.r + 1.5)}" fill="${tierColor}" stroke="${palette.halo}" stroke-width="1.5" />`,
      );
    } else if (isNonUp) {
      parts.push(
        `<circle cx="${pos.x.toFixed(2)}" cy="${pos.y.toFixed(2)}" r="${pos.r.toFixed(2)}" fill="${palette.halo}" stroke="${palette.nonUp}" stroke-width="2" />`,
      );
    } else {
      parts.push(
        `<circle cx="${pos.x.toFixed(2)}" cy="${pos.y.toFixed(2)}" r="${pos.r.toFixed(2)}" fill="${tierColor}" stroke="${palette.halo}" stroke-width="1.5" />`,
      );
    }
  }

  parts.push('</g>');
  return parts.join('');
}

/**
 * Generates a standalone, pure-vector SVG string with concrete inline hex colors ONLY
 * (zero `var(--`, zero `<foreignObject>`, zero `<filter>`), explicit width+height alongside
 * viewBox, opaque ring-label pills, per-color arrowhead markers, legend, and metadata stamp.
 */
export function buildExportSvg(options: ExportSvgOptions): {
  svg: string;
  width: number;
  height: number;
} {
  const {
    scan,
    layout,
    filters,
    filterEval,
    theme,
    viewportOnly = false,
    viewport,
    searchMatchIds,
    selectedId,
    nodeStyle = 'icons',
    deviceOverrides = {},
    clusterPillMeta,
    clusterEdgeIds,
    clusterSummaryStamp,
    radialLayout,
    timestamp = new Date(),
  } = options;

  const palette = getPalette(theme);

  // Classify visible nodes once for both rendering and icon legend
  const categoriesById = new Map<string, DeviceCategory>();
  const presentCategories = new Set<DeviceCategory>();
  for (const id of scan.nodeOrder) {
    if (!filterEval.visibleNodeIds.has(id)) continue;
    if (clusterPillMeta?.[id]) continue;
    const node = scan.nodes[id];
    if (!node) continue;
    const cat = getEffectiveDeviceInfo(node, deviceOverrides).category;
    categoriesById.set(id, cat);
    if (!node.isOrigin && !node.roles.silentHop) {
      presentCategories.add(cat);
    }
  }

  // Determine world-space viewBox (include radial fan labels when active)
  const effectiveBounds = radialLayout
    ? mergeBounds(layout.bounds, radialLayout.bounds)
    : layout.bounds;
  let vbX = effectiveBounds.minX;
  let vbY = effectiveBounds.minY;
  let vbW = effectiveBounds.width;
  let vbH = effectiveBounds.height;

  if (viewportOnly && viewport && viewport.k > 0 && viewport.width > 0 && viewport.height > 0) {
    vbX = -viewport.x / viewport.k;
    vbY = -viewport.y / viewport.k;
    vbW = viewport.width / viewport.k;
    vbH = viewport.height / viewport.k;
  }

  // Reserve room at bottom for compact legend & metadata stamp
  const showDeviceLegendRow = nodeStyle === 'icons' && presentCategories.size > 0;
  const legendWorldH = showDeviceLegendRow
    ? Math.max(76, Math.min(112, vbH * 0.14))
    : Math.max(54, Math.min(84, vbH * 0.11));
  const totalVbH = vbH + legendWorldH;

  // Explicit pixel width & height alongside viewBox (Fix #7)
  const targetMaxDim = 1400;
  const aspect = Math.max(0.25, Math.min(4, vbW / Math.max(totalVbH, 1)));
  let width: number;
  let height: number;
  if (aspect >= 1) {
    width = targetMaxDim;
    height = Math.round(targetMaxDim / aspect);
  } else {
    height = targetMaxDim;
    width = Math.round(targetMaxDim * aspect);
  }

  const allDisplayEdges: HopEdge[] = [
    ...filterEval.visibleEdges,
    ...filterEval.syntheticGapEdges,
  ];
  const edgeById = new Map(allDisplayEdges.map((e) => [e.id, e]));
  const computedEdges =
    options.edgePaths ??
    computeEdgePaths(scan, layout, {
      edges: filterEval.visibleEdges,
      syntheticGapEdges: filterEval.syntheticGapEdges,
    });

  const labelZoomK = viewportOnly && viewport ? viewport.k : 1.0;
  const visibleLabels = computeVisibleLabels(scan, layout, {
    zoomK: labelZoomK,
    visibleNodeIds: filterEval.visibleNodeIds,
    selectedId: selectedId ?? null,
    searchMatchIds,
  });

  const out: string[] = [];
  out.push(
    `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${height}" viewBox="${vbX.toFixed(2)} ${vbY.toFixed(2)} ${vbW.toFixed(2)} ${totalVbH.toFixed(2)}" font-family="${escapeXml(SYSTEM_FONT_FAMILY)}">`,
  );

  // Per-color arrowhead marker defs (no <filter>, no CSS vars)
  out.push('<defs>');
  const markerDefs: Array<[string, string]> = [
    ['hr-arrow-trace', palette.edges.trace],
    ['hr-arrow-gap', palette.edges.gap],
    ['hr-arrow-inferred', palette.edges.inferred],
    ['hr-arrow-loop', palette.edges.loop],
    ['hr-arrow-cluster', palette.cluster.edge],
    ['hr-arrow-highlight', palette.edges.highlight],
  ];
  for (const [id, color] of markerDefs) {
    out.push(
      `<marker id="${id}" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">`,
      `<path d="M 0 1 L 9 5 L 0 9 z" fill="${color}" />`,
      '</marker>',
    );
  }
  out.push('</defs>');

  // Solid background
  out.push(
    `<rect x="${vbX.toFixed(2)}" y="${vbY.toFixed(2)}" width="${vbW.toFixed(2)}" height="${totalVbH.toFixed(2)}" fill="${palette.background}" />`,
  );

  // Concentric rings
  out.push('<g>');
  for (const ring of layout.rings) {
    const stroke = ring.dashed ? palette.ringOuter : palette.ring;
    const dash = ring.dashed ? ' stroke-dasharray="6 5"' : '';
    const sw = ring.dashed ? '1.3' : '1';
    out.push(
      `<circle cx="0" cy="0" r="${ring.radius.toFixed(2)}" fill="none" stroke="${stroke}" stroke-width="${sw}"${dash} />`,
    );
  }
  out.push('</g>');

  // Edges
  out.push('<g fill="none">');
  for (const ep of computedEdges) {
    const edge = edgeById.get(ep.id);
    if (!edge) continue;
    const isDimmed = filterEval.dimmedEdgeIds.has(ep.id);
    const isClusterEdge = Boolean(clusterEdgeIds?.has(ep.id));
    const stroke = getEdgeStrokeColor(edge, palette, isClusterEdge);
    const markerId = getEdgeMarkerId(edge, isClusterEdge);
    const isGap = edge.kind === 'gap' || ep.isSyntheticGap;
    const isInferred = edge.kind === 'inferred';
    const dash = isClusterEdge
      ? ' stroke-dasharray="4 3"'
      : isGap
        ? ' stroke-dasharray="4 4"'
        : isInferred
          ? ' stroke-dasharray="6 3"'
          : '';
    const opacity = isDimmed ? '0.16' : ep.isLoopBowed ? '0.92' : '0.72';
    const sw = ep.isLoopBowed ? '1.8' : '1.25';
    out.push(
      `<path d="${ep.d}" stroke="${stroke}" stroke-width="${sw}" stroke-linecap="round"${dash} opacity="${opacity}" marker-end="url(#${markerId})" />`,
    );
  }
  out.push('</g>');

  // Nodes (collapsed cluster pills are rendered above in the pill layer)
  out.push('<g>');
  for (const id of scan.nodeOrder) {
    if (!filterEval.visibleNodeIds.has(id)) continue;
    if (clusterPillMeta?.[id]) continue;
    const node = scan.nodes[id];
    const pos = layout.positions[id];
    if (!node || !pos) continue;
    out.push(
      renderNodeShapeSvg(
        node,
        pos,
        palette,
        filterEval.dimmedNodeIds.has(id),
        Boolean(searchMatchIds?.has(id)),
        selectedId === id,
        nodeStyle,
        categoriesById.get(id) ?? 'unknown',
      ),
    );
  }
  out.push('</g>');

  // Ring labels with opaque background pill (Fix #1)
  out.push('<g>');
  for (const ring of layout.rings) {
    const lx = Math.cos(ring.labelAngleRad) * ring.radius;
    const ly = Math.sin(ring.labelAngleRad) * ring.radius;
    const fullText = ring.subtitle ? `${ring.label} · ${ring.subtitle}` : ring.label;
    const pillW = Math.max(46, fullText.length * 6.4 + 14);
    const pillH = 18;
    out.push(
      `<rect x="${(lx - pillW / 2).toFixed(2)}" y="${(ly - pillH / 2).toFixed(2)}" width="${pillW.toFixed(2)}" height="${pillH}" rx="9" fill="${palette.ringLabelPill}" stroke="${palette.ringLabelPillBorder}" stroke-width="0.9" />`,
      `<text x="${lx.toFixed(2)}" y="${(ly + 3.5).toFixed(2)}" text-anchor="middle" font-size="10" font-weight="600" fill="${ring.dashed ? palette.ringLabelMuted : palette.ringLabel}">${escapeXml(fullText)}</text>`,
    );
  }
  out.push('</g>');

  // Collapsed & Expanded Cluster Pills
  if ((clusterPillMeta && Object.keys(clusterPillMeta).length > 0) || layout.expandedPills.length > 0) {
    out.push('<g>');
    if (clusterPillMeta) {
      for (const id of scan.nodeOrder) {
        const meta = clusterPillMeta[id];
        if (!meta || !filterEval.visibleNodeIds.has(id)) continue;
        const pos = layout.positions[id];
        if (!pos) continue;
        const w = pos.pillWidth ?? meta.collapsedWidth;
        const h = pos.pillHeight ?? meta.height;
        const dimmed = filterEval.dimmedNodeIds.has(id);
        const isSearchMatch = Boolean(searchMatchIds?.has(id));
        const rx = h / 2;
        const strokeColor = meta.hasLoop
          ? palette.edges.loop
          : palette.cluster.collapsedStroke;
        out.push(`<g opacity="${dimmed ? '0.28' : '1'}">`);
        if (isSearchMatch) {
          out.push(
            `<rect x="${(pos.x - w / 2 - 4).toFixed(2)}" y="${(pos.y - h / 2 - 4).toFixed(2)}" width="${(w + 8).toFixed(2)}" height="${(h + 8).toFixed(2)}" rx="${(rx + 4).toFixed(2)}" fill="none" stroke="${palette.search}" stroke-width="2" stroke-dasharray="3 2" />`,
          );
        }
        out.push(
          `<rect x="${(pos.x - w / 2).toFixed(2)}" y="${(pos.y - h / 2).toFixed(2)}" width="${w.toFixed(2)}" height="${h.toFixed(2)}" rx="${rx.toFixed(2)}" fill="${palette.cluster.collapsedFill}" stroke="${strokeColor}" stroke-width="1.35" />`,
          `<text x="${pos.x.toFixed(2)}" y="${(pos.y + 3.5).toFixed(2)}" text-anchor="middle" font-size="10" font-weight="600" fill="${palette.cluster.collapsedText}">${escapeXml(meta.collapsedText)}</text>`,
          '</g>',
        );
      }
    }
    for (const ep of layout.expandedPills) {
      const rx = ep.height / 2;
      out.push(
        '<g>',
        `<rect x="${(ep.x - ep.width / 2).toFixed(2)}" y="${(ep.y - ep.height / 2).toFixed(2)}" width="${ep.width.toFixed(2)}" height="${ep.height.toFixed(2)}" rx="${rx.toFixed(2)}" fill="${palette.cluster.expandedFill}" stroke="${palette.cluster.expandedStroke}" stroke-width="1.2" />`,
        `<text x="${ep.x.toFixed(2)}" y="${(ep.y + 3.5).toFixed(2)}" text-anchor="middle" font-size="10" font-weight="600" fill="${palette.cluster.expandedText}">${escapeXml(ep.text)}</text>`,
        '</g>',
      );
    }
    out.push('</g>');
  }

  // Node labels (skip nodes already shown in radial fan)
  out.push('<g>');
  for (const id of scan.nodeOrder) {
    if (!visibleLabels.has(id)) continue;
    if (radialLayout?.nodeIds.has(id)) continue;
    const node = scan.nodes[id];
    const pos = layout.positions[id];
    if (!node || !pos) continue;
    const dimmed = filterEval.dimmedNodeIds.has(id);
    const text = node.displayLabel || node.ip || id;
    const fill = node.isOrigin ? palette.origin : dimmed ? palette.textMuted : palette.text;
    out.push(
      `<text x="${pos.labelX.toFixed(2)}" y="${pos.labelY.toFixed(2)}" text-anchor="${pos.labelAnchor}" font-size="10.5" font-weight="${node.roles.transitRouter || node.isOrigin ? '600' : '400'}" fill="${fill}" opacity="${dimmed ? '0.32' : '1'}" stroke="${palette.halo}" stroke-width="3" paint-order="stroke">${escapeXml(text)}</text>`,
    );
  }
  out.push('</g>');

  // Radial fan rotated text labels (pure vector SVG)
  if (radialLayout && radialLayout.items.length > 0) {
    out.push('<g>');
    for (const item of radialLayout.items) {
      const dimmed = filterEval.dimmedNodeIds.has(item.nodeId);
      const isSearchMatch = Boolean(searchMatchIds?.has(item.nodeId));
      const isSelected = selectedId === item.nodeId;
      const opacity = dimmed && !isSelected && !isSearchMatch ? '0.24' : '1';
      const fill = isSelected
        ? palette.selection
        : isSearchMatch
          ? palette.search
          : palette.text;
      const text = isSelected ? item.activeText : item.nameText;
      const fw = isSelected || isSearchMatch ? '600' : '400';
      out.push(
        `<text x="${item.lx.toFixed(2)}" y="${(item.ly + 3.4).toFixed(2)}" text-anchor="${item.textAnchor}" transform="rotate(${item.rotationDeg.toFixed(1)} ${item.lx.toFixed(2)} ${item.ly.toFixed(2)})" font-size="9.8" font-weight="${fw}" fill="${fill}" opacity="${opacity}" stroke="${palette.halo}" stroke-width="2.5" paint-order="stroke">${escapeXml(text)}</text>`,
      );
    }
    out.push('</g>');
  }

  // Legend & metadata stamp bar
  const footerY = vbY + vbH;
  const padX = vbX + Math.max(18, vbW * 0.025);
  const scaleLabel = Math.max(0.85, Math.min(1.4, vbW / 900));
  const fs = (10 * scaleLabel).toFixed(1);
  const fsSmall = (9 * scaleLabel).toFixed(1);

  out.push(
    `<rect x="${vbX.toFixed(2)}" y="${footerY.toFixed(2)}" width="${vbW.toFixed(2)}" height="${legendWorldH.toFixed(2)}" fill="${palette.surface}" />`,
    `<line x1="${vbX.toFixed(2)}" y1="${footerY.toFixed(2)}" x2="${(vbX + vbW).toFixed(2)}" y2="${footerY.toFixed(2)}" stroke="${palette.border}" stroke-width="1" />`,
  );

  // Legend items row
  const row1Y = footerY + legendWorldH * (showDeviceLegendRow ? 0.25 : 0.36);
  const legendItems: Array<{ color: string; label: string; shape: 'dot' | 'ring' | 'line' | 'dash' }> = [
    { color: palette.tiers.fast, label: '< 5 ms', shape: 'dot' },
    { color: palette.tiers.moderate, label: '5–50 ms', shape: 'dot' },
    { color: palette.tiers.slow, label: '> 50 ms', shape: 'dot' },
    { color: palette.tiers.none, label: 'No RTT', shape: 'dot' },
    { color: palette.edges.trace, label: 'Trace', shape: 'line' },
    { color: palette.edges.inferred, label: 'Inferred', shape: 'dash' },
    { color: palette.edges.loop, label: 'Loop', shape: 'line' },
    { color: palette.silent, label: 'Silent', shape: 'ring' },
  ];

  let curX = padX;
  for (const item of legendItems) {
    const r = 4 * scaleLabel;
    if (item.shape === 'dot') {
      out.push(`<circle cx="${curX.toFixed(2)}" cy="${row1Y.toFixed(2)}" r="${r.toFixed(2)}" fill="${item.color}" />`);
      curX += r * 2 + 4 * scaleLabel;
    } else if (item.shape === 'ring') {
      out.push(
        `<circle cx="${curX.toFixed(2)}" cy="${row1Y.toFixed(2)}" r="${r.toFixed(2)}" fill="${palette.halo}" stroke="${item.color}" stroke-width="1.3" stroke-dasharray="2 1.5" />`,
      );
      curX += r * 2 + 4 * scaleLabel;
    } else {
      const dash = item.shape === 'dash' ? ' stroke-dasharray="4 2"' : '';
      out.push(
        `<line x1="${(curX - r).toFixed(2)}" y1="${row1Y.toFixed(2)}" x2="${(curX + r * 2.4).toFixed(2)}" y2="${row1Y.toFixed(2)}" stroke="${item.color}" stroke-width="2"${dash} />`,
      );
      curX += r * 3.2 + 4 * scaleLabel;
    }
    out.push(
      `<text x="${curX.toFixed(2)}" y="${(row1Y + 3.2 * scaleLabel).toFixed(2)}" font-size="${fs}" fill="${palette.text}">${escapeXml(item.label)}</text>`,
    );
    curX += item.label.length * 6.0 * scaleLabel + 18 * scaleLabel;
  }

  // Device icons legend row (only categories present in the visible graph)
  if (showDeviceLegendRow) {
    const rowDevY = footerY + legendWorldH * 0.56;
    let devX = padX;
    const iconSize = 11 * scaleLabel;
    const maxRight = vbX + vbW - Math.max(18, vbW * 0.025);
    const orderedCats = [...presentCategories].sort((a, b) =>
      getDeviceIconMeta(a).shortLabel.localeCompare(getDeviceIconMeta(b).shortLabel),
    );
    for (const cat of orderedCats) {
      const label = getDeviceIconMeta(cat).shortLabel;
      const itemW = iconSize + 4 * scaleLabel + label.length * 5.8 * scaleLabel + 14 * scaleLabel;
      if (devX + itemW > maxRight && devX > padX) break;
      out.push(
        renderDeviceIconSvgString(
          cat,
          devX + iconSize / 2,
          rowDevY,
          iconSize,
          palette.textMuted,
          2,
        ),
        `<text x="${(devX + iconSize + 4 * scaleLabel).toFixed(2)}" y="${(rowDevY + 3.2 * scaleLabel).toFixed(2)}" font-size="${fsSmall}" fill="${palette.textMuted}">${escapeXml(label)}</text>`,
      );
      devX += itemW;
    }
  }

  // Metadata stamp row
  const row2Y = footerY + legendWorldH * (showDeviceLegendRow ? 0.83 : 0.74);
  const modeStamp =
    layout.mode === 'latency'
      ? `Latency (${layout.latencyScale === 'log' ? 'Log' : 'Linear'}${layout.p95CapActive ? ', p95 cap' : ''})`
      : 'Hop Count';
  const activeFilterDesc = describeActiveFilters(filters);
  const stampParts = [
    'HopRadar',
    modeStamp,
    `${filterEval.visibleNodeIds.size} nodes / ${allDisplayEdges.length} edges`,
    `${timestamp.toISOString().slice(0, 19).replace('T', ' ')} UTC`,
  ];
  if (radialLayout && radialLayout.items.length > 0) {
    stampParts.push(`Labels: Radial fan (${radialLayout.items.length})`);
  }
  if (clusterSummaryStamp) {
    stampParts.push(clusterSummaryStamp);
  }
  if (activeFilterDesc.length > 0) {
    stampParts.push(`Filters: ${activeFilterDesc.join(', ')}`);
  }
  out.push(
    `<text x="${padX.toFixed(2)}" y="${row2Y.toFixed(2)}" font-size="${fsSmall}" fill="${palette.textMuted}">${escapeXml(stampParts.join(' · '))}</text>`,
  );

  out.push('</svg>');
  return { svg: out.join('\n'), width, height };
}

/**
 * Triggers a browser download for a Blob.
 */
export function downloadBlob(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * Exports standalone SVG string as a downloaded `.svg` file.
 */
export function downloadSvg(svgString: string, filename: string): void {
  const blob = new Blob([svgString], { type: 'image/svg+xml;charset=utf-8' });
  downloadBlob(blob, filename);
}

/**
 * Rasterizes a standalone SVG string to PNG at 2× resolution (capped at 4096px max dimension)
 * via Blob + URL.createObjectURL (revoked after load/error) -> offscreen <canvas> -> toBlob('image/png').
 */
export async function exportPngFromSvg(
  svgString: string,
  width: number,
  height: number,
): Promise<Blob> {
  const maxDim = Math.max(width, height, 1);
  const scale = Math.min(2, 4096 / maxDim);
  const outW = Math.max(1, Math.round(width * scale));
  const outH = Math.max(1, Math.round(height * scale));

  const svgBlob = new Blob([svgString], { type: 'image/svg+xml;charset=utf-8' });
  const objectUrl = URL.createObjectURL(svgBlob);

  try {
    const img = await new Promise<HTMLImageElement>((resolve, reject) => {
      const image = new Image();
      image.onload = () => resolve(image);
      image.onerror = () => reject(new Error('Failed to rasterize SVG image for PNG export.'));
      image.src = objectUrl;
    });

    const canvas = document.createElement('canvas');
    canvas.width = outW;
    canvas.height = outH;
    const ctx = canvas.getContext('2d');
    if (!ctx) throw new Error('Canvas 2D context is unavailable.');
    ctx.drawImage(img, 0, 0, outW, outH);

    const pngBlob = await new Promise<Blob>((resolve, reject) => {
      canvas.toBlob(
        (b) => {
          if (b) resolve(b);
          else reject(new Error('Failed to encode PNG blob.'));
        },
        'image/png',
      );
    });
    return pngBlob;
  } finally {
    URL.revokeObjectURL(objectUrl);
  }
}
