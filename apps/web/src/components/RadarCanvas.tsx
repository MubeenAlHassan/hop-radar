import {
  forwardRef,
  useCallback,
  useEffect,
  useImperativeHandle,
  useMemo,
  useRef,
  useState,
} from 'react';
import { select } from 'd3-selection';
import { zoom, zoomIdentity, type D3ZoomEvent, type ZoomBehavior } from 'd3-zoom';
import {
  classifyNodeZone,
  computeNodeHopDeltas,
  type HopEdge,
  type Scan,
  type TopologyNode,
} from '@hop-radar/parser';
import {
  computeEdgePaths,
  computeVisibleLabels,
  getFitTransform,
  getZoomBucket,
  type EdgePath,
  type LayoutResult,
  type NodePosition,
  type NodeStyle,
  type ZoomBucket,
} from '../lib/layout.ts';
import type { ClusterPillMeta } from '../lib/clusters.ts';
import type { FilterEvaluation, HighlightSubgraph } from '../lib/filters.ts';
import { computeHighlightSubgraph } from '../lib/filters.ts';
import {
  computeRadialFanLabels,
  mergeBounds,
  type LabelMode,
} from '../lib/labelLayout.ts';
import {
  DARK_PALETTE,
  getTierColor,
  SYSTEM_FONT_FAMILY,
  type Palette,
} from '../lib/tokens.ts';
import { formatRtt, formatRttDelta, getRoleLabel } from '../lib/format.ts';
import { getDeviceIconMeta } from '../lib/deviceIcons.ts';
import {
  getEffectiveDeviceInfo,
  type DeviceOverrideMap,
} from '../lib/deviceOverrides.ts';
import type { ExportViewport } from '../lib/exportSvg.ts';
import { DeviceIcon, SvgDeviceIcon } from './DeviceIcon.tsx';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Separator } from '@/components/ui/separator';
import { cn } from '@/lib/utils';

export interface RadarCanvasHandle {
  zoomIn: () => void;
  zoomOut: () => void;
  resetView: () => void;
  fitToBounds: () => void;
  panToNode: (nodeId: string) => void;
  getViewport: () => ExportViewport;
}

export interface RadarCanvasProps {
  scan: Scan;
  /** Stable identity of the underlying Scan so cluster expand/collapse does not re-fit the camera. */
  scanKey?: Scan;
  layout: LayoutResult;
  filterEval: FilterEvaluation;
  selectedId: string | null;
  searchMatchIds: Set<string>;
  nodeStyle: NodeStyle;
  deviceOverrides: DeviceOverrideMap;
  clusterPillMeta?: Record<string, ClusterPillMeta>;
  clusterEdgeIds?: Set<string>;
  labelMode?: LabelMode;
  quietRadarLabels?: boolean;
  /** Non-interactive background preview mode (omits legend, tooltips, banner, and focus stops). */
  preview?: boolean;
  hoveredNodeId?: string | null;
  onHoverNodeChange?: (nodeId: string | null) => void;
  onSelectNode: (nodeId: string | null) => void;
  onToggleCluster?: (clusterId: string) => void;
  onSwitchToLogScale?: () => void;
}

type TooltipState =
  | { kind: 'node'; node: TopologyNode; x: number; y: number }
  | { kind: 'cluster'; meta: ClusterPillMeta; x: number; y: number };

function easeOutCubic(t: number): number {
  return 1 - Math.pow(1 - t, 3);
}

function diamondPoints(cx: number, cy: number, r: number): string {
  return `${cx.toFixed(2)},${(cy - r).toFixed(2)} ${(cx + r).toFixed(2)},${cy.toFixed(2)} ${cx.toFixed(2)},${(cy + r).toFixed(2)} ${(cx - r).toFixed(2)},${cy.toFixed(2)}`;
}

function getEdgeColor(
  edge: HopEdge,
  isHighlighted: boolean,
  isClusterEdge: boolean,
  palette: Palette,
): string {
  if (isHighlighted) return palette.edges.highlight;
  if (edge.kind === 'loop' || edge.hasLoop) return palette.edges.loop;
  if (isClusterEdge) return palette.cluster.edge;
  if (edge.kind === 'inferred') return palette.edges.inferred;
  if (edge.kind === 'gap') return palette.edges.gap;
  return palette.edges.trace;
}

function getEdgeMarkerId(
  edge: HopEdge,
  isHighlighted: boolean,
  isClusterEdge: boolean,
): string {
  if (isHighlighted) return 'canvas-arrow-highlight';
  if (edge.kind === 'loop' || edge.hasLoop) return 'canvas-arrow-loop';
  if (isClusterEdge) return 'canvas-arrow-cluster';
  if (edge.kind === 'inferred') return 'canvas-arrow-inferred';
  if (edge.kind === 'gap') return 'canvas-arrow-gap';
  return 'canvas-arrow-trace';
}

function interpolateLayout(
  from: LayoutResult,
  to: LayoutResult,
  t: number,
): LayoutResult {
  if (t >= 1) return to;
  const positions: Record<string, NodePosition> = {};
  for (const [id, toPos] of Object.entries(to.positions)) {
    const fromPos = from.positions[id];
    if (!fromPos) {
      positions[id] = toPos;
      continue;
    }
    positions[id] = {
      ...toPos,
      x: fromPos.x + (toPos.x - fromPos.x) * t,
      y: fromPos.y + (toPos.y - fromPos.y) * t,
      r: fromPos.r + (toPos.r - fromPos.r) * t,
      outerR: fromPos.outerR + (toPos.outerR - fromPos.outerR) * t,
      labelX: fromPos.labelX + (toPos.labelX - fromPos.labelX) * t,
      labelY: fromPos.labelY + (toPos.labelY - fromPos.labelY) * t,
    };
  }
  return {
    ...to,
    positions,
  };
}

export const RadarCanvas = forwardRef<RadarCanvasHandle, RadarCanvasProps>(
  function RadarCanvas(
    {
      scan,
      scanKey,
      layout,
      filterEval,
      selectedId,
      searchMatchIds,
      nodeStyle,
      deviceOverrides,
      clusterPillMeta,
      clusterEdgeIds,
      labelMode = 'inline',
      quietRadarLabels = false,
      preview = false,
      hoveredNodeId,
      onHoverNodeChange,
      onSelectNode,
      onToggleCluster,
      onSwitchToLogScale,
    },
    ref,
  ) {
    const containerRef = useRef<HTMLDivElement | null>(null);
    const svgRef = useRef<SVGSVGElement | null>(null);
    const viewportGRef = useRef<SVGGElement | null>(null);
    const zoomBehaviorRef = useRef<ZoomBehavior<SVGSVGElement, unknown> | null>(null);
    const transformRef = useRef<{ x: number; y: number; k: number }>({ x: 0, y: 0, k: 1 });
    const zoomBucketRef = useRef<ZoomBucket>('normal');
    const rafIdRef = useRef<number | null>(null);
    const prevLayoutRef = useRef<LayoutResult | null>(null);
    const lastScanRef = useRef<Scan | null>(null);
    const didFitScanRef = useRef<Scan | null>(null);
    const prevLabelModeRef = useRef<LabelMode>(labelMode);

    const [zoomBucket, setZoomBucket] = useState<ZoomBucket>('normal');
    const [zoomKForLabels, setZoomKForLabels] = useState<number>(1);
    const [internalHoveredId, setInternalHoveredId] = useState<string | null>(null);
    const [tooltip, setTooltip] = useState<TooltipState | null>(null);
    const [animatedLayout, setAnimatedLayout] = useState<LayoutResult>(layout);
    const [containerSize, setContainerSize] = useState<{ width: number; height: number }>({
      width: 800,
      height: 600,
    });

    useEffect(() => {
      const el = containerRef.current;
      if (!el) return;
      const update = () => {
        setContainerSize({
          width: el.clientWidth || 800,
          height: el.clientHeight || 600,
        });
      };
      update();
      if (typeof ResizeObserver === 'undefined') return;
      const observer = new ResizeObserver(update);
      observer.observe(el);
      return () => observer.disconnect();
    }, []);

    const hoveredId = hoveredNodeId !== undefined ? hoveredNodeId : internalHoveredId;
    const setHoveredId = useCallback(
      (next: string | null | ((prev: string | null) => string | null)) => {
        const resolved = typeof next === 'function' ? next(hoveredId) : next;
        if (onHoverNodeChange) onHoverNodeChange(resolved);
        else setInternalHoveredId(resolved);
      },
      [hoveredId, onHoverNodeChange],
    );

    const palette = DARK_PALETTE;

    const fitIdentity = scanKey ?? scan;

    // Interruptible ~350ms cubic ease-out lockstep rAF interpolator (prefers-reduced-motion aware)
    useEffect(() => {
      if (rafIdRef.current !== null) {
        cancelAnimationFrame(rafIdRef.current);
        rafIdRef.current = null;
      }

      const scanChanged = lastScanRef.current !== fitIdentity;
      lastScanRef.current = fitIdentity;

      const prefersReduced =
        typeof window !== 'undefined' &&
        window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

      const fromLayout = prevLayoutRef.current;
      prevLayoutRef.current = layout;

      if (scanChanged || !fromLayout || prefersReduced) {
        setAnimatedLayout(layout);
        return;
      }

      const durationMs = 350;
      const startTime = performance.now();

      const tick = (now: number) => {
        const rawT = Math.min(1, (now - startTime) / durationMs);
        const eased = easeOutCubic(rawT);
        setAnimatedLayout(interpolateLayout(fromLayout, layout, eased));
        if (rawT < 1) {
          rafIdRef.current = requestAnimationFrame(tick);
        } else {
          rafIdRef.current = null;
        }
      };

      rafIdRef.current = requestAnimationFrame(tick);
      return () => {
        if (rafIdRef.current !== null) {
          cancelAnimationFrame(rafIdRef.current);
          rafIdRef.current = null;
        }
      };
    }, [fitIdentity, layout]);

    const applyTransformDirectly = useCallback((x: number, y: number, k: number) => {
      transformRef.current = { x, y, k };
      if (viewportGRef.current) {
        viewportGRef.current.setAttribute(
          'transform',
          `translate(${x.toFixed(2)}, ${y.toFixed(2)}) scale(${k.toFixed(4)})`,
        );
      }
    }, []);

    // Setup d3-zoom once on the SVG, mutating ONLY the single viewport <g>
    useEffect(() => {
      const svgEl = svgRef.current;
      if (!svgEl) return;

      const behavior = zoom<SVGSVGElement, unknown>()
        .scaleExtent([0.15, 6])
        .on('zoom', (event: D3ZoomEvent<SVGSVGElement, unknown>) => {
          const { x, y, k } = event.transform;
          applyTransformDirectly(x, y, k);
          // Zero per-frame React re-renders: update label state ONLY on discrete zoom bucket crossings
          const nextBucket = getZoomBucket(k);
          if (nextBucket !== zoomBucketRef.current) {
            zoomBucketRef.current = nextBucket;
            setZoomBucket(nextBucket);
            setZoomKForLabels(k);
          }
        })
        .on('end', (event: D3ZoomEvent<SVGSVGElement, unknown>) => {
          const { k } = event.transform;
          const nextBucket = getZoomBucket(k);
          zoomBucketRef.current = nextBucket;
          setZoomBucket(nextBucket);
          setZoomKForLabels(k);
        });

      zoomBehaviorRef.current = behavior;
      const sel = select(svgEl);
      sel.call(behavior);

      return () => {
        sel.on('.zoom', null);
      };
    }, [applyTransformDirectly]);

    const fitRadialLayout = useMemo(
      () =>
        labelMode === 'radial'
          ? computeRadialFanLabels(scan, layout, filterEval.visibleNodeIds)
          : null,
      [scan, layout, filterEval.visibleNodeIds, labelMode],
    );

    const fitBounds = useMemo(
      () =>
        fitRadialLayout
          ? mergeBounds(layout.bounds, fitRadialLayout.bounds)
          : layout.bounds,
      [layout.bounds, fitRadialLayout],
    );

    const fitToBounds = useCallback(() => {
      const el = containerRef.current;
      const svgEl = svgRef.current;
      const behavior = zoomBehaviorRef.current;
      if (!el || !svgEl || !behavior) return;
      const rect = el.getBoundingClientRect();
      const target = getFitTransform(fitBounds, rect.width || 900, rect.height || 640, 36);
      const t = zoomIdentity.translate(target.x, target.y).scale(target.k);
      select(svgEl).call(behavior.transform, t);
      applyTransformDirectly(target.x, target.y, target.k);
      const bucket = getZoomBucket(target.k);
      zoomBucketRef.current = bucket;
      setZoomBucket(bucket);
      setZoomKForLabels(target.k);
    }, [fitBounds, applyTransformDirectly]);

    // Auto-fit when a new scan loads (not when expanding/collapsing clusters)
    useEffect(() => {
      if (didFitScanRef.current === fitIdentity) return;
      didFitScanRef.current = fitIdentity;
      fitToBounds();
    }, [fitIdentity, fitToBounds]);

    // Keep background preview centered when viewport resizes
    useEffect(() => {
      if (!preview) return;
      fitToBounds();
    }, [preview, containerSize.width, containerSize.height, fitToBounds]);

    // Frame radial fan labels once when user explicitly switches mode
    useEffect(() => {
      const prev = prevLabelModeRef.current;
      prevLabelModeRef.current = labelMode;
      if (prev !== 'radial' && labelMode === 'radial') {
        fitToBounds();
      }
    }, [labelMode, fitToBounds]);

    // Clear hover when underlying scan changes
    useEffect(() => {
      setInternalHoveredId(null);
      onHoverNodeChange?.(null);
      setTooltip(null);
    }, [fitIdentity, onHoverNodeChange]);

    useImperativeHandle(
      ref,
      () => ({
        zoomIn: () => {
          const svgEl = svgRef.current;
          const behavior = zoomBehaviorRef.current;
          if (!svgEl || !behavior) return;
          select(svgEl).call(behavior.scaleBy, 1.25);
        },
        zoomOut: () => {
          const svgEl = svgRef.current;
          const behavior = zoomBehaviorRef.current;
          if (!svgEl || !behavior) return;
          select(svgEl).call(behavior.scaleBy, 0.8);
        },
        resetView: () => {
          const el = containerRef.current;
          const svgEl = svgRef.current;
          const behavior = zoomBehaviorRef.current;
          if (!el || !svgEl || !behavior) return;
          const rect = el.getBoundingClientRect();
          const t = zoomIdentity.translate(rect.width / 2, rect.height / 2).scale(1);
          select(svgEl).call(behavior.transform, t);
          applyTransformDirectly(rect.width / 2, rect.height / 2, 1);
          zoomBucketRef.current = 'normal';
          setZoomBucket('normal');
          setZoomKForLabels(1);
        },
        fitToBounds,
        panToNode: (nodeId: string) => {
          const el = containerRef.current;
          const svgEl = svgRef.current;
          const behavior = zoomBehaviorRef.current;
          const pos = layout.positions[nodeId];
          if (!el || !svgEl || !behavior || !pos) return;
          const rect = el.getBoundingClientRect();
          const k = Math.max(transformRef.current.k, 1.2);
          const tx = rect.width / 2 - pos.x * k;
          const ty = rect.height / 2 - pos.y * k;
          const t = zoomIdentity.translate(tx, ty).scale(k);
          select(svgEl).call(behavior.transform, t);
          applyTransformDirectly(tx, ty, k);
          const bucket = getZoomBucket(k);
          zoomBucketRef.current = bucket;
          setZoomBucket(bucket);
          setZoomKForLabels(k);
        },
        getViewport: () => {
          const el = containerRef.current;
          const rect = el?.getBoundingClientRect();
          return {
            x: transformRef.current.x,
            y: transformRef.current.y,
            k: transformRef.current.k,
            width: rect?.width || 1200,
            height: rect?.height || 800,
          };
        },
      }),
      [fitToBounds, layout.positions, applyTransformDirectly],
    );

    const activeEdges = useMemo<HopEdge[]>(
      () => [...filterEval.visibleEdges, ...filterEval.syntheticGapEdges],
      [filterEval.visibleEdges, filterEval.syntheticGapEdges],
    );

    const edgeById = useMemo(
      () => new Map(activeEdges.map((e) => [e.id, e])),
      [activeEdges],
    );

    const edgePaths = useMemo<EdgePath[]>(
      () =>
        computeEdgePaths(scan, animatedLayout, {
          edges: filterEval.visibleEdges,
          syntheticGapEdges: filterEval.syntheticGapEdges,
        }),
      [scan, animatedLayout, filterEval.visibleEdges, filterEval.syntheticGapEdges],
    );

    const highlightSubgraph = useMemo<HighlightSubgraph>(() => {
      const focus = hoveredId ?? selectedId;
      return computeHighlightSubgraph(scan, focus, filterEval.syntheticGapEdges);
    }, [scan, hoveredId, selectedId, filterEval.syntheticGapEdges]);

    const hasFocusHighlight = hoveredId !== null || selectedId !== null;

    const deviceInfoById = useMemo(() => {
      const map = new Map<string, ReturnType<typeof getEffectiveDeviceInfo>>();
      for (const id of scan.nodeOrder) {
        const node = scan.nodes[id];
        if (!node) continue;
        map.set(id, getEffectiveDeviceInfo(node, deviceOverrides));
      }
      return map;
    }, [scan, deviceOverrides]);

    const radialLayout = useMemo(
      () =>
        labelMode === 'radial'
          ? computeRadialFanLabels(scan, animatedLayout, filterEval.visibleNodeIds)
          : null,
      [scan, animatedLayout, filterEval.visibleNodeIds, labelMode],
    );

    const visibleLabels = useMemo(() => {
      if (labelMode === 'inline' && quietRadarLabels) {
        const quiet = new Set<string>();
        for (const id of scan.nodeOrder) {
          if (!filterEval.visibleNodeIds.has(id)) continue;
          const node = scan.nodes[id];
          const pos = animatedLayout.positions[id];
          if (!node || !pos) continue;
          if (pos.pillWidth && pos.pillHeight) continue;
          const isInteractive =
            id === hoveredId || id === selectedId || searchMatchIds.has(id);
          if (node.isOrigin || node.roles.transitRouter || isInteractive) {
            quiet.add(id);
          }
        }
        return quiet;
      }
      return computeVisibleLabels(scan, animatedLayout, {
        zoomK: zoomKForLabels,
        visibleNodeIds: filterEval.visibleNodeIds,
        hoveredId,
        selectedId,
        searchMatchIds,
      });
    }, [
      scan,
      animatedLayout,
      labelMode,
      quietRadarLabels,
      zoomKForLabels,
      zoomBucket,
      filterEval.visibleNodeIds,
      hoveredId,
      selectedId,
      searchMatchIds,
    ]);

    const handleMouseMove = useCallback(
      (node: TopologyNode, e: React.MouseEvent<SVGGElement>) => {
        const rect = containerRef.current?.getBoundingClientRect();
        if (!rect) return;
        setTooltip({
          kind: 'node',
          node,
          x: e.clientX - rect.left,
          y: e.clientY - rect.top,
        });
      },
      [],
    );

    const handleClusterMove = useCallback(
      (meta: ClusterPillMeta, e: React.MouseEvent<SVGGElement>) => {
        const rect = containerRef.current?.getBoundingClientRect();
        if (!rect) return;
        setTooltip({
          kind: 'cluster',
          meta,
          x: e.clientX - rect.left,
          y: e.clientY - rect.top,
        });
      },
      [],
    );

    const handleNodeEnter = useCallback(
      (node: TopologyNode, e: React.MouseEvent<SVGGElement>) => {
        setHoveredId(node.id);
        handleMouseMove(node, e);
      },
      [handleMouseMove],
    );

    const handleClusterEnter = useCallback(
      (meta: ClusterPillMeta, e: React.MouseEvent<SVGGElement>) => {
        if (!meta.isExpanded) {
          setHoveredId(meta.pillNodeId);
        }
        handleClusterMove(meta, e);
      },
      [handleClusterMove],
    );

    const handleNodeFocus = useCallback(
      (node: TopologyNode, pos: NodePosition) => {
        setHoveredId(node.id);
        const { x, y, k } = transformRef.current;
        setTooltip({
          kind: 'node',
          node,
          x: x + pos.x * k,
          y: y + pos.y * k,
        });
      },
      [setHoveredId],
    );

    const handleClusterFocus = useCallback(
      (meta: ClusterPillMeta, pos: NodePosition) => {
        if (!meta.isExpanded) {
          setHoveredId(meta.pillNodeId);
        }
        const { x, y, k } = transformRef.current;
        setTooltip({
          kind: 'cluster',
          meta,
          x: x + pos.x * k,
          y: y + pos.y * k,
        });
      },
      [setHoveredId],
    );

    const handleNodeLeave = useCallback(() => {
      setHoveredId(null);
      setTooltip(null);
    }, []);

    const hasClusterPills =
      Boolean(clusterPillMeta && Object.keys(clusterPillMeta).length > 0) ||
      animatedLayout.expandedPills.length > 0;

    return (
      <div
        ref={containerRef}
        className="bg-radar-grid relative h-full w-full overflow-hidden select-none"
        style={{ backgroundColor: palette.background }}
      >
        {/* Linear inner-band clustering banner */}
        {!preview &&
          layout.mode === 'latency' &&
          layout.latencyScale === 'linear' &&
          layout.linearClusterCount >= 3 && (
            <div className="pointer-events-auto absolute top-3 left-1/2 z-20 flex -translate-x-1/2 items-center gap-3 rounded-full border border-warning-border bg-card/95 px-4 py-1.5 text-xs text-warning shadow-lg backdrop-blur-md">
              <span>
                <strong>{layout.linearClusterCount}</strong> hosts clustered &lt; 5 ms — switch to
                Log for separation
              </span>
              {onSwitchToLogScale && (
                <Button
                  variant="secondary"
                  size="xs"
                  onClick={onSwitchToLogScale}
                  className="rounded-full"
                >
                  Switch to Log
                </Button>
              )}
            </div>
          )}

        <svg
          ref={svgRef}
          className={cn(
            'h-full w-full outline-none outline-0 focus:outline-none focus-visible:outline-none focus-visible:ring-0',
            !preview && 'cursor-grab active:cursor-grabbing',
          )}
          style={{ outline: 'none' }}
          fontFamily={SYSTEM_FONT_FAMILY}
          tabIndex={preview ? -1 : 0}
          aria-hidden={preview || undefined}
          onClick={preview ? undefined : () => onSelectNode(null)}
          onKeyDown={
            preview
              ? undefined
              : (e) => {
                  if (e.target !== svgRef.current) return;
                  const step = e.shiftKey ? 120 : 48;
                  let dx = 0;
                  let dy = 0;
                  if (e.key === 'ArrowLeft') dx = step;
                  else if (e.key === 'ArrowRight') dx = -step;
                  else if (e.key === 'ArrowUp') dy = step;
                  else if (e.key === 'ArrowDown') dy = -step;
                  else return;
                  e.preventDefault();
                  const svgEl = svgRef.current;
                  const behavior = zoomBehaviorRef.current;
                  if (!svgEl || !behavior) return;
                  const { x, y, k } = transformRef.current;
                  const t = zoomIdentity.translate(x + dx, y + dy).scale(k);
                  select(svgEl).call(behavior.transform, t);
                  applyTransformDirectly(x + dx, y + dy, k);
                }
          }
          role={preview ? undefined : 'region'}
          aria-label={preview ? undefined : 'HopRadar network topology canvas'}
        >
          <defs>
            <marker
              id="canvas-arrow-trace"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 9 5 L 0 9 z" fill={palette.edges.trace} />
            </marker>
            <marker
              id="canvas-arrow-gap"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 9 5 L 0 9 z" fill={palette.edges.gap} />
            </marker>
            <marker
              id="canvas-arrow-inferred"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 9 5 L 0 9 z" fill={palette.edges.inferred} />
            </marker>
            <marker
              id="canvas-arrow-loop"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 9 5 L 0 9 z" fill={palette.edges.loop} />
            </marker>
            <marker
              id="canvas-arrow-cluster"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 9 5 L 0 9 z" fill={palette.cluster.edge} />
            </marker>
            <marker
              id="canvas-arrow-highlight"
              viewBox="0 0 10 10"
              refX="8"
              refY="5"
              markerWidth="6"
              markerHeight="6"
              orient="auto-start-reverse"
            >
              <path d="M 0 1 L 9 5 L 0 9 z" fill={palette.edges.highlight} />
            </marker>
          </defs>

          <g ref={viewportGRef}>
            {/* Concentric rings */}
            <g pointerEvents="none">
              {animatedLayout.rings.map((ring) => (
                <circle
                  key={ring.id}
                  cx={0}
                  cy={0}
                  r={ring.radius}
                  fill="none"
                  stroke={ring.dashed ? palette.ringOuter : palette.ring}
                  strokeWidth={ring.dashed ? 1.3 : 1}
                  strokeDasharray={ring.dashed ? '6 5' : undefined}
                />
              ))}
            </g>

            {/* Edges */}
            <g fill="none" pointerEvents="none">
              {edgePaths.map((ep) => {
                const edge = edgeById.get(ep.id);
                if (!edge) return null;
                const isClusterEdge = Boolean(clusterEdgeIds?.has(ep.id));
                const isHl = highlightSubgraph.edgeIds.has(ep.id);
                const isDim =
                  !isHl &&
                  (filterEval.dimmedEdgeIds.has(ep.id) || hasFocusHighlight);
                const stroke = getEdgeColor(edge, isHl, isClusterEdge, palette);
                const markerId = getEdgeMarkerId(edge, isHl, isClusterEdge);
                const isGap = edge.kind === 'gap' || ep.isSyntheticGap;
                const isInferred = edge.kind === 'inferred';
                return (
                  <path
                    key={ep.id}
                    d={ep.d}
                    stroke={stroke}
                    strokeWidth={isHl ? 2.1 : ep.isLoopBowed ? 1.8 : 1.25}
                    strokeLinecap="round"
                    strokeDasharray={
                      isClusterEdge
                        ? '4 3'
                        : isGap
                          ? '4 4'
                          : isInferred
                            ? '6 3'
                            : undefined
                    }
                    opacity={isHl ? 0.98 : isDim ? 0.14 : ep.isLoopBowed ? 0.9 : 0.7}
                    markerEnd={`url(#${markerId})`}
                  />
                );
              })}
            </g>

            {/* Ring labels with opaque background pills (Fix #1) */}
            <g pointerEvents="none">
              {animatedLayout.rings.map((ring) => {
                const lx = Math.cos(ring.labelAngleRad) * ring.radius;
                const ly = Math.sin(ring.labelAngleRad) * ring.radius;
                const text = ring.subtitle ? `${ring.label} · ${ring.subtitle}` : ring.label;
                const pillW = Math.max(46, text.length * 6.4 + 14);
                return (
                  <g key={`lbl-${ring.id}`}>
                    <rect
                      x={lx - pillW / 2}
                      y={ly - 9}
                      width={pillW}
                      height={18}
                      rx={9}
                      fill={palette.ringLabelPill}
                      stroke={palette.ringLabelPillBorder}
                      strokeWidth={0.9}
                    />
                    <text
                      x={lx}
                      y={ly + 3.5}
                      textAnchor="middle"
                      fontSize={10.5}
                      fontWeight={600}
                      fill={ring.dashed ? palette.ringLabelMuted : palette.ringLabel}
                    >
                      {text}
                    </text>
                  </g>
                );
              })}
            </g>

            {/* Nodes (collapsed cluster pills render in the dedicated pill layer below) */}
            <g>
              {scan.nodeOrder.map((id) => {
                if (!filterEval.visibleNodeIds.has(id)) return null;
                if (clusterPillMeta?.[id]) return null;
                const node = scan.nodes[id];
                const pos = animatedLayout.positions[id];
                if (!node || !pos) return null;

                const isSearchMatch = searchMatchIds.has(id);
                const isSelected = selectedId === id;
                const isHovered = hoveredId === id;
                const isHl = highlightSubgraph.nodeIds.has(id);
                // Dim mode lifts search matches out of dimming!
                const isDimmed =
                  !isSearchMatch &&
                  !isSelected &&
                  !isHovered &&
                  !isHl &&
                  (filterEval.dimmedNodeIds.has(id) || hasFocusHighlight);

                const isNonUp =
                  node.roles.targetHost && node.status !== null && node.status !== 'up';
                const isMerged = node.roles.targetHost && node.roles.transitRouter;
                const tierColor = getTierColor(node.rttMs, palette);
                const deviceInfo = deviceInfoById.get(id);
                const category = deviceInfo?.category ?? 'unknown';
                const iconColor = isNonUp ? palette.nonUp : tierColor;
                const showIconBadge = nodeStyle === 'icons' && !node.isOrigin && !node.roles.silentHop;
                const deviceLabel =
                  !node.isOrigin && !node.roles.silentHop
                    ? `, ${getDeviceIconMeta(category).shortLabel}`
                    : '';

                return (
                  <g
                    key={id}
                    className="hr-node cursor-pointer"
                    role={preview ? undefined : 'button'}
                    tabIndex={preview || isDimmed ? -1 : 0}
                    aria-pressed={isSelected}
                    aria-label={`${node.displayLabel || node.ip || id}, ${getRoleLabel(node)}${deviceLabel}${node.hopCount !== null ? `, hop ${node.hopCount}` : ''}${node.rttMs !== null ? `, RTT ${formatRtt(node.rttMs)}` : ''}`}
                    opacity={isDimmed ? 0.2 : 1}
                    onMouseEnter={(e) => handleNodeEnter(node, e)}
                    onMouseMove={(e) => handleMouseMove(node, e)}
                    onMouseLeave={handleNodeLeave}
                    onFocus={() => handleNodeFocus(node, pos)}
                    onBlur={handleNodeLeave}
                    onKeyDown={(e) => {
                      if (e.key === 'Enter' || e.key === ' ') {
                        e.preventDefault();
                        e.stopPropagation();
                        onSelectNode(id);
                      }
                    }}
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelectNode(id);
                    }}
                  >
                    {/* Invisible hit area for easier click/touch */}
                    <circle cx={pos.x} cy={pos.y} r={Math.max(pos.outerR + 6, 14)} fill="transparent" />

                    {/* Accessible keyboard focus ring (solid, distinct from dashed search ring) */}
                    <circle
                      className="hr-node-focus-ring pointer-events-none opacity-0 transition-opacity"
                      cx={pos.x}
                      cy={pos.y}
                      r={pos.outerR + 7.5}
                      fill="none"
                      stroke={palette.selection}
                      strokeWidth={2}
                    />

                    {/* Selection / Search ring */}
                    {isSelected && (
                      <circle
                        cx={pos.x}
                        cy={pos.y}
                        r={pos.outerR + 4.5}
                        fill="none"
                        stroke={palette.selection}
                        strokeWidth={2}
                      />
                    )}
                    {!isSelected && isSearchMatch && (
                      <circle
                        cx={pos.x}
                        cy={pos.y}
                        r={pos.outerR + 4.5}
                        fill="none"
                        stroke={palette.search}
                        strokeWidth={2}
                        strokeDasharray="3 2"
                      />
                    )}

                    {/* Role Shapes */}
                    {node.isOrigin ? (
                      <>
                        <circle
                          cx={pos.x}
                          cy={pos.y}
                          r={pos.r}
                          fill={palette.halo}
                          stroke={palette.origin}
                          strokeWidth={2.4}
                        />
                        <line
                          x1={pos.x - pos.outerR}
                          y1={pos.y}
                          x2={pos.x + pos.outerR}
                          y2={pos.y}
                          stroke={palette.origin}
                          strokeWidth={1.5}
                        />
                        <line
                          x1={pos.x}
                          y1={pos.y - pos.outerR}
                          x2={pos.x}
                          y2={pos.y + pos.outerR}
                          stroke={palette.origin}
                          strokeWidth={1.5}
                        />
                        <circle cx={pos.x} cy={pos.y} r={3.5} fill={palette.origin} />
                      </>
                    ) : node.roles.silentHop ? (
                      <>
                        <circle
                          cx={pos.x}
                          cy={pos.y}
                          r={pos.r}
                          fill={palette.halo}
                          stroke={palette.silent}
                          strokeWidth={1.4}
                          strokeDasharray="2.5 2"
                        />
                        <text
                          x={pos.x}
                          y={pos.y + 3.5}
                          textAnchor="middle"
                          fontSize={9.5}
                          fontWeight={600}
                          fill={palette.silent}
                        >
                          ?
                        </text>
                      </>
                    ) : showIconBadge ? (
                      isMerged ? (
                        <>
                          <circle
                            cx={pos.x}
                            cy={pos.y}
                            r={pos.outerR - 0.5}
                            fill={palette.halo}
                            stroke={palette.mergedHalo}
                            strokeWidth={1.5}
                          />
                          <circle
                            cx={pos.x}
                            cy={pos.y}
                            r={pos.r}
                            fill={palette.halo}
                            stroke={iconColor}
                            strokeWidth={1.75}
                            strokeDasharray={isNonUp ? '3 2' : undefined}
                          />
                          <SvgDeviceIcon
                            category={category}
                            cx={pos.x}
                            cy={pos.y}
                            size={pos.r * 1.15}
                            color={iconColor}
                            strokeWidth={2}
                          />
                        </>
                      ) : node.roles.transitRouter ? (
                        <>
                          <polygon
                            points={diamondPoints(pos.x, pos.y, pos.r + 1.5)}
                            fill={palette.halo}
                            stroke={iconColor}
                            strokeWidth={1.75}
                          />
                          <SvgDeviceIcon
                            category={category}
                            cx={pos.x}
                            cy={pos.y}
                            size={pos.r * 1.02}
                            color={iconColor}
                            strokeWidth={2}
                          />
                        </>
                      ) : (
                        <>
                          <circle
                            cx={pos.x}
                            cy={pos.y}
                            r={pos.r}
                            fill={palette.halo}
                            stroke={iconColor}
                            strokeWidth={1.75}
                            strokeDasharray={isNonUp ? '3 2' : undefined}
                          />
                          <SvgDeviceIcon
                            category={category}
                            cx={pos.x}
                            cy={pos.y}
                            size={pos.r * 1.18}
                            color={iconColor}
                            strokeWidth={2}
                          />
                        </>
                      )
                    ) : isMerged ? (
                      <>
                        <circle
                          cx={pos.x}
                          cy={pos.y}
                          r={pos.outerR - 0.5}
                          fill={palette.halo}
                          stroke={palette.mergedHalo}
                          strokeWidth={1.5}
                        />
                        {isNonUp ? (
                          <circle
                            cx={pos.x}
                            cy={pos.y}
                            r={pos.r}
                            fill={palette.halo}
                            stroke={palette.nonUp}
                            strokeWidth={2}
                          />
                        ) : (
                          <circle
                            cx={pos.x}
                            cy={pos.y}
                            r={pos.r}
                            fill={tierColor}
                            stroke={palette.halo}
                            strokeWidth={1.4}
                          />
                        )}
                      </>
                    ) : node.roles.transitRouter ? (
                      <polygon
                        points={diamondPoints(pos.x, pos.y, pos.r + 1.5)}
                        fill={tierColor}
                        stroke={palette.halo}
                        strokeWidth={1.4}
                      />
                    ) : isNonUp ? (
                      <circle
                        cx={pos.x}
                        cy={pos.y}
                        r={pos.r}
                        fill={palette.halo}
                        stroke={palette.nonUp}
                        strokeWidth={2}
                      />
                    ) : (
                      <circle
                        cx={pos.x}
                        cy={pos.y}
                        r={pos.r}
                        fill={tierColor}
                        stroke={palette.halo}
                        strokeWidth={1.4}
                      />
                    )}
                  </g>
                );
              })}
            </g>

            {/* Priority-culled Node Labels (skipped for nodes placed in Radial Fan) */}
            <g pointerEvents="none">
              {scan.nodeOrder.map((id) => {
                if (!visibleLabels.has(id)) return null;
                if (radialLayout?.nodeIds.has(id)) return null;
                const node = scan.nodes[id];
                const pos = animatedLayout.positions[id];
                if (!node || !pos) return null;

                const isSearchMatch = searchMatchIds.has(id);
                const isSelected = selectedId === id;
                const isHovered = hoveredId === id;
                const isHl = highlightSubgraph.nodeIds.has(id);
                const isDimmed =
                  !isSearchMatch &&
                  !isSelected &&
                  !isHovered &&
                  !isHl &&
                  (filterEval.dimmedNodeIds.has(id) || hasFocusHighlight);

                const baseLabel = node.displayLabel || node.ip || id;
                const labelText =
                  quietRadarLabels &&
                  (isHovered || isSelected) &&
                  node.ip &&
                  node.ip !== baseLabel
                    ? `${baseLabel} (${node.ip})`
                    : baseLabel;
                const fill = node.isOrigin
                  ? palette.origin
                  : isSearchMatch
                    ? palette.search
                    : isDimmed
                      ? palette.textMuted
                      : palette.text;

                return (
                  <text
                    key={`nl-${id}`}
                    x={pos.labelX}
                    y={pos.labelY}
                    textAnchor={pos.labelAnchor}
                    fontSize={10.5}
                    fontWeight={node.isOrigin || node.roles.transitRouter || isSelected ? 600 : 400}
                    fill={fill}
                    opacity={isDimmed ? 0.25 : 1}
                    stroke={palette.halo}
                    strokeWidth={3}
                    paintOrder="stroke"
                  >
                    {labelText}
                  </text>
                );
              })}
            </g>

            {/* Interactive Radial Fan Labels */}
            {radialLayout && radialLayout.items.length > 0 && (
              <g>
                {radialLayout.items.map((item) => {
                  const node = scan.nodes[item.nodeId];
                  if (!node) return null;
                  const isSearchMatch = searchMatchIds.has(item.nodeId);
                  const isSelected = selectedId === item.nodeId;
                  const isHovered = hoveredId === item.nodeId;
                  const isHl = highlightSubgraph.nodeIds.has(item.nodeId);
                  const isActive = isHovered || isSelected;
                  const isDimmed =
                    !isActive &&
                    !isSearchMatch &&
                    !isHl &&
                    (filterEval.dimmedNodeIds.has(item.nodeId) || hasFocusHighlight);
                  const fill = isActive
                    ? palette.edges.highlight
                    : isSearchMatch
                      ? palette.search
                      : isDimmed
                        ? palette.textMuted
                        : '#e4e4e7';
                  return (
                    <text
                      key={`rad-${item.nodeId}`}
                      className="cursor-pointer focus-visible:outline-none"
                      role={preview ? undefined : 'button'}
                      tabIndex={preview || isDimmed ? -1 : 0}
                      aria-label={item.activeText}
                      x={item.lx}
                      y={item.ly + 3.4}
                      textAnchor={item.textAnchor}
                      transform={`rotate(${item.rotationDeg.toFixed(1)} ${item.lx.toFixed(2)} ${item.ly.toFixed(2)})`}
                      fontSize={10.5}
                      fontWeight={isActive || isSearchMatch ? 600 : 400}
                      fill={fill}
                      stroke={palette.halo}
                      strokeWidth={2.5}
                      paintOrder="stroke"
                      opacity={isDimmed ? 0.2 : 1}
                      onMouseEnter={() => {
                        setTooltip(null);
                        setHoveredId(item.nodeId);
                      }}
                      onMouseLeave={handleNodeLeave}
                      onFocus={() => setHoveredId(item.nodeId)}
                      onBlur={() => setHoveredId((prev) => (prev === item.nodeId ? null : prev))}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          e.stopPropagation();
                          onSelectNode(item.nodeId);
                        }
                      }}
                      onClick={(e) => {
                        e.stopPropagation();
                        onSelectNode(item.nodeId);
                      }}
                    >
                      {isActive ? item.activeText : item.nameText}
                    </text>
                  );
                })}
              </g>
            )}

            {/* Collapsible Cluster Pills (collapsed + expanded) */}
            {hasClusterPills && (
              <g>
                {clusterPillMeta &&
                  scan.nodeOrder.map((id) => {
                    const meta = clusterPillMeta[id];
                    if (!meta || !filterEval.visibleNodeIds.has(id)) return null;
                    const pos = animatedLayout.positions[id];
                    if (!pos) return null;
                    const w = pos.pillWidth ?? meta.collapsedWidth;
                    const h = pos.pillHeight ?? meta.height;
                    const rx = h / 2;
                    const isSearchMatch = searchMatchIds.has(id);
                    const isHovered = hoveredId === id;
                    const isHl = highlightSubgraph.nodeIds.has(id);
                    const isDimmed =
                      !isSearchMatch &&
                      !isHovered &&
                      !isHl &&
                      (filterEval.dimmedNodeIds.has(id) || hasFocusHighlight);
                    const strokeColor = meta.hasLoop
                      ? palette.edges.loop
                      : palette.cluster.collapsedStroke;

                    return (
                      <g
                        key={id}
                        className="hr-node cursor-pointer"
                        role={preview ? undefined : 'button'}
                        tabIndex={preview ? -1 : 0}
                        aria-expanded={false}
                        aria-label={`Expand cluster ${meta.label} containing ${meta.memberCount} hosts on ${meta.ringLabel}${meta.hasLoop ? ', contains routing loop' : ''}`}
                        opacity={isDimmed ? 0.25 : 1}
                        onMouseEnter={(e) => handleClusterEnter(meta, e)}
                        onMouseMove={(e) => handleClusterMove(meta, e)}
                        onMouseLeave={handleNodeLeave}
                        onFocus={() => handleClusterFocus(meta, pos)}
                        onBlur={handleNodeLeave}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            e.stopPropagation();
                            setTooltip(null);
                            setHoveredId(null);
                            onToggleCluster?.(meta.clusterId);
                          }
                        }}
                        onClick={(e) => {
                          e.stopPropagation();
                          setTooltip(null);
                          setHoveredId(null);
                          onToggleCluster?.(meta.clusterId);
                        }}
                      >
                        <rect
                          className="hr-node-focus-ring pointer-events-none opacity-0 transition-opacity"
                          x={pos.x - w / 2 - 5}
                          y={pos.y - h / 2 - 5}
                          width={w + 10}
                          height={h + 10}
                          rx={rx + 5}
                          fill="none"
                          stroke={palette.selection}
                          strokeWidth={2}
                        />
                        {isSearchMatch && (
                          <rect
                            x={pos.x - w / 2 - 4}
                            y={pos.y - h / 2 - 4}
                            width={w + 8}
                            height={h + 8}
                            rx={rx + 4}
                            fill="none"
                            stroke={palette.search}
                            strokeWidth={2}
                            strokeDasharray="3 2"
                          />
                        )}
                        <rect
                          x={pos.x - w / 2}
                          y={pos.y - h / 2}
                          width={w}
                          height={h}
                          rx={rx}
                          fill={palette.cluster.collapsedFill}
                          stroke={strokeColor}
                          strokeWidth={isHovered ? 1.85 : 1.35}
                        />
                        <text
                          x={pos.x}
                          y={pos.y + 3.5}
                          textAnchor="middle"
                          fontSize={10.5}
                          fontWeight={600}
                          fill={palette.cluster.collapsedText}
                        >
                          {meta.collapsedText}
                        </text>
                      </g>
                    );
                  })}

                {animatedLayout.expandedPills.map((ep) => {
                  const meta = clusterPillMeta
                    ? Object.values(clusterPillMeta).find((m) => m.clusterId === ep.clusterId)
                    : undefined;
                  const rx = ep.height / 2;
                  return (
                    <g
                      key={`exp-${ep.clusterId}`}
                      className="hr-node cursor-pointer"
                      role={preview ? undefined : 'button'}
                      tabIndex={preview ? -1 : 0}
                      aria-expanded={true}
                      aria-label={`Collapse cluster ${ep.label}`}
                      onMouseEnter={(e) => {
                        if (meta) handleClusterEnter(meta, e);
                      }}
                      onMouseMove={(e) => {
                        if (meta) handleClusterMove(meta, e);
                      }}
                      onMouseLeave={handleNodeLeave}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          e.stopPropagation();
                          setTooltip(null);
                          onToggleCluster?.(ep.clusterId);
                        }
                      }}
                      onClick={(e) => {
                        e.stopPropagation();
                        setTooltip(null);
                        onToggleCluster?.(ep.clusterId);
                      }}
                    >
                      <rect
                        className="hr-node-focus-ring pointer-events-none opacity-0 transition-opacity"
                        x={ep.x - ep.width / 2 - 4}
                        y={ep.y - ep.height / 2 - 4}
                        width={ep.width + 8}
                        height={ep.height + 8}
                        rx={rx + 4}
                        fill="none"
                        stroke={palette.selection}
                        strokeWidth={2}
                      />
                      <rect
                        x={ep.x - ep.width / 2}
                        y={ep.y - ep.height / 2}
                        width={ep.width}
                        height={ep.height}
                        rx={rx}
                        fill={palette.cluster.expandedFill}
                        stroke={palette.cluster.expandedStroke}
                        strokeWidth={1.2}
                      />
                      <text
                        x={ep.x}
                        y={ep.y + 3.5}
                        textAnchor="middle"
                        fontSize={10}
                        fontWeight={600}
                        fill={palette.cluster.expandedText}
                      >
                        {ep.text}
                      </text>
                    </g>
                  );
                })}
              </g>
            )}
          </g>
        </svg>

        {/* Compact Legend overlay (clears floating zoom bar on narrow screens) */}
        {!preview && (
        <div className="pointer-events-none absolute right-3 bottom-14 left-3 z-10 flex flex-wrap items-center gap-x-3 gap-y-1.5 rounded-lg border border-border bg-card/90 px-3 py-2 text-[11px] text-muted-foreground shadow-lg backdrop-blur-md sm:right-auto sm:bottom-3 sm:max-w-[calc(100%-12rem)]">
          <span className="flex items-center gap-1.5">
            <span className="size-2.5 rounded-full" style={{ backgroundColor: palette.tiers.fast }} />
            &lt;5 ms
          </span>
          <span className="flex items-center gap-1.5">
            <span className="size-2.5 rounded-full" style={{ backgroundColor: palette.tiers.moderate }} />
            5–50 ms
          </span>
          <span className="flex items-center gap-1.5">
            <span className="size-2.5 rounded-full" style={{ backgroundColor: palette.tiers.slow }} />
            &gt;50 ms
          </span>
          <span className="flex items-center gap-1.5">
            <span className="size-2.5 rounded-full" style={{ backgroundColor: palette.tiers.none }} />
            No RTT
          </span>
          <Separator orientation="vertical" className="mx-0.5 h-3.5" />
          <span className="flex items-center gap-1.5">
            <span
              className="inline-block size-2.5 rotate-45 border border-muted-foreground"
              style={{ backgroundColor: nodeStyle === 'icons' ? palette.halo : '#a1a1aa' }}
            />
            Router
          </span>
          <span className="flex items-center gap-1.5">
            <span className="inline-flex size-3 items-center justify-center rounded-full border border-muted-foreground">
              <span className="size-1.5 rounded-full bg-foreground/80" />
            </span>
            Merged
          </span>
          <span className="flex items-center gap-1.5">
            <span className="inline-block size-2.5 rounded-full border border-dashed border-muted-foreground" />
            Silent
          </span>
          <span className="flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-3" style={{ backgroundColor: palette.edges.trace }} />
            Trace
          </span>
          <span className="flex items-center gap-1.5">
            <span
              className="inline-block h-0 w-3 border-t-[1.5px] border-dashed"
              style={{ borderColor: palette.edges.gap }}
            />
            Gap
          </span>
          <span className="flex items-center gap-1.5">
            <span
              className="inline-block h-0 w-3 border-t-[1.5px] border-dashed"
              style={{ borderColor: palette.edges.inferred }}
            />
            Inferred
          </span>
          <span className="flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-3" style={{ backgroundColor: palette.edges.loop }} />
            Loop
          </span>
          {hasClusterPills && (
            <span className="flex items-center gap-1.5">
              <span
                className="inline-block h-2.5 w-4 rounded-full border"
                style={{
                  backgroundColor: palette.cluster.collapsedFill,
                  borderColor: palette.cluster.collapsedStroke,
                }}
              />
              Cluster
            </span>
          )}
        </div>
        )}

        {/* Hover Tooltip (clamped horizontally & vertically) */}
        {!preview && tooltip && tooltip.kind === 'cluster' && (() => {
          const meta = tooltip.meta;
          const cw = containerSize.width;
          const ch = containerSize.height;
          const estimatedW = 256;
          const estimatedH = 216;
          const left =
            tooltip.x + 14 + estimatedW > cw - 12
              ? Math.max(12, tooltip.x - estimatedW - 14)
              : Math.max(12, tooltip.x + 14);
          const top =
            tooltip.y + estimatedH > ch - 12
              ? Math.max(12, ch - estimatedH - 12)
              : Math.max(12, tooltip.y - 12);
          const statusParts: string[] = [];
          if (meta.statusCounts.up > 0) statusParts.push(`${meta.statusCounts.up} up`);
          if (meta.statusCounts.down > 0) statusParts.push(`${meta.statusCounts.down} down`);
          if (meta.statusCounts.unknown > 0) statusParts.push(`${meta.statusCounts.unknown} unknown`);
          if (meta.statusCounts.skipped > 0) statusParts.push(`${meta.statusCounts.skipped} skipped`);
          return (
            <div
              className="pointer-events-none absolute z-30 flex w-64 flex-col gap-2 rounded-lg border border-cluster-border bg-popover/95 p-3 text-xs text-popover-foreground shadow-2xl backdrop-blur-md"
              style={{ left, top }}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="min-w-0">
                  <div className="truncate font-semibold text-cluster">{meta.label}</div>
                  <div className="text-[11px] text-muted-foreground">
                    {meta.memberCount} leaf hosts · {meta.ringLabel}
                  </div>
                </div>
                <Badge variant="cluster" className="shrink-0">
                  {meta.isExpanded ? 'Open' : `+${meta.memberCount}`}
                </Badge>
              </div>

              <Separator />

              <div className="grid grid-cols-2 gap-x-2 gap-y-1 text-[11px]">
                {statusParts.length > 0 && (
                  <>
                    <span className="text-muted-foreground">Status</span>
                    <span className="truncate text-right text-foreground">
                      {statusParts.join(' · ')}
                    </span>
                  </>
                )}
                <span className="text-muted-foreground">Median RTT</span>
                <span className="mono text-right text-foreground">
                  {formatRtt(meta.medianRttMs)}
                </span>
                {meta.minRttMs !== null && meta.maxRttMs !== null && (
                  <>
                    <span className="text-muted-foreground">RTT range</span>
                    <span className="mono text-right text-foreground">
                      {formatRtt(meta.minRttMs)} – {formatRtt(meta.maxRttMs)}
                    </span>
                  </>
                )}
                {meta.hiddenSilentCount > 0 && (
                  <>
                    <span className="text-muted-foreground">Silent hops</span>
                    <span className="mono text-right text-foreground">
                      {meta.hiddenSilentCount} folded
                    </span>
                  </>
                )}
                {meta.hasLoop && (
                  <>
                    <span className="text-muted-foreground">Anomalies</span>
                    <span className="text-right font-medium text-warning">Routing loop</span>
                  </>
                )}
              </div>

              {meta.topDeviceLabels.length > 0 && (
                <>
                  <Separator />
                  <div className="flex flex-wrap gap-1">
                    {meta.topDeviceLabels.map((d) => (
                      <Badge key={d.label} variant="muted" className="rounded-sm px-1.5 text-[10px]">
                        {d.count} {d.label}
                      </Badge>
                    ))}
                  </div>
                </>
              )}

              {meta.sampleLabels.length > 0 && (
                <>
                  <Separator />
                  <div className="mono truncate text-[10px] text-muted-foreground">
                    {meta.sampleLabels.join(', ')}
                    {meta.memberCount > meta.sampleLabels.length ? '…' : ''}
                  </div>
                </>
              )}

              <div className="text-[10px] font-medium text-cluster">
                Click to {meta.isExpanded ? 'collapse' : 'expand'}
              </div>
            </div>
          );
        })()}
        {!preview && tooltip && tooltip.kind === 'node' && (() => {
          const info = deviceInfoById.get(tooltip.node.id);
          const category = info?.category ?? 'unknown';
          const meta = getDeviceIconMeta(category);
          const isNormalNode = !tooltip.node.isOrigin && !tooltip.node.roles.silentHop;
          const zoneInfo = isNormalNode ? classifyNodeZone(tooltip.node) : null;
          const hopDelta = isNormalNode ? computeNodeHopDeltas(scan, tooltip.node.id) : null;
          const cw = containerSize.width;
          const ch = containerSize.height;
          const estimatedW = 240;
          const estimatedH = 196;
          const left =
            tooltip.x + 14 + estimatedW > cw - 12
              ? Math.max(12, tooltip.x - estimatedW - 14)
              : Math.max(12, tooltip.x + 14);
          const top =
            tooltip.y + estimatedH > ch - 12
              ? Math.max(12, ch - estimatedH - 12)
              : Math.max(12, tooltip.y - 12);
          return (
            <div
              className="pointer-events-none absolute z-30 flex w-60 flex-col gap-2 rounded-lg border border-border bg-popover/95 p-3 text-xs text-popover-foreground shadow-2xl backdrop-blur-md"
              style={{ left, top }}
            >
              <div className="flex items-center gap-2">
                {!tooltip.node.isOrigin && !tooltip.node.roles.silentHop && (
                  <span
                    className="flex size-6 shrink-0 items-center justify-center rounded-md border border-border bg-background"
                    style={{ color: getTierColor(tooltip.node.rttMs, palette) }}
                  >
                    <DeviceIcon category={category} size={13} />
                  </span>
                )}
                <div className="min-w-0 flex-1">
                  <div className="truncate font-semibold text-foreground">
                    {tooltip.node.displayLabel || tooltip.node.ip || tooltip.node.id}
                  </div>
                  {tooltip.node.ip && (
                    <div translate="no" className="mono truncate text-[11px] text-muted-foreground">
                      {tooltip.node.ip}
                    </div>
                  )}
                </div>
              </div>
              <Separator />
              <div className="grid grid-cols-2 gap-x-2 gap-y-1 text-[11px]">
                {!tooltip.node.isOrigin && !tooltip.node.roles.silentHop && (
                  <>
                    <span className="text-muted-foreground">Device</span>
                    <span className="truncate text-right text-foreground">
                      {meta.shortLabel}
                      {info?.isOverridden ? ' (manual)' : ''}
                    </span>
                  </>
                )}
                <span className="text-muted-foreground">Role</span>
                <span className="truncate text-right text-foreground">
                  {getRoleLabel(tooltip.node)}
                </span>
                {zoneInfo && zoneInfo.zone !== 'unknown' && (
                  <>
                    <span className="text-muted-foreground">Zone</span>
                    <span className="truncate text-right text-foreground">
                      {zoneInfo.label}
                    </span>
                  </>
                )}
                {tooltip.node.roles.targetHost && tooltip.node.status && (
                  <>
                    <span className="text-muted-foreground">Status</span>
                    <span className="text-right capitalize text-foreground">
                      {tooltip.node.status}
                    </span>
                  </>
                )}
                <span className="text-muted-foreground">Hop</span>
                <span className="mono text-right text-foreground">
                  {tooltip.node.hopCount !== null ? tooltip.node.hopCount : 'Unplaced'}
                </span>
                <span className="text-muted-foreground">RTT</span>
                <span className="mono text-right text-foreground">
                  {formatRtt(tooltip.node.rttMs)}
                </span>
                {hopDelta && hopDelta.medianDeltaMs !== null && (
                  <>
                    <span className="text-muted-foreground">Hop Δ RTT</span>
                    <span
                      className={cn(
                        'mono text-right',
                        hopDelta.medianDeltaMs >= 20
                          ? 'text-warning'
                          : hopDelta.medianDeltaMs < 0
                            ? 'text-info/90'
                            : 'text-foreground',
                      )}
                    >
                      {formatRttDelta(hopDelta.medianDeltaMs)}
                    </span>
                  </>
                )}
              </div>
            </div>
          );
        })()}
      </div>
    );
  },
);
