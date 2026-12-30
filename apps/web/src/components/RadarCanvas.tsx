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
import type { HopEdge, Scan, TopologyNode } from '@hop-radar/parser';
import {
  computeEdgePaths,
  computeVisibleLabels,
  getFitTransform,
  getZoomBucket,
  type EdgePath,
  type LayoutResult,
  type NodePosition,
  type ZoomBucket,
} from '../lib/layout.ts';
import type { FilterEvaluation, HighlightSubgraph } from '../lib/filters.ts';
import { computeHighlightSubgraph } from '../lib/filters.ts';
import {
  DARK_PALETTE,
  getTierColor,
  SYSTEM_FONT_FAMILY,
  type Palette,
} from '../lib/tokens.ts';
import { formatRtt, getRoleLabel } from '../lib/format.ts';
import type { ExportViewport } from '../lib/exportSvg.ts';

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
  layout: LayoutResult;
  filterEval: FilterEvaluation;
  selectedId: string | null;
  searchMatchIds: Set<string>;
  onSelectNode: (nodeId: string | null) => void;
  onSwitchToLogScale?: () => void;
}

interface TooltipState {
  node: TopologyNode;
  x: number;
  y: number;
}

function easeOutCubic(t: number): number {
  return 1 - Math.pow(1 - t, 3);
}

function diamondPoints(cx: number, cy: number, r: number): string {
  return `${cx.toFixed(2)},${(cy - r).toFixed(2)} ${(cx + r).toFixed(2)},${cy.toFixed(2)} ${cx.toFixed(2)},${(cy + r).toFixed(2)} ${(cx - r).toFixed(2)},${cy.toFixed(2)}`;
}

function getEdgeColor(edge: HopEdge, isHighlighted: boolean, palette: Palette): string {
  if (isHighlighted) return palette.edges.highlight;
  if (edge.kind === 'loop' || edge.hasLoop) return palette.edges.loop;
  if (edge.kind === 'inferred') return palette.edges.inferred;
  if (edge.kind === 'gap') return palette.edges.gap;
  return palette.edges.trace;
}

function getEdgeMarkerId(edge: HopEdge, isHighlighted: boolean): string {
  if (isHighlighted) return 'canvas-arrow-highlight';
  if (edge.kind === 'loop' || edge.hasLoop) return 'canvas-arrow-loop';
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
    { scan, layout, filterEval, selectedId, searchMatchIds, onSelectNode, onSwitchToLogScale },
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

    const [zoomBucket, setZoomBucket] = useState<ZoomBucket>('normal');
    const [zoomKForLabels, setZoomKForLabels] = useState<number>(1);
    const [hoveredId, setHoveredId] = useState<string | null>(null);
    const [tooltip, setTooltip] = useState<TooltipState | null>(null);
    const [animatedLayout, setAnimatedLayout] = useState<LayoutResult>(layout);

    const palette = DARK_PALETTE;

    // Interruptible ~350ms cubic ease-out lockstep rAF interpolator (prefers-reduced-motion aware)
    useEffect(() => {
      if (rafIdRef.current !== null) {
        cancelAnimationFrame(rafIdRef.current);
        rafIdRef.current = null;
      }

      const scanChanged = lastScanRef.current !== scan;
      lastScanRef.current = scan;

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
    }, [scan, layout]);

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

    const fitToBounds = useCallback(() => {
      const el = containerRef.current;
      const svgEl = svgRef.current;
      const behavior = zoomBehaviorRef.current;
      if (!el || !svgEl || !behavior) return;
      const rect = el.getBoundingClientRect();
      const target = getFitTransform(layout.bounds, rect.width || 900, rect.height || 640, 36);
      const t = zoomIdentity.translate(target.x, target.y).scale(target.k);
      select(svgEl).call(behavior.transform, t);
      applyTransformDirectly(target.x, target.y, target.k);
      const bucket = getZoomBucket(target.k);
      zoomBucketRef.current = bucket;
      setZoomBucket(bucket);
      setZoomKForLabels(target.k);
    }, [layout.bounds, applyTransformDirectly]);

    // Auto-fit when a new scan loads
    useEffect(() => {
      if (didFitScanRef.current === scan) return;
      didFitScanRef.current = scan;
      fitToBounds();
    }, [scan, fitToBounds]);

    // Clear hover when scan changes
    useEffect(() => {
      setHoveredId(null);
      setTooltip(null);
    }, [scan]);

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

    const visibleLabels = useMemo(
      () =>
        computeVisibleLabels(scan, animatedLayout, {
          zoomK: zoomKForLabels,
          visibleNodeIds: filterEval.visibleNodeIds,
          hoveredId,
          selectedId,
          searchMatchIds,
        }),
      [
        scan,
        animatedLayout,
        zoomKForLabels,
        zoomBucket,
        filterEval.visibleNodeIds,
        hoveredId,
        selectedId,
        searchMatchIds,
      ],
    );

    const handleMouseMove = useCallback(
      (node: TopologyNode, e: React.MouseEvent<SVGGElement>) => {
        const rect = containerRef.current?.getBoundingClientRect();
        if (!rect) return;
        setTooltip({
          node,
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

    const handleNodeLeave = useCallback(() => {
      setHoveredId(null);
      setTooltip(null);
    }, []);

    return (
      <div
        ref={containerRef}
        className="bg-radar-grid relative h-full w-full overflow-hidden select-none"
        style={{ backgroundColor: palette.background }}
      >
        {/* Linear inner-band clustering banner */}
        {layout.mode === 'latency' &&
          layout.latencyScale === 'linear' &&
          layout.linearClusterCount >= 3 && (
            <div className="pointer-events-auto absolute top-3 left-1/2 z-20 flex -translate-x-1/2 items-center gap-3 rounded-full border border-amber-500/35 bg-card/95 px-4 py-1.5 text-xs text-amber-200 shadow-lg backdrop-blur-md">
              <span>
                <strong>{layout.linearClusterCount}</strong> hosts clustered &lt; 5 ms — switch to
                Log for separation
              </span>
              {onSwitchToLogScale && (
                <button
                  type="button"
                  onClick={onSwitchToLogScale}
                  className="rounded-full bg-amber-500/20 px-2.5 py-0.5 font-medium text-amber-100 hover:bg-amber-500/35 cursor-pointer"
                >
                  Switch to Log
                </button>
              )}
            </div>
          )}

        <svg
          ref={svgRef}
          className="h-full w-full cursor-grab active:cursor-grabbing"
          fontFamily={SYSTEM_FONT_FAMILY}
          onClick={() => onSelectNode(null)}
          role="img"
          aria-label="HopRadar network topology canvas"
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
                const isHl = highlightSubgraph.edgeIds.has(ep.id);
                const isDim =
                  !isHl &&
                  (filterEval.dimmedEdgeIds.has(ep.id) || hasFocusHighlight);
                const stroke = getEdgeColor(edge, isHl, palette);
                const markerId = getEdgeMarkerId(edge, isHl);
                const isGap = edge.kind === 'gap' || ep.isSyntheticGap;
                const isInferred = edge.kind === 'inferred';
                return (
                  <path
                    key={ep.id}
                    d={ep.d}
                    stroke={stroke}
                    strokeWidth={isHl ? 2.1 : ep.isLoopBowed ? 1.8 : 1.25}
                    strokeLinecap="round"
                    strokeDasharray={isGap ? '4 4' : isInferred ? '6 3' : undefined}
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
                      fontSize={10}
                      fontWeight={600}
                      fill={ring.dashed ? palette.ringLabelMuted : palette.ringLabel}
                    >
                      {text}
                    </text>
                  </g>
                );
              })}
            </g>

            {/* Nodes */}
            <g>
              {scan.nodeOrder.map((id) => {
                if (!filterEval.visibleNodeIds.has(id)) return null;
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

                return (
                  <g
                    key={id}
                    className="hr-node cursor-pointer"
                    role="button"
                    tabIndex={0}
                    aria-pressed={isSelected}
                    aria-label={`${node.displayLabel || node.ip || id}, ${getRoleLabel(node)}${node.hopCount !== null ? `, hop ${node.hopCount}` : ''}${node.rttMs !== null ? `, RTT ${formatRtt(node.rttMs)}` : ''}`}
                    opacity={isDimmed ? 0.2 : 1}
                    onMouseEnter={(e) => handleNodeEnter(node, e)}
                    onMouseMove={(e) => handleMouseMove(node, e)}
                    onMouseLeave={handleNodeLeave}
                    onFocus={() => setHoveredId(id)}
                    onBlur={() => setHoveredId((prev) => (prev === id ? null : prev))}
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
                    {/* Invisible hit area for easier clicking */}
                    <circle cx={pos.x} cy={pos.y} r={Math.max(pos.outerR + 4, 11)} fill="transparent" />

                    {/* Accessible keyboard focus ring */}
                    <circle
                      className="hr-node-focus-ring pointer-events-none opacity-0 transition-opacity"
                      cx={pos.x}
                      cy={pos.y}
                      r={pos.outerR + 7}
                      fill="none"
                      stroke={palette.text}
                      strokeWidth={1.75}
                      strokeDasharray="2 2"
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
                          y={pos.y + 3}
                          textAnchor="middle"
                          fontSize={8}
                          fontWeight={600}
                          fill={palette.silent}
                        >
                          ?
                        </text>
                      </>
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

            {/* Priority-culled Node Labels */}
            <g pointerEvents="none">
              {scan.nodeOrder.map((id) => {
                if (!visibleLabels.has(id)) return null;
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

                const labelText = node.displayLabel || node.ip || id;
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
          </g>
        </svg>

        {/* Compact Legend overlay */}
        <div className="pointer-events-none absolute bottom-3 left-3 z-10 flex flex-wrap items-center gap-x-3 gap-y-1 rounded-lg border border-border bg-card/90 px-3 py-1.5 text-[11px] text-muted-foreground shadow-lg backdrop-blur-md">
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: palette.tiers.fast }} />
            &lt;5 ms
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: palette.tiers.moderate }} />
            5–50 ms
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: palette.tiers.slow }} />
            &gt;50 ms
          </span>
          <span className="flex items-center gap-1.5">
            <span className="h-2.5 w-2.5 rounded-full" style={{ backgroundColor: palette.tiers.none }} />
            No RTT
          </span>
          <span className="mx-0.5 text-border">|</span>
          <span className="flex items-center gap-1.5">
            <span className="inline-block h-2.5 w-2.5 rotate-45 bg-zinc-400" />
            Router
          </span>
          <span className="flex items-center gap-1.5">
            <span className="inline-flex h-3 w-3 items-center justify-center rounded-full border border-zinc-400">
              <span className="h-1.5 w-1.5 rounded-full bg-zinc-300" />
            </span>
            Merged
          </span>
          <span className="flex items-center gap-1.5">
            <span className="inline-block h-2.5 w-2.5 rounded-full border border-dashed border-zinc-400" />
            Silent
          </span>
          <span className="flex items-center gap-1.5">
            <span className="inline-block h-0.5 w-3" style={{ backgroundColor: palette.edges.loop }} />
            Loop
          </span>
        </div>

        {/* Hover Tooltip */}
        {tooltip && (
          <div
            className="pointer-events-none absolute z-30 w-56 rounded-lg border border-border bg-popover/95 px-3 py-2.5 text-xs text-popover-foreground shadow-2xl backdrop-blur-md"
            style={{
              left: Math.min(
                tooltip.x + 14,
                (containerRef.current?.clientWidth ?? 800) - 240,
              ),
              top: Math.max(10, tooltip.y - 12),
            }}
          >
            <div className="truncate font-semibold text-foreground">
              {tooltip.node.displayLabel || tooltip.node.ip || tooltip.node.id}
            </div>
            {tooltip.node.ip && (
              <div className="mono text-[11px] text-muted-foreground">{tooltip.node.ip}</div>
            )}
            <div className="mt-2 grid grid-cols-2 gap-x-2 gap-y-1 border-t border-border pt-2 text-[11px]">
              <span className="text-muted-foreground">Role</span>
              <span className="truncate text-right text-foreground">
                {getRoleLabel(tooltip.node)}
              </span>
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
            </div>
          </div>
        )}
      </div>
    );
  },
);
