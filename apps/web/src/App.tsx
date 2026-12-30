import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Download,
  FolderOpen,
  Maximize2,
  Minus,
  Plus,
  Radar,
  RotateCcw,
  SlidersHorizontal,
} from 'lucide-react';
import type { ParseWarning, Scan } from '@hop-radar/parser';
import {
  cancelLiveScan,
  fetchCurrentScan,
  fetchScanResult,
  subscribeScanEvents,
  type LiveScanInfo,
} from './lib/api.ts';
import {
  buildExportSvg,
  downloadBlob,
  downloadSvg,
  exportPngFromSvg,
  formatExportFilename,
} from './lib/exportSvg.ts';
import {
  createDefaultFilters,
  evaluateFilters,
  hasActiveFilters,
  searchNodes,
  type FilterState,
  type SearchMatch,
} from './lib/filters.ts';
import {
  computeLayout,
  type LatencyScale,
  type LayoutMode,
} from './lib/layout.ts';
import type { ThemeMode } from './lib/tokens.ts';
import { useClickOutside } from './lib/useClickOutside.ts';
import { cn } from './lib/utils.ts';
import { ExportPopover } from './components/ExportPopover.tsx';
import { FilterPanel } from './components/FilterPanel.tsx';
import { InspectionDrawer } from './components/InspectionDrawer.tsx';
import { LiveScanBanner } from './components/LiveScanBanner.tsx';
import { RadarCanvas, type RadarCanvasHandle } from './components/RadarCanvas.tsx';
import { ScanLauncher } from './components/ScanLauncher.tsx';
import { SearchBar } from './components/SearchBar.tsx';
import { Badge } from './components/ui/badge.tsx';
import { Button } from './components/ui/button.tsx';
import { Checkbox } from './components/ui/checkbox.tsx';
import { Separator } from './components/ui/separator.tsx';
import { useToast } from './components/ui/toast.tsx';
import { Tooltip } from './components/ui/tooltip.tsx';

function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false;
  const tag = target.tagName;
  return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target.isContentEditable;
}

export function App() {
  const [scan, setScan] = useState<Scan | null>(null);
  const [scanLabel, setScanLabel] = useState<string | null>(null);
  const [warnings, setWarnings] = useState<ParseWarning[]>([]);
  const [warningsExpanded, setWarningsExpanded] = useState(false);

  const [mode, setMode] = useState<LayoutMode>('hop');
  const [latencyScale, setLatencyScale] = useState<LatencyScale>('log');
  const [useP95Cap, setUseP95Cap] = useState(false);

  const [filters, setFilters] = useState<FilterState>(() => createDefaultFilters());
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [searchDropdownOpen, setSearchDropdownOpen] = useState(false);

  const [launcherOpen, setLauncherOpen] = useState(false);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);

  // Live scan tracking & reconnect
  const [liveScan, setLiveScan] = useState<LiveScanInfo | null>(null);
  const [cancellingLive, setCancellingLive] = useState(false);
  const [loadingLiveResult, setLoadingLiveResult] = useState(false);
  const lastEventIdRef = useRef<string | undefined>(undefined);
  const unsubscribeSseRef = useRef<(() => void) | null>(null);

  const canvasRef = useRef<RadarCanvasHandle | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const filtersPopoverRef = useRef<HTMLDivElement | null>(null);
  const exportPopoverRef = useRef<HTMLDivElement | null>(null);
  const { toast } = useToast();

  useClickOutside(filtersPopoverRef, filtersOpen, () => setFiltersOpen(false));
  useClickOutside(exportPopoverRef, exportOpen, () => setExportOpen(false));

  const isLiveRunning = liveScan?.status === 'running';

  const layout = useMemo(() => {
    if (!scan) return null;
    return computeLayout(scan, { mode, latencyScale, useP95Cap });
  }, [scan, mode, latencyScale, useP95Cap]);

  const filterEval = useMemo(() => {
    if (!scan) return null;
    return evaluateFilters(scan, filters);
  }, [scan, filters]);

  const searchMatches = useMemo(() => {
    if (!scan || !filterEval) return [];
    return searchNodes(scan, searchQuery, filterEval);
  }, [scan, searchQuery, filterEval]);

  const searchMatchIds = useMemo(
    () => new Set(searchMatches.map((m) => m.nodeId)),
    [searchMatches],
  );

  const handleScanLoaded = useCallback(
    (nextScan: Scan, nextWarnings: ParseWarning[], label: string) => {
      setScan(nextScan);
      setScanLabel(label);
      setWarnings(nextWarnings);
      setWarningsExpanded(false);
      setSelectedId(null);
      setSearchQuery('');
      setSearchDropdownOpen(false);
      setFilters(createDefaultFilters());
      setLauncherOpen(false);
      setFiltersOpen(false);
      setExportOpen(false);
    },
    [],
  );

  const attachSse = useCallback((scanId: string) => {
    unsubscribeSseRef.current?.();
    unsubscribeSseRef.current = subscribeScanEvents(
      scanId,
      {
        onProgress: (ev) => {
          if (ev.eventId) lastEventIdRef.current = ev.eventId;
          setLiveScan((prev) =>
            prev && prev.id === scanId
              ? {
                  ...prev,
                  status: 'running',
                  progress: ev.progress ?? prev.progress,
                  phase: ev.phase ?? prev.phase,
                  message: ev.message ?? prev.message,
                  elapsedSec: ev.elapsedSec ?? prev.elapsedSec,
                }
              : prev,
          );
        },
        onComplete: (ev) => {
          if (ev.eventId) lastEventIdRef.current = ev.eventId;
          setLiveScan((prev) =>
            prev && prev.id === scanId
              ? {
                  ...prev,
                  status: ev.status,
                  error: ev.error ?? prev.error,
                  progress: ev.status === 'completed' ? 100 : prev.progress,
                  hasResult: ev.hasResult ?? ev.status === 'completed',
                  hasXml: ev.hasXml ?? ev.status === 'completed',
                }
              : prev,
          );
          unsubscribeSseRef.current = null;
          if (ev.status === 'completed') {
            toast({
              title: 'Live scan completed',
              description: 'Click "Load Result" in the banner to view the topology.',
              variant: 'success',
            });
          } else if (ev.status === 'failed') {
            toast({
              title: 'Live scan failed',
              description: ev.error ?? 'Check the banner for details.',
              variant: 'error',
            });
          }
        },
      },
      lastEventIdRef.current,
    );
  }, [toast]);

  useEffect(() => {
    let cancelled = false;
    void fetchCurrentScan().then((res) => {
      if (cancelled || !res.ok || !res.data) return;
      setLiveScan(res.data);
      if (res.data.status === 'running') {
        attachSse(res.data.id);
      }
    });
    return () => {
      cancelled = true;
      unsubscribeSseRef.current?.();
      unsubscribeSseRef.current = null;
    };
  }, [attachSse]);

  const handleLiveScanStarted = useCallback(
    (info: LiveScanInfo) => {
      lastEventIdRef.current = undefined;
      setLiveScan(info);
      if (info.status === 'running') {
        attachSse(info.id);
      }
    },
    [attachSse],
  );

  const handleCancelLive = useCallback(async () => {
    if (!liveScan) return;
    setCancellingLive(true);
    const res = await cancelLiveScan(liveScan.id);
    setCancellingLive(false);
    if (res.ok && res.data.status !== 'cancelling' && res.data.status !== 'running') {
      unsubscribeSseRef.current?.();
      unsubscribeSseRef.current = null;
      const cur = await fetchCurrentScan();
      if (cur.ok && cur.data) {
        setLiveScan(cur.data);
      } else {
        setLiveScan((prev) => (prev ? { ...prev, status: 'cancelled' } : prev));
      }
    }
  }, [liveScan]);

  const handleLoadLiveResult = useCallback(async () => {
    if (!liveScan) return;
    setLoadingLiveResult(true);
    const res = await fetchScanResult(liveScan.id);
    setLoadingLiveResult(false);
    if (res.ok) {
      const ws = (res.data.warnings ?? []) as ParseWarning[];
      handleScanLoaded(res.data.scan, ws, `Live Scan (${liveScan.profileId ?? liveScan.id})`);
    }
  }, [liveScan, handleScanLoaded]);

  const handleSelectSearchMatch = useCallback((match: SearchMatch) => {
    setSearchDropdownOpen(false);
    if (match.isHidden) return;
    setSelectedId(match.nodeId);
    canvasRef.current?.panToNode(match.nodeId);
  }, []);

  const handleJumpToNode = useCallback((nodeId: string) => {
    setSelectedId(nodeId);
    canvasRef.current?.panToNode(nodeId);
  }, []);

  const handleExport = useCallback(
    async (opts: { theme: ThemeMode; viewportOnly: boolean; format: 'svg' | 'png' }) => {
      if (!scan || !layout || !filterEval) return;
      const viewport = opts.viewportOnly ? canvasRef.current?.getViewport() : undefined;
      const { svg, width, height } = buildExportSvg({
        scan,
        layout,
        filters,
        filterEval,
        theme: opts.theme,
        viewportOnly: opts.viewportOnly,
        viewport,
        searchMatchIds,
        selectedId,
      });
      const filename = formatExportFilename(mode, latencyScale, opts.format);
      if (opts.format === 'svg') {
        downloadSvg(svg, filename);
      } else {
        const pngBlob = await exportPngFromSvg(svg, width, height);
        downloadBlob(pngBlob, filename);
      }
      toast({
        title: `Exported ${opts.format.toUpperCase()}`,
        description: filename,
        variant: 'success',
      });
    },
    [scan, layout, filterEval, filters, searchMatchIds, selectedId, mode, latencyScale, toast],
  );

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        searchInputRef.current?.focus();
        return;
      }

      if (e.key === 'Escape') {
        if (document.activeElement === searchInputRef.current) {
          searchInputRef.current?.blur();
          return;
        }
        if (searchDropdownOpen) {
          setSearchDropdownOpen(false);
          return;
        }
        if (launcherOpen) {
          setLauncherOpen(false);
          return;
        }
        if (exportOpen) {
          setExportOpen(false);
          return;
        }
        if (filtersOpen) {
          setFiltersOpen(false);
          return;
        }
        if (selectedId !== null) {
          setSelectedId(null);
          return;
        }
        return;
      }

      if (isTypingTarget(e.target)) return;
      if (!scan) return;

      if (e.key === '/') {
        e.preventDefault();
        searchInputRef.current?.focus();
      } else if (e.key === '+' || e.key === '=') {
        e.preventDefault();
        canvasRef.current?.zoomIn();
      } else if (e.key === '-') {
        e.preventDefault();
        canvasRef.current?.zoomOut();
      } else if (e.key === '0') {
        e.preventDefault();
        canvasRef.current?.resetView();
      } else if (e.key.toLowerCase() === 'f') {
        e.preventDefault();
        canvasRef.current?.fitToBounds();
      } else if (e.key.toLowerCase() === 'm') {
        e.preventDefault();
        setMode((m) => (m === 'hop' ? 'latency' : 'hop'));
      }
    };

    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [scan, searchDropdownOpen, launcherOpen, exportOpen, filtersOpen, selectedId]);

  const filtersActive = hasActiveFilters(filters);

  if (!scan || !layout || !filterEval) {
    return (
      <div className="flex h-screen w-screen flex-col overflow-hidden bg-background text-foreground">
        {liveScan && (
          <LiveScanBanner
            liveScan={liveScan}
            cancelling={cancellingLive}
            loadingResult={loadingLiveResult}
            onCancel={() => void handleCancelLive()}
            onLoadResult={() => void handleLoadLiveResult()}
            onDismiss={() => setLiveScan(null)}
          />
        )}
        <div className="min-h-0 flex-1">
          <ScanLauncher
            mode="empty"
            hasActiveScan={false}
            isLiveScanRunning={isLiveRunning}
            onScanLoaded={handleScanLoaded}
            onLiveScanStarted={handleLiveScanStarted}
          />
        </div>
      </div>
    );
  }

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-background text-foreground">
      {/* Clean shadcn Top Navbar */}
      <header className="relative z-30 flex flex-wrap items-center justify-between gap-2 border-b border-border bg-card/90 px-4 py-2 backdrop-blur-md">
        {/* Left group */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-2 pr-1">
            <div className="flex h-7 w-7 items-center justify-center rounded-md border border-border bg-muted">
              <Radar className="h-4 w-4 text-sky-400" />
            </div>
            <span className="text-sm font-semibold tracking-tight text-foreground">
              HopRadar
            </span>
          </div>

          <Separator orientation="vertical" className="mx-0.5 hidden sm:block" />

          <Button
            variant="outline"
            size="sm"
            onClick={() => setLauncherOpen(true)}
            className="h-8"
          >
            <FolderOpen className="h-3.5 w-3.5" />
            Load Scan
          </Button>

          {/* Segmented Layout Mode Toggle */}
          <div className="flex h-8 items-center rounded-md border border-border bg-muted p-0.5 text-xs font-medium">
            <button
              type="button"
              onClick={() => setMode('hop')}
              className={cn(
                'h-full rounded-[5px] px-2.5 text-xs transition-colors cursor-pointer',
                mode === 'hop'
                  ? 'bg-background text-foreground shadow-xs'
                  : 'text-muted-foreground hover:text-foreground',
              )}
              title="Hop-Count concentric rings (M)"
            >
              Hop Count
            </button>
            <button
              type="button"
              onClick={() => setMode('latency')}
              className={cn(
                'h-full rounded-[5px] px-2.5 text-xs transition-colors cursor-pointer',
                mode === 'latency'
                  ? 'bg-background text-foreground shadow-xs'
                  : 'text-muted-foreground hover:text-foreground',
              )}
              title="Latency-Scaled Radar (M)"
            >
              Latency
            </button>
          </div>

          {/* Latency Scale Controls */}
          {mode === 'latency' && (
            <div className="flex items-center gap-1.5">
              <div className="flex h-8 items-center rounded-md border border-border bg-muted p-0.5 text-xs font-medium">
                {(['log', 'linear'] as const).map((s) => (
                  <button
                    key={s}
                    type="button"
                    onClick={() => setLatencyScale(s)}
                    className={cn(
                      'h-full rounded-[5px] px-2 text-xs capitalize transition-colors cursor-pointer',
                      latencyScale === s
                        ? 'bg-background text-foreground shadow-xs'
                        : 'text-muted-foreground hover:text-foreground',
                    )}
                  >
                    {s}
                  </button>
                ))}
              </div>
              {latencyScale === 'linear' && (
                <label className="flex h-8 cursor-pointer items-center gap-1.5 rounded-md border border-border bg-background px-2.5 text-[11px] text-muted-foreground hover:text-foreground">
                  <Checkbox
                    checked={useP95Cap}
                    onCheckedChange={setUseP95Cap}
                  />
                  <span>p95 cap</span>
                </label>
              )}
            </div>
          )}

          {/* Filters */}
          <div ref={filtersPopoverRef} className="relative">
            <Button
              variant={filtersActive ? 'info' : 'outline'}
              size="sm"
              onClick={() => {
                setFiltersOpen((v) => !v);
                setExportOpen(false);
              }}
              className="h-8"
            >
              <SlidersHorizontal className="h-3.5 w-3.5" />
              Filters
              {filtersActive && (
                <span className="h-1.5 w-1.5 rounded-full bg-sky-400" />
              )}
            </Button>
            {filtersOpen && (
              <FilterPanel
                filters={filters}
                maxHopCount={layout.maxHopCount}
                maxRttMs={layout.maxRttMs}
                onChange={setFilters}
                onReset={() => setFilters(createDefaultFilters())}
                onClose={() => setFiltersOpen(false)}
              />
            )}
          </div>

          {/* Warnings */}
          {warnings.length > 0 && (
            <button
              type="button"
              aria-expanded={warningsExpanded}
              onClick={() => setWarningsExpanded((v) => !v)}
              className="cursor-pointer rounded-md focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
            >
              <Badge variant="warning" className="h-7 rounded-md px-2 text-[11px]">
                <AlertTriangle className="h-3 w-3" />
                {warnings.length} warning{warnings.length === 1 ? '' : 's'}
              </Badge>
            </button>
          )}
        </div>

        {/* Right group */}
        <div className="flex items-center gap-2">
          <SearchBar
            ref={searchInputRef}
            query={searchQuery}
            onQueryChange={setSearchQuery}
            matches={searchMatches}
            dropdownOpen={searchDropdownOpen}
            onDropdownOpenChange={setSearchDropdownOpen}
            onSelectMatch={handleSelectSearchMatch}
            onSwitchToDim={() => setFilters((f) => ({ ...f, mode: 'dim' }))}
            onResetFilters={() => setFilters(createDefaultFilters())}
          />

          <div ref={exportPopoverRef} className="relative">
            <Button
              variant="default"
              size="sm"
              onClick={() => {
                setExportOpen((v) => !v);
                setFiltersOpen(false);
              }}
              className="h-8"
            >
              <Download className="h-3.5 w-3.5" />
              Export
            </Button>
            {exportOpen && (
              <ExportPopover
                onClose={() => setExportOpen(false)}
                onExport={handleExport}
              />
            )}
          </div>
        </div>
      </header>

      {/* Collapsible Parser Warnings */}
      {warnings.length > 0 && warningsExpanded && (
        <div className="max-h-36 overflow-y-auto border-b border-amber-500/25 bg-amber-950/30 px-4 py-2.5 text-xs text-amber-100">
          <div className="mb-1.5 flex items-center justify-between font-medium text-amber-200">
            <span>Parser warnings ({warnings.length})</span>
            <Button
              variant="ghost"
              size="sm"
              onClick={() => setWarningsExpanded(false)}
              className="h-6 px-2 text-[11px] text-amber-200 hover:bg-amber-500/15 hover:text-amber-100"
            >
              Hide
            </Button>
          </div>
          <ul className="space-y-1 text-[11px]">
            {warnings.map((w, idx) => (
              <li key={`${w.code}-${idx}`} className="flex flex-wrap items-center gap-2">
                <Badge variant="warning" className="mono rounded px-1.5 py-0 text-[10px]">
                  {w.code}
                </Badge>
                {w.line !== undefined && (
                  <span className="mono text-amber-200/70">line {w.line}</span>
                )}
                {w.hostIp && <span className="mono text-amber-200/70">{w.hostIp}</span>}
                <span className="text-amber-100/90">{w.message}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Live Scan Banner */}
      {liveScan && (
        <LiveScanBanner
          liveScan={liveScan}
          cancelling={cancellingLive}
          loadingResult={loadingLiveResult}
          onCancel={() => void handleCancelLive()}
          onLoadResult={() => void handleLoadLiveResult()}
          onDismiss={() => setLiveScan(null)}
        />
      )}

      {/* Main Workspace */}
      <div className="relative flex min-h-0 flex-1 overflow-hidden">
        <div className="relative min-w-0 flex-1">
          <RadarCanvas
            ref={canvasRef}
            scan={scan}
            layout={layout}
            filterEval={filterEval}
            selectedId={selectedId}
            searchMatchIds={searchMatchIds}
            onSelectNode={setSelectedId}
            onSwitchToLogScale={() => setLatencyScale('log')}
          />

          {/* Floating Scan Pill */}
          {scanLabel && (
            <div className="pointer-events-none absolute top-3 left-3 flex items-center gap-2 rounded-full border border-border bg-card/85 px-3 py-1 text-[11px] text-muted-foreground shadow-sm backdrop-blur-md">
              <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
              <span className="font-medium text-foreground">{scanLabel}</span>
              <span>·</span>
              <span className="mono">
                {filterEval.visibleNodeIds.size}/{scan.nodeOrder.length} nodes
              </span>
            </div>
          )}

          {/* Floating Zoom Controls (bottom-right) */}
          <div className="absolute right-3 bottom-3 z-10 flex items-center gap-0.5 rounded-lg border border-border bg-card/90 p-1 shadow-lg backdrop-blur-md">
            <Tooltip label="Zoom out" shortcut="-">
              <Button
                variant="ghost"
                size="icon-sm"
                onClick={() => canvasRef.current?.zoomOut()}
                aria-label="Zoom out"
              >
                <Minus className="h-3.5 w-3.5" />
              </Button>
            </Tooltip>
            <Tooltip label="Zoom in" shortcut="+">
              <Button
                variant="ghost"
                size="icon-sm"
                onClick={() => canvasRef.current?.zoomIn()}
                aria-label="Zoom in"
              >
                <Plus className="h-3.5 w-3.5" />
              </Button>
            </Tooltip>
            <Separator orientation="vertical" className="mx-0.5" />
            <Tooltip label="Reset zoom" shortcut="0" align="end">
              <Button
                variant="ghost"
                size="icon-sm"
                onClick={() => canvasRef.current?.resetView()}
                aria-label="Reset zoom"
              >
                <RotateCcw className="h-3.5 w-3.5" />
              </Button>
            </Tooltip>
            <Tooltip label="Fit graph" shortcut="F" align="end">
              <Button
                variant="ghost"
                size="icon-sm"
                onClick={() => canvasRef.current?.fitToBounds()}
                aria-label="Fit graph to screen"
              >
                <Maximize2 className="h-3.5 w-3.5" />
              </Button>
            </Tooltip>
          </div>
        </div>

        {selectedId && scan.nodes[selectedId] && (
          <InspectionDrawer
            scan={scan}
            nodeId={selectedId}
            onClose={() => setSelectedId(null)}
            onJumpToNode={handleJumpToNode}
          />
        )}
      </div>

      {/* Modal Scan Launcher */}
      {launcherOpen && (
        <ScanLauncher
          mode="modal"
          hasActiveScan={true}
          isLiveScanRunning={isLiveRunning}
          onScanLoaded={handleScanLoaded}
          onLiveScanStarted={handleLiveScanStarted}
          onClose={() => setLauncherOpen(false)}
        />
      )}
    </div>
  );
}
