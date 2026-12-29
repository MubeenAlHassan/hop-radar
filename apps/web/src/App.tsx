import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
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
import { ExportPopover } from './components/ExportPopover.tsx';
import { FilterPanel } from './components/FilterPanel.tsx';
import { InspectionDrawer } from './components/InspectionDrawer.tsx';
import { LiveScanBanner } from './components/LiveScanBanner.tsx';
import { RadarCanvas, type RadarCanvasHandle } from './components/RadarCanvas.tsx';
import { ScanLauncher } from './components/ScanLauncher.tsx';
import { SearchBar } from './components/SearchBar.tsx';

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

  const isLiveRunning = liveScan?.status === 'running';

  // Pure-math layout recomputed only when scan/mode/scale/cap change
  const layout = useMemo(() => {
    if (!scan) return null;
    return computeLayout(scan, { mode, latencyScale, useP95Cap });
  }, [scan, mode, latencyScale, useP95Cap]);

  // Filter evaluation
  const filterEval = useMemo(() => {
    if (!scan) return null;
    return evaluateFilters(scan, filters);
  }, [scan, filters]);

  // Search matches across all fields
  const searchMatches = useMemo(() => {
    if (!scan || !filterEval) return [];
    return searchNodes(scan, searchQuery, filterEval);
  }, [scan, searchQuery, filterEval]);

  const searchMatchIds = useMemo(
    () => new Set(searchMatches.map((m) => m.nodeId)),
    [searchMatches],
  );

  // Reset UI state when a new scan loads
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
        },
      },
      lastEventIdRef.current,
    );
  }, []);

  // Reconnect to any in-flight or recently completed live scan on mount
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
    if (match.isHidden) {
      // Hide mode: do not pan to hidden node
      return;
    }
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
    },
    [scan, layout, filterEval, filters, searchMatchIds, selectedId, mode, latencyScale],
  );

  // Global keyboard shortcuts:
  // / or Ctrl/Cmd+K -> focus search
  // Esc -> blur search -> close dropdown -> close popover -> close drawer -> clear selection
  // +/- -> zoom, 0 -> reset, F -> fit, M -> toggle mode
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

  // Empty state (no Scan loaded)
  if (!scan || !layout || !filterEval) {
    return (
      <div className="flex h-screen w-screen flex-col overflow-hidden bg-[#0b1020]">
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
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-[#0b1020] text-slate-200">
      {/* Top Toolbar */}
      <header className="relative z-30 flex flex-wrap items-center justify-between gap-2 border-b border-[#253357] bg-[#11182c] px-3 py-2">
        <div className="flex items-center gap-2.5">
          <div className="flex items-center gap-1.5 pr-1">
            <span className="inline-block h-2.5 w-2.5 rounded-full bg-sky-400" />
            <span className="text-sm font-semibold tracking-tight text-slate-100">
              HopRadar
            </span>
          </div>

          <button
            type="button"
            onClick={() => setLauncherOpen(true)}
            className="rounded-lg border border-[#2d3e69] bg-[#18223d] px-2.5 py-1 text-xs font-medium text-slate-100 hover:bg-[#223054]"
          >
            Load Scan
          </button>

          {/* Mode Toggle */}
          <div className="flex rounded-lg bg-[#0b1020] p-0.5 text-xs font-medium">
            <button
              type="button"
              onClick={() => setMode('hop')}
              className={`rounded-md px-2.5 py-1 ${
                mode === 'hop'
                  ? 'bg-sky-500/20 text-sky-200'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
              title="Hop-Count concentric rings (M)"
            >
              Hop Count
            </button>
            <button
              type="button"
              onClick={() => setMode('latency')}
              className={`rounded-md px-2.5 py-1 ${
                mode === 'latency'
                  ? 'bg-sky-500/20 text-sky-200'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
              title="Latency-Scaled Radar (M)"
            >
              Latency
            </button>
          </div>

          {/* Latency Scale Controls */}
          {mode === 'latency' && (
            <div className="flex items-center gap-1.5 text-xs">
              <div className="flex rounded-lg bg-[#0b1020] p-0.5 font-medium">
                <button
                  type="button"
                  onClick={() => setLatencyScale('log')}
                  className={`rounded-md px-2 py-1 ${
                    latencyScale === 'log'
                      ? 'bg-[#1f2d52] text-slate-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Log
                </button>
                <button
                  type="button"
                  onClick={() => setLatencyScale('linear')}
                  className={`rounded-md px-2 py-1 ${
                    latencyScale === 'linear'
                      ? 'bg-[#1f2d52] text-slate-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Linear
                </button>
              </div>
              {latencyScale === 'linear' && (
                <label className="flex cursor-pointer items-center gap-1 rounded border border-[#253357] bg-[#0b1020] px-2 py-1 text-[11px] text-slate-300">
                  <input
                    type="checkbox"
                    checked={useP95Cap}
                    onChange={(e) => setUseP95Cap(e.target.checked)}
                    className="rounded border-[#3b4d78] bg-[#0b1020] text-sky-500"
                  />
                  <span>p95 cap</span>
                </label>
              )}
            </div>
          )}

          {/* Filters button + popover */}
          <div className="relative">
            <button
              type="button"
              onClick={() => {
                setFiltersOpen((v) => !v);
                setExportOpen(false);
              }}
              className={`rounded-lg border px-2.5 py-1 text-xs font-medium ${
                filtersActive
                  ? 'border-sky-500/50 bg-sky-500/15 text-sky-200'
                  : 'border-[#253357] bg-[#0b1020] text-slate-300 hover:bg-[#18223d]'
              }`}
            >
              Filters{filtersActive ? ' •' : ''}
            </button>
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

          {/* Warnings collapsible badge */}
          {warnings.length > 0 && (
            <button
              type="button"
              onClick={() => setWarningsExpanded((v) => !v)}
              className="rounded-lg border border-amber-500/40 bg-amber-500/10 px-2 py-1 text-[11px] font-medium text-amber-200 hover:bg-amber-500/20"
            >
              ⚠ {warnings.length} warning{warnings.length === 1 ? '' : 's'}
            </button>
          )}
        </div>

        {/* Right Controls: Search, Zoom, Export */}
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

          <div className="hidden items-center overflow-hidden rounded-lg border border-[#253357] bg-[#0b1020] text-xs md:flex">
            <button
              type="button"
              onClick={() => canvasRef.current?.zoomOut()}
              className="px-2 py-1 text-slate-300 hover:bg-[#18223d]"
              title="Zoom out (-)"
              aria-label="Zoom out"
            >
              −
            </button>
            <button
              type="button"
              onClick={() => canvasRef.current?.zoomIn()}
              className="border-l border-[#253357] px-2 py-1 text-slate-300 hover:bg-[#18223d]"
              title="Zoom in (+)"
              aria-label="Zoom in"
            >
              +
            </button>
            <button
              type="button"
              onClick={() => canvasRef.current?.resetView()}
              className="border-l border-[#253357] px-2 py-1 text-[11px] text-slate-300 hover:bg-[#18223d]"
              title="Reset zoom (0)"
            >
              Reset
            </button>
            <button
              type="button"
              onClick={() => canvasRef.current?.fitToBounds()}
              className="border-l border-[#253357] px-2 py-1 text-[11px] text-slate-300 hover:bg-[#18223d]"
              title="Fit graph (F)"
            >
              Fit
            </button>
          </div>

          <div className="relative">
            <button
              type="button"
              onClick={() => {
                setExportOpen((v) => !v);
                setFiltersOpen(false);
              }}
              className="rounded-lg border border-[#2d3e69] bg-[#18223d] px-2.5 py-1 text-xs font-medium text-slate-100 hover:bg-[#223054]"
            >
              Export
            </button>
            {exportOpen && (
              <ExportPopover
                onClose={() => setExportOpen(false)}
                onExport={handleExport}
              />
            )}
          </div>
        </div>
      </header>

      {/* Collapsible Parser Warnings Banner */}
      {warnings.length > 0 && warningsExpanded && (
        <div className="max-h-36 overflow-y-auto border-b border-amber-500/30 bg-amber-950/35 px-4 py-2 text-xs text-amber-100">
          <div className="mb-1 flex items-center justify-between font-semibold text-amber-200">
            <span>Parser warnings ({warnings.length})</span>
            <button
              type="button"
              onClick={() => setWarningsExpanded(false)}
              className="text-amber-300 hover:text-amber-100"
            >
              Hide
            </button>
          </div>
          <ul className="space-y-0.5 text-[11px]">
            {warnings.map((w, idx) => (
              <li key={`${w.code}-${idx}`} className="flex flex-wrap gap-2">
                <span className="mono rounded bg-black/30 px-1 text-amber-300">{w.code}</span>
                {w.line !== undefined && (
                  <span className="mono text-amber-200/75">line {w.line}</span>
                )}
                {w.hostIp && <span className="mono text-amber-200/75">{w.hostIp}</span>}
                <span className="text-amber-100/90">{w.message}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Live Scan Progress Banner */}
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

      {/* Main Workspace: Radar Canvas + non-blocking right Inspection Drawer */}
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
          {scanLabel && (
            <div className="pointer-events-none absolute top-3 left-3 rounded-md border border-[#253357]/70 bg-[#11182c]/75 px-2.5 py-1 text-[10px] text-slate-400 backdrop-blur">
              {scanLabel} · {filterEval.visibleNodeIds.size}/{scan.nodeOrder.length} nodes
            </div>
          )}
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
