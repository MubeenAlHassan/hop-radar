import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangleIcon,
  CircleDotIcon,
  DownloadIcon,
  EyeIcon,
  FilterXIcon,
  FolderOpenIcon,
  LayoutGridIcon,
  Maximize2Icon,
  MinusIcon,
  PanelLeftIcon,
  PlusIcon,
  RadarIcon,
  RadioIcon,
  RotateCcwIcon,
  SlidersHorizontalIcon,
  XIcon,
} from 'lucide-react';
import {
  mergeDhcpLeasesIntoScan,
  mergeDiscoveryIntoScan,
  parseDhcpLeases,
  type DeviceCategory,
  type ParseWarning,
  type Scan,
} from '@hop-radar/parser';
import {
  loadDeviceOverrides,
  saveDeviceOverrides,
  type DeviceOverrideMap,
} from '@/lib/deviceOverrides';
import {
  cancelLiveScan,
  enrichLanTargets,
  fetchCurrentScan,
  fetchScanResult,
  subscribeScanEvents,
  type AppProbeTarget,
  type LiveScanInfo,
} from '@/lib/api';
import {
  buildExportSvg,
  downloadBlob,
  downloadSvg,
  exportPngFromSvg,
  formatExportFilename,
} from '@/lib/exportSvg';
import {
  createDefaultFilters,
  evaluateFilters,
  hasActiveFilters,
  searchNodes,
  type FilterState,
  type SearchMatch,
} from '@/lib/filters';
import {
  buildClusteredView,
  remapSearchMatchIds,
  type ClusterGroupBy,
  type ClusterMode,
} from '@/lib/clusters';
import {
  computeRadialFanLabels,
  countLabelEligibleNodes,
  type LabelMode,
} from '@/lib/labelLayout';
import {
  computeLayout,
  type LatencyScale,
  type LayoutMode,
  type NodeStyle,
} from '@/lib/layout';
import type { ThemeMode } from '@/lib/tokens';
import { ClusterPopover } from './components/ClusterPopover.tsx';
import { EnrichPopover } from './components/EnrichPopover.tsx';
import { ExportPopover } from './components/ExportPopover.tsx';
import { FilterPanel } from './components/FilterPanel.tsx';
import { InspectionDrawer } from './components/InspectionDrawer.tsx';
import { LabelPopover } from './components/LabelPopover.tsx';
import { LiveScanBanner } from './components/LiveScanBanner.tsx';
import { RadarCanvas, type RadarCanvasHandle } from './components/RadarCanvas.tsx';
import { ScanLauncher } from './components/ScanLauncher.tsx';
import { SearchBar } from './components/SearchBar.tsx';
import { SideRail } from './components/SideRail.tsx';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Kbd } from '@/components/ui/kbd';
import { Popover, PopoverContent, PopoverDescription, PopoverHeader, PopoverTitle, PopoverTrigger } from '@/components/ui/popover';
import { Separator } from '@/components/ui/separator';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { toast } from '@/components/ui/toast';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';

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
  const [nodeStyle, setNodeStyle] = useState<NodeStyle>(() => {
    if (typeof window === 'undefined' || !window.localStorage) return 'icons';
    const saved = window.localStorage.getItem('hopradar.nodeStyle.v1');
    return saved === 'dots' ? 'dots' : 'icons';
  });
  const [deviceOverrides, setDeviceOverrides] = useState<DeviceOverrideMap>(() =>
    loadDeviceOverrides(),
  );
  const [clusterMode, setClusterMode] = useState<ClusterMode>(() => {
    if (typeof window === 'undefined' || !window.localStorage) return 'off';
    const saved = window.localStorage.getItem('hopradar.clusterMode.v1');
    return saved === 'on' || saved === 'auto' ? saved : 'off';
  });
  const [clusterGroupBy, setClusterGroupBy] = useState<ClusterGroupBy>(() => {
    if (typeof window === 'undefined' || !window.localStorage) return 'subnet';
    const saved = window.localStorage.getItem('hopradar.clusterGroupBy.v1');
    return saved === 'zone' || saved === 'device' ? saved : 'subnet';
  });
  const [expandedClusterIds, setExpandedClusterIds] = useState<Set<string>>(() => new Set());
  const [labelMode, setLabelMode] = useState<LabelMode>(() => {
    if (typeof window === 'undefined' || !window.localStorage) return 'inline';
    const saved = window.localStorage.getItem('hopradar.labelMode.v1');
    return saved === 'radial' ? 'radial' : 'inline';
  });
  const [sideRailOpen, setSideRailOpen] = useState<boolean>(() => {
    if (typeof window === 'undefined' || !window.localStorage) return false;
    return window.localStorage.getItem('hopradar.sideRail.v1') === 'true';
  });

  const handleToggleSideRail = useCallback(() => {
    setSideRailOpen((prev) => {
      const next = !prev;
      try {
        window.localStorage?.setItem('hopradar.sideRail.v1', String(next));
      } catch {
        // Ignore storage errors
      }
      return next;
    });
  }, []);

  const handleSetLabelMode = useCallback((next: LabelMode) => {
    setLabelMode(next);
    try {
      window.localStorage?.setItem('hopradar.labelMode.v1', next);
    } catch {
      // Ignore storage errors
    }
  }, []);

  const handleSetClusterMode = useCallback((next: ClusterMode) => {
    setClusterMode(next);
    if (next === 'off') {
      setExpandedClusterIds(new Set());
    }
    try {
      window.localStorage?.setItem('hopradar.clusterMode.v1', next);
    } catch {
      // Ignore storage errors
    }
  }, []);

  const handleSetClusterGroupBy = useCallback((next: ClusterGroupBy) => {
    setClusterGroupBy(next);
    setExpandedClusterIds(new Set());
    try {
      window.localStorage?.setItem('hopradar.clusterGroupBy.v1', next);
    } catch {
      // Ignore storage errors
    }
  }, []);

  const handleSetNodeStyle = useCallback((next: NodeStyle) => {
    setNodeStyle(next);
    try {
      window.localStorage?.setItem('hopradar.nodeStyle.v1', next);
    } catch {
      // Ignore storage errors
    }
  }, []);

  const handleSetDeviceOverride = useCallback((overrideKey: string, category: DeviceCategory) => {
    setDeviceOverrides((prev) => {
      const next = { ...prev, [overrideKey]: category };
      saveDeviceOverrides(next);
      return next;
    });
  }, []);

  const handleClearDeviceOverride = useCallback((overrideKey: string) => {
    setDeviceOverrides((prev) => {
      if (!(overrideKey in prev)) return prev;
      const next = { ...prev };
      delete next[overrideKey];
      saveDeviceOverrides(next);
      return next;
    });
  }, []);

  const [filters, setFilters] = useState<FilterState>(() => createDefaultFilters());
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [searchQuery, setSearchQuery] = useState('');
  const [searchDropdownOpen, setSearchDropdownOpen] = useState(false);

  const [launcherOpen, setLauncherOpen] = useState(false);
  const [filtersOpen, setFiltersOpen] = useState(false);
  const [displayOpen, setDisplayOpen] = useState(false);
  const [displayTab, setDisplayTab] = useState<'view' | 'labels' | 'clusters'>('view');
  const [enrichOpen, setEnrichOpen] = useState(false);
  const [exportOpen, setExportOpen] = useState(false);
  const [enrichRunning, setEnrichRunning] = useState(false);
  const [includeAppProbes, setIncludeAppProbes] = useState(true);

  const lastFocusedBeforeDrawerRef = useRef<HTMLElement | null>(null);
  const handleSelectNodeWithFocus = useCallback((nextId: string | null) => {
    if (nextId !== null && selectedId === null && document.activeElement instanceof HTMLElement) {
      lastFocusedBeforeDrawerRef.current = document.activeElement;
    }
    setSelectedId(nextId);
    if (nextId === null && lastFocusedBeforeDrawerRef.current) {
      const target = lastFocusedBeforeDrawerRef.current;
      lastFocusedBeforeDrawerRef.current = null;
      requestAnimationFrame(() => {
        if (target.isConnected) target.focus({ preventScroll: true });
      });
    }
  }, [selectedId]);

  // Live scan tracking & reconnect
  const [liveScan, setLiveScan] = useState<LiveScanInfo | null>(null);
  const [cancellingLive, setCancellingLive] = useState(false);
  const [loadingLiveResult, setLoadingLiveResult] = useState(false);
  const lastEventIdRef = useRef<string | undefined>(undefined);
  const unsubscribeSseRef = useRef<(() => void) | null>(null);

  const canvasRef = useRef<RadarCanvasHandle | null>(null);
  const pendingPanNodeIdRef = useRef<string | null>(null);
  const searchInputRef = useRef<HTMLInputElement | null>(null);

  const isLiveRunning = liveScan?.status === 'running';

  const filterEval = useMemo(() => {
    if (!scan) return null;
    return evaluateFilters(scan, filters);
  }, [scan, filters]);

  const clusteredView = useMemo(() => {
    if (!scan || !filterEval) return null;
    return buildClusteredView(scan, filterEval, {
      mode: clusterMode,
      groupBy: clusterGroupBy,
      expandedClusterIds,
      layoutMode: mode,
      deviceOverrides,
    });
  }, [scan, filterEval, clusterMode, clusterGroupBy, expandedClusterIds, mode, deviceOverrides]);

  const layout = useMemo(() => {
    if (!clusteredView) return null;
    return computeLayout(clusteredView.projectedScan, {
      mode,
      latencyScale,
      useP95Cap,
      nodeStyle,
      pillSizes: clusteredView.pillSizes,
      expandedPills: clusteredView.expandedPillInputs,
    });
  }, [clusteredView, mode, latencyScale, useP95Cap, nodeStyle]);

  const labelEligibleCount = useMemo(() => {
    if (!clusteredView || !layout) return 0;
    return countLabelEligibleNodes(
      clusteredView.projectedScan,
      layout,
      clusteredView.projectedFilterEval.visibleNodeIds,
    );
  }, [clusteredView, layout]);

  useEffect(() => {
    const pendingId = pendingPanNodeIdRef.current;
    if (!pendingId || !layout?.positions[pendingId]) return;
    pendingPanNodeIdRef.current = null;
    canvasRef.current?.panToNode(pendingId);
  }, [layout]);

  const searchMatches = useMemo(() => {
    if (!scan || !filterEval) return [];
    return searchNodes(scan, searchQuery, filterEval);
  }, [scan, searchQuery, filterEval]);

  const searchMatchIds = useMemo(
    () => new Set(searchMatches.map((m) => m.nodeId)),
    [searchMatches],
  );

  const projectedSearchMatchIds = useMemo(() => {
    if (!clusteredView) return searchMatchIds;
    return remapSearchMatchIds(searchMatchIds, clusteredView);
  }, [searchMatchIds, clusteredView]);

  const projectedHoveredNodeId = useMemo(() => {
    if (!hoveredNodeId || !clusteredView) return hoveredNodeId;
    const cid = clusteredView.collapsedMemberToClusterId.get(hoveredNodeId);
    if (!cid) return hoveredNodeId;
    return clusteredView.pillMetaByClusterId[cid]?.pillNodeId ?? hoveredNodeId;
  }, [hoveredNodeId, clusteredView]);

  const handleToggleCluster = useCallback(
    (clusterId: string) => {
      setExpandedClusterIds((prev) => {
        const next = new Set(prev);
        if (next.has(clusterId)) {
          next.delete(clusterId);
          if (selectedId && clusteredView?.memberToClusterId.get(selectedId) === clusterId) {
            setSelectedId(null);
          }
        } else {
          next.add(clusterId);
        }
        return next;
      });
    },
    [selectedId, clusteredView],
  );

  const handleExpandAllClusters = useCallback(() => {
    if (!clusteredView) return;
    setExpandedClusterIds(new Set(clusteredView.clusters.map((c) => c.clusterId)));
  }, [clusteredView]);

  const handleCollapseAllClusters = useCallback(() => {
    if (selectedId && clusteredView?.memberToClusterId.has(selectedId)) {
      setSelectedId(null);
    }
    setExpandedClusterIds(new Set());
  }, [selectedId, clusteredView]);

  const eligibleEnrichIps = useMemo(() => {
    if (!scan) return [];
    const seen = new Set<string>();
    const ips: string[] = [];
    for (const id of scan.nodeOrder) {
      const node = scan.nodes[id];
      if (!node || !node.ip || node.isOrigin || node.roles.silentHop) continue;
      if (node.ip.includes('%')) continue;
      // Match server RFC1918/ULA/link-local private LAN filter
      const ip = node.ip;
      const isPrivate =
        ip.startsWith('10.') ||
        ip.startsWith('192.168.') ||
        /^172\.(1[6-9]|2\d|3[01])\./.test(ip) ||
        /^f[cd][0-9a-f]{2}:/i.test(ip) ||
        /^fe80:/i.test(ip);
      if (!isPrivate || seen.has(ip)) continue;
      seen.add(ip);
      ips.push(ip);
      if (ips.length >= 256) break;
    }
    return ips;
  }, [scan]);

  const eligibleAppProbeTargets = useMemo<AppProbeTarget[]>(() => {
    if (!scan || eligibleEnrichIps.length === 0) return [];
    const allow = new Set(eligibleEnrichIps);
    const out: AppProbeTarget[] = [];
    const seen = new Set<string>();
    for (const id of scan.nodeOrder) {
      const node = scan.nodes[id];
      if (!node || !node.ip || !allow.has(node.ip) || seen.has(node.ip)) continue;
      const tcpPorts = node.ports
        .filter(
          (p) =>
            p.protocol === 'tcp' &&
            (p.state === 'open' || p.state === 'open|filtered'),
        )
        .slice(0, 12)
        .map((p) => ({
          port: p.portId,
          protocol: 'tcp' as const,
          service: p.service,
          tunnel: p.tunnel,
        }));
      if (tcpPorts.length > 0) {
        seen.add(node.ip);
        out.push({ ip: node.ip, ports: tcpPorts });
      }
    }
    return out;
  }, [scan, eligibleEnrichIps]);

  const handleRunLanDiscovery = useCallback(async () => {
    if (!scan || eligibleEnrichIps.length === 0) return;
    setEnrichRunning(true);
    const sendProbes = includeAppProbes && eligibleAppProbeTargets.length > 0;
    const res = await enrichLanTargets(eligibleEnrichIps, {
      includeAppProbes: sendProbes,
      appProbeTargets: sendProbes ? eligibleAppProbeTargets : undefined,
    });
    setEnrichRunning(false);
    setEnrichOpen(false);
    if (!res.ok) {
      toast.add({
        title: 'LAN discovery failed',
        description: res.error.message,
        type: 'error',
      });
      return;
    }
    const { stats, byIp } = res.data;
    setScan((prev) => {
      if (!prev) return prev;
      return mergeDiscoveryIntoScan(prev, byIp).scan;
    });
    toast.add({
      title: `Enriched ${stats.totalHosts} host${stats.totalHosts === 1 ? '' : 's'}`,
      description: `mDNS: ${stats.mdns} · SSDP: ${stats.ssdp} · ONVIF: ${stats.onvif} · NBNS: ${stats.nbns}${sendProbes ? ` · Apps: ${stats.probes}` : ''}`,
      type: 'success',
    });
  }, [scan, eligibleEnrichIps, includeAppProbes, eligibleAppProbeTargets]);

  const handleImportDhcpFile = useCallback(
    async (file: File) => {
      if (!scan) return;
      if (file.size > 5 * 1024 * 1024) {
        toast.add({
          title: 'Lease file too large',
          description: 'Maximum supported DHCP lease file size is 5 MB.',
          type: 'error',
        });
        return;
      }
      try {
        const text = await file.text();
        const parsed = parseDhcpLeases(text);
        setEnrichOpen(false);
        if (parsed.format === 'unknown' || parsed.count === 0) {
          toast.add({
            title: 'No DHCP leases found',
            description: 'Expected dnsmasq.leases, Kea CSV, or ISC dhcpd.leases format.',
            type: 'info',
          });
          return;
        }
        const merged = mergeDhcpLeasesIntoScan(scan, parsed.byIp);
        setScan(merged.scan);
        toast.add({
          title: `Imported ${parsed.format} leases`,
          description: `Matched ${merged.matchedCount} of ${parsed.count} lease${parsed.count === 1 ? '' : 's'} to scan hosts.`,
          type: 'success',
        });
      } catch (err) {
        setEnrichOpen(false);
        toast.add({
          title: 'Failed to read lease file',
          description: err instanceof Error ? err.message : 'Unable to read the selected file.',
          type: 'error',
        });
      }
    },
    [scan],
  );

  const handleScanLoaded = useCallback(
    (nextScan: Scan, nextWarnings: ParseWarning[], label: string) => {
      setScan(nextScan);
      setScanLabel(label);
      setWarnings(nextWarnings);
      setWarningsExpanded(false);
      setSelectedId(null);
      setHoveredNodeId(null);
      setSearchQuery('');
      setSearchDropdownOpen(false);
      setFilters(createDefaultFilters());
      setExpandedClusterIds(new Set());
      setLauncherOpen(false);
      setFiltersOpen(false);
      setDisplayOpen(false);
      setEnrichOpen(false);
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
            toast.add({
              title: 'Live scan completed',
              description: 'Click "Load Result" in the banner to view the topology.',
              type: 'success',
            });
          } else if (ev.status === 'failed') {
            toast.add({
              title: 'Live scan failed',
              description: ev.error ?? 'Check the banner for details.',
              type: 'error',
            });
          }
        },
      },
      lastEventIdRef.current,
    );
  }, []);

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
    if (!res.ok) {
      toast.add({
        title: 'Failed to cancel scan',
        description: res.error.message,
        type: 'error',
      });
      return;
    }
    if (res.data.status !== 'cancelling' && res.data.status !== 'running') {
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
    if (!res.ok) {
      toast.add({
        title: 'Failed to load scan result',
        description: res.error.message,
        type: 'error',
      });
      return;
    }
    const ws = (res.data.warnings ?? []) as ParseWarning[];
    handleScanLoaded(res.data.scan, ws, `Live Scan (${liveScan.profileId ?? liveScan.id})`);
  }, [liveScan, handleScanLoaded]);

  const handleSelectSearchMatch = useCallback(
    (match: SearchMatch) => {
      setSearchDropdownOpen(false);
      if (match.isHidden) {
        toast.add({
          title: 'Node is hidden by filters',
          description: 'Switch filter mode to Dim or reset filters to view it.',
          type: 'info',
        });
        return;
      }
      const collapsedCid = clusteredView?.collapsedMemberToClusterId.get(match.nodeId);
      setSelectedId(match.nodeId);
      if (collapsedCid) {
        pendingPanNodeIdRef.current = match.nodeId;
        setExpandedClusterIds((prev) => {
          const next = new Set(prev);
          next.add(collapsedCid);
          return next;
        });
        return;
      }
      canvasRef.current?.panToNode(match.nodeId);
    },
    [clusteredView],
  );

  const handleJumpToNode = useCallback(
    (nodeId: string) => {
      const collapsedCid = clusteredView?.collapsedMemberToClusterId.get(nodeId);
      setSelectedId(nodeId);
      if (collapsedCid) {
        pendingPanNodeIdRef.current = nodeId;
        setExpandedClusterIds((prev) => {
          const next = new Set(prev);
          next.add(collapsedCid);
          return next;
        });
        return;
      }
      canvasRef.current?.panToNode(nodeId);
    },
    [clusteredView],
  );

  const handleExport = useCallback(
    async (opts: { theme: ThemeMode; viewportOnly: boolean; format: 'svg' | 'png' }) => {
      if (!scan || !layout || !filterEval || !clusteredView) return;
      const viewport = opts.viewportOnly ? canvasRef.current?.getViewport() : undefined;
      const groupLabel =
        clusterGroupBy === 'subnet' ? '/24' : clusterGroupBy === 'zone' ? 'Zone' : 'Device';
      const clusterSummaryStamp =
        clusteredView.isActive && clusteredView.collapsedCount > 0
          ? `Clusters: ${clusteredView.collapsedCount} collapsed (${groupLabel})`
          : undefined;
      const radialLayout =
        labelMode === 'radial'
          ? computeRadialFanLabels(
              clusteredView.projectedScan,
              layout,
              clusteredView.projectedFilterEval.visibleNodeIds,
            )
          : null;
      const { svg, width, height } = buildExportSvg({
        scan: clusteredView.projectedScan,
        layout,
        filters,
        filterEval: clusteredView.projectedFilterEval,
        theme: opts.theme,
        viewportOnly: opts.viewportOnly,
        viewport,
        searchMatchIds: projectedSearchMatchIds,
        selectedId,
        nodeStyle,
        deviceOverrides,
        clusterPillMeta: clusteredView.pillMetaByNodeId,
        clusterEdgeIds: clusteredView.clusterEdgeIds,
        clusterSummaryStamp,
        radialLayout,
      });
      const filename = formatExportFilename(mode, latencyScale, opts.format);
      if (opts.format === 'svg') {
        downloadSvg(svg, filename);
      } else {
        const pngBlob = await exportPngFromSvg(svg, width, height);
        downloadBlob(pngBlob, filename);
      }
      toast.add({
        title: `Exported ${opts.format.toUpperCase()}`,
        description: filename,
        type: 'success',
      });
    },
    [
      scan,
      layout,
      filterEval,
      clusteredView,
      clusterGroupBy,
      filters,
      projectedSearchMatchIds,
      selectedId,
      mode,
      latencyScale,
      nodeStyle,
      deviceOverrides,
      labelMode,
    ],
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
        if (enrichOpen) {
          setEnrichOpen(false);
          return;
        }
        if (filtersOpen) {
          setFiltersOpen(false);
          return;
        }
        if (displayOpen) {
          setDisplayOpen(false);
          return;
        }
        if (selectedId !== null) {
          handleSelectNodeWithFocus(null);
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
  }, [scan, searchDropdownOpen, launcherOpen, exportOpen, enrichOpen, filtersOpen, displayOpen, selectedId, handleSelectNodeWithFocus]);

  const filtersActive = hasActiveFilters(filters);
  const onlyOriginVisible =
    Boolean(scan && filterEval) &&
    filtersActive &&
    scan!.nodeOrder.length > 1 &&
    filterEval!.visibleNodeIds.size === 1 &&
    filterEval!.visibleNodeIds.has(scan!.originId);
  const noVisibleTargets =
    Boolean(scan && filterEval) &&
    scan!.nodeOrder.length > 0 &&
    (filterEval!.visibleNodeIds.size === 0 || onlyOriginVisible);
  const displayCustomized =
    nodeStyle !== 'icons' ||
    labelMode === 'radial' ||
    clusterMode !== 'off' ||
    (clusteredView?.collapsedCount ?? 0) > 0 ||
    (mode === 'latency' && (latencyScale === 'linear' || useP95Cap));

  if (!scan || !layout || !filterEval || !clusteredView) {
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
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-background pb-[env(safe-area-inset-bottom)] pl-[env(safe-area-inset-left)] pr-[env(safe-area-inset-right)] text-foreground">
      <a
        href="#hr-main-canvas"
        className="sr-only focus:not-sr-only focus:fixed focus:top-2 focus:left-2 focus:z-[70] focus:rounded-md focus:border focus:border-border focus:bg-popover focus:px-3 focus:py-2 focus:text-xs focus:font-medium focus:text-foreground focus:shadow-lg"
      >
        Skip to topology canvas
      </a>
      {/* Top Navbar — 3 balanced chrome zones */}
      <header className="relative z-30 flex flex-wrap items-center justify-between gap-2 border-b border-border bg-card/95 px-4 py-2 backdrop-blur-md">
        {/* Zone 1: Brand, Load scan, Side rail & Warnings */}
        <div className="flex items-center gap-2">
          <div className="flex items-center gap-2 pr-1">
            <div className="flex size-7 items-center justify-center rounded-md border border-border bg-muted">
              <RadarIcon className="size-4 text-info" aria-hidden="true" />
            </div>
            <h1 translate="no" className="text-sm font-semibold tracking-tight text-foreground">
              HopRadar
            </h1>
          </div>

          <Separator orientation="vertical" className="mx-0.5 hidden h-4 sm:block" />

          <Button
            variant="outline"
            size="sm"
            onClick={() => setLauncherOpen(true)}
            className="h-8"
          >
            <FolderOpenIcon data-icon="inline-start" aria-hidden="true" />
            Load scan
          </Button>

          <Tooltip>
            <TooltipTrigger
              render={
                <Button
                  variant={sideRailOpen ? 'info' : 'outline'}
                  size="sm"
                  className="h-8"
                  aria-pressed={sideRailOpen}
                  onClick={handleToggleSideRail}
                />
              }
            >
              <PanelLeftIcon data-icon="inline-start" className="text-info" aria-hidden="true" />
              Rail
            </TooltipTrigger>
            <TooltipContent side="bottom">Toggle device list rail</TooltipContent>
          </Tooltip>

          {warnings.length > 0 && (
            <button
              type="button"
              aria-expanded={warningsExpanded}
              onClick={() => setWarningsExpanded((v) => !v)}
              className="cursor-pointer rounded-md outline-none focus-visible:ring-3 focus-visible:ring-ring/50"
            >
              <Badge variant="warning" className="h-8 rounded-md px-2.5 text-xs tabular-nums">
                <AlertTriangleIcon aria-hidden="true" />
                {warnings.length} warning{warnings.length === 1 ? '' : 's'}
              </Badge>
            </button>
          )}
        </div>

        {/* Zone 2: Layout mode, Filters & Display popover */}
        <div className="flex items-center gap-2">
          <ToggleGroup
            variant="outline"
            size="sm"
            spacing={0}
            aria-label="Layout mode"
            value={[mode]}
            onValueChange={(vals) => {
              const next = vals[0] as LayoutMode | undefined;
              if (next) setMode(next);
            }}
          >
            <Tooltip>
              <TooltipTrigger render={<ToggleGroupItem value="hop" className="h-8 text-xs" />}>
                Hop count
              </TooltipTrigger>
              <TooltipContent side="bottom">
                <span>Switch to hop rings</span>
                <Kbd>M</Kbd>
              </TooltipContent>
            </Tooltip>
            <Tooltip>
              <TooltipTrigger render={<ToggleGroupItem value="latency" className="h-8 text-xs" />}>
                Latency
              </TooltipTrigger>
              <TooltipContent side="bottom">
                <span>Switch to RTT radar</span>
                <Kbd>M</Kbd>
              </TooltipContent>
            </Tooltip>
          </ToggleGroup>

          <Popover open={filtersOpen} onOpenChange={setFiltersOpen}>
            <PopoverTrigger
              render={
                <Button variant={filtersActive ? 'info' : 'outline'} size="sm" className="h-8" />
              }
            >
              <SlidersHorizontalIcon data-icon="inline-start" aria-hidden="true" />
              Filters
              {filtersActive && <span className="size-1.5 rounded-full bg-info" />}
            </PopoverTrigger>
            <PopoverContent align="center" className="w-80 max-w-[calc(100vw-2rem)] p-4">
              <FilterPanel
                filters={filters}
                maxHopCount={layout.maxHopCount}
                maxRttMs={layout.maxRttMs}
                onChange={setFilters}
                onReset={() => setFilters(createDefaultFilters())}
                onClose={() => setFiltersOpen(false)}
              />
            </PopoverContent>
          </Popover>

          <Popover open={displayOpen} onOpenChange={setDisplayOpen}>
            <PopoverTrigger
              render={
                <Button
                  variant={displayCustomized ? 'info' : 'outline'}
                  size="sm"
                  className="h-8"
                />
              }
            >
              <EyeIcon data-icon="inline-start" aria-hidden="true" />
              Display
              {clusteredView.collapsedCount > 0 ? (
                <Badge variant="cluster" className="mono h-4 px-1.5 text-[10px]">
                  {clusteredView.collapsedCount}
                </Badge>
              ) : (
                displayCustomized && <span className="size-1.5 rounded-full bg-info" />
              )}
            </PopoverTrigger>
            <PopoverContent align="center" className="w-80 max-w-[calc(100vw-2rem)] p-4">
              <Tabs
                value={displayTab}
                onValueChange={(next) => setDisplayTab(next as 'view' | 'labels' | 'clusters')}
                className="gap-3"
              >
                <div className="flex items-center gap-2">
                  <TabsList className="grid flex-1 grid-cols-3">
                    <TabsTrigger value="view" className="text-xs">View</TabsTrigger>
                    <TabsTrigger value="labels" className="text-xs">Labels</TabsTrigger>
                    <TabsTrigger value="clusters" className="text-xs">Clusters</TabsTrigger>
                  </TabsList>
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    onClick={() => setDisplayOpen(false)}
                    aria-label="Close display popover"
                  >
                    <XIcon />
                  </Button>
                </div>

                <TabsContent value="view" className="flex flex-col gap-3.5 text-xs">
                  <PopoverHeader>
                    <PopoverTitle className="text-sm font-semibold">Canvas display</PopoverTitle>
                    <PopoverDescription className="text-[11px]">
                      Node style and radial distance scaling
                    </PopoverDescription>
                  </PopoverHeader>

                  <div className="flex flex-col gap-1.5">
                    <span className="text-[11px] font-medium text-muted-foreground">
                      Node style
                    </span>
                    <ToggleGroup
                      variant="outline"
                      size="sm"
                      spacing={0}
                      aria-label="Node display style"
                      value={[nodeStyle]}
                      onValueChange={(vals) => {
                        const next = vals[0] as NodeStyle | undefined;
                        if (next) handleSetNodeStyle(next);
                      }}
                      className="w-full"
                    >
                      <ToggleGroupItem value="icons" className="h-8 flex-1 text-xs">
                        <LayoutGridIcon aria-hidden="true" />
                        Icons
                      </ToggleGroupItem>
                      <ToggleGroupItem value="dots" className="h-8 flex-1 text-xs">
                        <CircleDotIcon aria-hidden="true" />
                        Dots
                      </ToggleGroupItem>
                    </ToggleGroup>
                  </div>

                  {mode === 'latency' ? (
                    <div className="flex flex-col gap-2">
                      <span className="text-[11px] font-medium text-muted-foreground">
                        Latency scale
                      </span>
                      <ToggleGroup
                        variant="outline"
                        size="sm"
                        spacing={0}
                        aria-label="Latency scale"
                        value={[latencyScale]}
                        onValueChange={(vals) => {
                          const next = vals[0] as LatencyScale | undefined;
                          if (next) setLatencyScale(next);
                        }}
                        className="w-full"
                      >
                        <ToggleGroupItem value="log" className="h-8 flex-1 text-xs">
                          Log
                        </ToggleGroupItem>
                        <ToggleGroupItem value="linear" className="h-8 flex-1 text-xs">
                          Linear
                        </ToggleGroupItem>
                      </ToggleGroup>
                      {latencyScale === 'linear' && (
                        <label className="flex h-8 cursor-pointer items-center gap-2 rounded-md border border-border bg-muted/40 px-2.5 text-xs text-muted-foreground transition-colors hover:text-foreground">
                          <Checkbox
                            checked={useP95Cap}
                            onCheckedChange={(checked) => setUseP95Cap(Boolean(checked))}
                          />
                          <span>Cap outer ring at p95</span>
                        </label>
                      )}
                    </div>
                  ) : (
                    <p className="text-[11px] leading-relaxed text-muted-foreground">
                      Switch layout mode to Latency to toggle log or linear RTT scaling.
                    </p>
                  )}
                </TabsContent>

                <TabsContent value="labels">
                  <LabelPopover
                    mode={labelMode}
                    eligibleCount={labelEligibleCount}
                    sideRailOpen={sideRailOpen}
                    onModeChange={handleSetLabelMode}
                  />
                </TabsContent>

                <TabsContent value="clusters">
                  <ClusterPopover
                    mode={clusterMode}
                    groupBy={clusterGroupBy}
                    isActive={clusteredView.isActive}
                    autoTriggered={clusteredView.autoTriggered}
                    eligibleCount={clusteredView.eligibleCount}
                    clusters={clusteredView.clusters}
                    collapsedCount={clusteredView.collapsedCount}
                    expandedCount={clusteredView.expandedCount}
                    onModeChange={handleSetClusterMode}
                    onGroupByChange={handleSetClusterGroupBy}
                    onToggleCluster={handleToggleCluster}
                    onExpandAll={handleExpandAllClusters}
                    onCollapseAll={handleCollapseAllClusters}
                  />
                </TabsContent>
              </Tabs>
            </PopoverContent>
          </Popover>
        </div>

        {/* Zone 3: Search, Enrich & Export */}
        <div className="flex items-center gap-2">
          <SearchBar
            ref={searchInputRef}
            query={searchQuery}
            onQueryChange={setSearchQuery}
            matches={searchMatches}
            collapsedClusterMemberIds={clusteredView.collapsedMemberIds}
            dropdownOpen={searchDropdownOpen}
            onDropdownOpenChange={setSearchDropdownOpen}
            onSelectMatch={handleSelectSearchMatch}
            onSwitchToDim={() => setFilters((f) => ({ ...f, mode: 'dim' }))}
            onResetFilters={() => setFilters(createDefaultFilters())}
          />

          <Popover open={enrichOpen} onOpenChange={setEnrichOpen}>
            <PopoverTrigger render={<Button variant="outline" size="sm" className="h-8" />}>
              <RadioIcon data-icon="inline-start" className="text-info" aria-hidden="true" />
              Enrich
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80 max-w-[calc(100vw-2rem)] p-4">
              <EnrichPopover
                eligibleIpCount={eligibleEnrichIps.length}
                probeHostCount={eligibleAppProbeTargets.length}
                includeAppProbes={includeAppProbes}
                onIncludeAppProbesChange={setIncludeAppProbes}
                running={enrichRunning}
                onRunLanDiscovery={() => void handleRunLanDiscovery()}
                onImportDhcpFile={(file) => void handleImportDhcpFile(file)}
                onClose={() => setEnrichOpen(false)}
              />
            </PopoverContent>
          </Popover>

          <Popover open={exportOpen} onOpenChange={setExportOpen}>
            <PopoverTrigger render={<Button variant="outline" size="sm" className="h-8" />}>
              <DownloadIcon data-icon="inline-start" aria-hidden="true" />
              Export
            </PopoverTrigger>
            <PopoverContent align="end" className="w-80 max-w-[calc(100vw-2rem)] p-4">
              <ExportPopover
                onClose={() => setExportOpen(false)}
                onExport={handleExport}
              />
            </PopoverContent>
          </Popover>
        </div>
      </header>

      {/* Collapsible Parser Warnings */}
      {warnings.length > 0 && warningsExpanded && (
        <div className="max-h-40 overflow-y-auto overscroll-contain border-b border-warning-border bg-warning-muted px-4 py-3 text-xs text-warning">
          <div className="mb-2 flex items-center justify-between font-medium">
            <span className="tabular-nums">Parser warnings ({warnings.length})</span>
            <Button variant="ghost" size="xs" onClick={() => setWarningsExpanded(false)}>
              Hide
            </Button>
          </div>
          <ul className="flex flex-col gap-1.5 text-[11px]">
            {warnings.map((w, idx) => (
              <li
                key={`${w.code}-${idx}`}
                className="flex flex-wrap items-center gap-2 [content-visibility:auto]"
              >
                <Badge variant="warning" className="mono rounded-md">
                  {w.code}
                </Badge>
                {w.line !== undefined && (
                  <span className="mono">line {w.line}</span>
                )}
                {w.hostIp && <span translate="no" className="mono">{w.hostIp}</span>}
                <span className="text-foreground/90">{w.message}</span>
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
      <main id="hr-main-canvas" className="relative flex min-h-0 flex-1 overflow-hidden">
        {sideRailOpen && (
          <SideRail
            scan={scan}
            visibleNodeIds={filterEval.visibleNodeIds}
            dimmedNodeIds={filterEval.dimmedNodeIds}
            collapsedMemberIds={clusteredView.collapsedMemberIds}
            selectedId={selectedId}
            hoveredId={hoveredNodeId}
            searchMatchIds={searchMatchIds}
            nodeStyle={nodeStyle}
            deviceOverrides={deviceOverrides}
            onHoverNode={setHoveredNodeId}
            onSelectNode={handleJumpToNode}
            onClose={handleToggleSideRail}
          />
        )}

        <div className="relative min-w-0 flex-1">
          <RadarCanvas
            ref={canvasRef}
            scan={clusteredView.projectedScan}
            scanKey={scan}
            layout={layout}
            filterEval={clusteredView.projectedFilterEval}
            selectedId={selectedId}
            searchMatchIds={projectedSearchMatchIds}
            nodeStyle={nodeStyle}
            deviceOverrides={deviceOverrides}
            clusterPillMeta={clusteredView.pillMetaByNodeId}
            clusterEdgeIds={clusteredView.clusterEdgeIds}
            labelMode={labelMode}
            quietRadarLabels={sideRailOpen}
            hoveredNodeId={projectedHoveredNodeId}
            onHoverNodeChange={setHoveredNodeId}
            onSelectNode={handleSelectNodeWithFocus}
            onToggleCluster={handleToggleCluster}
            onSwitchToLogScale={() => setLatencyScale('log')}
          />

          {/* Floating Empty-Filter Recovery State */}
          {noVisibleTargets && (
            <div
              role="status"
              aria-live="polite"
              className="pointer-events-auto absolute top-1/2 left-1/2 z-20 flex w-[calc(100%-2rem)] max-w-sm -translate-x-1/2 -translate-y-1/2 flex-col items-center gap-3 rounded-xl border border-border bg-card/95 p-5 text-center shadow-2xl backdrop-blur-md"
            >
              <div className="flex size-10 items-center justify-center rounded-full border border-border bg-muted text-muted-foreground">
                <FilterXIcon className="size-5" aria-hidden="true" />
              </div>
              <div className="flex flex-col gap-1">
                <p className="text-sm font-semibold text-foreground">
                  {onlyOriginVisible
                    ? `All ${scan.nodeOrder.length - 1} hosts are hidden`
                    : `All ${scan.nodeOrder.length} nodes are hidden`}
                </p>
                <p className="text-xs leading-relaxed text-muted-foreground">
                  Active filters excluded every host from the canvas. Switch non-matching nodes to
                  Dim to keep full context, or reset filters.
                </p>
              </div>
              <div className="flex flex-wrap items-center justify-center gap-2">
                {filters.mode === 'hide' && (
                  <Button
                    variant="secondary"
                    size="sm"
                    onClick={() => setFilters((f) => ({ ...f, mode: 'dim' }))}
                  >
                    Switch to Dim
                  </Button>
                )}
                <Button
                  variant="default"
                  size="sm"
                  onClick={() => setFilters(createDefaultFilters())}
                >
                  <RotateCcwIcon data-icon="inline-start" aria-hidden="true" />
                  Reset filters
                </Button>
              </div>
            </div>
          )}

          {/* Floating Scan, Label & Cluster Status Pills */}
          {(scanLabel || clusteredView.isActive || labelMode === 'radial') && (
            <div className="pointer-events-none absolute top-3 left-3 flex max-w-[calc(100%-1.5rem)] flex-wrap items-center gap-2">
              {scanLabel && (
                <div className="flex h-7 max-w-full items-center gap-2 rounded-full border border-border bg-card/90 px-3 text-[11px] leading-none text-muted-foreground shadow-sm backdrop-blur-md">
                  <span className="size-1.5 shrink-0 rounded-full bg-success" />
                  <span className="truncate font-medium text-foreground">{scanLabel}</span>
                  <span aria-hidden="true">·</span>
                  <span className="mono shrink-0">
                    {filterEval.visibleNodeIds.size}/{scan.nodeOrder.length} nodes
                  </span>
                </div>
              )}
              {labelMode === 'radial' && labelEligibleCount > 0 && (
                <div className="flex h-7 items-center gap-1.5 rounded-full border border-info-border bg-card/90 px-3 text-[11px] leading-none font-medium text-info shadow-sm backdrop-blur-md tabular-nums">
                  <span className="size-1.5 shrink-0 rounded-full bg-info" />
                  <span>
                    Radial fan · {labelEligibleCount}/{labelEligibleCount} angled
                  </span>
                </div>
              )}
              {clusteredView.isActive && clusteredView.clusters.length > 0 && (
                <div className="pointer-events-auto flex h-7 items-center gap-2 rounded-full border border-cluster-border bg-card/90 pr-1 pl-3 text-[11px] leading-none text-cluster shadow-sm backdrop-blur-md">
                  <span className="tabular-nums">
                    {clusteredView.collapsedCount > 0
                      ? `${clusteredView.collapsedCount} pill${clusteredView.collapsedCount === 1 ? '' : 's'} collapsed`
                      : `${clusteredView.expandedCount} cluster${clusteredView.expandedCount === 1 ? '' : 's'} open`}
                  </span>
                  {clusteredView.collapsedCount > 0 ? (
                    <Button
                      variant="secondary"
                      size="xs"
                      onClick={handleExpandAllClusters}
                      className="h-5 rounded-full px-2 text-[10px]"
                    >
                      Expand all
                    </Button>
                  ) : (
                    <Button
                      variant="secondary"
                      size="xs"
                      onClick={handleCollapseAllClusters}
                      className="h-5 rounded-full px-2 text-[10px]"
                    >
                      Collapse all
                    </Button>
                  )}
                </div>
              )}
            </div>
          )}

          {/* Floating Zoom Controls (bottom-right) */}
          <div className="absolute right-3 bottom-3 z-10 flex items-center gap-0.5 rounded-lg border border-border bg-card/90 p-1 shadow-lg backdrop-blur-md">
            <Tooltip>
              <TooltipTrigger
                render={
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    onClick={() => canvasRef.current?.zoomOut()}
                    aria-label="Zoom out"
                  />
                }
              >
                <MinusIcon />
              </TooltipTrigger>
              <TooltipContent>
                <span>Zoom out</span>
                <Kbd>-</Kbd>
              </TooltipContent>
            </Tooltip>
            <Tooltip>
              <TooltipTrigger
                render={
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    onClick={() => canvasRef.current?.zoomIn()}
                    aria-label="Zoom in"
                  />
                }
              >
                <PlusIcon />
              </TooltipTrigger>
              <TooltipContent>
                <span>Zoom in</span>
                <Kbd>+</Kbd>
              </TooltipContent>
            </Tooltip>
            <Separator orientation="vertical" className="mx-0.5 h-4" />
            <Tooltip>
              <TooltipTrigger
                render={
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    onClick={() => canvasRef.current?.resetView()}
                    aria-label="Reset zoom"
                  />
                }
              >
                <RotateCcwIcon />
              </TooltipTrigger>
              <TooltipContent align="end">
                <span>Reset zoom</span>
                <Kbd>0</Kbd>
              </TooltipContent>
            </Tooltip>
            <Tooltip>
              <TooltipTrigger
                render={
                  <Button
                    variant="ghost"
                    size="icon-sm"
                    onClick={() => canvasRef.current?.fitToBounds()}
                    aria-label="Fit graph to screen"
                  />
                }
              >
                <Maximize2Icon />
              </TooltipTrigger>
              <TooltipContent align="end">
                <span>Fit graph</span>
                <Kbd>F</Kbd>
              </TooltipContent>
            </Tooltip>
          </div>
        </div>

        {selectedId && scan.nodes[selectedId] && (
          <InspectionDrawer
            scan={scan}
            nodeId={selectedId}
            deviceOverrides={deviceOverrides}
            onSetDeviceOverride={handleSetDeviceOverride}
            onClearDeviceOverride={handleClearDeviceOverride}
            onClose={() => handleSelectNodeWithFocus(null)}
            onJumpToNode={handleJumpToNode}
          />
        )}
      </main>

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
