import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ActivityIcon,
  CheckIcon,
  ClipboardPasteIcon,
  CopyIcon,
  FileCode2Icon,
  PlayIcon,
  RadarIcon,
  RefreshCwIcon,
  ShieldAlertIcon,
  TerminalIcon,
  UploadCloudIcon,
  WaypointsIcon,
  XIcon,
} from 'lucide-react';
import {
  DEFAULT_MAX_INPUT_BYTES,
  parseScan,
  type InputFormat,
  type ParseWarning,
  type Scan,
} from '@hop-radar/parser';
import { SAMPLE_SCAN_XML } from '@hop-radar/parser/sample';
import {
  buildOfflineNmapCommand,
  CURATED_PROFILES,
  fetchCapabilities,
  startLiveScan,
  validateLiveTargets,
  type CapabilitiesResponse,
  type LiveScanInfo,
  type ProfileId,
  type ScanTiming,
} from '@/lib/api';
import { copyToClipboard } from '@/lib/format';
import { createDefaultFilters, evaluateFilters } from '@/lib/filters';
import { computeLayout } from '@/lib/layout';
import { cn } from '@/lib/utils';
import { RadarCanvas } from './RadarCanvas.tsx';
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card } from '@/components/ui/card';
import { Checkbox } from '@/components/ui/checkbox';
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog';
import { Field, FieldDescription, FieldGroup, FieldLabel } from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Spinner } from '@/components/ui/spinner';
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs';
import { Textarea } from '@/components/ui/textarea';
import { toast } from '@/components/ui/toast';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';

export type LauncherTab = 'sample' | 'upload' | 'paste' | 'live';

export interface ScanLauncherProps {
  mode: 'empty' | 'modal';
  hasActiveScan: boolean;
  isLiveScanRunning: boolean;
  onScanLoaded: (scan: Scan, warnings: ParseWarning[], sourceLabel: string) => void;
  onLiveScanStarted: (info: LiveScanInfo) => void;
  onClose?: () => void;
}

const EMPTY_SEARCH_MATCH_IDS = new Set<string>();
const EMPTY_DEVICE_OVERRIDES = {};
const NOOP_SELECT_NODE = () => {};

const MAX_MB = Math.round(DEFAULT_MAX_INPUT_BYTES / (1024 * 1024));

const PASTE_FORMAT_ITEMS: Array<{ value: InputFormat; label: string }> = [
  { value: 'auto', label: 'Auto-detect' },
  { value: 'xml', label: 'XML (-oX)' },
  { value: 'text', label: 'Normal text' },
];

const TIMING_ITEMS: Array<{ value: ScanTiming; label: string }> = [
  { value: 'T3', label: '-T3 Normal' },
  { value: 'T4', label: '-T4 Fast' },
];

export function ScanLauncher({
  mode,
  hasActiveScan,
  isLiveScanRunning,
  onScanLoaded,
  onLiveScanStarted,
  onClose,
}: ScanLauncherProps) {
  const [tab, setTab] = useState<LauncherTab>('sample');
  const [error, setError] = useState<string | null>(null);
  const [isDragging, setIsDragging] = useState(false);
  const [pendingReplaceAction, setPendingReplaceAction] = useState<(() => void) | null>(null);

  // Paste state
  const [pasteText, setPasteText] = useState('');
  const [pasteFormat, setPasteFormat] = useState<InputFormat>('auto');

  // Live scan state
  const [capabilities, setCapabilities] = useState<CapabilitiesResponse | null>(null);
  const [capError, setCapError] = useState<string | null>(null);
  const [checkingCaps, setCheckingCaps] = useState(false);
  const [profileId, setProfileId] = useState<ProfileId>('ping-trace');
  const [targetsRaw, setTargetsRaw] = useState('192.168.1.0/24');
  const [noDns, setNoDns] = useState(false);
  const [skipDiscovery, setSkipDiscovery] = useState(false);
  const [includeUpstream, setIncludeUpstream] = useState(false);
  const [timing, setTiming] = useState<ScanTiming>('T3');
  const [ipv6, setIpv6] = useState(false);
  const [startingLive, setStartingLive] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const selectedProfile = useMemo(
    () => CURATED_PROFILES.find((p) => p.id === profileId) ?? CURATED_PROFILES[0],
    [profileId],
  );

  const samplePreview = useMemo(() => {
    if (mode !== 'empty') return null;
    const result = parseScan(SAMPLE_SCAN_XML, { format: 'xml' });
    if (!result.ok) return null;
    const scan = result.scan;
    const filterEval = evaluateFilters(scan, createDefaultFilters());
    const layout = computeLayout(scan, {
      mode: 'hop',
      latencyScale: 'log',
      useP95Cap: false,
      nodeStyle: 'icons',
    });
    let routers = 0;
    let silentHops = 0;
    for (const id of scan.nodeOrder) {
      const node = scan.nodes[id];
      if (!node) continue;
      if (node.roles.transitRouter) routers += 1;
      if (node.roles.silentHop) silentHops += 1;
    }
    const loops = Object.values(scan.edges).filter((e) => e.kind === 'loop' || e.hasLoop).length;
    return {
      scan,
      filterEval,
      layout,
      stats: {
        nodes: scan.nodeOrder.length,
        routers,
        silentHops,
        loops,
      },
    };
  }, [mode]);

  const profileItems = useMemo(
    () =>
      CURATED_PROFILES.map((p) => {
        const unavail = p.requiresRaw && capabilities !== null && !capabilities.rawPrivileged;
        return {
          value: p.id,
          label: `${p.label}${p.requiresRaw ? ' [raw]' : ' [unprivileged]'}${unavail ? ' (needs CAP_NET_RAW)' : ''}`,
        };
      }),
    [capabilities],
  );

  const offlineCmd = useMemo(
    () =>
      buildOfflineNmapCommand(profileId, targetsRaw, {
        noDns,
        skipDiscovery: selectedProfile.isPingOnly ? false : skipDiscovery,
        includeUpstream,
        timing,
        ipv6,
      }),
    [profileId, targetsRaw, noDns, skipDiscovery, includeUpstream, selectedProfile.isPingOnly, timing, ipv6],
  );

  const loadCapabilities = async (refresh: boolean) => {
    setCheckingCaps(true);
    setCapError(null);
    const res = await fetchCapabilities(refresh);
    setCheckingCaps(false);
    if (res.ok) {
      setCapabilities(res.data);
      if (res.data.nmapAvailable && !res.data.rawPrivileged) {
        setProfileId((cur) => {
          const meta = CURATED_PROFILES.find((p) => p.id === cur);
          return meta?.requiresRaw ? 'unpriv-discovery' : cur;
        });
      }
    } else {
      setCapabilities(null);
      setCapError(res.error.message);
    }
  };

  useEffect(() => {
    if (tab === 'live' && !capabilities && !capError && !checkingCaps) {
      void loadCapabilities(false);
    }
  }, [tab]);

  const runWithLiveConfirm = (action: () => void) => {
    if (!isLiveScanRunning) {
      action();
      return;
    }
    setPendingReplaceAction(() => action);
  };

  const handleLoadSample = () => {
    setError(null);
    runWithLiveConfirm(() => {
      const result = parseScan(SAMPLE_SCAN_XML, { format: 'xml' });
      if (!result.ok) {
        setError(`${result.error.code}: ${result.error.message}`);
        return;
      }
      onScanLoaded(result.scan, result.warnings, 'Sample Scan');
    });
  };

  const handleFile = async (file: File) => {
    setError(null);
    if (file.size > DEFAULT_MAX_INPUT_BYTES) {
      setError(
        `File "${file.name}" is ${(file.size / (1024 * 1024)).toFixed(1)} MB, which exceeds the ${MAX_MB} MB limit.`,
      );
      return;
    }
    runWithLiveConfirm(() => {
      void (async () => {
        try {
          const content = await file.text();
          const result = parseScan(content, { format: 'auto' });
          if (!result.ok) {
            setError(`${result.error.code}: ${result.error.message}`);
            return;
          }
          onScanLoaded(result.scan, result.warnings, file.name);
        } catch (err) {
          setError(err instanceof Error ? err.message : 'Failed to read selected file.');
        }
      })();
    });
  };

  const handleParsePaste = () => {
    setError(null);
    if (!pasteText.trim()) {
      setError('Paste Nmap XML (-oX) or normal text output first.');
      return;
    }
    runWithLiveConfirm(() => {
      const result = parseScan(pasteText, { format: pasteFormat });
      if (!result.ok) {
        setError(`${result.error.code}: ${result.error.message}`);
        return;
      }
      onScanLoaded(result.scan, result.warnings, 'Pasted Output');
    });
  };

  const handleStartLive = async () => {
    setError(null);
    if (!capabilities?.nmapAvailable) {
      setError('Live scanning is unavailable because nmap was not detected on the backend.');
      return;
    }
    if (selectedProfile.requiresRaw && !capabilities.rawPrivileged) {
      setError(
        'Selected profile requires raw socket privileges (CAP_NET_RAW). Use an unprivileged profile or run the offline command below.',
      );
      return;
    }
    const targetCheck = validateLiveTargets(targetsRaw, ipv6);
    if (!targetCheck.ok) {
      setError(targetCheck.error);
      return;
    }
    setStartingLive(true);
    const res = await startLiveScan({
      profileId,
      targets: targetCheck.targets,
      noDns,
      skipDiscovery: selectedProfile.isPingOnly ? false : skipDiscovery,
      includeUpstream: selectedProfile.supportsUpstream ? includeUpstream : false,
      timing,
      ipv6,
    });
    setStartingLive(false);
    if (!res.ok) {
      setError(`${res.error.code}: ${res.error.message}`);
      return;
    }
    onLiveScanStarted(res.data);
    onClose?.();
  };

  const handleCopyCmd = async () => {
    const ok = await copyToClipboard(offlineCmd);
    if (ok) {
      setCopiedCmd(true);
      toast.add({
        title: 'Command copied',
        description: 'Run it in your terminal to generate scan.xml.',
        type: 'success',
        timeout: 2200,
      });
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => setCopiedCmd(false), 1500);
    } else {
      toast.add({
        title: 'Copy failed',
        description: 'Clipboard permission denied.',
        type: 'error',
      });
    }
  };

  const liveDisabled = !capabilities?.nmapAvailable || Boolean(capError) || isLiveScanRunning;
  const profileBlocked = selectedProfile.requiresRaw && !capabilities?.rawPrivileged;

  const content = (
    <div className="flex flex-col">
      {/* Header */}
      <div className="flex items-start justify-between gap-4 px-6 pt-6 pb-4">
        <div className="flex items-start gap-3">
          <div
            className={cn(
              'flex shrink-0 items-center justify-center rounded-lg border border-border bg-muted text-foreground',
              mode === 'empty' ? 'size-10' : 'size-9',
            )}
          >
            <RadarIcon className={cn(mode === 'empty' ? 'size-5' : 'size-4.5', 'text-info')} aria-hidden="true" />
          </div>
          <div>
            {mode === 'empty' ? (
              <h1 translate="no" className="text-xl font-semibold leading-tight tracking-tight text-foreground">
                HopRadar
              </h1>
            ) : (
              <DialogTitle className="text-base font-semibold leading-tight tracking-tight">
                Load a scan
              </DialogTitle>
            )}
            {mode === 'empty' ? (
              <p className="mt-1 text-xs text-muted-foreground">
                Visualize Nmap network topology by hop count and round-trip latency.
              </p>
            ) : (
              <DialogDescription className="mt-1 text-xs">
                Replacing the active scan resets filters and selection.
              </DialogDescription>
            )}
          </div>
        </div>
        {mode === 'modal' && onClose && (
          <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="Close launcher">
            <XIcon />
          </Button>
        )}
      </div>

      {/* Tabs */}
      <Tabs
        value={tab}
        onValueChange={(next) => {
          setTab(next as LauncherTab);
          setError(null);
        }}
        className="gap-0"
      >
        <div className="px-6">
          <TabsList className="grid h-auto w-full grid-cols-2 gap-1 sm:grid-cols-4">
            <TabsTrigger value="sample" className="h-8 text-xs">
              <WaypointsIcon data-icon="inline-start" aria-hidden="true" />
              Sample
            </TabsTrigger>
            <TabsTrigger value="upload" className="h-8 text-xs">
              <UploadCloudIcon data-icon="inline-start" aria-hidden="true" />
              Upload XML
            </TabsTrigger>
            <TabsTrigger value="paste" className="h-8 text-xs">
              <ClipboardPasteIcon data-icon="inline-start" aria-hidden="true" />
              Paste output
            </TabsTrigger>
            <TabsTrigger value="live" className="h-8 text-xs">
              <ActivityIcon data-icon="inline-start" aria-hidden="true" />
              Live scan
            </TabsTrigger>
          </TabsList>
        </div>

        <div className="p-6 text-xs">
          {error && (
            <Alert variant="destructive" className="mb-4">
              <ShieldAlertIcon aria-hidden="true" />
              <AlertDescription className="text-xs leading-relaxed">
                {error}
                {hasActiveScan && ' (Active scan kept intact.)'}
              </AlertDescription>
            </Alert>
          )}

          {/* Tab 1: Sample */}
          <TabsContent value="sample" className="flex flex-col gap-4">
            <div className="rounded-lg border border-border bg-muted/40 p-4">
              <div className="flex items-center gap-2 text-sm font-medium text-foreground">
                <FileCode2Icon className="size-4 text-info" aria-hidden="true" />
                Built-in sample topology
              </div>
              <p className="mt-1.5 text-xs leading-relaxed text-muted-foreground">
                Explore an anonymized LAN + WAN Nmap scan immediately — no{' '}
                <code translate="no" className="mono rounded-sm bg-background px-1.5 py-0.5 text-[11px] text-foreground">
                  nmap
                </code>{' '}
                installation or root privileges required.
              </p>
              <div className="mt-4 flex flex-wrap items-center gap-2">
                <Button variant="default" size="lg" onClick={handleLoadSample}>
                  <PlayIcon data-icon="inline-start" aria-hidden="true" />
                  Load sample scan
                </Button>
                <Button variant="outline" size="lg" onClick={() => setTab('upload')}>
                  Upload your own XML
                </Button>
              </div>
            </div>
            {samplePreview && (
              <div className="mono flex flex-wrap items-center gap-x-2.5 gap-y-1 px-1 text-[11px] text-muted-foreground tabular-nums">
                <span>{samplePreview.stats.nodes} nodes</span>
                <span aria-hidden="true">·</span>
                <span>
                  {samplePreview.stats.routers} router{samplePreview.stats.routers === 1 ? '' : 's'}
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  {samplePreview.stats.silentHops} silent hop{samplePreview.stats.silentHops === 1 ? '' : 's'}
                </span>
                {samplePreview.stats.loops > 0 && (
                  <>
                    <span aria-hidden="true">·</span>
                    <span className="text-orange">
                      {samplePreview.stats.loops} routing loop{samplePreview.stats.loops === 1 ? '' : 's'}
                    </span>
                  </>
                )}
              </div>
            )}
          </TabsContent>

          {/* Tab 2: Upload */}
          <TabsContent value="upload">
            <button
              type="button"
              aria-label={`Upload Nmap XML or text output file, maximum ${MAX_MB} MB`}
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={(e) => {
                e.preventDefault();
                setIsDragging(false);
                const file = e.dataTransfer.files?.[0];
                if (file) void handleFile(file);
              }}
              onClick={() => fileInputRef.current?.click()}
              className={cn(
                'flex w-full cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-12 text-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                isDragging
                  ? 'border-info-border bg-info-muted'
                  : 'border-border bg-muted/40 hover:border-muted-foreground/60 hover:bg-muted/60',
              )}
            >
              <div className="mb-3 flex size-10 items-center justify-center rounded-full border border-border bg-background text-muted-foreground">
                <UploadCloudIcon className="size-5" aria-hidden="true" />
              </div>
              <div className="text-sm font-medium text-foreground">
                Drop your Nmap XML or text file here
              </div>
              <div className="mt-1.5 text-xs text-muted-foreground">
                or click to browse · supports <code translate="no" className="mono">.xml</code>,{' '}
                <code translate="no" className="mono">.nmap</code>,{' '}
                <code translate="no" className="mono">.txt</code> up to{' '}
                <span className="tabular-nums">{MAX_MB}</span> MB
              </div>
            </button>
            <input
              ref={fileInputRef}
              type="file"
              accept=".xml,.nmap,.txt,text/xml,application/xml,text/plain"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                e.target.value = '';
                if (file) void handleFile(file);
              }}
            />
          </TabsContent>

          {/* Tab 3: Paste */}
          <TabsContent value="paste">
            <FieldGroup className="gap-3">
              <div className="flex items-center justify-between gap-2">
                <FieldLabel htmlFor="hr-paste-input" className="text-xs font-medium text-foreground">
                  Paste Nmap output
                </FieldLabel>
                <Select
                  items={PASTE_FORMAT_ITEMS}
                  value={pasteFormat}
                  onValueChange={(v) => {
                    if (v) setPasteFormat(v as InputFormat);
                  }}
                >
                  <SelectTrigger aria-label="Input format" className="w-36 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {PASTE_FORMAT_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value} className="text-xs">
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </div>
              <Textarea
                id="hr-paste-input"
                name="nmap-paste-output"
                autoComplete="off"
                spellCheck={false}
                rows={8}
                value={pasteText}
                onChange={(e) => setPasteText(e.target.value)}
                placeholder={'<?xml version="1.0"?>\n<nmaprun …>'}
                className="mono resize-y text-xs"
              />
              <div className="flex items-center justify-between gap-2">
                <span className="text-[11px] text-muted-foreground">
                  Your text stays intact if parsing fails.
                </span>
                <Button variant="default" onClick={handleParsePaste}>
                  Parse &amp; load
                </Button>
              </div>
            </FieldGroup>
          </TabsContent>

          {/* Tab 4: Live Scan */}
          <TabsContent value="live">
            <FieldGroup className="gap-4">
              {/* Capabilities status */}
              <div
                aria-live="polite"
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/40 p-3"
              >
                <div className="flex flex-wrap items-center gap-2 text-[11px]">
                  {checkingCaps ? (
                    <span className="flex items-center gap-1.5 text-muted-foreground">
                      <Spinner className="size-3.5" aria-hidden="true" />
                      Checking backend capabilities…
                    </span>
                  ) : capError ? (
                    <span className="text-warning">
                      Backend unreachable — offline tabs remain available.
                    </span>
                  ) : capabilities && !capabilities.nmapAvailable ? (
                    <span className="text-destructive">
                      nmap not detected on backend.
                    </span>
                  ) : capabilities ? (
                    <>
                      <Badge variant="success">
                        <span className="size-1.5 rounded-full bg-success" />
                        nmap {capabilities.nmapVersion ?? 'ready'}
                      </Badge>
                      <Badge variant={capabilities.rawPrivileged ? 'success' : 'warning'}>
                        {capabilities.rawPrivileged ? 'CAP_NET_RAW ready' : 'Unprivileged only'}
                      </Badge>
                    </>
                  ) : (
                    <span className="text-muted-foreground">Capabilities not checked</span>
                  )}
                </div>
                <Button
                  variant="ghost"
                  size="sm"
                  disabled={checkingCaps}
                  onClick={() => void loadCapabilities(true)}
                >
                  <RefreshCwIcon
                    data-icon="inline-start"
                    className={cn(checkingCaps && 'animate-spin')}
                    aria-hidden="true"
                  />
                  Re-check
                </Button>
              </div>

              {/* Profile */}
              <Field className="gap-1.5">
                <FieldLabel htmlFor="hr-profile" className="text-[11px] font-medium text-muted-foreground">
                  Scan profile
                </FieldLabel>
                <Select
                  items={profileItems}
                  value={profileId}
                  onValueChange={(val) => {
                    if (!val) return;
                    const next = val as ProfileId;
                    setProfileId(next);
                    const meta = CURATED_PROFILES.find((p) => p.id === next);
                    if (meta?.isPingOnly) setSkipDiscovery(false);
                  }}
                >
                  <SelectTrigger id="hr-profile" className="w-full text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {profileItems.map((item) => (
                        <SelectItem key={item.value} value={item.value} className="text-xs">
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
                <FieldDescription className="text-[11px]">
                  {selectedProfile.description}
                </FieldDescription>
              </Field>

              {/* Targets */}
              <Field className="gap-1.5">
                <FieldLabel htmlFor="hr-targets" className="text-[11px] font-medium text-muted-foreground">
                  Targets (1–16, /24 IPv4 or /120 IPv6 floor)
                </FieldLabel>
                <Input
                  id="hr-targets"
                  name="live-scan-targets"
                  autoComplete="off"
                  spellCheck={false}
                  value={targetsRaw}
                  onChange={(e) => setTargetsRaw(e.target.value)}
                  placeholder="192.168.1.0/24 or 192.168.1.1 192.168.1.10…"
                  className="mono text-xs"
                />
              </Field>

              {/* Toggles */}
              <div className="flex flex-col gap-2">
                <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
                  <Field orientation="horizontal" className="h-8 gap-2 rounded-md border border-border bg-muted/40 px-2.5">
                    <Checkbox
                      id="hr-live-nodns"
                      checked={noDns}
                      onCheckedChange={(c) => setNoDns(Boolean(c))}
                    />
                    <FieldLabel htmlFor="hr-live-nodns" className="text-[11px] font-normal text-foreground">
                      No DNS
                    </FieldLabel>
                  </Field>
                  <Field
                    orientation="horizontal"
                    data-disabled={selectedProfile.isPingOnly || undefined}
                    className="h-8 gap-2 rounded-md border border-border bg-muted/40 px-2.5"
                  >
                    <Checkbox
                      id="hr-live-pn"
                      disabled={selectedProfile.isPingOnly}
                      checked={selectedProfile.isPingOnly ? false : skipDiscovery}
                      onCheckedChange={(c) => setSkipDiscovery(Boolean(c))}
                    />
                    <FieldLabel htmlFor="hr-live-pn" className="text-[11px] font-normal text-foreground">
                      Skip -Pn
                    </FieldLabel>
                  </Field>
                  <Field orientation="horizontal" className="h-8 gap-2 rounded-md border border-border bg-muted/40 px-2.5">
                    <Checkbox
                      id="hr-live-ipv6"
                      checked={ipv6}
                      onCheckedChange={(c) => setIpv6(Boolean(c))}
                    />
                    <FieldLabel htmlFor="hr-live-ipv6" className="text-[11px] font-normal text-foreground">
                      IPv6 (-6)
                    </FieldLabel>
                  </Field>
                  <Select
                    items={TIMING_ITEMS}
                    value={timing}
                    onValueChange={(v) => {
                      if (v) setTiming(v as ScanTiming);
                    }}
                  >
                    <SelectTrigger aria-label="Scan timing template" className="mono w-full text-[11px]">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      <SelectGroup>
                        {TIMING_ITEMS.map((item) => (
                          <SelectItem key={item.value} value={item.value} className="mono text-[11px]">
                            {item.label}
                          </SelectItem>
                        ))}
                      </SelectGroup>
                    </SelectContent>
                  </Select>
                </div>

                <FieldDescription className="px-1 text-[11px]">
                  {selectedProfile.isPingOnly
                    ? 'Skip -Pn is disabled on -sn discovery-only profiles.'
                    : 'Skip -Pn treats all targets as online during port scans.'}
                </FieldDescription>

                <div className="flex flex-col gap-1">
                  <Tooltip>
                    <TooltipTrigger render={<div className="w-full" />}>
                      <Field
                        orientation="horizontal"
                        className="h-8 justify-between gap-2 rounded-md border border-border bg-muted/40 px-2.5"
                      >
                        <div className="flex items-center gap-2">
                          <Checkbox
                            id="hr-live-upstream"
                            checked={includeUpstream}
                            onCheckedChange={(c) => setIncludeUpstream(Boolean(c))}
                          />
                          <FieldLabel htmlFor="hr-live-upstream" className="text-[11px] font-normal text-foreground">
                            Include upstream path
                          </FieldLabel>
                        </div>
                        <span translate="no" className="mono text-[10px] text-muted-foreground">
                          {ipv6 ? '2606:4700::1111, 2001:4860::8888' : '1.1.1.1, 8.8.8.8'}
                        </span>
                      </Field>
                    </TooltipTrigger>
                    <TooltipContent>
                      {ipv6
                        ? 'Appends 2606:4700:4700::1111 & 2001:4860:4860::8888 to trace your router, upstream hops, and ISP path'
                        : 'Appends 1.1.1.1 & 8.8.8.8 to trace your router, double-NAT, CGNAT, and ISP path'}
                    </TooltipContent>
                  </Tooltip>
                  {includeUpstream && !selectedProfile.supportsUpstream && (
                    <p className="px-1 text-[10px] text-warning">
                      Added to the offline command below only — live upstream tracing requires a{' '}
                      <code translate="no" className="mono">--traceroute</code> profile (
                      <code translate="no" className="mono">CAP_NET_RAW</code>).
                    </p>
                  )}
                </div>
              </div>

              {/* Offline command */}
              <Alert
                variant={capabilities && !capabilities.rawPrivileged ? 'warning' : 'default'}
                className="flex flex-col gap-2 p-3 text-[11px]"
              >
                <div className="flex items-center gap-2 font-medium text-foreground">
                  <TerminalIcon className="size-3.5" aria-hidden="true" />
                  <AlertTitle className="text-[11px]">
                    {capabilities && !capabilities.rawPrivileged
                      ? 'Raw sockets (CAP_NET_RAW) not enabled'
                      : 'Run offline and upload XML'}
                  </AlertTitle>
                </div>
                {capabilities && !capabilities.rawPrivileged && (
                  <AlertDescription className="text-[11px] leading-relaxed">
                    HopRadar never runs <code translate="no" className="mono">sudo</code> automatically. Run the
                    command below in your terminal and upload <code translate="no" className="mono">scan.xml</code>.
                  </AlertDescription>
                )}
                <AlertDescription className="text-[11px] leading-relaxed text-muted-foreground">
                  Uses{' '}
                  <code translate="no" className="mono text-foreground">
                    {profileId === 'service-trace'
                      ? '-sS -sV --top-ports 100 --traceroute'
                      : '-sS -sV -O --top-ports 100 --traceroute'}
                  </code>
                  {includeUpstream && (
                    <>
                      {' '}plus upstream trace targets (
                      <code translate="no" className="mono text-foreground">
                        {ipv6 ? '2606:4700:4700::1111 2001:4860:4860::8888' : '1.1.1.1 8.8.8.8'}
                      </code>
                      )
                    </>
                  )}{' '}
                  so device classification, app detection, CPEs, and HTTP/TLS/SSH/RTSP enrichment have full data.
                </AlertDescription>
                <div className="flex items-center gap-2 rounded-md border border-border bg-background p-2">
                  <code
                    translate="no"
                    className="mono flex-1 overflow-x-auto whitespace-nowrap text-[11px] text-info"
                  >
                    {offlineCmd}
                  </code>
                  <Button variant="secondary" size="sm" onClick={() => void handleCopyCmd()}>
                    {copiedCmd ? (
                      <CheckIcon data-icon="inline-start" className="text-success" aria-hidden="true" />
                    ) : (
                      <CopyIcon data-icon="inline-start" aria-hidden="true" />
                    )}
                    {copiedCmd ? 'Copied' : 'Copy'}
                  </Button>
                </div>
              </Alert>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                <span className="text-[11px] text-muted-foreground">
                  {isLiveScanRunning
                    ? 'A live scan is already running.'
                    : 'Loopback-only · zero disk persistence'}
                </span>
                <Button
                  variant="default"
                  disabled={liveDisabled || profileBlocked || startingLive}
                  onClick={() => void handleStartLive()}
                >
                  {startingLive ? (
                    <Spinner data-icon="inline-start" aria-hidden="true" />
                  ) : (
                    <PlayIcon data-icon="inline-start" aria-hidden="true" />
                  )}
                  {startingLive ? 'Starting…' : 'Start Live Scan'}
                </Button>
              </div>
            </FieldGroup>
          </TabsContent>
        </div>
      </Tabs>

      {/* In-app replacement confirmation via AlertDialog */}
      <AlertDialog
        open={pendingReplaceAction !== null}
        onOpenChange={(open) => {
          if (!open) setPendingReplaceAction(null);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Replace Active View?</AlertDialogTitle>
            <AlertDialogDescription>
              A live scan is currently running. Load this scan anyway? The live scan will continue
              in the background.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                const fn = pendingReplaceAction;
                setPendingReplaceAction(null);
                fn?.();
              }}
            >
              Load Anyway
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );

  if (mode === 'empty') {
    return (
      <div className="bg-radar-grid relative flex h-full w-full items-center justify-center overflow-hidden bg-background p-6">
        {samplePreview && (
          <div
            aria-hidden="true"
            className="pointer-events-none absolute inset-0 select-none opacity-45"
          >
            <RadarCanvas
              scan={samplePreview.scan}
              layout={samplePreview.layout}
              filterEval={samplePreview.filterEval}
              selectedId={null}
              searchMatchIds={EMPTY_SEARCH_MATCH_IDS}
              nodeStyle="icons"
              deviceOverrides={EMPTY_DEVICE_OVERRIDES}
              onSelectNode={NOOP_SELECT_NODE}
              preview
            />
          </div>
        )}
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_center,transparent_0%,var(--background)_80%)]"
        />
        <Card className="relative z-10 w-full max-w-xl gap-0 overflow-hidden bg-card/95 py-0 shadow-2xl backdrop-blur-md">
          {content}
        </Card>
      </div>
    );
  }

  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open) onClose?.();
      }}
    >
      <DialogContent showCloseButton={false} className="gap-0 overflow-hidden p-0 sm:max-w-xl">
        {content}
      </DialogContent>
    </Dialog>
  );
}
