import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Check,
  ClipboardPaste,
  Copy,
  FileCode2,
  Play,
  Radar,
  RefreshCw,
  ShieldAlert,
  Sparkles,
  Terminal,
  UploadCloud,
  X,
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
} from '../lib/api.ts';
import { copyToClipboard } from '../lib/format.ts';
import { cn } from '../lib/utils.ts';
import { Badge } from './ui/badge.tsx';
import { Button } from './ui/button.tsx';
import { Checkbox } from './ui/checkbox.tsx';
import { Input } from './ui/input.tsx';
import { Textarea } from './ui/textarea.tsx';
import { useToast } from './ui/toast.tsx';

export type LauncherTab = 'sample' | 'upload' | 'paste' | 'live';

export interface ScanLauncherProps {
  mode: 'empty' | 'modal';
  hasActiveScan: boolean;
  isLiveScanRunning: boolean;
  onScanLoaded: (scan: Scan, warnings: ParseWarning[], sourceLabel: string) => void;
  onLiveScanStarted: (info: LiveScanInfo) => void;
  onClose?: () => void;
}

const MAX_MB = Math.round(DEFAULT_MAX_INPUT_BYTES / (1024 * 1024));

const TABS: Array<{ id: LauncherTab; label: string; icon: typeof Sparkles }> = [
  { id: 'sample', label: 'Sample', icon: Sparkles },
  { id: 'upload', label: 'Upload XML', icon: UploadCloud },
  { id: 'paste', label: 'Paste Output', icon: ClipboardPaste },
  { id: 'live', label: 'Live Scan', icon: Activity },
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
  const [timing, setTiming] = useState<ScanTiming>('T3');
  const [ipv6, setIpv6] = useState(false);
  const [startingLive, setStartingLive] = useState(false);
  const [copiedCmd, setCopiedCmd] = useState(false);

  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const { toast } = useToast();

  const selectedProfile = useMemo(
    () => CURATED_PROFILES.find((p) => p.id === profileId) ?? CURATED_PROFILES[0],
    [profileId],
  );

  const offlineCmd = useMemo(
    () => buildOfflineNmapCommand(profileId, targetsRaw, { noDns, skipDiscovery, timing, ipv6 }),
    [profileId, targetsRaw, noDns, skipDiscovery, timing, ipv6],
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

  const confirmReplaceIfLive = (): boolean => {
    if (!isLiveScanRunning) return true;
    return window.confirm(
      'A live scan is currently running. Load this scan anyway? The live scan will continue in the background.',
    );
  };

  const handleLoadSample = () => {
    setError(null);
    if (!confirmReplaceIfLive()) return;
    const result = parseScan(SAMPLE_SCAN_XML, { format: 'xml' });
    if (!result.ok) {
      setError(`${result.error.code}: ${result.error.message}`);
      return;
    }
    onScanLoaded(result.scan, result.warnings, 'Sample Scan');
  };

  const handleFile = async (file: File) => {
    setError(null);
    if (file.size > DEFAULT_MAX_INPUT_BYTES) {
      setError(
        `File "${file.name}" is ${(file.size / (1024 * 1024)).toFixed(1)} MB, which exceeds the ${MAX_MB} MB limit.`,
      );
      return;
    }
    if (!confirmReplaceIfLive()) return;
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
  };

  const handleParsePaste = () => {
    setError(null);
    if (!pasteText.trim()) {
      setError('Paste Nmap XML (-oX) or normal text output first.');
      return;
    }
    if (!confirmReplaceIfLive()) return;
    const result = parseScan(pasteText, { format: pasteFormat });
    if (!result.ok) {
      setError(`${result.error.code}: ${result.error.message}`);
      return;
    }
    onScanLoaded(result.scan, result.warnings, 'Pasted Output');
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
      toast({ title: 'Command copied', description: 'Run it in your terminal to generate scan.xml.', variant: 'success', durationMs: 2200 });
      setTimeout(() => setCopiedCmd(false), 1500);
    } else {
      toast({ title: 'Copy failed', description: 'Clipboard permission denied.', variant: 'error' });
    }
  };

  const liveDisabled = !capabilities?.nmapAvailable || Boolean(capError) || isLiveScanRunning;
  const profileBlocked = selectedProfile.requiresRaw && !capabilities?.rawPrivileged;

  const card = (
    <div
      className={cn(
        'w-full max-w-xl overflow-hidden rounded-xl border border-border bg-card text-card-foreground shadow-2xl',
        mode === 'modal' && 'animate-hr-modal',
      )}
      role={mode === 'modal' ? 'dialog' : undefined}
      aria-modal={mode === 'modal' ? true : undefined}
      aria-label={mode === 'modal' ? 'Load scan' : undefined}
    >
      {/* Header */}
      <div className="flex items-start justify-between gap-4 px-6 pt-6 pb-4">
        <div className="flex items-start gap-3">
          <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-border bg-muted text-foreground">
            <Radar className="h-4.5 w-4.5 text-sky-400" />
          </div>
          <div>
            <h1 className="text-base font-semibold tracking-tight text-foreground">
              {mode === 'empty' ? 'HopRadar' : 'Load a scan'}
            </h1>
            <p className="mt-0.5 text-xs text-muted-foreground">
              {mode === 'empty'
                ? 'Visualize Nmap network topology by hop count and round-trip latency.'
                : 'Replacing the active scan resets filters and selection.'}
            </p>
          </div>
        </div>
        {mode === 'modal' && onClose && (
          <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="Close launcher">
            <X className="h-4 w-4" />
          </Button>
        )}
      </div>

      {/* Segmented Tabs */}
      <div className="px-6">
        <div
          className="grid grid-cols-4 gap-1 rounded-lg border border-border bg-muted p-1"
          role="tablist"
        >
          {TABS.map(({ id, label, icon: Icon }) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={tab === id}
              onClick={() => {
                setTab(id);
                setError(null);
              }}
              className={cn(
                'inline-flex items-center justify-center gap-1.5 rounded-md py-1.5 text-xs font-medium transition-colors cursor-pointer',
                tab === id
                  ? 'bg-background text-foreground shadow-xs'
                  : 'text-muted-foreground hover:text-foreground',
              )}
            >
              <Icon className="h-3.5 w-3.5" />
              <span className="truncate">{label}</span>
            </button>
          ))}
        </div>
      </div>

      {/* Body */}
      <div className="p-6 text-xs">
        {error && (
          <div className="mb-4 flex items-start gap-2 rounded-lg border border-rose-500/35 bg-rose-500/10 px-3 py-2.5 text-rose-200">
            <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0 text-rose-400" />
            <div className="leading-relaxed">
              {error}
              {hasActiveScan && (
                <span className="ml-1 text-rose-300/75">(Active scan kept intact.)</span>
              )}
            </div>
          </div>
        )}

        {/* Tab 1: Sample */}
        {tab === 'sample' && (
          <div className="space-y-4">
            <div className="rounded-lg border border-border bg-muted/40 p-4">
              <div className="flex items-center gap-2 font-medium text-foreground">
                <FileCode2 className="h-4 w-4 text-sky-400" />
                Built-in Sample Topology
              </div>
              <p className="mt-1.5 leading-relaxed text-muted-foreground">
                Explore an anonymized LAN + WAN Nmap scan immediately — no{' '}
                <code className="mono rounded bg-background px-1 py-0.5 text-[11px] text-foreground">
                  nmap
                </code>{' '}
                installation or root privileges required.
              </p>
              <div className="mt-4 flex flex-wrap items-center gap-2">
                <Button variant="default" size="lg" onClick={handleLoadSample}>
                  <Play className="h-3.5 w-3.5" />
                  Load Sample Scan
                </Button>
                <Button variant="outline" size="lg" onClick={() => setTab('upload')}>
                  Upload your own XML
                </Button>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-3 px-1 text-[11px] text-muted-foreground">
              <span>• Hop Count &amp; Latency modes</span>
              <span>• Click any node to inspect</span>
              <span>• SVG &amp; PNG export</span>
            </div>
          </div>
        )}

        {/* Tab 2: Upload */}
        {tab === 'upload' && (
          <div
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
              'flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-12 text-center transition-colors',
              isDragging
                ? 'border-sky-400 bg-sky-500/10'
                : 'border-border bg-muted/30 hover:border-zinc-500 hover:bg-muted/50',
            )}
          >
            <div className="mb-3 flex h-10 w-10 items-center justify-center rounded-full border border-border bg-background text-muted-foreground">
              <UploadCloud className="h-5 w-5" />
            </div>
            <div className="text-sm font-medium text-foreground">
              Drop your Nmap XML or text file here
            </div>
            <div className="mt-1 text-xs text-muted-foreground">
              or click to browse · supports <code className="mono">.xml</code>,{' '}
              <code className="mono">.nmap</code>, <code className="mono">.txt</code> up to {MAX_MB} MB
            </div>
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
          </div>
        )}

        {/* Tab 3: Paste */}
        {tab === 'paste' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <label htmlFor="hr-paste-input" className="font-medium text-foreground">
                Paste Nmap output
              </label>
              <select
                value={pasteFormat}
                onChange={(e) => setPasteFormat(e.target.value as InputFormat)}
                className="h-7 rounded-md border border-input bg-background px-2 text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
                aria-label="Input format"
              >
                <option value="auto">Auto-detect</option>
                <option value="xml">XML (-oX)</option>
                <option value="text">Normal text</option>
              </select>
            </div>
            <Textarea
              id="hr-paste-input"
              rows={8}
              value={pasteText}
              onChange={(e) => setPasteText(e.target.value)}
              placeholder={'<?xml version="1.0"?>\n<nmaprun ...>'}
              className="mono resize-y text-[11px]"
            />
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] text-muted-foreground">
                Your text stays intact if parsing fails.
              </span>
              <Button variant="default" onClick={handleParsePaste}>
                Parse &amp; Load
              </Button>
            </div>
          </div>
        )}

        {/* Tab 4: Live Scan */}
        {tab === 'live' && (
          <div className="space-y-4">
            {/* Capabilities status */}
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border bg-muted/40 px-3 py-2">
              <div className="flex flex-wrap items-center gap-2 text-[11px]">
                {checkingCaps ? (
                  <span className="text-muted-foreground">Checking backend capabilities…</span>
                ) : capError ? (
                  <span className="text-amber-300">
                    Backend unreachable — offline tabs remain available.
                  </span>
                ) : capabilities && !capabilities.nmapAvailable ? (
                  <span className="text-rose-300">
                    nmap not detected on backend.
                  </span>
                ) : capabilities ? (
                  <>
                    <Badge variant="success" className="px-2 py-0.5 text-[10px]">
                      <span className="h-1.5 w-1.5 rounded-full bg-emerald-400" />
                      nmap {capabilities.nmapVersion ?? 'ready'}
                    </Badge>
                    <Badge
                      variant={capabilities.rawPrivileged ? 'success' : 'warning'}
                      className="px-2 py-0.5 text-[10px]"
                    >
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
                className="h-6 px-2 text-[11px]"
              >
                <RefreshCw className={cn('h-3 w-3', checkingCaps && 'animate-spin')} />
                Re-check
              </Button>
            </div>

            {/* Profile */}
            <div className="space-y-1.5">
              <label htmlFor="hr-profile" className="text-[11px] font-medium text-muted-foreground">
                Scan Profile
              </label>
              <select
                id="hr-profile"
                value={profileId}
                onChange={(e) => {
                  const next = e.target.value as ProfileId;
                  setProfileId(next);
                  const meta = CURATED_PROFILES.find((p) => p.id === next);
                  if (meta?.isPingOnly) setSkipDiscovery(false);
                }}
                className="h-8 w-full rounded-md border border-input bg-background px-2.5 text-xs text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
              >
                {CURATED_PROFILES.map((p) => {
                  const unavail = p.requiresRaw && capabilities !== null && !capabilities.rawPrivileged;
                  return (
                    <option key={p.id} value={p.id}>
                      {p.label}
                      {p.requiresRaw ? ' [raw]' : ' [unprivileged]'}
                      {unavail ? ' (needs CAP_NET_RAW)' : ''}
                    </option>
                  );
                })}
              </select>
              <p className="text-[11px] text-muted-foreground">{selectedProfile.description}</p>
            </div>

            {/* Targets */}
            <div className="space-y-1.5">
              <label htmlFor="hr-targets" className="text-[11px] font-medium text-muted-foreground">
                Targets (1–16, /24 IPv4 or /120 IPv6 floor)
              </label>
              <Input
                id="hr-targets"
                value={targetsRaw}
                onChange={(e) => setTargetsRaw(e.target.value)}
                placeholder="192.168.1.0/24 or 192.168.1.1 192.168.1.10"
                className="mono"
              />
            </div>

            {/* Toggles */}
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <label className="flex cursor-pointer items-center gap-2 rounded-md border border-border bg-muted/30 px-2.5 py-1.5 text-[11px]">
                <Checkbox checked={noDns} onCheckedChange={setNoDns} />
                <span>No DNS</span>
              </label>
              <label
                className={cn(
                  'flex items-center gap-2 rounded-md border border-border bg-muted/30 px-2.5 py-1.5 text-[11px]',
                  selectedProfile.isPingOnly ? 'cursor-not-allowed opacity-45' : 'cursor-pointer',
                )}
                title={
                  selectedProfile.isPingOnly
                    ? 'Disabled on -sn discovery-only profiles'
                    : 'Treat all hosts as online (-Pn)'
                }
              >
                <Checkbox
                  disabled={selectedProfile.isPingOnly}
                  checked={selectedProfile.isPingOnly ? false : skipDiscovery}
                  onCheckedChange={setSkipDiscovery}
                />
                <span>Skip -Pn</span>
              </label>
              <label className="flex cursor-pointer items-center gap-2 rounded-md border border-border bg-muted/30 px-2.5 py-1.5 text-[11px]">
                <Checkbox checked={ipv6} onCheckedChange={setIpv6} />
                <span>IPv6 (-6)</span>
              </label>
              <select
                value={timing}
                onChange={(e) => setTiming(e.target.value as ScanTiming)}
                className="mono h-8 rounded-md border border-input bg-background px-2 text-[11px] text-foreground focus:outline-none focus:ring-1 focus:ring-ring"
                aria-label="Scan timing template"
              >
                <option value="T3">-T3 Normal</option>
                <option value="T4">-T4 Fast</option>
              </select>
            </div>

            {/* Offline command */}
            <div
              className={cn(
                'space-y-2 rounded-lg border p-3 text-[11px]',
                capabilities && !capabilities.rawPrivileged
                  ? 'border-amber-500/30 bg-amber-950/25 text-amber-100'
                  : 'border-border bg-muted/30 text-muted-foreground',
              )}
            >
              <div className="flex items-center gap-1.5 font-medium text-foreground">
                <Terminal className="h-3.5 w-3.5" />
                {capabilities && !capabilities.rawPrivileged
                  ? 'Raw sockets (CAP_NET_RAW) not enabled'
                  : 'Run offline and upload XML'}
              </div>
              {capabilities && !capabilities.rawPrivileged && (
                <p className="text-[11px] leading-relaxed text-amber-100/80">
                  HopRadar never runs <code className="mono">sudo</code> automatically. Run the
                  command below in your terminal and upload <code className="mono">scan.xml</code>.
                </p>
              )}
              <div className="flex items-center gap-2 rounded-md border border-border bg-background p-2">
                <code className="mono flex-1 overflow-x-auto whitespace-nowrap text-[10px] text-sky-300">
                  {offlineCmd}
                </code>
                <Button variant="secondary" size="sm" onClick={() => void handleCopyCmd()} className="h-6 px-2 text-[10px]">
                  {copiedCmd ? <Check className="h-3 w-3 text-emerald-400" /> : <Copy className="h-3 w-3" />}
                  {copiedCmd ? 'Copied' : 'Copy'}
                </Button>
              </div>
            </div>

            <div className="flex items-center justify-between pt-1">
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
                <Play className="h-3.5 w-3.5" />
                {startingLive ? 'Starting…' : 'Start Live Scan'}
              </Button>
            </div>
          </div>
        )}
      </div>
    </div>
  );

  if (mode === 'empty') {
    return (
      <div className="bg-radar-grid flex h-full w-full items-center justify-center bg-background p-6">
        {card}
      </div>
    );
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-xs"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose?.();
      }}
    >
      {card}
    </div>
  );
}
