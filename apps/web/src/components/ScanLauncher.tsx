import { useEffect, useMemo, useRef, useState } from 'react';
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

  // Paste state (kept intact on parse error!)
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
      // Auto-select unprivileged profile if raw sockets unavailable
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
    // Guard file.size > 25 MB BEFORE calling file.text()!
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
      // Intentionally keep pasteText intact so user can edit or switch format!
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
        'Selected profile requires raw socket privileges (CAP_NET_RAW). Use an unprivileged profile or run the offline sudo command below.',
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
      setTimeout(() => setCopiedCmd(false), 1500);
    }
  };

  const liveDisabled = !capabilities?.nmapAvailable || Boolean(capError) || isLiveScanRunning;
  const profileBlocked = selectedProfile.requiresRaw && !capabilities?.rawPrivileged;

  const card = (
    <div className="w-full max-w-2xl overflow-hidden rounded-2xl border border-[#2a3a63] bg-[#11182c] text-slate-200 shadow-2xl">
      {/* Header */}
      <div className="flex items-center justify-between border-b border-[#253357] px-5 py-4">
        <div>
          <h1 className="text-base font-semibold tracking-tight text-slate-100">
            {mode === 'empty' ? 'HopRadar' : 'Load Scan'}
          </h1>
          <p className="text-xs text-slate-400">
            {mode === 'empty'
              ? 'Load an Nmap scan or run a curated live discovery to map hop & latency topology.'
              : 'Loading a new scan replaces the active topology immediately.'}
          </p>
        </div>
        {mode === 'modal' && onClose && (
          <button
            type="button"
            onClick={onClose}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-[#1e2a4a] hover:text-slate-100"
            aria-label="Close launcher"
          >
            ✕
          </button>
        )}
      </div>

      {/* Tabs */}
      <div className="grid grid-cols-4 border-b border-[#253357] bg-[#0e1528] text-xs font-medium">
        {(
          [
            ['sample', 'Sample Scan'],
            ['upload', 'Upload XML'],
            ['paste', 'Paste Output'],
            ['live', 'Live Scan'],
          ] as Array<[LauncherTab, string]>
        ).map(([id, label]) => (
          <button
            key={id}
            type="button"
            onClick={() => {
              setTab(id);
              setError(null);
            }}
            className={`border-b-2 py-2.5 transition-colors ${
              tab === id
                ? 'border-sky-400 bg-[#11182c] text-sky-200'
                : 'border-transparent text-slate-400 hover:text-slate-200'
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {/* Body */}
      <div className="p-5 text-xs">
        {error && (
          <div className="mb-4 rounded-lg border border-rose-500/45 bg-rose-500/10 px-3 py-2 text-rose-200">
            {error}
            {hasActiveScan && (
              <span className="ml-1 text-rose-300/80">(Active scan kept intact.)</span>
            )}
          </div>
        )}

        {/* Tab 1: Load Sample Scan */}
        {tab === 'sample' && (
          <div className="space-y-4">
            <div className="rounded-xl border border-[#253357] bg-[#18223d]/55 p-4">
              <div className="font-semibold text-slate-100">Built-in Sample Scan</div>
              <p className="mt-1 leading-relaxed text-slate-400">
                Parses the bundled anonymized Nmap 7.98 XML sample through{' '}
                <code className="mono rounded bg-[#0b1020] px-1 py-0.5 text-sky-300">
                  parseScan()
                </code>{' '}
                to explore Hop-Count rings, Latency Radar, filters, inspection, and SVG/PNG export
                without needing network access or elevated privileges.
              </p>
              <button
                type="button"
                onClick={handleLoadSample}
                className="mt-4 rounded-lg bg-sky-500 px-4 py-2 font-semibold text-slate-950 hover:bg-sky-400"
              >
                Load Sample Scan
              </button>
            </div>
          </div>
        )}

        {/* Tab 2: Upload XML */}
        {tab === 'upload' && (
          <div>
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
              className={`flex cursor-pointer flex-col items-center justify-center rounded-xl border-2 border-dashed px-6 py-10 text-center transition-colors ${
                isDragging
                  ? 'border-sky-400 bg-sky-500/10'
                  : 'border-[#334674] bg-[#0b1020]/60 hover:border-sky-500/60'
              }`}
            >
              <div className="text-sm font-semibold text-slate-100">
                Drop an Nmap XML or text output file here
              </div>
              <div className="mt-1 text-slate-400">
                or click to browse · max {MAX_MB} MB (checked before reading)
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
          </div>
        )}

        {/* Tab 3: Paste Output */}
        {tab === 'paste' && (
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <label htmlFor="hr-paste-input" className="font-medium text-slate-300">
                Paste Nmap XML (<code className="mono">-oX</code>) or normal text output
              </label>
              <select
                value={pasteFormat}
                onChange={(e) => setPasteFormat(e.target.value as InputFormat)}
                className="rounded border border-[#2d3e69] bg-[#0b1020] px-2 py-1 text-xs text-slate-200 focus:border-sky-500 focus:outline-none"
                aria-label="Input format"
              >
                <option value="auto">Auto-detect</option>
                <option value="xml">XML (-oX)</option>
                <option value="text">Normal text</option>
              </select>
            </div>
            <textarea
              id="hr-paste-input"
              rows={8}
              value={pasteText}
              onChange={(e) => setPasteText(e.target.value)}
              placeholder={'<?xml version="1.0"?>\n<nmaprun ...>'}
              className="mono w-full resize-y rounded-lg border border-[#253357] bg-[#0b1020] p-3 text-[11px] text-slate-100 placeholder-slate-600 focus:border-sky-500 focus:outline-none"
            />
            <div className="flex items-center justify-between">
              <span className="text-[11px] text-slate-500">
                Input stays intact if parsing fails so you can edit or change format.
              </span>
              <button
                type="button"
                onClick={handleParsePaste}
                className="rounded-lg bg-sky-500 px-4 py-1.5 font-semibold text-slate-950 hover:bg-sky-400"
              >
                Parse &amp; Load
              </button>
            </div>
          </div>
        )}

        {/* Tab 4: Live Scan */}
        {tab === 'live' && (
          <div className="space-y-3.5">
            {/* Capability status bar */}
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-[#253357] bg-[#0b1020] px-3 py-2">
              <div className="flex flex-wrap items-center gap-2 text-[11px]">
                {checkingCaps ? (
                  <span className="text-slate-400">Checking backend capabilities…</span>
                ) : capError ? (
                  <span className="text-amber-300">
                    Backend unreachable — offline Sample/Upload/Paste remain available.
                  </span>
                ) : capabilities && !capabilities.nmapAvailable ? (
                  <span className="text-rose-300">
                    nmap not available on backend. Live scanning is disabled.
                  </span>
                ) : capabilities ? (
                  <>
                    <span className="inline-flex items-center gap-1.5 text-teal-300">
                      <span className="h-2 w-2 rounded-full bg-teal-400" />
                      nmap {capabilities.nmapVersion ?? 'ready'}
                    </span>
                    <span
                      className={`rounded px-1.5 py-0.5 text-[10px] ${
                        capabilities.rawPrivileged
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-amber-500/15 text-amber-300'
                      }`}
                    >
                      {capabilities.rawPrivileged ? 'CAP_NET_RAW ready' : 'Unprivileged only'}
                    </span>
                  </>
                ) : (
                  <span className="text-slate-400">Capabilities not checked yet</span>
                )}
              </div>
              <button
                type="button"
                disabled={checkingCaps}
                onClick={() => void loadCapabilities(true)}
                className="rounded border border-[#2d3e69] bg-[#18223d] px-2 py-0.5 text-[11px] font-medium text-slate-200 hover:bg-[#223054] disabled:opacity-50"
              >
                {checkingCaps ? 'Checking…' : 'Re-check'}
              </button>
            </div>

            {/* Profile selection */}
            <div>
              <label htmlFor="hr-profile" className="mb-1 block text-[10px] uppercase tracking-wider text-slate-400">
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
                className="w-full rounded-lg border border-[#253357] bg-[#0b1020] px-2.5 py-1.5 text-xs text-slate-100 focus:border-sky-500 focus:outline-none"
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
              <div className="mt-1 text-[11px] text-slate-400">{selectedProfile.description}</div>
            </div>

            {/* Targets input */}
            <div>
              <label htmlFor="hr-targets" className="mb-1 block text-[10px] uppercase tracking-wider text-slate-400">
                Targets (1–16, same family, /24 IPv4 or /120 IPv6 floor)
              </label>
              <input
                id="hr-targets"
                type="text"
                value={targetsRaw}
                onChange={(e) => setTargetsRaw(e.target.value)}
                placeholder="192.168.1.0/24 or 192.168.1.1 192.168.1.10"
                className="mono w-full rounded-lg border border-[#253357] bg-[#0b1020] px-2.5 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
              />
            </div>

            {/* Safe toggles */}
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
              <label className="flex cursor-pointer items-center gap-1.5 rounded border border-[#253357] bg-[#0b1020]/60 px-2 py-1.5 text-[11px]">
                <input
                  type="checkbox"
                  checked={noDns}
                  onChange={(e) => setNoDns(e.target.checked)}
                  className="rounded border-[#3b4d78] bg-[#0b1020] text-sky-500"
                />
                <span>No DNS (-n)</span>
              </label>
              <label
                className={`flex items-center gap-1.5 rounded border border-[#253357] bg-[#0b1020]/60 px-2 py-1.5 text-[11px] ${
                  selectedProfile.isPingOnly ? 'cursor-not-allowed opacity-45' : 'cursor-pointer'
                }`}
                title={
                  selectedProfile.isPingOnly
                    ? 'Disabled on -sn discovery-only profiles'
                    : 'Treat all hosts as online (-Pn)'
                }
              >
                <input
                  type="checkbox"
                  disabled={selectedProfile.isPingOnly}
                  checked={selectedProfile.isPingOnly ? false : skipDiscovery}
                  onChange={(e) => setSkipDiscovery(e.target.checked)}
                  className="rounded border-[#3b4d78] bg-[#0b1020] text-sky-500"
                />
                <span>Skip disc (-Pn)</span>
              </label>
              <label className="flex cursor-pointer items-center gap-1.5 rounded border border-[#253357] bg-[#0b1020]/60 px-2 py-1.5 text-[11px]">
                <input
                  type="checkbox"
                  checked={ipv6}
                  onChange={(e) => setIpv6(e.target.checked)}
                  className="rounded border-[#3b4d78] bg-[#0b1020] text-sky-500"
                />
                <span>IPv6 (-6)</span>
              </label>
              <select
                value={timing}
                onChange={(e) => setTiming(e.target.value as ScanTiming)}
                className="mono rounded border border-[#253357] bg-[#0b1020] px-2 py-1 text-[11px] text-slate-200 focus:border-sky-500 focus:outline-none"
                aria-label="Scan timing template"
              >
                <option value="T3">-T3 (Normal)</option>
                <option value="T4">-T4 (Aggressive)</option>
              </select>
            </div>

            {/* Privilege guidance (when unprivileged) & copyable offline command */}
            <div
              className={`space-y-2 rounded-lg border p-3 text-[11px] ${
                capabilities && !capabilities.rawPrivileged
                  ? 'border-amber-500/35 bg-amber-950/30 text-amber-100'
                  : 'border-[#253357] bg-[#0b1020]/60 text-slate-300'
              }`}
            >
              {capabilities && !capabilities.rawPrivileged ? (
                <>
                  <div className="font-semibold text-amber-200">
                    Raw sockets (CAP_NET_RAW) not enabled
                  </div>
                  <p className="text-amber-100/80">
                    HopRadar never runs <code className="mono">sudo</code> automatically or silently
                    downgrades <code className="mono">--traceroute</code>. To enable live raw-socket
                    scans, run the backend via <code className="mono">systemd</code> with{' '}
                    <code className="mono rounded bg-black/30 px-1">
                      AmbientCapabilities=CAP_NET_RAW
                    </code>{' '}
                    (preferred over world-executable <code className="mono">setcap</code>), or run
                    the offline command below and upload <code className="mono">scan.xml</code>:
                  </p>
                </>
              ) : (
                <div className="font-medium text-slate-300">
                  Offline sample command (generate XML to upload anytime)
                </div>
              )}
              <div className="flex items-center gap-2 rounded bg-[#0b1020] p-2">
                <code className="mono flex-1 overflow-x-auto whitespace-nowrap text-[10px] text-sky-200">
                  {offlineCmd}
                </code>
                <button
                  type="button"
                  onClick={handleCopyCmd}
                  className="shrink-0 rounded border border-[#2d3e69] bg-[#18223d] px-2 py-0.5 text-[10px] font-medium text-slate-200 hover:bg-[#223054]"
                >
                  {copiedCmd ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>

            <div className="flex items-center justify-between pt-1">
              <span className="text-[11px] text-slate-500">
                {isLiveScanRunning
                  ? 'Another live scan is already running.'
                  : 'Loopback-only backend · zero disk persistence'}
              </span>
              <button
                type="button"
                disabled={liveDisabled || profileBlocked || startingLive}
                onClick={() => void handleStartLive()}
                className="rounded-lg bg-sky-500 px-4 py-1.5 font-semibold text-slate-950 hover:bg-sky-400 disabled:cursor-not-allowed disabled:opacity-45"
              >
                {startingLive ? 'Starting…' : 'Start Live Scan'}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );

  if (mode === 'empty') {
    return (
      <div className="flex h-full w-full items-center justify-center bg-[#0b1020] p-6">
        {card}
      </div>
    );
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 backdrop-blur-sm"
      onClick={(e) => {
        if (e.target === e.currentTarget) onClose?.();
      }}
    >
      {card}
    </div>
  );
}
