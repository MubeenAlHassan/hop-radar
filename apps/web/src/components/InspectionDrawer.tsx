import { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangleIcon,
  ArrowUpRightIcon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CopyIcon,
  InfoIcon,
  XIcon,
} from 'lucide-react';
import {
  classifyNodeZone,
  computeNodeHopDeltas,
  computeTraceHopDeltas,
  identifyApplications,
  type ApplicationConfidence,
  type ClassificationConfidence,
  type DeviceCategory,
  type NetworkZone,
  type Scan,
} from '@hop-radar/parser';
import { getTraversingTargetIds } from '@/lib/filters';
import {
  DEVICE_OVERRIDE_CATEGORIES,
  getDeviceIconMeta,
} from '@/lib/deviceIcons';
import {
  getEffectiveDeviceInfo,
  type DeviceOverrideMap,
} from '@/lib/deviceOverrides';
import {
  copyToClipboard,
  formatElapsed,
  formatHopSource,
  formatRtt,
  formatRttDelta,
  formatRttSource,
  formatTimestamp,
} from '@/lib/format';
import { DARK_PALETTE, getRttTier, getTierColor, getTierLabel } from '@/lib/tokens';
import { cn } from '@/lib/utils';
import { DeviceIcon } from './DeviceIcon.tsx';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Popover, PopoverContent, PopoverTrigger } from '@/components/ui/popover';
import {
  Select,
  SelectContent,
  SelectGroup,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import { Separator } from '@/components/ui/separator';
import { Sheet, SheetContent, SheetTitle } from '@/components/ui/sheet';
import { toast } from '@/components/ui/toast';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';

export interface InspectionDrawerProps {
  scan: Scan;
  nodeId: string;
  deviceOverrides: DeviceOverrideMap;
  onSetDeviceOverride: (overrideKey: string, category: DeviceCategory) => void;
  onClearDeviceOverride: (overrideKey: string) => void;
  onClose: () => void;
  onJumpToNode: (nodeId: string) => void;
}

const DEVICE_CATEGORY_ITEMS = DEVICE_OVERRIDE_CATEGORIES.map((cat) => ({
  value: cat,
  label: getDeviceIconMeta(cat).label,
}));

function useIsMobileDrawer() {
  const [isMobile, setIsMobile] = useState(() =>
    typeof window !== 'undefined' ? window.matchMedia('(max-width: 767px)').matches : false,
  );
  useEffect(() => {
    const mq = window.matchMedia('(max-width: 767px)');
    const onChange = (e: MediaQueryListEvent) => setIsMobile(e.matches);
    setIsMobile(mq.matches);
    mq.addEventListener('change', onChange);
    return () => mq.removeEventListener('change', onChange);
  }, []);
  return isMobile;
}

export function InspectionDrawer({
  scan,
  nodeId,
  deviceOverrides,
  onSetDeviceOverride,
  onClearDeviceOverride,
  onClose,
  onJumpToNode,
}: InspectionDrawerProps) {
  const [rttExpanded, setRttExpanded] = useState(false);
  const [copiedIp, setCopiedIp] = useState(false);
  const copyTimerRef = useRef<number | null>(null);
  const drawerHeadingRef = useRef<HTMLHeadingElement | null>(null);
  const isMobile = useIsMobileDrawer();

  useEffect(() => {
    if (!isMobile) {
      drawerHeadingRef.current?.focus({ preventScroll: true });
    }
  }, [nodeId, isMobile]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const node = scan.nodes[nodeId];
  const ownTrace = useMemo(
    () => scan.traces.find((t) => t.targetHostId === nodeId) ?? null,
    [scan.traces, nodeId],
  );
  const traceHopsWithDelta = useMemo(
    () => (ownTrace ? computeTraceHopDeltas(ownTrace.hops) : []),
    [ownTrace],
  );
  const nodeHopDelta = useMemo(
    () => (node && !node.isOrigin && !node.roles.silentHop ? computeNodeHopDeltas(scan, nodeId) : null),
    [scan, node, nodeId],
  );
  const zoneInfo = useMemo(
    () => (node ? classifyNodeZone(node) : null),
    [node],
  );
  const traversingTargets = useMemo(() => {
    if (!node || !node.roles.transitRouter) return [];
    return getTraversingTargetIds(scan, nodeId);
  }, [scan, node, nodeId]);
  const detectedApps = useMemo(() => {
    if (!node || node.isOrigin || node.roles.silentHop) return [];
    return identifyApplications(node);
  }, [node]);

  if (!node) return null;

  const handleCopyIp = async () => {
    if (!node.ip) return;
    const ok = await copyToClipboard(node.ip);
    if (ok) {
      setCopiedIp(true);
      toast.add({ title: 'IP address copied', description: node.ip, type: 'success', timeout: 2000 });
      if (copyTimerRef.current !== null) window.clearTimeout(copyTimerRef.current);
      copyTimerRef.current = window.setTimeout(() => setCopiedIp(false), 1500);
    } else {
      toast.add({ title: 'Copy failed', description: 'Clipboard permission denied.', type: 'error' });
    }
  };

  const tier = getRttTier(node.rttMs);
  const tierColor = getTierColor(node.rttMs, DARK_PALETTE);
  const isMerged = node.roles.targetHost && node.roles.transitRouter;
  const deviceInfo = getEffectiveDeviceInfo(node, deviceOverrides);
  const deviceMeta = getDeviceIconMeta(deviceInfo.category);
  const autoMeta = getDeviceIconMeta(deviceInfo.classification.category);
  const confidenceVariant = (conf: ClassificationConfidence) => {
    switch (conf) {
      case 'high':
        return 'success' as const;
      case 'medium':
        return 'warning' as const;
      case 'low':
        return 'muted' as const;
      case 'none':
        return 'outline' as const;
    }
  };
  const appConfidenceMeta = (conf: ApplicationConfidence) => {
    switch (conf) {
      case 'high':
        return { label: 'Verified', variant: 'success' as const };
      case 'medium':
        return { label: 'Likely', variant: 'warning' as const };
      case 'low':
        return { label: 'Port guess', variant: 'muted' as const };
    }
  };
  const headerIconColor = node.isOrigin
    ? DARK_PALETTE.origin
    : node.roles.silentHop
      ? DARK_PALETTE.silent
      : node.roles.targetHost && node.status !== null && node.status !== 'up'
        ? DARK_PALETTE.nonUp
        : tierColor;

  const zoneBadgeVariant = (zone: NetworkZone) => {
    switch (zone) {
      case 'double_nat':
        return 'warning' as const;
      case 'cgnat':
        return 'orange' as const;
      case 'wan':
        return 'info' as const;
      case 'loopback':
        return 'outline' as const;
      case 'lan':
      case 'link_local':
      default:
        return 'muted' as const;
    }
  };
  const deltaColorClass = (deltaMs: number | null) => {
    if (deltaMs === null || !Number.isFinite(deltaMs)) return 'text-muted-foreground';
    if (deltaMs >= 20) return 'text-warning';
    if (deltaMs < 0) return 'text-info/90';
    return 'text-muted-foreground';
  };
  const statusVariant =
    node.status === 'up'
      ? 'success'
      : node.status === 'down'
        ? 'destructive'
        : node.status === 'skipped'
          ? 'muted'
          : 'warning';

  const titleText = node.displayLabel || node.ip || node.id;

  const drawerInner = (
    <div className="flex h-full min-h-0 flex-col bg-card text-card-foreground">
      {/* Header */}
      <div className="flex items-start justify-between gap-2 border-b border-border px-4 py-3">
        <div className="flex min-w-0 items-start gap-3">
          <div
            role="img"
            aria-label={deviceMeta.label}
            className="flex size-8 shrink-0 items-center justify-center rounded-md border border-border bg-background"
            style={{ color: headerIconColor }}
          >
            <DeviceIcon category={deviceInfo.category} size={16} aria-hidden="true" />
          </div>
          <div className="min-w-0">
            {isMobile ? (
              <SheetTitle className="truncate text-sm font-semibold leading-tight tracking-tight text-foreground">
                {titleText}
              </SheetTitle>
            ) : (
              <h2
                ref={drawerHeadingRef}
                tabIndex={-1}
                className="truncate rounded-sm text-sm font-semibold leading-tight tracking-tight text-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                {titleText}
              </h2>
            )}
            {node.ip && (
              <div className="mt-1 flex items-center gap-1.5">
                <span translate="no" className="mono truncate text-xs text-muted-foreground">
                  {node.ip}
                </span>
                <Tooltip>
                  <TooltipTrigger
                    render={
                      <Button
                        variant="ghost"
                        size="icon-xs"
                        onClick={() => void handleCopyIp()}
                        aria-label="Copy IP address"
                      />
                    }
                  >
                    {copiedIp ? <CheckIcon className="text-success" /> : <CopyIcon />}
                  </TooltipTrigger>
                  <TooltipContent side="bottom">
                    {copiedIp ? 'Copied' : 'Copy IP address'}
                  </TooltipContent>
                </Tooltip>
              </div>
            )}
          </div>
        </div>
        <Button
          variant="ghost"
          size="icon-sm"
          onClick={onClose}
          aria-label="Close inspection drawer"
        >
          <XIcon />
        </Button>
      </div>

      {/* Scrollable body */}
      <div className="flex flex-1 flex-col gap-4 overflow-y-auto overscroll-contain px-4 py-4 text-xs">
        {/* Role & Status Badges */}
        <div className="flex flex-wrap gap-1.5">
          {node.isOrigin && <Badge variant="info">Origin</Badge>}
          {node.roles.targetHost && <Badge variant="success">Target Host</Badge>}
          {node.roles.transitRouter && <Badge variant="indigo">Transit Router</Badge>}
          {node.roles.silentHop && (
            <Badge variant="outline" className="border-dashed text-muted-foreground">
              Silent Hop
            </Badge>
          )}
          {node.roles.targetHost && node.status && (
            <Badge variant={statusVariant} className="capitalize">
              {node.status}
            </Badge>
          )}
          {!node.isOrigin && !node.roles.silentHop && zoneInfo && zoneInfo.zone !== 'unknown' && (
            <Tooltip>
              <TooltipTrigger render={<Badge variant={zoneBadgeVariant(zoneInfo.zone)} />}>
                {zoneInfo.label}
              </TooltipTrigger>
              <TooltipContent side="bottom" align="start">
                {zoneInfo.description}
              </TooltipContent>
            </Tooltip>
          )}
        </div>

        {!node.isOrigin && !node.roles.silentHop && zoneInfo && (zoneInfo.zone === 'double_nat' || zoneInfo.zone === 'cgnat') && (
          <Alert
            variant="warning"
            className={cn(
              'px-2.5 py-2 text-[11px] leading-relaxed',
              zoneInfo.zone === 'cgnat' && 'border-orange-border bg-orange-muted text-orange',
            )}
          >
            <AlertDescription className="text-[11px] leading-relaxed text-current">
              {zoneInfo.description}
            </AlertDescription>
          </Alert>
        )}

        {/* Anomalies */}
        {(node.anomalies.hasIntraTraceLoop ||
          node.anomalies.hasDuplicateTtl ||
          node.anomalies.hasIncompleteTrace ||
          node.timedOut) && (
          <div className="flex flex-wrap gap-1.5">
            {node.anomalies.hasIntraTraceLoop && (
              <Badge variant="orange" className="rounded-md">
                <AlertTriangleIcon aria-hidden="true" />
                Intra-trace loop
              </Badge>
            )}
            {node.anomalies.hasDuplicateTtl && (
              <Badge variant="warning" className="rounded-md">
                Duplicate TTL
              </Badge>
            )}
            {node.anomalies.hasIncompleteTrace && (
              <Badge variant="muted" className="rounded-md">
                Incomplete trace
              </Badge>
            )}
            {node.timedOut && (
              <Badge variant="destructive" className="rounded-md">
                Host timed out
              </Badge>
            )}
          </div>
        )}

        {/* Origin Summary */}
        {node.isOrigin && (
          <div className="flex flex-col gap-3 rounded-lg border border-border bg-muted/40 p-3">
            <div className="text-[11px] font-semibold tracking-wide text-muted-foreground">
              Scan summary
            </div>
            <div className="grid grid-cols-2 gap-y-2">
              <span className="text-muted-foreground">Format</span>
              <span className="text-right font-medium uppercase text-foreground">
                {scan.metadata.sourceFormat}
              </span>
              <span className="text-muted-foreground">Nmap version</span>
              <span className="mono text-right text-foreground">
                {scan.metadata.scannerVersion ?? '—'}
              </span>
              <span className="text-muted-foreground">Hosts (up / total)</span>
              <span className="mono text-right text-foreground">
                {scan.metadata.summary.up} / {scan.metadata.summary.total}
              </span>
              <span className="text-muted-foreground">Transit routers</span>
              <span className="mono text-right text-foreground">
                {scan.metadata.summary.transitRouters}
              </span>
              <span className="text-muted-foreground">Silent hops</span>
              <span className="mono text-right text-foreground">
                {scan.metadata.summary.silentHops}
              </span>
              <span className="text-muted-foreground">Edges</span>
              <span className="mono text-right text-foreground">
                {scan.metadata.summary.edges}
              </span>
              <span className="text-muted-foreground">Elapsed</span>
              <span className="mono text-right text-foreground">
                {formatElapsed(scan.metadata.elapsedSec)}
              </span>
              <span className="text-muted-foreground">Started</span>
              <span className="mono text-right text-[11px] text-muted-foreground">
                {formatTimestamp(scan.metadata.startedAt)}
              </span>
            </div>
            {scan.metadata.args && (
              <>
                <Separator />
                <div className="flex flex-col gap-1.5">
                  <div className="text-[11px] font-medium tracking-wide text-muted-foreground">
                    Command
                  </div>
                  <div translate="no" className="mono break-all rounded-md border border-border bg-background p-2.5 text-[11px] text-muted-foreground">
                    {scan.metadata.args}
                  </div>
                </div>
              </>
            )}
          </div>
        )}

        {/* Silent Hop */}
        {node.roles.silentHop && (
          <div className="flex flex-col gap-3 rounded-lg border border-dashed border-border bg-muted/40 p-3">
            <p className="leading-relaxed text-muted-foreground">
              Per-branch placeholder for an unresponsive TTL gap between{' '}
              <span className="font-medium text-foreground">Origin</span> and the last responsive
              hop on this trace. Never merged across branches.
            </p>
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">Hop TTL</span>
              <span className="mono font-semibold text-foreground">
                {node.hopCount ?? '—'}
              </span>
            </div>
            {node.silentForTargetId && scan.nodes[node.silentForTargetId] && (
              <div className="flex flex-col gap-1.5 pt-1">
                <div className="text-[11px] font-medium tracking-wide text-muted-foreground">
                  Trace target
                </div>
                <button
                  type="button"
                  onClick={() => onJumpToNode(node.silentForTargetId!)}
                  className="flex w-full cursor-pointer items-center justify-between rounded-md border border-border bg-background px-3 py-2 text-left transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                >
                  <span className="truncate font-medium text-foreground">
                    {scan.nodes[node.silentForTargetId].displayLabel ||
                      node.silentForTargetId}
                  </span>
                  <ArrowUpRightIcon className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
                </button>
              </div>
            )}
          </div>
        )}

        {/* Device Type Classification & Override */}
        {!node.isOrigin && !node.roles.silentHop && (
          <div className="flex flex-col gap-3 rounded-lg border border-border bg-muted/40 p-3">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[11px] font-semibold tracking-wide text-muted-foreground">
                Device type
              </span>
              {deviceInfo.isOverridden ? (
                <Badge variant="info">Manual override</Badge>
              ) : (
                <Badge
                  variant={confidenceVariant(deviceInfo.classification.confidence)}
                  className="capitalize"
                >
                  {deviceInfo.classification.confidence === 'none'
                    ? 'No match'
                    : `${deviceInfo.classification.confidence} confidence`}
                </Badge>
              )}
            </div>

            <div className="flex items-center gap-2">
              <div
                className="flex size-8 shrink-0 items-center justify-center rounded-md border border-border bg-background"
                style={{ color: headerIconColor }}
              >
                <DeviceIcon category={deviceInfo.category} size={16} />
              </div>
              <div className="min-w-0 flex-1">
                <Select
                  items={DEVICE_CATEGORY_ITEMS}
                  value={deviceInfo.category}
                  onValueChange={(val) => {
                    if (!deviceInfo.overrideKey || !val) return;
                    const next = val as DeviceCategory;
                    if (next === deviceInfo.classification.category && deviceInfo.isOverridden) {
                      onClearDeviceOverride(deviceInfo.overrideKey);
                    } else {
                      onSetDeviceOverride(deviceInfo.overrideKey, next);
                    }
                  }}
                >
                  <SelectTrigger aria-label="Device type override" className="w-full text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectGroup>
                      {DEVICE_CATEGORY_ITEMS.map((item) => (
                        <SelectItem key={item.value} value={item.value} className="text-xs">
                          {item.label}
                        </SelectItem>
                      ))}
                    </SelectGroup>
                  </SelectContent>
                </Select>
              </div>
              {deviceInfo.isOverridden && deviceInfo.overrideKey && (
                <Button
                  variant="outline"
                  size="sm"
                  onClick={() => onClearDeviceOverride(deviceInfo.overrideKey!)}
                  className="shrink-0"
                >
                  Reset
                </Button>
              )}
            </div>

            {deviceInfo.isOverridden && (
              <div className="text-[11px] text-muted-foreground">
                Auto-detected as <span className="text-foreground">{autoMeta.label}</span>
              </div>
            )}

            {deviceInfo.classification.reasons.length > 0 && (
              <>
                <Separator />
                <div className="flex flex-col gap-1.5">
                  <div className="text-[11px] font-medium tracking-wide text-muted-foreground">
                    Detection signals
                  </div>
                  <ul className="flex flex-col gap-1 text-[11px] text-muted-foreground">
                    {deviceInfo.classification.reasons.map((reason, idx) => (
                      <li key={`${reason}-${idx}`} className="flex items-start gap-2">
                        <span className="mt-1.5 size-1 shrink-0 rounded-full bg-muted-foreground" />
                        <span className="break-words text-foreground/90">{reason}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </>
            )}

            {deviceInfo.classification.isRandomizedMac && (
              <Alert variant="warning" className="px-2.5 py-2">
                <AlertDescription className="text-[11px] text-current">
                  Randomized MAC detected — hardware vendor lookup skipped.
                </AlertDescription>
              </Alert>
            )}
          </div>
        )}

        {/* Tier 1 Discovery Details */}
        {!node.isOrigin && !node.roles.silentHop && node.discovery && (
          <div className="flex flex-col gap-3 rounded-lg border border-border bg-muted/40 p-3">
            <div className="text-[11px] font-semibold tracking-wide text-muted-foreground">
              Discovery details
            </div>

            {node.discovery.mdns && (
              <div className="flex flex-col gap-1.5 text-[11px]">
                <div className="font-medium text-foreground">mDNS / DNS-SD</div>
                {node.discovery.mdns.friendlyName && (
                  <div className="flex justify-between gap-2">
                    <span className="text-muted-foreground">Name</span>
                    <span className="truncate text-foreground">{node.discovery.mdns.friendlyName}</span>
                  </div>
                )}
                {node.discovery.mdns.model && (
                  <div className="flex justify-between gap-2">
                    <span className="text-muted-foreground">Model</span>
                    <span className="mono truncate text-foreground">{node.discovery.mdns.model}</span>
                  </div>
                )}
                {node.discovery.mdns.manufacturer && (
                  <div className="flex justify-between gap-2">
                    <span className="text-muted-foreground">Manufacturer</span>
                    <span className="truncate text-foreground">{node.discovery.mdns.manufacturer}</span>
                  </div>
                )}
                {node.discovery.mdns.host && (
                  <div className="flex justify-between gap-2">
                    <span className="text-muted-foreground">Host</span>
                    <span translate="no" className="mono truncate text-foreground">{node.discovery.mdns.host}</span>
                  </div>
                )}
                {node.discovery.mdns.hapCategory !== undefined && (
                  <div className="flex justify-between gap-2">
                    <span className="text-muted-foreground">HomeKit ci</span>
                    <span className="mono text-foreground">{node.discovery.mdns.hapCategory}</span>
                  </div>
                )}
                {node.discovery.mdns.services.length > 0 && (
                  <div className="mt-1 flex flex-wrap gap-1.5">
                    {node.discovery.mdns.services.slice(0, 8).map((svc) => (
                      <Badge key={svc} variant="muted" className="mono rounded-md">
                        {svc.replace(/\.local\.?$/i, '')}
                      </Badge>
                    ))}
                  </div>
                )}
              </div>
            )}

            {node.discovery.ssdp && (
              <>
                {node.discovery.mdns && <Separator />}
                <div className="flex flex-col gap-1.5 text-[11px]">
                  <div className="font-medium text-foreground">SSDP / UPnP</div>
                  {node.discovery.ssdp.friendlyName && (
                    <div className="flex justify-between gap-2">
                      <span className="text-muted-foreground">Name</span>
                      <span className="truncate text-foreground">{node.discovery.ssdp.friendlyName}</span>
                    </div>
                  )}
                  {(node.discovery.ssdp.manufacturer || node.discovery.ssdp.modelName) && (
                    <div className="flex justify-between gap-2">
                      <span className="text-muted-foreground">Model</span>
                      <span className="truncate text-foreground">
                        {[node.discovery.ssdp.manufacturer, node.discovery.ssdp.modelName]
                          .filter(Boolean)
                          .join(' ')}
                      </span>
                    </div>
                  )}
                  {node.discovery.ssdp.deviceType && (
                    <div className="mono truncate text-[11px] text-muted-foreground">
                      {node.discovery.ssdp.deviceType}
                    </div>
                  )}
                </div>
              </>
            )}

            {node.discovery.onvif && (
              <>
                {(node.discovery.mdns || node.discovery.ssdp) && <Separator />}
                <div className="flex flex-col gap-1.5 text-[11px]">
                  <div className="font-medium text-foreground">ONVIF / WS-Discovery</div>
                  {node.discovery.onvif.name && (
                    <div className="flex justify-between gap-2">
                      <span className="text-muted-foreground">Name</span>
                      <span className="truncate text-foreground">{node.discovery.onvif.name}</span>
                    </div>
                  )}
                  {node.discovery.onvif.hardware && (
                    <div className="flex justify-between gap-2">
                      <span className="text-muted-foreground">Hardware</span>
                      <span className="mono truncate text-foreground">{node.discovery.onvif.hardware}</span>
                    </div>
                  )}
                  {node.discovery.onvif.types.length > 0 && (
                    <div className="mt-1 flex flex-wrap gap-1.5">
                      {node.discovery.onvif.types.map((t) => (
                        <Badge key={t} variant="muted" className="mono rounded-md">
                          {t}
                        </Badge>
                      ))}
                    </div>
                  )}
                </div>
              </>
            )}

            {node.discovery.nbns && (
              <>
                {(node.discovery.mdns || node.discovery.ssdp || node.discovery.onvif) && <Separator />}
                <div className="flex flex-col gap-1.5 text-[11px]">
                  <div className="font-medium text-foreground">NetBIOS</div>
                  {node.discovery.nbns.name && (
                    <div className="flex justify-between gap-2">
                      <span className="text-muted-foreground">Name</span>
                      <span className="mono text-foreground">{node.discovery.nbns.name}</span>
                    </div>
                  )}
                  {node.discovery.nbns.workgroup && (
                    <div className="flex justify-between gap-2">
                      <span className="text-muted-foreground">Workgroup</span>
                      <span className="mono text-foreground">{node.discovery.nbns.workgroup}</span>
                    </div>
                  )}
                </div>
              </>
            )}

            {node.discovery.dhcp && (
              <>
                {(node.discovery.mdns || node.discovery.ssdp || node.discovery.onvif || node.discovery.nbns) && <Separator />}
                <div className="flex flex-col gap-1.5 text-[11px]">
                  <div className="font-medium text-foreground">DHCP Lease</div>
                  {node.discovery.dhcp.hostname && (
                    <div className="flex justify-between gap-2">
                      <span className="text-muted-foreground">Hostname</span>
                      <span translate="no" className="mono truncate text-foreground">{node.discovery.dhcp.hostname}</span>
                    </div>
                  )}
                </div>
              </>
            )}
          </div>
        )}

        {/* Distance & Latency Metrics */}
        {!node.isOrigin && !node.roles.silentHop && (
          <div className="flex flex-col gap-3 rounded-lg border border-border bg-muted/40 p-3">
            <div className="grid grid-cols-2 gap-3">
              <div className="rounded-md border border-border bg-background p-2.5">
                <div className="text-[11px] font-medium tracking-wide text-muted-foreground">
                  Hop count
                </div>
                <div className="mono mt-1.5 text-lg font-semibold leading-none text-foreground">
                  {node.hopCount !== null ? node.hopCount : 'Unplaced'}
                </div>
                <Badge variant="muted" className="mt-2 rounded-md">
                  {formatHopSource(node.hopCountSource)}
                </Badge>
              </div>
              <div className="rounded-md border border-border bg-background p-2.5">
                <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                  RTT
                </div>
                <div className="mono mt-1.5 flex items-center gap-1.5 text-lg font-semibold leading-none text-foreground">
                  <span
                    className="size-2.5 shrink-0 rounded-full"
                    style={{ backgroundColor: tierColor }}
                  />
                  {formatRtt(node.rttMs)}
                </div>
                <div className="mt-2 flex flex-wrap gap-1">
                  <Badge variant="muted" className="rounded-md">
                    {formatRttSource(node.rttSource)}
                  </Badge>
                  <Badge variant="outline" className="rounded-md text-muted-foreground">
                    {getTierLabel(tier)}
                  </Badge>
                </div>
              </div>
            </div>

            {node.observedTtls.length > 0 && (
              <div className="flex items-center justify-between text-[11px]">
                <span className="text-muted-foreground">Observed TTLs</span>
                <span className="mono text-foreground">{node.observedTtls.join(', ')}</span>
              </div>
            )}

            {nodeHopDelta && nodeHopDelta.sampleCount > 0 && nodeHopDelta.medianDeltaMs !== null && (
              <div className="flex items-center justify-between gap-2 text-[11px]">
                <Popover>
                  <PopoverTrigger
                    render={
                      <button
                        type="button"
                        className="inline-flex cursor-pointer items-center gap-1 rounded-sm text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
                      />
                    }
                  >
                    <span>Hop Δ RTT</span>
                    <InfoIcon className="size-3" aria-hidden="true" />
                  </PopoverTrigger>
                  <PopoverContent side="bottom" align="start" className="w-64 p-3 text-xs leading-relaxed">
                    Latency added relative to the previous responsive hop (or Origin for hop 1).
                  </PopoverContent>
                </Popover>
                <span className={cn('mono font-medium', deltaColorClass(nodeHopDelta.medianDeltaMs))}>
                  {formatRttDelta(nodeHopDelta.medianDeltaMs)}
                  {nodeHopDelta.sampleCount > 1 &&
                    nodeHopDelta.minDeltaMs !== null &&
                    nodeHopDelta.maxDeltaMs !== null && (
                      <span className="ml-1.5 font-normal text-muted-foreground">
                        ({formatRttDelta(nodeHopDelta.minDeltaMs)} – {formatRttDelta(nodeHopDelta.maxDeltaMs)})
                      </span>
                    )}
                </span>
              </div>
            )}

            <Separator />

            <div>
              <button
                type="button"
                aria-expanded={rttExpanded}
                onClick={() => setRttExpanded((v) => !v)}
                className="flex w-full cursor-pointer items-center justify-between rounded-md py-1 text-[11px] font-medium text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              >
                <span>RTT breakdown</span>
                {rttExpanded ? (
                  <ChevronDownIcon className="size-3.5" aria-hidden="true" />
                ) : (
                  <ChevronRightIcon className="size-3.5" aria-hidden="true" />
                )}
              </button>
              {rttExpanded && (
                <div className="mono mt-2 grid grid-cols-2 gap-y-1.5 text-[11px]">
                  <span className="font-sans text-muted-foreground">Host probe</span>
                  <span className="text-right text-foreground">{formatRtt(node.rttDetails.probeMs)}</span>
                  <span className="font-sans text-muted-foreground">Probe variance</span>
                  <span className="text-right text-foreground">{formatRtt(node.rttDetails.probeVarMs)}</span>
                  <span className="font-sans text-muted-foreground">Timeout</span>
                  <span className="text-right text-foreground">{formatRtt(node.rttDetails.timeoutMs)}</span>
                  <span className="font-sans text-muted-foreground">Final hop</span>
                  <span className="text-right text-foreground">{formatRtt(node.rttDetails.finalHopMs)}</span>
                  <span className="font-sans text-muted-foreground">Transit min / med / max</span>
                  <span className="text-right text-foreground">
                    {formatRtt(node.rttDetails.transitMinMs)} /{' '}
                    {formatRtt(node.rttDetails.transitMedianMs)} /{' '}
                    {formatRtt(node.rttDetails.transitMaxMs)}
                  </span>
                  {node.rttDetails.transitSamplesMs.length > 0 && (
                    <>
                      <span className="col-span-2 mt-1 font-sans text-[11px] text-muted-foreground">
                        Samples ({node.rttDetails.transitSamplesMs.length})
                      </span>
                      <span className="col-span-2 break-words rounded-md border border-border bg-background p-2.5 text-[11px] text-muted-foreground">
                        {node.rttDetails.transitSamplesMs.map((s) => formatRtt(s)).join(', ')}
                      </span>
                    </>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {/* Host Metadata */}
        {!node.isOrigin && !node.roles.silentHop && (node.hostnames.length > 0 || node.mac || node.statusReason) && (
          <div className="flex flex-col gap-3 rounded-lg border border-border bg-muted/40 p-3">
            {node.hostnames.length > 0 && (
              <div className="flex flex-col gap-1.5">
                <div className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                  Hostnames
                </div>
                <div className="flex flex-col gap-1">
                  {node.hostnames.map((h, i) => (
                    <div key={`${h.name}-${i}`} className="flex items-center justify-between gap-2">
                      <span translate="no" className="mono truncate text-foreground">{h.name}</span>
                      <Badge variant="muted" className="rounded-md uppercase">
                        {h.type}
                      </Badge>
                    </div>
                  ))}
                </div>
              </div>
            )}
            {node.mac && (
              <>
                {node.hostnames.length > 0 && <Separator />}
                <div className="flex flex-col gap-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-medium uppercase tracking-wider text-muted-foreground">
                      MAC / Vendor
                    </span>
                    {deviceInfo.classification.isRandomizedMac && (
                      <Badge variant="warning">Randomized MAC</Badge>
                    )}
                  </div>
                  <div translate="no" className="mono text-foreground">{node.mac.address}</div>
                  {node.mac.vendor && (
                    <div className="text-muted-foreground">{node.mac.vendor}</div>
                  )}
                </div>
              </>
            )}
            {node.roles.targetHost && node.statusReason && (
              <>
                {(node.hostnames.length > 0 || node.mac) && <Separator />}
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-muted-foreground">Reason</span>
                  <span className="mono text-foreground">
                    {node.statusReason}
                    {node.statusReasonTtl !== null ? ` (ttl ${node.statusReasonTtl})` : ''}
                  </span>
                </div>
              </>
            )}
          </div>
        )}

        {/* Traceroute Path */}
        {ownTrace && ownTrace.hops.length > 0 && (
          <div className="flex flex-col gap-2 rounded-lg border border-border bg-muted/40 p-3">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold tracking-wide text-muted-foreground">
                {isMerged ? 'Own traceroute path' : 'Traceroute path'}
              </span>
              {ownTrace.proto && (
                <Badge variant="muted" className="mono rounded-md">
                  {ownTrace.proto}
                  {ownTrace.port !== null ? `:${ownTrace.port}` : ''}
                </Badge>
              )}
            </div>
            <div className="flex flex-col gap-1">
              {traceHopsWithDelta.map((hop, idx) => {
                const hopNode = scan.nodes[hop.nodeId];
                const hopZone = hopNode && !hop.isSilent ? classifyNodeZone(hopNode) : null;
                const silentGap = hop.ttlGap !== null && hop.ttlGap > 1 ? hop.ttlGap - 1 : 0;
                return (
                  <button
                    key={`${hop.ttl}-${hop.nodeId}-${idx}`}
                    type="button"
                    onClick={() => onJumpToNode(hop.nodeId)}
                    className="flex w-full cursor-pointer flex-col gap-0.5 rounded-md px-2 py-1.5 text-left transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                  >
                    <div className="flex w-full items-center gap-2">
                      <span className="mono w-6 shrink-0 text-[11px] text-muted-foreground">
                        #{hop.ttl}
                      </span>
                      <span className="min-w-0 flex-1 truncate text-foreground">
                        {hop.isSilent
                          ? 'Silent hop'
                          : hopNode?.displayLabel || hop.hostname || hop.ip || hop.nodeId}
                      </span>
                      {hop.isLoop && <Badge variant="orange">loop</Badge>}
                      <span className="mono shrink-0 text-[11px] text-foreground">
                        {hop.isSilent ? '—' : formatRtt(hop.rttMs)}
                      </span>
                    </div>
                    {!hop.isSilent && (hopZone || hop.deltaRttMs !== null) && (
                      <div className="flex w-full items-center justify-between gap-2 pl-8 text-[10px]">
                        <div className="flex min-w-0 items-center gap-1.5">
                          {hopZone && hopZone.zone !== 'unknown' && (
                            <Badge
                              variant={zoneBadgeVariant(hopZone.zone)}
                              className="h-4 rounded px-1 text-[10px]"
                            >
                              {hopZone.shortLabel}
                            </Badge>
                          )}
                          {silentGap > 0 && (
                            <span className="truncate text-muted-foreground">
                              after {silentGap} silent {silentGap === 1 ? 'hop' : 'hops'}
                            </span>
                          )}
                        </div>
                        {hop.deltaRttMs !== null && (
                          <span className={cn('mono shrink-0', deltaColorClass(hop.deltaRttMs))}>
                            Δ {formatRttDelta(hop.deltaRttMs)}
                          </span>
                        )}
                      </div>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* Traversing Target Hosts */}
        {node.roles.transitRouter && (
          <div className="flex flex-col gap-2 rounded-lg border border-border bg-muted/40 p-3">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold tracking-wide text-muted-foreground">
                Traversing target hosts
              </span>
              <Badge variant="muted" className="mono rounded-md">
                {traversingTargets.length}
              </Badge>
            </div>
            {traversingTargets.length === 0 ? (
              <div className="text-[11px] text-muted-foreground">
                No downstream target traces traverse this router.
              </div>
            ) : (
              <div className="flex flex-col gap-1">
                {traversingTargets.map((tid) => {
                  const tNode = scan.nodes[tid];
                  if (!tNode) return null;
                  return (
                    <button
                      key={tid}
                      type="button"
                      onClick={() => onJumpToNode(tid)}
                      className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                    >
                      <span className="truncate font-medium text-foreground">
                        {tNode.displayLabel || tNode.ip || tid}
                      </span>
                      <span className="mono shrink-0 text-[11px] text-muted-foreground">
                        {formatRtt(tNode.rttMs)}
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* Detected Applications */}
        {detectedApps.length > 0 && (
          <div className="flex flex-col gap-2 rounded-lg border border-border bg-muted/40 p-3">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold tracking-wide text-muted-foreground">
                Detected applications
              </span>
              <Badge variant="muted" className="mono rounded-md">
                {detectedApps.length}
              </Badge>
            </div>
            <div className="flex flex-col gap-2">
              {detectedApps.map((app) => {
                const conf = appConfidenceMeta(app.confidence);
                return (
                  <div
                    key={app.id}
                    className="flex flex-col gap-2 rounded-md border border-border bg-background p-2.5"
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="truncate text-xs font-medium text-foreground">
                          {app.name}
                        </div>
                        <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
                          <Badge variant="muted" className="rounded-md">
                            {app.category}
                          </Badge>
                          {(app.port !== undefined || app.version) && (
                            <span className="mono text-[11px] text-muted-foreground">
                              {app.port !== undefined
                                ? `${app.port}/${app.protocol ?? 'tcp'}`
                                : ''}
                              {app.port !== undefined && app.version ? ' · ' : ''}
                              {app.version ? `v${app.version.replace(/^v/i, '')}` : ''}
                            </span>
                          )}
                        </div>
                      </div>
                      <Badge variant={conf.variant} className="shrink-0">
                        {conf.label}
                      </Badge>
                    </div>
                    {app.evidence.length > 0 && (
                      <>
                        <Separator />
                        <ul className="flex flex-col gap-1 text-[11px] text-muted-foreground">
                          {app.evidence.map((ev, idx) => (
                            <li key={`${ev}-${idx}`} className="flex items-start gap-2">
                              <span className="mt-1.5 size-1 shrink-0 rounded-full bg-muted-foreground" />
                              <span className="break-words text-foreground/90">{ev}</span>
                            </li>
                          ))}
                        </ul>
                      </>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        )}

        {/* Ports */}
        {(node.ports.length > 0 || node.extraPorts.length > 0) && (
          <div className="flex flex-col gap-2 rounded-lg border border-border bg-muted/40 p-3">
            <div className="flex items-center justify-between">
              <span className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
                Ports
              </span>
              <Badge variant="muted" className="mono rounded-md">
                {node.ports.length}
              </Badge>
            </div>
            {node.ports.length > 0 && (
              <div className="flex flex-col gap-2">
                {node.ports.map((p, idx) => (
                  <div
                    key={`${p.protocol}-${p.portId}-${idx}`}
                    className="rounded-md border border-border bg-background p-2.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="mono font-medium text-foreground">
                        {p.portId}/{p.protocol}
                        {p.tunnel === 'ssl' ? ' (ssl)' : ''}
                      </span>
                      <Badge variant="success">{p.state}</Badge>
                    </div>
                    {(p.service || p.product || p.version) && (
                      <div className="mt-1 truncate text-[11px] text-muted-foreground">
                        {[p.service, p.product, p.version].filter(Boolean).join(' · ')}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
            {node.extraPorts.length > 0 && (
              <>
                {node.ports.length > 0 && <Separator />}
                <div className="flex flex-col gap-1 text-[11px] text-muted-foreground">
                  {node.extraPorts.map((ep, idx) => (
                    <div key={`${ep.state}-${idx}`} className="tabular-nums">
                      {ep.count} {ep.state}
                      {ep.proto ? ` (${ep.proto})` : ''}
                      {ep.reason ? ` — ${ep.reason}` : ''}
                    </div>
                  ))}
                </div>
              </>
            )}
          </div>
        )}

        {/* OS Detection */}
        {node.os && (node.os.matches.length > 0 || node.os.deviceTypes.length > 0 || node.os.uptimeSeconds !== null) && (
          <div className="flex flex-col gap-2 rounded-lg border border-border bg-muted/40 p-3">
            <div className="text-[11px] font-semibold tracking-wide text-muted-foreground">
              OS fingerprint
            </div>
            {node.os.matches.length > 0 && (
              <div className="flex flex-col gap-1.5">
                {node.os.matches.slice(0, 5).map((m, idx) => (
                  <div key={`${m.name}-${idx}`} className="flex items-start justify-between gap-2">
                    <span className="text-foreground">{m.name}</span>
                    <Badge variant="warning" className="mono shrink-0">
                      {m.accuracy}%
                    </Badge>
                  </div>
                ))}
              </div>
            )}
            {node.os.deviceTypes.length > 0 && (
              <div className="text-[11px] text-muted-foreground">
                Type: <span className="text-foreground">{node.os.deviceTypes.join(', ')}</span>
              </div>
            )}
            {node.os.uptimeSeconds !== null && (
              <div className="text-[11px] text-muted-foreground">
                Uptime:{' '}
                <span className="mono text-foreground">
                  {Math.floor(node.os.uptimeSeconds / 86400)}d{' '}
                  {Math.floor((node.os.uptimeSeconds % 86400) / 3600)}h
                </span>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );

  if (isMobile) {
    return (
      <Sheet
        open
        onOpenChange={(open) => {
          if (!open) onClose();
        }}
      >
        <SheetContent
          side="right"
          showCloseButton={false}
          className="w-[min(92vw,24rem)] gap-0 border-border p-0 pb-[env(safe-area-inset-bottom)] pr-[env(safe-area-inset-right)]"
        >
          {drawerInner}
        </SheetContent>
      </Sheet>
    );
  }

  return (
    <aside
      className="animate-hr-drawer flex h-full w-96 shrink-0 flex-col border-l border-border bg-card"
      aria-label="Node inspection drawer"
    >
      {drawerInner}
    </aside>
  );
}
