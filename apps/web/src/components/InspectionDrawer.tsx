import { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowUpRight,
  Check,
  ChevronDown,
  ChevronRight,
  Copy,
  X,
} from 'lucide-react';
import type { Scan } from '@hop-radar/parser';
import { getTraversingTargetIds } from '../lib/filters.ts';
import {
  copyToClipboard,
  formatElapsed,
  formatHopSource,
  formatRtt,
  formatRttSource,
  formatTimestamp,
} from '../lib/format.ts';
import { DARK_PALETTE, getRttTier, getTierColor, getTierLabel } from '../lib/tokens.ts';
import { Badge } from './ui/badge.tsx';
import { Button } from './ui/button.tsx';
import { Separator } from './ui/separator.tsx';
import { useToast } from './ui/toast.tsx';

export interface InspectionDrawerProps {
  scan: Scan;
  nodeId: string;
  onClose: () => void;
  onJumpToNode: (nodeId: string) => void;
}

export function InspectionDrawer({
  scan,
  nodeId,
  onClose,
  onJumpToNode,
}: InspectionDrawerProps) {
  const [rttExpanded, setRttExpanded] = useState(false);
  const [copiedIp, setCopiedIp] = useState(false);
  const { toast } = useToast();

  const node = scan.nodes[nodeId];
  const ownTrace = useMemo(
    () => scan.traces.find((t) => t.targetHostId === nodeId) ?? null,
    [scan.traces, nodeId],
  );
  const traversingTargets = useMemo(() => {
    if (!node || !node.roles.transitRouter) return [];
    return getTraversingTargetIds(scan, nodeId);
  }, [scan, node, nodeId]);

  if (!node) return null;

  const handleCopyIp = async () => {
    if (!node.ip) return;
    const ok = await copyToClipboard(node.ip);
    if (ok) {
      setCopiedIp(true);
      toast({ title: 'IP address copied', description: node.ip, variant: 'success', durationMs: 2000 });
      setTimeout(() => setCopiedIp(false), 1500);
    } else {
      toast({ title: 'Copy failed', description: 'Clipboard permission denied.', variant: 'error' });
    }
  };

  const tier = getRttTier(node.rttMs);
  const tierColor = getTierColor(node.rttMs, DARK_PALETTE);
  const isMerged = node.roles.targetHost && node.roles.transitRouter;

  const statusVariant =
    node.status === 'up'
      ? 'success'
      : node.status === 'down'
        ? 'destructive'
        : node.status === 'skipped'
          ? 'muted'
          : 'warning';

  return (
    <>
      {/* Mobile backdrop overlay */}
      <div
        className="fixed inset-0 z-30 bg-black/50 backdrop-blur-[1px] md:hidden"
        onClick={onClose}
        aria-hidden="true"
      />
      <aside
        className="animate-hr-drawer fixed inset-y-0 right-0 z-40 flex h-full w-[min(92vw,24rem)] shrink-0 flex-col border-l border-border bg-card text-card-foreground shadow-2xl md:static md:z-auto md:w-96"
        aria-label="Node inspection drawer"
      >
      {/* Header */}
      <div className="flex items-start justify-between gap-2 border-b border-border px-4 py-3.5">
        <div className="min-w-0">
          <h2 className="truncate text-sm font-semibold tracking-tight text-foreground">
            {node.displayLabel || node.ip || node.id}
          </h2>
          {node.ip && (
            <div className="mt-1 flex items-center gap-1.5">
              <span className="mono truncate text-xs text-muted-foreground">{node.ip}</span>
              <button
                type="button"
                onClick={() => void handleCopyIp()}
                className="inline-flex h-5 items-center gap-1 rounded border border-border bg-muted px-1.5 text-[10px] font-medium text-muted-foreground transition-colors hover:bg-accent hover:text-foreground cursor-pointer"
                title="Copy IP address"
              >
                {copiedIp ? (
                  <>
                    <Check className="h-2.5 w-2.5 text-emerald-400" />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy className="h-2.5 w-2.5" />
                    Copy
                  </>
                )}
              </button>
            </div>
          )}
        </div>
        <Button
          variant="ghost"
          size="icon-sm"
          onClick={onClose}
          aria-label="Close inspection drawer"
        >
          <X className="h-4 w-4" />
        </Button>
      </div>

      {/* Scrollable body */}
      <div className="flex-1 space-y-4 overflow-y-auto px-4 py-4 text-xs">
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
        </div>

        {/* Anomalies */}
        {(node.anomalies.hasIntraTraceLoop ||
          node.anomalies.hasDuplicateTtl ||
          node.anomalies.hasIncompleteTrace ||
          node.timedOut) && (
          <div className="flex flex-wrap gap-1.5">
            {node.anomalies.hasIntraTraceLoop && (
              <Badge variant="orange" className="rounded-md">
                <AlertTriangle className="h-3 w-3" />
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
          <div className="space-y-3 rounded-lg border border-border bg-muted/40 p-3.5">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-muted-foreground">
              Scan Summary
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
              <span className="mono text-right text-[10px] text-muted-foreground">
                {formatTimestamp(scan.metadata.startedAt)}
              </span>
            </div>
            {scan.metadata.args && (
              <>
                <Separator />
                <div>
                  <div className="mb-1.5 text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                    Command
                  </div>
                  <div className="mono break-all rounded-md border border-border bg-background p-2 text-[10px] text-muted-foreground">
                    {scan.metadata.args}
                  </div>
                </div>
              </>
            )}
          </div>
        )}

        {/* Silent Hop */}
        {node.roles.silentHop && (
          <div className="space-y-3 rounded-lg border border-dashed border-zinc-700 bg-muted/30 p-3.5">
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
              <div className="pt-1">
                <div className="mb-1.5 text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                  Trace Target
                </div>
                <button
                  type="button"
                  onClick={() => onJumpToNode(node.silentForTargetId!)}
                  className="flex w-full items-center justify-between rounded-md border border-border bg-background px-3 py-2 text-left transition-colors hover:bg-accent cursor-pointer"
                >
                  <span className="truncate font-medium text-foreground">
                    {scan.nodes[node.silentForTargetId].displayLabel ||
                      node.silentForTargetId}
                  </span>
                  <ArrowUpRight className="h-3.5 w-3.5 shrink-0 text-muted-foreground" />
                </button>
              </div>
            )}
          </div>
        )}

        {/* Distance & Latency Metrics */}
        {!node.isOrigin && !node.roles.silentHop && (
          <div className="space-y-3 rounded-lg border border-border bg-muted/40 p-3.5">
            <div className="grid grid-cols-2 gap-3">
              <div className="rounded-md border border-border bg-background p-2.5">
                <div className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                  Hop Count
                </div>
                <div className="mono mt-1 text-lg font-semibold leading-none text-foreground">
                  {node.hopCount !== null ? node.hopCount : 'Unplaced'}
                </div>
                <Badge variant="muted" className="mt-2 rounded px-1.5 py-0 text-[10px]">
                  {formatHopSource(node.hopCountSource)}
                </Badge>
              </div>
              <div className="rounded-md border border-border bg-background p-2.5">
                <div className="text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                  RTT
                </div>
                <div className="mono mt-1 flex items-center gap-1.5 text-lg font-semibold leading-none text-foreground">
                  <span
                    className="h-2.5 w-2.5 shrink-0 rounded-full"
                    style={{ backgroundColor: tierColor }}
                  />
                  {formatRtt(node.rttMs)}
                </div>
                <div className="mt-2 flex flex-wrap gap-1">
                  <Badge variant="muted" className="rounded px-1.5 py-0 text-[10px]">
                    {formatRttSource(node.rttSource)}
                  </Badge>
                  <Badge variant="outline" className="rounded px-1.5 py-0 text-[10px] text-muted-foreground">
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

            <Separator />

            <div>
              <button
                type="button"
                onClick={() => setRttExpanded((v) => !v)}
                className="flex w-full items-center justify-between text-[11px] font-medium text-muted-foreground transition-colors hover:text-foreground cursor-pointer"
              >
                <span>RTT breakdown</span>
                {rttExpanded ? (
                  <ChevronDown className="h-3.5 w-3.5" />
                ) : (
                  <ChevronRight className="h-3.5 w-3.5" />
                )}
              </button>
              {rttExpanded && (
                <div className="mono mt-2.5 grid grid-cols-2 gap-y-1.5 text-[11px]">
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
                      <span className="col-span-2 mt-1 font-sans text-[10px] text-muted-foreground">
                        Samples ({node.rttDetails.transitSamplesMs.length})
                      </span>
                      <span className="col-span-2 break-words rounded-md border border-border bg-background p-2 text-[10px] text-muted-foreground">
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
          <div className="space-y-2.5 rounded-lg border border-border bg-muted/30 p-3.5">
            {node.hostnames.length > 0 && (
              <div>
                <div className="mb-1 text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                  Hostnames
                </div>
                <div className="space-y-1">
                  {node.hostnames.map((h, i) => (
                    <div key={`${h.name}-${i}`} className="flex items-center justify-between gap-2">
                      <span className="mono truncate text-foreground">{h.name}</span>
                      <Badge variant="muted" className="px-1.5 py-0 text-[9px] uppercase">
                        {h.type}
                      </Badge>
                    </div>
                  ))}
                </div>
              </div>
            )}
            {node.mac && (
              <div className={node.hostnames.length > 0 ? 'border-t border-border pt-2.5' : ''}>
                <div className="mb-1 text-[10px] font-medium uppercase tracking-wider text-muted-foreground">
                  MAC / Vendor
                </div>
                <div className="mono text-foreground">{node.mac.address}</div>
                {node.mac.vendor && (
                  <div className="mt-0.5 text-muted-foreground">{node.mac.vendor}</div>
                )}
              </div>
            )}
            {node.roles.targetHost && node.statusReason && (
              <div className="flex items-center justify-between border-t border-border pt-2 text-[11px]">
                <span className="text-muted-foreground">Reason</span>
                <span className="mono text-foreground">
                  {node.statusReason}
                  {node.statusReasonTtl !== null ? ` (ttl ${node.statusReasonTtl})` : ''}
                </span>
              </div>
            )}
          </div>
        )}

        {/* Traceroute Path */}
        {ownTrace && ownTrace.hops.length > 0 && (
          <div className="rounded-lg border border-border bg-muted/30 p-3.5">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                {isMerged ? 'Own Traceroute Path' : 'Traceroute Path'}
              </span>
              {ownTrace.proto && (
                <Badge variant="muted" className="mono px-1.5 py-0 text-[10px]">
                  {ownTrace.proto}
                  {ownTrace.port !== null ? `:${ownTrace.port}` : ''}
                </Badge>
              )}
            </div>
            <div className="space-y-0.5">
              {ownTrace.hops.map((hop, idx) => {
                const hopNode = scan.nodes[hop.nodeId];
                return (
                  <button
                    key={`${hop.ttl}-${hop.nodeId}-${idx}`}
                    type="button"
                    onClick={() => onJumpToNode(hop.nodeId)}
                    className="flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left transition-colors hover:bg-accent cursor-pointer"
                  >
                    <span className="mono w-5 shrink-0 text-[10px] text-muted-foreground">
                      #{hop.ttl}
                    </span>
                    <span className="min-w-0 flex-1 truncate text-foreground">
                      {hop.isSilent
                        ? 'Silent hop'
                        : hopNode?.displayLabel || hop.hostname || hop.ip || hop.nodeId}
                    </span>
                    {hop.isLoop && (
                      <Badge variant="orange" className="px-1.5 py-0 text-[9px]">
                        loop
                      </Badge>
                    )}
                    <span className="mono shrink-0 text-[10px] text-muted-foreground">
                      {hop.isSilent ? '—' : formatRtt(hop.rttMs)}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* Traversing Target Hosts */}
        {node.roles.transitRouter && (
          <div className="rounded-lg border border-border bg-muted/30 p-3.5">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                Traversing Target Hosts
              </span>
              <Badge variant="muted" className="mono px-1.5 py-0 text-[10px]">
                {traversingTargets.length}
              </Badge>
            </div>
            {traversingTargets.length === 0 ? (
              <div className="text-[11px] text-muted-foreground">
                No downstream target traces traverse this router.
              </div>
            ) : (
              <div className="space-y-0.5">
                {traversingTargets.map((tid) => {
                  const tNode = scan.nodes[tid];
                  if (!tNode) return null;
                  return (
                    <button
                      key={tid}
                      type="button"
                      onClick={() => onJumpToNode(tid)}
                      className="flex w-full items-center justify-between gap-2 rounded-md px-2 py-1.5 text-left transition-colors hover:bg-accent cursor-pointer"
                    >
                      <span className="truncate font-medium text-foreground">
                        {tNode.displayLabel || tNode.ip || tid}
                      </span>
                      <span className="mono shrink-0 text-[10px] text-muted-foreground">
                        {formatRtt(tNode.rttMs)}
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* Ports */}
        {(node.ports.length > 0 || node.extraPorts.length > 0) && (
          <div className="rounded-lg border border-border bg-muted/30 p-3.5">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
                Ports
              </span>
              <Badge variant="muted" className="mono px-1.5 py-0 text-[10px]">
                {node.ports.length}
              </Badge>
            </div>
            {node.ports.length > 0 && (
              <div className="space-y-1.5">
                {node.ports.map((p, idx) => (
                  <div
                    key={`${p.protocol}-${p.portId}-${idx}`}
                    className="rounded-md border border-border bg-background px-2.5 py-2"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="mono font-medium text-foreground">
                        {p.portId}/{p.protocol}
                        {p.tunnel === 'ssl' ? ' (ssl)' : ''}
                      </span>
                      <Badge variant="success" className="px-1.5 py-0 text-[10px]">
                        {p.state}
                      </Badge>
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
              <div className="mt-2.5 space-y-0.5 border-t border-border pt-2 text-[11px] text-muted-foreground">
                {node.extraPorts.map((ep, idx) => (
                  <div key={`${ep.state}-${idx}`}>
                    {ep.count} {ep.state}
                    {ep.proto ? ` (${ep.proto})` : ''}
                    {ep.reason ? ` — ${ep.reason}` : ''}
                  </div>
                ))}
              </div>
            )}
          </div>
        )}

        {/* OS Detection */}
        {node.os && (node.os.matches.length > 0 || node.os.deviceTypes.length > 0 || node.os.uptimeSeconds !== null) && (
          <div className="rounded-lg border border-border bg-muted/30 p-3.5">
            <div className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-muted-foreground">
              OS Fingerprint
            </div>
            {node.os.matches.length > 0 && (
              <div className="space-y-1.5">
                {node.os.matches.slice(0, 5).map((m, idx) => (
                  <div key={`${m.name}-${idx}`} className="flex items-start justify-between gap-2">
                    <span className="text-foreground">{m.name}</span>
                    <Badge variant="warning" className="mono shrink-0 px-1.5 py-0 text-[10px]">
                      {m.accuracy}%
                    </Badge>
                  </div>
                ))}
              </div>
            )}
            {node.os.deviceTypes.length > 0 && (
              <div className="mt-2 text-[11px] text-muted-foreground">
                Type: <span className="text-foreground">{node.os.deviceTypes.join(', ')}</span>
              </div>
            )}
            {node.os.uptimeSeconds !== null && (
              <div className="mt-1 text-[11px] text-muted-foreground">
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
    </aside>
    </>
  );
}
