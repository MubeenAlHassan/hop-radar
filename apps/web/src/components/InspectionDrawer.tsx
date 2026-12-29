import { useMemo, useState } from 'react';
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
import { DARK_PALETTE, getTierColor, getTierLabel, getRttTier } from '../lib/tokens.ts';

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
      setTimeout(() => setCopiedIp(false), 1500);
    }
  };

  const tier = getRttTier(node.rttMs);
  const tierColor = getTierColor(node.rttMs, DARK_PALETTE);
  const isMerged = node.roles.targetHost && node.roles.transitRouter;

  const statusColorClass =
    node.status === 'up'
      ? 'border-teal-500/40 bg-teal-500/15 text-teal-300'
      : node.status === 'down'
        ? 'border-rose-500/40 bg-rose-500/15 text-rose-300'
        : node.status === 'skipped'
          ? 'border-slate-500/40 bg-slate-500/15 text-slate-300'
          : 'border-amber-500/40 bg-amber-500/15 text-amber-300';

  return (
    <aside
      className="flex h-full w-80 shrink-0 flex-col border-l border-[#253357] bg-[#11182c]/95 text-slate-200 shadow-2xl backdrop-blur sm:w-96"
      aria-label="Node inspection drawer"
    >
      {/* Header */}
      <div className="flex items-start justify-between gap-2 border-b border-[#253357] px-4 py-3">
        <div className="min-w-0">
          <h2 className="truncate text-sm font-semibold text-slate-100">
            {node.displayLabel || node.ip || node.id}
          </h2>
          {node.ip && (
            <div className="mt-0.5 flex items-center gap-1.5">
              <span className="mono truncate text-xs text-slate-400">{node.ip}</span>
              <button
                type="button"
                onClick={handleCopyIp}
                className="rounded border border-[#2d3e69] bg-[#18223d] px-1.5 py-0.5 text-[10px] font-medium text-slate-300 hover:bg-[#223054]"
                title="Copy IP address"
              >
                {copiedIp ? 'Copied' : 'Copy'}
              </button>
            </div>
          )}
        </div>
        <button
          type="button"
          onClick={onClose}
          className="rounded-md p-1 text-slate-400 hover:bg-[#1e2a4a] hover:text-slate-100"
          aria-label="Close inspection drawer"
        >
          ✕
        </button>
      </div>

      {/* Scrollable content */}
      <div className="flex-1 space-y-4 overflow-y-auto px-4 py-3 text-xs">
        {/* Composable Role Badges + Target Status */}
        <div className="flex flex-wrap gap-1.5">
          {node.isOrigin && (
            <span className="rounded-full border border-sky-500/40 bg-sky-500/15 px-2.5 py-0.5 font-medium text-sky-300">
              Origin
            </span>
          )}
          {node.roles.targetHost && (
            <span className="rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-0.5 font-medium text-emerald-300">
              Target Host
            </span>
          )}
          {node.roles.transitRouter && (
            <span className="rounded-full border border-indigo-500/40 bg-indigo-500/15 px-2.5 py-0.5 font-medium text-indigo-300">
              Transit Router
            </span>
          )}
          {node.roles.silentHop && (
            <span className="rounded-full border border-dashed border-slate-500 bg-slate-500/10 px-2.5 py-0.5 font-medium text-slate-300">
              Silent Hop
            </span>
          )}
          {/* Status shown ONLY when roles.targetHost */}
          {node.roles.targetHost && node.status && (
            <span className={`rounded-full border px-2.5 py-0.5 font-medium capitalize ${statusColorClass}`}>
              {node.status}
            </span>
          )}
        </div>

        {/* Anomaly badges */}
        {(node.anomalies.hasIntraTraceLoop ||
          node.anomalies.hasDuplicateTtl ||
          node.anomalies.hasIncompleteTrace ||
          node.timedOut) && (
          <div className="flex flex-wrap gap-1.5">
            {node.anomalies.hasIntraTraceLoop && (
              <span className="rounded border border-orange-500/45 bg-orange-500/15 px-2 py-0.5 text-[11px] font-medium text-orange-300">
                Intra-trace loop
              </span>
            )}
            {node.anomalies.hasDuplicateTtl && (
              <span className="rounded border border-amber-500/45 bg-amber-500/15 px-2 py-0.5 text-[11px] font-medium text-amber-300">
                Duplicate TTL
              </span>
            )}
            {node.anomalies.hasIncompleteTrace && (
              <span className="rounded border border-slate-500/45 bg-slate-500/15 px-2 py-0.5 text-[11px] font-medium text-slate-300">
                Incomplete trace
              </span>
            )}
            {node.timedOut && (
              <span className="rounded border border-rose-500/45 bg-rose-500/15 px-2 py-0.5 text-[11px] font-medium text-rose-300">
                Host timed out
              </span>
            )}
          </div>
        )}

        {/* Compact Origin View */}
        {node.isOrigin && (
          <div className="space-y-2 rounded-lg border border-[#253357] bg-[#18223d]/60 p-3">
            <div className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              Scan Summary
            </div>
            <div className="grid grid-cols-2 gap-y-1.5">
              <span className="text-slate-400">Format</span>
              <span className="text-right uppercase text-slate-200">
                {scan.metadata.sourceFormat}
              </span>
              <span className="text-slate-400">Nmap version</span>
              <span className="mono text-right text-slate-200">
                {scan.metadata.scannerVersion ?? '—'}
              </span>
              <span className="text-slate-400">Hosts (up / total)</span>
              <span className="mono text-right text-slate-200">
                {scan.metadata.summary.up} / {scan.metadata.summary.total}
              </span>
              <span className="text-slate-400">Transit routers</span>
              <span className="mono text-right text-slate-200">
                {scan.metadata.summary.transitRouters}
              </span>
              <span className="text-slate-400">Silent hops</span>
              <span className="mono text-right text-slate-200">
                {scan.metadata.summary.silentHops}
              </span>
              <span className="text-slate-400">Edges</span>
              <span className="mono text-right text-slate-200">
                {scan.metadata.summary.edges}
              </span>
              <span className="text-slate-400">Elapsed</span>
              <span className="mono text-right text-slate-200">
                {formatElapsed(scan.metadata.elapsedSec)}
              </span>
              <span className="text-slate-400">Started</span>
              <span className="mono text-right text-[10px] text-slate-300">
                {formatTimestamp(scan.metadata.startedAt)}
              </span>
            </div>
            {scan.metadata.args && (
              <div className="mt-2 border-t border-[#253357] pt-2">
                <div className="mb-1 text-[10px] uppercase tracking-wider text-slate-400">
                  Command
                </div>
                <div className="mono break-all rounded bg-[#0b1020] p-2 text-[10px] text-slate-300">
                  {scan.metadata.args}
                </div>
              </div>
            )}
          </div>
        )}

        {/* Compact Silent Hop View */}
        {node.roles.silentHop && (
          <div className="space-y-2.5 rounded-lg border border-dashed border-[#3b4d78] bg-[#18223d]/50 p-3">
            <p className="leading-relaxed text-slate-300">
              Per-branch placeholder for an unresponsive TTL gap between{' '}
              <strong>Origin</strong> and the last responsive hop on this trace. Never merged
              across branches.
            </p>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Hop TTL</span>
              <span className="mono font-medium text-slate-100">
                {node.hopCount ?? '—'}
              </span>
            </div>
            {node.silentForTargetId && scan.nodes[node.silentForTargetId] && (
              <div className="pt-1">
                <div className="mb-1 text-[10px] uppercase tracking-wider text-slate-400">
                  Trace Target
                </div>
                <button
                  type="button"
                  onClick={() => onJumpToNode(node.silentForTargetId!)}
                  className="flex w-full items-center justify-between rounded border border-[#2c3e68] bg-[#0b1020] px-2.5 py-1.5 text-left hover:border-sky-500/60"
                >
                  <span className="truncate font-medium text-sky-300">
                    {scan.nodes[node.silentForTargetId].displayLabel ||
                      node.silentForTargetId}
                  </span>
                  <span className="text-[10px] text-slate-400">Jump →</span>
                </button>
              </div>
            )}
          </div>
        )}

        {/* Distance & Provenance (non-origin, non-silent) */}
        {!node.isOrigin && !node.roles.silentHop && (
          <div className="space-y-2 rounded-lg border border-[#253357] bg-[#18223d]/60 p-3">
            <div className="grid grid-cols-2 gap-2">
              <div>
                <div className="text-[10px] uppercase tracking-wider text-slate-400">
                  Hop Count
                </div>
                <div className="mono mt-0.5 text-base font-semibold text-slate-100">
                  {node.hopCount !== null ? node.hopCount : 'Unplaced'}
                </div>
                <span className="mt-1 inline-block rounded bg-[#0b1020] px-1.5 py-0.5 text-[10px] text-slate-300">
                  {formatHopSource(node.hopCountSource)}
                </span>
              </div>
              <div>
                <div className="text-[10px] uppercase tracking-wider text-slate-400">
                  RTT
                </div>
                <div className="mono mt-0.5 flex items-center gap-1.5 text-base font-semibold text-slate-100">
                  <span
                    className="h-2.5 w-2.5 shrink-0 rounded-full"
                    style={{ backgroundColor: tierColor }}
                  />
                  {formatRtt(node.rttMs)}
                </div>
                <div className="mt-1 flex flex-wrap gap-1">
                  <span className="rounded bg-[#0b1020] px-1.5 py-0.5 text-[10px] text-slate-300">
                    {formatRttSource(node.rttSource)}
                  </span>
                  <span className="rounded bg-[#0b1020] px-1.5 py-0.5 text-[10px] text-slate-400">
                    {getTierLabel(tier)}
                  </span>
                </div>
              </div>
            </div>

            {node.observedTtls.length > 0 && (
              <div className="flex items-center justify-between border-t border-[#253357] pt-2 text-[11px]">
                <span className="text-slate-400">Observed TTLs</span>
                <span className="mono text-slate-200">{node.observedTtls.join(', ')}</span>
              </div>
            )}

            {/* Expandable RTT Breakdown */}
            <div className="border-t border-[#253357] pt-2">
              <button
                type="button"
                onClick={() => setRttExpanded((v) => !v)}
                className="flex w-full items-center justify-between text-[11px] font-medium text-sky-300 hover:text-sky-200"
              >
                <span>RTT breakdown</span>
                <span>{rttExpanded ? '▾' : '▸'}</span>
              </button>
              {rttExpanded && (
                <div className="mono mt-2 grid grid-cols-2 gap-y-1 text-[11px]">
                  <span className="font-sans text-slate-400">Host probe</span>
                  <span className="text-right">{formatRtt(node.rttDetails.probeMs)}</span>
                  <span className="font-sans text-slate-400">Probe variance</span>
                  <span className="text-right">{formatRtt(node.rttDetails.probeVarMs)}</span>
                  <span className="font-sans text-slate-400">Timeout</span>
                  <span className="text-right">{formatRtt(node.rttDetails.timeoutMs)}</span>
                  <span className="font-sans text-slate-400">Final hop</span>
                  <span className="text-right">{formatRtt(node.rttDetails.finalHopMs)}</span>
                  <span className="font-sans text-slate-400">Transit min / med / max</span>
                  <span className="text-right">
                    {formatRtt(node.rttDetails.transitMinMs)} /{' '}
                    {formatRtt(node.rttDetails.transitMedianMs)} /{' '}
                    {formatRtt(node.rttDetails.transitMaxMs)}
                  </span>
                  {node.rttDetails.transitSamplesMs.length > 0 && (
                    <>
                      <span className="col-span-2 mt-1 font-sans text-[10px] text-slate-400">
                        Samples ({node.rttDetails.transitSamplesMs.length})
                      </span>
                      <span className="col-span-2 break-words rounded bg-[#0b1020] p-1.5 text-[10px] text-slate-300">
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
          <div className="space-y-1.5 rounded-lg border border-[#253357] bg-[#18223d]/40 p-3">
            {node.hostnames.length > 0 && (
              <div>
                <div className="text-[10px] uppercase tracking-wider text-slate-400">
                  Hostnames
                </div>
                <div className="mt-1 space-y-0.5">
                  {node.hostnames.map((h, i) => (
                    <div key={`${h.name}-${i}`} className="flex items-center justify-between gap-2">
                      <span className="mono truncate text-slate-200">{h.name}</span>
                      <span className="shrink-0 text-[10px] text-slate-400">{h.type}</span>
                    </div>
                  ))}
                </div>
              </div>
            )}
            {node.mac && (
              <div className="border-t border-[#253357]/70 pt-1.5">
                <div className="text-[10px] uppercase tracking-wider text-slate-400">
                  MAC / Vendor
                </div>
                <div className="mono mt-0.5 text-slate-200">{node.mac.address}</div>
                {node.mac.vendor && (
                  <div className="text-slate-400">{node.mac.vendor}</div>
                )}
              </div>
            )}
            {node.roles.targetHost && node.statusReason && (
              <div className="flex items-center justify-between border-t border-[#253357]/70 pt-1.5 text-[11px]">
                <span className="text-slate-400">Reason</span>
                <span className="mono text-slate-300">
                  {node.statusReason}
                  {node.statusReasonTtl !== null ? ` (ttl ${node.statusReasonTtl})` : ''}
                </span>
              </div>
            )}
          </div>
        )}

        {/* Own Traceroute Path (shown for Target Hosts and Merged nodes) */}
        {ownTrace && ownTrace.hops.length > 0 && (
          <div className="rounded-lg border border-[#253357] bg-[#18223d]/40 p-3">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                {isMerged ? 'Own Traceroute Path' : 'Traceroute Path'}
              </span>
              {ownTrace.proto && (
                <span className="mono text-[10px] text-slate-400">
                  {ownTrace.proto}
                  {ownTrace.port !== null ? `:${ownTrace.port}` : ''}
                </span>
              )}
            </div>
            <div className="space-y-1">
              {ownTrace.hops.map((hop, idx) => {
                const hopNode = scan.nodes[hop.nodeId];
                return (
                  <button
                    key={`${hop.ttl}-${hop.nodeId}-${idx}`}
                    type="button"
                    onClick={() => onJumpToNode(hop.nodeId)}
                    className="flex w-full items-center gap-2 rounded border border-transparent px-2 py-1 text-left hover:border-[#2f406b] hover:bg-[#0b1020]/70"
                  >
                    <span className="mono w-5 shrink-0 text-[10px] text-slate-500">
                      #{hop.ttl}
                    </span>
                    <span className="min-w-0 flex-1 truncate text-slate-200">
                      {hop.isSilent
                        ? 'Silent hop'
                        : hopNode?.displayLabel || hop.hostname || hop.ip || hop.nodeId}
                    </span>
                    {hop.isLoop && (
                      <span className="rounded bg-orange-500/20 px-1 text-[9px] text-orange-300">
                        loop
                      </span>
                    )}
                    <span className="mono shrink-0 text-[10px] text-slate-400">
                      {hop.isSilent ? '—' : formatRtt(hop.rttMs)}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {/* Traversing Target Hosts (shown for Transit Routers and Merged nodes) */}
        {node.roles.transitRouter && (
          <div className="rounded-lg border border-[#253357] bg-[#18223d]/40 p-3">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                Traversing Target Hosts
              </span>
              <span className="mono text-[10px] text-slate-400">
                {traversingTargets.length}
              </span>
            </div>
            {traversingTargets.length === 0 ? (
              <div className="text-[11px] text-slate-500">
                No downstream target traces traverse this router.
              </div>
            ) : (
              <div className="space-y-1">
                {traversingTargets.map((tid) => {
                  const tNode = scan.nodes[tid];
                  if (!tNode) return null;
                  return (
                    <button
                      key={tid}
                      type="button"
                      onClick={() => onJumpToNode(tid)}
                      className="flex w-full items-center justify-between gap-2 rounded border border-transparent px-2 py-1 text-left hover:border-[#2f406b] hover:bg-[#0b1020]/70"
                    >
                      <span className="truncate text-sky-300">
                        {tNode.displayLabel || tNode.ip || tid}
                      </span>
                      <span className="mono shrink-0 text-[10px] text-slate-400">
                        {formatRtt(tNode.rttMs)}
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* Ports & Extra Ports */}
        {(node.ports.length > 0 || node.extraPorts.length > 0) && (
          <div className="rounded-lg border border-[#253357] bg-[#18223d]/40 p-3">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-[10px] font-semibold uppercase tracking-wider text-slate-400">
                Ports
              </span>
              <span className="mono text-[10px] text-slate-400">{node.ports.length}</span>
            </div>
            {node.ports.length > 0 && (
              <div className="space-y-1.5">
                {node.ports.map((p, idx) => (
                  <div
                    key={`${p.protocol}-${p.portId}-${idx}`}
                    className="rounded bg-[#0b1020]/70 px-2 py-1.5"
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="mono font-medium text-slate-200">
                        {p.portId}/{p.protocol}
                        {p.tunnel === 'ssl' ? ' (ssl)' : ''}
                      </span>
                      <span className="text-[10px] text-teal-300">{p.state}</span>
                    </div>
                    {(p.service || p.product || p.version) && (
                      <div className="mt-0.5 truncate text-[11px] text-slate-400">
                        {[p.service, p.product, p.version].filter(Boolean).join(' · ')}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
            {node.extraPorts.length > 0 && (
              <div className="mt-2 space-y-0.5 border-t border-[#253357] pt-2 text-[11px] text-slate-400">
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
          <div className="rounded-lg border border-[#253357] bg-[#18223d]/40 p-3">
            <div className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-slate-400">
              OS Fingerprint
            </div>
            {node.os.matches.length > 0 && (
              <div className="space-y-1.5">
                {node.os.matches.slice(0, 5).map((m, idx) => (
                  <div key={`${m.name}-${idx}`} className="flex items-start justify-between gap-2">
                    <span className="text-slate-200">{m.name}</span>
                    <span className="mono shrink-0 text-[10px] text-amber-300">
                      {m.accuracy}%
                    </span>
                  </div>
                ))}
              </div>
            )}
            {node.os.deviceTypes.length > 0 && (
              <div className="mt-2 text-[11px] text-slate-400">
                Type: <span className="text-slate-200">{node.os.deviceTypes.join(', ')}</span>
              </div>
            )}
            {node.os.uptimeSeconds !== null && (
              <div className="mt-1 text-[11px] text-slate-400">
                Uptime:{' '}
                <span className="mono text-slate-200">
                  {Math.floor(node.os.uptimeSeconds / 86400)}d{' '}
                  {Math.floor((node.os.uptimeSeconds % 86400) / 3600)}h
                </span>
              </div>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}
