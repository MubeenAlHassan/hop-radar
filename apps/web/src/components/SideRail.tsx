import { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowDownIcon,
  ArrowUpIcon,
  CheckIcon,
  CopyIcon,
  ListIcon,
  SearchIcon,
  XIcon,
} from 'lucide-react';
import type { Scan } from '@hop-radar/parser';
import type { DeviceOverrideMap } from '@/lib/deviceOverrides';
import { copyToClipboard, formatRtt } from '@/lib/format';
import type { NodeStyle } from '@/lib/layout';
import {
  filterAndSortRailNodes,
  type SideRailSortKey,
  type SortDirection,
} from '@/lib/sideRail';
import { DARK_PALETTE, getTierColor } from '@/lib/tokens';
import { cn } from '@/lib/utils';
import { DeviceIcon } from './DeviceIcon.tsx';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Empty, EmptyDescription } from '@/components/ui/empty';
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from '@/components/ui/input-group';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';
import { toast } from '@/components/ui/toast';

export interface SideRailProps {
  scan: Scan;
  visibleNodeIds: Set<string>;
  dimmedNodeIds: Set<string>;
  collapsedMemberIds?: Set<string>;
  selectedId: string | null;
  hoveredId: string | null;
  searchMatchIds: Set<string>;
  nodeStyle: NodeStyle;
  deviceOverrides: DeviceOverrideMap;
  onHoverNode: (nodeId: string | null) => void;
  onSelectNode: (nodeId: string) => void;
  onClose: () => void;
}

export function SideRail({
  scan,
  visibleNodeIds,
  dimmedNodeIds,
  collapsedMemberIds,
  selectedId,
  hoveredId,
  searchMatchIds,
  nodeStyle,
  deviceOverrides,
  onHoverNode,
  onSelectNode,
  onClose,
}: SideRailProps) {
  const [query, setQuery] = useState('');
  const [sortKey, setSortKey] = useState<SideRailSortKey>('hop');
  const [sortDir, setSortDir] = useState<SortDirection>('asc');
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);
  const rowRefs = useRef<Map<string, HTMLDivElement>>(new Map());

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  useEffect(() => {
    if (!selectedId) return;
    const el = rowRefs.current.get(selectedId);
    el?.scrollIntoView({ block: 'nearest' });
  }, [selectedId]);

  const entries = useMemo(
    () =>
      filterAndSortRailNodes(scan, {
        visibleNodeIds,
        dimmedNodeIds,
        collapsedMemberIds,
        deviceOverrides,
        query,
        sortKey,
        sortDir,
      }),
    [
      scan,
      visibleNodeIds,
      dimmedNodeIds,
      collapsedMemberIds,
      deviceOverrides,
      query,
      sortKey,
      sortDir,
    ],
  );

  const collapsedCountInList = useMemo(
    () => entries.filter((e) => e.isInCollapsedPill).length,
    [entries],
  );

  const handleCopy = async (nodeId: string, ip: string) => {
    const ok = await copyToClipboard(ip);
    if (ok) {
      setCopiedId(nodeId);
      toast.add({
        title: 'IP copied',
        description: ip,
        type: 'success',
        timeout: 1800,
      });
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
      copyTimerRef.current = window.setTimeout(() => setCopiedId(null), 1500);
    } else {
      toast.add({
        title: 'Copy failed',
        description: 'Clipboard permission denied.',
        type: 'error',
      });
    }
  };

  return (
    <aside
      aria-label="Synchronized device list"
      className="absolute inset-y-0 left-0 z-30 flex w-72 max-w-[calc(100vw-2rem)] shrink-0 flex-col border-r border-border bg-card/95 text-xs shadow-2xl backdrop-blur-md lg:static lg:z-10 lg:shadow-none"
    >
      {/* Header */}
      <div className="flex items-center justify-between gap-2 border-b border-border px-3 py-2.5">
        <div className="min-w-0">
          <div className="flex items-center gap-1.5">
            <ListIcon className="size-3.5 shrink-0 text-info" aria-hidden="true" />
            <h2 className="text-xs font-semibold text-foreground">Devices</h2>
            <Badge variant="muted" className="mono px-1.5 text-[11px]">
              {entries.length}
            </Badge>
          </div>
          {collapsedCountInList > 0 && (
            <div className="mt-0.5 text-[11px] text-cluster tabular-nums">
              {collapsedCountInList} inside collapsed pills
            </div>
          )}
        </div>
        <Button
          variant="ghost"
          size="icon-sm"
          onClick={onClose}
          aria-label="Close side rail"
        >
          <XIcon />
        </Button>
      </div>

      {/* Filter & Sort Controls */}
      <div className="flex flex-col gap-2 border-b border-border px-3 py-2.5">
        <InputGroup className="h-7 bg-background">
          <InputGroupAddon align="inline-start">
            <SearchIcon className="size-3" aria-hidden="true" />
          </InputGroupAddon>
          <InputGroupInput
            type="text"
            name="side-rail-filter"
            autoComplete="off"
            spellCheck={false}
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter list…"
            aria-label="Filter device list"
            className="text-[11px]"
          />
          {query && (
            <InputGroupAddon align="inline-end">
              <InputGroupButton
                size="icon-xs"
                onClick={() => setQuery('')}
                aria-label="Clear list filter"
              >
                <XIcon aria-hidden="true" />
              </InputGroupButton>
            </InputGroupAddon>
          )}
        </InputGroup>

        <div className="flex items-center gap-1.5">
          <ToggleGroup
            variant="outline"
            size="sm"
            spacing={0}
            aria-label="Sort device list by"
            value={[sortKey]}
            onValueChange={(vals) => {
              const next = vals[0] as SideRailSortKey | undefined;
              if (next) setSortKey(next);
            }}
            className="flex-1"
          >
            <ToggleGroupItem value="hop" className="h-7 flex-1 text-[11px]">Hop</ToggleGroupItem>
            <ToggleGroupItem value="rtt" className="h-7 flex-1 text-[11px]">RTT</ToggleGroupItem>
            <ToggleGroupItem value="name" className="h-7 flex-1 text-[11px]">Name</ToggleGroupItem>
            <ToggleGroupItem value="ip" className="h-7 flex-1 text-[11px]">IP</ToggleGroupItem>
          </ToggleGroup>
          <Button
            variant="outline"
            size="icon-sm"
            onClick={() => setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'))}
            aria-label={`Sort direction: ${sortDir === 'asc' ? 'ascending' : 'descending'}. Click to toggle.`}
            title={sortDir === 'asc' ? 'Ascending' : 'Descending'}
          >
            {sortDir === 'asc' ? <ArrowUpIcon /> : <ArrowDownIcon />}
          </Button>
        </div>
      </div>

      {/* Scrollable Host List */}
      <div className="min-h-0 flex-1 overflow-y-auto overscroll-contain px-2 py-1.5">
        {entries.length === 0 ? (
          <Empty className="py-8">
            <EmptyDescription className="text-[11px]">
              {query.trim() ? 'No devices match this filter.' : 'No visible devices to list.'}
            </EmptyDescription>
          </Empty>
        ) : (
          <div className="flex flex-col gap-0.5" role="list" aria-label="Network devices">
            {entries.map((entry) => {
              const { node, deviceInfo, isDimmed, isInCollapsedPill } = entry;
              const isSelected = selectedId === node.id;
              const isHovered = hoveredId === node.id;
              const isSearchMatch = searchMatchIds.has(node.id);
              const isNonUp =
                node.roles.targetHost && node.status !== null && node.status !== 'up';
              const tierColor = getTierColor(node.rttMs, DARK_PALETTE);
              const primary = node.displayLabel || node.ip || node.id;
              const showIpLine = Boolean(node.ip && node.ip !== primary);
              const isCopied = copiedId === node.id;

              return (
                <div
                  key={node.id}
                  ref={(el) => {
                    if (el) rowRefs.current.set(node.id, el);
                    else rowRefs.current.delete(node.id);
                  }}
                  role="listitem"
                  onMouseEnter={() => onHoverNode(node.id)}
                  onMouseLeave={() => onHoverNode(null)}
                  className={cn(
                    'group flex items-center gap-1.5 rounded-md border px-2 py-1.5 transition-colors [content-visibility:auto]',
                    isSelected
                      ? 'border-info-border bg-info-muted text-foreground'
                      : isHovered
                        ? 'border-border bg-accent/80 text-foreground'
                        : isSearchMatch
                          ? 'border-search-border bg-search-muted text-foreground'
                          : 'border-transparent hover:bg-accent/50',
                    isDimmed && !isSelected && !isHovered && !isSearchMatch && 'opacity-45',
                  )}
                >
                  <button
                    type="button"
                    onClick={() => onSelectNode(node.id)}
                    onFocus={() => onHoverNode(node.id)}
                    onBlur={() => onHoverNode(null)}
                    className="flex min-w-0 flex-1 cursor-pointer items-center gap-2 text-left focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
                  >
                    {nodeStyle === 'icons' ? (
                      <span
                        className="flex size-5 shrink-0 items-center justify-center rounded-sm border border-border bg-background/80"
                        style={{ color: isNonUp ? DARK_PALETTE.nonUp : tierColor }}
                      >
                        <DeviceIcon category={deviceInfo.category} size={11} />
                      </span>
                    ) : (
                      <span
                        className="size-2 shrink-0 rounded-full"
                        style={{ backgroundColor: isNonUp ? DARK_PALETTE.nonUp : tierColor }}
                      />
                    )}

                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-1">
                        <span className="truncate text-xs font-medium text-foreground">
                          {primary}
                        </span>
                        {node.roles.transitRouter && (
                          <Badge variant="muted" className="h-4 px-1 text-[10px]">
                            R
                          </Badge>
                        )}
                        {isInCollapsedPill && (
                          <Badge variant="cluster" className="h-4 px-1 text-[10px]">
                            pill
                          </Badge>
                        )}
                        {isNonUp && (
                          <Badge variant="outline" className="h-4 px-1 text-[10px] capitalize">
                            {node.status}
                          </Badge>
                        )}
                      </div>
                      <div className="mono flex items-center gap-1.5 text-[11px] text-muted-foreground tabular-nums">
                        {showIpLine && <span translate="no" className="truncate">{node.ip}</span>}
                        {showIpLine && <span aria-hidden="true">·</span>}
                        <span className="shrink-0">
                          {node.hopCount !== null ? `H${node.hopCount}` : '—'}
                        </span>
                        <span aria-hidden="true">·</span>
                        <span className="shrink-0">{formatRtt(node.rttMs)}</span>
                      </div>
                    </div>
                  </button>

                  {node.ip && (
                    <Button
                      variant="ghost"
                      size="icon-xs"
                      onClick={(e) => {
                        e.stopPropagation();
                        void handleCopy(node.id, node.ip!);
                      }}
                      aria-label={`Copy IP ${node.ip}`}
                      title={`Copy ${node.ip}`}
                      className={cn(
                        'shrink-0',
                        isCopied
                          ? 'text-success opacity-100'
                          : 'opacity-70 hover:opacity-100 focus-visible:opacity-100 group-hover:opacity-100',
                      )}
                    >
                      {isCopied ? <CheckIcon /> : <CopyIcon />}
                    </Button>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Footer hint */}
      <div className="border-t border-border px-3 py-1.5 text-[11px] text-muted-foreground">
        Hover to trace · click to inspect
      </div>
    </aside>
  );
}
