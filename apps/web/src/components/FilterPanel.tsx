import { RotateCcw, X } from 'lucide-react';
import type { HostStatus } from '@hop-radar/parser';
import {
  ALL_HOST_STATUSES,
  applyCidrInput,
  hasActiveFilters,
  type FilterState,
} from '../lib/filters.ts';
import { cn } from '../lib/utils.ts';
import { Badge } from './ui/badge.tsx';
import { Button } from './ui/button.tsx';
import { Checkbox } from './ui/checkbox.tsx';
import { Input } from './ui/input.tsx';
import { Separator } from './ui/separator.tsx';
import { Switch } from './ui/switch.tsx';

export interface FilterPanelProps {
  filters: FilterState;
  maxHopCount: number;
  maxRttMs: number;
  onChange: (next: FilterState) => void;
  onReset: () => void;
  onClose: () => void;
}

function parseOptionalNumber(raw: string): number | null {
  const s = raw.trim();
  if (!s) return null;
  const n = Number(s);
  return Number.isFinite(n) && n >= 0 ? n : null;
}

export function FilterPanel({
  filters,
  maxHopCount,
  maxRttMs,
  onChange,
  onReset,
  onClose,
}: FilterPanelProps) {
  const active = hasActiveFilters(filters);

  const toggleStatus = (status: HostStatus) => {
    onChange({
      ...filters,
      statuses: {
        ...filters.statuses,
        [status]: !filters.statuses[status],
      },
    });
  };

  return (
    <div
      className="animate-hr-popover absolute left-0 z-40 mt-2 w-80 rounded-lg border border-border bg-popover p-4 text-xs text-popover-foreground shadow-2xl"
      role="dialog"
      aria-label="Filter topology"
    >
      <div className="mb-3 flex items-center justify-between">
        <div className="flex items-center gap-2">
          <h3 className="text-sm font-semibold leading-none">Filters</h3>
          {active && <Badge variant="info" className="px-1.5 py-0 text-[10px]">Active</Badge>}
        </div>
        <div className="flex items-center gap-1">
          {active && (
            <Button variant="ghost" size="sm" onClick={onReset} className="h-7 px-2 text-[11px]">
              <RotateCcw className="h-3 w-3" />
              Reset
            </Button>
          )}
          <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="Close filter panel">
            <X className="h-3.5 w-3.5" />
          </Button>
        </div>
      </div>

      <div className="space-y-3.5">
        {/* Filter Mode: Dim vs Hide */}
        <div>
          <div className="mb-1.5 text-[11px] font-medium text-muted-foreground">
            Non-matching nodes
          </div>
          <div className="grid grid-cols-2 gap-1 rounded-lg border border-border bg-muted p-0.5">
            {(['dim', 'hide'] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => onChange({ ...filters, mode: m })}
                className={cn(
                  'rounded-md py-1 text-xs font-medium capitalize transition-colors cursor-pointer',
                  filters.mode === m
                    ? 'bg-background text-foreground shadow-xs'
                    : 'text-muted-foreground hover:text-foreground',
                )}
              >
                {m}
              </button>
            ))}
          </div>
        </div>

        {/* RTT Range */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px]">
            <span className="font-medium text-muted-foreground">RTT (ms)</span>
            <span className="mono text-[10px] text-muted-foreground/75">
              max {Math.ceil(maxRttMs || 0)} ms
            </span>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <Input
              type="number"
              min={0}
              step="any"
              placeholder="Min"
              value={filters.minRtt ?? ''}
              onChange={(e) =>
                onChange({ ...filters, minRtt: parseOptionalNumber(e.target.value) })
              }
              className="mono"
            />
            <Input
              type="number"
              min={0}
              step="any"
              placeholder="Max"
              value={filters.maxRtt ?? ''}
              onChange={(e) =>
                onChange({ ...filters, maxRtt: parseOptionalNumber(e.target.value) })
              }
              className="mono"
            />
          </div>
          <label className="flex cursor-pointer items-center gap-2 pt-0.5 text-[11px] text-muted-foreground hover:text-foreground">
            <Checkbox
              checked={filters.includeNoRtt}
              onCheckedChange={(checked) =>
                onChange({ ...filters, includeNoRtt: checked })
              }
            />
            <span>Include nodes with no RTT</span>
          </label>
        </div>

        {/* Hop Range */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px]">
            <span className="font-medium text-muted-foreground">Hop Count</span>
            <span className="mono text-[10px] text-muted-foreground/75">
              max {maxHopCount}
            </span>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <Input
              type="number"
              min={0}
              step={1}
              placeholder="Min"
              value={filters.minHop ?? ''}
              onChange={(e) =>
                onChange({ ...filters, minHop: parseOptionalNumber(e.target.value) })
              }
              className="mono"
            />
            <Input
              type="number"
              min={0}
              step={1}
              placeholder="Max"
              value={filters.maxHop ?? ''}
              onChange={(e) =>
                onChange({ ...filters, maxHop: parseOptionalNumber(e.target.value) })
              }
              className="mono"
            />
          </div>
          <label className="flex cursor-pointer items-center gap-2 pt-0.5 text-[11px] text-muted-foreground hover:text-foreground">
            <Checkbox
              checked={filters.includeUnplaced}
              onCheckedChange={(checked) =>
                onChange({ ...filters, includeUnplaced: checked })
              }
            />
            <span>Include unplaced nodes</span>
          </label>
        </div>

        {/* CIDR Filter */}
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-[11px]">
            <span className="font-medium text-muted-foreground">IP / CIDR</span>
            {filters.activeCidr && (
              <Badge variant="success" className="mono px-1.5 py-0 text-[10px]">
                {filters.activeCidr.normalized}
              </Badge>
            )}
          </div>
          <Input
            placeholder="192.168.1.0/24 or 2001:db8::/32"
            value={filters.cidrText}
            onChange={(e) => onChange(applyCidrInput(filters, e.target.value))}
            className={cn(
              'mono',
              filters.cidrError && 'border-amber-500/60 focus-visible:ring-amber-500/50',
            )}
          />
          {filters.cidrError && (
            <p className="text-[10px] text-amber-300">
              {filters.cidrError}
              {filters.activeCidr ? ` (keeping ${filters.activeCidr.normalized})` : ''}
            </p>
          )}
        </div>

        {/* Host Status */}
        <div className="space-y-1.5">
          <div className="text-[11px] font-medium text-muted-foreground">
            Target host status
          </div>
          <div className="grid grid-cols-2 gap-1.5">
            {ALL_HOST_STATUSES.map((status) => (
              <label
                key={status}
                className="flex cursor-pointer items-center gap-2 rounded-md border border-border bg-muted/40 px-2.5 py-1.5 capitalize text-foreground transition-colors hover:bg-muted"
              >
                <Checkbox
                  checked={filters.statuses[status]}
                  onCheckedChange={() => toggleStatus(status)}
                />
                <span>{status}</span>
              </label>
            ))}
          </div>
        </div>

        <Separator />

        {/* Show Silent Hops */}
        <div className="flex items-center justify-between">
          <div>
            <label htmlFor="hr-silent-hops" className="cursor-pointer font-medium text-foreground">
              Show silent hops
            </label>
            <p className="text-[10px] text-muted-foreground">Unresponsive TTL placeholders</p>
          </div>
          <Switch
            id="hr-silent-hops"
            checked={filters.showSilentHops}
            onCheckedChange={(checked) =>
              onChange({ ...filters, showSilentHops: checked })
            }
          />
        </div>
      </div>
    </div>
  );
}
