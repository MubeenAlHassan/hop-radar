import type { HostStatus } from '@hop-radar/parser';
import {
  ALL_HOST_STATUSES,
  applyCidrInput,
  hasActiveFilters,
  type FilterState,
} from '../lib/filters.ts';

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
    <div className="absolute left-0 z-40 mt-2 w-80 rounded-xl border border-[#2d3e69] bg-[#11182c] p-3.5 text-xs text-slate-200 shadow-2xl">
      <div className="mb-3 flex items-center justify-between">
        <span className="font-semibold text-slate-100">Filters</span>
        <div className="flex items-center gap-2">
          {active && (
            <button
              type="button"
              onClick={onReset}
              className="text-[11px] font-medium text-sky-300 hover:text-sky-200"
            >
              Reset all
            </button>
          )}
          <button
            type="button"
            onClick={onClose}
            className="text-slate-400 hover:text-slate-100"
            aria-label="Close filter panel"
          >
            ✕
          </button>
        </div>
      </div>

      <div className="space-y-3">
        {/* Filter Mode: Dim vs Hide */}
        <div>
          <div className="mb-1 text-[10px] uppercase tracking-wider text-slate-400">
            Non-matching nodes
          </div>
          <div className="grid grid-cols-2 gap-1 rounded-lg bg-[#0b1020] p-0.5">
            <button
              type="button"
              onClick={() => onChange({ ...filters, mode: 'dim' })}
              className={`rounded-md py-1 font-medium ${
                filters.mode === 'dim'
                  ? 'bg-[#1f2d52] text-slate-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Dim
            </button>
            <button
              type="button"
              onClick={() => onChange({ ...filters, mode: 'hide' })}
              className={`rounded-md py-1 font-medium ${
                filters.mode === 'hide'
                  ? 'bg-[#1f2d52] text-slate-100'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Hide
            </button>
          </div>
        </div>

        {/* RTT Range */}
        <div>
          <div className="mb-1 flex items-center justify-between text-[10px] uppercase tracking-wider text-slate-400">
            <span>RTT (ms)</span>
            <span className="mono normal-case text-slate-500">
              max {Math.ceil(maxRttMs || 0)}
            </span>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <input
              type="number"
              min={0}
              step="any"
              placeholder="Min ms"
              value={filters.minRtt ?? ''}
              onChange={(e) =>
                onChange({ ...filters, minRtt: parseOptionalNumber(e.target.value) })
              }
              className="mono rounded border border-[#253357] bg-[#0b1020] px-2 py-1 text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
            />
            <input
              type="number"
              min={0}
              step="any"
              placeholder="Max ms"
              value={filters.maxRtt ?? ''}
              onChange={(e) =>
                onChange({ ...filters, maxRtt: parseOptionalNumber(e.target.value) })
              }
              className="mono rounded border border-[#253357] bg-[#0b1020] px-2 py-1 text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>
          <label className="mt-1.5 flex cursor-pointer items-center gap-2 text-[11px] text-slate-300">
            <input
              type="checkbox"
              checked={filters.includeNoRtt}
              onChange={(e) =>
                onChange({ ...filters, includeNoRtt: e.target.checked })
              }
              className="rounded border-[#3b4d78] bg-[#0b1020] text-sky-500"
            />
            <span>Include No RTT</span>
          </label>
        </div>

        {/* Hop Range */}
        <div>
          <div className="mb-1 flex items-center justify-between text-[10px] uppercase tracking-wider text-slate-400">
            <span>Hop Count</span>
            <span className="mono normal-case text-slate-500">max {maxHopCount}</span>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <input
              type="number"
              min={0}
              step={1}
              placeholder="Min hop"
              value={filters.minHop ?? ''}
              onChange={(e) =>
                onChange({ ...filters, minHop: parseOptionalNumber(e.target.value) })
              }
              className="mono rounded border border-[#253357] bg-[#0b1020] px-2 py-1 text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
            />
            <input
              type="number"
              min={0}
              step={1}
              placeholder="Max hop"
              value={filters.maxHop ?? ''}
              onChange={(e) =>
                onChange({ ...filters, maxHop: parseOptionalNumber(e.target.value) })
              }
              className="mono rounded border border-[#253357] bg-[#0b1020] px-2 py-1 text-slate-100 placeholder-slate-500 focus:border-sky-500 focus:outline-none"
            />
          </div>
          <label className="mt-1.5 flex cursor-pointer items-center gap-2 text-[11px] text-slate-300">
            <input
              type="checkbox"
              checked={filters.includeUnplaced}
              onChange={(e) =>
                onChange({ ...filters, includeUnplaced: e.target.checked })
              }
              className="rounded border-[#3b4d78] bg-[#0b1020] text-sky-500"
            />
            <span>Include Unplaced</span>
          </label>
        </div>

        {/* Non-destructive CIDR filter */}
        <div>
          <div className="mb-1 flex items-center justify-between text-[10px] uppercase tracking-wider text-slate-400">
            <span>IP / CIDR (IPv4 or IPv6)</span>
            {filters.activeCidr && (
              <span className="mono normal-case text-teal-300">
                {filters.activeCidr.normalized}
              </span>
            )}
          </div>
          <input
            type="text"
            placeholder="e.g. 192.168.1.0/24 or 2001:db8::/32"
            value={filters.cidrText}
            onChange={(e) => onChange(applyCidrInput(filters, e.target.value))}
            className={`mono w-full rounded border bg-[#0b1020] px-2 py-1 text-slate-100 placeholder-slate-500 focus:outline-none ${
              filters.cidrError
                ? 'border-amber-500/70 focus:border-amber-400'
                : 'border-[#253357] focus:border-sky-500'
            }`}
          />
          {filters.cidrError && (
            <div className="mt-1 text-[10px] text-amber-300">
              {filters.cidrError}
              {filters.activeCidr ? ` (keeping ${filters.activeCidr.normalized})` : ''}
            </div>
          )}
        </div>

        {/* Host Status checkboxes */}
        <div>
          <div className="mb-1.5 text-[10px] uppercase tracking-wider text-slate-400">
            Target Host Status
          </div>
          <div className="grid grid-cols-2 gap-1.5">
            {ALL_HOST_STATUSES.map((status) => (
              <label
                key={status}
                className="flex cursor-pointer items-center gap-2 rounded bg-[#0b1020]/60 px-2 py-1 capitalize text-slate-200 hover:bg-[#18223d]"
              >
                <input
                  type="checkbox"
                  checked={filters.statuses[status]}
                  onChange={() => toggleStatus(status)}
                  className="rounded border-[#3b4d78] bg-[#0b1020] text-sky-500"
                />
                <span>{status}</span>
              </label>
            ))}
          </div>
        </div>

        {/* Show Silent Hops */}
        <label className="flex cursor-pointer items-center justify-between border-t border-[#253357] pt-2.5 text-slate-200">
          <span>Show Silent Hops</span>
          <input
            type="checkbox"
            checked={filters.showSilentHops}
            onChange={(e) =>
              onChange({ ...filters, showSilentHops: e.target.checked })
            }
            className="rounded border-[#3b4d78] bg-[#0b1020] text-sky-500"
          />
        </label>
      </div>
    </div>
  );
}
