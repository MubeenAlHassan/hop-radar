import { forwardRef, useEffect, useState } from 'react';
import type { SearchMatch } from '../lib/filters.ts';

export interface SearchBarProps {
  query: string;
  onQueryChange: (q: string) => void;
  matches: SearchMatch[];
  dropdownOpen: boolean;
  onDropdownOpenChange: (open: boolean) => void;
  onSelectMatch: (match: SearchMatch) => void;
  onSwitchToDim: () => void;
  onResetFilters: () => void;
}

export const SearchBar = forwardRef<HTMLInputElement, SearchBarProps>(
  function SearchBar(
    {
      query,
      onQueryChange,
      matches,
      dropdownOpen,
      onDropdownOpenChange,
      onSelectMatch,
      onSwitchToDim,
      onResetFilters,
    },
    ref,
  ) {
    const [activeIdx, setActiveIdx] = useState(0);

    useEffect(() => {
      setActiveIdx(0);
    }, [query, matches.length]);

    const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        onDropdownOpenChange(true);
        setActiveIdx((i) => Math.min(i + 1, Math.max(matches.length - 1, 0)));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setActiveIdx((i) => Math.max(i - 1, 0));
      } else if (e.key === 'Enter') {
        if (matches[activeIdx]) {
          e.preventDefault();
          onSelectMatch(matches[activeIdx]);
        }
      }
    };

    const showDropdown = dropdownOpen && query.trim().length > 0;
    const hasHiddenMatches = matches.some((m) => m.isHidden);

    return (
      <div className="relative w-52 sm:w-64">
        <div className="flex items-center rounded-lg border border-[#253357] bg-[#0b1020] px-2.5 py-1 focus-within:border-sky-500/70">
          <span className="mr-1.5 text-xs text-slate-500">⌕</span>
          <input
            ref={ref}
            type="text"
            value={query}
            onChange={(e) => {
              onQueryChange(e.target.value);
              onDropdownOpenChange(true);
            }}
            onFocus={() => {
              if (query.trim()) onDropdownOpenChange(true);
            }}
            onKeyDown={handleKeyDown}
            placeholder="Search IP, port, OS… (/)"
            className="w-full bg-transparent text-xs text-slate-100 placeholder-slate-500 focus:outline-none"
            aria-label="Search topology nodes"
          />
          {query && (
            <button
              type="button"
              onClick={() => {
                onQueryChange('');
                onDropdownOpenChange(false);
              }}
              className="ml-1 text-[11px] text-slate-500 hover:text-slate-200"
              aria-label="Clear search"
            >
              ✕
            </button>
          )}
        </div>

        {showDropdown && (
          <div className="absolute right-0 left-0 z-40 mt-1.5 max-h-72 overflow-y-auto rounded-lg border border-[#2d3e69] bg-[#11182c] shadow-2xl">
            {matches.length === 0 ? (
              <div className="px-3 py-2.5 text-xs text-slate-400">No matches found</div>
            ) : (
              <>
                {hasHiddenMatches && (
                  <div className="flex flex-wrap items-center justify-between gap-1.5 border-b border-[#253357] bg-[#18223d]/80 px-2.5 py-1.5 text-[10px] text-amber-200">
                    <span>Some matches are hidden by filters</span>
                    <div className="flex gap-1.5">
                      <button
                        type="button"
                        onClick={onSwitchToDim}
                        className="rounded bg-amber-500/20 px-1.5 py-0.5 font-medium text-amber-100 hover:bg-amber-500/35"
                      >
                        Switch to Dim
                      </button>
                      <button
                        type="button"
                        onClick={onResetFilters}
                        className="rounded bg-slate-600/40 px-1.5 py-0.5 font-medium text-slate-100 hover:bg-slate-600/60"
                      >
                        Reset
                      </button>
                    </div>
                  </div>
                )}
                {matches.slice(0, 25).map((m, idx) => (
                  <button
                    key={m.nodeId}
                    type="button"
                    onMouseEnter={() => setActiveIdx(idx)}
                    onClick={() => onSelectMatch(m)}
                    className={`flex w-full items-center justify-between gap-2 px-3 py-1.5 text-left text-xs ${
                      idx === activeIdx
                        ? 'bg-[#1f2d52] text-slate-100'
                        : 'text-slate-300 hover:bg-[#18223d]'
                    }`}
                  >
                    <div className="min-w-0">
                      <div className="truncate font-medium">
                        {m.label}
                        {m.isHidden && (
                          <span className="ml-1.5 rounded bg-slate-700/70 px-1 py-0.5 text-[9px] font-normal text-amber-300">
                            (filtered)
                          </span>
                        )}
                      </div>
                      {m.ip && m.ip !== m.label && (
                        <div className="mono truncate text-[10px] text-slate-400">
                          {m.ip}
                        </div>
                      )}
                    </div>
                    <span className="shrink-0 rounded bg-[#0b1020] px-1.5 py-0.5 text-[9px] uppercase text-slate-400">
                      {m.matchedField}
                    </span>
                  </button>
                ))}
              </>
            )}
          </div>
        )}
      </div>
    );
  },
);
