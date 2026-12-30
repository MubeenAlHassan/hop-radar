import { forwardRef, useEffect, useRef, useState } from 'react';
import { Search, X } from 'lucide-react';
import type { SearchMatch } from '../lib/filters.ts';
import { useClickOutside } from '../lib/useClickOutside.ts';
import { cn } from '../lib/utils.ts';
import { Badge } from './ui/badge.tsx';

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
    const containerRef = useRef<HTMLDivElement | null>(null);

    useClickOutside(containerRef, dropdownOpen, () => onDropdownOpenChange(false));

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
      <div ref={containerRef} className="relative w-52 sm:w-64">
        <div className="flex h-8 items-center rounded-md border border-input bg-background px-2.5 transition-colors focus-within:ring-1 focus-within:ring-ring">
          <Search className="mr-2 h-3.5 w-3.5 shrink-0 text-muted-foreground" />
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
            placeholder="Search IP, port, OS…"
            className="w-full bg-transparent text-xs text-foreground placeholder:text-muted-foreground/70 focus:outline-none"
            aria-label="Search topology nodes"
          />
          {query ? (
            <button
              type="button"
              onClick={() => {
                onQueryChange('');
                onDropdownOpenChange(false);
              }}
              className="ml-1 rounded p-0.5 text-muted-foreground hover:bg-accent hover:text-foreground cursor-pointer"
              aria-label="Clear search"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          ) : (
            <kbd className="pointer-events-none ml-1.5 hidden h-5 select-none items-center rounded border border-border bg-muted px-1.5 font-mono text-[10px] font-medium text-muted-foreground sm:inline-flex">
              /
            </kbd>
          )}
        </div>

        {showDropdown && (
          <div className="animate-hr-popover absolute right-0 left-0 z-40 mt-1.5 max-h-72 overflow-y-auto rounded-lg border border-border bg-popover p-1 shadow-xl">
            {matches.length === 0 ? (
              <div className="px-3 py-4 text-center text-xs text-muted-foreground">
                No matching nodes found.
              </div>
            ) : (
              <>
                {hasHiddenMatches && (
                  <div className="mb-1 flex flex-wrap items-center justify-between gap-1.5 rounded-md border border-amber-500/25 bg-amber-500/10 px-2.5 py-1.5 text-[11px] text-amber-200">
                    <span>Some matches are hidden</span>
                    <div className="flex gap-1">
                      <button
                        type="button"
                        onClick={onSwitchToDim}
                        className="rounded bg-amber-500/20 px-1.5 py-0.5 font-medium text-amber-100 hover:bg-amber-500/30 cursor-pointer"
                      >
                        Dim
                      </button>
                      <button
                        type="button"
                        onClick={onResetFilters}
                        className="rounded bg-secondary px-1.5 py-0.5 font-medium text-foreground hover:bg-secondary/80 cursor-pointer"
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
                    className={cn(
                      'flex w-full items-center justify-between gap-2 rounded-md px-2.5 py-1.5 text-left text-xs transition-colors cursor-pointer',
                      idx === activeIdx
                        ? 'bg-accent text-accent-foreground'
                        : 'text-foreground/90 hover:bg-accent/60',
                    )}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 truncate font-medium">
                        <span className="truncate">{m.label}</span>
                        {m.isHidden && (
                          <Badge variant="warning" className="px-1.5 py-0 text-[9px]">
                            hidden
                          </Badge>
                        )}
                      </div>
                      {m.ip && m.ip !== m.label && (
                        <div className="mono truncate text-[10px] text-muted-foreground">
                          {m.ip}
                        </div>
                      )}
                    </div>
                    <Badge variant="muted" className="shrink-0 px-1.5 py-0 text-[9px] uppercase">
                      {m.matchedField}
                    </Badge>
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
