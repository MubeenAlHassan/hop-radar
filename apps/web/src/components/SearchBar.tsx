import { forwardRef, useEffect, useRef, useState } from 'react';
import { SearchIcon, XIcon } from 'lucide-react';
import type { SearchMatch } from '@/lib/filters';
import { useClickOutside } from '@/lib/useClickOutside';
import { cn } from '@/lib/utils';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Empty, EmptyDescription } from '@/components/ui/empty';
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from '@/components/ui/input-group';
import { Kbd } from '@/components/ui/kbd';

export interface SearchBarProps {
  query: string;
  onQueryChange: (q: string) => void;
  matches: SearchMatch[];
  collapsedClusterMemberIds?: Set<string>;
  dropdownOpen: boolean;
  onDropdownOpenChange: (open: boolean) => void;
  onSelectMatch: (match: SearchMatch) => void;
  onSwitchToDim: () => void;
  onResetFilters: () => void;
}

const LISTBOX_ID = 'hr-search-results';

export const SearchBar = forwardRef<HTMLInputElement, SearchBarProps>(
  function SearchBar(
    {
      query,
      onQueryChange,
      matches,
      collapsedClusterMemberIds,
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

    const visibleMatches = matches.slice(0, 25);
    const showDropdown = dropdownOpen && query.trim().length > 0;
    const hasHiddenMatches = matches.some((m) => m.isHidden);
    const activeMatch = showDropdown ? visibleMatches[activeIdx] : undefined;

    const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        onDropdownOpenChange(true);
        setActiveIdx((i) => Math.min(i + 1, Math.max(visibleMatches.length - 1, 0)));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setActiveIdx((i) => Math.max(i - 1, 0));
      } else if (e.key === 'Enter') {
        if (visibleMatches[activeIdx]) {
          e.preventDefault();
          onSelectMatch(visibleMatches[activeIdx]);
        }
      }
    };

    return (
      <div ref={containerRef} className="relative w-52 sm:w-64">
        <InputGroup className="bg-background">
          <InputGroupAddon align="inline-start">
            <SearchIcon aria-hidden="true" />
          </InputGroupAddon>
          <InputGroupInput
            ref={ref}
            type="text"
            name="node-search"
            autoComplete="off"
            spellCheck={false}
            role="combobox"
            aria-autocomplete="list"
            aria-expanded={showDropdown}
            aria-controls={LISTBOX_ID}
            aria-activedescendant={activeMatch ? `${LISTBOX_ID}-opt-${activeIdx}` : undefined}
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
            className="text-xs"
            aria-label="Search topology nodes"
          />
          <InputGroupAddon align="inline-end">
            {query ? (
              <InputGroupButton
                size="icon-xs"
                onClick={() => {
                  onQueryChange('');
                  onDropdownOpenChange(false);
                }}
                aria-label="Clear search"
              >
                <XIcon aria-hidden="true" />
              </InputGroupButton>
            ) : (
              <Kbd className="hidden sm:inline-flex">/</Kbd>
            )}
          </InputGroupAddon>
        </InputGroup>

        {showDropdown && (
          <div
            id={LISTBOX_ID}
            role="listbox"
            className="absolute right-0 left-0 z-40 mt-2 max-h-72 overflow-y-auto overscroll-contain rounded-lg border border-border bg-popover p-1.5 shadow-2xl"
          >
            {visibleMatches.length === 0 ? (
              <Empty className="py-4">
                <EmptyDescription className="text-xs">
                  No matching nodes found.
                </EmptyDescription>
              </Empty>
            ) : (
              <div className="flex flex-col gap-0.5">
                {hasHiddenMatches && (
                  <Alert variant="warning" className="mb-1 flex flex-wrap items-center justify-between gap-2 px-2.5 py-2">
                    <AlertDescription className="text-[11px]">
                      Some matches are hidden
                    </AlertDescription>
                    <div className="flex gap-1">
                      <Button variant="outline" size="xs" onClick={onSwitchToDim}>
                        Dim
                      </Button>
                      <Button variant="secondary" size="xs" onClick={onResetFilters}>
                        Reset
                      </Button>
                    </div>
                  </Alert>
                )}
                {visibleMatches.map((m, idx) => (
                  <button
                    key={m.nodeId}
                    id={`${LISTBOX_ID}-opt-${idx}`}
                    type="button"
                    role="option"
                    aria-selected={idx === activeIdx}
                    onMouseEnter={() => setActiveIdx(idx)}
                    onClick={() => onSelectMatch(m)}
                    className={cn(
                      'flex w-full cursor-pointer items-center justify-between gap-2 rounded-md px-2.5 py-2 text-left text-xs transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring',
                      idx === activeIdx
                        ? 'bg-accent text-accent-foreground'
                        : 'text-foreground/90 hover:bg-accent/60',
                    )}
                  >
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 truncate font-medium">
                        <span className="truncate">{m.label}</span>
                        {m.isHidden && <Badge variant="warning">hidden</Badge>}
                        {!m.isHidden && collapsedClusterMemberIds?.has(m.nodeId) && (
                          <Badge variant="cluster">in pill</Badge>
                        )}
                      </div>
                      {m.ip && m.ip !== m.label && (
                        <div translate="no" className="mono truncate text-[11px] text-muted-foreground">
                          {m.ip}
                        </div>
                      )}
                    </div>
                    <Badge variant="muted" className="shrink-0 uppercase">
                      {m.matchedField}
                    </Badge>
                  </button>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    );
  },
);
