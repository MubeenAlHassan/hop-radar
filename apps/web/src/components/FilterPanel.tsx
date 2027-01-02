import { RotateCcwIcon, XIcon } from 'lucide-react';
import type { HostStatus } from '@hop-radar/parser';
import {
  ALL_HOST_STATUSES,
  applyCidrInput,
  hasActiveFilters,
  type FilterState,
} from '@/lib/filters';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import {
  Field,
  FieldContent,
  FieldDescription,
  FieldError,
  FieldGroup,
  FieldLabel,
  FieldLegend,
  FieldSet,
} from '@/components/ui/field';
import { Input } from '@/components/ui/input';
import { PopoverDescription, PopoverHeader, PopoverTitle } from '@/components/ui/popover';
import { Separator } from '@/components/ui/separator';
import { Switch } from '@/components/ui/switch';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';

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
    <div className="flex flex-col gap-3.5 text-xs">
      <div className="flex items-start justify-between gap-2">
        <PopoverHeader>
          <div className="flex items-center gap-2">
            <PopoverTitle className="text-sm font-semibold">Filters</PopoverTitle>
            {active && <Badge variant="info">Active</Badge>}
          </div>
          <PopoverDescription className="text-[11px]">
            Narrow visible hosts and hops
          </PopoverDescription>
        </PopoverHeader>
        <div className="flex items-center gap-1">
          {active && (
            <Button variant="ghost" size="xs" onClick={onReset}>
              <RotateCcwIcon data-icon="inline-start" aria-hidden="true" />
              Reset
            </Button>
          )}
          <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="Close filter panel">
            <XIcon />
          </Button>
        </div>
      </div>

      <FieldGroup className="gap-3.5">
        <Field className="gap-1.5">
          <FieldLabel className="text-[11px] font-medium text-muted-foreground">
            Non-matching nodes
          </FieldLabel>
          <ToggleGroup
            variant="outline"
            size="sm"
            spacing={0}
            aria-label="Non-matching node behavior"
            value={[filters.mode]}
            onValueChange={(vals) => {
              const next = vals[0] as 'dim' | 'hide' | undefined;
              if (next) onChange({ ...filters, mode: next });
            }}
            className="w-full"
          >
            <ToggleGroupItem value="dim" className="flex-1 text-xs">Dim</ToggleGroupItem>
            <ToggleGroupItem value="hide" className="flex-1 text-xs">Hide</ToggleGroupItem>
          </ToggleGroup>
        </Field>

        <FieldSet className="gap-2">
          <div className="flex items-center justify-between text-[11px]">
            <FieldLegend variant="label" className="mb-0 text-[11px] font-medium text-muted-foreground">
              RTT (ms)
            </FieldLegend>
            <span className="mono text-muted-foreground">
              max {Math.ceil(maxRttMs || 0)} ms
            </span>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div className="flex flex-col gap-1">
              <FieldLabel htmlFor="hr-filter-min-rtt" className="text-[11px] font-normal text-muted-foreground">
                Min
              </FieldLabel>
              <Input
                id="hr-filter-min-rtt"
                name="min-rtt-ms"
                aria-label="Minimum RTT in milliseconds"
                autoComplete="off"
                type="number"
                min={0}
                step="any"
                placeholder="0"
                value={filters.minRtt ?? ''}
                onChange={(e) =>
                  onChange({ ...filters, minRtt: parseOptionalNumber(e.target.value) })
                }
                className="mono text-xs"
              />
            </div>
            <div className="flex flex-col gap-1">
              <FieldLabel htmlFor="hr-filter-max-rtt" className="text-[11px] font-normal text-muted-foreground">
                Max
              </FieldLabel>
              <Input
                id="hr-filter-max-rtt"
                name="max-rtt-ms"
                aria-label="Maximum RTT in milliseconds"
                autoComplete="off"
                type="number"
                min={0}
                step="any"
                placeholder="Any"
                value={filters.maxRtt ?? ''}
                onChange={(e) =>
                  onChange({ ...filters, maxRtt: parseOptionalNumber(e.target.value) })
                }
                className="mono text-xs"
              />
            </div>
          </div>
          <Field orientation="horizontal" className="gap-2">
            <Checkbox
              id="hr-filter-no-rtt"
              checked={filters.includeNoRtt}
              onCheckedChange={(checked) =>
                onChange({ ...filters, includeNoRtt: Boolean(checked) })
              }
            />
            <FieldLabel htmlFor="hr-filter-no-rtt" className="text-[11px] font-normal text-muted-foreground">
              Include nodes with no RTT
            </FieldLabel>
          </Field>
        </FieldSet>

        <FieldSet className="gap-2">
          <div className="flex items-center justify-between text-[11px]">
            <FieldLegend variant="label" className="mb-0 text-[11px] font-medium text-muted-foreground">
              Hop count
            </FieldLegend>
            <span className="mono text-muted-foreground">
              max {maxHopCount}
            </span>
          </div>
          <div className="grid grid-cols-2 gap-2">
            <div className="flex flex-col gap-1">
              <FieldLabel htmlFor="hr-filter-min-hop" className="text-[11px] font-normal text-muted-foreground">
                Min
              </FieldLabel>
              <Input
                id="hr-filter-min-hop"
                name="min-hop"
                aria-label="Minimum hop count"
                autoComplete="off"
                type="number"
                min={0}
                step={1}
                placeholder="0"
                value={filters.minHop ?? ''}
                onChange={(e) =>
                  onChange({ ...filters, minHop: parseOptionalNumber(e.target.value) })
                }
                className="mono text-xs"
              />
            </div>
            <div className="flex flex-col gap-1">
              <FieldLabel htmlFor="hr-filter-max-hop" className="text-[11px] font-normal text-muted-foreground">
                Max
              </FieldLabel>
              <Input
                id="hr-filter-max-hop"
                name="max-hop"
                aria-label="Maximum hop count"
                autoComplete="off"
                type="number"
                min={0}
                step={1}
                placeholder="Any"
                value={filters.maxHop ?? ''}
                onChange={(e) =>
                  onChange({ ...filters, maxHop: parseOptionalNumber(e.target.value) })
                }
                className="mono text-xs"
              />
            </div>
          </div>
          <Field orientation="horizontal" className="gap-2">
            <Checkbox
              id="hr-filter-unplaced"
              checked={filters.includeUnplaced}
              onCheckedChange={(checked) =>
                onChange({ ...filters, includeUnplaced: Boolean(checked) })
              }
            />
            <FieldLabel htmlFor="hr-filter-unplaced" className="text-[11px] font-normal text-muted-foreground">
              Include unplaced nodes
            </FieldLabel>
          </Field>
        </FieldSet>

        <Field data-invalid={Boolean(filters.cidrError) || undefined} className="gap-1.5">
          <div className="flex items-center justify-between text-[11px]">
            <FieldLabel htmlFor="hr-filter-cidr" className="text-[11px] font-medium text-muted-foreground">
              IP / CIDR
            </FieldLabel>
            {filters.activeCidr && (
              <Badge variant="success" className="mono">
                {filters.activeCidr.normalized}
              </Badge>
            )}
          </div>
          <Input
            id="hr-filter-cidr"
            name="cidr-filter"
            autoComplete="off"
            spellCheck={false}
            aria-invalid={Boolean(filters.cidrError)}
            placeholder="192.168.1.0/24 or 2001:db8::/32…"
            value={filters.cidrText}
            onChange={(e) => onChange(applyCidrInput(filters, e.target.value))}
            className="mono text-xs"
          />
          {filters.cidrError && (
            <FieldError aria-live="polite" className="text-[11px]">
              {filters.cidrError}
              {filters.activeCidr ? ` (keeping ${filters.activeCidr.normalized})` : ''}
            </FieldError>
          )}
        </Field>

        <FieldSet className="gap-1.5">
          <FieldLegend variant="label" className="mb-0 text-[11px] font-medium text-muted-foreground">
            Target host status
          </FieldLegend>
          <div className="grid grid-cols-2 gap-2">
            {ALL_HOST_STATUSES.map((status) => (
              <Field
                key={status}
                orientation="horizontal"
                className="gap-2 rounded-md border border-border bg-muted/40 px-2.5 py-2 transition-colors hover:bg-muted"
              >
                <Checkbox
                  id={`hr-status-${status}`}
                  checked={filters.statuses[status]}
                  onCheckedChange={() => toggleStatus(status)}
                />
                <FieldLabel
                  htmlFor={`hr-status-${status}`}
                  className="w-full cursor-pointer text-xs font-normal capitalize text-foreground"
                >
                  {status}
                </FieldLabel>
              </Field>
            ))}
          </div>
        </FieldSet>

        <Separator />

        <Field orientation="horizontal" className="justify-between gap-2">
          <FieldContent>
            <FieldLabel htmlFor="hr-silent-hops" className="text-xs font-medium text-foreground">
              Show silent hops
            </FieldLabel>
            <FieldDescription className="text-[11px]">
              Unresponsive TTL placeholders
            </FieldDescription>
          </FieldContent>
          <Switch
            id="hr-silent-hops"
            checked={filters.showSilentHops}
            onCheckedChange={(checked) =>
              onChange({ ...filters, showSilentHops: Boolean(checked) })
            }
          />
        </Field>
      </FieldGroup>
    </div>
  );
}
