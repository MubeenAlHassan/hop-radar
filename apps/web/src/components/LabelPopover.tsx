import { ListTreeIcon, XIcon } from 'lucide-react';
import type { LabelMode } from '@/lib/labelLayout';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Field, FieldLabel } from '@/components/ui/field';
import { PopoverDescription, PopoverHeader, PopoverTitle } from '@/components/ui/popover';
import { Separator } from '@/components/ui/separator';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';

export interface LabelPopoverProps {
  mode: LabelMode;
  eligibleCount: number;
  sideRailOpen?: boolean;
  onModeChange: (mode: LabelMode) => void;
  onClose: () => void;
}

export function LabelPopover({
  mode,
  eligibleCount,
  sideRailOpen = false,
  onModeChange,
  onClose,
}: LabelPopoverProps) {
  const badgeLabel =
    mode === 'radial' ? 'Radial' : sideRailOpen ? 'Clean' : 'Inline';
  const summaryText =
    mode === 'radial'
      ? `${eligibleCount} host${eligibleCount === 1 ? '' : 's'} angled radially · hover for IP`
      : sideRailOpen
        ? 'Clean radar (routers + active host) with Side Rail'
        : `${eligibleCount} host${eligibleCount === 1 ? '' : 's'} labeled inline (default)`;

  return (
    <div className="flex flex-col gap-3.5 text-xs">
      <div className="flex items-start justify-between gap-2">
        <PopoverHeader>
          <div className="flex items-center gap-2">
            <PopoverTitle className="flex items-center gap-1.5 text-sm font-semibold">
              <ListTreeIcon className="size-3.5 text-info" aria-hidden="true" />
              Labels
            </PopoverTitle>
            <Badge variant={mode === 'radial' || sideRailOpen ? 'info' : 'muted'}>
              {badgeLabel}
            </Badge>
          </div>
          <PopoverDescription className="text-[11px] tabular-nums">
            {summaryText}
          </PopoverDescription>
        </PopoverHeader>
        <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="Close label panel">
          <XIcon />
        </Button>
      </div>

      <Field className="gap-1.5">
        <FieldLabel className="text-[11px] font-medium text-muted-foreground">Placement</FieldLabel>
        <ToggleGroup
          variant="outline"
          size="sm"
          spacing={0}
          aria-label="Label placement mode"
          value={[mode]}
          onValueChange={(vals) => {
            const next = vals[0] as LabelMode | undefined;
            if (next) onModeChange(next);
          }}
          className="w-full"
        >
          <ToggleGroupItem value="inline" className="flex-1 text-xs">Inline</ToggleGroupItem>
          <ToggleGroupItem value="radial" className="flex-1 text-xs">Radial</ToggleGroupItem>
        </ToggleGroup>
      </Field>

      <Separator />

      <div className="flex flex-col gap-1.5 text-[11px] text-muted-foreground">
        <div className="flex items-center justify-between">
          <span>Inline halos (default)</span>
          <span className="mono text-foreground">Standard</span>
        </div>
        <div className="flex items-center justify-between">
          <span>Radial fan labels</span>
          <span className="mono text-foreground">Angled</span>
        </div>
        <div className="flex items-center justify-between">
          <span>Clean radar + Side Rail</span>
          <span className="mono text-foreground">Rail toggle</span>
        </div>
        <div className="flex items-center justify-between">
          <span>Collapsible cluster pills</span>
          <span className="mono text-foreground">Clusters</span>
        </div>
      </div>
    </div>
  );
}
