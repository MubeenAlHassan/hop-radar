import { ChevronRightIcon, ChevronsDownUpIcon, ChevronsUpDownIcon, LayersIcon, XIcon } from 'lucide-react';
import {
  AUTO_CLUSTER_THRESHOLD,
  type ClusterGroupBy,
  type ClusterMode,
  type ClusterPillMeta,
} from '@/lib/clusters';
import { cn } from '@/lib/utils';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Empty, EmptyDescription } from '@/components/ui/empty';
import { Field, FieldGroup, FieldLabel } from '@/components/ui/field';
import { PopoverDescription, PopoverHeader, PopoverTitle } from '@/components/ui/popover';
import { Separator } from '@/components/ui/separator';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';

export interface ClusterPopoverProps {
  mode: ClusterMode;
  groupBy: ClusterGroupBy;
  isActive: boolean;
  autoTriggered: boolean;
  eligibleCount: number;
  clusters: ClusterPillMeta[];
  collapsedCount: number;
  expandedCount: number;
  onModeChange: (mode: ClusterMode) => void;
  onGroupByChange: (groupBy: ClusterGroupBy) => void;
  onToggleCluster: (clusterId: string) => void;
  onExpandAll: () => void;
  onCollapseAll: () => void;
  onClose?: () => void;
}

export function ClusterPopover({
  mode,
  groupBy,
  isActive,
  autoTriggered,
  eligibleCount,
  clusters,
  collapsedCount,
  expandedCount,
  onModeChange,
  onGroupByChange,
  onToggleCluster,
  onExpandAll,
  onCollapseAll,
  onClose,
}: ClusterPopoverProps) {
  return (
    <div className="flex flex-col gap-3.5 text-xs">
      <div className="flex items-start justify-between gap-2">
        <PopoverHeader>
          <div className="flex items-center gap-2">
            <PopoverTitle className="flex items-center gap-1.5 text-sm font-semibold">
              <LayersIcon className="size-3.5 text-cluster" aria-hidden="true" />
              Clusters
            </PopoverTitle>
            {isActive && (
              <Badge variant="cluster">
                {collapsedCount > 0 ? `${collapsedCount} collapsed` : 'All open'}
              </Badge>
            )}
          </div>
          <PopoverDescription className="text-[11px]">
            {mode === 'auto'
              ? autoTriggered
                ? `Auto-enabled (${eligibleCount} ≥ ${AUTO_CLUSTER_THRESHOLD} visible hosts)`
                : `Auto enables at ≥ ${AUTO_CLUSTER_THRESHOLD} visible hosts (${eligibleCount} now)`
              : mode === 'on'
                ? 'Always collapse groups of 3+ leaf hosts'
                : 'Off by default — choose Auto or On to cluster leaves'}
          </PopoverDescription>
        </PopoverHeader>
        {onClose && (
          <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="Close cluster panel">
            <XIcon />
          </Button>
        )}
      </div>

      <FieldGroup className="gap-3">
        <Field className="gap-1.5">
          <FieldLabel className="text-[11px] font-medium text-muted-foreground">Mode</FieldLabel>
          <ToggleGroup
            variant="outline"
            size="sm"
            spacing={0}
            aria-label="Cluster mode"
            value={[mode]}
            onValueChange={(vals) => {
              const next = vals[0] as ClusterMode | undefined;
              if (next) onModeChange(next);
            }}
            className="w-full"
          >
            <ToggleGroupItem value="off" className="flex-1 text-xs">Off</ToggleGroupItem>
            <ToggleGroupItem value="auto" className="flex-1 text-xs">Auto</ToggleGroupItem>
            <ToggleGroupItem value="on" className="flex-1 text-xs">On</ToggleGroupItem>
          </ToggleGroup>
        </Field>

        <Field className="gap-1.5">
          <FieldLabel className="text-[11px] font-medium text-muted-foreground">Group leaves by</FieldLabel>
          <ToggleGroup
            variant="outline"
            size="sm"
            spacing={0}
            aria-label="Group clusters by"
            value={[groupBy]}
            onValueChange={(vals) => {
              const next = vals[0] as ClusterGroupBy | undefined;
              if (next) onGroupByChange(next);
            }}
            className="w-full"
          >
            <ToggleGroupItem value="subnet" className="flex-1 text-xs">/24 subnet</ToggleGroupItem>
            <ToggleGroupItem value="zone" className="flex-1 text-xs">Zone</ToggleGroupItem>
            <ToggleGroupItem value="device" className="flex-1 text-xs">Device</ToggleGroupItem>
          </ToggleGroup>
        </Field>
      </FieldGroup>

      <Separator />

      {clusters.length === 0 ? (
        <Empty className="border border-border bg-muted/30 px-3 py-4">
          <EmptyDescription className="text-[11px]">
            {mode === 'off'
              ? 'Switch mode to Auto or On to collapse dense leaf groups into pills.'
              : !isActive
                ? `Below auto threshold (${AUTO_CLUSTER_THRESHOLD}). Switch to On to cluster groups of 3+ leaves now.`
                : 'No leaf groups of 3+ hosts found for this grouping.'}
          </EmptyDescription>
        </Empty>
      ) : (
        <div className="flex flex-col gap-2">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11px] font-medium text-muted-foreground tabular-nums">
              {clusters.length} group{clusters.length === 1 ? '' : 's'}
            </span>
            <div className="flex items-center gap-1">
              <Button
                variant="ghost"
                size="xs"
                disabled={collapsedCount === 0}
                onClick={onExpandAll}
              >
                <ChevronsUpDownIcon data-icon="inline-start" aria-hidden="true" />
                Expand all
              </Button>
              <Button
                variant="ghost"
                size="xs"
                disabled={expandedCount === 0}
                onClick={onCollapseAll}
              >
                <ChevronsDownUpIcon data-icon="inline-start" aria-hidden="true" />
                Collapse all
              </Button>
            </div>
          </div>

          <div className="flex max-h-56 flex-col gap-1 overflow-y-auto overscroll-contain pr-0.5">
            {clusters.map((cluster) => (
              <button
                key={cluster.clusterId}
                type="button"
                onClick={() => onToggleCluster(cluster.clusterId)}
                className={cn(
                  'flex w-full cursor-pointer items-center justify-between gap-2 rounded-md border px-2.5 py-2 text-left text-[11px] transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring',
                  cluster.isExpanded
                    ? 'border-border bg-muted/40 text-foreground hover:bg-muted/70'
                    : 'border-cluster-border bg-cluster-surface/75 text-cluster hover:border-cluster',
                )}
              >
                <div className="min-w-0 flex-1">
                  <div className="flex items-center gap-1.5">
                    <span
                      className={cn(
                        'size-2 shrink-0 rounded-full',
                        cluster.isExpanded ? 'bg-muted-foreground' : 'bg-cluster',
                      )}
                    />
                    <span className="truncate font-medium">
                      {cluster.isExpanded ? cluster.label : cluster.collapsedText}
                    </span>
                  </div>
                  <div className="mt-0.5 pl-3.5 text-[11px] text-muted-foreground tabular-nums">
                    {cluster.ringLabel} · {cluster.memberCount} hosts
                    {cluster.hasLoop ? ' · loop' : ''}
                  </div>
                </div>
                <span className="inline-flex shrink-0 items-center gap-0.5 text-[11px] font-medium text-muted-foreground">
                  {cluster.isExpanded ? 'Collapse' : 'Expand'}
                  <ChevronRightIcon
                    className={cn(
                      'size-3 transition-transform',
                      cluster.isExpanded && 'rotate-90',
                    )}
                    aria-hidden="true"
                  />
                </span>
              </button>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
