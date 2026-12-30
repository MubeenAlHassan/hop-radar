import type { ReactNode } from 'react';
import { cn } from '../../lib/utils.ts';

export interface TooltipProps {
  label: string;
  shortcut?: string;
  side?: 'top' | 'bottom';
  align?: 'center' | 'end';
  children: ReactNode;
  className?: string;
}

/**
 * Pure-CSS dark shadcn-style tooltip that activates on hover or keyboard focus-within.
 */
export function Tooltip({
  label,
  shortcut,
  side = 'top',
  align = 'center',
  children,
  className,
}: TooltipProps) {
  return (
    <div className={cn('group relative inline-flex', className)}>
      {children}
      <span
        role="tooltip"
        className={cn(
          'pointer-events-none absolute z-50 flex items-center gap-1.5 whitespace-nowrap rounded-md border border-border bg-popover px-2 py-1 text-[11px] font-medium text-popover-foreground opacity-0 shadow-lg transition-opacity duration-150 group-hover:opacity-100 group-focus-within:opacity-100',
          side === 'top' ? 'bottom-full mb-2' : 'top-full mt-2',
          align === 'center' ? 'left-1/2 -translate-x-1/2' : 'right-0',
        )}
      >
        <span>{label}</span>
        {shortcut && (
          <kbd className="mono rounded border border-border bg-muted px-1 py-px text-[10px] text-muted-foreground">
            {shortcut}
          </kbd>
        )}
      </span>
    </div>
  );
}
