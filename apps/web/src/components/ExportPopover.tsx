import { useState } from 'react';
import { Download, Image as ImageIcon, Moon, Sun, X } from 'lucide-react';
import type { ThemeMode } from '../lib/tokens.ts';
import { cn } from '../lib/utils.ts';
import { Button } from './ui/button.tsx';
import { Switch } from './ui/switch.tsx';

export interface ExportPopoverProps {
  onClose: () => void;
  onExport: (opts: { theme: ThemeMode; viewportOnly: boolean; format: 'svg' | 'png' }) => Promise<void>;
}

export function ExportPopover({ onClose, onExport }: ExportPopoverProps) {
  const [theme, setTheme] = useState<ThemeMode>('dark');
  const [viewportOnly, setViewportOnly] = useState(false);
  const [busy, setBusy] = useState<'svg' | 'png' | null>(null);
  const [error, setError] = useState<string | null>(null);

  const runExport = async (format: 'svg' | 'png') => {
    setBusy(format);
    setError(null);
    try {
      await onExport({ theme, viewportOnly, format });
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Export failed.');
    } finally {
      setBusy(null);
    }
  };

  return (
    <div
      className="animate-hr-popover absolute right-0 z-40 mt-2 w-72 rounded-lg border border-border bg-popover p-4 text-xs text-popover-foreground shadow-2xl"
      role="dialog"
      aria-label="Export topology"
    >
      <div className="mb-3 flex items-center justify-between">
        <div>
          <h3 className="text-sm font-semibold leading-none">Export</h3>
          <p className="mt-1 text-[11px] text-muted-foreground">
            Save the current topology map
          </p>
        </div>
        <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="Close export popover">
          <X className="h-3.5 w-3.5" />
        </Button>
      </div>

      {/* Palette toggle */}
      <div className="mb-3.5">
        <div className="mb-1.5 text-[11px] font-medium text-muted-foreground">
          Palette
        </div>
        <div className="grid grid-cols-2 gap-1 rounded-lg border border-border bg-muted p-0.5">
          <button
            type="button"
            onClick={() => setTheme('dark')}
            className={cn(
              'inline-flex items-center justify-center gap-1.5 rounded-md py-1.5 text-xs font-medium transition-colors cursor-pointer',
              theme === 'dark'
                ? 'bg-background text-foreground shadow-xs'
                : 'text-muted-foreground hover:text-foreground',
            )}
          >
            <Moon className="h-3 w-3" />
            Dark
          </button>
          <button
            type="button"
            onClick={() => setTheme('light')}
            className={cn(
              'inline-flex items-center justify-center gap-1.5 rounded-md py-1.5 text-xs font-medium transition-colors cursor-pointer',
              theme === 'light'
                ? 'bg-zinc-100 text-zinc-950 shadow-xs'
                : 'text-muted-foreground hover:text-foreground',
            )}
          >
            <Sun className="h-3 w-3" />
            Light
          </button>
        </div>
      </div>

      {/* Viewport switch */}
      <div className="mb-4 flex items-center justify-between rounded-lg border border-border bg-muted/40 px-3 py-2">
        <label htmlFor="hr-export-viewport" className="cursor-pointer text-xs text-foreground">
          Current viewport only
        </label>
        <Switch
          id="hr-export-viewport"
          checked={viewportOnly}
          onCheckedChange={setViewportOnly}
        />
      </div>

      {error && (
        <div className="mb-3 rounded-md border border-rose-500/30 bg-rose-500/10 px-2.5 py-1.5 text-[11px] text-rose-300">
          {error}
        </div>
      )}

      <div className="grid grid-cols-2 gap-2">
        <Button
          variant="default"
          disabled={busy !== null}
          onClick={() => void runExport('svg')}
        >
          <Download className="h-3.5 w-3.5" />
          {busy === 'svg' ? 'Saving…' : 'SVG'}
        </Button>
        <Button
          variant="secondary"
          disabled={busy !== null}
          onClick={() => void runExport('png')}
        >
          <ImageIcon className="h-3.5 w-3.5" />
          {busy === 'png' ? 'Rendering…' : 'PNG 2×'}
        </Button>
      </div>
    </div>
  );
}
