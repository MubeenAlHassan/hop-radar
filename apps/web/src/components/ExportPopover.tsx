import { useState } from 'react';
import type { ThemeMode } from '../lib/tokens.ts';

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
    <div className="absolute right-0 z-40 mt-2 w-64 rounded-xl border border-[#2d3e69] bg-[#11182c] p-3 text-xs text-slate-200 shadow-2xl">
      <div className="mb-2.5 flex items-center justify-between">
        <span className="font-semibold text-slate-100">Export Topology</span>
        <button
          type="button"
          onClick={onClose}
          className="text-slate-400 hover:text-slate-100"
          aria-label="Close export popover"
        >
          ✕
        </button>
      </div>

      {/* Theme toggle */}
      <div className="mb-3">
        <div className="mb-1 text-[10px] uppercase tracking-wider text-slate-400">
          Palette
        </div>
        <div className="grid grid-cols-2 gap-1 rounded-lg bg-[#0b1020] p-0.5">
          <button
            type="button"
            onClick={() => setTheme('dark')}
            className={`rounded-md py-1 font-medium ${
              theme === 'dark'
                ? 'bg-[#1f2d52] text-slate-100'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Dark
          </button>
          <button
            type="button"
            onClick={() => setTheme('light')}
            className={`rounded-md py-1 font-medium ${
              theme === 'light'
                ? 'bg-slate-100 text-slate-900'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            Light (Print)
          </button>
        </div>
      </div>

      {/* Current viewport only */}
      <label className="mb-3 flex cursor-pointer items-center gap-2 text-slate-300">
        <input
          type="checkbox"
          checked={viewportOnly}
          onChange={(e) => setViewportOnly(e.target.checked)}
          className="rounded border-[#3b4d78] bg-[#0b1020] text-sky-500 focus:ring-sky-500"
        />
        <span>Current viewport only</span>
      </label>

      {error && (
        <div className="mb-2 rounded border border-rose-500/40 bg-rose-500/10 px-2 py-1 text-[11px] text-rose-300">
          {error}
        </div>
      )}

      <div className="grid grid-cols-2 gap-2">
        <button
          type="button"
          disabled={busy !== null}
          onClick={() => void runExport('svg')}
          className="rounded-lg border border-sky-500/50 bg-sky-500/15 py-1.5 font-medium text-sky-200 hover:bg-sky-500/25 disabled:opacity-50"
        >
          {busy === 'svg' ? 'Saving…' : 'SVG'}
        </button>
        <button
          type="button"
          disabled={busy !== null}
          onClick={() => void runExport('png')}
          className="rounded-lg border border-[#344878] bg-[#18223d] py-1.5 font-medium text-slate-100 hover:bg-[#233258] disabled:opacity-50"
        >
          {busy === 'png' ? 'Rendering…' : 'PNG 2×'}
        </button>
      </div>
    </div>
  );
}
