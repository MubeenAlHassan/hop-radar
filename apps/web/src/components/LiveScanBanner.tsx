import { getScanXmlUrl, type LiveScanInfo } from '../lib/api.ts';
import { formatElapsed } from '../lib/format.ts';

export interface LiveScanBannerProps {
  liveScan: LiveScanInfo;
  cancelling: boolean;
  loadingResult: boolean;
  onCancel: () => void;
  onLoadResult: () => void;
  onDismiss: () => void;
}

export function LiveScanBanner({
  liveScan,
  cancelling,
  loadingResult,
  onCancel,
  onLoadResult,
  onDismiss,
}: LiveScanBannerProps) {
  const isRunning = liveScan.status === 'running';
  const isCompleted = liveScan.status === 'completed';
  const isFailed = liveScan.status === 'failed';

  const borderClass = isRunning
    ? 'border-sky-500/40 bg-sky-950/70 text-sky-100'
    : isCompleted
      ? 'border-teal-500/40 bg-teal-950/70 text-teal-100'
      : isFailed
        ? 'border-rose-500/40 bg-rose-950/70 text-rose-100'
        : 'border-slate-500/40 bg-slate-900/80 text-slate-200';

  const pct =
    liveScan.progress !== null && liveScan.progress !== undefined
      ? Math.max(0, Math.min(100, Math.round(liveScan.progress)))
      : null;

  return (
    <div
      className={`flex flex-wrap items-center justify-between gap-2 border-b px-4 py-1.5 text-xs ${borderClass}`}
    >
      <div className="flex min-w-0 flex-1 items-center gap-2.5">
        {isRunning && (
          <span className="h-2 w-2 shrink-0 animate-pulse rounded-full bg-sky-400" />
        )}
        <span className="font-semibold">
          {isRunning
            ? 'Live scan running'
            : isCompleted
              ? 'Live scan completed'
              : isFailed
                ? 'Live scan failed'
                : 'Live scan cancelled'}
        </span>
        {liveScan.phase && (
          <span className="truncate text-[11px] opacity-80">{liveScan.phase}</span>
        )}
        {liveScan.message && !liveScan.phase && (
          <span className="truncate text-[11px] opacity-80">{liveScan.message}</span>
        )}
        {liveScan.error && (
          <span className="truncate text-[11px] text-rose-200">{liveScan.error}</span>
        )}
        {pct !== null && (
          <div className="hidden items-center gap-1.5 sm:flex">
            <div className="h-1.5 w-24 overflow-hidden rounded-full bg-black/30">
              <div
                className="h-full rounded-full bg-sky-400 transition-all"
                style={{ width: `${pct}%` }}
              />
            </div>
            <span className="mono text-[10px] opacity-80">{pct}%</span>
          </div>
        )}
        {liveScan.elapsedSec !== null && liveScan.elapsedSec !== undefined && (
          <span className="mono text-[10px] opacity-75">
            {formatElapsed(liveScan.elapsedSec)}
          </span>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-2">
        {isRunning && (
          <button
            type="button"
            disabled={cancelling}
            onClick={onCancel}
            className="rounded border border-rose-400/50 bg-rose-500/20 px-2.5 py-0.5 text-[11px] font-medium text-rose-100 hover:bg-rose-500/35 disabled:opacity-50"
          >
            {cancelling ? 'Cancelling…' : 'Cancel'}
          </button>
        )}
        {(isCompleted || liveScan.status === 'cancelled') && liveScan.hasResult && (
          <button
            type="button"
            disabled={loadingResult}
            onClick={onLoadResult}
            className="rounded border border-teal-400/50 bg-teal-500/20 px-2.5 py-0.5 text-[11px] font-medium text-teal-100 hover:bg-teal-500/35 disabled:opacity-50"
          >
            {loadingResult ? 'Loading…' : liveScan.status === 'cancelled' ? 'Load Partial' : 'Load Result'}
          </button>
        )}
        {(isCompleted || liveScan.status === 'cancelled' || isFailed) && liveScan.hasXml && (
          <a
            href={getScanXmlUrl(liveScan.id)}
            download={`hopradar-${liveScan.id}.xml`}
            className="rounded border border-white/20 bg-white/10 px-2.5 py-0.5 text-[11px] font-medium hover:bg-white/20"
          >
            Download XML
          </a>
        )}
        {!isRunning && (
          <button
            type="button"
            onClick={onDismiss}
            className="rounded px-1.5 py-0.5 text-xs opacity-75 hover:opacity-100"
            aria-label="Dismiss scan banner"
          >
            ✕
          </button>
        )}
      </div>
    </div>
  );
}
