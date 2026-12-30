import { CheckCircle2, Download, Loader2, X, XCircle } from 'lucide-react';
import { getScanXmlUrl, type LiveScanInfo } from '../lib/api.ts';
import { formatElapsed } from '../lib/format.ts';
import { cn } from '../lib/utils.ts';
import { Button, buttonVariants } from './ui/button.tsx';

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

  const toneClass = isRunning
    ? 'border-sky-500/30 bg-sky-950/50 text-sky-100'
    : isCompleted
      ? 'border-emerald-500/30 bg-emerald-950/50 text-emerald-100'
      : isFailed
        ? 'border-rose-500/30 bg-rose-950/50 text-rose-100'
        : 'border-border bg-card text-foreground';

  const pct =
    liveScan.progress !== null && liveScan.progress !== undefined
      ? Math.max(0, Math.min(100, Math.round(liveScan.progress)))
      : null;

  return (
    <div
      className={cn(
        'flex flex-wrap items-center justify-between gap-2 border-b px-4 py-1.5 text-xs',
        toneClass,
      )}
    >
      <div className="flex min-w-0 flex-1 items-center gap-2.5">
        {isRunning ? (
          <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin text-sky-400" />
        ) : isCompleted ? (
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0 text-emerald-400" />
        ) : isFailed ? (
          <XCircle className="h-3.5 w-3.5 shrink-0 text-rose-400" />
        ) : null}

        <span className="font-medium">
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
          <div className="hidden items-center gap-2 sm:flex">
            <div className="h-1.5 w-28 overflow-hidden rounded-full bg-black/40">
              <div
                className="h-full rounded-full bg-sky-400 transition-all"
                style={{ width: `${pct}%` }}
              />
            </div>
            <span className="mono text-[10px] opacity-80">{pct}%</span>
          </div>
        )}
        {liveScan.elapsedSec !== null && liveScan.elapsedSec !== undefined && (
          <span className="mono text-[10px] opacity-70">
            {formatElapsed(liveScan.elapsedSec)}
          </span>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-1.5">
        {isRunning && (
          <Button
            variant="destructive"
            size="sm"
            disabled={cancelling}
            onClick={onCancel}
            className="h-6 px-2.5 text-[11px]"
          >
            {cancelling ? 'Cancelling…' : 'Cancel'}
          </Button>
        )}
        {(isCompleted || liveScan.status === 'cancelled') && liveScan.hasResult && (
          <Button
            variant="default"
            size="sm"
            disabled={loadingResult}
            onClick={onLoadResult}
            className="h-6 px-2.5 text-[11px]"
          >
            {loadingResult ? 'Loading…' : liveScan.status === 'cancelled' ? 'Load Partial' : 'Load Result'}
          </Button>
        )}
        {(isCompleted || liveScan.status === 'cancelled' || isFailed) && liveScan.hasXml && (
          <a
            href={getScanXmlUrl(liveScan.id)}
            download={`hopradar-${liveScan.id}.xml`}
            className={cn(buttonVariants({ variant: 'outline', size: 'sm' }), 'h-6 px-2.5 text-[11px]')}
          >
            <Download className="h-3 w-3" />
            XML
          </a>
        )}
        {!isRunning && (
          <Button
            variant="ghost"
            size="icon-sm"
            onClick={onDismiss}
            className="h-6 w-6"
            aria-label="Dismiss scan banner"
          >
            <X className="h-3.5 w-3.5" />
          </Button>
        )}
      </div>
    </div>
  );
}
