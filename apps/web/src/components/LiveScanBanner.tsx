import { CircleCheckIcon, CircleXIcon, DownloadIcon, XIcon } from 'lucide-react';
import { getScanXmlUrl, type LiveScanInfo } from '@/lib/api';
import { formatElapsed } from '@/lib/format';
import { cn } from '@/lib/utils';
import { Button } from '@/components/ui/button';
import { Progress } from '@/components/ui/progress';
import { Spinner } from '@/components/ui/spinner';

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
    ? 'border-info-border bg-info-muted text-info'
    : isCompleted
      ? 'border-success-border bg-success-muted text-success'
      : isFailed
        ? 'border-destructive/35 bg-destructive/10 text-destructive'
        : 'border-border bg-card text-foreground';

  const pct =
    liveScan.progress !== null && liveScan.progress !== undefined
      ? Math.max(0, Math.min(100, Math.round(liveScan.progress)))
      : null;

  return (
    <div
      role="status"
      aria-live="polite"
      className={cn(
        'flex flex-wrap items-center justify-between gap-2 border-b px-4 py-2 text-xs',
        toneClass,
      )}
    >
      <div className="flex min-w-0 flex-1 items-center gap-2.5">
        {isRunning ? (
          <Spinner className="size-3.5 shrink-0" aria-hidden="true" />
        ) : isCompleted ? (
          <CircleCheckIcon className="size-3.5 shrink-0" aria-hidden="true" />
        ) : isFailed ? (
          <CircleXIcon className="size-3.5 shrink-0" aria-hidden="true" />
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
          <span className="truncate text-[11px] opacity-90">{liveScan.phase}</span>
        )}
        {liveScan.message && !liveScan.phase && (
          <span className="truncate text-[11px] opacity-90">{liveScan.message}</span>
        )}
        {liveScan.error && (
          <span className="truncate text-[11px] opacity-90">{liveScan.error}</span>
        )}

        {pct !== null && (
          <div className="hidden items-center gap-2 sm:flex">
            <Progress value={pct} aria-label="Scan progress" className="w-28" />
            <span className="mono text-[11px] opacity-90">{pct}%</span>
          </div>
        )}
        {liveScan.elapsedSec !== null && liveScan.elapsedSec !== undefined && (
          <span className="mono text-[11px] opacity-90">
            {formatElapsed(liveScan.elapsedSec)}
          </span>
        )}
      </div>

      <div className="flex shrink-0 items-center gap-2">
        {isRunning && (
          <Button
            variant="destructive"
            size="sm"
            disabled={cancelling}
            onClick={onCancel}
          >
            {cancelling && <Spinner data-icon="inline-start" aria-hidden="true" />}
            {cancelling ? 'Cancelling…' : 'Cancel'}
          </Button>
        )}
        {(isCompleted || liveScan.status === 'cancelled') && liveScan.hasResult && (
          <Button
            variant="default"
            size="sm"
            disabled={loadingResult}
            onClick={onLoadResult}
          >
            {loadingResult && <Spinner data-icon="inline-start" aria-hidden="true" />}
            {loadingResult
              ? 'Loading…'
              : liveScan.status === 'cancelled'
                ? 'Load partial'
                : 'Load result'}
          </Button>
        )}
        {(isCompleted || liveScan.status === 'cancelled' || isFailed) && liveScan.hasXml && (
          <Button
            variant="outline"
            size="sm"
            nativeButton={false}
            render={
              <a
                href={getScanXmlUrl(liveScan.id)}
                download={`hopradar-${liveScan.id}.xml`}
              />
            }
          >
            <DownloadIcon data-icon="inline-start" aria-hidden="true" />
            XML
          </Button>
        )}
        {!isRunning && (
          <Button
            variant="ghost"
            size="icon-sm"
            onClick={onDismiss}
            aria-label="Dismiss scan banner"
          >
            <XIcon />
          </Button>
        )}
      </div>
    </div>
  );
}
