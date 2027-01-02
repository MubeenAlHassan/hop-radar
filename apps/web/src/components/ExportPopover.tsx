import { useState } from 'react';
import { DownloadIcon, ImageIcon, MoonIcon, SunIcon, XIcon } from 'lucide-react';
import type { ThemeMode } from '@/lib/tokens';
import { Alert, AlertDescription } from '@/components/ui/alert';
import { Button } from '@/components/ui/button';
import { Field, FieldGroup, FieldLabel } from '@/components/ui/field';
import { PopoverDescription, PopoverHeader, PopoverTitle } from '@/components/ui/popover';
import { Spinner } from '@/components/ui/spinner';
import { Switch } from '@/components/ui/switch';
import { ToggleGroup, ToggleGroupItem } from '@/components/ui/toggle-group';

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
    <div className="flex flex-col gap-3.5 text-xs">
      <div className="flex items-start justify-between gap-2">
        <PopoverHeader>
          <PopoverTitle className="text-sm font-semibold">Export</PopoverTitle>
          <PopoverDescription className="text-[11px]">
            Save the current topology map
          </PopoverDescription>
        </PopoverHeader>
        <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="Close export popover">
          <XIcon />
        </Button>
      </div>

      <FieldGroup className="gap-3.5">
        <Field className="gap-1.5">
          <FieldLabel className="text-[11px] font-medium text-muted-foreground">
            Palette
          </FieldLabel>
          <ToggleGroup
            variant="outline"
            size="sm"
            spacing={0}
            aria-label="Export palette"
            value={[theme]}
            onValueChange={(vals) => {
              const next = vals[0] as ThemeMode | undefined;
              if (next) setTheme(next);
            }}
            className="w-full"
          >
            <ToggleGroupItem value="dark" className="flex-1 text-xs">
              <MoonIcon aria-hidden="true" />
              Dark
            </ToggleGroupItem>
            <ToggleGroupItem value="light" className="flex-1 text-xs">
              <SunIcon aria-hidden="true" />
              Light
            </ToggleGroupItem>
          </ToggleGroup>
        </Field>

        <Field
          orientation="horizontal"
          className="justify-between rounded-lg border border-border bg-muted/40 p-3"
        >
          <FieldLabel htmlFor="hr-export-viewport" className="text-xs font-normal text-foreground">
            Current viewport only
          </FieldLabel>
          <Switch
            id="hr-export-viewport"
            checked={viewportOnly}
            onCheckedChange={(checked) => setViewportOnly(Boolean(checked))}
          />
        </Field>
      </FieldGroup>

      {error && (
        <Alert variant="destructive" aria-live="polite" className="py-2 text-[11px]">
          <AlertDescription className="text-[11px]">{error}</AlertDescription>
        </Alert>
      )}

      <div className="grid grid-cols-2 gap-2">
        <Button
          variant="default"
          size="sm"
          disabled={busy !== null}
          onClick={() => void runExport('svg')}
        >
          {busy === 'svg' ? (
            <Spinner data-icon="inline-start" aria-hidden="true" />
          ) : (
            <DownloadIcon data-icon="inline-start" aria-hidden="true" />
          )}
          {busy === 'svg' ? 'Saving…' : 'SVG'}
        </Button>
        <Button
          variant="secondary"
          size="sm"
          disabled={busy !== null}
          onClick={() => void runExport('png')}
        >
          {busy === 'png' ? (
            <Spinner data-icon="inline-start" aria-hidden="true" />
          ) : (
            <ImageIcon data-icon="inline-start" aria-hidden="true" />
          )}
          {busy === 'png' ? 'Rendering…' : 'PNG 2×'}
        </Button>
      </div>
    </div>
  );
}
