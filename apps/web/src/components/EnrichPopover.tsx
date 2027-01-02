import { useRef } from 'react';
import { FileUpIcon, RadarIcon, XIcon } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { Checkbox } from '@/components/ui/checkbox';
import { Field, FieldContent, FieldDescription, FieldLabel } from '@/components/ui/field';
import { PopoverDescription, PopoverHeader, PopoverTitle } from '@/components/ui/popover';
import { Separator } from '@/components/ui/separator';
import { Spinner } from '@/components/ui/spinner';
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip';

export interface EnrichPopoverProps {
  eligibleIpCount: number;
  probeHostCount: number;
  includeAppProbes: boolean;
  onIncludeAppProbesChange: (checked: boolean) => void;
  running: boolean;
  onRunLanDiscovery: () => void;
  onImportDhcpFile: (file: File) => void;
  onClose: () => void;
}

export function EnrichPopover({
  eligibleIpCount,
  probeHostCount,
  includeAppProbes,
  onIncludeAppProbesChange,
  running,
  onRunLanDiscovery,
  onImportDhcpFile,
  onClose,
}: EnrichPopoverProps) {
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  return (
    <div className="flex flex-col gap-3 text-xs">
      <div className="flex items-start justify-between gap-2">
        <PopoverHeader>
          <PopoverTitle className="text-sm font-semibold">Enrich</PopoverTitle>
          <PopoverDescription className="text-[11px]">
            Augment Nmap data (strictly user-initiated)
          </PopoverDescription>
        </PopoverHeader>
        <Button variant="ghost" size="icon-sm" onClick={onClose} aria-label="Close enrich popover">
          <XIcon />
        </Button>
      </div>

      <div className="flex flex-col gap-2.5 rounded-lg border border-border bg-muted/40 p-3">
        <div className="flex items-center justify-between gap-2">
          <span className="text-xs font-medium text-foreground">LAN discovery sweep</span>
          <span className="mono text-[11px] text-muted-foreground">
            {eligibleIpCount} IP{eligibleIpCount === 1 ? '' : 's'}
          </span>
        </div>
        <p className="text-[11px] leading-relaxed text-muted-foreground">
          Queries mDNS, SSDP/UPnP, ONVIF/WS-Discovery, and NetBIOS (~3 s, no root).
        </p>
        <Tooltip>
          <TooltipTrigger
            render={
              <div className="w-full rounded-md border border-border bg-background px-2.5 py-2 transition-colors hover:border-muted-foreground/60" />
            }
          >
            <Field orientation="horizontal" data-disabled={running || probeHostCount === 0 || undefined}>
              <Checkbox
                id="hr-enrich-app-probes"
                checked={includeAppProbes}
                onCheckedChange={(checked) => onIncludeAppProbesChange(Boolean(checked))}
                disabled={running || probeHostCount === 0}
              />
              <FieldContent>
                <FieldLabel htmlFor="hr-enrich-app-probes" className="text-[11px] font-medium">
                  App fingerprinting ({probeHostCount} host{probeHostCount === 1 ? '' : 's'})
                </FieldLabel>
                <FieldDescription className="text-[11px]">
                  HTTP/TLS/SSH/RTSP metadata &amp; favicon hash
                </FieldDescription>
              </FieldContent>
            </Field>
          </TooltipTrigger>
          <TooltipContent side="bottom" align="end">
            Read-only HTTP GET /, favicon hash, TLS cert, SSH &amp; RTSP banners
          </TooltipContent>
        </Tooltip>
        <Button
          variant="default"
          size="sm"
          disabled={running || eligibleIpCount === 0}
          onClick={onRunLanDiscovery}
          className="w-full"
        >
          {running ? (
            <>
              <Spinner data-icon="inline-start" aria-hidden="true" />
              Probing LAN…
            </>
          ) : (
            <>
              <RadarIcon data-icon="inline-start" aria-hidden="true" />
              Run LAN discovery
            </>
          )}
        </Button>
      </div>

      <Separator />

      <div className="flex flex-col gap-2.5 rounded-lg border border-border bg-muted/40 p-3">
        <div className="text-xs font-medium text-foreground">Import DHCP leases</div>
        <p className="text-[11px] leading-relaxed text-muted-foreground">
          Parses <span translate="no" className="mono text-foreground">dnsmasq.leases</span>, Kea CSV, or ISC{' '}
          <span translate="no" className="mono text-foreground">dhcpd.leases</span> locally (max 5 MB).
        </p>
        <input
          ref={fileInputRef}
          type="file"
          accept=".leases,.csv,.txt,text/plain"
          className="hidden"
          onChange={(e) => {
            const file = e.target.files?.[0];
            e.target.value = '';
            if (file) onImportDhcpFile(file);
          }}
        />
        <Button
          variant="outline"
          size="sm"
          disabled={running}
          onClick={() => fileInputRef.current?.click()}
          className="w-full"
        >
          <FileUpIcon data-icon="inline-start" aria-hidden="true" />
          Choose lease file…
        </Button>
      </div>
    </div>
  );
}
