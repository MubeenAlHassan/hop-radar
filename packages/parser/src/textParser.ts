import { buildTopology } from './buildTopology.js';
import { canonicalizeIp } from './cidr.js';
import {
  parseNonNegativeInt,
  parseStrictFiniteNumber,
  type RawAddress,
  type RawHost,
  type RawScanData,
  type RawTrace,
  type RawTraceHop,
} from './intermediate.js';
import type {
  OsInfo,
  OsMatch,
  ParseScanResult,
  ParseWarning,
  PortInfo,
} from './types.js';

type ActiveSection = 'none' | 'ports' | 'trace';

function isChatterLine(line: string): boolean {
  return (
    line.startsWith('Stats:') ||
    line.startsWith('Discovered open port') ||
    line.startsWith('Initiating ') ||
    line.startsWith('Completed ') ||
    line.startsWith('Scanning ') ||
    line.startsWith('Read data files from:') ||
    line.startsWith('Service Info:') ||
    line.startsWith('SF:') ||
    line.startsWith('SF-Port') ||
    line.startsWith('OS and Service detection') ||
    line.startsWith('Service detection performed') ||
    line.startsWith('Nmap done:') ||
    /^[$#%]\s+nmap\b/.test(line)
  );
}

function parseHostnameAndIp(rawTarget: string): { hostname: string | null; ip: string } | null {
  const trimmed = rawTarget.trim();
  const parenMatch = /^(.+?)\s*\(([^)]+)\)$/.exec(trimmed);
  if (parenMatch) {
    const ip = parenMatch[2].trim();
    const canon = canonicalizeIp(ip);
    if (!canon) return null;
    return { hostname: parenMatch[1].trim(), ip: canon.ip };
  }
  const canon = canonicalizeIp(trimmed);
  if (!canon) return null;
  return { hostname: null, ip: canon.ip };
}

function parseOsInfoMut(host: RawHost): OsInfo {
  if (!host.os) {
    host.os = {
      matches: [],
      deviceTypes: [],
      cpes: [],
      uptimeSeconds: null,
      uptimeLastBoot: null,
      fingerprint: null,
    };
  }
  return host.os;
}

function parsePortLine(line: string, hasReasonColumn: boolean): PortInfo | null {
  const m = /^(\d+)\/(tcp|udp|sctp|ip)\s+(\S+)\s+(\S+)(?:\s+(.*))?$/.exec(line);
  if (!m) return null;
  const portId = parseNonNegativeInt(m[1]);
  if (portId === null) return null;
  const protocol = m[2] as PortInfo['protocol'];
  const state = m[3];
  const rawService = m[4];
  const rest = (m[5] ?? '').trim();

  let tunnel: 'ssl' | null = null;
  let service: string | null = rawService;
  if (rawService.startsWith('ssl/')) {
    tunnel = 'ssl';
    service = rawService.slice(4) || null;
  }

  let reason = '';
  let versionBlob = rest;

  if (hasReasonColumn && rest.length > 0) {
    // Common Nmap reason formats: "syn-ack ttl 64 ...", "reset ttl 64 ...", "syn-ack ..."
    const rMatch = /^([a-z0-9-]+(?:\s+ttl\s+\d+)?)(?:\s+(.*))?$/i.exec(rest);
    if (rMatch) {
      reason = rMatch[1];
      versionBlob = (rMatch[2] ?? '').trim();
    }
  }

  let product: string | null = null;
  let version: string | null = null;
  if (versionBlob.length > 0) {
    const tokens = versionBlob.split(/\s+/);
    product = tokens[0] ?? null;
    version = tokens.length > 1 ? tokens.slice(1).join(' ') : null;
  }

  return {
    protocol,
    portId,
    state,
    reason,
    service,
    product,
    version,
    extrainfo: null,
    tunnel,
  };
}

function parseAggressiveGuesses(raw: string): OsMatch[] {
  const out: OsMatch[] = [];
  for (const part of raw.split(',')) {
    const m = /^(.+?)\s*\((\d{1,3})%\)\s*$/.exec(part.trim());
    if (!m) continue;
    out.push({
      name: m[1].trim(),
      accuracy: Math.min(100, Number(m[2])),
      vendor: null,
      family: null,
      type: null,
      osgen: null,
      cpes: [],
    });
  }
  return out;
}

export function parseNmapText(normalized: string): ParseScanResult {
  const lines = normalized.split('\n');
  const warnings: ParseWarning[] = [];
  const hosts: RawHost[] = [];
  const traceByCanonicalIp = new Map<string, RawTrace>();

  let scannerVersion: string | null = null;
  let args: string | null = null;
  let elapsedSec: number | null = null;
  let complete = false;
  let exitStatus: 'success' | 'error' | 'unknown' = 'unknown';
  let fatalMessage: string | null = null;

  let currentHost: RawHost | null = null;
  let currentHostIp: string | null = null;
  let section: ActiveSection = 'none';
  let portsHaveReason = false;
  let inFingerprintBlock = false;

  const finalizeCurrentHost = () => {
    if (currentHost && currentHostIp && currentHost.trace) {
      traceByCanonicalIp.set(currentHostIp, currentHost.trace);
    }
    currentHost = null;
    currentHostIp = null;
    section = 'none';
    portsHaveReason = false;
  };

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    const rawLine = lines[i];
    const line = rawLine.trim();

    if (line.startsWith('==============NEXT SERVICE FINGERPRINT')) {
      inFingerprintBlock = true;
      continue;
    }
    if (inFingerprintBlock) {
      if (line === '') {
        inFingerprintBlock = false;
        continue;
      }
      if (line.startsWith('Nmap scan report for ') || line.startsWith('Nmap done:')) {
        inFingerprintBlock = false;
      } else {
        continue;
      }
    }

    if (line === '') {
      if (section === 'trace' || section === 'ports') {
        section = 'none';
      }
      continue;
    }

    // Banner / start lines
    const startBanner = /^Starting Nmap\s+([0-9.]+)/.exec(line);
    if (startBanner) {
      scannerVersion = startBanner[1];
      continue;
    }
    const commentBanner = /^#\s+Nmap\s+([0-9.]+)\s+scan initiated .* as:\s+(.+)$/.exec(line);
    if (commentBanner) {
      scannerVersion = commentBanner[1];
      args = commentBanner[2].trim();
      continue;
    }

    // End summary lines
    const doneMatch = /^(?:#\s+)?Nmap done\b.*?\bin\s+([0-9.]+)\s+seconds/.exec(line);
    if (doneMatch) {
      const n = parseStrictFiniteNumber(doneMatch[1]);
      if (n !== null) elapsedSec = n;
      complete = true;
      exitStatus = 'success';
      finalizeCurrentHost();
      continue;
    }

    // Fatal error lines
    if (
      line.includes('Traceroute has to be run as root') ||
      line === 'QUITTING!' ||
      /^ERROR:\s*/.test(line) ||
      /^FATAL:\s*/.test(line)
    ) {
      if (!fatalMessage) {
        fatalMessage = line;
      } else if (line !== 'QUITTING!' && !fatalMessage.includes(line)) {
        fatalMessage = `${fatalMessage} ${line}`;
      }
      warnings.push({ code: 'NMAP_WARNING', message: line, line: lineNum });
      continue;
    }

    // Warning / Note lines
    if (/^(?:Warning|WARNING|Note):\s*/.test(line)) {
      warnings.push({ code: 'NMAP_WARNING', message: line, line: lineNum });
      continue;
    }

    // New host report header
    const hostMatch = /^Nmap scan report for\s+(.+?)(?:\s+\[host down(?:,\s*received\s+([^\s,\]]+)(?:\s+ttl\s+(\d+))?)?\])?$/.exec(line);
    if (hostMatch) {
      finalizeCurrentHost();
      const targetPart = hostMatch[1];
      const downReason = hostMatch[2] ?? null;
      const downTtlStr = hostMatch[3] ?? null;
      const isBracketedDown = line.includes('[host down');

      const parsedTarget = parseHostnameAndIp(targetPart);
      if (!parsedTarget) {
        warnings.push({
          code: 'SKIPPED_HOST_LINE',
          message: `Could not parse IP from host header: "${line}".`,
          line: lineNum,
        });
        continue;
      }

      const canon = canonicalizeIp(parsedTarget.ip)!;
      const addr: RawAddress = {
        addr: canon.ip,
        addrType: canon.family,
        vendor: null,
      };
      currentHost = {
        addresses: [addr],
        hostnames: parsedTarget.hostname ? [{ name: parsedTarget.hostname, type: 'PTR' }] : [],
        status: isBracketedDown ? 'down' : 'unknown',
        statusReason: isBracketedDown ? downReason : null,
        statusReasonTtl: isBracketedDown && downTtlStr ? parseNonNegativeInt(downTtlStr) : null,
        timedOut: false,
        probeMs: null,
        probeVarMs: null,
        timeoutMs: null,
        distance: null,
        ports: [],
        extraPorts: [],
        os: null,
        trace: null,
      };
      currentHostIp = canon.ip;
      hosts.push(currentHost);
      continue;
    }

    if (isChatterLine(line)) {
      if (section === 'trace') section = 'none';
      continue;
    }

    if (!currentHost) continue;

    // Section: TRACEROUTE
    if (section === 'trace' && currentHost.trace) {
      if (/^HOP\s+RTT\s+ADDRESS$/i.test(line)) continue;

      // Prefix collapse: Hop 1 is the same as for <ip> | Hops 1-N are the same as for <ip>
      const refMatch = /^(?:-\s+)?Hops?\s+(\d+)(?:-(\d+))?\s+(?:is|are)\s+the\s+same\s+as\s+for\s+(.+)$/i.exec(line);
      if (refMatch) {
        const startTtl = Number(refMatch[1]);
        const endTtl = refMatch[2] ? Number(refMatch[2]) : startTtl;
        const refTarget = parseHostnameAndIp(refMatch[3]);
        const sourceTrace = refTarget ? traceByCanonicalIp.get(refTarget.ip) : undefined;
        if (!sourceTrace) {
          warnings.push({
            code: 'UNRESOLVED_TRACE_REF',
            message: `Unresolved traceroute reference to "${refMatch[3]}" for TTL ${startTtl}${endTtl !== startTtl ? `-${endTtl}` : ''}.`,
            ...(currentHostIp ? { hostIp: currentHostIp } : {}),
            line: lineNum,
          });
          continue;
        }
        const copied = sourceTrace.hops.filter((h) => h.ttl >= startTtl && h.ttl <= endTtl);
        if (copied.length === 0) {
          warnings.push({
            code: 'UNRESOLVED_TRACE_REF',
            message: `Referenced trace "${refTarget!.ip}" had no hops in range ${startTtl}-${endTtl}.`,
            ...(currentHostIp ? { hostIp: currentHostIp } : {}),
            line: lineNum,
          });
          continue;
        }
        for (const h of copied) {
          currentHost.trace.hops.push({ ...h });
        }
        continue;
      }

      // Silent hop row: `<ttl> ...`, `<ttl> *`, or `<ttl> ... <n>` (defensive single hop + warning)
      const silentMatch = /^(\d+)\s+(\.\.\.|\*)(?:\s+(\d+))?$/.exec(line);
      if (silentMatch) {
        const ttl = Number(silentMatch[1]);
        if (silentMatch[3]) {
          warnings.push({
            code: 'NMAP_WARNING',
            message: `Collapsed silent hop marker "${line}" treated as a single silent hop at TTL ${ttl}.`,
            ...(currentHostIp ? { hostIp: currentHostIp } : {}),
            line: lineNum,
          });
        }
        currentHost.trace.hops.push({
          ttl,
          ip: null,
          hostname: null,
          rttMs: null,
          isSilent: true,
        });
        continue;
      }

      // Normal hop row: `<ttl> <rtt> ms <addr>` or `<ttl> -- <addr>`
      const hopMatch = /^(\d+)\s+(\S+)(?:\s+ms)?\s+(.+)$/i.exec(line);
      if (hopMatch) {
        const ttl = Number(hopMatch[1]);
        const rttToken = hopMatch[2];
        const addrToken = hopMatch[3].trim();
        let rttMs: number | null = null;
        if (rttToken !== '--') {
          const parsedRtt = parseStrictFiniteNumber(rttToken);
          if (parsedRtt === null || parsedRtt < 0) {
            warnings.push({
              code: 'INVALID_RTT',
              message: `Invalid traceroute hop RTT "${rttToken}" at TTL ${ttl}.`,
              ...(currentHostIp ? { hostIp: currentHostIp } : {}),
              line: lineNum,
            });
          } else {
            rttMs = parsedRtt;
          }
        }
        const parsedHop = parseHostnameAndIp(addrToken);
        const hop: RawTraceHop = {
          ttl,
          ip: parsedHop ? parsedHop.ip : addrToken,
          hostname: parsedHop?.hostname ?? null,
          rttMs,
          isSilent: false,
        };
        currentHost.trace.hops.push(hop);
        continue;
      }

      // Any non-matching line ends trace section
      section = 'none';
    }

    // Section: PORTS table
    if (section === 'ports') {
      const port = parsePortLine(line, portsHaveReason);
      if (port) {
        currentHost.ports.push(port);
        continue;
      }
      section = 'none';
    }

    // Host status lines
    const upMatch = /^Host is up(?:,\s*received\s+([^\s,(]+)(?:\s+ttl\s+(\d+))?)?(?:\s*\(([0-9.]+)s latency\))?\.?$/.exec(line);
    if (upMatch) {
      currentHost.status = 'up';
      if (upMatch[1]) currentHost.statusReason = upMatch[1];
      if (upMatch[2]) currentHost.statusReasonTtl = parseNonNegativeInt(upMatch[2]);
      if (upMatch[3]) {
        const sec = parseStrictFiniteNumber(upMatch[3]);
        if (sec !== null && sec >= 0) {
          currentHost.probeMs = sec * 1000;
        }
      }
      continue;
    }

    if (/^Host (?:seems|is) down\b/.test(line)) {
      currentHost.status = 'down';
      continue;
    }

    // rDNS record
    const rdnsMatch = /^rDNS record for\s+\S+:\s+(.+)$/.exec(line);
    if (rdnsMatch) {
      const name = rdnsMatch[1].trim();
      if (name) currentHost.hostnames.push({ name, type: 'PTR' });
      continue;
    }

    // MAC Address
    const macMatch = /^MAC Address:\s+([0-9A-Fa-f:]{17})(?:\s+\(([^)]*)\))?/.exec(line);
    if (macMatch) {
      const vendorRaw = macMatch[2]?.trim() ?? null;
      const vendor = vendorRaw && vendorRaw.toLowerCase() !== 'unknown' ? vendorRaw : null;
      currentHost.addresses.push({
        addr: macMatch[1].toUpperCase(),
        addrType: 'mac',
        vendor,
      });
      continue;
    }

    // Not shown summary
    const notShownMatch = /^Not shown:\s+(\d+)\s+(\S+)(?:\s+(tcp|udp|sctp|ip))?\s+ports?(?:\s+\(([^)]+)\))?/i.exec(line);
    if (notShownMatch) {
      const count = parseNonNegativeInt(notShownMatch[1]);
      if (count !== null) {
        currentHost.extraPorts.push({
          count,
          state: notShownMatch[2],
          proto: notShownMatch[3]?.toLowerCase() ?? null,
          reason: notShownMatch[4]?.trim() ?? null,
        });
      }
      continue;
    }

    // Ports header
    if (/^PORT\s+STATE\s+SERVICE\b/.test(line)) {
      section = 'ports';
      portsHaveReason = /\bREASON\b/.test(line);
      continue;
    }

    // OS detection lines
    const devTypeMatch = /^Device type:\s*(.+)$/.exec(line);
    if (devTypeMatch) {
      const os = parseOsInfoMut(currentHost);
      for (const dt of devTypeMatch[1].split('|')) {
        const trimmed = dt.trim();
        if (trimmed && !os.deviceTypes.includes(trimmed)) os.deviceTypes.push(trimmed);
      }
      continue;
    }

    const runningMatch = /^Running(?:\s*\(JUST GUESSING\))?:\s*(.+)$/.exec(line);
    if (runningMatch) {
      const os = parseOsInfoMut(currentHost);
      const val = runningMatch[1].trim();
      const accM = /^(.+?)\s*\((\d{1,3})%\)$/.exec(val);
      os.matches.push({
        name: accM ? accM[1].trim() : val,
        accuracy: accM ? Math.min(100, Number(accM[2])) : 100,
        vendor: null,
        family: null,
        type: null,
        osgen: null,
        cpes: [],
      });
      continue;
    }

    const cpeMatch = /^OS CPE:\s*(.+)$/.exec(line);
    if (cpeMatch) {
      const os = parseOsInfoMut(currentHost);
      for (const cpe of cpeMatch[1].trim().split(/\s+/)) {
        if (cpe && !os.cpes.includes(cpe)) os.cpes.push(cpe);
      }
      continue;
    }

    const osDetailsMatch = /^OS details:\s*(.+)$/.exec(line);
    if (osDetailsMatch) {
      const os = parseOsInfoMut(currentHost);
      os.matches.push({
        name: osDetailsMatch[1].trim(),
        accuracy: 100,
        vendor: null,
        family: null,
        type: null,
        osgen: null,
        cpes: [...os.cpes],
      });
      continue;
    }

    const aggressiveMatch = /^Aggressive OS guesses:\s*(.+)$/.exec(line);
    if (aggressiveMatch) {
      const os = parseOsInfoMut(currentHost);
      os.matches.push(...parseAggressiveGuesses(aggressiveMatch[1]));
      continue;
    }

    const uptimeMatch = /^Uptime guess:\s*([0-9.]+)\s+days(?:\s*\(since\s+([^)]+)\))?/.exec(line);
    if (uptimeMatch) {
      const os = parseOsInfoMut(currentHost);
      const days = parseStrictFiniteNumber(uptimeMatch[1]);
      if (days !== null && days >= 0) {
        os.uptimeSeconds = Math.round(days * 86400);
      }
      if (uptimeMatch[2]) os.uptimeLastBoot = uptimeMatch[2].trim();
      continue;
    }

    const distMatch = /^Network Distance:\s*(\d+)\s+hops?$/i.exec(line);
    if (distMatch) {
      currentHost.distance = parseNonNegativeInt(distMatch[1]);
      continue;
    }

    // TRACEROUTE header
    const traceHeader = /^TRACEROUTE(?:\s+\(using\s+(port|proto)\s+(?:(\d+)\/)?([a-z0-9-]+)\))?$/i.exec(line);
    if (traceHeader) {
      const kind = traceHeader[1]?.toLowerCase() ?? null;
      const numStr = traceHeader[2] ?? null;
      const name = traceHeader[3]?.toLowerCase() ?? null;
      const port = kind === 'port' && numStr ? parseNonNegativeInt(numStr) : null;
      currentHost.trace = {
        proto: name,
        port,
        hops: [],
        incomplete: false,
      };
      section = 'trace';
      continue;
    }
  }

  finalizeCurrentHost();

  if (fatalMessage && hosts.length === 0) {
    return {
      ok: false,
      error: { code: 'FATAL_NMAP_ERROR', message: fatalMessage },
      warnings,
    };
  }

  if (hosts.length === 0) {
    warnings.push({
      code: 'EMPTY_SCAN',
      message: 'Scan completed with zero reported hosts.',
    });
  }

  const raw: RawScanData = {
    sourceFormat: 'text',
    scannerVersion,
    xmlOutputVersion: null,
    args,
    startedAt: null,
    finishedAt: null,
    elapsedSec,
    complete,
    exitStatus: fatalMessage ? 'error' : exitStatus,
    errorMessage: fatalMessage,
    hosts,
    warnings,
  };

  return { ok: true, ...buildTopology(raw) };
}
