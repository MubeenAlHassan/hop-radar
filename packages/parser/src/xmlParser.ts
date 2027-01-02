import { XMLParser, XMLValidator } from 'fast-xml-parser';
import { buildTopology } from './buildTopology.js';
import {
  decodeXmlEntities,
  normalizeHostStatus,
  parseNonNegativeInt,
  parseStrictFiniteNumber,
  type RawAddress,
  type RawHost,
  type RawScanData,
  type RawTrace,
  type RawTraceHop,
} from './intermediate.js';
import type {
  ExtraPortsSummary,
  HostnameEntry,
  OsInfo,
  OsMatch,
  ParseScanResult,
  ParseWarning,
  PortInfo,
} from './types.js';

const ARRAY_TAGS = new Set([
  'host',
  'address',
  'hostname',
  'port',
  'hop',
  'osmatch',
  'osclass',
  'extraports',
  'extrareasons',
  'cpe',
  'target',
  'portused',
]);

type XmlRecord = Record<string, unknown>;

function createXmlParser(): XMLParser {
  return new XMLParser({
    ignoreAttributes: false,
    attributeNamePrefix: '@_',
    parseAttributeValue: false,
    parseTagValue: false,
    trimValues: true,
    processEntities: false,
    ignoreDeclaration: true,
    ignorePiTags: true,
    isArray: (tagName) => ARRAY_TAGS.has(tagName),
  });
}

function asRecord(val: unknown): XmlRecord | null {
  return val !== null && typeof val === 'object' && !Array.isArray(val) ? (val as XmlRecord) : null;
}

function asArray(val: unknown): unknown[] {
  if (val === undefined || val === null) return [];
  return Array.isArray(val) ? val : [val];
}

function getAttr(obj: XmlRecord | null, name: string): string | null {
  if (!obj) return null;
  const raw = obj[`@_${name}`];
  if (raw === undefined || raw === null) return null;
  return decodeXmlEntities(String(raw));
}

function getTextValue(val: unknown): string | null {
  if (typeof val === 'string') return decodeXmlEntities(val.trim());
  const rec = asRecord(val);
  if (rec && typeof rec['#text'] === 'string') {
    return decodeXmlEntities(rec['#text'].trim());
  }
  return null;
}

function checkForbiddenDtd(xml: string): string | null {
  if (/<!ENTITY\b/i.test(xml)) {
    return 'XML entity declarations (<!ENTITY) are forbidden for security.';
  }
  if (/<!DOCTYPE\s[^>]*\[/i.test(xml)) {
    return 'XML internal DTD subsets are forbidden for security.';
  }
  const doctypeMatches = xml.match(/<!DOCTYPE\b/gi);
  if (doctypeMatches && doctypeMatches.length > 1) {
    return 'Multiple DOCTYPE declarations are forbidden.';
  }
  return null;
}

function parseAddresses(hostRec: XmlRecord): RawAddress[] {
  const out: RawAddress[] = [];
  for (const entry of asArray(hostRec.address)) {
    const rec = asRecord(entry);
    const addr = getAttr(rec, 'addr');
    const addrType = getAttr(rec, 'addrtype')?.toLowerCase();
    if (!addr || !addrType) continue;
    if (addrType === 'ipv4' || addrType === 'ipv6' || addrType === 'mac') {
      const vendor = getAttr(rec, 'vendor');
      out.push({
        addr,
        addrType,
        vendor: vendor && vendor.length > 0 ? vendor : null,
      });
    }
  }
  return out;
}

function parseHostnames(hostRec: XmlRecord): HostnameEntry[] {
  const hostnamesRec = asRecord(hostRec.hostnames);
  if (!hostnamesRec) return [];
  const out: HostnameEntry[] = [];
  for (const entry of asArray(hostnamesRec.hostname)) {
    const rec = asRecord(entry);
    const name = getAttr(rec, 'name');
    if (!name) continue;
    const rawType = getAttr(rec, 'type');
    const type: HostnameEntry['type'] =
      rawType === 'user' || rawType === 'PTR' ? rawType : 'unknown';
    out.push({ name, type });
  }
  return out;
}

function parsePorts(hostRec: XmlRecord): { ports: PortInfo[]; extraPorts: ExtraPortsSummary[] } {
  const portsRec = asRecord(hostRec.ports);
  if (!portsRec) return { ports: [], extraPorts: [] };

  const extraPorts: ExtraPortsSummary[] = [];
  for (const entry of asArray(portsRec.extraports)) {
    const rec = asRecord(entry);
    const state = getAttr(rec, 'state');
    const countStr = getAttr(rec, 'count');
    const count = countStr !== null ? parseNonNegativeInt(countStr) : null;
    if (!state || count === null) continue;
    const reasons = asArray(rec?.extrareasons).map(asRecord).filter((r): r is XmlRecord => r !== null);
    const firstReason = reasons[0] ?? null;
    extraPorts.push({
      state,
      count,
      reason: getAttr(firstReason, 'reason'),
      proto: getAttr(firstReason, 'proto'),
    });
  }

  const ports: PortInfo[] = [];
  for (const entry of asArray(portsRec.port)) {
    const rec = asRecord(entry);
    const rawProto = getAttr(rec, 'protocol')?.toLowerCase();
    const portIdStr = getAttr(rec, 'portid');
    const portId = portIdStr !== null ? parseNonNegativeInt(portIdStr) : null;
    if (
      portId === null ||
      (rawProto !== 'tcp' && rawProto !== 'udp' && rawProto !== 'sctp' && rawProto !== 'ip')
    ) {
      continue;
    }
    const stateRec = asRecord(rec?.state);
    const serviceRec = asRecord(rec?.service);
    const tunnelRaw = getAttr(serviceRec, 'tunnel');
    const cpes: string[] = [];
    for (const cpeEntry of asArray(serviceRec?.cpe)) {
      const cpe = getTextValue(cpeEntry);
      if (cpe && !cpes.includes(cpe)) cpes.push(cpe);
    }
    ports.push({
      protocol: rawProto,
      portId,
      state: getAttr(stateRec, 'state') ?? 'unknown',
      reason: getAttr(stateRec, 'reason') ?? '',
      service: getAttr(serviceRec, 'name'),
      product: getAttr(serviceRec, 'product'),
      version: getAttr(serviceRec, 'version'),
      extrainfo: getAttr(serviceRec, 'extrainfo'),
      tunnel: tunnelRaw === 'ssl' ? 'ssl' : null,
      deviceType: getAttr(serviceRec, 'devicetype'),
      osType: getAttr(serviceRec, 'ostype'),
      cpes,
    });
  }

  return { ports, extraPorts };
}

function parseOs(hostRec: XmlRecord): OsInfo | null {
  const osRec = asRecord(hostRec.os);
  const uptimeRec = asRecord(hostRec.uptime);
  if (!osRec && !uptimeRec) return null;

  const matches: OsMatch[] = [];
  const deviceTypeSet = new Set<string>();
  const cpeSet = new Set<string>();

  if (osRec) {
    for (const entry of asArray(osRec.osmatch)) {
      const mRec = asRecord(entry);
      const name = getAttr(mRec, 'name');
      if (!name) continue;
      const accStr = getAttr(mRec, 'accuracy');
      const accParsed = accStr !== null ? parseNonNegativeInt(accStr) : null;
      const accuracy = accParsed !== null ? Math.min(100, Math.max(0, accParsed)) : 0;

      const classes = asArray(mRec?.osclass).map(asRecord).filter((c): c is XmlRecord => c !== null);
      const firstClass = classes[0] ?? null;
      const matchCpes: string[] = [];

      for (const cls of classes) {
        const clsType = getAttr(cls, 'type');
        if (clsType) deviceTypeSet.add(clsType);
        for (const cpeEntry of asArray(cls.cpe)) {
          const cpe = getTextValue(cpeEntry);
          if (cpe) {
            if (!matchCpes.includes(cpe)) matchCpes.push(cpe);
            cpeSet.add(cpe);
          }
        }
      }

      // Direct <cpe> under <osmatch> fallback
      for (const cpeEntry of asArray(mRec?.cpe)) {
        const cpe = getTextValue(cpeEntry);
        if (cpe) {
          if (!matchCpes.includes(cpe)) matchCpes.push(cpe);
          cpeSet.add(cpe);
        }
      }

      matches.push({
        name,
        accuracy,
        vendor: getAttr(firstClass, 'vendor'),
        family: getAttr(firstClass, 'osfamily'),
        type: getAttr(firstClass, 'type'),
        osgen: getAttr(firstClass, 'osgen'),
        cpes: matchCpes,
      });
    }

    // Legacy Nmap <osclass> directly under <os>
    for (const entry of asArray(osRec.osclass)) {
      const cls = asRecord(entry);
      if (!cls) continue;
      const clsType = getAttr(cls, 'type');
      if (clsType) deviceTypeSet.add(clsType);
      for (const cpeEntry of asArray(cls.cpe)) {
        const cpe = getTextValue(cpeEntry);
        if (cpe) cpeSet.add(cpe);
      }
    }
  }

  const uptimeSecStr = getAttr(uptimeRec, 'seconds');
  const uptimeSeconds = uptimeSecStr !== null ? parseNonNegativeInt(uptimeSecStr) : null;
  const uptimeLastBoot = getAttr(uptimeRec, 'lastboot');
  const fpRec = asRecord(osRec?.osfingerprint);
  const fingerprint = getAttr(fpRec, 'fingerprint');

  if (matches.length === 0 && deviceTypeSet.size === 0 && cpeSet.size === 0 && uptimeSeconds === null && !fingerprint) {
    return null;
  }

  return {
    matches,
    deviceTypes: [...deviceTypeSet],
    cpes: [...cpeSet],
    uptimeSeconds,
    uptimeLastBoot,
    fingerprint,
  };
}

function parseTrace(hostRec: XmlRecord, hostIp: string | undefined, warnings: ParseWarning[]): RawTrace | null {
  const traceRec = asRecord(hostRec.trace);
  if (!traceRec) return null;

  const proto = getAttr(traceRec, 'proto')?.toLowerCase() ?? null;
  const portStr = getAttr(traceRec, 'port');
  const port = portStr !== null ? parseNonNegativeInt(portStr) : null;

  const hops: RawTraceHop[] = [];
  for (const entry of asArray(traceRec.hop)) {
    const hopRec = asRecord(entry);
    const ttlStr = getAttr(hopRec, 'ttl');
    const ttl = ttlStr !== null ? parseNonNegativeInt(ttlStr) : null;
    if (ttl === null || ttl <= 0) continue;

    const ip = getAttr(hopRec, 'ipaddr');
    const hostname = getAttr(hopRec, 'host');
    const rttRaw = getAttr(hopRec, 'rtt');
    let rttMs: number | null = null;
    if (rttRaw !== null && rttRaw !== '--' && rttRaw.trim() !== '') {
      const parsed = parseStrictFiniteNumber(rttRaw);
      if (parsed === null || parsed < 0) {
        warnings.push({
          code: 'INVALID_RTT',
          message: `Invalid traceroute hop RTT "${rttRaw}" at TTL ${ttl}.`,
          ...(hostIp ? { hostIp } : {}),
        });
      } else {
        rttMs = parsed;
      }
    }

    hops.push({
      ttl,
      ip,
      hostname,
      rttMs,
      isSilent: !ip,
    });
  }

  return { proto, port, hops, incomplete: false };
}

function parseRawHost(hostRec: XmlRecord, warnings: ParseWarning[]): RawHost {
  const addresses = parseAddresses(hostRec);
  const firstIp = addresses.find((a) => a.addrType === 'ipv4' || a.addrType === 'ipv6')?.addr;
  const hostnames = parseHostnames(hostRec);

  const statusRec = asRecord(hostRec.status);
  const rawState = getAttr(statusRec, 'state') ?? 'unknown';
  const status = normalizeHostStatus(rawState, warnings, firstIp);
  const statusReason = getAttr(statusRec, 'reason');
  const reasonTtlStr = getAttr(statusRec, 'reason_ttl');
  const statusReasonTtl = reasonTtlStr !== null ? parseNonNegativeInt(reasonTtlStr) : null;
  const timedOut =
    getAttr(hostRec, 'timedout') === 'true' || statusReason === 'host-timeout';

  // <times srtt rttvar to> are integer MICROSECONDS -> divide by 1000 for ms
  const timesRec = asRecord(hostRec.times);
  const srttRaw = getAttr(timesRec, 'srtt');
  const rttvarRaw = getAttr(timesRec, 'rttvar');
  const toRaw = getAttr(timesRec, 'to');
  const srtt = srttRaw !== null ? parseStrictFiniteNumber(srttRaw) : null;
  const rttvar = rttvarRaw !== null ? parseStrictFiniteNumber(rttvarRaw) : null;
  const to = toRaw !== null ? parseStrictFiniteNumber(toRaw) : null;

  const distanceRec = asRecord(hostRec.distance);
  const distStr = getAttr(distanceRec, 'value');
  const distance = distStr !== null ? parseNonNegativeInt(distStr) : null;

  const { ports, extraPorts } = parsePorts(hostRec);
  const os = parseOs(hostRec);
  const trace = parseTrace(hostRec, firstIp, warnings);

  return {
    addresses,
    hostnames,
    status,
    statusReason,
    statusReasonTtl,
    timedOut,
    probeMs: srtt !== null && srtt >= 0 ? srtt / 1000 : null,
    probeVarMs: rttvar !== null && rttvar >= 0 ? rttvar / 1000 : null,
    timeoutMs: to !== null && to >= 0 ? to / 1000 : null,
    distance,
    ports,
    extraPorts,
    os,
    trace,
  };
}

function extractOpeningNmaprunAttrs(xml: string, parser: XMLParser): XmlRecord | null {
  const match = /<nmaprun(?:\s+[^>]*)?>/.exec(xml);
  if (!match) return null;
  const stub = `${match[0]}</nmaprun>`;
  if (XMLValidator.validate(stub) !== true) return null;
  const parsed = asRecord(parser.parse(stub));
  return asRecord(parsed?.nmaprun);
}

function extractCompleteHostBlocks(xml: string): string[] {
  const blocks: string[] = [];
  let searchFrom = 0;

  while (searchFrom < xml.length) {
    const start = xml.indexOf('<host', searchFrom);
    if (start === -1) break;
    const after = xml[start + 5];
    // Skip <hosthint>, <hostscript>, <hostnames>, etc.
    if (after !== ' ' && after !== '\t' && after !== '\n' && after !== '>') {
      searchFrom = start + 5;
      continue;
    }
    const end = xml.indexOf('</host>', start);
    if (end === -1) break;
    blocks.push(xml.slice(start, end + '</host>'.length));
    searchFrom = end + '</host>'.length;
  }

  return blocks;
}

function populateMetadataFromNmaprun(root: XmlRecord | null, raw: RawScanData): void {
  if (!root) return;
  raw.scannerVersion = getAttr(root, 'version');
  raw.xmlOutputVersion = getAttr(root, 'xmloutputversion');
  raw.args = getAttr(root, 'args');
  const startStr = getAttr(root, 'start');
  if (startStr !== null) {
    const n = parseStrictFiniteNumber(startStr);
    if (n !== null) raw.startedAt = n;
  }
}

export function parseNmapXml(normalized: string): ParseScanResult {
  const dtdError = checkForbiddenDtd(normalized);
  if (dtdError) {
    return {
      ok: false,
      error: { code: 'DTD_FORBIDDEN', message: dtdError },
      warnings: [],
    };
  }

  const parser = createXmlParser();
  const warnings: ParseWarning[] = [];
  const hasClosingNmaprun = /<\/nmaprun\s*>/.test(normalized);

  // Truncated XML recovery path: lacks </nmaprun>, extract complete <host>...</host> blocks
  if (!hasClosingNmaprun && /<nmaprun(?:\s|>)/.test(normalized)) {
    const headerAttrs = extractOpeningNmaprunAttrs(normalized, parser);
    const hostBlocks = extractCompleteHostBlocks(normalized);
    const hosts: RawHost[] = [];

    for (const block of hostBlocks) {
      if (XMLValidator.validate(block) !== true) continue;
      const parsedBlock = asRecord(parser.parse(block));
      for (const h of asArray(parsedBlock?.host)) {
        const hostRec = asRecord(h);
        if (hostRec) hosts.push(parseRawHost(hostRec, warnings));
      }
    }

    if (hosts.length === 0) {
      return {
        ok: false,
        error: {
          code: 'MALFORMED_XML',
          message: 'Truncated Nmap XML with no recoverable complete <host> blocks.',
        },
        warnings,
      };
    }

    warnings.push({
      code: 'TRUNCATED_XML',
      message: `XML lacked closing </nmaprun>; recovered ${hosts.length} complete host block(s).`,
    });

    const raw: RawScanData = {
      sourceFormat: 'xml',
      scannerVersion: null,
      xmlOutputVersion: null,
      args: null,
      startedAt: null,
      finishedAt: null,
      elapsedSec: null,
      complete: false,
      exitStatus: 'unknown',
      errorMessage: null,
      hosts,
      warnings,
    };
    populateMetadataFromNmaprun(headerAttrs, raw);

    return { ok: true, ...buildTopology(raw) };
  }

  // Standard complete XML validation & parse
  const validation = XMLValidator.validate(normalized);
  if (validation !== true) {
    const errMsg =
      typeof validation === 'object' && validation !== null && 'err' in validation
        ? String((validation as { err?: { msg?: string } }).err?.msg ?? 'Invalid XML syntax.')
        : 'Invalid XML syntax.';
    return {
      ok: false,
      error: { code: 'MALFORMED_XML', message: errMsg },
      warnings: [],
    };
  }

  const parsed = asRecord(parser.parse(normalized));
  const nmaprun = asRecord(parsed?.nmaprun);
  if (!nmaprun) {
    return {
      ok: false,
      error: { code: 'MALFORMED_XML', message: 'Missing root <nmaprun> element.' },
      warnings: [],
    };
  }

  const hosts: RawHost[] = [];
  for (const h of asArray(nmaprun.host)) {
    const hostRec = asRecord(h);
    if (hostRec) hosts.push(parseRawHost(hostRec, warnings));
  }

  const raw: RawScanData = {
    sourceFormat: 'xml',
    scannerVersion: null,
    xmlOutputVersion: null,
    args: null,
    startedAt: null,
    finishedAt: null,
    elapsedSec: null,
    complete: true,
    exitStatus: 'unknown',
    errorMessage: null,
    hosts,
    warnings,
  };
  populateMetadataFromNmaprun(nmaprun, raw);

  const runstats = asRecord(nmaprun.runstats);
  const finished = asRecord(runstats?.finished);
  if (finished) {
    const timeStr = getAttr(finished, 'time');
    if (timeStr !== null) {
      const n = parseStrictFiniteNumber(timeStr);
      if (n !== null) raw.finishedAt = n;
    }
    const elapsedStr = getAttr(finished, 'elapsed');
    if (elapsedStr !== null) {
      const n = parseStrictFiniteNumber(elapsedStr);
      if (n !== null) raw.elapsedSec = n;
    }
    const exitStr = getAttr(finished, 'exit')?.toLowerCase();
    if (exitStr === 'success' || exitStr === 'error') {
      raw.exitStatus = exitStr;
    }
    const errMsg = getAttr(finished, 'errormsg');
    if (errMsg) raw.errorMessage = errMsg;
  }

  if (raw.exitStatus === 'error') {
    const msg = raw.errorMessage ?? 'Nmap exited with an error.';
    if (hosts.length === 0) {
      return {
        ok: false,
        error: { code: 'FATAL_NMAP_ERROR', message: msg },
        warnings,
      };
    }
    warnings.push({ code: 'NMAP_WARNING', message: msg });
  } else if (hosts.length === 0) {
    warnings.push({
      code: 'EMPTY_SCAN',
      message: 'Scan completed with zero reported hosts.',
    });
  }

  return { ok: true, ...buildTopology(raw) };
}
