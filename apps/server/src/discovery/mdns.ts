import dgram from 'node:dgram';
import { canonicalizeIp, type MdnsDiscoveryInfo } from '@hop-radar/parser';

const MDNS_MULTICAST_ADDR = '224.0.0.251';
const MDNS_PORT = 5353;

export const MDNS_TARGET_SERVICES: readonly string[] = [
  '_services._dns-sd._udp.local',
  '_device-info._tcp.local',
  '_companion-link._tcp.local',
  '_airplay._tcp.local',
  '_raop._tcp.local',
  '_googlecast._tcp.local',
  '_ipp._tcp.local',
  '_ipps._tcp.local',
  '_pdl-datastream._tcp.local',
  '_printer._tcp.local',
  '_hap._tcp.local',
  '_matter._tcp.local',
  '_matterc._udp.local',
  '_smb._tcp.local',
  '_afpovertcp._tcp.local',
  '_nfs._tcp.local',
  '_workstation._tcp.local',
  '_axis-video._tcp.local',
];

const DNS_TYPE_A = 1;
const DNS_TYPE_PTR = 12;
const DNS_TYPE_TXT = 16;
const DNS_TYPE_AAAA = 28;
const DNS_TYPE_SRV = 33;
const DNS_CLASS_IN_QU = 0x8001; // IN class + QU unicast-response bit (RFC 6762 §5.4)

export function encodeDnsName(name: string): Buffer {
  const labels = name
    .replace(/\.$/, '')
    .split('.')
    .filter((l) => l.length > 0 && l.length <= 63);
  const parts: Buffer[] = [];
  for (const label of labels) {
    const b = Buffer.from(label, 'utf8');
    parts.push(Buffer.from([b.length]), b);
  }
  parts.push(Buffer.from([0]));
  return Buffer.concat(parts);
}

/**
 * Encodes an RFC 6762 mDNS PTR query packet with the QU (unicast-response) bit set
 * so responders reply directly to our unprivileged ephemeral UDP socket.
 */
export function encodeMdnsQuery(serviceNames: readonly string[], txId = 0): Buffer {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(txId & 0xffff, 0); // ID
  header.writeUInt16BE(0x0000, 2); // standard query flags
  header.writeUInt16BE(serviceNames.length, 4); // QDCOUNT
  const questions: Buffer[] = [];
  for (const svc of serviceNames) {
    const qName = encodeDnsName(svc);
    const meta = Buffer.alloc(4);
    meta.writeUInt16BE(DNS_TYPE_PTR, 0);
    meta.writeUInt16BE(DNS_CLASS_IN_QU, 2);
    questions.push(qName, meta);
  }
  return Buffer.concat([header, ...questions]);
}

function readDnsName(buf: Buffer, startOffset: number): { name: string; nextOffset: number } | null {
  const labels: string[] = [];
  let offset = startOffset;
  let nextOffset = startOffset;
  let jumped = false;
  let hops = 0;

  while (offset < buf.length && hops < 64) {
    hops += 1;
    const len = buf[offset]!;
    if (len === 0) {
      if (!jumped) nextOffset = offset + 1;
      return { name: labels.join('.'), nextOffset };
    }
    if ((len & 0xc0) === 0xc0) {
      if (offset + 1 >= buf.length) return null;
      const ptr = ((len & 0x3f) << 8) | buf[offset + 1]!;
      if (ptr >= buf.length) return null;
      if (!jumped) nextOffset = offset + 2;
      offset = ptr;
      jumped = true;
      continue;
    }
    if ((len & 0xc0) !== 0) return null;
    if (offset + 1 + len > buf.length) return null;
    labels.push(buf.subarray(offset + 1, offset + 1 + len).toString('utf8'));
    offset += 1 + len;
    if (!jumped) nextOffset = offset;
  }
  return null;
}

function parseTxtStrings(rdata: Buffer): Record<string, string> {
  const out: Record<string, string> = {};
  let offset = 0;
  while (offset < rdata.length) {
    const len = rdata[offset]!;
    offset += 1;
    if (len === 0 || offset + len > rdata.length) break;
    const entry = rdata.subarray(offset, offset + len).toString('utf8');
    offset += len;
    const eq = entry.indexOf('=');
    if (eq > 0) {
      const k = entry.slice(0, eq).trim().toLowerCase();
      const v = entry.slice(eq + 1).trim();
      if (k && v) out[k] = v;
    }
  }
  return out;
}

export interface DecodedMdnsRecord {
  name: string;
  type: number;
  ptrTarget?: string;
  srvTarget?: string;
  txt?: Record<string, string>;
  ip?: string;
}

export function decodeMdnsPacket(buf: Buffer): DecodedMdnsRecord[] {
  if (buf.length < 12) return [];
  const qdCount = buf.readUInt16BE(4);
  const anCount = buf.readUInt16BE(6);
  const nsCount = buf.readUInt16BE(8);
  const arCount = buf.readUInt16BE(10);

  let offset = 12;
  for (let i = 0; i < qdCount; i += 1) {
    const nameRes = readDnsName(buf, offset);
    if (!nameRes || nameRes.nextOffset + 4 > buf.length) return [];
    offset = nameRes.nextOffset + 4;
  }

  const totalRr = Math.min(anCount + nsCount + arCount, 128);
  const out: DecodedMdnsRecord[] = [];

  for (let i = 0; i < totalRr; i += 1) {
    const nameRes = readDnsName(buf, offset);
    if (!nameRes || nameRes.nextOffset + 10 > buf.length) break;
    offset = nameRes.nextOffset;
    const type = buf.readUInt16BE(offset);
    const rdLen = buf.readUInt16BE(offset + 8);
    offset += 10;
    if (offset + rdLen > buf.length) break;
    const rdata = buf.subarray(offset, offset + rdLen);

    if (type === DNS_TYPE_PTR) {
      const target = readDnsName(buf, offset);
      if (target) {
        out.push({ name: nameRes.name, type, ptrTarget: target.name });
      }
    } else if (type === DNS_TYPE_SRV && rdLen >= 6) {
      const target = readDnsName(buf, offset + 6);
      if (target) {
        out.push({ name: nameRes.name, type, srvTarget: target.name });
      }
    } else if (type === DNS_TYPE_TXT) {
      out.push({ name: nameRes.name, type, txt: parseTxtStrings(rdata) });
    } else if (type === DNS_TYPE_A && rdLen === 4) {
      const ip = `${rdata[0]}.${rdata[1]}.${rdata[2]}.${rdata[3]}`;
      out.push({ name: nameRes.name, type, ip });
    } else if (type === DNS_TYPE_AAAA && rdLen === 16) {
      const groups: string[] = [];
      for (let g = 0; g < 16; g += 2) {
        groups.push(rdata.readUInt16BE(g).toString(16));
      }
      const canon = canonicalizeIp(groups.join(':'));
      if (canon) out.push({ name: nameRes.name, type, ip: canon.ip });
    }

    offset += rdLen;
  }

  return out;
}

function extractServiceType(name: string): string | undefined {
  const m = /(_[a-z0-9-]+\._(?:tcp|udp)\.local)\.?$/i.exec(name);
  return m?.[1]?.toLowerCase();
}

function mergeMdnsRecord(target: MdnsDiscoveryInfo, rec: DecodedMdnsRecord): void {
  const svc = extractServiceType(rec.name) ?? (rec.ptrTarget ? extractServiceType(rec.ptrTarget) : undefined);
  if (svc && svc !== '_services._dns-sd._udp.local' && !target.services.includes(svc)) {
    target.services.push(svc);
  }
  if (rec.srvTarget && !target.host) {
    target.host = rec.srvTarget.replace(/\.$/, '');
  }
  if (rec.txt) {
    const txt = rec.txt;
    // _device-info._tcp / AirPlay / Cast model
    const model = txt.model ?? txt.md ?? txt.ty ?? txt.usb_mdl;
    if (model && !target.model) {
      target.model = model.slice(0, 120);
    }
    const manufacturer = txt.usb_mfg ?? txt.mf ?? txt.manufacturer;
    if (manufacturer && !target.manufacturer) {
      target.manufacturer = manufacturer.slice(0, 120);
    }
    const friendly = txt.fn ?? txt.n;
    if (friendly && !target.friendlyName) {
      target.friendlyName = friendly.slice(0, 120);
    }
    // HomeKit HAP category identifier (`ci=`)
    if (txt.ci && /^[0-9]+$/.test(txt.ci) && target.hapCategory === undefined) {
      target.hapCategory = Number(txt.ci);
    }
    // Matter vendor/product (`vp=VID+PID`)
    if (txt.vp && !target.matterVendorId) {
      const [vid, pid] = txt.vp.split('+');
      if (vid) target.matterVendorId = vid.slice(0, 16);
      if (pid) target.matterProductId = pid.slice(0, 16);
    }
  }
}

export interface MdnsProbeOptions {
  allowedIps: Set<string>;
  timeoutMs?: number;
}

export async function runMdnsProbe(
  options: MdnsProbeOptions,
): Promise<Record<string, MdnsDiscoveryInfo>> {
  const { allowedIps, timeoutMs = 3000 } = options;
  const results = new Map<string, MdnsDiscoveryInfo>();

  const getEntry = (ip: string): MdnsDiscoveryInfo => {
    let e = results.get(ip);
    if (!e) {
      e = { services: [] };
      results.set(ip, e);
    }
    return e;
  };

  return new Promise((resolve) => {
    const socket = dgram.createSocket({ type: 'udp4', reuseAddr: true });
    let closed = false;
    const timers: NodeJS.Timeout[] = [];

    const finish = () => {
      if (closed) return;
      closed = true;
      for (const t of timers) clearTimeout(t);
      try {
        socket.close();
      } catch {
        // Ignore close errors
      }
      const out: Record<string, MdnsDiscoveryInfo> = {};
      for (const [ip, info] of results.entries()) {
        if (info.services.length > 0 || info.model || info.host || info.friendlyName) {
          out[ip] = info;
        }
      }
      resolve(out);
    };

    socket.on('error', () => finish());

    socket.on('message', (msg, rinfo) => {
      const canon = canonicalizeIp(rinfo.address);
      if (!canon || !allowedIps.has(canon.ip)) return;
      const records = decodeMdnsPacket(msg);
      if (records.length === 0) return;
      const entry = getEntry(canon.ip);
      for (const rec of records) {
        mergeMdnsRecord(entry, rec);
      }
    });

    socket.bind(0, () => {
      if (closed) return;
      try {
        socket.setMulticastTTL(255);
      } catch {
        // Non-fatal
      }

      const sendBatch = () => {
        if (closed) return;
        // Split into two small packets to stay well under typical 1500-byte MTU
        const mid = Math.ceil(MDNS_TARGET_SERVICES.length / 2);
        const p1 = encodeMdnsQuery(MDNS_TARGET_SERVICES.slice(0, mid));
        const p2 = encodeMdnsQuery(MDNS_TARGET_SERVICES.slice(mid));
        socket.send(p1, MDNS_PORT, MDNS_MULTICAST_ADDR);
        socket.send(p2, MDNS_PORT, MDNS_MULTICAST_ADDR);
      };

      sendBatch();
      timers.push(setTimeout(sendBatch, 450));
      timers.push(setTimeout(finish, timeoutMs));
    });
  });
}
