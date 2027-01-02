import dgram from 'node:dgram';
import net from 'node:net';
import { canonicalizeIp, type NbnsDiscoveryInfo } from '@hop-radar/parser';

const NBNS_PORT = 137;

/**
 * Encodes an RFC 1002 NetBIOS NBSTAT wildcard query ("*" padded to 16 bytes -> CKAA...AA).
 */
export function buildNbnsStatQuery(txId = 0x1337): Buffer {
  const buf = Buffer.alloc(50);
  buf.writeUInt16BE(txId & 0xffff, 0); // Transaction ID
  buf.writeUInt16BE(0x0000, 2); // Flags: query
  buf.writeUInt16BE(0x0001, 4); // QDCOUNT = 1
  // Encoded wildcard name: length 32, 'CK' ('*' = 0x2A -> 0x43, 0x4B), 15x 'AA' (0x00)
  buf[12] = 32;
  buf[13] = 0x43; // 'C'
  buf[14] = 0x4b; // 'K'
  for (let i = 15; i < 45; i += 1) {
    buf[i] = 0x41; // 'A'
  }
  buf[45] = 0x00; // terminator
  buf.writeUInt16BE(0x0021, 46); // QTYPE = NBSTAT (33)
  buf.writeUInt16BE(0x0001, 48); // QCLASS = IN (1)
  return buf;
}

/**
 * Decodes an RFC 1002 NBSTAT response into hostname, workgroup, and role hints.
 * Deliberately ignores the trailing unit MAC because modern OSes/Samba randomize or zero it.
 */
export function decodeNbnsStatResponse(buf: Buffer): NbnsDiscoveryInfo | null {
  if (buf.length < 57) return null;
  // Verify response flag (QR = 1)
  const flags = buf.readUInt16BE(2);
  if ((flags & 0x8000) === 0) return null;

  // Skip 12-byte header + encoded name + type/class/ttl/rdlen
  let offset = 12;
  if (offset >= buf.length) return null;
  const nameLen = buf[offset]!;
  if (nameLen !== 32 && (nameLen & 0xc0) !== 0xc0) return null;
  offset += (nameLen & 0xc0) === 0xc0 ? 2 : 1 + nameLen + 1;
  // Skip QTYPE(2) + QCLASS(2) + TTL(4) + RDLENGTH(2) = 10 bytes
  offset += 10;
  if (offset >= buf.length) return null;

  const numNames = buf[offset]!;
  offset += 1;

  let name: string | undefined;
  let workgroup: string | undefined;
  const roles = new Set<string>();

  const maxNames = Math.min(numNames, 32);
  for (let i = 0; i < maxNames; i += 1) {
    if (offset + 18 > buf.length) break;
    const rawName = buf
      .subarray(offset, offset + 15)
      .toString('latin1')
      .replace(/[\x00-\x1f\x7f]/g, '')
      .trim();
    const suffix = buf[offset + 15]!;
    const nameFlags = buf.readUInt16BE(offset + 16);
    const isGroup = (nameFlags & 0x8000) !== 0;
    offset += 18;

    if (!rawName || rawName === '__MSBROWSE__') continue;

    if (isGroup && suffix === 0x00 && !workgroup) {
      workgroup = rawName.slice(0, 64);
    } else if (!isGroup && suffix === 0x00 && !name) {
      name = rawName.slice(0, 64);
    } else if (!isGroup && suffix === 0x20) {
      roles.add('file-server');
      if (!name) name = rawName.slice(0, 64);
    } else if (suffix === 0x1d) {
      roles.add('master-browser');
    }
  }

  if (!name && !workgroup && roles.size === 0) return null;
  return {
    ...(name ? { name } : {}),
    ...(workgroup ? { workgroup } : {}),
    roles: [...roles],
  };
}

export interface NbnsProbeOptions {
  targetIpv4s: readonly string[];
  allowedIps: Set<string>;
  timeoutMs?: number;
}

export async function runNbnsProbe(
  options: NbnsProbeOptions,
): Promise<Record<string, NbnsDiscoveryInfo>> {
  const { targetIpv4s, allowedIps, timeoutMs = 2000 } = options;
  const targets = targetIpv4s.filter((ip) => net.isIPv4(ip) && allowedIps.has(ip)).slice(0, 256);
  if (targets.length === 0) return {};

  const out: Record<string, NbnsDiscoveryInfo> = {};
  const query = buildNbnsStatQuery();

  return new Promise((resolve) => {
    const socket = dgram.createSocket('udp4');
    let closed = false;
    const timers: NodeJS.Timeout[] = [];

    const finish = () => {
      if (closed) return;
      closed = true;
      for (const t of timers) clearTimeout(t);
      try {
        socket.close();
      } catch {
        // Ignore
      }
      resolve(out);
    };

    socket.on('error', () => finish());

    socket.on('message', (msg, rinfo) => {
      const canon = canonicalizeIp(rinfo.address);
      if (!canon || !allowedIps.has(canon.ip)) return;
      const decoded = decodeNbnsStatResponse(msg);
      if (decoded) {
        out[canon.ip] = decoded;
      }
    });

    socket.bind(0, () => {
      if (closed) return;
      // Send in small bursts so we don't overwhelm the LAN or UDP socket buffer
      const BURST = 24;
      const sendBurst = (startIdx: number) => {
        if (closed) return;
        const end = Math.min(startIdx + BURST, targets.length);
        for (let i = startIdx; i < end; i += 1) {
          socket.send(query, NBNS_PORT, targets[i]!);
        }
        if (end < targets.length) {
          timers.push(setTimeout(() => sendBurst(end), 40));
        }
      };

      sendBurst(0);
      timers.push(setTimeout(finish, timeoutMs));
    });
  });
}
