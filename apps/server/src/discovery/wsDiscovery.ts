import crypto from 'node:crypto';
import dgram from 'node:dgram';
import {
  canonicalizeIp,
  parseWsDiscoveryProbeMatch,
  type OnvifDiscoveryInfo,
} from '@hop-radar/parser';

const WSD_MULTICAST_ADDR = '239.255.255.250';
const WSD_PORT = 3702;

function buildWsDiscoveryProbe(types: string): Buffer {
  const messageId = `urn:uuid:${crypto.randomUUID()}`;
  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope"
            xmlns:w="http://schemas.xmlsoap.org/ws/2004/08/addressing"
            xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"
            xmlns:dn="http://www.onvif.org/ver10/network/wsdl"
            xmlns:wsdp="http://schemas.xmlsoap.org/ws/2006/02/devprof">
  <e:Header>
    <w:MessageID>${messageId}</w:MessageID>
    <w:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</w:To>
    <w:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</w:Action>
  </e:Header>
  <e:Body>
    <d:Probe>
      <d:Types>${types}</d:Types>
    </d:Probe>
  </e:Body>
</e:Envelope>`;
  return Buffer.from(xml, 'utf8');
}

export interface WsDiscoveryProbeOptions {
  allowedIps: Set<string>;
  timeoutMs?: number;
}

export async function runWsDiscoveryProbe(
  options: WsDiscoveryProbeOptions,
): Promise<Record<string, OnvifDiscoveryInfo>> {
  const { allowedIps, timeoutMs = 2800 } = options;
  const out: Record<string, OnvifDiscoveryInfo> = {};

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
        // Ignore
      }
      resolve(out);
    };

    socket.on('error', () => finish());

    socket.on('message', (msg, rinfo) => {
      const canon = canonicalizeIp(rinfo.address);
      if (!canon || !allowedIps.has(canon.ip)) return;
      const parsed = parseWsDiscoveryProbeMatch(msg.toString('utf8'));
      if (!parsed) return;
      const prev = out[canon.ip];
      if (!prev) {
        out[canon.ip] = parsed;
      } else {
        const typeSet = new Set([...prev.types, ...parsed.types]);
        out[canon.ip] = {
          types: [...typeSet],
          hardware: prev.hardware ?? parsed.hardware,
          name: prev.name ?? parsed.name,
          ...(prev.isWsdPrinter || parsed.isWsdPrinter ? { isWsdPrinter: true } : {}),
        };
      }
    });

    socket.bind(0, () => {
      if (closed) return;
      try {
        socket.setMulticastTTL(2);
      } catch {
        // Non-fatal
      }

      const send = () => {
        if (closed) return;
        // ONVIF Camera (NVT), ONVIF NVR (NVS), and Windows WSD devices
        socket.send(
          buildWsDiscoveryProbe('dn:NetworkVideoTransmitter'),
          WSD_PORT,
          WSD_MULTICAST_ADDR,
        );
        socket.send(
          buildWsDiscoveryProbe('dn:NetworkVideoStorage'),
          WSD_PORT,
          WSD_MULTICAST_ADDR,
        );
        socket.send(buildWsDiscoveryProbe('wsdp:Device'), WSD_PORT, WSD_MULTICAST_ADDR);
      };

      send();
      timers.push(setTimeout(send, 450));
      timers.push(setTimeout(finish, timeoutMs));
    });
  });
}
