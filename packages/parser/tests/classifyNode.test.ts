import { describe, expect, it } from 'vitest';
import {
  classifyNode,
  isLocallyAdministeredMac,
  parseScan,
  type PortInfo,
  type TopologyNode,
} from '../src/index.js';

function makeNode(overrides: Partial<TopologyNode> = {}): TopologyNode {
  return {
    id: 'n1',
    isOrigin: false,
    roles: { targetHost: true, transitRouter: false, silentHop: false },
    silentForTargetId: null,
    ip: '192.168.1.50',
    addressFamily: 'ipv4',
    displayLabel: '192.168.1.50',
    hostnames: [],
    status: 'up',
    statusReason: 'arp-response',
    statusReasonTtl: 64,
    timedOut: false,
    mac: null,
    hopCount: 1,
    hopCountSource: 'mac',
    observedTtls: [],
    rttMs: 2.5,
    rttSource: 'host-probe',
    rttDetails: {
      probeMs: 2.5,
      probeVarMs: 0.2,
      timeoutMs: 100,
      finalHopMs: null,
      transitMinMs: null,
      transitMedianMs: null,
      transitMaxMs: null,
      transitSamplesMs: [],
    },
    ports: [],
    extraPorts: [],
    os: null,
    anomalies: {
      hasIntraTraceLoop: false,
      hasDuplicateTtl: false,
      hasIncompleteTrace: false,
    },
    ...overrides,
  };
}

function makePort(overrides: Partial<PortInfo>): PortInfo {
  return {
    protocol: 'tcp',
    portId: 80,
    state: 'open',
    reason: 'syn-ack',
    service: 'http',
    product: null,
    version: null,
    extrainfo: null,
    tunnel: null,
    deviceType: null,
    osType: null,
    cpes: [],
    ...overrides,
  };
}

describe('isLocallyAdministeredMac', () => {
  it('detects randomized/LAA MACs via IEEE 802 U/L bit (0x02)', () => {
    expect(isLocallyAdministeredMac('B2:2B:AA:BB:CC:DD')).toBe(true);
    expect(isLocallyAdministeredMac('4e:19:00:11:22:33')).toBe(true);
    expect(isLocallyAdministeredMac('CA:62:11:22:33:44')).toBe(true);
    expect(isLocallyAdministeredMac('5E-FC-00-11-22-33')).toBe(true);
  });

  it('returns false for globally administered OUIs and invalid input', () => {
    expect(isLocallyAdministeredMac('00:1A:2B:3C:4D:5E')).toBe(false);
    expect(isLocallyAdministeredMac('8C:30:66:54:10:50')).toBe(false);
    expect(isLocallyAdministeredMac(null)).toBe(false);
    expect(isLocallyAdministeredMac('')).toBe(false);
  });
});

describe('xmlParser <service> metadata extraction', () => {
  it('extracts devicetype, ostype, and child <cpe> elements from <service>', () => {
    const xml = `<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sT -sV -oX - 192.168.1.20" version="7.98" xmloutputversion="1.05">
  <host>
    <status state="up" reason="conn-refused"/>
    <address addr="192.168.1.20" addrtype="ipv4"/>
    <ports>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="HP LaserJet httpd" devicetype="printer" ostype="embedded">
          <cpe>cpe:/h:hp:laserjet_pro_m404</cpe>
          <cpe>cpe:/o:hp:embedded</cpe>
        </service>
      </port>
    </ports>
  </host>
  <runstats><finished time="1700000000" elapsed="1.2" exit="success"/></runstats>
</nmaprun>`;

    const res = parseScan(xml);
    expect(res.ok).toBe(true);
    if (!res.ok) return;

    const host = Object.values(res.scan.nodes).find((n) => n.ip === '192.168.1.20');
    expect(host).toBeDefined();
    expect(host!.ports).toHaveLength(1);
    expect(host!.ports[0].deviceType).toBe('printer');
    expect(host!.ports[0].osType).toBe('embedded');
    expect(host!.ports[0].cpes).toEqual([
      'cpe:/h:hp:laserjet_pro_m404',
      'cpe:/o:hp:embedded',
    ]);

    const cls = classifyNode(host!);
    expect(cls.category).toBe('printer');
    expect(cls.confidence).toBe('high');
    expect(cls.reasons.some((r) => r.includes('Service device type: printer'))).toBe(true);
  });
});

describe('classifyNode', () => {
  it('short-circuits structural roles origin and silent_hop', () => {
    const origin = classifyNode(makeNode({ isOrigin: true }));
    expect(origin.category).toBe('origin');
    expect(origin.confidence).toBe('high');

    const silent = classifyNode(
      makeNode({ roles: { targetHost: false, transitRouter: false, silentHop: true } }),
    );
    expect(silent.category).toBe('silent_hop');
    expect(silent.confidence).toBe('high');
  });

  it('classifies localhost loopback host as low-confidence computer without overriding stronger signals', () => {
    const localhostHost = classifyNode(
      makeNode({
        hopCount: 0,
        hopCountSource: 'localhost',
        statusReason: 'localhost-response',
        mac: null,
      }),
    );
    expect(localhostHost.category).toBe('computer');
    expect(localhostHost.confidence).toBe('low');
    expect(localhostHost.score).toBe(20);
    expect(localhostHost.reasons).toContain('Localhost / loopback host');

    const localhostLaptop = classifyNode(
      makeNode({
        hopCount: 0,
        hopCountSource: 'localhost',
        statusReason: 'localhost-response',
        hostnames: [{ name: 'macbook-pro.local', type: 'PTR' }],
        mac: null,
      }),
    );
    expect(localhostLaptop.category).toBe('laptop');
    expect(localhostLaptop.confidence).toBe('medium');

    const localhostServer = classifyNode(
      makeNode({
        hopCount: 0,
        hopCountSource: 'localhost',
        statusReason: 'localhost-response',
        ports: [makePort({ portId: 5432, service: 'postgresql' })],
        mac: null,
      }),
    );
    expect(localhostServer.category).toBe('server');
  });

  it('classifies canonical Nmap OS types and ignores generic general purpose', () => {
    const cam = classifyNode(
      makeNode({
        os: {
          matches: [
            { name: 'IP Camera OS', accuracy: 96, vendor: 'Dahua', family: 'embedded', type: 'webcam', osgen: null, cpes: [] },
          ],
          deviceTypes: ['webcam'],
          cpes: [],
          uptimeSeconds: null,
          uptimeLastBoot: null,
          fingerprint: null,
        },
      }),
    );
    expect(cam.category).toBe('camera_nvr');
    expect(cam.confidence).toBe('medium');

    const general = classifyNode(
      makeNode({
        os: {
          matches: [
            { name: 'Linux 5.15', accuracy: 98, vendor: 'Linux', family: 'Linux', type: 'general purpose', osgen: '5.X', cpes: ['cpe:/o:linux:linux_kernel:5.15'] },
          ],
          deviceTypes: ['general purpose'],
          cpes: ['cpe:/o:linux:linux_kernel:5.15'],
          uptimeSeconds: null,
          uptimeLastBoot: null,
          fingerprint: null,
        },
      }),
    );
    expect(general.category).toBe('unknown');
    expect(general.confidence).toBe('none');
  });

  it('classifies transit routers as router_gateway and beats WAP on wireless routers', () => {
    const wirelessRouter = classifyNode(
      makeNode({
        roles: { targetHost: true, transitRouter: true, silentHop: false },
        hostnames: [{ name: '_gateway', type: 'PTR' }],
        os: {
          matches: [
            { name: 'OpenWrt', accuracy: 95, vendor: 'OpenWrt', family: 'Linux', type: 'WAP', osgen: null, cpes: [] },
          ],
          deviceTypes: ['WAP'],
          cpes: [],
          uptimeSeconds: null,
          uptimeLastBoot: null,
          fingerprint: null,
        },
      }),
    );
    expect(wirelessRouter.category).toBe('router_gateway');
    expect(wirelessRouter.confidence).toBe('high');
  });

  it('does not classify generic ports (80, 443, 22) or multi-purpose vendors (Apple, Intel, HP)', () => {
    const genericWeb = classifyNode(
      makeNode({
        ports: [
          makePort({ portId: 22, service: 'ssh' }),
          makePort({ portId: 80, service: 'http' }),
          makePort({ portId: 443, service: 'https', tunnel: 'ssl' }),
        ],
        mac: { address: '00:1A:2B:3C:4D:5E', vendor: 'Apple' },
      }),
    );
    expect(genericWeb.category).toBe('unknown');
    expect(genericWeb.confidence).toBe('none');

    const intelHost = classifyNode(
      makeNode({ mac: { address: '00:1B:21:11:22:33', vendor: 'Intel Corporate' } }),
    );
    expect(intelHost.category).toBe('unknown');
  });

  it('suppresses vendor lookup for randomized MACs and sets isRandomizedMac flag', () => {
    const node = makeNode({
      mac: { address: 'B2:2B:AA:BB:CC:DD', vendor: 'Zhejiang Dahua Technology' },
    });
    const cls = classifyNode(node);
    expect(cls.isRandomizedMac).toBe(true);
    expect(cls.category).toBe('unknown');
  });

  it('classifies Nmap 7.98 verified single-purpose vendors', () => {
    expect(
      classifyNode(makeNode({ mac: { address: '3C:EF:8C:00:11:22', vendor: 'Zhejiang Dahua Technology' } })).category,
    ).toBe('camera_nvr');
    expect(
      classifyNode(makeNode({ mac: { address: '4C:5E:0C:00:11:22', vendor: 'Routerboard.com' } })).category,
    ).toBe('router_gateway');
    expect(
      classifyNode(makeNode({ mac: { address: '00:80:77:00:11:22', vendor: 'Brother industries' } })).category,
    ).toBe('printer');
    expect(
      classifyNode(makeNode({ mac: { address: '24:5E:BE:00:11:22', vendor: 'Qnap Systems' } })).category,
    ).toBe('storage_nas');
    const tenda = classifyNode(
      makeNode({ mac: { address: 'B4:0F:3B:5A:D1:F0', vendor: 'Tenda Technology,Ltd.Dongguan branch' } }),
    );
    expect(tenda.category).toBe('router_gateway');
    expect(tenda.score).toBe(35);
    expect(tenda.confidence).toBe('low');
    expect(
      classifyNode(makeNode({ mac: { address: 'C8:3A:35:00:11:22', vendor: 'Tenda Technology' } })).category,
    ).toBe('router_gateway');
  });

  it('distinguishes laptop, phone, nas, tv_media, iot, server, and printer via ports/hostnames', () => {
    expect(classifyNode(makeNode({ hostnames: [{ name: 'macbook-pro.local', type: 'PTR' }] })).category).toBe('laptop');
    expect(classifyNode(makeNode({ hostnames: [{ name: 'iphone-15.local', type: 'PTR' }] })).category).toBe('phone');
    expect(classifyNode(makeNode({ ports: [makePort({ portId: 9100, service: 'jetdirect' })] })).category).toBe('printer');
    expect(classifyNode(makeNode({ ports: [makePort({ portId: 554, service: 'rtsp' })] })).category).toBe('camera_nvr');
    expect(classifyNode(makeNode({ ports: [makePort({ portId: 2049, service: 'nfs' })] })).category).toBe('storage_nas');
    expect(classifyNode(makeNode({ ports: [makePort({ portId: 8008, service: 'http' }), makePort({ portId: 8009, service: 'ajp13' })] })).category).toBe('tv_media');
    expect(classifyNode(makeNode({ ports: [makePort({ portId: 1883, service: 'mqtt' })] })).category).toBe('iot');
    expect(classifyNode(makeNode({ ports: [makePort({ portId: 5432, service: 'postgresql' })] })).category).toBe('server');
  });

  it('downgrades confidence when top two categories are within 10 points', () => {
    // 45 (hostname) vs 40 (high-spec port) -> diff 5 < 10 -> medium downgraded to low
    const tie = classifyNode(
      makeNode({
        hostnames: [{ name: 'cam-front', type: 'PTR' }],
        ports: [makePort({ portId: 9100, service: 'jetdirect' })],
      }),
    );
    expect(tie.category).toBe('camera_nvr');
    expect(tie.score).toBe(45);
    expect(tie.confidence).toBe('low');
  });
});
