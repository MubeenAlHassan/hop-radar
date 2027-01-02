import { describe, expect, it } from 'vitest';
import {
  classifyNode,
  mergeDhcpLeasesIntoScan,
  mergeDiscoveryIntoScan,
  parseDhcpLeases,
  parseScan,
  parseSsdpDeviceXml,
  parseWsDiscoveryProbeMatch,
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

describe('parseSsdpDeviceXml', () => {
  it('extracts UPnP device metadata', () => {
    const xml = `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
    <friendlyName>Home Fiber Gateway</friendlyName>
    <manufacturer>FiberHome</manufacturer>
    <modelName>HG6145F</modelName>
    <modelNumber>1.0</modelNumber>
    <presentationURL>http://192.168.1.1/</presentationURL>
  </device>
</root>`;
    const parsed = parseSsdpDeviceXml(xml);
    expect(parsed).toEqual({
      deviceType: 'urn:schemas-upnp-org:device:InternetGatewayDevice:1',
      friendlyName: 'Home Fiber Gateway',
      manufacturer: 'FiberHome',
      modelName: 'HG6145F',
      modelNumber: '1.0',
      presentationUrl: 'http://192.168.1.1/',
    });
  });

  it('rejects XXE entity declarations', () => {
    const xxe = `<!DOCTYPE root [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><root><device><friendlyName>&xxe;</friendlyName></device></root>`;
    expect(parseSsdpDeviceXml(xxe)).toBeNull();
  });
});

describe('parseWsDiscoveryProbeMatch', () => {
  it('distinguishes ONVIF Camera (NVT) and NVR (NVS) and extracts hardware/name', () => {
    const nvtXml = `<?xml version="1.0" encoding="UTF-8"?>
<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">
  <SOAP-ENV:Body>
    <d:ProbeMatches>
      <d:ProbeMatch>
        <d:Types>dn:NetworkVideoTransmitter</d:Types>
        <d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/hardware/IPC-HDW2431T onvif://www.onvif.org/name/Front%20Door</d:Scopes>
      </d:ProbeMatch>
    </d:ProbeMatches>
  </SOAP-ENV:Body>
</SOAP-ENV:Envelope>`;
    expect(parseWsDiscoveryProbeMatch(nvtXml)).toEqual({
      types: ['NetworkVideoTransmitter', 'video_encoder'],
      hardware: 'IPC-HDW2431T',
      name: 'Front Door',
    });

    const nvsXml = nvtXml.replace('NetworkVideoTransmitter', 'NetworkVideoStorage').replace('video_encoder', 'Network_Video_Recorder');
    const nvs = parseWsDiscoveryProbeMatch(nvsXml);
    expect(nvs?.types).toContain('NetworkVideoStorage');
  });

  it('flags Windows WSD printers', () => {
    const wsdXml = `<?xml version="1.0"?>
<e:Envelope xmlns:e="http://www.w3.org/2003/05/soap-envelope" xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery">
  <e:Body>
    <d:ProbeMatches>
      <d:ProbeMatch>
        <d:Types>wsdp:Device wprt:PrintDeviceType</d:Types>
        <d:Scopes></d:Scopes>
      </d:ProbeMatch>
    </d:ProbeMatches>
  </e:Body>
</e:Envelope>`;
    expect(parseWsDiscoveryProbeMatch(wsdXml)?.isWsdPrinter).toBe(true);
  });
});

describe('parseDhcpLeases', () => {
  it('parses dnsmasq.leases format', () => {
    const raw = `1700003600 aa:bb:cc:dd:ee:01 192.168.1.12 macbook-pro *
1700003601 b2:2b:cc:dd:ee:02 192.168.1.13 * 01:b2:2b`;
    const res = parseDhcpLeases(raw);
    expect(res.format).toBe('dnsmasq');
    expect(res.count).toBe(2);
    expect(res.byIp['192.168.1.12']).toEqual({
      hostname: 'macbook-pro',
      mac: 'AA:BB:CC:DD:EE:01',
    });
    expect(res.byIp['192.168.1.13']?.hostname).toBeUndefined();
  });

  it('parses Kea CSV format', () => {
    const raw = `address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state
192.168.1.40,00:11:22:33:44:55,,3600,1700003600,1,0,0,nas-box,0`;
    const res = parseDhcpLeases(raw);
    expect(res.format).toBe('kea-csv');
    expect(res.byIp['192.168.1.40']).toEqual({
      hostname: 'nas-box',
      mac: '00:11:22:33:44:55',
    });
  });

  it('parses ISC dhcpd.leases format', () => {
    const raw = `lease 192.168.1.77 {
  starts 2 2026/12/30 07:00:00;
  hardware ethernet 00:aa:bb:cc:dd:ee;
  client-hostname "office-printer";
}`;
    const res = parseDhcpLeases(raw);
    expect(res.format).toBe('isc-dhcpd');
    expect(res.byIp['192.168.1.77']).toEqual({
      hostname: 'office-printer',
      mac: '00:AA:BB:CC:DD:EE',
    });
  });
});

describe('classifyNode with Tier 1 discovery data', () => {
  it('distinguishes MacBookPro (laptop) from Macmini (computer) even with randomized MAC', () => {
    const mbp = classifyNode(
      makeNode({
        mac: { address: 'B2:2B:AA:BB:CC:DD', vendor: null },
        discovery: {
          mdns: { model: 'MacBookPro18,1', services: ['_device-info._tcp.local', '_airplay._tcp.local'] },
        },
      }),
    );
    expect(mbp.category).toBe('laptop');
    expect(mbp.confidence).toBe('high');
    expect(mbp.isRandomizedMac).toBe(true);

    const mini = classifyNode(
      makeNode({
        mac: { address: 'B2:2B:AA:BB:CC:DE', vendor: null },
        discovery: {
          mdns: { model: 'Macmini9,1', services: ['_device-info._tcp.local', '_airplay._tcp.local'] },
        },
      }),
    );
    expect(mini.category).toBe('computer');
    expect(mini.confidence).toBe('high');
  });

  it('classifies HomeKit ci=17, mDNS printers/cast/matter, SSDP, ONVIF NVR, and DHCP hostnames', () => {
    expect(
      classifyNode(makeNode({ discovery: { mdns: { services: ['_hap._tcp.local'], hapCategory: 17 } } })).category,
    ).toBe('camera_nvr');
    expect(
      classifyNode(makeNode({ discovery: { mdns: { services: ['_ipp._tcp.local'], model: 'Brother HL-L2350DW' } } })).category,
    ).toBe('printer');
    expect(
      classifyNode(makeNode({ discovery: { mdns: { services: ['_googlecast._tcp.local'], friendlyName: 'Living Room TV' } } })).category,
    ).toBe('tv_media');
    expect(
      classifyNode(makeNode({ discovery: { mdns: { services: ['_matter._tcp.local'] } } })).category,
    ).toBe('iot');
    expect(
      classifyNode(makeNode({ discovery: { ssdp: { deviceType: 'urn:schemas-upnp-org:device:InternetGatewayDevice:1' } } })).category,
    ).toBe('router_gateway');
    expect(
      classifyNode(makeNode({ discovery: { ssdp: { deviceType: 'urn:schemas-upnp-org:device:MediaServer:1', manufacturer: 'Synology' } } })).category,
    ).toBe('storage_nas');
    const nvr = classifyNode(
      makeNode({ discovery: { onvif: { types: ['NetworkVideoStorage'], hardware: 'DHI-NVR4108HS' } } }),
    );
    expect(nvr.category).toBe('camera_nvr');
    expect(nvr.reasons[0]).toContain('ONVIF NVR');
    expect(
      classifyNode(makeNode({ discovery: { dhcp: { hostname: 'laptop-alice' } } })).category,
    ).toBe('laptop');
  });

  it('merges discovery and DHCP leases immutably into a parsed Scan', () => {
    const xml = `<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.98" xmloutputversion="1.05">
  <host>
    <status state="up" reason="arp-response"/>
    <address addr="192.168.1.40" addrtype="ipv4"/>
    <address addr="00:11:22:33:44:55" addrtype="mac"/>
  </host>
  <runstats><finished time="1700000000" elapsed="0.5" exit="success"/></runstats>
</nmaprun>`;
    const parsed = parseScan(xml);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) return;

    const r1 = mergeDiscoveryIntoScan(parsed.scan, {
      '192.168.1.40': { mdns: { model: 'MacBookAir10,1', services: ['_device-info._tcp.local'] } },
    });
    expect(r1.matchedCount).toBe(1);

    const r2 = mergeDhcpLeasesIntoScan(r1.scan, {
      '192.168.1.200': { hostname: 'office-nas', mac: '00:11:22:33:44:55' },
    });
    expect(r2.matchedCount).toBe(1);
    const node = Object.values(r2.scan.nodes).find((n) => n.ip === '192.168.1.40')!;
    expect(node.discovery?.mdns?.model).toBe('MacBookAir10,1');
    expect(node.discovery?.dhcp?.hostname).toBe('office-nas');
  });
});
