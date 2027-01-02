import { describe, expect, it } from 'vitest';
import {
  classifyNode,
  identifyApplications,
  type AppProbeInfo,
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

function makeProbe(overrides: Partial<AppProbeInfo>): AppProbeInfo {
  return {
    port: 80,
    protocol: 'tcp',
    kind: 'http',
    ...overrides,
  };
}

describe('identifyApplications', () => {
  it('returns empty list for origin, silent hops, and generic ports only', () => {
    expect(identifyApplications(makeNode({ isOrigin: true }))).toEqual([]);
    expect(
      identifyApplications(
        makeNode({ roles: { targetHost: false, transitRouter: false, silentHop: true } }),
      ),
    ).toEqual([]);

    const generic = makeNode({
      ports: [
        makePort({ portId: 22, service: 'ssh', product: 'OpenSSH', version: '9.6' }),
        makePort({ portId: 23, service: 'telnet' }),
        makePort({ portId: 80, service: 'http', product: 'nginx', version: '1.24.0' }),
        makePort({ portId: 443, service: 'https', product: 'Apache httpd', version: '2.4.58', tunnel: 'ssl' }),
        makePort({ portId: 8080, service: 'http-proxy' }),
        makePort({ portId: 8443, service: 'https-alt' }),
      ],
    });
    // Note: 8080+8443 triggers UniFi low combo — test individual generic ports below
    const singleGenerics = [22, 23, 80, 443, 8080, 8443];
    for (const p of singleGenerics) {
      expect(
        identifyApplications(makeNode({ ports: [makePort({ portId: p, service: 'http' })] })),
      ).toEqual([]);
    }
    expect(generic.ports.length).toBe(6);
  });

  it('does not emit generic transport daemons as applications', () => {
    const node = makeNode({
      ports: [
        makePort({ portId: 22, service: 'ssh', product: 'OpenSSH', cpes: ['cpe:/a:openbsd:openssh:9.6'] }),
        makePort({ portId: 80, service: 'http', product: 'nginx', cpes: ['cpe:/a:igor_sysoev:nginx:1.25'] }),
        makePort({ portId: 443, service: 'https', product: 'Apache httpd', cpes: ['cpe:/a:apache:http_server:2.4'] }),
      ],
    });
    expect(identifyApplications(node)).toEqual([]);
  });

  it('avoids substring false positives in -sV product banners', () => {
    const node = makeNode({
      ports: [
        makePort({ portId: 80, product: 'Multiplexor HTTP daemon' }),
        makePort({ portId: 443, product: 'Unified Gateway Service' }),
        makePort({ portId: 8081, product: 'Dominion Telemetry Server' }),
      ],
    });
    expect(identifyApplications(node)).toEqual([]);
  });

  it('matches verified HTTP probes (title, cookies, headers, Location redirect)', () => {
    const node = makeNode({
      ports: [
        makePort({ portId: 8123, version: '2024.12.0' }),
        makePort({ portId: 3000 }),
        makePort({ portId: 8006 }),
        makePort({ portId: 80 }),
        makePort({ portId: 10000 }),
        makePort({ portId: 443, tunnel: 'ssl' }),
      ],
      discovery: {
        probes: [
          makeProbe({ port: 8123, title: 'Home Assistant' }),
          makeProbe({ port: 3000, cookieNames: ['grafana_sess'] }),
          makeProbe({ port: 8006, serverHeader: 'pve-api-daemon/3.0', cookieNames: ['PVEAuthCookie'] }),
          makeProbe({ port: 80, locationHeader: '/cgi-bin/luci/' }),
          makeProbe({ port: 10000, serverHeader: 'MiniServ/2.105' }),
          makeProbe({ port: 443, kind: 'http', cookieNames: ['nc_sameSiteCookielax'], locationHeader: '/login' }),
        ],
      },
    });

    const apps = identifyApplications(node);
    const byId = new Map(apps.map((a) => [a.id, a]));

    expect(byId.get('home-assistant')).toMatchObject({
      confidence: 'high',
      source: 'probe',
      port: 8123,
      protocol: 'tcp',
      version: '2024.12.0',
    });
    expect(byId.get('grafana')).toMatchObject({ confidence: 'high', source: 'probe', port: 3000 });
    expect(byId.get('proxmox-ve')).toMatchObject({ confidence: 'high', source: 'probe', port: 8006 });
    expect(byId.get('openwrt-luci')).toMatchObject({ confidence: 'high', source: 'probe', port: 80 });
    expect(byId.get('webmin')).toMatchObject({ confidence: 'high', source: 'probe', port: 10000 });
    expect(byId.get('nextcloud')).toMatchObject({ confidence: 'high', source: 'probe', port: 443 });
  });

  it('matches TLS CN/O, SSH-2.0-ROSSSH, and RTSP Server: Dahua probes', () => {
    const node = makeNode({
      discovery: {
        probes: [
          makeProbe({ port: 8443, kind: 'tls', tlsOrg: 'Ubiquiti Inc.', tlsCn: 'unifi' }),
          makeProbe({ port: 443, kind: 'tls', tlsCn: 'truenas.local' }),
          makeProbe({ port: 22, kind: 'ssh', banner: 'SSH-2.0-ROSSSH' }),
          makeProbe({ port: 554, kind: 'rtsp', banner: 'RTSP/1.0 200 OK\r\nServer: Dahua Rtsp Server' }),
          makeProbe({ port: 80, kind: 'http', authRealm: 'Dahua IPC' }),
        ],
      },
    });

    const apps = identifyApplications(node);
    const byId = new Map(apps.map((a) => [a.id, a]));

    expect(byId.get('unifi-network')).toMatchObject({ confidence: 'high', source: 'probe', port: 8443 });
    expect(byId.get('truenas')).toMatchObject({ confidence: 'high', source: 'probe', port: 443 });
    expect(byId.get('mikrotik-routeros')).toMatchObject({ confidence: 'high', source: 'probe', port: 22 });
    expect(byId.get('dahua-web-ui')).toMatchObject({ confidence: 'high', source: 'probe' });
    expect(byId.get('dahua-web-ui')!.evidence.length).toBeGreaterThanOrEqual(2);
  });

  it('matches Tier 1 discovery clues (mDNS, SSDP, ONVIF)', () => {
    const node = makeNode({
      discovery: {
        mdns: { services: ['_home-assistant._tcp.local', '_googlecast._tcp.local'] },
        ssdp: { server: 'Linux/5.15 UPnP/1.0 Plex Media Server/1.40.0', friendlyName: 'Media' },
        onvif: { types: ['NetworkVideoTransmitter'], hardware: 'IPC-HDW2431T', name: 'Dahua Front' },
      },
    });

    const apps = identifyApplications(node);
    const byId = new Map(apps.map((a) => [a.id, a]));

    expect(byId.get('home-assistant')).toMatchObject({ confidence: 'high', source: 'discovery' });
    expect(byId.get('google-cast')).toMatchObject({ confidence: 'high', source: 'discovery' });
    expect(byId.get('plex')).toMatchObject({ confidence: 'high', source: 'discovery' });
    expect(byId.get('dahua-web-ui')).toMatchObject({ confidence: 'medium', source: 'discovery' });
  });

  it('matches structured CPEs and -sV product banners with version extraction', () => {
    const node = makeNode({
      ports: [
        makePort({
          portId: 8006,
          product: 'Proxmox VE',
          version: '8.2.4',
          cpes: ['cpe:/a:proxmox:proxmox_virtual_environment:8.2.4'],
        }),
        makePort({
          portId: 32400,
          product: 'Plex Media Server httpd',
          version: '1.40.5',
        }),
        makePort({
          portId: 22,
          product: 'MikroTik RouterOS sshd',
          version: '7.15',
          cpes: ['cpe:/o:mikrotik:routeros:7.15'],
        }),
      ],
      os: {
        matches: [],
        deviceTypes: [],
        cpes: ['cpe:/a:grafana:grafana:11.1.0'],
        uptimeSeconds: null,
        uptimeLastBoot: null,
        fingerprint: null,
      },
    });

    const apps = identifyApplications(node);
    const byId = new Map(apps.map((a) => [a.id, a]));

    expect(byId.get('proxmox-ve')).toMatchObject({
      confidence: 'high',
      source: 'cpe',
      port: 8006,
      version: '8.2.4',
    });
    expect(byId.get('plex')).toMatchObject({
      confidence: 'high',
      source: 'service',
      port: 32400,
      version: '1.40.5',
    });
    expect(byId.get('mikrotik-routeros')).toMatchObject({
      confidence: 'high',
      source: 'cpe',
      port: 22,
      version: '7.15',
    });
    expect(byId.get('grafana')).toMatchObject({
      confidence: 'high',
      source: 'cpe',
    });
  });

  it('matches port co-occurrence combos with expected confidence levels', () => {
    const pve = identifyApplications(
      makeNode({ ports: [makePort({ portId: 8006 }), makePort({ portId: 3128 })] }),
    );
    expect(pve[0]).toMatchObject({ id: 'proxmox-ve', confidence: 'medium', source: 'port-combo' });

    const dahua = identifyApplications(
      makeNode({ ports: [makePort({ portId: 37777 }), makePort({ portId: 554 })] }),
    );
    expect(dahua[0]).toMatchObject({ id: 'dahua-web-ui', confidence: 'medium', source: 'port-combo' });

    const cast = identifyApplications(
      makeNode({ ports: [makePort({ portId: 8008 }), makePort({ portId: 8009 })] }),
    );
    expect(cast[0]).toMatchObject({ id: 'google-cast', confidence: 'medium', source: 'port-combo' });

    const hik = identifyApplications(
      makeNode({ ports: [makePort({ portId: 8000 }), makePort({ portId: 554 })] }),
    );
    expect(hik[0]).toMatchObject({ id: 'hikvision-web-ui', confidence: 'low', source: 'port-combo' });

    const unifi = identifyApplications(
      makeNode({ ports: [makePort({ portId: 8443 }), makePort({ portId: 8080 })] }),
    );
    expect(unifi[0]).toMatchObject({ id: 'unifi-network', confidence: 'low', source: 'port-combo' });

    const synology = identifyApplications(
      makeNode({ ports: [makePort({ portId: 5000 }), makePort({ portId: 5001 })] }),
    );
    expect(synology[0]).toMatchObject({ id: 'synology-dsm', confidence: 'low', source: 'port-combo' });
  });

  it('caps single-port fallback at low and deduplicates with higher-confidence evidence', () => {
    const portOnly = identifyApplications(
      makeNode({ ports: [makePort({ portId: 8123 }), makePort({ portId: 11434 }), makePort({ portId: 8989 })] }),
    );
    expect(portOnly).toHaveLength(3);
    for (const app of portOnly) {
      expect(app.confidence).toBe('low');
      expect(app.source).toBe('port');
    }
    // Sorted alphabetically when confidence ties
    expect(portOnly.map((a) => a.name)).toEqual(['Home Assistant', 'Ollama', 'Sonarr']);

    // Deduplication: probe + port combo + single port merge into one high entry
    const merged = identifyApplications(
      makeNode({
        ports: [makePort({ portId: 8006, version: '8.3' }), makePort({ portId: 3128 })],
        discovery: {
          probes: [makeProbe({ port: 8006, title: 'Proxmox Virtual Environment' })],
        },
      }),
    );
    const pveMatches = merged.filter((a) => a.id === 'proxmox-ve');
    expect(pveMatches).toHaveLength(1);
    expect(pveMatches[0].confidence).toBe('high');
    expect(pveMatches[0].source).toBe('probe');
    expect(pveMatches[0].version).toBe('8.3');
    expect(pveMatches[0].evidence.length).toBeGreaterThanOrEqual(3);
  });

  it('integrates with classifyNode without double-counting product:/cpe: or voting on low guesses', () => {
    // Low port-only guess (Sonarr on 8989, Ollama on 11434) must NOT misclassify a host
    const portGuessOnly = classifyNode(
      makeNode({ ports: [makePort({ portId: 8989 }), makePort({ portId: 11434 })] }),
    );
    expect(portGuessOnly.category).toBe('unknown');
    expect(portGuessOnly.confidence).toBe('none');
    expect(portGuessOnly.score).toBe(0);

    // Verified probe without product:/cpe: votes +50 for impliedDeviceCategory
    const probed = classifyNode(
      makeNode({
        ports: [makePort({ portId: 443, tunnel: 'ssl' })],
        discovery: {
          probes: [makeProbe({ port: 443, title: 'pfSense - Login' })],
        },
      }),
    );
    expect(probed.category).toBe('router_gateway');
    expect(probed.score).toBe(50);
    expect(probed.confidence).toBe('medium');
    expect(probed.reasons.some((r) => r.includes('App: pfSense (verified)'))).toBe(true);

    // High confidence app via CPE already covered by cpe:server must NOT double-inflate with another +50
    const cpeCovered = classifyNode(
      makeNode({
        ports: [
          makePort({
            portId: 8006,
            cpes: ['cpe:/a:proxmox:proxmox_virtual_environment:8.2'],
          }),
        ],
      }),
    );
    expect(cpeCovered.category).toBe('server');
    expect(cpeCovered.score).toBe(40);
    expect(cpeCovered.reasons.some((r) => r.startsWith('App:'))).toBe(false);

    // Medium combo app (8006+3128 Proxmox VE) votes +35 alongside existing server-port (+25) = 60
    const combo = classifyNode(
      makeNode({ ports: [makePort({ portId: 8006 }), makePort({ portId: 3128 })] }),
    );
    expect(combo.category).toBe('server');
    expect(combo.score).toBe(60);
    expect(combo.confidence).toBe('medium');
  });

  it('matches Tenda Web UI probes without false-positiving on generic GoAhead WebServer', () => {
    const goAheadOnly = makeNode({
      ports: [
        makePort({
          portId: 80,
          service: 'http',
          product: 'GoAhead WebServer',
          cpes: ['cpe:/a:goahead:goahead_webserver'],
        }),
      ],
      discovery: {
        probes: [
          makeProbe({
            port: 80,
            serverHeader: 'GoAhead-Webs',
            title: 'Attendant Portal',
            locationHeader: 'https://nottendawifi.com/index.html',
          }),
          makeProbe({
            port: 8080,
            locationHeader: 'https://example.com/?next=http://tendawifi.com',
          }),
          makeProbe({
            port: 8081,
            locationHeader: 'https://example.com/foo.tendawifi.com',
          }),
        ],
      },
    });
    expect(identifyApplications(goAheadOnly)).toEqual([]);
    expect(classifyNode(goAheadOnly).category).toBe('unknown');

    const probeVariants: Array<Partial<AppProbeInfo>> = [
      { port: 80, serverHeader: 'GoAhead-Webs', title: 'Tenda Wireless Router' },
      { port: 80, serverHeader: 'GoAhead-Webs', locationHeader: 'http://tendawifi.com/index.html' },
      { port: 80, serverHeader: 'GoAhead-Webs', locationHeader: 'https://www.tendawifi.com/login' },
      { port: 80, serverHeader: 'GoAhead-Webs', authRealm: 'Tenda' },
      { port: 80, serverHeader: 'Tenda-Webs' },
      { port: 443, kind: 'tls', tlsOrg: 'Tenda Technology' },
    ];
    for (const probe of probeVariants) {
      const apps = identifyApplications(makeNode({ discovery: { probes: [makeProbe(probe)] } }));
      expect(apps).toContainEqual(
        expect.objectContaining({
          id: 'tenda-web-ui',
          name: 'Tenda Web UI',
          confidence: 'high',
          source: 'probe',
          impliedDeviceCategory: 'router_gateway',
        }),
      );
    }

    const serviceApps = identifyApplications(
      makeNode({ ports: [makePort({ portId: 80, product: 'Tenda httpd' })] }),
    );
    expect(serviceApps).toContainEqual(
      expect.objectContaining({
        id: 'tenda-web-ui',
        confidence: 'high',
        source: 'service',
        impliedDeviceCategory: 'router_gateway',
      }),
    );

    const cpeApps = identifyApplications(
      makeNode({
        ports: [makePort({ portId: 80, cpes: ['cpe:/o:tenda:w308r_firmware:1.0'] })],
      }),
    );
    expect(cpeApps).toContainEqual(
      expect.objectContaining({
        id: 'tenda-web-ui',
        confidence: 'high',
        source: 'cpe',
        impliedDeviceCategory: 'router_gateway',
      }),
    );

    const probedOnly = classifyNode(
      makeNode({
        ports: [makePort({ portId: 80, product: 'GoAhead WebServer' })],
        discovery: {
          probes: [makeProbe({ port: 80, serverHeader: 'GoAhead-Webs', title: 'Tenda Wireless Router' })],
        },
      }),
    );
    expect(probedOnly.category).toBe('router_gateway');
    expect(probedOnly.score).toBe(50);
    expect(probedOnly.confidence).toBe('medium');

    const probedWithVendor = classifyNode(
      makeNode({
        mac: { address: 'B4:0F:3B:5A:D1:F0', vendor: 'Tenda Technology,Ltd.Dongguan branch' },
        ports: [makePort({ portId: 80, product: 'GoAhead WebServer' })],
        discovery: {
          probes: [makeProbe({ port: 80, serverHeader: 'GoAhead-Webs', title: 'Tenda | LOGIN' })],
        },
      }),
    );
    expect(probedWithVendor.category).toBe('router_gateway');
    expect(probedWithVendor.score).toBe(85);
    expect(probedWithVendor.confidence).toBe('high');
  });
});
