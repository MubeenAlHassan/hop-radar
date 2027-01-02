import type {
  ApplicationConfidence,
  ApplicationSource,
  AppProbeInfo,
  DetectedApplication,
  DeviceCategory,
  NodeDiscoveryInfo,
  PortInfo,
  TopologyNode,
} from './types.js';

interface ProbeMatcher {
  title?: RegExp;
  serverHeader?: RegExp;
  poweredBy?: RegExp;
  authRealm?: RegExp;
  locationHeader?: RegExp;
  cookieName?: RegExp;
  tlsCn?: RegExp;
  tlsOrg?: RegExp;
  tlsSan?: RegExp;
  tlsIssuer?: RegExp;
  banner?: RegExp;
  faviconMmh3?: readonly number[];
  kind?: AppProbeInfo['kind'];
  label: string;
}

interface DiscoveryMatcher {
  mdnsService?: RegExp;
  mdnsText?: RegExp;
  ssdpText?: RegExp;
  onvifText?: RegExp;
  confidence: 'high' | 'medium';
  label: string;
}

interface ServiceMatcher {
  pattern: RegExp;
  confidence: 'high' | 'medium';
  label?: string;
}

interface PortComboRule {
  ports: ReadonlyArray<{ port: number; protocol?: 'tcp' | 'udp' }>;
  primaryPort: number;
  primaryProtocol: 'tcp' | 'udp';
  confidence: ApplicationConfidence;
  label: string;
}

interface SinglePortRule {
  port: number;
  protocol: 'tcp' | 'udp';
  label?: string;
}

interface ApplicationSignature {
  id: string;
  name: string;
  category: string;
  impliedDeviceCategory?: DeviceCategory;
  cpes?: ReadonlyArray<RegExp>;
  services?: ReadonlyArray<ServiceMatcher>;
  probes?: ReadonlyArray<ProbeMatcher>;
  discovery?: ReadonlyArray<DiscoveryMatcher>;
  portCombos?: ReadonlyArray<PortComboRule>;
  singlePorts?: ReadonlyArray<SinglePortRule>;
}

const CONFIDENCE_RANK: Record<ApplicationConfidence, number> = {
  high: 3,
  medium: 2,
  low: 1,
};

const SOURCE_RANK: Record<ApplicationSource, number> = {
  probe: 6,
  discovery: 5,
  cpe: 4,
  service: 3,
  'port-combo': 2,
  port: 1,
};

// Generic or heavily-colliding ports that must never emit standalone port guesses.
const GENERIC_PORTS = new Set([22, 23, 80, 443, 8080, 8443]);

// Curated, license-clean LAN/homelab/enterprise/IoT application signatures.
// Generic transport daemons (bare nginx, Apache, OpenSSH, lighttpd, Jetty, BusyBox)
// are intentionally excluded so they do not obscure real applications.
const APPLICATION_SIGNATURES: readonly ApplicationSignature[] = [
  {
    id: 'home-assistant',
    name: 'Home Assistant',
    category: 'Smart Home',
    impliedDeviceCategory: 'iot',
    cpes: [/^home[_-]?assistant:home[_-]?assistant$/],
    services: [{ pattern: /\bhome\s*assistant\b/i, confidence: 'high' }],
    probes: [
      { title: /\bhome\s*assistant\b/i, label: 'HTTP title Home Assistant' },
      { locationHeader: /\/auth\/authorize|\/lovelace\b/i, label: 'HTTP redirect to Home Assistant UI' },
    ],
    discovery: [
      { mdnsService: /^_home-assistant\._tcp/i, confidence: 'high', label: 'mDNS _home-assistant._tcp' },
      { mdnsText: /\bhome\s*assistant\b/i, confidence: 'medium', label: 'mDNS Home Assistant' },
      { ssdpText: /\bhome\s*assistant\b/i, confidence: 'medium', label: 'SSDP Home Assistant' },
    ],
    singlePorts: [{ port: 8123, protocol: 'tcp' }],
  },
  {
    id: 'grafana',
    name: 'Grafana',
    category: 'Monitoring',
    impliedDeviceCategory: 'server',
    cpes: [/^grafana:grafana$/],
    services: [{ pattern: /\bgrafana\b/i, confidence: 'high' }],
    probes: [
      { title: /\bgrafana\b/i, label: 'HTTP title Grafana' },
      { cookieName: /^grafana_sess$/i, label: 'Cookie grafana_sess' },
    ],
  },
  {
    id: 'proxmox-ve',
    name: 'Proxmox VE',
    category: 'Hypervisor',
    impliedDeviceCategory: 'server',
    cpes: [/^proxmox:(?:proxmox_virtual_environment|pve|virtual_environment)$/],
    services: [{ pattern: /\b(?:proxmox(?:\s+ve|\s+virtual\s+environment)?|pve-api-daemon)\b/i, confidence: 'high' }],
    probes: [
      { serverHeader: /\bpve-api-daemon\b/i, label: 'HTTP Server pve-api-daemon' },
      { cookieName: /^PVEAuthCookie$/i, label: 'Cookie PVEAuthCookie' },
      { title: /proxmox\s+virtual\s+environment/i, label: 'HTTP title Proxmox Virtual Environment' },
      { tlsCn: /\b(?:pve|proxmox)\b/i, label: 'TLS CN Proxmox' },
      { tlsOrg: /\bproxmox\b/i, label: 'TLS Org Proxmox' },
    ],
    portCombos: [
      {
        ports: [{ port: 8006, protocol: 'tcp' }, { port: 3128, protocol: 'tcp' }],
        primaryPort: 8006,
        primaryProtocol: 'tcp',
        confidence: 'medium',
        label: 'Port combo 8006+3128 (PVE + SPICE proxy)',
      },
    ],
    singlePorts: [{ port: 8006, protocol: 'tcp' }],
  },
  {
    id: 'portainer',
    name: 'Portainer',
    category: 'Containers',
    impliedDeviceCategory: 'server',
    cpes: [/^portainer:portainer$/],
    services: [{ pattern: /\bportainer\b/i, confidence: 'high' }],
    probes: [{ title: /\bportainer\b/i, label: 'HTTP title Portainer' }],
    portCombos: [
      {
        ports: [{ port: 9443, protocol: 'tcp' }, { port: 8000, protocol: 'tcp' }],
        primaryPort: 9443,
        primaryProtocol: 'tcp',
        confidence: 'low',
        label: 'Port combo 9443+8000 (Portainer HTTPS + Edge)',
      },
      {
        ports: [{ port: 9000, protocol: 'tcp' }, { port: 8000, protocol: 'tcp' }],
        primaryPort: 9000,
        primaryProtocol: 'tcp',
        confidence: 'low',
        label: 'Port combo 9000+8000 (Portainer HTTP + Edge)',
      },
    ],
    singlePorts: [{ port: 9443, protocol: 'tcp' }],
  },
  {
    id: 'plex',
    name: 'Plex Media Server',
    category: 'Media',
    impliedDeviceCategory: 'tv_media',
    cpes: [/^plex:(?:plex_media_server|media_server)$/],
    services: [{ pattern: /\bplex(?:\s+media\s+server)?\b/i, confidence: 'high' }],
    probes: [
      { title: /^plex\b|\bplex\s+media\s+server\b/i, label: 'HTTP title Plex' },
      { serverHeader: /\bplex\b/i, label: 'HTTP Server Plex' },
      { locationHeader: /\/web\/index\.html/i, label: 'HTTP redirect /web/index.html' },
    ],
    discovery: [
      { ssdpText: /\bplex\s*media\s*server\b|\bplex\b/i, confidence: 'high', label: 'SSDP Plex Media Server' },
      { mdnsText: /\bplex\b/i, confidence: 'medium', label: 'mDNS Plex' },
    ],
    singlePorts: [{ port: 32400, protocol: 'tcp' }],
  },
  {
    id: 'jellyfin',
    name: 'Jellyfin',
    category: 'Media',
    impliedDeviceCategory: 'tv_media',
    cpes: [/^jellyfin:jellyfin$/],
    services: [{ pattern: /\bjellyfin\b/i, confidence: 'high' }],
    probes: [{ title: /\bjellyfin\b/i, label: 'HTTP title Jellyfin' }],
    discovery: [
      { ssdpText: /\bjellyfin\b/i, confidence: 'high', label: 'SSDP Jellyfin' },
      { mdnsText: /\bjellyfin\b/i, confidence: 'medium', label: 'mDNS Jellyfin' },
    ],
    singlePorts: [
      { port: 8096, protocol: 'tcp' },
      { port: 8920, protocol: 'tcp' },
    ],
  },
  {
    id: 'emby',
    name: 'Emby',
    category: 'Media',
    impliedDeviceCategory: 'tv_media',
    cpes: [/^emby:emby(?:_server)?$/],
    services: [{ pattern: /\bemby\b/i, confidence: 'high' }],
    probes: [{ title: /\bemby\b/i, label: 'HTTP title Emby' }],
    discovery: [
      { ssdpText: /\bemby\b/i, confidence: 'high', label: 'SSDP Emby' },
      { mdnsText: /\bemby\b/i, confidence: 'medium', label: 'mDNS Emby' },
    ],
  },
  {
    id: 'pi-hole',
    name: 'Pi-hole',
    category: 'DNS / Adblock',
    impliedDeviceCategory: 'server',
    cpes: [/^pi-?hole:pi-?hole$/],
    services: [{ pattern: /\bpi-?hole\b/i, confidence: 'high' }],
    probes: [
      { title: /\bpi-?hole\b/i, label: 'HTTP title Pi-hole' },
      { locationHeader: /\/admin\/?(?:\?|$)/i, label: 'HTTP redirect /admin/' },
    ],
    portCombos: [
      {
        ports: [{ port: 53 }, { port: 4711, protocol: 'tcp' }],
        primaryPort: 4711,
        primaryProtocol: 'tcp',
        confidence: 'medium',
        label: 'Port combo 53+4711 (DNS + Pi-hole FTL)',
      },
    ],
    singlePorts: [{ port: 4711, protocol: 'tcp' }],
  },
  {
    id: 'adguard-home',
    name: 'AdGuard Home',
    category: 'DNS / Adblock',
    impliedDeviceCategory: 'server',
    cpes: [/^adguard:adguard_home$/],
    services: [{ pattern: /\badguard\s*home\b/i, confidence: 'high' }],
    probes: [
      { title: /\badguard\s*home\b/i, label: 'HTTP title AdGuard Home' },
      { cookieName: /^agh_session$/i, label: 'Cookie agh_session' },
    ],
  },
  {
    id: 'unifi-network',
    name: 'UniFi Network App',
    category: 'Network Mgmt',
    impliedDeviceCategory: 'switch_ap',
    cpes: [/^ubiquiti:unifi(?:_controller|_network)?$/],
    services: [{ pattern: /\bubiquiti\s+unifi\b|\bunifi\s+(?:network|controller|guest)\b/i, confidence: 'high' }],
    probes: [
      { title: /\bunifi\s+network\b|\bunifi\s+controller\b/i, label: 'HTTP title UniFi Network' },
      { cookieName: /^unifises$/i, label: 'Cookie unifises' },
      { tlsOrg: /\bubiquiti\b/i, label: 'TLS Org Ubiquiti' },
      { tlsCn: /\bunifi\b/i, label: 'TLS CN UniFi' },
      { locationHeader: /\/manage(?:\/|$)/i, label: 'HTTP redirect /manage/' },
    ],
    portCombos: [
      {
        ports: [{ port: 8443, protocol: 'tcp' }, { port: 8080, protocol: 'tcp' }],
        primaryPort: 8443,
        primaryProtocol: 'tcp',
        confidence: 'low',
        label: 'Port combo 8443+8080 (UniFi controller heuristic)',
      },
    ],
  },
  {
    id: 'synology-dsm',
    name: 'Synology DSM',
    category: 'NAS',
    impliedDeviceCategory: 'storage_nas',
    cpes: [/^synology:diskstation_manager$/],
    services: [{ pattern: /\bsynology\b|\bdiskstation\b/i, confidence: 'high' }],
    probes: [
      { title: /\bsynology\b|\bdiskstation\b/i, label: 'HTTP title Synology DiskStation' },
      { tlsOrg: /\bsynology\b/i, label: 'TLS Org Synology' },
      { locationHeader: /\/webman\//i, label: 'HTTP redirect /webman/' },
    ],
    discovery: [
      { ssdpText: /\bsynology\b|\bdiskstation\b/i, confidence: 'medium', label: 'SSDP Synology' },
      { mdnsText: /\bsynology\b|\bdiskstation\b/i, confidence: 'medium', label: 'mDNS Synology' },
    ],
    portCombos: [
      {
        ports: [{ port: 5000, protocol: 'tcp' }, { port: 5001, protocol: 'tcp' }],
        primaryPort: 5001,
        primaryProtocol: 'tcp',
        confidence: 'low',
        label: 'Port combo 5000+5001 (Synology DSM HTTP/HTTPS)',
      },
    ],
    singlePorts: [{ port: 6690, protocol: 'tcp', label: 'Synology Drive' }],
  },
  {
    id: 'qnap-qts',
    name: 'QNAP QTS',
    category: 'NAS',
    impliedDeviceCategory: 'storage_nas',
    cpes: [/^qnap:qts$/],
    services: [{ pattern: /\bqnap\b|\bqnapdlna\b/i, confidence: 'high' }],
    probes: [
      { title: /\bqnap\b/i, label: 'HTTP title QNAP' },
      { tlsOrg: /\bqnap\b/i, label: 'TLS Org QNAP' },
    ],
    discovery: [
      { ssdpText: /\bqnap\b|\bqnapdlna\b/i, confidence: 'medium', label: 'SSDP QNAP' },
      { mdnsText: /\bqnap\b/i, confidence: 'medium', label: 'mDNS QNAP' },
    ],
  },
  {
    id: 'truenas',
    name: 'TrueNAS',
    category: 'NAS',
    impliedDeviceCategory: 'storage_nas',
    cpes: [/^ixsystems:truenas$/],
    services: [{ pattern: /\btruenas\b|\bfreenas\b/i, confidence: 'high' }],
    probes: [
      { title: /\btruenas\b/i, label: 'HTTP title TrueNAS' },
      { tlsCn: /\btruenas\b/i, label: 'TLS CN TrueNAS' },
      { locationHeader: /\/ui\/?(?:\?|$)/i, label: 'HTTP redirect /ui/' },
    ],
  },
  {
    id: 'openmediavault',
    name: 'OpenMediaVault',
    category: 'NAS',
    impliedDeviceCategory: 'storage_nas',
    cpes: [/^openmediavault:openmediavault$/],
    services: [{ pattern: /\bopenmediavault\b/i, confidence: 'high' }],
    probes: [
      { title: /\bopenmediavault\b/i, label: 'HTTP title OpenMediaVault' },
      { cookieName: /X-OPENMEDIAVAULT-SESSIONID/i, label: 'Cookie OpenMediaVault session' },
    ],
  },
  {
    id: 'unraid',
    name: 'Unraid',
    category: 'NAS / Hypervisor',
    impliedDeviceCategory: 'storage_nas',
    cpes: [/^lime_technology:unraid$/],
    services: [{ pattern: /\bunraid\b|lime\s+technology\s+unraid/i, confidence: 'high' }],
    probes: [
      { title: /\bunraid\b/i, label: 'HTTP title Unraid' },
      { locationHeader: /\/Main\b/, label: 'HTTP redirect /Main' },
    ],
  },
  {
    id: 'dahua-web-ui',
    name: 'Dahua Web UI',
    category: 'Surveillance',
    impliedDeviceCategory: 'camera_nvr',
    cpes: [/^dahua(?:technology)?:.*$/],
    services: [{ pattern: /\bdahua\b/i, confidence: 'high' }],
    probes: [
      { serverHeader: /\bdahua\b/i, label: 'HTTP/RTSP Server Dahua' },
      { banner: /\bdahua\b/i, label: 'RTSP banner Dahua' },
      { authRealm: /\bdahua\b/i, label: 'HTTP auth realm Dahua' },
      { tlsOrg: /\bdahua\b/i, label: 'TLS Org Dahua' },
    ],
    discovery: [
      { onvifText: /\bdahua\b/i, confidence: 'medium', label: 'ONVIF Dahua' },
      { ssdpText: /\bdahua\b/i, confidence: 'medium', label: 'SSDP Dahua' },
    ],
    portCombos: [
      {
        ports: [{ port: 37777, protocol: 'tcp' }, { port: 554, protocol: 'tcp' }],
        primaryPort: 37777,
        primaryProtocol: 'tcp',
        confidence: 'medium',
        label: 'Port combo 37777+554 (Dahua control + RTSP)',
      },
    ],
    singlePorts: [{ port: 37777, protocol: 'tcp' }],
  },
  {
    id: 'hikvision-web-ui',
    name: 'Hikvision Web UI',
    category: 'Surveillance',
    impliedDeviceCategory: 'camera_nvr',
    cpes: [/^hikvision:.*$/],
    services: [{ pattern: /\bhikvision\b|\bapp-webs\b/i, confidence: 'high' }],
    probes: [
      { serverHeader: /\b(?:hikvision|app-webs|dnvrs-webs)\b/i, label: 'HTTP Server Hikvision' },
      { banner: /\bhikvision\b/i, label: 'RTSP banner Hikvision' },
      { authRealm: /\bhikvision\b/i, label: 'HTTP auth realm Hikvision' },
      { locationHeader: /\/doc\/page\/login\.asp/i, label: 'HTTP redirect Hikvision login' },
    ],
    discovery: [
      { onvifText: /\bhikvision\b/i, confidence: 'medium', label: 'ONVIF Hikvision' },
      { ssdpText: /\bhikvision\b/i, confidence: 'medium', label: 'SSDP Hikvision' },
    ],
    portCombos: [
      {
        ports: [{ port: 8000, protocol: 'tcp' }, { port: 554, protocol: 'tcp' }],
        primaryPort: 8000,
        primaryProtocol: 'tcp',
        confidence: 'low',
        label: 'Port combo 8000+554 (Hikvision SDK + RTSP)',
      },
    ],
  },
  {
    id: 'mikrotik-routeros',
    name: 'MikroTik WebFig / RouterOS',
    category: 'Router OS',
    impliedDeviceCategory: 'router_gateway',
    cpes: [/^mikrotik:routeros$/],
    services: [{ pattern: /\bmikrotik\b|\brouteros\b|\bwinbox\b/i, confidence: 'high' }],
    probes: [
      { kind: 'ssh', banner: /SSH-2\.0-ROSSSH/i, label: 'SSH banner ROSSSH' },
      { title: /routeros\s+router\s+configuration\s+page/i, label: 'HTTP title RouterOS WebFig' },
      { locationHeader: /\/webfig\//i, label: 'HTTP redirect /webfig/' },
      { tlsOrg: /\bmikrotik\b/i, label: 'TLS Org MikroTik' },
    ],
    singlePorts: [{ port: 8291, protocol: 'tcp', label: 'WinBox' }],
  },
  {
    id: 'openwrt-luci',
    name: 'OpenWrt / LuCI',
    category: 'Router OS',
    impliedDeviceCategory: 'router_gateway',
    cpes: [/^openwrt:(?:openwrt|luci)$/],
    services: [{ pattern: /\bopenwrt\b|\bluci\b/i, confidence: 'high' }],
    probes: [
      { title: /\bluci\b|\bopenwrt\b/i, label: 'HTTP title OpenWrt/LuCI' },
      { locationHeader: /\/cgi-bin\/luci/i, label: 'HTTP redirect /cgi-bin/luci' },
      { serverHeader: /\bopenwrt\b/i, label: 'HTTP Server OpenWrt' },
    ],
  },
  {
    id: 'pfsense',
    name: 'pfSense',
    category: 'Firewall / Router',
    impliedDeviceCategory: 'router_gateway',
    cpes: [/^netgate:pfsense$/],
    services: [{ pattern: /\bpfsense\b/i, confidence: 'high' }],
    probes: [
      { title: /\bpfsense\b/i, label: 'HTTP title pfSense' },
      { tlsOrg: /\bpfsense\b/i, label: 'TLS Org pfSense' },
      { tlsCn: /\bpfsense\b/i, label: 'TLS CN pfSense' },
    ],
  },
  {
    id: 'opnsense',
    name: 'OPNsense',
    category: 'Firewall / Router',
    impliedDeviceCategory: 'router_gateway',
    cpes: [/^deciso:opnsense$/],
    services: [{ pattern: /\bopnsense\b/i, confidence: 'high' }],
    probes: [
      { title: /\bopnsense\b/i, label: 'HTTP title OPNsense' },
      { tlsCn: /\bopnsense\b/i, label: 'TLS CN OPNsense' },
      { tlsOrg: /\bopnsense\b/i, label: 'TLS Org OPNsense' },
    ],
  },
  {
    id: 'tenda-web-ui',
    name: 'Tenda Web UI',
    category: 'Router OS',
    impliedDeviceCategory: 'router_gateway',
    cpes: [/^tenda:.*$/],
    services: [{ pattern: /\btenda\b/i, confidence: 'high' }],
    probes: [
      { title: /\btenda\b/i, label: 'HTTP title Tenda' },
      { serverHeader: /\btenda\b/i, label: 'HTTP Server Tenda' },
      { authRealm: /\btenda\b/i, label: 'HTTP auth realm Tenda' },
      { locationHeader: /^(?:https?:\/\/)?(?:[a-z0-9-]+\.)*tendawifi\.com(?:[/:?#]|$)/i, label: 'HTTP redirect tendawifi.com' },
      { tlsOrg: /\btenda\b/i, label: 'TLS Org Tenda' },
    ],
  },
  {
    id: 'jenkins',
    name: 'Jenkins',
    category: 'CI/CD',
    impliedDeviceCategory: 'server',
    cpes: [/^(?:cloudbees|jenkins):jenkins$/],
    services: [{ pattern: /\bjenkins\b/i, confidence: 'high' }],
    probes: [
      { title: /\bjenkins\b/i, label: 'HTTP title Jenkins' },
      { serverHeader: /\bjenkins\b/i, label: 'HTTP Server Jenkins' },
    ],
    portCombos: [
      {
        ports: [{ port: 8080, protocol: 'tcp' }, { port: 50000, protocol: 'tcp' }],
        primaryPort: 8080,
        primaryProtocol: 'tcp',
        confidence: 'low',
        label: 'Port combo 8080+50000 (Jenkins HTTP + agent)',
      },
    ],
    singlePorts: [{ port: 50000, protocol: 'tcp', label: 'Jenkins agent' }],
  },
  {
    id: 'gitlab',
    name: 'GitLab',
    category: 'DevOps',
    impliedDeviceCategory: 'server',
    cpes: [/^gitlab:gitlab$/],
    services: [{ pattern: /\bgitlab\b/i, confidence: 'high' }],
    probes: [
      { title: /\bgitlab\b/i, label: 'HTTP title GitLab' },
      { cookieName: /^_gitlab_session$/i, label: 'Cookie _gitlab_session' },
      { locationHeader: /\/users\/sign_in\b/i, label: 'HTTP redirect /users/sign_in' },
    ],
  },
  {
    id: 'gitea',
    name: 'Gitea',
    category: 'DevOps',
    impliedDeviceCategory: 'server',
    cpes: [/^gitea:gitea$/],
    services: [{ pattern: /\bgitea\b/i, confidence: 'high' }],
    probes: [
      { title: /\bgitea\b/i, label: 'HTTP title Gitea' },
      { cookieName: /^i_like_gitea$/i, label: 'Cookie i_like_gitea' },
    ],
  },
  {
    id: 'nextcloud',
    name: 'Nextcloud',
    category: 'File Sync',
    impliedDeviceCategory: 'server',
    cpes: [/^nextcloud:nextcloud(?:_server)?$/],
    services: [{ pattern: /\bnextcloud\b/i, confidence: 'high' }],
    probes: [
      { title: /\bnextcloud\b/i, label: 'HTTP title Nextcloud' },
      { cookieName: /^nc_sameSiteCookielax$|^oc_sessionPassphrase$/i, label: 'Nextcloud session cookie' },
    ],
  },
  {
    id: 'octoprint',
    name: 'OctoPrint',
    category: '3D Printing',
    impliedDeviceCategory: 'iot',
    cpes: [/^octoprint:octoprint$/],
    services: [{ pattern: /\boctoprint\b/i, confidence: 'high' }],
    probes: [{ title: /\boctoprint\b/i, label: 'HTTP title OctoPrint' }],
  },
  {
    id: 'prometheus',
    name: 'Prometheus',
    category: 'Monitoring',
    impliedDeviceCategory: 'server',
    cpes: [/^prometheus:prometheus$/],
    services: [{ pattern: /\bprometheus\b/i, confidence: 'high' }],
    probes: [
      { title: /\bprometheus\s+time\s+series\b|^prometheus$/i, label: 'HTTP title Prometheus' },
      { locationHeader: /\/graph\b/i, label: 'HTTP redirect /graph' },
    ],
  },
  {
    id: 'cockpit',
    name: 'Cockpit',
    category: 'Linux Admin',
    impliedDeviceCategory: 'server',
    cpes: [/^redhat:cockpit$/],
    services: [{ pattern: /\bcockpit\b/i, confidence: 'high' }],
    probes: [
      { title: /\bcockpit\b/i, label: 'HTTP title Cockpit' },
      { locationHeader: /\/cockpit\//i, label: 'HTTP redirect /cockpit/' },
    ],
  },
  {
    id: 'webmin',
    name: 'Webmin',
    category: 'Linux Admin',
    impliedDeviceCategory: 'server',
    cpes: [/^webmin:webmin$/],
    services: [{ pattern: /\b(?:webmin|miniserv)\b/i, confidence: 'high' }],
    probes: [
      { serverHeader: /\bminiserv\b/i, label: 'HTTP Server MiniServ' },
      { title: /\blogin\s+to\s+webmin\b|\bwebmin\b/i, label: 'HTTP title Webmin' },
    ],
    singlePorts: [{ port: 10000, protocol: 'tcp' }],
  },
  {
    id: 'qbittorrent',
    name: 'qBittorrent Web UI',
    category: 'Downloads',
    impliedDeviceCategory: 'server',
    cpes: [/^qbittorrent:qbittorrent$/],
    services: [{ pattern: /\bqbittorrent\b/i, confidence: 'high' }],
    probes: [{ title: /\bqbittorrent\b/i, label: 'HTTP title qBittorrent Web UI' }],
  },
  {
    id: 'minio-console',
    name: 'MinIO Console',
    category: 'Object Storage',
    impliedDeviceCategory: 'storage_nas',
    cpes: [/^minio:(?:minio|console)$/],
    services: [{ pattern: /\bminio\b/i, confidence: 'high' }],
    probes: [
      { title: /\bminio\s+console\b|\bminio\b/i, label: 'HTTP title MinIO Console' },
      { serverHeader: /\bminio\b/i, label: 'HTTP Server MinIO' },
    ],
    singlePorts: [{ port: 9001, protocol: 'tcp' }],
  },
  {
    id: 'sonarr',
    name: 'Sonarr',
    category: 'Media Mgmt',
    impliedDeviceCategory: 'server',
    cpes: [/^sonarr:sonarr$/],
    services: [{ pattern: /\bsonarr\b/i, confidence: 'high' }],
    probes: [{ title: /\bsonarr\b/i, label: 'HTTP title Sonarr' }],
    singlePorts: [{ port: 8989, protocol: 'tcp' }],
  },
  {
    id: 'radarr',
    name: 'Radarr',
    category: 'Media Mgmt',
    impliedDeviceCategory: 'server',
    cpes: [/^radarr:radarr$/],
    services: [{ pattern: /\bradarr\b/i, confidence: 'high' }],
    probes: [{ title: /\bradarr\b/i, label: 'HTTP title Radarr' }],
    singlePorts: [{ port: 7878, protocol: 'tcp' }],
  },
  {
    id: 'immich',
    name: 'Immich',
    category: 'Photo Backup',
    impliedDeviceCategory: 'server',
    cpes: [/^immich:immich$/],
    services: [{ pattern: /\bimmich\b/i, confidence: 'high' }],
    probes: [{ title: /\bimmich\b/i, label: 'HTTP title Immich' }],
    singlePorts: [{ port: 2283, protocol: 'tcp' }],
  },
  {
    id: 'cups',
    name: 'CUPS',
    category: 'Printing',
    impliedDeviceCategory: 'printer',
    cpes: [/^(?:apple|openprinting):cups$/],
    services: [{ pattern: /\bcups\b/i, confidence: 'high' }],
    probes: [
      { title: /\bcups\b/i, label: 'HTTP title CUPS' },
      { serverHeader: /\bcups\b/i, label: 'HTTP Server CUPS' },
    ],
    singlePorts: [{ port: 631, protocol: 'tcp' }],
  },
  {
    id: 'mosquitto-mqtt',
    name: 'Mosquitto / MQTT',
    category: 'Smart Home / Messaging',
    impliedDeviceCategory: 'iot',
    cpes: [/^eclipse:mosquitto$/],
    services: [{ pattern: /\bmosquitto\b|\bmqtt\b/i, confidence: 'medium' }],
    singlePorts: [
      { port: 1883, protocol: 'tcp' },
      { port: 8883, protocol: 'tcp' },
    ],
  },
  {
    id: 'syncthing',
    name: 'Syncthing',
    category: 'File Sync',
    impliedDeviceCategory: 'server',
    cpes: [/^syncthing:syncthing$/],
    services: [{ pattern: /\bsyncthing\b/i, confidence: 'high' }],
    probes: [{ title: /\bsyncthing\b/i, label: 'HTTP title Syncthing' }],
    singlePorts: [{ port: 8384, protocol: 'tcp' }],
  },
  {
    id: 'uptime-kuma',
    name: 'Uptime Kuma',
    category: 'Monitoring',
    impliedDeviceCategory: 'server',
    cpes: [/^uptime_kuma:uptime_kuma$/],
    services: [{ pattern: /\buptime\s*kuma\b/i, confidence: 'high' }],
    probes: [{ title: /\buptime\s*kuma\b/i, label: 'HTTP title Uptime Kuma' }],
    singlePorts: [{ port: 3001, protocol: 'tcp' }],
  },
  {
    id: 'ollama',
    name: 'Ollama',
    category: 'AI / Inference',
    impliedDeviceCategory: 'server',
    cpes: [/^ollama:ollama$/],
    services: [{ pattern: /\bollama\b/i, confidence: 'high' }],
    probes: [{ title: /\bollama\b/i, label: 'HTTP title Ollama' }],
    singlePorts: [{ port: 11434, protocol: 'tcp' }],
  },
  {
    id: 'google-cast',
    name: 'Google Cast',
    category: 'Media',
    impliedDeviceCategory: 'tv_media',
    discovery: [
      { mdnsService: /^_googlecast\._tcp/i, confidence: 'high', label: 'mDNS _googlecast._tcp' },
    ],
    portCombos: [
      {
        ports: [{ port: 8008, protocol: 'tcp' }, { port: 8009, protocol: 'tcp' }],
        primaryPort: 8008,
        primaryProtocol: 'tcp',
        confidence: 'medium',
        label: 'Port combo 8008+8009 (Google Cast)',
      },
    ],
  },
];

function extractCpeVendorProductKey(cpe: string): string | null {
  const lower = cpe.trim().toLowerCase();
  let rest: string | null = null;
  if (lower.startsWith('cpe:/a:') || lower.startsWith('cpe:/o:')) {
    rest = lower.slice(7);
  } else if (lower.startsWith('cpe:2.3:a:') || lower.startsWith('cpe:2.3:o:')) {
    rest = lower.slice(10);
  }
  if (!rest) return null;
  // Ignore generic linux_kernel CPEs
  if (rest.startsWith('linux:linux_kernel')) return null;
  const parts = rest.split(':');
  if (parts.length < 2) return null;
  return `${parts[0]}:${parts[1]}`;
}

function matchProbe(matcher: ProbeMatcher, probe: AppProbeInfo): string | null {
  if (matcher.kind && probe.kind !== matcher.kind) return null;
  if (matcher.title && (!probe.title || !matcher.title.test(probe.title))) return null;
  if (matcher.serverHeader && (!probe.serverHeader || !matcher.serverHeader.test(probe.serverHeader))) return null;
  if (matcher.poweredBy && (!probe.poweredBy || !matcher.poweredBy.test(probe.poweredBy))) return null;
  if (matcher.authRealm && (!probe.authRealm || !matcher.authRealm.test(probe.authRealm))) return null;
  if (matcher.locationHeader && (!probe.locationHeader || !matcher.locationHeader.test(probe.locationHeader))) return null;
  if (
    matcher.cookieName &&
    (!probe.cookieNames || !probe.cookieNames.some((c) => matcher.cookieName!.test(c)))
  ) {
    return null;
  }
  if (matcher.tlsCn && (!probe.tlsCn || !matcher.tlsCn.test(probe.tlsCn))) return null;
  if (matcher.tlsOrg && (!probe.tlsOrg || !matcher.tlsOrg.test(probe.tlsOrg))) return null;
  if (matcher.tlsSan && (!probe.tlsSan || !probe.tlsSan.some((s) => matcher.tlsSan!.test(s)))) return null;
  if (matcher.tlsIssuer && (!probe.tlsIssuer || !matcher.tlsIssuer.test(probe.tlsIssuer))) return null;
  if (matcher.banner && (!probe.banner || !matcher.banner.test(probe.banner))) return null;
  if (
    matcher.faviconMmh3 &&
    (probe.faviconMmh3 === undefined || !matcher.faviconMmh3.includes(probe.faviconMmh3))
  ) {
    return null;
  }
  return `${matcher.label} (${probe.port}/${probe.protocol})`;
}

function matchDiscovery(
  matcher: DiscoveryMatcher,
  disc: NodeDiscoveryInfo,
): string | null {
  if (matcher.mdnsService) {
    const svc = disc.mdns?.services.find((s) => matcher.mdnsService!.test(s));
    if (svc) return matcher.label;
    return null;
  }
  if (matcher.mdnsText && disc.mdns) {
    const blob = [
      disc.mdns.friendlyName,
      disc.mdns.model,
      disc.mdns.manufacturer,
      disc.mdns.host,
    ]
      .filter(Boolean)
      .join(' ');
    if (blob && matcher.mdnsText.test(blob)) return matcher.label;
    return null;
  }
  if (matcher.ssdpText && disc.ssdp) {
    const blob = [
      disc.ssdp.server,
      disc.ssdp.friendlyName,
      disc.ssdp.modelName,
      disc.ssdp.manufacturer,
      disc.ssdp.deviceType,
    ]
      .filter(Boolean)
      .join(' ');
    if (blob && matcher.ssdpText.test(blob)) return matcher.label;
    return null;
  }
  if (matcher.onvifText && disc.onvif) {
    const blob = [disc.onvif.hardware, disc.onvif.name].filter(Boolean).join(' ');
    if (blob && matcher.onvifText.test(blob)) return matcher.label;
    return null;
  }
  return null;
}

function normalizePortProtocol(proto: PortInfo['protocol']): 'tcp' | 'udp' | undefined {
  if (proto === 'tcp' || proto === 'udp') return proto;
  return undefined;
}

/**
 * Pure, deterministic application identifier for a TopologyNode.
 * Evaluates signals from strongest to weakest, deduplicates by app id,
 * keeps highest confidence, merges evidence, and sorts by confidence desc then name.
 */
export function identifyApplications(node: TopologyNode): DetectedApplication[] {
  if (node.isOrigin || node.roles.silentHop) {
    return [];
  }

  const openPorts = node.ports.filter(
    (p) => p.state === 'open' || p.state === 'open|filtered',
  );
  const openPortByKey = new Map<string, PortInfo>();
  const openPortNumbers = new Set<number>();
  for (const p of openPorts) {
    openPortByKey.set(`${p.protocol}:${p.portId}`, p);
    openPortNumbers.add(p.portId);
  }

  const detected = new Map<string, DetectedApplication>();

  const record = (
    sig: ApplicationSignature,
    confidence: ApplicationConfidence,
    source: ApplicationSource,
    evidence: string,
    opts?: { port?: number; protocol?: 'tcp' | 'udp'; version?: string },
  ) => {
    const port = opts?.port;
    const protocol = opts?.protocol;
    let version = opts?.version;
    if (!version && port !== undefined && protocol !== undefined) {
      const matchedPort = openPortByKey.get(`${protocol}:${port}`);
      if (matchedPort?.version) version = matchedPort.version;
    }

    const existing = detected.get(sig.id);
    if (!existing) {
      detected.set(sig.id, {
        id: sig.id,
        name: sig.name,
        category: sig.category,
        confidence,
        ...(port !== undefined ? { port } : {}),
        ...(protocol !== undefined ? { protocol } : {}),
        ...(version ? { version } : {}),
        evidence: [evidence],
        ...(sig.impliedDeviceCategory
          ? { impliedDeviceCategory: sig.impliedDeviceCategory }
          : {}),
        source,
      });
      return;
    }

    if (!existing.evidence.includes(evidence)) {
      existing.evidence.push(evidence);
    }

    const isStrictlyBetter =
      CONFIDENCE_RANK[confidence] > CONFIDENCE_RANK[existing.confidence] ||
      (CONFIDENCE_RANK[confidence] === CONFIDENCE_RANK[existing.confidence] &&
        SOURCE_RANK[source] > SOURCE_RANK[existing.source]);

    if (isStrictlyBetter) {
      existing.confidence = confidence;
      existing.source = source;
      if (port !== undefined) existing.port = port;
      if (protocol !== undefined) existing.protocol = protocol;
      if (version) existing.version = version;
    } else {
      if (existing.port === undefined && port !== undefined) existing.port = port;
      if (existing.protocol === undefined && protocol !== undefined) existing.protocol = protocol;
      if (!existing.version && version) existing.version = version;
    }
  };

  // 1. Verified HTTP / TLS / SSH / RTSP probe clues -> high (source: 'probe')
  const probes = node.discovery?.probes ?? [];
  for (const probe of probes) {
    for (const sig of APPLICATION_SIGNATURES) {
      if (!sig.probes) continue;
      for (const matcher of sig.probes) {
        const hit = matchProbe(matcher, probe);
        if (hit) {
          record(sig, 'high', 'probe', hit, {
            port: probe.port,
            protocol: probe.protocol,
          });
        }
      }
    }
  }

  // 2. Tier 1 discovery clues (mDNS / SSDP / ONVIF) -> high or medium (source: 'discovery')
  const disc = node.discovery;
  if (disc) {
    for (const sig of APPLICATION_SIGNATURES) {
      if (!sig.discovery) continue;
      for (const matcher of sig.discovery) {
        const hit = matchDiscovery(matcher, disc);
        if (hit) {
          record(sig, matcher.confidence, 'discovery', hit);
        }
      }
    }
  }

  // 3. Structured CPEs (port.cpes and os.cpes matching cpe:/a:* or vendor cpe:/o:*) -> high (source: 'cpe')
  const cpeEntries: Array<{ cpe: string; port?: PortInfo }> = [];
  for (const port of openPorts) {
    for (const cpe of port.cpes ?? []) {
      cpeEntries.push({ cpe, port });
    }
  }
  for (const cpe of node.os?.cpes ?? []) {
    cpeEntries.push({ cpe });
  }
  for (const entry of cpeEntries) {
    const vpKey = extractCpeVendorProductKey(entry.cpe);
    if (!vpKey) continue;
    for (const sig of APPLICATION_SIGNATURES) {
      if (!sig.cpes) continue;
      if (sig.cpes.some((re) => re.test(vpKey))) {
        const proto = entry.port ? normalizePortProtocol(entry.port.protocol) : undefined;
        record(sig, 'high', 'cpe', `CPE ${entry.cpe}`, {
          port: entry.port?.portId,
          protocol: proto,
          version: entry.port?.version ?? undefined,
        });
      }
    }
  }

  // 4. Nmap -sV product / extrainfo regex rules -> high or medium (source: 'service')
  for (const port of openPorts) {
    const textBlob = [port.product, port.extrainfo].filter(Boolean).join(' ');
    if (!textBlob) continue;
    const proto = normalizePortProtocol(port.protocol);
    for (const sig of APPLICATION_SIGNATURES) {
      if (!sig.services) continue;
      for (const matcher of sig.services) {
        if (matcher.pattern.test(textBlob)) {
          const evLabel = matcher.label ?? (port.product || textBlob.slice(0, 40));
          record(
            sig,
            matcher.confidence,
            'service',
            `Service banner "${evLabel}" (${port.portId}/${port.protocol})`,
            {
              port: port.portId,
              protocol: proto,
              version: port.version ?? undefined,
            },
          );
          break;
        }
      }
    }
  }

  // 5. Port co-occurrence combo rules (source: 'port-combo')
  for (const sig of APPLICATION_SIGNATURES) {
    if (!sig.portCombos) continue;
    for (const combo of sig.portCombos) {
      const allPresent = combo.ports.every((req) =>
        req.protocol
          ? openPortByKey.has(`${req.protocol}:${req.port}`)
          : openPortNumbers.has(req.port),
      );
      if (allPresent) {
        record(sig, combo.confidence, 'port-combo', combo.label, {
          port: combo.primaryPort,
          protocol: combo.primaryProtocol,
        });
      }
    }
  }

  // 6. High-signal single-port fallback (capped at 'low', source: 'port')
  for (const sig of APPLICATION_SIGNATURES) {
    if (!sig.singlePorts) continue;
    for (const sp of sig.singlePorts) {
      if (GENERIC_PORTS.has(sp.port)) continue;
      const portInfo = openPortByKey.get(`${sp.protocol}:${sp.port}`);
      if (!portInfo) continue;
      const label = sp.label
        ? `Port ${sp.port}/${sp.protocol} (${sp.label})`
        : `Port ${sp.port}/${sp.protocol}`;
      record(sig, 'low', 'port', label, {
        port: sp.port,
        protocol: sp.protocol,
        version: portInfo.version ?? undefined,
      });
    }
  }

  return [...detected.values()].sort((a, b) => {
    const rankDiff = CONFIDENCE_RANK[b.confidence] - CONFIDENCE_RANK[a.confidence];
    if (rankDiff !== 0) return rankDiff;
    return a.name.localeCompare(b.name);
  });
}
