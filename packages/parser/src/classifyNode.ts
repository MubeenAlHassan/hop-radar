import { identifyApplications } from './identifyApplications.js';
import type {
  ClassificationConfidence,
  DeviceCategory,
  DeviceClassification,
  TopologyNode,
} from './types.js';

export const DEVICE_CATEGORIES: readonly DeviceCategory[] = [
  'origin',
  'silent_hop',
  'computer',
  'laptop',
  'phone',
  'server',
  'router_gateway',
  'switch_ap',
  'camera_nvr',
  'printer',
  'iot',
  'storage_nas',
  'tv_media',
  'unknown',
] as const;

const MIN_CLASSIFY_THRESHOLD = 20;

// Deterministic priority order when two categories end up with the exact same score.
// router_gateway intentionally beats switch_ap per Nmap's wireless-router caveat.
const TIE_BREAK_PRIORITY: readonly DeviceCategory[] = [
  'router_gateway',
  'switch_ap',
  'printer',
  'camera_nvr',
  'storage_nas',
  'tv_media',
  'phone',
  'server',
  'iot',
  'laptop',
  'computer',
];

const NMAP_DEVICE_TYPE_MAP: Record<string, { category: DeviceCategory; weak?: boolean }> = {
  switch: { category: 'switch_ap' },
  wap: { category: 'switch_ap' },
  bridge: { category: 'switch_ap' },
  printer: { category: 'printer' },
  'print server': { category: 'printer' },
  specialized: { category: 'iot', weak: true },
  'storage-misc': { category: 'storage_nas' },
  phone: { category: 'phone' },
  'voip phone': { category: 'phone' },
  pda: { category: 'phone' },
  'media device': { category: 'tv_media' },
  'game console': { category: 'tv_media' },
  'broadband router': { category: 'router_gateway' },
  router: { category: 'router_gateway' },
  firewall: { category: 'router_gateway' },
  'telecom-misc': { category: 'router_gateway' },
  'remote management': { category: 'server' },
  'proxy server': { category: 'server' },
  'load balancer': { category: 'server' },
  pbx: { category: 'server' },
  'terminal server': { category: 'server' },
  webcam: { category: 'camera_nvr' },
  'security-misc': { category: 'camera_nvr', weak: true },
  'voip adapter': { category: 'iot' },
  'power-device': { category: 'iot' },
  terminal: { category: 'computer' },
  // 'general purpose' intentionally omitted — 43.9% of nmap-os-db
};

const HOSTNAME_RULES: ReadonlyArray<{ pattern: RegExp; category: DeviceCategory; label: string }> = [
  { pattern: /^_gateway$/i, category: 'router_gateway', label: '_gateway' },
  {
    pattern: /(^|[-_.])(router|gateway|gw|firewall|pfsense|opnsense|mikrotik|routeros|openwrt|fritzbox|edgerouter)([-_.\d]|$)/i,
    category: 'router_gateway',
    label: 'router/gateway hostname',
  },
  {
    pattern: /(^|[-_.])(ap|wap|unifi|switch|sw|catalyst|procurve|aruba|ruckus|omada)([-_.\d]|$)/i,
    category: 'switch_ap',
    label: 'switch/AP hostname',
  },
  {
    pattern: /(^|[-_.])(printer|laserjet|officejet|deskjet|cups|print)([-_.\d]|$)/i,
    category: 'printer',
    label: 'printer hostname',
  },
  {
    pattern: /(^|[-_.])(nvr|dvr|cam|camera|ipcam|ipc|dahua|hikvision|reolink|axis)([-_.\d]|$)/i,
    category: 'camera_nvr',
    label: 'camera/NVR hostname',
  },
  {
    pattern: /(^|[-_.])(nas|synology|diskstation|qnap|truenas|freenas|unraid|openmediavault|omv)([-_.\d]|$)/i,
    category: 'storage_nas',
    label: 'NAS/storage hostname',
  },
  {
    pattern: /(^|[-_.])(chromecast|appletv|apple-tv|roku|firetv|fire-tv|bravia|smarttv|tv|sonos|plex|kodi|shield|playstation|ps[45]|xbox|nintendo)([-_.\d]|$)/i,
    category: 'tv_media',
    label: 'media/TV hostname',
  },
  {
    pattern: /(^|[-_.])(iphone|ipad|android|pixel|galaxy|oneplus|xiaomi|redmi|voip|yealink|polycom)([-_.\d]|$)/i,
    category: 'phone',
    label: 'mobile/phone hostname',
  },
  {
    pattern: /(^|[-_.])(macbook|mbp|mba|laptop|notebook|thinkpad|xps|latitude|elitebook|surface|zenbook|chromebook)([-_.\d]|$)/i,
    category: 'laptop',
    label: 'laptop hostname',
  },
  {
    pattern: /(^|[-_.])(desktop|workstation|imac|mac-?mini|mac-?studio|pc)([-_.\d]|$)/i,
    category: 'computer',
    label: 'desktop hostname',
  },
  {
    pattern: /(^|[-_.])(srv|server|db|sql|redis|mongo|pg|postgres|mysql|ldap|k8s|kube|docker|proxmox|esxi|hyperv|ilo|idrac|ipmi)([-_.\d]|$)/i,
    category: 'server',
    label: 'server hostname',
  },
  {
    pattern: /(^|[-_.])(esp|esphome|tasmota|shelly|tuya|hue|homeassistant|hass|nest|ring|ecobee|aqara|mqtt|sonoff|iot|sensor|plug|bulb)([-_.\d]|$)/i,
    category: 'iot',
    label: 'IoT hostname',
  },
];

// Single-purpose vendors verified against Nmap 7.98 nmap-mac-prefixes.
// Multi-purpose vendors (Apple, Intel Corporate, Hewlett Packard, Hon Hai, Dell, Lenovo, Samsung)
// are intentionally excluded to avoid false positives.
const VENDOR_RULES: ReadonlyArray<{ pattern: RegExp; category: DeviceCategory }> = [
  { pattern: /\b(zhejiang dahua|dahua technology)\b/i, category: 'camera_nvr' },
  { pattern: /\b(hangzhou hikvision|hikvision)\b/i, category: 'camera_nvr' },
  { pattern: /\baxis communications\b/i, category: 'camera_nvr' },
  { pattern: /\b(reolink|amcrest|wyze|vivotek|hanwha techwin|uniview|lorex|foscam)\b/i, category: 'camera_nvr' },

  { pattern: /\b(synology|qnap systems|asustor|drobo|buffalo inc|terramaster)\b/i, category: 'storage_nas' },

  { pattern: /\b(brother industries|seiko epson|lexmark|kyocera|ricoh|xerox|zebra technologies|canon inc)\b/i, category: 'printer' },

  { pattern: /\b(routerboard\.com|mikrotik|fiberhome telecommunication|fortinet|juniper networks|sonicwall|palo alto networks|avm gmbh|tenda technology)\b/i, category: 'router_gateway' },

  { pattern: /\b(ubiquiti|aruba networks|ruckus wireless|cisco meraki|meraki|extreme networks)\b/i, category: 'switch_ap' },

  { pattern: /\b(sonos|roku|nintendo|sony interactive|lg display|tcl|vizio|hisense)\b/i, category: 'tv_media' },

  { pattern: /\b(espressif|tuya smart|shelly|allterco|signify|philips lighting|ring llc|ecobee|aqara|sonoff|itead|particle)\b/i, category: 'iot' },

  { pattern: /\b(yealink|polycom|grandstream|snom|mitel)\b/i, category: 'phone' },
];

const PRODUCT_CPE_RULES: ReadonlyArray<{ pattern: RegExp; category: DeviceCategory; label: string }> = [
  {
    pattern: /\b(routeros|mikrotik|openwrt|dd-?wrt|cisco ios|pfsense|opnsense|edgeos|unifi gateway|fortios|junos|fritz!box|vyos|pan-?os)\b/i,
    category: 'router_gateway',
    label: 'router software',
  },
  {
    pattern: /\b(unifi|ubiquiti|aruba|ruckus|catalyst|procurve|omada|meraki|airport|access point)\b/i,
    category: 'switch_ap',
    label: 'switch/AP software',
  },
  {
    pattern: /\b(laserjet|officejet|deskjet|brother|epson|kyocera|ricoh|xerox|zebra|cups|jetdirect|airprint|ipp)\b/i,
    category: 'printer',
    label: 'printer service',
  },
  {
    pattern: /\b(dahua|hikvision|onvif|axis|reolink|amcrest|ubiquiti protect|nvr|dvr|ipcam|webcam|rtsp)\b/i,
    category: 'camera_nvr',
    label: 'camera/NVR service',
  },
  {
    pattern: /\b(synology|qnap|truenas|freenas|openmediavault|unraid|drobo|my cloud|netatalk|iscsi|diskstation)\b/i,
    category: 'storage_nas',
    label: 'NAS/storage service',
  },
  {
    pattern: /\b(chromecast|google cast|apple tv|airplay|roku|sonos|fire tv|webos|tizen|bravia|nvidia shield|playstation|xbox|nintendo|plex|jellyfin|emby|kodi|dlna)\b/i,
    category: 'tv_media',
    label: 'media/TV service',
  },
  {
    pattern: /\b(espressif|esphome|tasmota|shelly|tuya|philips hue|sonoff|home assistant|nest|ring|ecobee|aqara|zigbee|matter|mqtt)\b/i,
    category: 'iot',
    label: 'IoT service',
  },
  {
    pattern: /\b(ilo|idrac|ipmi|proxmox|esxi|vmware|docker|kubernetes|postgresql|mysql|mariadb|redis|mongodb|microsoft sql|active directory|apache httpd|nginx|microsoft iis|squid)\b/i,
    category: 'server',
    label: 'server service',
  },
  {
    pattern: /\b(yealink|polycom|grandstream|cisco spa|iphone|ipad)\b/i,
    category: 'phone',
    label: 'phone/VoIP service',
  },
];

// High-specificity ports (+40). Generic ports (80, 443, 8080, 8443, 22, 23) intentionally excluded.
const HIGH_SPEC_PORT_MAP: Record<number, { category: DeviceCategory; label: string }> = {
  9100: { category: 'printer', label: 'jetdirect' },
  631: { category: 'printer', label: 'ipp' },
  515: { category: 'printer', label: 'lpd' },
  554: { category: 'camera_nvr', label: 'rtsp' },
  37777: { category: 'camera_nvr', label: 'dahua' },
  34567: { category: 'camera_nvr', label: 'dvr' },
  8899: { category: 'camera_nvr', label: 'onvif' },
  2049: { category: 'storage_nas', label: 'nfs' },
  548: { category: 'storage_nas', label: 'afp' },
  873: { category: 'storage_nas', label: 'rsync' },
  3260: { category: 'storage_nas', label: 'iscsi' },
  1883: { category: 'iot', label: 'mqtt' },
  8883: { category: 'iot', label: 'mqtts' },
  5683: { category: 'iot', label: 'coap' },
  6668: { category: 'iot', label: 'tuya' },
  8123: { category: 'iot', label: 'home-assistant' },
  8008: { category: 'tv_media', label: 'cast' },
  8009: { category: 'tv_media', label: 'cast' },
  7000: { category: 'tv_media', label: 'airplay' },
  8060: { category: 'tv_media', label: 'roku' },
  32400: { category: 'tv_media', label: 'plex' },
  8096: { category: 'tv_media', label: 'jellyfin' },
  1400: { category: 'tv_media', label: 'sonos' },
  8200: { category: 'tv_media', label: 'dlna' },
  179: { category: 'router_gateway', label: 'bgp' },
  646: { category: 'router_gateway', label: 'ldp' },
  8291: { category: 'router_gateway', label: 'winbox' },
  7547: { category: 'router_gateway', label: 'tr-069' },
  62078: { category: 'phone', label: 'iphone-lockdown' },
};

// Medium-specificity server ports (+25)
const SERVER_PORT_MAP: Record<number, string> = {
  3306: 'mysql',
  5432: 'postgresql',
  1433: 'mssql',
  25: 'smtp',
  465: 'smtps',
  587: 'submission',
  110: 'pop3',
  995: 'pop3s',
  143: 'imap',
  993: 'imaps',
  389: 'ldap',
  88: 'kerberos',
  3128: 'squid',
  6443: 'kubernetes',
  2375: 'docker',
  2376: 'docker-tls',
  623: 'ipmi',
};

// Medium-specificity workstation ports (+20)
const COMPUTER_PORT_MAP: Record<number, string> = {
  3389: 'rdp',
  5900: 'vnc',
  135: 'msrpc',
};

// Official Apple HomeKit Accessory Protocol (HAP) category identifiers (`ci=` TXT record)
// Source: Apple HomeKit Accessory Protocol Specification
const HAP_CATEGORY_MAP: Record<number, { category: DeviceCategory; label: string }> = {
  2: { category: 'iot', label: 'bridge' },
  3: { category: 'iot', label: 'fan' },
  4: { category: 'iot', label: 'garage door opener' },
  5: { category: 'iot', label: 'lightbulb' },
  6: { category: 'iot', label: 'door lock' },
  7: { category: 'iot', label: 'outlet' },
  8: { category: 'iot', label: 'switch' },
  9: { category: 'iot', label: 'thermostat' },
  10: { category: 'iot', label: 'sensor' },
  11: { category: 'iot', label: 'security system' },
  12: { category: 'iot', label: 'door' },
  13: { category: 'iot', label: 'window' },
  14: { category: 'iot', label: 'window covering' },
  15: { category: 'iot', label: 'programmable switch' },
  16: { category: 'iot', label: 'range extender' },
  17: { category: 'camera_nvr', label: 'IP camera' },
  18: { category: 'camera_nvr', label: 'video doorbell' },
  19: { category: 'iot', label: 'air purifier' },
  20: { category: 'iot', label: 'heater' },
  21: { category: 'iot', label: 'air conditioner' },
  22: { category: 'iot', label: 'humidifier' },
  23: { category: 'iot', label: 'dehumidifier' },
  26: { category: 'tv_media', label: 'speaker' },
  27: { category: 'tv_media', label: 'airport' },
  28: { category: 'iot', label: 'sprinkler' },
  29: { category: 'iot', label: 'faucet' },
  30: { category: 'iot', label: 'shower system' },
  31: { category: 'tv_media', label: 'television' },
  32: { category: 'iot', label: 'remote' },
  33: { category: 'router_gateway', label: 'router' },
};

// Generic ports that must not vote on their own
const GENERIC_PORTS = new Set([22, 23, 80, 443, 8080, 8443]);

interface Vote {
  category: DeviceCategory;
  weight: number;
  reason: string;
}

/**
 * Checks the IEEE 802 U/L (locally administered) bit (bit 1 of the first octet).
 * When true, the MAC address is randomized or locally administered and its OUI
 * must not be treated as a real hardware vendor.
 */
export function isLocallyAdministeredMac(address: string | null | undefined): boolean {
  if (!address) return false;
  const cleaned = address.trim().replace(/[:-]/g, '');
  if (cleaned.length < 2) return false;
  const firstOctet = Number.parseInt(cleaned.slice(0, 2), 16);
  if (!Number.isFinite(firstOctet)) return false;
  return (firstOctet & 0x02) !== 0;
}

function mapNmapDeviceType(raw: string): { category: DeviceCategory; weak?: boolean } | null {
  const key = raw.trim().toLowerCase();
  return NMAP_DEVICE_TYPE_MAP[key] ?? null;
}

function confidenceFromScore(score: number): ClassificationConfidence {
  if (score >= 70) return 'high';
  if (score >= 40) return 'medium';
  if (score >= MIN_CLASSIFY_THRESHOLD) return 'low';
  return 'none';
}

function downgradeConfidence(conf: ClassificationConfidence): ClassificationConfidence {
  if (conf === 'high') return 'medium';
  if (conf === 'medium') return 'low';
  return conf;
}

function extractCpeVendorProduct(cpe: string): string | null {
  const lower = cpe.trim().toLowerCase();
  // Ignore generic Linux kernel CPEs — they match routers, NAS, servers, cameras, IoT, and PCs
  if (lower.startsWith('cpe:/o:linux:linux_kernel') || lower.startsWith('cpe:2.3:o:linux:linux_kernel')) {
    return null;
  }
  if (lower.startsWith('cpe:/h:') || lower.startsWith('cpe:/o:') || lower.startsWith('cpe:/a:')) {
    return lower.slice(7).replaceAll(':', ' ').replaceAll('_', ' ');
  }
  if (lower.startsWith('cpe:2.3:h:') || lower.startsWith('cpe:2.3:o:') || lower.startsWith('cpe:2.3:a:')) {
    return lower.slice(10).replaceAll(':', ' ').replaceAll('_', ' ');
  }
  return null;
}

function priorityIndex(cat: DeviceCategory): number {
  const idx = TIE_BREAK_PRIORITY.indexOf(cat);
  return idx === -1 ? TIE_BREAK_PRIORITY.length : idx;
}

/**
 * Pure, deterministic weighted multi-signal classifier for a TopologyNode.
 */
export function classifyNode(node: TopologyNode): DeviceClassification {
  const isRandomizedMac = isLocallyAdministeredMac(node.mac?.address);

  // 1. Structural roles short-circuit immediately
  if (node.isOrigin) {
    return {
      category: 'origin',
      confidence: 'high',
      score: 100,
      reasons: ['Scan origin host'],
      isRandomizedMac,
    };
  }
  if (node.roles.silentHop) {
    return {
      category: 'silent_hop',
      confidence: 'high',
      score: 100,
      reasons: ['Unresponsive traceroute gap'],
      isRandomizedMac,
    };
  }

  const votes: Vote[] = [];
  const seenKeys = new Set<string>();
  const addVote = (key: string, category: DeviceCategory, weight: number, reason: string) => {
    if (weight <= 0 || seenKeys.has(key)) return;
    seenKeys.add(key);
    votes.push({ category, weight, reason });
  };

  // 2. OS detection device types (highest non-structural signal)
  let votedOsDeviceType = false;
  if (node.os) {
    const sortedMatches = [...node.os.matches].sort((a, b) => b.accuracy - a.accuracy);
    for (const match of sortedMatches) {
      if (!match.type) continue;
      const mapped = mapNmapDeviceType(match.type);
      if (!mapped) continue;
      const isStrong = match.accuracy >= 90 && !mapped.weak;
      const isUsable = match.accuracy >= 80 || mapped.weak;
      if (!isUsable) continue;
      addVote(
        `os-type:${mapped.category}`,
        mapped.category,
        isStrong ? 60 : 35,
        `OS type: ${match.type} (${match.accuracy}%)`,
      );
      votedOsDeviceType = true;
      break;
    }

    // Fallback to aggregate os.deviceTypes if matches didn't carry a usable type
    if (!votedOsDeviceType) {
      for (const dt of node.os.deviceTypes) {
        const mapped = mapNmapDeviceType(dt);
        if (!mapped) continue;
        addVote(
          `os-type:${mapped.category}`,
          mapped.category,
          mapped.weak ? 35 : 50,
          `OS type: ${dt}`,
        );
      }
    }
  }

  // 3. Open ports & -sV service metadata (works without root / -O!)
  const openPorts = node.ports.filter((p) => p.state === 'open' || p.state === 'open|filtered');
  let hasServerRolePort = false;
  const allCpes: string[] = [...(node.os?.cpes ?? [])];

  for (const port of openPorts) {
    // 3a. -sV <service devicetype="...">
    if (port.deviceType) {
      const mapped = mapNmapDeviceType(port.deviceType);
      if (mapped) {
        addVote(
          `svc-type:${mapped.category}`,
          mapped.category,
          mapped.weak ? 35 : 55,
          `Service device type: ${port.deviceType} (${port.portId}/${port.protocol})`,
        );
      }
    }

    // Collect service CPEs
    if (port.cpes) {
      for (const c of port.cpes) allCpes.push(c);
    }

    // 3b. High-specificity port votes (deduplicated per category so 8008+8009 don't double-inflate)
    if (!GENERIC_PORTS.has(port.portId)) {
      const high = HIGH_SPEC_PORT_MAP[port.portId];
      if (high) {
        addVote(
          `high-port:${high.category}`,
          high.category,
          40,
          `Port ${port.portId}/${port.protocol} (${port.service || high.label})`,
        );
      } else if (SERVER_PORT_MAP[port.portId]) {
        hasServerRolePort = true;
        addVote(
          'server-port',
          'server',
          25,
          `Port ${port.portId}/${port.protocol} (${port.service || SERVER_PORT_MAP[port.portId]})`,
        );
      } else if (COMPUTER_PORT_MAP[port.portId]) {
        addVote(
          'computer-port',
          'computer',
          20,
          `Port ${port.portId}/${port.protocol} (${port.service || COMPUTER_PORT_MAP[port.portId]})`,
        );
      } else if (port.portId === 5060) {
        // SIP can be a VoIP phone or IoT adapter
        addVote(
          'sip-port',
          'phone',
          20,
          `Port 5060/${port.protocol} (${port.service || 'sip'})`,
        );
      }
    }

    // 3c. -sV product / extrainfo device identity
    const textBlob = [port.product, port.extrainfo].filter(Boolean).join(' ');
    if (textBlob) {
      for (const rule of PRODUCT_CPE_RULES) {
        if (rule.pattern.test(textBlob)) {
          addVote(
            `product:${rule.category}`,
            rule.category,
            40,
            `Service product: ${port.product || textBlob.slice(0, 32)} (${port.portId}/${port.protocol})`,
          );
          break;
        }
      }
    }
  }

  // 3d. CPE identity (excluding generic linux_kernel)
  for (const cpe of allCpes) {
    const normalized = extractCpeVendorProduct(cpe);
    if (!normalized) continue;
    for (const rule of PRODUCT_CPE_RULES) {
      if (rule.pattern.test(normalized)) {
        addVote(`cpe:${rule.category}`, rule.category, 40, `CPE: ${cpe}`);
        break;
      }
    }
  }

  // 4. Traceroute transit router role & localhost (hop 0) loopback host
  if (node.roles.transitRouter) {
    addVote('role:transit', 'router_gateway', 50, 'Intermediate traceroute hop');
  }
  if (node.hopCountSource === 'localhost') {
    addVote('hop:localhost', 'computer', 20, 'Localhost / loopback host');
  }

  // 5. Hostname clues
  const hostCandidates = node.hostnames.map((h) => h.name);
  if (node.displayLabel && node.displayLabel !== node.ip && !hostCandidates.includes(node.displayLabel)) {
    hostCandidates.push(node.displayLabel);
  }
  for (const rawName of hostCandidates) {
    const hostLabel = rawName.split('.')[0] ?? rawName;
    for (const rule of HOSTNAME_RULES) {
      if (rule.pattern.test(hostLabel) || rule.pattern.test(rawName)) {
        addVote(
          `hostname:${rule.category}`,
          rule.category,
          45,
          `Hostname "${rawName}" (${rule.label})`,
        );
        break;
      }
    }
  }

  // 6. Single-purpose MAC OUI vendor (suppressed for randomized/LAA MACs)
  if (!isRandomizedMac && node.mac?.vendor) {
    for (const rule of VENDOR_RULES) {
      if (rule.pattern.test(node.mac.vendor)) {
        addVote(
          `vendor:${rule.category}`,
          rule.category,
          35,
          `MAC vendor: ${node.mac.vendor}`,
        );
        break;
      }
    }
  }

  // 7. OS family hint (from os.matches[].family or service.ostype)
  const osFamilyCandidates: string[] = [];
  if (node.os) {
    for (const m of node.os.matches) {
      if (m.family) osFamilyCandidates.push(m.family);
    }
  }
  for (const port of openPorts) {
    if (port.osType) osFamilyCandidates.push(port.osType);
  }

  const hasTvMediaVote = votes.some((v) => v.category === 'tv_media');
  for (const fam of osFamilyCandidates) {
    if (/\b(routeros|cisco ios|ios xe|ios xr|junos|fortios|pan-?os|edgeos|vyos)\b/i.test(fam)) {
      addVote('os-fam:router', 'router_gateway', 40, `OS family: ${fam}`);
    } else if (/\b(ios|iphone os|android)\b/i.test(fam) && !hasTvMediaVote) {
      addVote('os-fam:phone', 'phone', 25, `OS family: ${fam}`);
    } else if (/\bwindows\b/i.test(fam) && !hasServerRolePort) {
      addVote('os-fam:windows', 'computer', 15, `OS family: ${fam}`);
    }
  }

  // 8. Tier 1 LAN discovery signals (mDNS / SSDP / ONVIF / NBNS / DHCP)
  const disc = node.discovery;
  if (disc) {
    // 8a. mDNS / DNS-SD
    if (disc.mdns) {
      const { model, manufacturer, friendlyName, host, services, hapCategory } = disc.mdns;
      if (model) {
        if (/^MacBook(Pro|Air)?/i.test(model)) {
          addVote('mdns:mac-model', 'laptop', 70, `mDNS model: ${model}`);
        } else if (/^(iMac|Macmini|MacStudio|MacPro)/i.test(model)) {
          addVote('mdns:mac-model', 'computer', 70, `mDNS model: ${model}`);
        } else if (/^AppleTV/i.test(model)) {
          addVote('mdns:mac-model', 'tv_media', 70, `mDNS model: ${model}`);
        } else if (/^(iPhone|iPad|iPod)/i.test(model)) {
          addVote('mdns:mac-model', 'phone', 70, `mDNS model: ${model}`);
        }
      }

      if (hapCategory !== undefined) {
        const mapped = HAP_CATEGORY_MAP[hapCategory];
        if (mapped) {
          addVote(
            `mdns:hap:${mapped.category}`,
            mapped.category,
            60,
            `HomeKit category: ${mapped.label} (ci=${hapCategory})`,
          );
        }
      }

      for (const svc of services) {
        const lower = svc.toLowerCase();
        if (/^_(ipp|ipps|pdl-datastream|printer)\._tcp/.test(lower)) {
          addVote('mdns:svc:printer', 'printer', 55, `mDNS service: ${svc}`);
        } else if (/^_(googlecast|airplay|raop|sonos|spotify-connect|mediaremotetv)\._tcp/.test(lower)) {
          // Don't override MacBook/iMac AirPlay Receiver as tv_media when model is known
          const isMacReceiver = model && /^(MacBook|iMac|Macmini|MacStudio|MacPro)/i.test(model);
          if (!isMacReceiver) {
            addVote('mdns:svc:tv_media', 'tv_media', 45, `mDNS service: ${svc}`);
          }
        } else if (/^_axis-video\._tcp/.test(lower)) {
          addVote('mdns:svc:camera', 'camera_nvr', 60, `mDNS service: ${svc}`);
        } else if (/^_(matter|matterc|homekit|esphomelib|arduino)\._(tcp|udp)/.test(lower)) {
          addVote('mdns:svc:iot', 'iot', 50, `mDNS service: ${svc}`);
        } else if (/^_(smb|afpovertcp|nfs)\._tcp/.test(lower)) {
          const isMac = model && /^(MacBook|iMac|Macmini|MacStudio|MacPro)/i.test(model);
          if (!isMac) {
            addVote('mdns:svc:nas', 'storage_nas', 25, `mDNS service: ${svc}`);
          }
        } else if (/^_workstation\._tcp/.test(lower)) {
          addVote('mdns:svc:workstation', 'computer', 30, `mDNS service: ${svc}`);
        }
      }

      const mdnsText = [model, manufacturer, friendlyName, host].filter(Boolean).join(' ');
      if (mdnsText) {
        for (const rule of PRODUCT_CPE_RULES) {
          if (rule.pattern.test(mdnsText)) {
            addVote(`mdns:text:${rule.category}`, rule.category, 40, `mDNS info: ${friendlyName || model || manufacturer}`);
            break;
          }
        }
      }
      if (host) {
        const hostLabel = host.replace(/\.local\.?$/i, '').split('.')[0] ?? host;
        for (const rule of HOSTNAME_RULES) {
          if (rule.pattern.test(hostLabel) || rule.pattern.test(host)) {
            addVote(`mdns:host:${rule.category}`, rule.category, 45, `mDNS hostname "${host}" (${rule.label})`);
            break;
          }
        }
      }
    }

    // 8b. SSDP / UPnP device description
    if (disc.ssdp) {
      const { deviceType, manufacturer, modelName, friendlyName } = disc.ssdp;
      if (deviceType) {
        if (/InternetGatewayDevice|WANDevice|WANConnectionDevice/i.test(deviceType)) {
          addVote('ssdp:type:router', 'router_gateway', 65, `UPnP type: ${deviceType}`);
        } else if (/WLANAccessPointDevice|LANDevice/i.test(deviceType)) {
          addVote('ssdp:type:ap', 'switch_ap', 55, `UPnP type: ${deviceType}`);
        } else if (/DigitalSecurityCamera/i.test(deviceType)) {
          addVote('ssdp:type:cam', 'camera_nvr', 65, `UPnP type: ${deviceType}`);
        } else if (/Printer/i.test(deviceType)) {
          addVote('ssdp:type:printer', 'printer', 65, `UPnP type: ${deviceType}`);
        } else if (/MediaRenderer/i.test(deviceType)) {
          addVote('ssdp:type:media', 'tv_media', 60, `UPnP type: ${deviceType}`);
        } else if (/MediaServer/i.test(deviceType)) {
          const isNasVendor = /\b(synology|qnap|truenas|freenas|unraid|western digital|wd|asustor)\b/i.test(
            [manufacturer, modelName, friendlyName].filter(Boolean).join(' '),
          );
          addVote(
            `ssdp:type:${isNasVendor ? 'nas' : 'media'}`,
            isNasVendor ? 'storage_nas' : 'tv_media',
            isNasVendor ? 60 : 45,
            `UPnP type: ${deviceType}`,
          );
        }
      }

      const ssdpText = [manufacturer, modelName, friendlyName].filter(Boolean).join(' ');
      if (ssdpText) {
        for (const rule of PRODUCT_CPE_RULES) {
          if (rule.pattern.test(ssdpText)) {
            addVote(
              `ssdp:text:${rule.category}`,
              rule.category,
              45,
              `UPnP device: ${friendlyName || modelName || manufacturer}`,
            );
            break;
          }
        }
      }
    }

    // 8c. ONVIF / WS-Discovery
    if (disc.onvif) {
      const { types, hardware, name, isWsdPrinter } = disc.onvif;
      if (types.some((t) => /NetworkVideoStorage/i.test(t))) {
        addVote('onvif:nvr', 'camera_nvr', 75, `ONVIF NVR${hardware ? ` (${hardware})` : ''}`);
      } else if (types.some((t) => /NetworkVideoTransmitter|video_encoder|video_analytics/i.test(t))) {
        addVote('onvif:camera', 'camera_nvr', 75, `ONVIF Camera${hardware ? ` (${hardware})` : ''}`);
      }
      if (isWsdPrinter) {
        addVote('wsd:printer', 'printer', 65, 'WS-Discovery printer');
      }
      const onvifText = [hardware, name].filter(Boolean).join(' ');
      if (onvifText && !votes.some((v) => v.category === 'camera_nvr' && v.weight >= 70)) {
        for (const rule of PRODUCT_CPE_RULES) {
          if (rule.pattern.test(onvifText)) {
            addVote(`onvif:text:${rule.category}`, rule.category, 40, `ONVIF: ${onvifText}`);
            break;
          }
        }
      }
    }

    // 8d. NBNS (NetBIOS Node Status)
    if (disc.nbns?.name) {
      const nbName = disc.nbns.name;
      let matchedNbRule = false;
      for (const rule of HOSTNAME_RULES) {
        if (rule.pattern.test(nbName)) {
          addVote(`nbns:host:${rule.category}`, rule.category, 45, `NetBIOS name "${nbName}" (${rule.label})`);
          matchedNbRule = true;
          break;
        }
      }
      if (!matchedNbRule && disc.nbns.roles.includes('file-server')) {
        addVote('nbns:role:computer', 'computer', 20, `NetBIOS file server (${nbName})`);
      }
    }

    // 8e. DHCP lease Option 12 hostname
    if (disc.dhcp?.hostname) {
      const dhcpHost = disc.dhcp.hostname;
      const label = dhcpHost.split('.')[0] ?? dhcpHost;
      for (const rule of HOSTNAME_RULES) {
        if (rule.pattern.test(label) || rule.pattern.test(dhcpHost)) {
          addVote(
            `dhcp:host:${rule.category}`,
            rule.category,
            45,
            `DHCP hostname "${dhcpHost}" (${rule.label})`,
          );
          break;
        }
      }
    }
  }

  // 9. Detected application signals (deduplicated per category against product:/cpe: votes)
  const detectedApps = identifyApplications(node);
  for (const app of detectedApps) {
    const cat = app.impliedDeviceCategory;
    if (!cat || app.confidence === 'low') continue;
    if (seenKeys.has(`product:${cat}`) || seenKeys.has(`cpe:${cat}`)) continue;
    const weight = app.confidence === 'high' ? 50 : 35;
    addVote(
      `app:${cat}`,
      cat,
      weight,
      `App: ${app.name} (${app.confidence === 'high' ? 'verified' : 'likely'})`,
    );
  }

  // Aggregate scores per category
  const scores = new Map<DeviceCategory, number>();
  const reasonsByCat = new Map<DeviceCategory, string[]>();
  for (const v of votes) {
    scores.set(v.category, (scores.get(v.category) ?? 0) + v.weight);
    const list = reasonsByCat.get(v.category);
    if (list) list.push(v.reason);
    else reasonsByCat.set(v.category, [v.reason]);
  }

  if (scores.size === 0) {
    return {
      category: 'unknown',
      confidence: 'none',
      score: 0,
      reasons: [],
      isRandomizedMac,
    };
  }

  const ranked = [...scores.entries()].sort((a, b) => {
    if (b[1] !== a[1]) return b[1] - a[1];
    return priorityIndex(a[0]) - priorityIndex(b[0]);
  });

  const [topCategory, topScore] = ranked[0];
  const runnerUpScore = ranked[1]?.[1] ?? 0;

  if (topScore < MIN_CLASSIFY_THRESHOLD) {
    return {
      category: 'unknown',
      confidence: 'none',
      score: topScore,
      reasons: reasonsByCat.get(topCategory) ?? [],
      isRandomizedMac,
    };
  }

  let confidence = confidenceFromScore(topScore);
  if (runnerUpScore > 0 && topScore - runnerUpScore < 10) {
    confidence = downgradeConfidence(confidence);
  }

  return {
    category: topCategory,
    confidence,
    score: topScore,
    reasons: reasonsByCat.get(topCategory) ?? [],
    isRandomizedMac,
  };
}
