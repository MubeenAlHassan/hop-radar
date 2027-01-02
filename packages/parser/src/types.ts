export type HostStatus = 'up' | 'down' | 'unknown' | 'skipped';
export type AddressFamily = 'ipv4' | 'ipv6';
export type HopCountSource =
  | 'origin'
  | 'localhost'
  | 'traceroute'
  | 'distance'
  | 'mac'
  | 'unknown';
export type RttSource = 'host-probe' | 'final-hop' | 'transit-median' | 'none';
export type HopEdgeKind = 'trace' | 'gap' | 'inferred' | 'loop';

export type InputFormat = 'auto' | 'xml' | 'text';
export type DetectedFormat = 'xml' | 'text';

export type ParseErrorCode =
  | 'EMPTY_INPUT'
  | 'INPUT_TOO_LARGE'
  | 'UNKNOWN_FORMAT'
  | 'UNSUPPORTED_FORMAT'
  | 'MALFORMED_XML'
  | 'DTD_FORBIDDEN'
  | 'FATAL_NMAP_ERROR';

export type ParseWarningCode =
  | 'EMPTY_SCAN'
  | 'TRUNCATED_XML'
  | 'UNRESOLVED_TRACE_REF'
  | 'DUPLICATE_TTL'
  | 'INTRA_TRACE_LOOP'
  | 'INVALID_RTT'
  | 'INVALID_IP'
  | 'SKIPPED_HOST_LINE'
  | 'NMAP_WARNING'
  | 'UNSUPPORTED_ELEMENT'
  | 'UNKNOWN_HOST_STATUS';

export interface ParseWarning {
  code: ParseWarningCode;
  message: string;
  hostIp?: string;
  line?: number;
}

export interface ParseError {
  code: ParseErrorCode;
  message: string;
}

export interface ParseScanOptions {
  format?: InputFormat;
  maxInputBytes?: number;
}

export interface HostnameEntry {
  name: string;
  type: 'user' | 'PTR' | 'unknown';
}

export interface PortInfo {
  protocol: 'tcp' | 'udp' | 'sctp' | 'ip';
  portId: number;
  state: string;
  reason: string;
  service: string | null;
  product: string | null;
  version: string | null;
  extrainfo: string | null;
  tunnel: 'ssl' | null;
  deviceType?: string | null;
  osType?: string | null;
  cpes?: string[];
}

export interface ExtraPortsSummary {
  state: string;
  count: number;
  reason: string | null;
  proto: string | null;
}

export interface OsMatch {
  name: string;
  accuracy: number;
  vendor: string | null;
  family: string | null;
  type: string | null;
  osgen: string | null;
  cpes: string[];
}

export interface OsInfo {
  matches: OsMatch[];
  deviceTypes: string[];
  cpes: string[];
  uptimeSeconds: number | null;
  uptimeLastBoot: string | null;
  fingerprint: string | null;
}

export interface RttDetails {
  probeMs: number | null;
  probeVarMs: number | null;
  timeoutMs: number | null;
  finalHopMs: number | null;
  transitMinMs: number | null;
  transitMedianMs: number | null;
  transitMaxMs: number | null;
  transitSamplesMs: number[];
}

export interface MdnsDiscoveryInfo {
  host?: string;
  model?: string;
  manufacturer?: string;
  friendlyName?: string;
  services: string[];
  hapCategory?: number;
  matterVendorId?: string;
  matterProductId?: string;
}

export interface SsdpDiscoveryInfo {
  server?: string;
  deviceType?: string;
  manufacturer?: string;
  modelName?: string;
  modelNumber?: string;
  friendlyName?: string;
  presentationUrl?: string;
}

export interface OnvifDiscoveryInfo {
  types: string[];
  hardware?: string;
  name?: string;
  isWsdPrinter?: boolean;
}

export interface NbnsDiscoveryInfo {
  name?: string;
  workgroup?: string;
  roles: string[];
}

export interface DhcpDiscoveryInfo {
  hostname?: string;
  mac?: string;
  vendorClass?: string;
}

export interface AppProbeInfo {
  port: number;
  protocol: 'tcp';
  kind: 'http' | 'tls' | 'ssh' | 'rtsp';
  statusCode?: number;
  title?: string;
  serverHeader?: string;
  poweredBy?: string;
  authRealm?: string;
  locationHeader?: string;
  cookieNames?: string[];
  faviconMmh3?: number;
  tlsCn?: string;
  tlsOrg?: string;
  tlsSan?: string[];
  tlsIssuer?: string;
  banner?: string;
}

export interface NodeDiscoveryInfo {
  mdns?: MdnsDiscoveryInfo;
  ssdp?: SsdpDiscoveryInfo;
  onvif?: OnvifDiscoveryInfo;
  nbns?: NbnsDiscoveryInfo;
  dhcp?: DhcpDiscoveryInfo;
  probes?: AppProbeInfo[];
}

export interface TopologyNode {
  id: string;
  isOrigin: boolean;
  roles: {
    targetHost: boolean;
    transitRouter: boolean;
    silentHop: boolean;
  };
  silentForTargetId: string | null;
  ip: string | null;
  addressFamily: AddressFamily | null;
  displayLabel: string;
  hostnames: HostnameEntry[];
  status: HostStatus | null;
  statusReason: string | null;
  statusReasonTtl: number | null;
  timedOut: boolean;
  mac: { address: string; vendor: string | null } | null;
  hopCount: number | null;
  hopCountSource: HopCountSource;
  observedTtls: number[];
  rttMs: number | null;
  rttSource: RttSource;
  rttDetails: RttDetails;
  ports: PortInfo[];
  extraPorts: ExtraPortsSummary[];
  os: OsInfo | null;
  anomalies: {
    hasIntraTraceLoop: boolean;
    hasDuplicateTtl: boolean;
    hasIncompleteTrace: boolean;
  };
  discovery?: NodeDiscoveryInfo;
}

export interface HopEdge {
  id: string;
  sourceId: string;
  targetId: string;
  kind: HopEdgeKind;
  hasLoop: boolean;
  targetHostIds: string[];
  protocols: Array<{ proto: string; port: number | null }>;
  rttSamplesMs: number[];
  medianRttMs: number | null;
}

export interface TraceHop {
  ttl: number;
  nodeId: string;
  ip: string | null;
  hostname: string | null;
  rttMs: number | null;
  isSilent: boolean;
  isLoop: boolean;
}

export interface TraceRecord {
  targetHostId: string;
  proto: string | null;
  port: number | null;
  hops: TraceHop[];
  hasIntraTraceLoop: boolean;
  hasDuplicateTtl: boolean;
  hasIncompleteTrace: boolean;
}

export interface ScanSummary {
  up: number;
  down: number;
  unknown: number;
  skipped: number;
  total: number;
  transitRouters: number;
  silentHops: number;
  edges: number;
}

export interface ScanMetadata {
  sourceFormat: DetectedFormat;
  scannerVersion: string | null;
  xmlOutputVersion: string | null;
  args: string | null;
  startedAt: number | null;
  finishedAt: number | null;
  elapsedSec: number | null;
  complete: boolean;
  exitStatus: 'success' | 'error' | 'unknown';
  errorMessage: string | null;
  summary: ScanSummary;
}

export interface Scan {
  schemaVersion: 1;
  metadata: ScanMetadata;
  originId: 'origin';
  nodes: Record<string, TopologyNode>;
  nodeOrder: string[];
  edges: Record<string, HopEdge>;
  edgeOrder: string[];
  traces: TraceRecord[];
}

export type ParseScanResult =
  | { ok: true; scan: Scan; warnings: ParseWarning[] }
  | { ok: false; error: ParseError; warnings: ParseWarning[] };

export type DeviceCategory =
  | 'origin'
  | 'silent_hop'
  | 'computer'
  | 'laptop'
  | 'phone'
  | 'server'
  | 'router_gateway'
  | 'switch_ap'
  | 'camera_nvr'
  | 'printer'
  | 'iot'
  | 'storage_nas'
  | 'tv_media'
  | 'unknown';

export type ClassificationConfidence = 'high' | 'medium' | 'low' | 'none';

export interface DeviceClassification {
  category: DeviceCategory;
  confidence: ClassificationConfidence;
  score: number;
  reasons: string[];
  isRandomizedMac: boolean;
}

export type ApplicationConfidence = 'high' | 'medium' | 'low';

export type ApplicationSource =
  | 'probe'
  | 'discovery'
  | 'cpe'
  | 'service'
  | 'port-combo'
  | 'port';

export interface DetectedApplication {
  id: string;
  name: string;
  category: string;
  confidence: ApplicationConfidence;
  port?: number;
  protocol?: 'tcp' | 'udp';
  version?: string;
  evidence: string[];
  impliedDeviceCategory?: DeviceCategory;
  source: ApplicationSource;
}

export const DEFAULT_MAX_INPUT_BYTES = 25 * 1024 * 1024;
