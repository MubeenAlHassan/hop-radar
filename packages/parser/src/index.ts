export { DEFAULT_MAX_INPUT_BYTES } from './types.js';
export type {
  AddressFamily,
  ApplicationConfidence,
  ApplicationSource,
  AppProbeInfo,
  ClassificationConfidence,
  DetectedApplication,
  DetectedFormat,
  DeviceCategory,
  DeviceClassification,
  DhcpDiscoveryInfo,
  ExtraPortsSummary,
  HopCountSource,
  HopEdge,
  HopEdgeKind,
  HostnameEntry,
  HostStatus,
  InputFormat,
  MdnsDiscoveryInfo,
  NbnsDiscoveryInfo,
  NodeDiscoveryInfo,
  OnvifDiscoveryInfo,
  OsInfo,
  OsMatch,
  ParseError,
  ParseErrorCode,
  ParseScanOptions,
  ParseScanResult,
  ParseWarning,
  ParseWarningCode,
  PortInfo,
  RttDetails,
  RttSource,
  Scan,
  ScanMetadata,
  ScanSummary,
  SsdpDiscoveryInfo,
  TopologyNode,
  TraceHop,
  TraceRecord,
} from './types.js';

export { canonicalizeIp, matchesCidr, parseCidr } from './cidr.js';
export type { CidrParseResult, ParsedCidr } from './cidr.js';

export { classifyNode, DEVICE_CATEGORIES, isLocallyAdministeredMac } from './classifyNode.js';

export {
  classifyIpZone,
  classifyNodeZone,
  computeNodeHopDeltas,
  computeTraceHopDeltas,
} from './networkZone.js';
export type {
  IpZone,
  NetworkZone,
  NetworkZoneInfo,
  NodeHopDeltaSummary,
  TraceHopWithDelta,
} from './networkZone.js';

export { identifyApplications } from './identifyApplications.js';

export {
  mergeDhcpLeasesIntoScan,
  mergeDiscoveryInfo,
  mergeDiscoveryIntoScan,
  parseDhcpLeases,
  parseSsdpDeviceXml,
  parseWsDiscoveryProbeMatch,
} from './discovery.js';
export type { DhcpLeaseFormat, ParsedDhcpLeasesResult } from './discovery.js';

export { parseScan } from './parseScan.js';
