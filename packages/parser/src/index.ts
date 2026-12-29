export { DEFAULT_MAX_INPUT_BYTES } from './types.js';
export type {
  AddressFamily,
  DetectedFormat,
  ExtraPortsSummary,
  HopCountSource,
  HopEdge,
  HopEdgeKind,
  HostnameEntry,
  HostStatus,
  InputFormat,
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
  TopologyNode,
  TraceHop,
  TraceRecord,
} from './types.js';

export { canonicalizeIp, matchesCidr, parseCidr } from './cidr.js';
export type { CidrParseResult, ParsedCidr } from './cidr.js';

export { parseScan } from './parseScan.js';
