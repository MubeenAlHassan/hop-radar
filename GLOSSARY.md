# HopRadar

A local network topology visualizer that runs Nmap scans (or parses saved Nmap outputs) and plots relative device distance by **Hop Count** and **Round-Trip Time (RTT)**.

## Language

### Topology & Nodes

**Scan**:
A single Nmap network discovery dataset loaded into the workspace from live execution, uploaded XML, pasted output, or built-in sample data. Only one **Scan** is active at a time.
_Avoid_: Session, report, capture

**Origin**:
The scanner host at the center of the topology from which probes and traceroutes originate.
_Avoid_: Scanner node, center, source

**Target Host**:
A composable node role for a device explicitly reported as a host by Nmap in a **Scan**, carrying a reachability status (`up`, `down`, `unknown`, or `skipped`) and optionally ports, MAC address, vendor, OS details, and latency. A single node may carry both **Target Host** and **Transit Router** roles.
_Avoid_: Endpoint, machine, target (when unqualified)

**Transit Router**:
A composable node role for an intermediate router IP address observed along one or more traceroute paths in a **Scan**, deduplicated by canonicalized IPv4 or IPv6 address (RFC 5952 lowercase address, zone ID preserved verbatim). When also reported as a **Target Host**, both roles share a single node.
_Avoid_: Intermediate node, gateway (unless specifically the local hop-1 gateway)

**Silent Hop**:
A per-branch placeholder (keyed by trace/target and hop index) representing an unresponsive TTL gap between **Origin** and the last observed responsive hop in a traceroute path. **Silent Hops** are never merged across branches, never fabricated past the last responsive hop, and omitted entirely when a trace has zero responsive hops.
_Avoid_: Unknown router, dropped node, ghost hop

**Hop Edge**:
A directed connection between two topology nodes, deduplicated by source and target across a **Scan**, carrying the traversing **Target Host** paths, observed trace protocols/ports, hop latency observations, its edge kind (`trace`, `gap`, `inferred`, or `loop`), and whether any trace traversed it as an intra-trace routing loop.
_Avoid_: Link, arrow, connection (when referring to the graph edge)

### Distance Metrics

**Hop Count**:
The network-hop distance of a node from the **Origin**, resolved in order from localhost (`0`), traceroute hop index (only when a **Target Host**'s own IP appears in its trace; minimum observed TTL for a shared **Transit Router**), Nmap's distance estimate, Layer-2 MAC presence (`1`), or unknown, with its provenance preserved.
_Avoid_: Depth, TTL (when referring to the node's distance rather than a probe packet header)

**Round-Trip Time (RTT)**:
The canonical latency metric, always normalized to milliseconds alongside its source. For a merged **Target Host** and **Transit Router**, precedence is host-probe latency, then the target's own final traceroute hop latency, then the median transit hop latency (with all underlying observations preserved).
_Avoid_: Ping, delay
