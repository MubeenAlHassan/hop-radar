# Topology node identity, composable roles, and distance rules

HopRadar deduplicates observed **Transit Routers** across a **Scan** by canonicalized IPv4/IPv6 address (RFC 5952 lowercase address, IPv6 zone ID preserved verbatim), keeps **Target Host** and **Transit Router** as composable roles on a single node rather than mutually exclusive types, and keeps **Silent Hops** strictly per-branch (one per missing TTL up to the last responsive hop; none if a trace has zero responsive hops). **Hop Count** uses an explicit fallback chain with provenance (`localhost` → `traceroute` only when a **Target Host**'s own IP appears in its trace → `distance` → `mac` → `unknown`), and **RTT** normalizes to nullable milliseconds with explicit provenance (`host-probe` → final hop → median transit hop).

## Considered Options

- **Per-target tree (no router deduplication):** Simpler layout and avoids cross-trace TTL conflicts, but hides shared network infrastructure (gateway/ISP hops) and multiplies nodes on multi-host scans.
- **Separate nodes for Target Host and Transit Router when IPs match:** Avoids role merging, but visually duplicates the same physical router and splits its edges from its ports/OS/MAC metadata.
- **Merged Silent Hops per hop depth:** Reduces placeholder count, but falsely implies unrelated timeouts on different network paths are the same router.
- **Cross-trace back-edge loop detection:** Flags edges where `target.hopCount <= source.hopCount` across different traces, but confuses normal asymmetric routing with true routing loops; we restrict `'loop'` / `hasLoop` strictly to intra-trace repeated IPs.

## Consequences

- Shared **Transit Routers** require deterministic node-level summaries (minimum observed TTL, standard median RTT with `min`, `max`, and full per-path observations retained on **Hop Edges** / traces) rather than last-write-wins.
- **Hop Edges** track `hasLoop` independently alongside primary `kind` precedence (`'trace'` > `'gap'` > `'inferred'`; `'loop'` only when all observations are intra-trace loop traversals) so normal hops are never masked by an anomalous trace.
- Layout engines must handle unlinked `hopCount: null` **Target Hosts**, loopback hosts co-located at ring `0` without a self-edge to **Origin**, and cross-trace edges whose target sits on an equal or inner ring.
