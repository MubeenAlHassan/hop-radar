# HopRadar

A local, single-user network topology visualizer that runs curated live Nmap scans (or parses uploaded XML, pasted terminal output, and built-in sample data) and plots relative device distance by **Hop count** and **Round-trip time (RTT)**.

> Only scan networks and hosts you own or have explicit written authorization to test.

![HopRadar latency radar with synchronized side rail and inspection drawer](docs/images/latency-inspector.png)

## Features

- **Dual radial distance modes** — switch smoothly between concentric **Hop count** rings and **Latency (RTT)** radar (toggleable **Log** / **Linear** scaling with optional p95 cap).
- **Rich topology inspection** — inspect host roles (origin, target host, transit router, merged, silent hop), network zone (`LAN`, `WAN`, `Double NAT`, `CGNAT`, `Loopback`), hop-by-hop Δ RTT, traceroute paths, open ports, OS fingerprints, and detected applications.
- **Device classification & overrides** — automatic icon/category classification with confidence indicators, detection signals, and persistent manual overrides.
- **Optional LAN enrichment** — user-initiated mDNS, SSDP/UPnP, ONVIF/WS-Discovery, NetBIOS, read-only app fingerprinting, and local DHCP lease import (`dnsmasq`, Kea CSV, ISC).
- **Dense-graph readability** — collapsible leaf **Clusters** (`/24 subnet`, `Zone`, `Device`), **Inline** or **Radial** label placement, **Icons** or **Dots** node styles, and a synchronized **Side rail** device list.
- **Filtering, search & export** — filter by RTT, hop count, IP/CIDR, host status, and silent hops (`Dim` or `Hide`); fast fuzzy search with `Dim`/`Reset` recovery; standalone dark/light **SVG** and **PNG 2×** export.
- **Accessible by default** — WCAG 2.1 AA+ dark-mode contrast, solid keyboard focus rings, keyboard focus tooltip parity, skip link, `tabular-nums` monospace identifiers (ligatures disabled), and `prefers-reduced-motion` support.

## Screenshots

### Empty state & scan launcher
Choose the built-in anonymized sample scan, upload saved Nmap XML, paste terminal output, or launch a curated live scan.

![HopRadar scan launcher](docs/images/launcher.png)

### Hop count mode
Concentric hop rings with role shapes, color-coded RTT tiers, solid/dashed edge styles (`Trace`, `Gap`, `Inferred`, `Loop`), and a crisp 3-zone top toolbar.

![HopRadar hop count topology](docs/images/hop-count.png)

### Display controls popover
Consolidated **Display** popover for **View** (`Icons`/`Dots`, `Log`/`Linear` RTT scaling), **Labels** (`Inline`/`Radial`), and **Clusters** (`Off`/`Auto`/`On`).

![HopRadar display popover](docs/images/display-popover.png)

### Latency radar, side rail & inspection drawer
Log-scaled RTT radar with ancestor path highlighting, synchronized filterable/sortable device rail, and detailed node inspection drawer.

![HopRadar latency radar with side rail and inspection drawer](docs/images/latency-inspector.png)

## Requirements

- **Node.js `>= 22`** and **pnpm** (`corepack enable` or standalone install)
- **Optional:** `nmap` (tested with Nmap `7.98`) for live scans. Offline XML upload, pasted output, and the built-in sample scan work with zero `nmap` installation.

## Workspace Layout

- `packages/parser` (`@hop-radar/parser`) — pure, browser-safe TypeScript Nmap XML/stdout parser, topology builder, device/zone/application classifiers, DHCP lease parser, shared `BigInt` IPv4/IPv6 CIDR matcher, and flagship anonymized sample XML.
- `apps/server` — loopback-only (`127.0.0.1`) Hono backend for curated live `nmap` scans, optional LAN discovery/app probes, SSE progress streaming, in-memory retention of the latest scan XML, and static serving of `apps/web/dist`.
- `apps/web` — React 19, Tailwind CSS v4, shadcn/Base UI primitives, and modular D3 (`d3-scale`, `d3-force`, `d3-zoom`, `d3-selection`) pure-vector `<svg>` canvas with dual distance modes, clustering, filtering, search, side rail, inspection drawer, and SVG/PNG export.

## Quick Start

```bash
pnpm install
pnpm dev
```

`pnpm dev` builds `@hop-radar/parser` and `apps/server`, starts the backend on `http://127.0.0.1:3001`, starts Vite on `http://127.0.0.1:5173` with unbuffered `/api` proxying, and sets `HOPRADAR_DEV_ORIGIN=http://127.0.0.1:5173`.

### Production Build & Run

```bash
pnpm build
pnpm start
```

Open `http://127.0.0.1:3001`. Both `/api/*` and the built frontend are served from the same loopback origin.

### Verification

```bash
pnpm typecheck
pnpm test
pnpm build
```

## Keyboard Shortcuts

| Key | Action |
| --- | --- |
| `/` or `Ctrl/Cmd + K` | Focus search bar |
| `M` | Toggle between Hop count and Latency modes |
| `+` / `=` | Zoom in |
| `-` | Zoom out |
| `0` | Reset zoom to 100% |
| `F` | Fit graph to viewport |
| `Arrow keys` | Pan canvas (`Shift` for larger steps) |
| `Esc` | Close active search dropdown, popover, modal, or drawer |

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3001` | Port for the `127.0.0.1` backend server |
| `WEB_PORT` | `5173` | Port for the `127.0.0.1` Vite dev server |
| `HOPRADAR_DEV_ORIGIN` | unset (set by `pnpm dev`) | Optional exact-match dev `Origin` allowed by CSRF middleware (no wildcards or substring matching) |

HopRadar binds strictly to `127.0.0.1` (never `0.0.0.0` by default) and enforces exact `Host`, `Origin`, `Sec-Fetch-Site`, and `X-HopRadar-Request: 1` guards on `/api/*`.

## Generating Compatible Nmap Files

XML (`-oX`) is strongly preferred over pasted terminal output because XML expands every host's full traceroute independently and avoids ambiguous whitespace.

```bash
# Host discovery + traceroute (recommended baseline)
sudo nmap -sn --traceroute -oX scan.xml 192.168.0.0/24 1.1.1.1 8.8.8.8

# Service/version detection + traceroute (add 1.1.1.1 8.8.8.8 to map upstream/ISP hops)
sudo nmap -sS -sV --top-ports 100 --traceroute -oX scan-services.xml 192.168.0.0/24 1.1.1.1 8.8.8.8

# OS detection + traceroute (add 1.1.1.1 8.8.8.8 to map upstream/ISP hops)
sudo nmap -sS -sV -O --top-ports 100 --traceroute -oX scan-os.xml 192.168.0.0/24 1.1.1.1 8.8.8.8

# IPv6 discovery + traceroute (add 2606:4700:4700::1111 2001:4860:4860::8888 for upstream hops)
sudo nmap -6 -sn --traceroute -oX scan-v6.xml 2001:db8::/120 2606:4700:4700::1111 2001:4860:4860::8888
```

> **Note:** NSE script output (from `-sC` or `-A`) and `<?xml-stylesheet?>` instructions are ignored by the parser. Grepable output (`-oG`) is rejected; use `-oX` XML or normal stdout (`-oN`).

## Offline Usage (No `nmap` Required)

You can use HopRadar completely offline without installing `nmap` or granting raw-socket privileges:
1. Click **Load sample scan** to explore the built-in anonymized LAN + WAN topology.
2. Upload any saved Nmap XML file (up to `25 MB`) via **Upload XML**.
3. Paste terminal output from `nmap -sn --traceroute` or `nmap -sV --traceroute` via **Paste output**.

## Linux Raw-Socket Privileges for Live Scans

Nmap `7.98` requires root (`geteuid() === 0`) or `--privileged` (placed before privileged flags) for `--traceroute`, `-sS`, `-O`, ICMP/ARP discovery, and MAC/vendor lookup. HopRadar never runs `sudo` automatically and never silently downgrades a traceroute profile.

When `rawPrivileged` is `false`, live scans are limited to unprivileged TCP connect profiles (`unpriv-discovery`, `unpriv-service`), or you can upload offline XML generated with `sudo nmap ... -oX scan.xml`.

### Preferred Least-Privilege Setup (`systemd` Ambient Capabilities)

Prefer granting `CAP_NET_RAW` via `systemd` rather than setting file capabilities on `/usr/bin/nmap`:

```ini
[Service]
User=hopradar
ExecStart=/usr/bin/node /path/to/hop-radar/apps/server/dist/index.js
AmbientCapabilities=CAP_NET_RAW
CapabilityBoundingSet=CAP_NET_RAW
NoNewPrivileges=yes
```

Ensure `/usr/bin/nmap` has **no** file capabilities (`getcap /usr/bin/nmap` empty) and is not `setuid` root — on Linux `execve(2)` clears ambient capabilities when executing privileged files. HopRadar detects this automatically and prepends `--privileged` for Nmap `7.98`.

### Caution About `setcap` on `/usr/bin/nmap`

Setting `setcap cap_net_raw+ep /usr/bin/nmap` carries two known trade-offs:
- Distro package upgrades of `nmap` wipe file capabilities.
- Nmap's NSE scripting engine is **unsandboxed** — leaving a capability-bearing `/usr/bin/nmap` world-executable exposes raw-socket access to all local users. Restrict execute permissions to a dedicated group if you choose `setcap`.

## Documentation

- Domain vocabulary: [GLOSSARY.md](GLOSSARY.md)
- Architecture Decision Records:
  - [ADR-0001: Topology node identity, composable roles, and distance rules](docs/adr/0001-topology-identity-and-distance-rules.md)
  - [ADR-0002: Modular D3.js with React-owned SVG for the dual-mode radar canvas](docs/adr/0002-modular-d3-react-svg-canvas.md)
  - [ADR-0003: Curated, loopback-only Nmap live execution without silent downgrade or `sudo`](docs/adr/0003-live-scan-privilege-and-security-boundary.md)
