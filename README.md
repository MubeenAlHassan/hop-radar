# HopRadar

![Version](https://img.shields.io/badge/version-0.1.0-0ea5e9)
![Node](https://img.shields.io/badge/node-%3E%3D22-339933)
![pnpm](https://img.shields.io/badge/pnpm-workspace-f69220)
![TypeScript](https://img.shields.io/badge/TypeScript-5.9-3178c6)
![React](https://img.shields.io/badge/React-19-61dafb)

A local, single-user network topology visualizer that runs curated live Nmap scans—or parses uploaded XML, pasted terminal output, and built-in sample data—and plots relative device distance by **Hop count** and **Round-trip time (RTT)**.

> Only scan networks and hosts you own or have explicit written authorization to test.

![HopRadar latency radar with synchronized side rail and inspection drawer](./docs/images/latency-inspector.png)

## Why HopRadar

Understanding how hosts sit relative to your machine—which routers they traverse, where latency jumps, and where TTL gaps or routing loops appear—is tedious in raw Nmap output. HopRadar turns Nmap data into an interactive, exportable radial map that runs entirely on `127.0.0.1` with zero external telemetry.

### Key Features

- **Dual distance modes** — toggle smoothly between concentric **Hop count** rings and a **Latency (RTT)** radar with **Log** and **Linear** scales (plus optional p95 outer-ring cap).
- **Works offline with zero `nmap` setup** — explore the built-in anonymized sample scan, upload Nmap XML (`-oX`), or paste terminal output (`-oN`) without installing `nmap` or granting root privileges.
- **Rich topology inspection** — click any node or cluster to inspect roles (`Origin`, `Target host`, `Transit router`, `Merged`, `Silent hop`), network zones (`LAN`, `WAN`, `Double NAT`, `CGNAT`, `Loopback`), hop-by-hop Δ RTT, traceroute paths, open ports, OS fingerprints, and detected applications.
- **Device classification & overrides** — automatic icon/category classification with confidence badges, detection signals, and persistent manual overrides.
- **Optional LAN enrichment** — user-initiated mDNS, SSDP/UPnP, ONVIF/WS-Discovery, NetBIOS, read-only app fingerprinting, and local DHCP lease import (`dnsmasq`, Kea CSV, ISC).
- **Built for dense graphs** — collapsible leaf **Clusters** (`/24 subnet`, `Zone`, `Device`), **Inline** or **Radial** label modes, **Icons** or **Dots** node styles, and a synchronized filterable/sortable **Side rail**.
- **Filtering, search & vector export** — filter by RTT, hop count, IP/CIDR, host status, and silent hops (`Dim` or `Hide`); fuzzy search with `Dim`/`Reset` recovery; standalone dark/light **SVG** and **PNG 2×** export.
- **Local-first & accessible** — loopback-only server with strict CSRF/Host guards, zero disk persistence for live scans, WCAG 2.1 AA+ dark-mode contrast, solid keyboard focus rings, keyboard tooltip parity, `tabular-nums` monospace metrics, and `prefers-reduced-motion` support.

## Screenshots

### Scan Launcher (Empty State)

Start immediately with the built-in anonymized sample scan, upload XML, paste output, or run a curated live scan.

![HopRadar scan launcher](./docs/images/launcher.png)

### Hop Count Mode

Concentric hop rings with distinct role shapes, RTT latency tier colors, solid/dashed edge styles (`Trace`, `Gap`, `Inferred`, `Loop`), and a 3-zone top toolbar.

![HopRadar hop count topology](./docs/images/hop-count.png)

### Display Controls

Consolidated **Display** popover for **View** (`Icons`/`Dots`, `Log`/`Linear` RTT scaling), **Labels** (`Inline`/`Radial`), and **Clusters** (`Off`/`Auto`/`On`).

![HopRadar display popover](./docs/images/display-popover.png)

### Latency Radar, Side Rail & Inspection Drawer

Log-scaled RTT radar with ancestor path highlighting, synchronized device list rail, and detailed node inspection drawer.

![HopRadar latency radar with side rail and inspection drawer](./docs/images/latency-inspector.png)

## Getting Started

### Prerequisites

- **Node.js `>= 22`**
- **pnpm** (`corepack enable` or standalone install)
- **Optional:** `nmap` (tested with Nmap `7.98`) for live scans only

### Installation

```bash
git clone https://github.com/MubeenAlHassan/hop-radar.git
cd hop-radar
pnpm install
```

### Run in Development

```bash
pnpm dev
```

`pnpm dev` builds `@hop-radar/parser` and `@hop-radar/server`, starts the loopback API on `http://127.0.0.1:3001`, launches the Vite dev server on `http://127.0.0.1:5173` with unbuffered `/api` proxying, and sets `HOPRADAR_DEV_ORIGIN=http://127.0.0.1:5173`.

### Build & Run Production

```bash
pnpm build
pnpm start
```

Open `http://127.0.0.1:3001`. Both `/api/*` and the built frontend are served from the same loopback origin.

### Usage Examples

#### Explore Offline (No `nmap` Required)

1. Open HopRadar and click **Load sample scan** to inspect the built-in anonymized LAN + WAN topology.
2. Upload a saved XML scan (up to `25 MB`) in the **Upload XML** tab.
3. Paste normal Nmap output in the **Paste output** tab.

#### Generate Compatible Nmap XML

XML (`-oX`) is strongly preferred over pasted stdout because it expands every host's full traceroute independently. Grepable output (`-oG`) is rejected, and NSE script output is ignored.

```bash
# Host discovery + traceroute (recommended baseline)
sudo nmap -sn --traceroute -oX scan.xml 192.168.0.0/24 1.1.1.1 8.8.8.8

# Service/version detection + traceroute
sudo nmap -sS -sV --top-ports 100 --traceroute -oX scan-services.xml 192.168.0.0/24 1.1.1.1 8.8.8.8

# OS detection + traceroute
sudo nmap -sS -sV -O --top-ports 100 --traceroute -oX scan-os.xml 192.168.0.0/24 1.1.1.1 8.8.8.8

# IPv6 discovery + traceroute
sudo nmap -6 -sn --traceroute -oX scan-v6.xml 2001:db8::/120 2606:4700:4700::1111 2001:4860:4860::8888
```

#### Keyboard Shortcuts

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

#### Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `PORT` | `3001` | Port for the `127.0.0.1` backend server |
| `WEB_PORT` | `5173` | Port for the `127.0.0.1` Vite dev server |
| `HOPRADAR_DEV_ORIGIN` | unset (set by `pnpm dev`) | Optional exact-match dev `Origin` allowed by CSRF middleware |

#### Live-Scan Privileges on Linux

HopRadar never runs `sudo` automatically and never silently downgrades traceroute profiles. Without raw-socket privileges (`CAP_NET_RAW`), live scans are limited to unprivileged TCP connect profiles (`unpriv-discovery`, `unpriv-service`). See [ADR-0003: Live-scan privilege and security boundary](docs/adr/0003-live-scan-privilege-and-security-boundary.md) for the recommended `systemd` `AmbientCapabilities=CAP_NET_RAW` setup and security trade-offs.

## Architecture & Workspace

```text
hop-radar/
├── packages/parser/   # @hop-radar/parser — Nmap XML/stdout parser, classifiers, CIDR, sample scan
├── apps/server/       # @hop-radar/server — loopback-only Hono API, live scan runner, LAN discovery, SSE
├── apps/web/          # @hop-radar/web — React 19, Tailwind v4, shadcn/Base UI, modular D3 SVG canvas
├── docs/
│   ├── adr/           # Architecture Decision Records
│   └── images/        # README screenshots
└── scripts/           # Local dev orchestrator
```

Run checks across all workspaces before opening a PR:

```bash
pnpm typecheck
pnpm test
pnpm build
```

## Documentation & Getting Help

- **Domain glossary:** [GLOSSARY.md](GLOSSARY.md)
- **Architecture Decision Records:**
  - [ADR-0001: Topology node identity, composable roles, and distance rules](docs/adr/0001-topology-identity-and-distance-rules.md)
  - [ADR-0002: Modular D3.js with React-owned SVG for the dual-mode radar canvas](docs/adr/0002-modular-d3-react-svg-canvas.md)
  - [ADR-0003: Live-scan privilege and security boundary](docs/adr/0003-live-scan-privilege-and-security-boundary.md)
- **Server routes & scan profiles:** [`apps/server/src/app.ts`](apps/server/src/app.ts) and [`apps/server/src/profiles.ts`](apps/server/src/profiles.ts)
- **Bug reports & questions:** Open an issue on the [GitHub Issues](https://github.com/MubeenAlHassan/hop-radar/issues) page with steps to reproduce and your Node.js / OS / Nmap version (redact any private IPs or scan files).

## Maintainers & Contributing

Maintained by **MubeenAlHassan**.

Contributions are welcome! To contribute a fix or feature:

1. Fork the repository and create a topic branch from `main`.
2. Make focused changes and add or update tests in the relevant workspace (`packages/parser/tests`, `apps/server/tests`, or `apps/web/tests`).
3. Verify everything passes locally with `pnpm typecheck && pnpm test && pnpm build`.
4. Open a pull request describing what changed and why. Do **not** commit real network captures such as `scan.xml`.

## License

No `LICENSE` file is currently present in this repository. All rights are reserved by the maintainer unless a license is added.
