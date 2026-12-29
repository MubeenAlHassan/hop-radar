# Curated, loopback-only Nmap live execution without silent downgrade or `sudo`

HopRadar runs live `nmap` scans only through a loopback-bound (`127.0.0.1`) Hono backend that maps a closed `profileId` union (never arbitrary flags, never `-A`, never `-sC`/`--script`, never `-sT` + `--traceroute`) and strictly validated same-family targets (`1–16`, `/24` IPv4 / `/120` IPv6 floor, `256` max expanded hosts, placed after `--`) to `child_process.spawn(..., { shell: false })` with minimal `env` (`PATH`, `LANG=C`, `LC_ALL=C`). Because Nmap 7.98 does not auto-detect Linux capabilities, HopRadar detects `CAP_NET_RAW` non-destructively (handling `BigInt` `/proc/self/status` masks, `execve(2)` ambient-cap clearing by file caps/`setuid`, and `NoNewPrivs`), prepends `--privileged` before privileged flags when non-root with verified caps, and hard-refuses raw-socket profiles (`403 PRIVILEGE_REQUIRED`) when unprivileged — never running `sudo` automatically or silently downgrading `--traceroute`.

## Considered Options

- **Allow arbitrary user-supplied Nmap flags:** Maximum power, but exposes unsandboxed NSE (`--script`), arbitrary file writes (`-oN`/`-oX`), option injection via `getopt_long_only` (`-script=...`), and unbounded scans (`-iR 0`).
- **Auto-invoke `sudo` or set `setuid` root on `/usr/bin/nmap`:** Eliminates permission errors, but creates severe local privilege-escalation risk given Nmap's unsandboxed NSE scripts and file options.
- **Silently fall back to unprivileged `-sT`/`-sn` when `--traceroute` lacks caps:** Avoids blocking a click, but misleads users expecting hop-by-hop topology and MAC/vendor discovery.
- **Require `CAP_NET_ADMIN` / `CAP_NET_BIND_SERVICE` up front:** Over-grants routing/interface/firewall privileges beyond HopRadar's core raw-socket scanning needs (`CAP_NET_RAW`).

## Consequences

- Running live traceroute/OS/MAC scans as a non-root user requires explicit host opt-in (preferring `systemd` `AmbientCapabilities=CAP_NET_RAW` over world-executable `setcap`, since file caps are wiped on package upgrades and expose unsandboxed NSE); otherwise users use XML upload or explicit unprivileged TCP profiles (`unpriv-discovery`, `unpriv-service`).
- All capability probes fail closed on `getcap` `ENOENT`/errors, cache for `30s`, and coalesce in-flight checks.
- Only the single latest live scan's raw XML (capped at `25 MB` stdout / `64 KiB` stderr) is retained in memory (zero disk persistence), with exact `Host`/`Origin`/`Sec-Fetch-Site`/CSRF protections preventing drive-by browser requests and DNS rebinding.
