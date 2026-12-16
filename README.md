<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="./assets/logo-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="./assets/logo-light.png">
    <img src="./assets/logo-light.png" alt="tunshare logo" width="200">
  </picture>
</p>

# tunshare

A macOS TUI app that shares your VPN connection over LAN via macOS `pf` NAT. Point other devices at your Mac to route their traffic through your VPN without installing a VPN client on each device.

![tunshare active sharing screen showing VPN to LAN routing, live throughput sparklines, and activity logs](./assets/tui-active.png)

## Why

macOS includes built-in Internet Sharing, but System Settings hides most `utun` VPN interfaces from the sharing menu.

`tunshare` reads your active `utun` tunnel directly, configures NAT and MSS clamping in macOS `pf`, and shares the connection over a wired LAN interface. Smart TVs, game consoles, phones, and IoT devices get VPN-tunneled internet through your Mac.

## Features

- **NAT via `pf`**: uses macOS's built-in packet filter with no third-party kernel extensions.
- **Auto-detection**: discovers VPN and wired LAN interfaces automatically, with manual override.
- **Path-MTU MSS clamping**: probes tunnel MTU and clamps TCP MSS in `pf` so large packets do not stall over encapsulating VPNs.
- **DHCP server**: optionally runs `dnsmasq` so LAN devices receive IPs and DNS automatically.
- **NAT-PMP**: built-in RFC 6886 server for automatic port mapping on the LAN interface.
- **DNS capture**: binds an in-process LAN DNS resolver on port 53 and redirects LAN DNS queries to this Mac.
- **Domain filters**: blocks ads or trackers (`NXDOMAIN`) and split-tunnels selected domains directly out your WAN uplink.
- **Live telemetry and health checks**: shows real-time throughput sparklines and detects VPN drops or IP forwarding changes within seconds.
- **Debug panel and CLI status**: inspect live `pf` rules, NAT-PMP mappings, and filter state in the TUI or from another terminal.
- **Clean teardown**: removes `pf` rules, restores IP forwarding, and stops DHCP, DNS, and NAT-PMP on exit or panic.

## Requirements

- **macOS 11 (Big Sur) or later** (uses `pf` and macOS `sysctl`)
- **Root privileges** (`sudo`)
- **A wired LAN interface** (built-in Ethernet, USB Ethernet, or Thunderbolt Ethernet; see [Wired only](#wired-only))
- **Optional**: `dnsmasq` for automatic DHCP (`brew install dnsmasq`)

### Wired only

`tunshare` shares VPN traffic over a wired Ethernet interface. Wi-Fi is excluded from the LAN picker because a Mac joined to an existing Wi-Fi network acts as a client, not an access point.

To share your VPN with wireless devices, plug a travel router (or any router set to AP mode) into your Mac's Ethernet port:

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/diagram-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="./assets/diagram-light.png">
  <img src="./assets/diagram-light.png" alt="Topology: utun VPN tunnel to Mac running tunshare, over Ethernet to a router in AP mode, to Wi-Fi and wired clients">
</picture>

Plug the router's WAN port into your Mac's Ethernet interface and join the router's Wi-Fi network from your devices. macOS's own Internet Sharing conflicts with `tunshare`'s `pf` rules and stays off.

## Installation

### Homebrew

```bash
brew tap kumamaki/tap
brew install tunshare
```

### Build from source

Requires **Rust 1.85+**.

```bash
git clone https://tangled.org/kumamaki.tngl.sh/tunshare
cd tunshare
cargo build --release
```

The binary is written to `./target/release/tunshare`.

## Usage

```bash
sudo tunshare
```

### Workflow

1. Run `sudo tunshare`.
2. Select **Start VPN Sharing** from the main menu.
3. Choose your VPN interface or accept the auto-detected tunnel.
4. Choose your wired LAN interface.
5. Configure DNS presets or open **Domain filters** if you want blocking or split-tunneling.
6. Press `s` to stop sharing, or `q` to quit and tear down all rules.

### Domain filters

Press `l` while sharing (or open **Domain filters** from the menu) to manage the two filter columns:

![tunshare Domain filters screen with Block and WAN bypass columns](./assets/tui-filters.png)

- **Block**: answers matching DNS queries with `NXDOMAIN` before any traffic leaves your Mac.
- **WAN bypass**: resolves matching domains via your WAN DNS and adds their IPs to the `<tunshare_bypass>` `pf` table so they route directly out your WAN uplink instead of the VPN. Requires an active WAN uplink separate from your LAN and VPN interfaces.
- **Sources**: each column has a master switch and per-source toggles. Built-in sources can be disabled but stay listed, optional larger lists (`HaGeZi Light`, `HaGeZi TIF`, `1Hosts Lite`, `Phishing Army`, `CN direct`) start off to avoid unnecessary downloads, and you can add or remove custom list URLs in the TUI.

### Preflight checks and live status

Run diagnostic checks before starting (works with or without `sudo`; root-only checks report warnings when run unprivileged):

```bash
tunshare --doctor
```

Inspect an active session or verify leftover firewall state from another terminal:

```bash
sudo tunshare status
sudo tunshare status --check example.com
```

- `status` checks the running process, `pf` NAT and DNS redirect rules, the `<tunshare_bypass>` table, and the filter cache.
- `--check NAME` checks which filter list matches `NAME`, queries the LAN resolver, and verifies that WAN-bypass IPs appear in `<tunshare_bypass>`.
- **Exit codes**: `0` when state is consistent (sharing matches `pf`, or idle with no leftover rules), `1` on leftover rules, a mismatch, or an unlisted name under `--check`, and `2` when a listed name fails its live probe.

### Keyboard shortcuts

| Key | Action |
|-----|--------|
| `Up` / `k` | Navigate up |
| `Down` / `j` | Navigate down |
| `Enter` | Select or toggle |
| `Esc` | Cancel or go back |
| `s` | Stop sharing (when active) |
| `d` | Toggle debug panel (when active) |
| `l` | Open Domain filters (when active) or expand logs (idle menu) |
| `v` | Toggle verbose file logging |
| `Tab` / `←` `→` | Switch Domain filters column |
| `x` | Remove a custom source on Domain filters |
| `r` | Refresh Domain filters |
| `q` | Quit |
| `Ctrl+C` | Force quit |

## How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./assets/routing-dark.png">
  <source media="(prefers-color-scheme: light)" srcset="./assets/routing-light.png">
  <img src="./assets/routing-light.png" alt="Packet flow: LAN client traffic enters Mac running tunshare LAN DNS resolver and pf firewall, splitting into NXDOMAIN for blocked domains, direct WAN uplink for bypass matches, and encrypted VPN tunnel for default traffic">
</picture>

1. **IP forwarding**: sets `net.inet.ip.forwarding = 1` via `sysctl`.
2. **`pf` NAT and MSS clamp**: masquerades LAN traffic behind the VPN interface, clamps TCP MSS to the tunnel's effective MTU, redirects LAN port 53 to this Mac, and routes `<tunshare_bypass>` destinations out the WAN uplink when WAN bypass is active.
3. **DHCP**: when `dnsmasq` is installed and enabled, serves DHCP on the LAN interface (`port=0`) and advertises this Mac as the DNS server.
4. **LAN DNS resolver**: listens on LAN port 53, answers blocked names with `NXDOMAIN`, resolves WAN-bypass names via WAN DNS and populates `<tunshare_bypass>` before replying, and forwards all other queries over the VPN path.
5. **NAT-PMP**: runs an in-process RFC 6886 server on the LAN interface for automatic port mapping.
6. **Cleanup**: tears down the resolver, `pf` rules, IP forwarding, DHCP, and NAT-PMP on normal exit, error, or panic.

## Development

Requires **Rust 1.85+** and [just](https://github.com/casey/just).

```bash
just check       # Format, lint, test, and build
just dev         # Run debug build
just build       # Build debug binary
just lint        # Run clippy
just test        # Run unit tests
just fmt         # Format code
just run-release # Build release and run with sudo
```

## License

[MIT](LICENSE)
