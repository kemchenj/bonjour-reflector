# bonjour-reflector

## About this project

Bonjour-reflector makes Bonjour/mDNS services discoverable between two network interfaces (for example `en0` and `vlan0` across two VLANs). Service connections still require routing and firewall rules that allow them.

## How it works

Bonjour-reflector runs as a pure-Go, zero-dependency, zero-CGO Layer-3 UDP `:5353` multicast reflector (`SO_REUSEADDR` + `SO_REUSEPORT`, coexisting with macOS `mDNSResponder` or Linux Avahi without root privileges).

- Joins `224.0.0.251:5353` (IPv4) and `[ff02::fb]:5353` (IPv6, when available) on both interfaces, keeping IGMP/MLD snooping switches aware of membership.
- Reflects only multicast mDNS packets arriving on either configured interface to the other, re-emitting them from the outgoing interface's local IP with port `5353` and TTL/Hop Limit `255` (satisfying RFC 6762 §11 local-subnet source checks). Unicast mDNS is not reflected.
- Prevents loops and avoids duplicating the host's own `mDNSResponder` traffic by disabling multicast loopback and ignoring packets originating from local IPs of both interfaces (periodically refreshed).
- Strips all `AAAA` records and removes `AAAA` from `NSEC` type bitmaps while preserving `NSEC` itself and all other records. Responses that become empty after removing `AAAA` records are not forwarded.
- Converts `QU` queries to `QM` queries so replies are multicast and can be reflected back, and splits oversized messages to fit the outgoing interface MTU (setting `TC` on split Known-Answer queries per RFC 6762 §7.2).

## Installation

Go 1.27 or later is required. No CGO, `libpcap`, or external Go modules are required:

```bash
go build
```

## Usage

Pass the two distinct interface names (both must have an IPv4 address configured) as positional arguments:

```bash
./bonjour-reflector en0 vlan0
```

No `sudo` / administrator privileges are required.

> **macOS 15+ note (Local Network Privacy):** Running directly from SSH (`sshd`) or an authorized terminal works without `sudo`. However, non-root processes launched under a user `LaunchAgent` (such as a `tmux` server started via `~/Library/LaunchAgents`) may be silently denied multicast RX/TX (`EHOSTUNREACH`) by macOS Local Network Privacy unless granted permission or run via a system `LaunchDaemon` / `sudo`.

### Flags

- `-debug` *(requires `go build -tags debug`)*: Enable pprof HTTP server on `localhost:6060/debug/pprof/`.
- `-mdns-debug`: Include received mDNS records, multicast destination addresses, DNS details (`q=QM/QU`, `ttl`, `cache_flush`, `class`), and `AAAA`/`NSEC` rewrite counts in live logs (also adds extra metadata for `-localsend`, `-ssdp`, and `-wsd`).
- `-localsend`: Reflect [LocalSend](https://localsend.org/) IPv4 multicast discovery (`224.0.0.167:53317`), validating JSON announcements and preserving the original sender's source IPv4/port. Requires L3 routing and firewall access for `TCP 53317`.
- `-ssdp`: Reflect SSDP / UPnP / DLNA IPv4 multicast discovery (`239.255.255.250:1900`, `M-SEARCH` and `NOTIFY`), preserving the original sender's source IPv4/port so unicast device responses route back directly. Requires L3 routing and firewall access for the devices' unicast UDP responses and HTTP/DLNA ports.
- `-wsd`: Reflect WS-Discovery IPv4 multicast discovery (`239.255.255.250:3702`, SOAP/XML `Probe`, `Resolve`, `Hello`, `Bye` for Windows network discovery, printers, and ONVIF cameras), preserving the original sender's source IPv4/port.

> **Privileges & `rp_filter` note for `-localsend`, `-ssdp`, and `-wsd`:** These three protocols preserve each sender's original source IPv4 address via raw IPv4 sockets (`IP_HDRINCL`, dropping out-of-subnet packets to prevent reflection loops). Enabling any of them requires `root`/`sudo` on macOS or `CAP_NET_RAW` (`sudo setcap cap_net_raw+ep ./bonjour-reflector`) on Linux. Multi-homed Linux clients on the peer VLAN with strict reverse-path filtering (`rp_filter=1`) may need `rp_filter=2` to accept cross-subnet multicast announcements.

## Logging & Diagnostics

Forwarded mDNS queries and service records are logged individually to stderr in the background so slow output never blocks forwarding. Default UDP port `5353` is elided; other ports are shown. If the log queue fills, older pending entries are dropped and a drop count is reported when output catches up. Pending log lines are drained cleanly on `SIGINT`/`SIGTERM`.

To display and save mDNS diagnostics until you press Ctrl+C:

```bash
./bonjour-reflector -mdns-debug en0 vlan0 2>&1 | tee bonjour-reflector-mdns.log
```

## Contribution

- The `master` branch contains the latest stable version of the project. All development should be done in dedicated branches.
- Do not check in compiled binaries.
- Make sure all tests pass (`go test -race ./...`).

## License

MIT
