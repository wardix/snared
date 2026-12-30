# snared

Ultra-lightweight, general-purpose local IP ban daemon for Linux (`nftables`) written in Rust.

Instead of tailing rotating access logs like Fail2Ban, **snared** accepts real-time ban signals from reverse proxies (Nginx `mirror` / `X-Accel-Redirect`, Caddy, HAProxy), web backends (`POST /v1/report` for PHP-FPM, Rust, Node, Go), or the built-in CLI, responds in microseconds (`204 No Content`), and atomically enforces dual-stack IPv4/IPv6 bans with automatic TTL expiration in `nftables`.

## Why snared?

| Feature | Fail2Ban | CrowdSec | snared |
| :--- | :--- | :--- | :--- |
| Detection model | Log file tailing | Log parsing + LAPI | Real-time proxy & backend signals |
| Ban latency | Seconds | Seconds | Milliseconds |
| Runtime | Python | Go + DB + Bouncer | Single static Rust binary |
| Privilege model | Usually `root` | Separate bouncer | Non-root + `CAP_NET_ADMIN` |
| Typical RAM | 50–150 MB | 100–300 MB | < 10 MB |

## Architecture

- **Input Adapters:**
  - **Proxy Mirror / `X-Accel-Redirect`:** Zero-coupling instant bans triggered directly from Nginx (including PHP-FPM upstreams via `header('X-Accel-Redirect: /_honeypot_trap')`).
  - **Backend Report API (`POST /v1/report`):** JSON endpoint over Unix socket or bearer-authenticated local TCP for application-level strike/threshold reporting while still returning normal HTTP responses (`401`/`422`) to clients.
  - **CLI:** Operator subcommands (`list`, `ban`, `unban`, `check`) in the same binary.
- **Policy Engine:** Strict `IpAddr` parsing, hardcoded loopback protection + configurable CIDR allowlist, in-memory burst deduplication, `instant` vs `threshold` (strike window) profiles, and escalating ban durations for repeat offenders.
- **Enforcement Backend:** Atomic batched `nft -f -` transactions into dual-stack `inet` sets (`blocked_v4` / `blocked_v6`) with `flags timeout` (direct Netlink backend planned for `v0.2.0`).

## Key Features

- **Zero log parsing:** No regex scanning over multi-gigabyte log files.
- **Anti self-lockout:** Loopback protection and configurable CIDR allowlists (`[allowlist]`).
- **Dual-stack & TTL native:** Uses `nftables` `inet` sets with automatic expiration.
- **Instant & threshold profiles:** Ban fatal honeypot hits immediately, or require *N* strikes within a time window with escalating TTLs.
- **Hardened by default:** Runs as an unprivileged `snared` user with only `CAP_NET_ADMIN` and `0660` Unix socket permissions.

## Reverse Proxy Integrations

Production-ready, copy-pasteable configurations are available under [`examples/`](examples/README.md):

- **Nginx:** [`examples/nginx/honeypot.conf`](examples/nginx/honeypot.conf) (raw `map $request_uri`, anchored patterns, `mirror` + `try_files ... @drop_conn`) and [`examples/nginx/realip-cloudflare.conf`](examples/nginx/realip-cloudflare.conf) (safe `set_real_ip_from` setup).
- **Caddy:** [`examples/caddy/Caddyfile`](examples/caddy/Caddyfile) (raw `{http.request.orig_uri}`, `trusted_proxies`, native Unix socket + `abort`).
- **HAProxy:** [`examples/haproxy/snared.cfg`](examples/haproxy/snared.cfg) (raw `url_reg`, anti-spoofing peer ACLs, native Unix socket + `silent-drop`).
- **Traefik:** [`examples/traefik/traefik.yml`](examples/traefik/traefik.yml), [`examples/traefik/dynamic-snared.yml`](examples/traefik/dynamic-snared.yml), and [`examples/traefik/snared-tcp-bridge.service`](examples/traefik/snared-tcp-bridge.service).

## Installation

Prebuilt static Linux `musl` binaries (`x86_64`, `aarch64`), Debian/Ubuntu `.deb` packages, and RHEL/Fedora `.rpm` packages are published automatically on tagged releases (`v*`) via GitHub Actions:

```bash
# Debian / Ubuntu (amd64)
sudo dpkg -i snared_<version>_amd64.deb
sudo systemctl enable --now snared

# RHEL / Rocky / Fedora (x86_64)
sudo rpm -Uvh snared-<version>-1.x86_64.rpm
sudo systemctl enable --now snared
```

## Benchmarks

Measured with a stripped release build (`cargo build --release`, `2.7 MB` binary) on Linux `6.12` (`x86_64`, 2 vCPU Intel Xeon Platinum 8481C):

### Idle Memory Footprint

Measured via `/proc/<pid>/status` while `snared` is listening on its Unix domain socket:

| Metric | Measured Value |
| :--- | :--- |
| Resident Set Size (`VmRSS`) | **2.6 MB** (2,644 kB) |
| Private Anonymous Memory (`RssAnon`) | **0.34 MB** (348 kB) |
| Peak RSS (`VmHWM`) | **2.6 MB** (2,644 kB) |
| OS Threads | 3 |
| Stripped Release Binary | 2.7 MB |

### Burst Ban Throughput

Measured with `cargo run --release --example bench_backends` across **50 batches × 128 dual-stack IPv4/IPv6 entries (6,400 total bans)**:

| Backend | Avg / Batch | p50 | p95 | p99 | Total CPU | Throughput |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| `NftCliBackend` (`nft -f -` subprocess) | 1,461 µs | 1,454 µs | 1,566 µs | 1,594 µs | 75.9 ms | ~87,556 bans/s |
| `NetlinkBackend` (binary `AF_NETLINK` batch) | 61 µs | 51 µs | 80 µs | 483 µs | 2.8 ms | ~2,051,242 bans/s |

To reproduce locally:

```bash
cargo run --release --example bench_backends
```

## Roadmap

### `v0.1.0` (MVP)
- [ ] Core daemon: non-blocking Unix socket server, batched `nftables` worker, and hardened `systemd` unit (#1)
- [ ] TOML configuration (`/etc/snared/config.toml`) and schema validation (#2)
- [ ] Auto-bootstrap `nftables` dual-stack (`inet`) table, chain, and timeout sets (#3)
- [ ] Built-in CLI management subcommands (`list`, `ban`, `unban`, `check`) (#4)
- [ ] Instant ban vs threshold policies and escalating ban durations (#5)
- [ ] Backend reporting: `POST /v1/report` JSON API and Nginx `X-Accel-Redirect` support (#11)

### `v0.2.0` (Performance & Ecosystem)
- [ ] Direct Netlink backend (`nftnl` / `mnl`) (#6)
- [ ] Prometheus `/metrics` endpoint and rate-limited webhook alerts (#7)
- [ ] Reverse proxy integration examples (Nginx, Caddy, HAProxy, Traefik) (#8)
- [ ] Optional ban state persistence across reboots (#9)
- [ ] Automated release pipeline (`musl` static binaries, `.deb`/`.rpm`) and benchmarks (#10)

## License

MIT
