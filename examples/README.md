# Reverse Proxy Integration Examples

Production-ready, copy-pasteable configurations for forwarding real-time ban signals from popular reverse proxies to **snared** over its local Unix domain socket (`/run/snared/snared.sock`).

| Proxy | Files | Native Unix Socket |
| :--- | :--- | :--- |
| **Nginx** | [`nginx/honeypot.conf`](nginx/honeypot.conf), [`nginx/realip-cloudflare.conf`](nginx/realip-cloudflare.conf) | Yes (`unix:/run/snared/snared.sock`) |
| **Caddy** | [`caddy/Caddyfile`](caddy/Caddyfile) | Yes (`unix//run/snared/snared.sock`) |
| **HAProxy** | [`haproxy/snared.cfg`](haproxy/snared.cfg) | Yes (`unix@/run/snared/snared.sock`) |
| **Traefik** | [`traefik/traefik.yml`](traefik/traefik.yml), [`traefik/dynamic-snared.yml`](traefik/dynamic-snared.yml), [`traefik/snared-tcp-bridge.service`](traefik/snared-tcp-bridge.service) | Via loopback `socat` bridge (`127.0.0.1:9109`) |
| **PHP-FPM / Backends** | [`php-fpm/README.md`](php-fpm/README.md), [`php-fpm/nginx-php-fpm.conf`](php-fpm/nginx-php-fpm.conf), [`php-fpm/snared_report.php`](php-fpm/snared_report.php) | `X-Accel-Redirect` or `POST /v1/report` (Unix / Bearer TCP) |

## Prerequisites

1. **Socket permissions:** By default, `snared` binds `/run/snared/snared.sock` with mode `0660` (owner `snared`, group `snared`). Add your reverse proxy user to the `snared` group and reload the proxy service:

   ```bash
   sudo usermod -aG snared www-data   # Nginx on Debian/Ubuntu (use `nginx` on RHEL/Alpine)
   sudo usermod -aG snared caddy      # Caddy
   sudo usermod -aG snared haproxy    # HAProxy
   ```

2. **Signal headers expected by `snared`:**
   - `X-Real-IP` (**required**): Single IPv4 or IPv6 address (no ports, no comma-separated lists). Requests with missing or malformed `X-Real-IP` receive `400 Bad Request`.
   - `X-Original-URI` (*optional*): Raw request URI used for structured logs, webhook alerts, and `[policy.routes]` matching.
   - `X-Snared-Profile` (*optional*): Explicit policy profile name (e.g., `instant`, `bruteforce`) overriding route/default policy selection.
   - `X-Snared-Reason` (*optional*): Application-supplied reason/signal label (e.g., `sqli_probe`, `auth_failed`) for structured logging and `[policy.routes]` matching.
   - Health check endpoint: `GET /healthz` returns `200 OK` (`ok`).
   - Any other path (e.g., `/ban`) records the signal and returns `204 No Content` in microseconds.

## Common Pitfalls Avoided in These Examples

1. **URI normalization bypasses:** Matching normalized paths (`$uri` in Nginx, `path` in HAProxy) lets scanners evade rules with double slashes or percent-encoded traversal sequences (`/%2e%2e/.env`, `//wp-login.php`). These examples inspect the **raw** request URI (`$request_uri`, `{http.request.orig_uri}`, `url`).
2. **Regex false positives:** Unanchored substrings like `env` or `git` accidentally ban legitimate visitors hitting `/blog/managing-env-vars` or `/docs/git-workflow`. Every pattern is anchored (`^/...`) with explicit delimiter boundaries and an explicit exemption for `/.well-known/` (ACME, `security.txt`, OIDC).
3. **Reverse proxy IP spoofing:** Never populate `X-Real-IP` from an untrusted client's `X-Forwarded-For` or `X-Real-IP` header. Always derive it from the TCP peer address (`$remote_addr` / `src`) or only trust forwarded headers when the peer matches an explicit CDN/load-balancer CIDR allowlist (`set_real_ip_from`, `trusted_proxies`, `trustedIPs`).
4. **Nginx `mirror` + `return 444` phase ordering:** In Nginx, `return 444` executes in the `rewrite` phase *before* `mirror` executes in the `precontent` phase. Placing both in the same `location` silently skips `mirror`. The Nginx example uses `try_files /__snared_nonexistent__ @drop_conn;` after `mirror` so the ban subrequest fires before the connection is dropped.

## Smoke Testing

Verify socket connectivity and ban enforcement from the host:

```bash
# 1. Check daemon health over the Unix socket
curl --unix-socket /run/snared/snared.sock -i http://localhost/healthz

# 2. Send a test ban signal for a documentation IP (TEST-NET-3)
curl --unix-socket /run/snared/snared.sock -i \
  -H 'X-Real-IP: 203.0.113.42' \
  -H 'X-Original-URI: /.env' \
  -H 'X-Snared-Profile: instant' \
  http://localhost/ban

# 3. Verify and clean up via the snared CLI
snared check 203.0.113.42
snared unban 203.0.113.42
```
