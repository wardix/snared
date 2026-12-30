# PHP-FPM & Application Backend Reporting Examples

Two complementary ways for PHP-FPM (and any web backend behind Nginx) to report application-level attacks (SQLi in request bodies, credential stuffing, tampered JWT/CSRF tokens, hidden honeypot form fields) to **snared**:

1. **Zero-coupling instant ban via Nginx `X-Accel-Redirect`** — PHP sets `X-Snared-Profile`, `X-Snared-Reason`, and `X-Accel-Redirect: /_honeypot_trap` and exits. Nginx intercepts the internal redirect, mirrors the signal to `/run/snared/snared.sock` with `$remote_addr`, and drops the connection (`444`). PHP needs zero socket access or network calls.
2. **Direct JSON Reporting (`POST /v1/report`) after `fastcgi_finish_request()`** — Ideal for **threshold / strike** workflows (e.g., failed logins) where PHP must return a normal `401 Unauthorized` or `422 Unprocessable Entity` JSON response to the user first, then report the strike to `snared` without adding latency.

## Files

- [`nginx-php-fpm.conf`](nginx-php-fpm.conf) — Nginx site snippet wiring PHP-FPM, `X-Accel-Redirect` (`/_honeypot_trap`), and `$upstream_http_x_snared_*` header forwarding.
- [`snared_report.php`](snared_report.php) — Copy-pasteable PHP helpers for both `X-Accel-Redirect` instant bans and `fastcgi_finish_request()` + `POST /v1/report` (over Unix socket or authenticated local TCP).

## Anti-Spoofing Guidance

- **Always set `proxy_set_header X-Real-IP $remote_addr;` in Nginx** inside `location = /_snared_ban`. Never pass `$http_x_forwarded_for` or `$http_x_real_ip` directly from the client.
- **Pass `$remote_addr` to PHP-FPM** via `fastcgi_param REMOTE_ADDR $remote_addr;` (default in `fastcgi_params`) and read `$_SERVER['REMOTE_ADDR']` in PHP when calling `POST /v1/report` — never trust `$_SERVER['HTTP_X_FORWARDED_FOR']` directly in PHP.
- **Behind Cloudflare / a load balancer:** Use [`../nginx/realip-cloudflare.conf`](../nginx/realip-cloudflare.conf) so Nginx validates trusted proxy CIDRs and safely rewrites `$remote_addr` before passing it to both `snared` and PHP-FPM.
- **When using the optional local TCP listener (`[report_api]`):** Bind strictly to `127.0.0.1:9107` (or a private container bridge IP), set a strong `bearer_token` (or `SNARED_REPORT_TOKEN`), and keep `snared.service` firewall rules restricted to local peers.
