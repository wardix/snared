<?php
declare(strict_types=1);

/**
 * snared — PHP-FPM Backend Reporting Helpers
 *
 * Pattern 1: Zero-coupling instant ban via Nginx `X-Accel-Redirect`.
 * Pattern 2: Non-blocking `POST /v1/report` after `fastcgi_finish_request()`
 *            so clients receive normal HTTP responses (401/422) immediately.
 */

/**
 * Pattern 1: Immediately drop the client connection and ban the IP via Nginx.
 *
 * Call this BEFORE sending any response body when an unmistakable attack is
 * detected (e.g., hidden honeypot form field filled, SQLi probe, tampered token).
 */
function snared_instant_ban(string $reason, string $profile = 'instant'): never
{
    header('X-Snared-Profile: ' . $profile);
    header('X-Snared-Reason: ' . $reason);
    header('X-Accel-Redirect: /_honeypot_trap');
    exit;
}

/**
 * Pattern 2: Report a strike/event to `POST /v1/report` after flushing the HTTP
 * response to the client via `fastcgi_finish_request()`.
 *
 * Always pass `$_SERVER['REMOTE_ADDR']` (populated by Nginx's verified `$remote_addr`),
 * NEVER raw `$_SERVER['HTTP_X_FORWARDED_FOR']`.
 *
 * @param string      $ip          Client IP from `$_SERVER['REMOTE_ADDR']`.
 * @param string      $reason      Reason / route key (e.g., 'auth_failed', 'sqli_probe').
 * @param string|null $profile     Optional explicit policy profile (e.g., 'bruteforce').
 * @param string|null $uri         Optional request URI (`$_SERVER['REQUEST_URI']`).
 * @param string|null $tcpEndpoint Optional local TCP URL (e.g., 'http://127.0.0.1:9107/v1/report').
 * @param string|null $bearerToken Bearer token when using `$tcpEndpoint`.
 * @param string      $socketPath  Local Unix socket path when `$tcpEndpoint` is null.
 */
function snared_report_strike(
    string $ip,
    string $reason,
    ?string $profile = null,
    ?string $uri = null,
    ?string $tcpEndpoint = null,
    ?string $bearerToken = null,
    string $socketPath = '/run/snared/snared.sock'
): bool {
    $payload = json_encode(
        array_filter(
            [
                'ip'      => $ip,
                'profile' => $profile,
                'reason'  => $reason,
                'uri'     => $uri ?? ($_SERVER['REQUEST_URI'] ?? null),
            ],
            static fn ($v): bool => $v !== null && $v !== ''
        ),
        JSON_THROW_ON_ERROR
    );

    $headers = ['Content-Type: application/json'];
    $ch = curl_init();

    if ($tcpEndpoint !== null && $tcpEndpoint !== '') {
        if ($bearerToken !== null && $bearerToken !== '') {
            $headers[] = 'Authorization: Bearer ' . $bearerToken;
        }
        curl_setopt($ch, CURLOPT_URL, $tcpEndpoint);
    } else {
        // Requires php-fpm user (e.g. www-data) to be in the `snared` group.
        curl_setopt($ch, CURLOPT_UNIX_SOCKET_PATH, $socketPath);
        curl_setopt($ch, CURLOPT_URL, 'http://localhost/v1/report');
    }

    curl_setopt_array($ch, [
        CURLOPT_POST              => true,
        CURLOPT_POSTFIELDS        => $payload,
        CURLOPT_HTTPHEADER        => $headers,
        CURLOPT_RETURNTRANSFER    => true,
        CURLOPT_CONNECTTIMEOUT_MS => 150,
        CURLOPT_TIMEOUT_MS        => 200,
    ]);

    curl_exec($ch);
    $status = (int) curl_getinfo($ch, CURLINFO_RESPONSE_CODE);
    curl_close($ch);

    return $status === 204;
}

// -----------------------------------------------------------------------------
// Example usage inside a login endpoint (failed password -> 401 + strike)
// -----------------------------------------------------------------------------
// if (!$authSucceeded) {
//     http_response_code(401);
//     header('Content-Type: application/json');
//     echo json_encode(['error' => 'Invalid credentials']);
//
//     // Flush 401 response to the client immediately so snared reporting adds 0ms latency.
//     if (function_exists('fastcgi_finish_request')) {
//         fastcgi_finish_request();
//     }
//
//     snared_report_strike(
//         ip: $_SERVER['REMOTE_ADDR'],
//         reason: 'auth_failed',
//         profile: 'bruteforce',
//         uri: $_SERVER['REQUEST_URI'] ?? '/api/login',
//     );
//     exit;
// }
