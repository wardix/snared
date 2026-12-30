use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path as AxumPath, State};
use axum::http::header::{AUTHORIZATION, WWW_AUTHENTICATE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::Deserialize;
use tokio::net::{TcpListener, UnixListener};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tracing::{debug, error, info, warn};

use crate::allowlist::{normalize_ip, Allowlist};
use crate::dedupe::DedupeCache;
use crate::metrics::Metrics;
use crate::nft::BanEntry;
use crate::policy::{PolicyDecision, PolicyEngine};
use crate::webhook::BanAlert;

pub const HEADER_REAL_IP: &str = "x-real-ip";
pub const HEADER_ORIGINAL_URI: &str = "x-original-uri";
pub const HEADER_PROFILE: &str = "x-snared-profile";
pub const HEADER_REASON: &str = "x-snared-reason";
const MAX_LOGGED_URI_LEN: usize = 256;
const MAX_LOGGED_REASON_LEN: usize = 128;
const MAX_REPORT_BODY_BYTES: usize = 8 * 1024;

/// Shared state for the Axum HTTP server.
#[derive(Clone)]
pub struct AppState {
    pub allowlist: Arc<Allowlist>,
    pub dedupe: Arc<DedupeCache>,
    pub policy: Arc<PolicyEngine>,
    pub metrics: Arc<Metrics>,
    pub tx: mpsc::Sender<BanEntry>,
    pub webhook_tx: Option<mpsc::Sender<BanAlert>>,
}

/// Shared state for the optional bearer-authenticated local TCP report listener.
#[derive(Clone)]
struct ReportTcpState {
    app: AppState,
    bearer_token: Arc<str>,
}

/// JSON request payload accepted by `POST /v1/report`.
#[derive(Debug, Deserialize)]
pub struct ReportRequest {
    pub ip: String,
    #[serde(default)]
    pub profile: Option<String>,
    #[serde(default)]
    pub reason: Option<String>,
    #[serde(default)]
    pub uri: Option<String>,
}

/// Builds the Axum router for the Unix domain socket listener.
pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/v1/state/{ip}", delete(clear_ip_state))
        .route(
            "/v1/report",
            post(handle_unix_report).layer(DefaultBodyLimit::max(MAX_REPORT_BODY_BYTES)),
        )
        .fallback(handle_ban_signal)
        .with_state(state)
}

/// Builds the Axum router for the optional bearer-authenticated local TCP listener.
///
/// Only exposes `GET /healthz` and `POST /v1/report` (requiring `Authorization: Bearer <token>`).
pub fn build_report_tcp_router(state: AppState, bearer_token: Arc<str>) -> Router {
    let tcp_state = ReportTcpState {
        app: state,
        bearer_token,
    };
    Router::new()
        .route("/healthz", get(healthz))
        .route(
            "/v1/report",
            post(handle_tcp_report).layer(DefaultBodyLimit::max(MAX_REPORT_BODY_BYTES)),
        )
        .with_state(tcp_state)
}

async fn healthz() -> (StatusCode, &'static str) {
    (StatusCode::OK, "ok")
}

async fn clear_ip_state(
    State(state): State<AppState>,
    AxumPath(raw_ip): AxumPath<String>,
) -> StatusCode {
    let Ok(parsed) = raw_ip.trim().parse::<IpAddr>() else {
        return StatusCode::BAD_REQUEST;
    };
    let ip = normalize_ip(parsed);
    let dedupe_cleared = state.dedupe.remove(ip);
    state.policy.clear_ip(ip);
    info!(%ip, dedupe_cleared, "cleared local dedup and policy state via control socket");
    StatusCode::NO_CONTENT
}

async fn handle_ban_signal(State(state): State<AppState>, headers: HeaderMap) -> StatusCode {
    let original_uri = extract_original_uri(&headers);
    let reason = extract_reason(&headers);

    let ip = match parse_real_ip(&headers) {
        Ok(ip) => ip,
        Err(reason_err) => {
            state.metrics.inc_rejected();
            warn!(reason = %reason_err, uri = %original_uri, "rejected ban signal with invalid X-Real-IP");
            return StatusCode::BAD_REQUEST;
        }
    };

    let requested_profile = headers
        .get(HEADER_PROFILE)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    process_ban_signal(
        &state,
        ip,
        requested_profile,
        reason.as_deref(),
        original_uri,
    )
}

async fn handle_unix_report(
    State(state): State<AppState>,
    payload: Result<Json<ReportRequest>, axum::extract::rejection::JsonRejection>,
) -> StatusCode {
    handle_report_payload(&state, payload)
}

async fn handle_tcp_report(
    State(tcp_state): State<ReportTcpState>,
    headers: HeaderMap,
    payload: Result<Json<ReportRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    if !verify_bearer_token(&headers, &tcp_state.bearer_token) {
        tcp_state.app.metrics.inc_rejected();
        warn!("rejected unauthenticated POST /v1/report request on TCP listener");
        return (
            StatusCode::UNAUTHORIZED,
            [(WWW_AUTHENTICATE, HeaderValue::from_static("Bearer"))],
        )
            .into_response();
    }

    handle_report_payload(&tcp_state.app, payload).into_response()
}

fn handle_report_payload(
    state: &AppState,
    payload: Result<Json<ReportRequest>, axum::extract::rejection::JsonRejection>,
) -> StatusCode {
    let Json(report) = match payload {
        Ok(json) => json,
        Err(err) => {
            state.metrics.inc_rejected();
            warn!(error = %err, "rejected POST /v1/report with invalid JSON payload");
            return StatusCode::BAD_REQUEST;
        }
    };

    let original_uri = report
        .uri
        .as_deref()
        .map(|u| sanitize_text(u, MAX_LOGGED_URI_LEN))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "-".to_string());

    let ip = match parse_ip_str(&report.ip) {
        Ok(ip) => ip,
        Err(reason_err) => {
            state.metrics.inc_rejected();
            warn!(reason = %reason_err, uri = %original_uri, "rejected POST /v1/report with invalid IP");
            return StatusCode::BAD_REQUEST;
        }
    };

    let requested_profile = report
        .profile
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let reason = report
        .reason
        .as_deref()
        .map(|r| sanitize_text(r, MAX_LOGGED_REASON_LEN))
        .filter(|s| !s.is_empty());

    process_ban_signal(
        state,
        ip,
        requested_profile,
        reason.as_deref(),
        original_uri,
    )
}

fn process_ban_signal(
    state: &AppState,
    ip: IpAddr,
    requested_profile: Option<&str>,
    reason: Option<&str>,
    original_uri: String,
) -> StatusCode {
    let logged_reason = reason.unwrap_or("-");

    if state.allowlist.is_allowed(ip) {
        state.metrics.inc_allowlisted();
        debug!(%ip, uri = %original_uri, reason = %logged_reason, "ignored ban signal for allowlisted IP");
        return StatusCode::NO_CONTENT;
    }

    if state.dedupe.is_in_cooldown(ip) {
        state.metrics.inc_deduplicated();
        debug!(%ip, uri = %original_uri, reason = %logged_reason, "suppressed duplicate ban signal within cooldown");
        return StatusCode::NO_CONTENT;
    }

    let uri_hint = if original_uri == "-" || original_uri == "<non-ascii>" {
        None
    } else {
        Some(original_uri.as_str())
    };

    let route_hint = match reason {
        Some(r) if state.policy.has_route(r) => Some(r),
        _ => uri_hint,
    };

    match state.policy.evaluate(ip, requested_profile, route_hint) {
        PolicyDecision::StrikeRecorded {
            profile,
            strikes,
            max_strikes,
        } => {
            debug!(
                %ip,
                %profile,
                strikes,
                max_strikes,
                uri = %original_uri,
                reason = %logged_reason,
                "recorded strike under threshold policy"
            );
        }
        PolicyDecision::Ban {
            profile,
            ttl,
            offense_count,
        } => {
            state.dedupe.record(ip);
            let entry = BanEntry { ip, ttl };

            match state.tx.try_send(entry) {
                Ok(()) => {
                    state.metrics.inc_queue_depth();
                    info!(
                        %ip,
                        %profile,
                        offense_count,
                        uri = %original_uri,
                        reason = %logged_reason,
                        ttl_secs = ttl.as_secs(),
                        "enqueued IP ban"
                    );
                    if let Some(ref wh_tx) = state.webhook_tx {
                        let alert = BanAlert {
                            ip,
                            ttl,
                            uri: original_uri,
                        };
                        if wh_tx.try_send(alert).is_err() {
                            debug!(%ip, "webhook alert channel full or closed; dropping alert");
                        }
                    }
                }
                Err(TrySendError::Full(_)) => {
                    warn!(%ip, %profile, uri = %original_uri, reason = %logged_reason, "ban worker channel full; dropping ban signal");
                }
                Err(TrySendError::Closed(_)) => {
                    error!(%ip, %profile, uri = %original_uri, reason = %logged_reason, "ban worker channel closed");
                }
            }
        }
    }

    StatusCode::NO_CONTENT
}

/// Strictly parses `X-Real-IP` into a normalized `std::net::IpAddr`.
pub fn parse_real_ip(headers: &HeaderMap) -> Result<IpAddr, &'static str> {
    let raw = headers
        .get(HEADER_REAL_IP)
        .ok_or("missing X-Real-IP header")?
        .to_str()
        .map_err(|_| "non-ASCII X-Real-IP header")?;

    parse_ip_str(raw)
}

/// Strictly parses a raw IP string into a normalized `std::net::IpAddr`.
pub fn parse_ip_str(raw: &str) -> Result<IpAddr, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty IP address");
    }

    let parsed: IpAddr = trimmed.parse().map_err(|_| "malformed IP address")?;
    Ok(normalize_ip(parsed))
}

fn sanitize_text(raw: &str, max_len: usize) -> String {
    raw.trim()
        .chars()
        .take(max_len)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Extracts `X-Original-URI` and sanitizes control characters for safe logging.
pub fn extract_original_uri(headers: &HeaderMap) -> String {
    let Some(val) = headers.get(HEADER_ORIGINAL_URI) else {
        return "-".to_string();
    };
    let Ok(raw) = val.to_str() else {
        return "<non-ascii>".to_string();
    };
    let sanitized = sanitize_text(raw, MAX_LOGGED_URI_LEN);
    if sanitized.is_empty() {
        "-".to_string()
    } else {
        sanitized
    }
}

/// Extracts optional `X-Snared-Reason` and sanitizes control characters for safe logging.
pub fn extract_reason(headers: &HeaderMap) -> Option<String> {
    let val = headers.get(HEADER_REASON)?;
    let raw = val.to_str().ok()?;
    let sanitized = sanitize_text(raw, MAX_LOGGED_REASON_LEN);
    if sanitized.is_empty() {
        None
    } else {
        Some(sanitized)
    }
}

/// Verifies `Authorization: Bearer <token>` using constant-time byte comparison.
pub fn verify_bearer_token(headers: &HeaderMap, expected: &str) -> bool {
    let Some(val) = headers.get(AUTHORIZATION) else {
        return false;
    };
    let Ok(raw) = val.to_str() else {
        return false;
    };
    let Some(provided) = raw.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(provided.as_bytes(), expected.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Binds a `UnixListener` at `path` and sets its Unix file mode (e.g. `0o660`).
///
/// Removes an existing stale socket file at `path` before binding, refusing to
/// overwrite a non-socket file.
pub fn bind_unix_socket(path: &Path, mode: u32) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() && !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
    }

    if let Ok(meta) = std::fs::symlink_metadata(path) {
        if meta.file_type().is_socket() {
            std::fs::remove_file(path)?;
        } else {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("refusing to overwrite non-socket path: {}", path.display()),
            ));
        }
    }

    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
    Ok(listener)
}

/// Serves the Axum router over `listener` until `shutdown` resolves, then
/// removes the Unix socket file.
pub async fn serve_unix<F>(
    listener: UnixListener,
    socket_path: PathBuf,
    app: Router,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let result = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await;

    if let Err(err) = std::fs::remove_file(&socket_path) {
        if err.kind() != io::ErrorKind::NotFound {
            warn!(path = %socket_path.display(), error = %err, "failed to remove Unix socket on shutdown");
        }
    }

    result
}

/// Serves the authenticated `POST /v1/report` router on a local TCP socket until `shutdown` resolves.
pub async fn serve_report_tcp<F>(addr: SocketAddr, app: Router, shutdown: F) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind(addr).await?;
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    #[test]
    fn strict_ip_header_parsing() {
        let mut h = HeaderMap::new();
        assert!(parse_real_ip(&h).is_err());

        h.insert(HEADER_REAL_IP, HeaderValue::from_static("203.0.113.5"));
        assert_eq!(
            parse_real_ip(&h).unwrap(),
            "203.0.113.5".parse::<IpAddr>().unwrap()
        );

        // Injection / comma-separated list / CIDR / port must all be rejected
        for bad in [
            "203.0.113.5, 198.51.100.1",
            "203.0.113.5; flush ruleset",
            "203.0.113.0/24",
            "203.0.113.5:443",
            "",
        ] {
            h.insert(HEADER_REAL_IP, HeaderValue::from_str(bad).unwrap());
            assert!(parse_real_ip(&h).is_err(), "expected rejection for {bad:?}");
        }
    }

    #[test]
    fn bearer_token_verification_is_strict() {
        let mut h = HeaderMap::new();
        assert!(!verify_bearer_token(&h, "secret123"));

        h.insert(AUTHORIZATION, HeaderValue::from_static("Basic secret123"));
        assert!(!verify_bearer_token(&h, "secret123"));

        h.insert(AUTHORIZATION, HeaderValue::from_static("Bearer wrong"));
        assert!(!verify_bearer_token(&h, "secret123"));

        h.insert(AUTHORIZATION, HeaderValue::from_static("Bearer secret123"));
        assert!(verify_bearer_token(&h, "secret123"));
    }

    #[test]
    fn extracts_and_sanitizes_reason_header() {
        let mut h = HeaderMap::new();
        assert_eq!(extract_reason(&h), None);

        h.insert(HEADER_REASON, HeaderValue::from_static("sqli_probe"));
        assert_eq!(extract_reason(&h).as_deref(), Some("sqli_probe"));
    }
}
