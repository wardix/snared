use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http_body_util::Full;
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;
use tempfile::tempdir;
use tokio::net::{TcpListener, TcpStream, UnixStream};
use tokio::sync::{mpsc, oneshot};

use snared::allowlist::Allowlist;
use snared::config::DaemonConfig;
use snared::dedupe::DedupeCache;
use snared::metrics::Metrics;
use snared::nft::{BanEntry, FirewallBackend, NftError, NftTarget};
use snared::policy::PolicyEngine;
use snared::server::{
    bind_unix_socket, build_report_tcp_router, build_router, serve_unix, AppState,
};
use snared::worker::{run_batch_worker, BatchWorkerConfig};

#[derive(Default)]
struct RecordingBackend {
    entries: Mutex<Vec<BanEntry>>,
}

impl FirewallBackend for RecordingBackend {
    fn name(&self) -> &'static str {
        "recording"
    }

    fn bootstrap<'a>(
        &'a self,
        _target: &'a NftTarget,
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }

    fn ban_batch<'a>(
        &'a self,
        _target: &'a NftTarget,
        entries: &'a [BanEntry],
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
        self.entries.lock().unwrap().extend_from_slice(entries);
        Box::pin(async { Ok(()) })
    }

    fn unban_batch<'a>(
        &'a self,
        _target: &'a NftTarget,
        _ips: &'a [IpAddr],
    ) -> Pin<Box<dyn Future<Output = Result<(), NftError>> + Send + 'a>> {
        Box::pin(async { Ok(()) })
    }
}

async fn send_unix_request(socket_path: &std::path::Path, req: Request<Full<Bytes>>) -> StatusCode {
    let stream = UnixStream::connect(socket_path).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender.send_request(req).await.unwrap().status()
}

async fn send_tcp_request(addr: SocketAddr, req: Request<Full<Bytes>>) -> StatusCode {
    let stream = TcpStream::connect(addr).await.unwrap();
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http1::handshake(io).await.unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });
    sender.send_request(req).await.unwrap().status()
}

fn test_policy() -> PolicyEngine {
    let cfg = DaemonConfig::from_toml_str(
        r#"
[policy]
default_profile = "instant"

[policy.profiles.instant]
mode = "instant"
ban_ttl = "1h"

[policy.profiles.bruteforce]
mode = "threshold"
threshold = 2
window = "15m"
ban_ttl = "30m"

[policy.routes]
"/_honeypot_trap" = "instant"
"auth_failed" = "bruteforce"
"#,
    )
    .unwrap();
    PolicyEngine::new(cfg.policy, 1024)
}

#[tokio::test]
async fn unix_post_v1_report_and_x_accel_redirect_headers_work_end_to_end() {
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("snared.sock");
    let listener = bind_unix_socket(&socket_path, 0o660).unwrap();

    let backend = Arc::new(RecordingBackend::default());
    let metrics = Arc::new(Metrics::new());
    let (tx, rx) = mpsc::channel(64);
    let worker = tokio::spawn(run_batch_worker(
        rx,
        Arc::clone(&backend),
        BatchWorkerConfig {
            max_batch_size: 16,
            flush_interval: Duration::from_millis(20),
            target: NftTarget {
                table: "snared".to_string(),
                chain: "input".to_string(),
                set_v4: "blocked_v4".to_string(),
                set_v6: "blocked_v6".to_string(),
            },
        },
        Arc::clone(&metrics),
    ));

    let state = AppState {
        allowlist: Arc::new(Allowlist::new(Vec::new())),
        dedupe: Arc::new(DedupeCache::new(Duration::from_secs(60), 1024)),
        policy: Arc::new(test_policy()),
        metrics: Arc::clone(&metrics),
        tx,
        webhook_tx: None,
    };

    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let app = build_router(state);
    let server = tokio::spawn(serve_unix(listener, socket_path.clone(), app, async move {
        let _ = shutdown_rx.await;
    }));

    // 1. Invalid IP in JSON report -> 400 Bad Request
    let bad_req = Request::builder()
        .method("POST")
        .uri("/v1/report")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            r#"{"ip":"not-an-ip","reason":"auth_failed"}"#,
        )))
        .unwrap();
    assert_eq!(
        send_unix_request(&socket_path, bad_req).await,
        StatusCode::BAD_REQUEST
    );

    // 2. Threshold strike #1 via reason route mapping ("auth_failed" -> bruteforce, threshold=2)
    let strike1 = Request::builder()
        .method("POST")
        .uri("/v1/report")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            r#"{"ip":"203.0.113.50","reason":"auth_failed","uri":"/api/login"}"#,
        )))
        .unwrap();
    assert_eq!(
        send_unix_request(&socket_path, strike1).await,
        StatusCode::NO_CONTENT
    );
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert!(
        backend.entries.lock().unwrap().is_empty(),
        "single strike under threshold=2 should not ban yet"
    );

    // 3. Threshold strike #2 triggers ban with bruteforce TTL (30m = 1800s)
    let strike2 = Request::builder()
        .method("POST")
        .uri("/v1/report")
        .header("host", "localhost")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            r#"{"ip":"203.0.113.50","reason":"auth_failed","uri":"/api/login"}"#,
        )))
        .unwrap();
    assert_eq!(
        send_unix_request(&socket_path, strike2).await,
        StatusCode::NO_CONTENT
    );

    // 4. Proxy mirror / X-Accel-Redirect headers (X-Snared-Profile + X-Snared-Reason)
    let accel_req = Request::builder()
        .method("GET")
        .uri("/ban")
        .header("host", "localhost")
        .header("x-real-ip", "2001:db8::99")
        .header("x-original-uri", "/checkout?id=1'OR'1'='1")
        .header("x-snared-profile", "instant")
        .header("x-snared-reason", "sqli_probe")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(
        send_unix_request(&socket_path, accel_req).await,
        StatusCode::NO_CONTENT
    );

    let _ = shutdown_tx.send(());
    server.await.unwrap().unwrap();
    worker.await.unwrap();

    let entries = backend.entries.lock().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries.contains(&BanEntry {
        ip: "203.0.113.50".parse().unwrap(),
        ttl: Duration::from_secs(1800),
    }));
    assert!(entries.contains(&BanEntry {
        ip: "2001:db8::99".parse().unwrap(),
        ttl: Duration::from_secs(3600),
    }));
}

#[tokio::test]
async fn tcp_report_listener_enforces_bearer_auth_and_enqueues_valid_reports() {
    let backend = Arc::new(RecordingBackend::default());
    let metrics = Arc::new(Metrics::new());
    let (tx, rx) = mpsc::channel(64);
    let worker = tokio::spawn(run_batch_worker(
        rx,
        Arc::clone(&backend),
        BatchWorkerConfig {
            max_batch_size: 16,
            flush_interval: Duration::from_millis(20),
            target: NftTarget {
                table: "snared".to_string(),
                chain: "input".to_string(),
                set_v4: "blocked_v4".to_string(),
                set_v6: "blocked_v6".to_string(),
            },
        },
        Arc::clone(&metrics),
    ));

    let state = AppState {
        allowlist: Arc::new(Allowlist::new(Vec::new())),
        dedupe: Arc::new(DedupeCache::new(Duration::from_secs(60), 1024)),
        policy: Arc::new(test_policy()),
        metrics: Arc::clone(&metrics),
        tx,
        webhook_tx: None,
    };

    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = tcp_listener.local_addr().unwrap();
    let app = build_report_tcp_router(state, Arc::<str>::from("test-secret-token"));
    let (shutdown_tx, shutdown_rx) = oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        axum::serve(tcp_listener, app)
            .with_graceful_shutdown(async move {
                let _ = shutdown_rx.await;
            })
            .await
            .unwrap();
    });

    // Health check works without auth
    let health = Request::builder()
        .method("GET")
        .uri("/healthz")
        .header("host", "127.0.0.1")
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(send_tcp_request(addr, health).await, StatusCode::OK);

    // Missing Authorization header -> 401 Unauthorized
    let no_auth = Request::builder()
        .method("POST")
        .uri("/v1/report")
        .header("host", "127.0.0.1")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            r#"{"ip":"198.51.100.77","profile":"instant","reason":"tampered_token"}"#,
        )))
        .unwrap();
    assert_eq!(
        send_tcp_request(addr, no_auth).await,
        StatusCode::UNAUTHORIZED
    );

    // Wrong bearer token -> 401 Unauthorized
    let wrong_auth = Request::builder()
        .method("POST")
        .uri("/v1/report")
        .header("host", "127.0.0.1")
        .header("authorization", "Bearer wrong-token")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            r#"{"ip":"198.51.100.77","profile":"instant","reason":"tampered_token"}"#,
        )))
        .unwrap();
    assert_eq!(
        send_tcp_request(addr, wrong_auth).await,
        StatusCode::UNAUTHORIZED
    );

    // Valid bearer token -> 204 No Content and ban enqueued
    let valid_auth = Request::builder()
        .method("POST")
        .uri("/v1/report")
        .header("host", "127.0.0.1")
        .header("authorization", "Bearer test-secret-token")
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(
            r#"{"ip":"198.51.100.77","profile":"instant","reason":"tampered_token","uri":"/v1/checkout"}"#,
        )))
        .unwrap();
    assert_eq!(
        send_tcp_request(addr, valid_auth).await,
        StatusCode::NO_CONTENT
    );

    let _ = shutdown_tx.send(());
    server.await.unwrap();
    worker.await.unwrap();

    let entries = backend.entries.lock().unwrap();
    assert_eq!(
        *entries,
        vec![BanEntry {
            ip: "198.51.100.77".parse().unwrap(),
            ttl: Duration::from_secs(3600),
        }]
    );
}
