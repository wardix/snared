use std::io;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use tokio::sync::{mpsc, watch};
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

use snared::allowlist::Allowlist;
use snared::cli::{run_subcommand, Command};
use snared::config::{DaemonConfig, LogFormat, NftBackendKind, DEFAULT_CONFIG_PATH};
use snared::dedupe::DedupeCache;
use snared::metrics::{serve_metrics_tcp, serve_metrics_unix, Metrics};
use snared::netlink::NetlinkBackend;
use snared::nft::{FirewallBackend, NftCliBackend, NftTarget, SubprocessNftExecutor};
use snared::persistence::{
    restore_persisted_bans, run_periodic_snapshot_worker, snapshot_active_bans,
};
use snared::policy::PolicyEngine;
use snared::server::{
    bind_unix_socket, build_report_tcp_router, build_router, serve_report_tcp, serve_unix, AppState,
};
use snared::webhook::{run_webhook_worker, HttpWebhookTransport};
use snared::worker::{run_batch_worker, BatchWorkerConfig};

#[derive(Debug, Parser)]
#[command(
    name = "snared",
    version,
    about = "Ultra-lightweight local IP ban daemon for Linux (nftables)"
)]
struct Cli {
    /// Path to the TOML configuration file.
    #[arg(
        short,
        long,
        global = true,
        env = "SNARED_CONFIG",
        default_value = DEFAULT_CONFIG_PATH
    )]
    config: PathBuf,

    /// Validate the configuration file and exit without starting the daemon.
    #[arg(long)]
    check_config: bool,

    #[command(subcommand)]
    command: Option<Command>,
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    let config = match DaemonConfig::from_file(&cli.config) {
        Ok(cfg) => cfg,
        Err(err) => {
            eprintln!("error: {err}");
            return ExitCode::FAILURE;
        }
    };

    if cli.check_config {
        println!(
            "Configuration valid: {} (socket={}, mode={:04o}, backend={}, table=inet {}, chain={}, auto_bootstrap={}, metrics={}, webhook={}, persistence={}, report_api={}, profiles={}, allowlist={})",
            cli.config.display(),
            config.socket_path.display(),
            config.socket_mode,
            config.nft_backend,
            config.nft_table,
            config.nft_chain,
            config.nft_auto_bootstrap,
            config.metrics.enabled,
            config.webhook.enabled,
            config.persistence.enabled,
            config.report_api.enabled,
            config.policy.profiles.len(),
            config.allowlist.len(),
        );
        return ExitCode::SUCCESS;
    }

    if let Some(command) = cli.command {
        let executor = SubprocessNftExecutor::new(config.nft_binary.clone(), config.nft_timeout);
        let mut stdout = io::stdout();
        let mut stderr = io::stderr();
        return match run_subcommand(command, &config, &executor, &mut stdout, &mut stderr).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        };
    }

    init_tracing(&config);

    let backend: Arc<dyn FirewallBackend> = match config.nft_backend {
        NftBackendKind::Cli => Arc::new(NftCliBackend::new(
            config.nft_binary.clone(),
            config.nft_timeout,
        )),
        NftBackendKind::Netlink => Arc::new(NetlinkBackend::new(config.nft_timeout)),
    };

    let nft_target = NftTarget {
        table: config.nft_table.clone(),
        chain: config.nft_chain.clone(),
        set_v4: config.nft_set_v4.clone(),
        set_v6: config.nft_set_v6.clone(),
    };

    if config.nft_auto_bootstrap {
        if let Err(err) = backend.bootstrap(&nft_target).await {
            error!(
                backend = backend.name(),
                table = %nft_target.table,
                chain = %nft_target.chain,
                set_v4 = %nft_target.set_v4,
                set_v6 = %nft_target.set_v6,
                error = %err,
                "failed to auto-bootstrap nftables schema (set nftables.auto_bootstrap = false to manage schema externally)"
            );
            return ExitCode::FAILURE;
        }
        info!(
            backend = backend.name(),
            table = %nft_target.table,
            chain = %nft_target.chain,
            set_v4 = %nft_target.set_v4,
            set_v6 = %nft_target.set_v6,
            "nftables dual-stack schema bootstrapped"
        );
    } else {
        info!(
            backend = backend.name(),
            table = %nft_target.table,
            chain = %nft_target.chain,
            "nftables auto-bootstrap disabled; expecting externally managed schema"
        );
    }

    let allowlist = Arc::new(Allowlist::new(config.allowlist.clone()));
    let snapshot_executor = Arc::new(SubprocessNftExecutor::new(
        config.nft_binary.clone(),
        config.nft_timeout,
    ));

    if config.persistence.enabled {
        match restore_persisted_bans(
            backend.as_ref(),
            &nft_target,
            allowlist.as_ref(),
            &config.persistence.state_path,
            config.batch_max_size,
        )
        .await
        {
            Ok(stats) if stats.state_file_missing => {
                info!(
                    path = %config.persistence.state_path.display(),
                    "ban state persistence enabled; no existing state file found on startup"
                );
            }
            Ok(stats) => {
                info!(
                    path = %config.persistence.state_path.display(),
                    restored = stats.restored,
                    skipped_expired = stats.skipped_expired,
                    skipped_allowlisted = stats.skipped_allowlisted,
                    "restored persisted bans into nftables"
                );
            }
            Err(err) => {
                warn!(
                    path = %config.persistence.state_path.display(),
                    error = %err,
                    "failed to restore persisted ban state on startup; continuing with empty state"
                );
            }
        }
    }

    let listener = match bind_unix_socket(&config.socket_path, config.socket_mode) {
        Ok(listener) => listener,
        Err(err) => {
            error!(
                path = %config.socket_path.display(),
                mode = format_args!("{:04o}", config.socket_mode),
                error = %err,
                "failed to bind Unix domain socket"
            );
            return ExitCode::FAILURE;
        }
    };

    let metrics = Arc::new(Metrics::new());
    let (shutdown_tx, shutdown_rx) = watch::channel(false);

    // Optional Prometheus /metrics listener(s)
    let mut aux_handles = Vec::new();
    if config.metrics.enabled {
        if let Some(addr) = config.metrics.listen_addr {
            let m = Arc::clone(&metrics);
            let rx = shutdown_rx.clone();
            aux_handles.push(tokio::spawn(async move {
                info!(%addr, "Prometheus /metrics TCP listener started");
                if let Err(err) = serve_metrics_tcp(addr, m, wait_for_shutdown(rx)).await {
                    error!(%addr, error = %err, "Prometheus /metrics TCP server exited with error");
                }
            }));
        }
        if let Some(path) = config.metrics.socket_path.clone() {
            let m = Arc::clone(&metrics);
            let mode = config.metrics.socket_mode;
            let rx = shutdown_rx.clone();
            aux_handles.push(tokio::spawn(async move {
                info!(path = %path.display(), "Prometheus /metrics Unix socket listener started");
                if let Err(err) = serve_metrics_unix(path, mode, m, wait_for_shutdown(rx)).await {
                    error!(error = %err, "Prometheus /metrics Unix server exited with error");
                }
            }));
        }
    }

    // Optional rate-limited webhook worker
    let webhook_tx = if config.webhook.enabled {
        let (wh_tx, wh_rx) = mpsc::channel(config.webhook.channel_capacity);
        let wh_cfg = config.webhook.clone();
        let wh_metrics = Arc::clone(&metrics);
        let transport = Arc::new(HttpWebhookTransport);
        info!(
            provider = %wh_cfg.provider,
            rate_limit_max = wh_cfg.rate_limit_max,
            rate_limit_window_secs = wh_cfg.rate_limit_window.as_secs(),
            "webhook alert notifier enabled"
        );
        aux_handles.push(tokio::spawn(run_webhook_worker(
            wh_rx, wh_cfg, transport, wh_metrics,
        )));
        Some(wh_tx)
    } else {
        None
    };

    // Optional periodic ban state snapshot worker
    if config.persistence.enabled {
        if let Some(interval) = config.persistence.snapshot_interval {
            let exec = Arc::clone(&snapshot_executor);
            let target = nft_target.clone();
            let path = config.persistence.state_path.clone();
            let rx = shutdown_rx.clone();
            info!(
                path = %path.display(),
                interval_secs = interval.as_secs(),
                "periodic ban state snapshot worker enabled"
            );
            aux_handles.push(tokio::spawn(run_periodic_snapshot_worker(
                exec, target, path, interval, rx,
            )));
        }
    }

    info!(
        config = %cli.config.display(),
        socket = %config.socket_path.display(),
        mode = format_args!("{:04o}", config.socket_mode),
        backend = backend.name(),
        table = %config.nft_table,
        chain = %config.nft_chain,
        set_v4 = %config.nft_set_v4,
        set_v6 = %config.nft_set_v6,
        auto_bootstrap = config.nft_auto_bootstrap,
        metrics_enabled = config.metrics.enabled,
        webhook_enabled = config.webhook.enabled,
        persistence_enabled = config.persistence.enabled,
        report_api_enabled = config.report_api.enabled,
        default_profile = %config.policy.default_profile,
        profiles = config.policy.profiles.len(),
        ban_ttl_secs = config.ban_ttl.as_secs(),
        dedupe_cooldown_secs = config.dedupe_cooldown.as_secs(),
        allowlist_entries = config.allowlist.len(),
        "snared listening"
    );

    let (tx, rx) = mpsc::channel(config.channel_capacity);

    let worker_config = BatchWorkerConfig {
        max_batch_size: config.batch_max_size,
        flush_interval: config.batch_flush_interval,
        target: nft_target.clone(),
    };
    let worker_handle = tokio::spawn(run_batch_worker(
        rx,
        backend,
        worker_config,
        Arc::clone(&metrics),
    ));

    let state = AppState {
        allowlist,
        dedupe: Arc::new(DedupeCache::new(
            config.dedupe_cooldown,
            config.dedupe_max_entries,
        )),
        policy: Arc::new(PolicyEngine::new(config.policy, config.dedupe_max_entries)),
        metrics,
        tx,
        webhook_tx,
    };

    if config.report_api.enabled {
        let report_addr = config.report_api.listen_addr;
        let report_router = build_report_tcp_router(
            state.clone(),
            Arc::<str>::from(config.report_api.bearer_token.as_str()),
        );
        let rx = shutdown_rx.clone();
        aux_handles.push(tokio::spawn(async move {
            info!(%report_addr, "authenticated POST /v1/report TCP listener started");
            if let Err(err) =
                serve_report_tcp(report_addr, report_router, wait_for_shutdown(rx)).await
            {
                error!(%report_addr, error = %err, "report TCP server exited with error");
            }
        }));
    }

    let app = build_router(state);
    let serve_result = serve_unix(listener, config.socket_path, app, async move {
        shutdown_signal().await;
        let _ = shutdown_tx.send(true);
    })
    .await;

    // App router (holding `tx` and `webhook_tx`) is dropped when `serve_unix` returns,
    // allowing background workers to flush and exit cleanly.
    if let Err(err) = worker_handle.await {
        error!(error = %err, "batch worker task failed");
    }
    for handle in aux_handles {
        let _ = handle.await;
    }

    if config.persistence.enabled {
        match snapshot_active_bans(
            snapshot_executor.as_ref(),
            &nft_target,
            &config.persistence.state_path,
        )
        .await
        {
            Ok(stats) => {
                info!(
                    path = %config.persistence.state_path.display(),
                    saved = stats.saved,
                    skipped_no_expiry = stats.skipped_no_expiry,
                    "saved final ban state snapshot on shutdown"
                );
            }
            Err(err) => {
                error!(
                    path = %config.persistence.state_path.display(),
                    error = %err,
                    "failed to save ban state snapshot on shutdown"
                );
            }
        }
    }

    match serve_result {
        Ok(()) => {
            info!("snared shut down cleanly");
            ExitCode::SUCCESS
        }
        Err(err) => {
            error!(error = %err, "Unix socket server exited with error");
            ExitCode::FAILURE
        }
    }
}

async fn wait_for_shutdown(mut rx: watch::Receiver<bool>) {
    while !*rx.borrow() {
        if rx.changed().await.is_err() {
            break;
        }
    }
}

fn init_tracing(config: &DaemonConfig) {
    let default_directive = format!("snared={}", config.logging.level);
    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(default_directive));

    match config.logging.format {
        LogFormat::Pretty => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_target(false)
                .init();
        }
        LogFormat::Json => {
            tracing_subscriber::fmt()
                .with_env_filter(filter)
                .json()
                .with_target(false)
                .init();
        }
    }
}

async fn shutdown_signal() {
    let ctrl_c = async {
        if let Err(err) = tokio::signal::ctrl_c().await {
            error!(error = %err, "failed to install Ctrl+C handler");
        }
    };

    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut sigterm) => {
                sigterm.recv().await;
            }
            Err(err) => {
                error!(error = %err, "failed to install SIGTERM handler");
                std::future::pending::<()>().await;
            }
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => info!("received SIGINT, initiating graceful shutdown"),
        _ = terminate => info!("received SIGTERM, initiating graceful shutdown"),
    }
}
