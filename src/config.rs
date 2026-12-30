use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use ipnet::IpNet;
use serde::Deserialize;

/// Default filesystem path for the TOML configuration file.
pub const DEFAULT_CONFIG_PATH: &str = "/etc/snared/config.toml";

/// Structured error returned when loading or validating `snared` configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    pub message: String,
}

impl ConfigError {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ConfigError {}

/// Firewall backend implementation under `[nftables]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NftBackendKind {
    #[default]
    Cli,
    Netlink,
}

impl fmt::Display for NftBackendKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cli => f.write_str("cli"),
            Self::Netlink => f.write_str("netlink"),
        }
    }
}

/// Supported log output formats under `[logging]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogFormat {
    #[default]
    Pretty,
    Json,
}

/// Supported webhook providers under `[webhook]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WebhookProvider {
    #[default]
    Discord,
    Telegram,
    Ntfy,
}

impl fmt::Display for WebhookProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Discord => f.write_str("discord"),
            Self::Telegram => f.write_str("telegram"),
            Self::Ntfy => f.write_str("ntfy"),
        }
    }
}

/// Validated `[metrics]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricsConfig {
    pub enabled: bool,
    pub listen_addr: Option<SocketAddr>,
    pub socket_path: Option<PathBuf>,
    pub socket_mode: u32,
}

impl Default for MetricsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: None,
            socket_path: None,
            socket_mode: 0o660,
        }
    }
}

/// Validated `[webhook]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WebhookConfig {
    pub enabled: bool,
    pub provider: WebhookProvider,
    pub url: String,
    pub chat_id: Option<String>,
    pub title: Option<String>,
    pub rate_limit_max: usize,
    pub rate_limit_window: Duration,
    pub timeout: Duration,
    pub channel_capacity: usize,
}

impl Default for WebhookConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: WebhookProvider::Discord,
            url: String::new(),
            chat_id: None,
            title: None,
            rate_limit_max: 10,
            rate_limit_window: Duration::from_secs(60),
            timeout: Duration::from_secs(5),
            channel_capacity: 256,
        }
    }
}

/// Supported ban enforcement modes for a policy profile under `[policy.profiles.<name>]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyMode {
    Instant,
    Threshold,
}

/// Validated ban policy profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyProfile {
    pub mode: PolicyMode,
    pub ban_ttl: Duration,
    pub threshold: Option<u32>,
    pub window: Option<Duration>,
    pub escalations: Vec<Duration>,
}

/// Validated `[policy]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyConfig {
    pub default_profile: String,
    pub profiles: BTreeMap<String, PolicyProfile>,
    pub routes: BTreeMap<String, String>,
}

impl PolicyConfig {
    /// Returns the default policy profile (guaranteed to exist after validation).
    pub fn default_ban_ttl(&self) -> Duration {
        self.profiles
            .get(&self.default_profile)
            .map(|p| p.ban_ttl)
            .unwrap_or(Duration::from_secs(3600))
    }
}

impl Default for PolicyConfig {
    fn default() -> Self {
        let mut profiles = BTreeMap::new();
        profiles.insert(
            "instant".to_string(),
            PolicyProfile {
                mode: PolicyMode::Instant,
                ban_ttl: Duration::from_secs(3600),
                threshold: None,
                window: None,
                escalations: Vec::new(),
            },
        );
        Self {
            default_profile: "instant".to_string(),
            profiles,
            routes: BTreeMap::new(),
        }
    }
}

/// Validated `[logging]` configuration section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggingConfig {
    pub level: String,
    pub format: LogFormat,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            format: LogFormat::Pretty,
        }
    }
}

/// Optional ban state persistence configuration (`[persistence]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistenceConfig {
    /// Whether persisting and restoring active bans across restarts is enabled.
    pub enabled: bool,
    /// Path to the JSON state snapshot file (default: `/var/lib/snared/state.json`).
    pub state_path: PathBuf,
    /// Optional periodic snapshot interval (`None` disables periodic snapshots;
    /// graceful shutdown snapshots still run when `enabled = true`).
    pub snapshot_interval: Option<Duration>,
}

impl Default for PersistenceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            state_path: PathBuf::from("/var/lib/snared/state.json"),
            snapshot_interval: Some(Duration::from_secs(300)),
        }
    }
}

/// Optional authenticated local TCP listener configuration (`[report_api]`) for `POST /v1/report`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportApiConfig {
    /// Whether the local TCP `POST /v1/report` listener is enabled.
    pub enabled: bool,
    /// Local TCP bind address (default: `127.0.0.1:9107`).
    pub listen_addr: SocketAddr,
    /// Shared secret required in `Authorization: Bearer <token>` when `enabled = true`.
    pub bearer_token: String,
}

impl Default for ReportApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: SocketAddr::from(([127, 0, 0, 1], 9107)),
            bearer_token: String::new(),
        }
    }
}

/// Validated runtime configuration for the `snared` daemon.
#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Path to the Unix domain socket listener.
    pub socket_path: PathBuf,
    /// File mode bits applied to the Unix domain socket (default: `0o660`).
    pub socket_mode: u32,
    /// Default TTL for banned IPs in nftables sets (derived from `policy.default_profile`).
    pub ban_ttl: Duration,
    /// Cooldown window for suppressing repeated ban signals for the same IP.
    pub dedupe_cooldown: Duration,
    /// Maximum number of IPs tracked in the in-memory deduplication cache.
    pub dedupe_max_entries: usize,
    /// Capacity of the bounded `mpsc` queue between the HTTP server and worker.
    pub channel_capacity: usize,
    /// Maximum number of ban entries flushed in a single `nft -f -` transaction.
    pub batch_max_size: usize,
    /// Maximum time to wait before flushing a partial batch.
    pub batch_flush_interval: Duration,
    /// Firewall backend implementation (`cli` or `netlink`).
    pub nft_backend: NftBackendKind,
    /// Path or binary name for the `nft` executable.
    pub nft_binary: PathBuf,
    /// Timeout for each `nft -f -` subprocess invocation.
    pub nft_timeout: Duration,
    /// Name of the `inet` nftables table (default: `snared`).
    pub nft_table: String,
    /// Name of the `input` hook chain inside the `inet` table (default: `input`).
    pub nft_chain: String,
    /// Name of the IPv4 timeout set (default: `blocked_v4`).
    pub nft_set_v4: String,
    /// Name of the IPv6 timeout set (default: `blocked_v6`).
    pub nft_set_v6: String,
    /// Whether to idempotently create the nftables table, chain, and sets on startup.
    pub nft_auto_bootstrap: bool,
    /// Additional CIDR ranges exempt from banning (loopback is always allowed).
    pub allowlist: Vec<IpNet>,
    /// Validated ban policies and route-to-profile mappings.
    pub policy: PolicyConfig,
    /// Logging level and output format.
    pub logging: LoggingConfig,
    /// Optional Prometheus `/metrics` endpoint configuration.
    pub metrics: MetricsConfig,
    /// Optional rate-limited webhook alert notifier configuration.
    pub webhook: WebhookConfig,
    /// Optional ban state persistence across restarts.
    pub persistence: PersistenceConfig,
    /// Optional authenticated local TCP listener for `POST /v1/report`.
    pub report_api: ReportApiConfig,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        let policy = PolicyConfig::default();
        let ban_ttl = policy.default_ban_ttl();
        Self {
            socket_path: PathBuf::from("/run/snared/snared.sock"),
            socket_mode: 0o660,
            ban_ttl,
            dedupe_cooldown: Duration::from_secs(30),
            dedupe_max_entries: 100_000,
            channel_capacity: 4096,
            batch_max_size: 128,
            batch_flush_interval: Duration::from_millis(100),
            nft_backend: NftBackendKind::Cli,
            nft_binary: PathBuf::from("nft"),
            nft_timeout: Duration::from_secs(5),
            nft_table: "snared".to_string(),
            nft_chain: "input".to_string(),
            nft_set_v4: "blocked_v4".to_string(),
            nft_set_v6: "blocked_v6".to_string(),
            nft_auto_bootstrap: true,
            allowlist: Vec::new(),
            policy,
            logging: LoggingConfig::default(),
            metrics: MetricsConfig::default(),
            webhook: WebhookConfig::default(),
            persistence: PersistenceConfig::default(),
            report_api: ReportApiConfig::default(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawConfig {
    server: RawServerConfig,
    nftables: RawNftablesConfig,
    policy: RawPolicyConfig,
    allowlist: RawAllowlistConfig,
    logging: RawLoggingConfig,
    metrics: RawMetricsConfig,
    webhook: RawWebhookConfig,
    persistence: RawPersistenceConfig,
    report_api: RawReportApiConfig,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawServerConfig {
    socket_path: PathBuf,
    socket_mode: String,
    channel_capacity: usize,
    dedupe_cooldown: String,
    dedupe_max_entries: usize,
}

impl Default for RawServerConfig {
    fn default() -> Self {
        Self {
            socket_path: PathBuf::from("/run/snared/snared.sock"),
            socket_mode: "0660".to_string(),
            channel_capacity: 4096,
            dedupe_cooldown: "30s".to_string(),
            dedupe_max_entries: 100_000,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawNftablesConfig {
    backend: NftBackendKind,
    binary: PathBuf,
    auto_bootstrap: bool,
    table: String,
    chain: String,
    set_v4: String,
    set_v6: String,
    batch_max_size: usize,
    batch_flush_interval: String,
    timeout: String,
}

impl Default for RawNftablesConfig {
    fn default() -> Self {
        Self {
            backend: NftBackendKind::Cli,
            binary: PathBuf::from("nft"),
            auto_bootstrap: true,
            table: "snared".to_string(),
            chain: "input".to_string(),
            set_v4: "blocked_v4".to_string(),
            set_v6: "blocked_v6".to_string(),
            batch_max_size: 128,
            batch_flush_interval: "100ms".to_string(),
            timeout: "5s".to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawPolicyConfig {
    default_profile: String,
    profiles: BTreeMap<String, RawPolicyProfile>,
    routes: BTreeMap<String, String>,
}

impl Default for RawPolicyConfig {
    fn default() -> Self {
        Self {
            default_profile: "instant".to_string(),
            profiles: BTreeMap::new(),
            routes: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicyProfile {
    mode: PolicyMode,
    ban_ttl: String,
    #[serde(alias = "max_strikes")]
    threshold: Option<u32>,
    window: Option<String>,
    window_secs: Option<u64>,
    #[serde(default)]
    escalations: Vec<String>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawAllowlistConfig {
    cidrs: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawLoggingConfig {
    level: String,
    format: String,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawMetricsConfig {
    enabled: bool,
    listen_addr: Option<String>,
    socket_path: Option<PathBuf>,
    socket_mode: String,
}

impl Default for RawMetricsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: None,
            socket_path: None,
            socket_mode: "0660".to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawWebhookConfig {
    enabled: bool,
    provider: WebhookProvider,
    url: String,
    chat_id: Option<String>,
    title: Option<String>,
    rate_limit_max: usize,
    rate_limit_window: String,
    timeout: String,
    channel_capacity: usize,
}

impl Default for RawWebhookConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            provider: WebhookProvider::Discord,
            url: String::new(),
            chat_id: None,
            title: None,
            rate_limit_max: 10,
            rate_limit_window: "60s".to_string(),
            timeout: "5s".to_string(),
            channel_capacity: 256,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawPersistenceConfig {
    enabled: bool,
    state_path: PathBuf,
    snapshot_interval: String,
}

impl Default for RawPersistenceConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            state_path: PathBuf::from("/var/lib/snared/state.json"),
            snapshot_interval: "5m".to_string(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawReportApiConfig {
    enabled: bool,
    listen_addr: String,
    bearer_token: String,
}

impl Default for RawReportApiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen_addr: "127.0.0.1:9107".to_string(),
            bearer_token: String::new(),
        }
    }
}

impl Default for RawLoggingConfig {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            format: "pretty".to_string(),
        }
    }
}

impl DaemonConfig {
    /// Loads and validates a TOML configuration file from `path`.
    pub fn from_file(path: &Path) -> Result<Self, ConfigError> {
        let content = std::fs::read_to_string(path).map_err(|err| {
            ConfigError::new(format!(
                "failed to read config file '{}': {err}",
                path.display()
            ))
        })?;
        Self::from_toml_str(&content).map_err(|err| {
            ConfigError::new(format!(
                "invalid configuration in '{}': {err}",
                path.display()
            ))
        })
    }

    /// Parses and validates a TOML configuration string.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig = toml::from_str(input)
            .map_err(|err| ConfigError::new(format!("TOML parse error: {err}")))?;

        Self::validate_raw(raw)
    }

    fn validate_raw(raw: RawConfig) -> Result<Self, ConfigError> {
        // [server]
        if raw.server.socket_path.as_os_str().is_empty() {
            return Err(ConfigError::new("server.socket_path must not be empty"));
        }
        let socket_mode = parse_socket_mode(&raw.server.socket_mode)?;
        if raw.server.channel_capacity == 0 {
            return Err(ConfigError::new(
                "server.channel_capacity must be greater than 0",
            ));
        }
        let dedupe_cooldown =
            parse_duration("server.dedupe_cooldown", &raw.server.dedupe_cooldown)?;
        if raw.server.dedupe_max_entries == 0 {
            return Err(ConfigError::new(
                "server.dedupe_max_entries must be greater than 0",
            ));
        }

        // [nftables]
        if raw.nftables.binary.as_os_str().is_empty() {
            return Err(ConfigError::new("nftables.binary must not be empty"));
        }
        let nft_table = validate_nft_identifier("nftables.table", &raw.nftables.table)?;
        let nft_chain = validate_nft_identifier("nftables.chain", &raw.nftables.chain)?;
        let nft_set_v4 = validate_nft_identifier("nftables.set_v4", &raw.nftables.set_v4)?;
        let nft_set_v6 = validate_nft_identifier("nftables.set_v6", &raw.nftables.set_v6)?;
        if raw.nftables.batch_max_size == 0 {
            return Err(ConfigError::new(
                "nftables.batch_max_size must be greater than 0",
            ));
        }
        let batch_flush_interval = parse_nonzero_duration(
            "nftables.batch_flush_interval",
            &raw.nftables.batch_flush_interval,
        )?;
        let nft_timeout = parse_nonzero_duration("nftables.timeout", &raw.nftables.timeout)?;

        // [policy]
        let policy = validate_policy(raw.policy)?;
        let ban_ttl = policy.default_ban_ttl();

        // [allowlist]
        let mut allowlist = Vec::with_capacity(raw.allowlist.cidrs.len());
        for (idx, entry) in raw.allowlist.cidrs.iter().enumerate() {
            allowlist.push(parse_cidr_entry(idx, entry)?);
        }

        // [logging]
        let logging = validate_logging(raw.logging)?;

        // [metrics]
        let metrics = validate_metrics(raw.metrics)?;

        // [webhook]
        let webhook = validate_webhook(raw.webhook)?;

        // [persistence]
        let persistence = validate_persistence(raw.persistence)?;

        // [report_api]
        let report_api = validate_report_api(raw.report_api)?;

        Ok(Self {
            socket_path: raw.server.socket_path,
            socket_mode,
            ban_ttl,
            dedupe_cooldown,
            dedupe_max_entries: raw.server.dedupe_max_entries,
            channel_capacity: raw.server.channel_capacity,
            batch_max_size: raw.nftables.batch_max_size,
            batch_flush_interval,
            nft_backend: raw.nftables.backend,
            nft_binary: raw.nftables.binary,
            nft_timeout,
            nft_table,
            nft_chain,
            nft_set_v4,
            nft_set_v6,
            nft_auto_bootstrap: raw.nftables.auto_bootstrap,
            allowlist,
            policy,
            logging,
            metrics,
            webhook,
            persistence,
            report_api,
        })
    }
}

fn validate_policy(raw: RawPolicyConfig) -> Result<PolicyConfig, ConfigError> {
    let default_profile = raw.default_profile.trim().to_string();
    if default_profile.is_empty() {
        return Err(ConfigError::new("policy.default_profile must not be empty"));
    }

    let mut profiles = BTreeMap::new();
    if raw.profiles.is_empty() {
        profiles.insert(
            "instant".to_string(),
            PolicyProfile {
                mode: PolicyMode::Instant,
                ban_ttl: Duration::from_secs(3600),
                threshold: None,
                window: None,
                escalations: Vec::new(),
            },
        );
    } else {
        for (name, profile) in raw.profiles {
            let trimmed_name = name.trim();
            if trimmed_name.is_empty() {
                return Err(ConfigError::new(
                    "policy.profiles contains an empty profile name",
                ));
            }
            let ban_ttl = parse_min_one_sec_duration(
                &format!("policy.profiles.{trimmed_name}.ban_ttl"),
                &profile.ban_ttl,
            )?;

            let (threshold, window) = match profile.mode {
                PolicyMode::Instant => {
                    if profile.threshold.is_some()
                        || profile.window.is_some()
                        || profile.window_secs.is_some()
                    {
                        return Err(ConfigError::new(format!(
                            "policy.profiles.{trimmed_name}: 'threshold'/'max_strikes' and 'window'/'window_secs' are only valid when mode = \"threshold\""
                        )));
                    }
                    (None, None)
                }
                PolicyMode::Threshold => {
                    let threshold = profile.threshold.ok_or_else(|| {
                        ConfigError::new(format!(
                            "policy.profiles.{trimmed_name}.threshold is required when mode = \"threshold\""
                        ))
                    })?;
                    if threshold == 0 {
                        return Err(ConfigError::new(format!(
                            "policy.profiles.{trimmed_name}.threshold must be at least 1"
                        )));
                    }
                    let window = match (profile.window.as_deref(), profile.window_secs) {
                        (Some(_), Some(_)) => {
                            return Err(ConfigError::new(format!(
                                "policy.profiles.{trimmed_name}: specify either 'window' or 'window_secs', not both"
                            )));
                        }
                        (Some(raw_window), None) => parse_nonzero_duration(
                            &format!("policy.profiles.{trimmed_name}.window"),
                            raw_window,
                        )?,
                        (None, Some(0)) => {
                            return Err(ConfigError::new(format!(
                                "policy.profiles.{trimmed_name}.window_secs must be greater than 0"
                            )));
                        }
                        (None, Some(secs)) => Duration::from_secs(secs),
                        (None, None) => {
                            return Err(ConfigError::new(format!(
                                "policy.profiles.{trimmed_name}.window (or window_secs) is required when mode = \"threshold\""
                            )));
                        }
                    };
                    (Some(threshold), Some(window))
                }
            };

            let mut escalations = Vec::with_capacity(profile.escalations.len());
            for (idx, dur_str) in profile.escalations.iter().enumerate() {
                let dur = parse_min_one_sec_duration(
                    &format!("policy.profiles.{trimmed_name}.escalations[{idx}]"),
                    dur_str,
                )?;
                escalations.push(dur);
            }

            profiles.insert(
                trimmed_name.to_string(),
                PolicyProfile {
                    mode: profile.mode,
                    ban_ttl,
                    threshold,
                    window,
                    escalations,
                },
            );
        }
    }

    if !profiles.contains_key(&default_profile) {
        let available: Vec<&str> = profiles.keys().map(String::as_str).collect();
        return Err(ConfigError::new(format!(
            "policy.default_profile references unknown profile '{default_profile}' (defined profiles: {})",
            available.join(", ")
        )));
    }

    let mut routes = BTreeMap::new();
    for (route, profile_name) in raw.routes {
        let trimmed_route = route.trim();
        if trimmed_route.is_empty() {
            return Err(ConfigError::new(
                "policy.routes contains an empty route key",
            ));
        }
        let trimmed_profile = profile_name.trim();
        if !profiles.contains_key(trimmed_profile) {
            let available: Vec<&str> = profiles.keys().map(String::as_str).collect();
            return Err(ConfigError::new(format!(
                "policy.routes['{trimmed_route}'] references unknown profile '{trimmed_profile}' (defined profiles: {})",
                available.join(", ")
            )));
        }
        routes.insert(trimmed_route.to_string(), trimmed_profile.to_string());
    }

    Ok(PolicyConfig {
        default_profile,
        profiles,
        routes,
    })
}

fn validate_logging(raw: RawLoggingConfig) -> Result<LoggingConfig, ConfigError> {
    let level = raw.level.trim().to_ascii_lowercase();
    match level.as_str() {
        "trace" | "debug" | "info" | "warn" | "error" => {}
        _ => {
            return Err(ConfigError::new(format!(
                "invalid logging.level '{}': expected one of trace, debug, info, warn, error",
                raw.level
            )));
        }
    }

    let format = match raw.format.trim().to_ascii_lowercase().as_str() {
        "pretty" => LogFormat::Pretty,
        "json" => LogFormat::Json,
        _ => {
            return Err(ConfigError::new(format!(
                "invalid logging.format '{}': expected 'pretty' or 'json'",
                raw.format
            )));
        }
    };

    Ok(LoggingConfig { level, format })
}

fn validate_persistence(raw: RawPersistenceConfig) -> Result<PersistenceConfig, ConfigError> {
    if raw.state_path.as_os_str().is_empty() {
        return Err(ConfigError::new("persistence.state_path must not be empty"));
    }

    let trimmed = raw.snapshot_interval.trim();
    let snapshot_interval = if trimmed.is_empty() || trimmed == "0" || trimmed == "0s" {
        None
    } else {
        let dur = parse_duration("persistence.snapshot_interval", trimmed)?;
        if dur.is_zero() {
            None
        } else if dur < Duration::from_secs(1) {
            return Err(ConfigError::new(
                "persistence.snapshot_interval must be at least 1s (or \"0s\" to disable periodic snapshots)",
            ));
        } else {
            Some(dur)
        }
    };

    Ok(PersistenceConfig {
        enabled: raw.enabled,
        state_path: raw.state_path,
        snapshot_interval,
    })
}

fn validate_report_api(raw: RawReportApiConfig) -> Result<ReportApiConfig, ConfigError> {
    let listen_addr: SocketAddr = raw.listen_addr.trim().parse().map_err(|err| {
        ConfigError::new(format!(
            "invalid report_api.listen_addr '{}': {err}",
            raw.listen_addr
        ))
    })?;

    let token = if raw.bearer_token.trim().is_empty() {
        std::env::var("SNARED_REPORT_TOKEN").unwrap_or_default()
    } else {
        raw.bearer_token
    };
    let bearer_token = token.trim().to_string();

    if raw.enabled && bearer_token.is_empty() {
        return Err(ConfigError::new(
            "report_api.bearer_token (or SNARED_REPORT_TOKEN) must be set when report_api.enabled = true",
        ));
    }

    Ok(ReportApiConfig {
        enabled: raw.enabled,
        listen_addr,
        bearer_token,
    })
}

/// Parses an octal Unix socket permission mode (e.g. `"0660"`, `"660"`, `"0o660"`).
pub fn parse_socket_mode(raw: &str) -> Result<u32, ConfigError> {
    let trimmed = raw.trim();
    let octal = trimmed
        .strip_prefix("0o")
        .or_else(|| trimmed.strip_prefix("0O"))
        .unwrap_or(trimmed);

    if octal.is_empty() || octal.len() > 4 || !octal.chars().all(|c| ('0'..='7').contains(&c)) {
        return Err(ConfigError::new(format!(
            "invalid server.socket_mode '{raw}': expected octal mode between 0000 and 0777 (e.g. \"0660\")"
        )));
    }

    let mode = u32::from_str_radix(octal, 8)
        .map_err(|err| ConfigError::new(format!("invalid server.socket_mode '{raw}': {err}")))?;

    if mode > 0o777 {
        return Err(ConfigError::new(format!(
            "invalid server.socket_mode '{raw}': mode must not exceed 0777"
        )));
    }

    Ok(mode)
}

/// Parses a human-readable duration string such as `"100ms"`, `"30s"`, `"15m"`, `"24h"`, `"7d"`, `"1w"`,
/// or compound values like `"1h30m"`.
pub fn parse_duration(field: &str, raw: &str) -> Result<Duration, ConfigError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(ConfigError::new(format!(
            "invalid {field} '{raw}': duration must not be empty"
        )));
    }

    let bytes = s.as_bytes();
    let mut i = 0;
    let mut total_ms: u128 = 0;

    while i < bytes.len() {
        let num_start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == num_start {
            return Err(ConfigError::new(format!(
                "invalid {field} '{raw}': expected integer followed by unit (ms, s, m, h, d, w)"
            )));
        }
        let value: u128 = s[num_start..i].parse().map_err(|_| {
            ConfigError::new(format!("invalid {field} '{raw}': numeric value overflow"))
        })?;

        let unit_start = i;
        while i < bytes.len() && bytes[i].is_ascii_alphabetic() {
            i += 1;
        }
        let unit = &s[unit_start..i];
        let multiplier_ms: u128 = match unit {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            "w" => 604_800_000,
            _ => {
                return Err(ConfigError::new(format!(
                    "invalid {field} '{raw}': unsupported unit '{unit}' (expected ms, s, m, h, d, w)"
                )));
            }
        };

        let part_ms = value.checked_mul(multiplier_ms).ok_or_else(|| {
            ConfigError::new(format!("invalid {field} '{raw}': duration overflow"))
        })?;
        total_ms = total_ms.checked_add(part_ms).ok_or_else(|| {
            ConfigError::new(format!("invalid {field} '{raw}': duration overflow"))
        })?;
    }

    let total_ms_u64 = u64::try_from(total_ms).map_err(|_| {
        ConfigError::new(format!(
            "invalid {field} '{raw}': duration exceeds supported range"
        ))
    })?;

    Ok(Duration::from_millis(total_ms_u64))
}

fn parse_nonzero_duration(field: &str, raw: &str) -> Result<Duration, ConfigError> {
    let dur = parse_duration(field, raw)?;
    if dur.is_zero() {
        return Err(ConfigError::new(format!(
            "invalid {field} '{raw}': duration must be greater than 0"
        )));
    }
    Ok(dur)
}

fn parse_min_one_sec_duration(field: &str, raw: &str) -> Result<Duration, ConfigError> {
    let dur = parse_duration(field, raw)?;
    if dur < Duration::from_secs(1) {
        return Err(ConfigError::new(format!(
            "invalid {field} '{raw}': ban duration must be at least 1s"
        )));
    }
    Ok(dur)
}

fn parse_cidr_entry(idx: usize, raw: &str) -> Result<IpNet, ConfigError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ConfigError::new(format!(
            "invalid allowlist.cidrs[{idx}]: entry must not be empty"
        )));
    }
    if let Ok(net) = trimmed.parse::<IpNet>() {
        return Ok(net);
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    Err(ConfigError::new(format!(
        "invalid allowlist.cidrs[{idx}] '{raw}': expected valid IPv4/IPv6 CIDR (e.g. \"10.0.0.0/8\") or IP address"
    )))
}

/// Validates an nftables table, chain, or set identifier to prevent script injection.
pub fn validate_nft_identifier(field: &str, value: &str) -> Result<String, ConfigError> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(ConfigError::new(format!(
            "invalid {field} '{value}': must be non-empty ASCII alphanumeric, '_' or '-'"
        )));
    }
    Ok(trimmed.to_string())
}

fn validate_metrics(raw: RawMetricsConfig) -> Result<MetricsConfig, ConfigError> {
    let socket_mode = parse_socket_mode(&raw.socket_mode)?;
    let mut listen_addr = match raw.listen_addr {
        Some(raw_addr) => {
            let trimmed = raw_addr.trim();
            if trimmed.is_empty() {
                None
            } else {
                let parsed: SocketAddr = trimmed.parse().map_err(|_| {
                    ConfigError::new(format!(
                        "invalid metrics.listen_addr '{trimmed}': expected host:port (e.g. 127.0.0.1:9108)"
                    ))
                })?;
                Some(parsed)
            }
        }
        None => None,
    };

    let socket_path = raw.socket_path.filter(|p| !p.as_os_str().is_empty());

    if raw.enabled && listen_addr.is_none() && socket_path.is_none() {
        listen_addr = Some("127.0.0.1:9108".parse().expect("valid default socket addr"));
    }

    Ok(MetricsConfig {
        enabled: raw.enabled,
        listen_addr,
        socket_path,
        socket_mode,
    })
}

fn validate_webhook(raw: RawWebhookConfig) -> Result<WebhookConfig, ConfigError> {
    if raw.rate_limit_max == 0 {
        return Err(ConfigError::new(
            "webhook.rate_limit_max must be greater than 0",
        ));
    }
    if raw.channel_capacity == 0 {
        return Err(ConfigError::new(
            "webhook.channel_capacity must be greater than 0",
        ));
    }
    let rate_limit_window =
        parse_nonzero_duration("webhook.rate_limit_window", &raw.rate_limit_window)?;
    let timeout = parse_nonzero_duration("webhook.timeout", &raw.timeout)?;

    let url = raw.url.trim().to_string();
    let chat_id = raw
        .chat_id
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let title = raw
        .title
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if raw.enabled {
        if !(url.starts_with("http://") || url.starts_with("https://")) {
            return Err(ConfigError::new(
                "webhook.url must start with http:// or https:// when webhook.enabled = true",
            ));
        }
        if raw.provider == WebhookProvider::Telegram && chat_id.is_none() {
            return Err(ConfigError::new(
                "webhook.chat_id is required when webhook.provider = 'telegram'",
            ));
        }
    }

    Ok(WebhookConfig {
        enabled: raw.enabled,
        provider: raw.provider,
        url,
        chat_id,
        title,
        rate_limit_max: raw.rate_limit_max,
        rate_limit_window,
        timeout,
        channel_capacity: raw.channel_capacity,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_duration_units_and_compound_values() {
        assert_eq!(
            parse_duration("d", "100ms").unwrap(),
            Duration::from_millis(100)
        );
        assert_eq!(parse_duration("d", "30s").unwrap(), Duration::from_secs(30));
        assert_eq!(
            parse_duration("d", "15m").unwrap(),
            Duration::from_secs(900)
        );
        assert_eq!(
            parse_duration("d", "24h").unwrap(),
            Duration::from_secs(86_400)
        );
        assert_eq!(
            parse_duration("d", "7d").unwrap(),
            Duration::from_secs(604_800)
        );
        assert_eq!(
            parse_duration("d", "1w").unwrap(),
            Duration::from_secs(604_800)
        );
        assert_eq!(
            parse_duration("d", "1h30m").unwrap(),
            Duration::from_secs(5400)
        );

        assert!(parse_duration("d", "").is_err());
        assert!(parse_duration("d", "15").is_err());
        assert!(parse_duration("d", "10x").is_err());
        assert!(parse_duration("d", "-5m").is_err());
    }

    #[test]
    fn validates_socket_mode_octal() {
        assert_eq!(parse_socket_mode("0660").unwrap(), 0o660);
        assert_eq!(parse_socket_mode("600").unwrap(), 0o600);
        assert_eq!(parse_socket_mode("0o640").unwrap(), 0o640);

        assert!(parse_socket_mode("").is_err());
        assert!(parse_socket_mode("0888").is_err());
        assert!(parse_socket_mode("1777").is_err());
        assert!(parse_socket_mode("rwxr-xr-x").is_err());
    }

    #[test]
    fn parses_example_config_cleanly() {
        let example = include_str!("../config.example.toml");
        let cfg = DaemonConfig::from_toml_str(example).unwrap();

        assert_eq!(cfg.socket_path, PathBuf::from("/run/snared/snared.sock"));
        assert_eq!(cfg.socket_mode, 0o660);
        assert_eq!(cfg.ban_ttl, Duration::from_secs(86_400));
        assert_eq!(cfg.dedupe_cooldown, Duration::from_secs(30));
        assert_eq!(cfg.batch_flush_interval, Duration::from_millis(100));
        assert!(cfg.nft_auto_bootstrap);
        assert_eq!(cfg.nft_table, "snared");
        assert_eq!(cfg.nft_chain, "input");
        assert_eq!(cfg.allowlist.len(), 3);
        assert_eq!(cfg.policy.default_profile, "instant");
        assert_eq!(cfg.policy.profiles.len(), 2);
        assert_eq!(
            cfg.policy.routes.get("/_honeypot_trap").map(String::as_str),
            Some("instant")
        );
        assert_eq!(cfg.logging.level, "info");
        assert_eq!(cfg.logging.format, LogFormat::Pretty);
    }

    #[test]
    fn parses_nftables_auto_bootstrap_and_chain_in_toml() {
        let defaults = DaemonConfig::from_toml_str("").unwrap();
        assert!(defaults.nft_auto_bootstrap);
        assert_eq!(defaults.nft_chain, "input");

        let custom = DaemonConfig::from_toml_str(
            r#"
[nftables]
auto_bootstrap = false
chain = "snared_input"
"#,
        )
        .unwrap();
        assert!(!custom.nft_auto_bootstrap);
        assert_eq!(custom.nft_chain, "snared_input");

        let bad_chain = DaemonConfig::from_toml_str(
            r#"
[nftables]
chain = "input; flush ruleset"
"#,
        )
        .unwrap_err();
        assert!(bad_chain.to_string().contains("nftables.chain"));
    }

    #[test]
    fn rejects_invalid_cidr_profile_ref_and_unknown_fields() {
        let bad_cidr = r#"
[allowlist]
cidrs = ["not-a-cidr"]
"#;
        let err = DaemonConfig::from_toml_str(bad_cidr).unwrap_err();
        assert!(err.to_string().contains("allowlist.cidrs[0]"));

        let bad_default_profile = r#"
[policy]
default_profile = "missing"
"#;
        let err = DaemonConfig::from_toml_str(bad_default_profile).unwrap_err();
        assert!(err.to_string().contains("unknown profile 'missing'"));

        let bad_route_profile = r#"
[policy]
default_profile = "instant"

[policy.profiles.instant]
mode = "instant"
ban_ttl = "1h"

[policy.routes]
"/_trap" = "ghost"
"#;
        let err = DaemonConfig::from_toml_str(bad_route_profile).unwrap_err();
        assert!(err.to_string().contains("unknown profile 'ghost'"));

        let bad_threshold = r#"
[policy]
default_profile = "strict"

[policy.profiles.strict]
mode = "threshold"
ban_ttl = "15m"
"#;
        let err = DaemonConfig::from_toml_str(bad_threshold).unwrap_err();
        assert!(err.to_string().contains("threshold is required"));

        let unknown_field = r#"
[server]
unknown_option = true
"#;
        assert!(DaemonConfig::from_toml_str(unknown_field).is_err());
    }

    #[test]
    fn rejects_invalid_nft_identifiers() {
        assert!(validate_nft_identifier("table", "snared").is_ok());
        assert!(validate_nft_identifier("set", "blocked_v4").is_ok());
        assert!(validate_nft_identifier("table", "snared; flush ruleset").is_err());
        assert!(validate_nft_identifier("table", "").is_err());
    }

    #[test]
    fn supports_max_strikes_and_window_secs_aliases() {
        let cfg = DaemonConfig::from_toml_str(
            r#"
[policy]
default_profile = "login"

[policy.profiles.login]
mode = "threshold"
max_strikes = 5
window_secs = 900
ban_ttl = "1h"
escalations = ["1h", "24h", "7d"]
"#,
        )
        .unwrap();
        let login = &cfg.policy.profiles["login"];
        assert_eq!(login.threshold, Some(5));
        assert_eq!(login.window, Some(Duration::from_secs(900)));
        assert_eq!(login.escalations.len(), 3);
    }

    #[test]
    fn parses_nftables_backend_selection_cli_and_netlink() {
        let default_cfg = DaemonConfig::from_toml_str("").unwrap();
        assert_eq!(default_cfg.nft_backend, NftBackendKind::Cli);

        let nl_cfg = DaemonConfig::from_toml_str(
            r#"
[nftables]
backend = "netlink"
"#,
        )
        .unwrap();
        assert_eq!(nl_cfg.nft_backend, NftBackendKind::Netlink);

        assert!(DaemonConfig::from_toml_str("[nftables]\nbackend = \"iptables\"\n").is_err());
    }

    #[test]
    fn parses_metrics_webhook_and_json_logging_config() {
        let cfg = DaemonConfig::from_toml_str(
            r#"
[logging]
level = "debug"
format = "json"

[metrics]
enabled = true
listen_addr = "127.0.0.1:9108"

[webhook]
enabled = true
provider = "telegram"
url = "https://api.telegram.org/botTEST/sendMessage"
chat_id = "-100999"
rate_limit_max = 5
rate_limit_window = "30s"
timeout = "3s"
"#,
        )
        .unwrap();

        assert_eq!(cfg.logging.format, LogFormat::Json);
        assert!(cfg.metrics.enabled);
        assert_eq!(
            cfg.metrics.listen_addr,
            Some("127.0.0.1:9108".parse().unwrap())
        );
        assert!(cfg.webhook.enabled);
        assert_eq!(cfg.webhook.provider, WebhookProvider::Telegram);
        assert_eq!(cfg.webhook.chat_id.as_deref(), Some("-100999"));
        assert_eq!(cfg.webhook.rate_limit_max, 5);
        assert_eq!(cfg.webhook.rate_limit_window, Duration::from_secs(30));

        // Telegram requires chat_id when enabled
        assert!(DaemonConfig::from_toml_str(
            r#"
[webhook]
enabled = true
provider = "telegram"
url = "https://api.telegram.org/botTEST/sendMessage"
"#
        )
        .is_err());
    }

    #[test]
    fn parses_persistence_config_defaults_and_overrides() {
        let default_cfg = DaemonConfig::from_toml_str("").unwrap();
        assert!(!default_cfg.persistence.enabled);
        assert_eq!(
            default_cfg.persistence.state_path,
            PathBuf::from("/var/lib/snared/state.json")
        );
        assert_eq!(
            default_cfg.persistence.snapshot_interval,
            Some(Duration::from_secs(300))
        );

        let custom_cfg = DaemonConfig::from_toml_str(
            r#"
[persistence]
enabled = true
state_path = "/tmp/snared-state.json"
snapshot_interval = "0s"
"#,
        )
        .unwrap();
        assert!(custom_cfg.persistence.enabled);
        assert_eq!(
            custom_cfg.persistence.state_path,
            PathBuf::from("/tmp/snared-state.json")
        );
        assert_eq!(custom_cfg.persistence.snapshot_interval, None);

        assert!(DaemonConfig::from_toml_str(
            r#"
[persistence]
enabled = true
state_path = ""
"#
        )
        .is_err());

        assert!(DaemonConfig::from_toml_str(
            r#"
[persistence]
enabled = true
snapshot_interval = "500ms"
"#
        )
        .is_err());
    }

    #[test]
    fn parses_report_api_config_and_requires_bearer_token() {
        let default_cfg = DaemonConfig::from_toml_str("").unwrap();
        assert!(!default_cfg.report_api.enabled);
        assert_eq!(
            default_cfg.report_api.listen_addr,
            "127.0.0.1:9107".parse::<SocketAddr>().unwrap()
        );

        let enabled_cfg = DaemonConfig::from_toml_str(
            r#"
[report_api]
enabled = true
listen_addr = "127.0.0.1:9199"
bearer_token = "super-secret-token"
"#,
        )
        .unwrap();
        assert!(enabled_cfg.report_api.enabled);
        assert_eq!(
            enabled_cfg.report_api.listen_addr,
            "127.0.0.1:9199".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(enabled_cfg.report_api.bearer_token, "super-secret-token");

        assert!(DaemonConfig::from_toml_str(
            r#"
[report_api]
enabled = true
listen_addr = "127.0.0.1:9107"
bearer_token = ""
"#
        )
        .is_err());
    }
}
