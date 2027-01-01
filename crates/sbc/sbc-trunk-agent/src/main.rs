//! sbc-trunk-agent — trunk maintenance pod.
//!
//! Runs the two outbound trunk loops from `sbc-trunk-services` outside
//! the daemon:
//!
//! - SIP OPTIONS health monitoring per trunk
//! - outbound carrier REGISTER (digest auth) with re-registration
//!
//! Trunk configuration is read from Postgres (the same `trunk_groups`
//! table sbc-api writes) and re-polled on an interval; per-trunk loops
//! start, restart, and stop as the configuration changes. Status
//! snapshots are pushed to the daemon's gRPC `TrunkStatusPublishService`
//! so `TrunkHealthService` reads (sbc-api, dashboard) keep working
//! unchanged.
//!
//! Run the daemon with `SBC_TRUNK_SERVICES=external` so it does not also
//! run these loops, and deploy exactly ONE agent replica — two agents
//! would double-REGISTER to carriers and double-count OPTIONS pings.
//!
//! Configuration (env):
//! - `SBC_POSTGRES_URL` — trunk-group configuration source (required)
//! - `SBC_DAEMON_GRPC_URL` — daemon gRPC endpoint to publish status to,
//!   e.g. `https://sbc-daemon-grpc:9091` (required). Must be `https://`
//!   when the TLS files below are set; a plaintext URL only reaches a
//!   daemon whose gRPC listener is on loopback.
//! - `SBC_DAEMON_GRPC_TLS_CA_FILE`, `SBC_DAEMON_GRPC_TLS_CERT_FILE`,
//!   `SBC_DAEMON_GRPC_TLS_KEY_FILE` — PEM CA, client certificate and key
//!   for mTLS to the daemon (all three or none; empty counts as unset)
//! - `SBC_AGENT_GRPC_LISTEN` — health-probe gRPC listen address
//!   (default `0.0.0.0:9096`)
//! - `SBC_INSTANCE_NAME` — local SIP domain for From/Call-ID in OPTIONS
//!   and REGISTER (default `sbc-trunk-agent`)
//! - `SBC_TRUNK_POLL_SECS` — Postgres config re-poll interval (default 30)
//! - `SBC_PUBLISH_INTERVAL_SECS` — status push interval (default 10,
//!   at most 600)
//! - `SBC_TRUNK_BIND_IP` — local IP that REGISTER and UDP OPTIONS leave
//!   from (optional)
//! - `SBC_TRUNK_TLS_CA_FILE` — PEM trust anchors of TLS trunks, the file the
//!   daemon has as `security.trunk_tls_ca_path` (optional; without it TLS
//!   trunks are not pinged and their health stays unknown). An unreadable
//!   file stops the agent. Read at start only: restart the agent when the
//!   file changes. Until then a trunk whose certificate it cannot verify is
//!   left as it was, not marked down.
//! - `SBC_TRUNK_TLS_MIN_VERSION` — `1.3` (default) or `1.2`, as the daemon's
//!   `security.min_tls_version`
//! - `SBC_SIP_CONTACT_IP` — IP written into REGISTER Contact headers.
//!   This must be the DAEMON's externally reachable SIP address (port
//!   5060), not this pod's: carriers route inbound INVITEs to the
//!   registered Contact, and inbound calls must land on the daemon.
//!   Carriers that route inbound to the REGISTER's source address
//!   instead of the Contact cannot use an external agent — keep those
//!   deployments on in-daemon trunk services.

use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tokio_stream::Stream;
use tonic::transport::{Certificate, ClientTlsConfig, Endpoint, Identity, Server};
use tonic::{Request, Response, Status};
use tracing::{debug, error, info, warn};
use tracing_subscriber::EnvFilter;

use sbc_grpc_api::health::health_check_response::ServingStatus;
use sbc_grpc_api::health::health_server::{Health, HealthServer};
use sbc_grpc_api::health::{HealthCheckRequest, HealthCheckResponse};
use sbc_grpc_api::sbc::trunk_status_publish_service_client::TrunkStatusPublishServiceClient;
use sbc_grpc_api::sbc::{PublishTrunkStatusRequest, TrunkHealthInfo, TrunkRegistrationInfo};

use sbc_config_store::trunk_policy::{
    TrunkTransport, trunk_port, trunk_tls_client_cert, trunk_tls_server_name, trunk_transport,
};
use sbc_trunk_services::monitor::{MonitoredTrunk, TrunkMonitor};
use sbc_trunk_services::ping::PingTransport;
use sbc_trunk_services::registrar::{TrunkRegConfig, TrunkRegistrar};

/// Client mTLS material for the daemon gRPC channel (PEM file paths).
#[derive(Debug, Clone, PartialEq, Eq)]
struct GrpcClientTls {
    ca: PathBuf,
    cert: PathBuf,
    key: PathBuf,
}

/// Daemon gRPC client TLS from `SBC_DAEMON_GRPC_TLS_{CA,CERT,KEY}_FILE`:
/// all three or none, and an empty value counts as unset (same contract as
/// sbc-api).
///
/// ## NIST 800-53 Rev5: IA-3, SC-8, CM-6
fn daemon_tls_from(
    ca: Option<String>,
    cert: Option<String>,
    key: Option<String>,
) -> Result<Option<GrpcClientTls>, String> {
    let set = |v: Option<String>| v.filter(|s| !s.is_empty());
    match (set(ca), set(cert), set(key)) {
        (None, None, None) => Ok(None),
        (Some(ca), Some(cert), Some(key)) => Ok(Some(GrpcClientTls {
            ca: ca.into(),
            cert: cert.into(),
            key: key.into(),
        })),
        _ => Err("SBC_DAEMON_GRPC_TLS_{CA,CERT,KEY}_FILE: set all three or none".to_string()),
    }
}

/// With client TLS configured the daemon URL must be `https://`, so the
/// channel cannot fall back to plaintext.
///
/// ## NIST 800-53 Rev5: SC-8 (Transmission Confidentiality and Integrity)
fn check_daemon_url(url: &str, tls: Option<&GrpcClientTls>) -> Result<(), String> {
    let https = url
        .get(..8)
        .is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://"));
    if tls.is_some() && !https {
        return Err(format!(
            "SBC_DAEMON_GRPC_URL {url:?} must use https:// when \
             SBC_DAEMON_GRPC_TLS_{{CA,CERT,KEY}}_FILE are set"
        ));
    }
    Ok(())
}

/// Builds the daemon gRPC endpoint (5 s connect, 10 s request timeout, as
/// sbc-api), with mTLS when configured.
///
/// ## NIST 800-53 Rev5: IA-3, SC-8
// POAM: SEC-9 (SC-13) tonic's default rustls provider and suites are used
// on this channel, not the uc-transport CNSA 2.0 profile; the chart's
// certificates are ECDSA P-384.
// POAM: POA&M-387 (SC-12) the client certificate is read once; a rotated
// certificate is picked up only after a restart.
async fn daemon_endpoint(url: &str, tls: Option<&GrpcClientTls>) -> Result<Endpoint, String> {
    async fn read(p: &std::path::Path) -> Result<String, String> {
        tokio::fs::read_to_string(p)
            .await
            .map_err(|e| format!("{}: {e}", p.display()))
    }
    let endpoint = Endpoint::from_shared(url.to_string())
        .map_err(|e| format!("SBC_DAEMON_GRPC_URL invalid: {e}"))?
        .timeout(Duration::from_secs(10))
        .connect_timeout(Duration::from_secs(5));
    let Some(tls) = tls else {
        return Ok(endpoint);
    };
    let tls_cfg = ClientTlsConfig::new()
        .ca_certificate(Certificate::from_pem(read(&tls.ca).await?))
        .identity(Identity::from_pem(
            read(&tls.cert).await?,
            read(&tls.key).await?,
        ));
    endpoint
        .tls_config(tls_cfg)
        .map_err(|e| format!("daemon gRPC TLS: {e}"))
}

/// TLS client configuration for the OPTIONS pings of TLS trunks: the CNSA
/// provider of `uc_transport`, the trust anchors in `ca` and no client
/// certificate. `None` without trust anchors: TLS trunks are then not pinged,
/// never pinged in cleartext or unverified.
///
/// ## NIST 800-53 Rev5: SC-8, SC-13, SC-23, CM-6
// POAM: POA&M-401 the agent has no CRL setting, so it does not notice that a
// trunk certificate is revoked; the daemon's calls to the trunk do.
fn trunk_tls_client(
    ca: Option<&str>,
    min_version: Option<&str>,
) -> Result<Option<Arc<rustls::ClientConfig>>, String> {
    use uc_transport::tls::{MinTlsVersion, TlsClientOptions, load_root_store};
    let min_version = min_version.filter(|v| !v.is_empty()).unwrap_or("1.3");
    let min_version = MinTlsVersion::parse(min_version)
        .ok_or_else(|| format!("SBC_TRUNK_TLS_MIN_VERSION invalid: {min_version:?}"))?;
    let Some(ca) = ca.filter(|v| !v.is_empty()) else {
        return Ok(None);
    };
    let roots = load_root_store(std::path::Path::new(ca))
        .map_err(|e| format!("SBC_TRUNK_TLS_CA_FILE: {e}"))?;
    uc_transport::tls::create_client_config_with(TlsClientOptions {
        roots,
        min_version,
        client_auth: None,
    })
    .map(|client| Some(Arc::new(client)))
    .map_err(|e| format!("trunk TLS client: {e}"))
}

/// Longest status push interval. The daemon does not wait longer than three
/// of these before it stops counting a "down".
const MAX_PUBLISH_SECS: u64 = 600;

/// Agent configuration, parsed from env at startup.
#[derive(Debug, Clone)]
struct Config {
    postgres_url: String,
    daemon_grpc_url: String,
    daemon_grpc_tls: Option<GrpcClientTls>,
    grpc_listen: std::net::SocketAddr,
    instance_name: String,
    poll_interval: Duration,
    publish_interval: Duration,
    bind_ip: Option<IpAddr>,
    contact_ip: Option<IpAddr>,
    trunk_tls: Option<Arc<rustls::ClientConfig>>,
    agent_id: String,
}

impl Config {
    fn from_env() -> Result<Self, String> {
        let postgres_url =
            std::env::var("SBC_POSTGRES_URL").map_err(|_| "SBC_POSTGRES_URL is required")?;
        let daemon_grpc_url =
            std::env::var("SBC_DAEMON_GRPC_URL").map_err(|_| "SBC_DAEMON_GRPC_URL is required")?;
        let daemon_grpc_tls = daemon_tls_from(
            std::env::var("SBC_DAEMON_GRPC_TLS_CA_FILE").ok(),
            std::env::var("SBC_DAEMON_GRPC_TLS_CERT_FILE").ok(),
            std::env::var("SBC_DAEMON_GRPC_TLS_KEY_FILE").ok(),
        )?;
        check_daemon_url(&daemon_grpc_url, daemon_grpc_tls.as_ref())?;
        let grpc_listen = std::env::var("SBC_AGENT_GRPC_LISTEN")
            .unwrap_or_else(|_| "0.0.0.0:9096".to_string())
            .parse()
            .map_err(|e| format!("SBC_AGENT_GRPC_LISTEN invalid: {e}"))?;
        let instance_name =
            std::env::var("SBC_INSTANCE_NAME").unwrap_or_else(|_| "sbc-trunk-agent".to_string());
        let poll_interval = Duration::from_secs(
            std::env::var("SBC_TRUNK_POLL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(30)
                .max(5),
        );
        let publish_interval = Duration::from_secs(
            std::env::var("SBC_PUBLISH_INTERVAL_SECS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(10)
                .clamp(1, MAX_PUBLISH_SECS),
        );
        let bind_ip = ip_from_env("SBC_TRUNK_BIND_IP")?;
        let contact_ip = ip_from_env("SBC_SIP_CONTACT_IP")?;
        let trunk_tls = trunk_tls_client(
            std::env::var("SBC_TRUNK_TLS_CA_FILE").ok().as_deref(),
            std::env::var("SBC_TRUNK_TLS_MIN_VERSION").ok().as_deref(),
        )?;
        let agent_id = std::env::var("HOSTNAME").unwrap_or_else(|_| instance_name.clone());

        Ok(Self {
            postgres_url,
            daemon_grpc_url,
            daemon_grpc_tls,
            grpc_listen,
            instance_name,
            poll_interval,
            publish_interval,
            bind_ip,
            contact_ip,
            trunk_tls,
            agent_id,
        })
    }
}

/// The IP address in the environment variable `name`, if it is set.
fn ip_from_env(name: &str) -> Result<Option<IpAddr>, String> {
    std::env::var(name)
        .ok()
        .map(|v| v.parse().map_err(|e| format!("{name} invalid: {e}")))
        .transpose()
}

/// Reconciles desired trunk configuration (from Postgres) against the
/// running monitor/registrar loops: starts new ones, replaces changed
/// ones, stops removed ones.
async fn reconcile_trunks(
    config: &Config,
    monitor: &TrunkMonitor,
    registrar: &TrunkRegistrar,
    last_seen: &mut HashMap<String, serde_json::Value>,
    groups: &[serde_json::Value],
) {
    let mut desired: HashMap<String, serde_json::Value> = HashMap::new();
    for group in groups {
        if let Some(trunks) = group.get("trunks").and_then(|v| v.as_array()) {
            for trunk in trunks {
                if let Some(id) = trunk.get("id").and_then(|v| v.as_str())
                    && !id.is_empty()
                {
                    desired.insert(id.to_string(), trunk.clone());
                }
            }
        }
    }

    // Stop loops for trunks that disappeared from configuration.
    let removed: Vec<String> = last_seen
        .keys()
        .filter(|id| !desired.contains_key(*id))
        .cloned()
        .collect();
    for id in removed {
        info!(trunk_id = %id, "Trunk removed from configuration; stopping services");
        monitor.stop_trunk(&id).await;
        registrar.stop_trunk(&id).await;
        last_seen.remove(&id);
    }

    // Start or replace loops for new/changed trunks. monitor_trunk and
    // register_trunk replace any existing loop for the trunk id, so a
    // changed config does not leak the old loop — but we only call them
    // on actual change to avoid re-REGISTERing every poll.
    for (id, trunk) in &desired {
        if last_seen.get(id) == Some(trunk) {
            continue;
        }
        start_trunk_services(config, monitor, registrar, trunk).await;
        last_seen.insert(id.clone(), trunk.clone());
    }
}

/// What the monitor needs to ping `trunk` the way the daemon calls it.
/// `None` for an unknown protocol or a port outside `1..=65535`: the daemon
/// does not route to such a trunk either.
///
/// ## NIST 800-53 Rev5: SC-8, SC-23, SI-10
fn monitored_trunk(
    config: &Config,
    trunk_id: &str,
    host: &str,
    trunk: &serde_json::Value,
) -> Option<MonitoredTrunk> {
    let transport = trunk_transport(trunk).ok()?;
    let port = trunk_port(trunk, transport).ok()?;
    let ping = match transport {
        TrunkTransport::Udp => PingTransport::Udp,
        TrunkTransport::Tcp => PingTransport::Tcp,
        TrunkTransport::Tls => {
            // The agent holds no client certificate to show to the trunk.
            let client = config.trunk_tls.clone();
            let client = client.filter(|_| !trunk_tls_client_cert(trunk, transport));
            let name = trunk_tls_server_name(trunk, transport).unwrap_or(host);
            PingTransport::tls(name, client, None).with_own_tls_settings()
        }
    };
    let interval = trunk
        .get("options_ping_interval")
        .and_then(serde_json::Value::as_u64)
        .map_or(30, |secs| u32::try_from(secs).unwrap_or(u32::MAX));
    Some(MonitoredTrunk {
        trunk_id: trunk_id.to_string(),
        host: host.to_string(),
        port,
        transport: ping,
        interval_secs: interval,
        bind_ip: config.bind_ip,
    })
}

/// The registration that `trunk` asks for. `None` when registration is
/// switched off, or when the user name or the password is missing.
#[allow(clippy::cast_possible_truncation)]
fn trunk_registration(
    config: &Config,
    trunk_id: &str,
    host: &str,
    trunk: &serde_json::Value,
) -> Option<TrunkRegConfig> {
    let text = |key: &str| trunk.get(key).and_then(serde_json::Value::as_str);
    let enabled = trunk
        .get("register_enabled")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    if !enabled {
        return None;
    }
    let username = text("sip_username").unwrap_or_default();
    let password = text("sip_password").unwrap_or_default();
    if username.is_empty() || password.is_empty() {
        warn!(trunk_id, "register_enabled but credentials missing");
        return None;
    }
    let port = trunk
        .get("port")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(5060) as u16;
    let expires = trunk
        .get("register_expires")
        .and_then(serde_json::Value::as_u64)
        .unwrap_or(25) as u32;
    // NIST 800-53 Rev5: CM-6, SI-10 — POA&M-255 MD5 policy; a non-bool
    // stored value refuses MD5 (fail closed).
    let (allow_md5_digest, md5_err) = sbc_config_store::trunk_allow_md5_digest_or_refuse(trunk);
    if let Some(e) = md5_err {
        warn!(trunk_id = %trunk_id, error = %e, "Invalid allow_md5_digest; refusing MD5");
    }
    Some(TrunkRegConfig {
        trunk_id: trunk_id.to_string(),
        host: host.to_string(),
        port,
        username: username.to_string(),
        password: password.to_string(),
        domain: text("sip_domain").unwrap_or(host).to_string(),
        expires,
        bind_ip: config.bind_ip,
        external_ip: config.contact_ip,
        allow_md5_digest,
    })
}

/// Starts or replaces the OPTIONS monitor and the registration loop of one
/// trunk, and stops the one that its configuration no longer asks for or
/// cannot run. Mirrors the daemon's `start_trunk_services` field handling.
/// Unlike the daemon there is no zone registry here: bind and Contact IPs
/// come from the agent's env (`SBC_TRUNK_BIND_IP`, `SBC_SIP_CONTACT_IP`).
async fn start_trunk_services(
    config: &Config,
    monitor: &TrunkMonitor,
    registrar: &TrunkRegistrar,
    trunk: &serde_json::Value,
) {
    let trunk_id = trunk.get("id").and_then(|v| v.as_str()).unwrap_or_default();
    let host = trunk
        .get("host")
        .and_then(|v| v.as_str())
        .unwrap_or_default();
    if trunk_id.is_empty() {
        return;
    }
    if host.is_empty() {
        warn!(trunk_id, "Trunk has no host; stopping its services");
        monitor.stop_trunk(trunk_id).await;
        registrar.stop_trunk(trunk_id).await;
        return;
    }

    let ping_enabled = trunk
        .get("options_ping_enabled")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let monitored = monitored_trunk(config, trunk_id, host, trunk);
    if ping_enabled && monitored.is_none() {
        warn!(trunk_id, "Not monitoring trunk: invalid protocol or port");
    }
    if let Some(monitored) = monitored.filter(|_| ping_enabled) {
        monitor.monitor_trunk(monitored);
        info!(trunk_id, host, "Started OPTIONS health monitor");
    } else {
        // Config may have just turned monitoring off for a known trunk.
        monitor.stop_trunk(trunk_id).await;
    }

    if let Some(registration) = trunk_registration(config, trunk_id, host, trunk) {
        registrar.register_trunk(registration);
        info!(trunk_id, host, "Started carrier registration");
    } else {
        // An earlier loop would go on with the credentials it started with.
        registrar.stop_trunk(trunk_id).await;
    }
}

/// Builds the publish request from current monitor/registrar snapshots.
#[allow(clippy::cast_possible_wrap)]
async fn build_snapshot(
    config: &Config,
    monitor: &TrunkMonitor,
    registrar: &TrunkRegistrar,
) -> PublishTrunkStatusRequest {
    let health = monitor
        .get_all_status()
        .await
        .into_iter()
        .map(|s| TrunkHealthInfo {
            trunk_id: s.trunk_id,
            reachable: s.reachable,
            last_response_ms: s.last_response_ms.unwrap_or(0) as i64,
            last_success_epoch: s.last_success.unwrap_or(0),
            last_failure_epoch: s.last_failure.unwrap_or(0),
            consecutive_success: s.consecutive_success,
            consecutive_failures: s.consecutive_failures,
            total_pings: s.total_pings,
            total_success: s.total_success,
            uptime_pct: s.uptime_pct,
            in_service_since_epoch: s.in_service_since.unwrap_or(0),
        })
        .collect();
    let registrations = registrar
        .get_all_status()
        .await
        .into_iter()
        .map(|s| TrunkRegistrationInfo {
            trunk_id: s.trunk_id,
            registered: s.registered,
            state: s.state,
            registrar: s.registrar,
            username: s.username,
            last_registered_epoch: s.last_registered.unwrap_or(0),
            last_error: s.last_error.unwrap_or_default(),
            expires_secs: s.expires,
            attempts: s.attempts,
            successes: s.successes,
        })
        .collect();
    PublishTrunkStatusRequest {
        agent_id: config.agent_id.clone(),
        health,
        registrations,
        publish_interval_secs: u32::try_from(config.publish_interval.as_secs()).unwrap_or(u32::MAX),
    }
}

/// Minimal always-serving gRPC health implementation for k8s probes.
#[derive(Debug, Default)]
struct AlwaysServing;

#[tonic::async_trait]
impl Health for AlwaysServing {
    async fn check(
        &self,
        _request: Request<HealthCheckRequest>,
    ) -> Result<Response<HealthCheckResponse>, Status> {
        Ok(Response::new(HealthCheckResponse {
            status: ServingStatus::Serving as i32,
        }))
    }

    type WatchStream =
        Pin<Box<dyn Stream<Item = Result<HealthCheckResponse, Status>> + Send + 'static>>;

    async fn watch(
        &self,
        _request: Request<HealthCheckRequest>,
    ) -> Result<Response<Self::WatchStream>, Status> {
        let stream = tokio_stream::once(Ok(HealthCheckResponse {
            status: ServingStatus::Serving as i32,
        }));
        Ok(Response::new(Box::pin(stream)))
    }
}

/// Installs the process-level rustls CryptoProvider (aws-lc, FIPS) before
/// any TLS config is built: with more than one provider feature compiled
/// into the workspace, rustls cannot choose one and panics at first use.
// NIST 800-53 Rev5: SC-13
fn install_crypto_provider() {
    if rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .is_err()
    {
        eprintln!("rustls CryptoProvider was already installed");
    }
}

#[tokio::main(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn main() -> ExitCode {
    install_crypto_provider();
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,sbc_trunk_agent=debug"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .json()
        .init();

    info!(
        version = env!("CARGO_PKG_VERSION"),
        "sbc-trunk-agent starting"
    );

    let config = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "config error");
            return ExitCode::from(2);
        }
    };
    let endpoint =
        match daemon_endpoint(&config.daemon_grpc_url, config.daemon_grpc_tls.as_ref()).await {
            Ok(e) => e,
            Err(e) => {
                error!(error = %e, "config error");
                return ExitCode::from(2);
            }
        };
    info!(
        daemon = %config.daemon_grpc_url,
        mtls = config.daemon_grpc_tls.is_some(),
        poll_secs = config.poll_interval.as_secs(),
        publish_secs = config.publish_interval.as_secs(),
        bind_ip = ?config.bind_ip,
        contact_ip = ?config.contact_ip,
        trunk_tls = config.trunk_tls.is_some(),
        "Configuration loaded"
    );
    if config.contact_ip.is_none() {
        warn!(
            "SBC_SIP_CONTACT_IP not set — REGISTER Contact headers will use this pod's IP, \
             so carriers will route inbound calls here instead of to the daemon"
        );
    }

    // Trunk config source. Retry like the daemon does: a fresh helm
    // install can take ~30s before Postgres accepts connections.
    let store = {
        let mut attempt = 0u32;
        loop {
            match sbc_config_store::PostgresTrunkGroupStore::new(&config.postgres_url).await {
                Ok(s) => break s,
                Err(e) => {
                    attempt += 1;
                    if attempt >= 10 {
                        error!(error = %e, "Postgres unreachable after 10 attempts");
                        return ExitCode::FAILURE;
                    }
                    let wait = Duration::from_secs(u64::from(attempt.min(6)) * 5);
                    warn!(error = %e, attempt, wait_secs = wait.as_secs(), "Postgres connect failed; retrying");
                    tokio::time::sleep(wait).await;
                }
            }
        }
    };
    info!("Trunk group store connected (PostgreSQL)");

    let monitor = Arc::new(TrunkMonitor::new(&config.instance_name));
    let registrar = Arc::new(TrunkRegistrar::new(&config.instance_name));

    // Health-probe gRPC server.
    let health_listen = config.grpc_listen;
    tokio::spawn(async move {
        if let Err(e) = Server::builder()
            .add_service(HealthServer::new(AlwaysServing))
            .serve(health_listen)
            .await
        {
            error!(error = %e, "health gRPC server failed");
        }
    });

    // Config reconcile loop.
    {
        let config = config.clone();
        let monitor = Arc::clone(&monitor);
        let registrar = Arc::clone(&registrar);
        tokio::spawn(async move {
            let mut last_seen: HashMap<String, serde_json::Value> = HashMap::new();
            let mut ticker = tokio::time::interval(config.poll_interval);
            loop {
                ticker.tick().await;
                match store.list().await {
                    Ok(groups) => {
                        reconcile_trunks(&config, &monitor, &registrar, &mut last_seen, &groups)
                            .await;
                    }
                    Err(e) => warn!(error = %e, "Failed to load trunk groups from Postgres"),
                }
            }
        });
    }

    // Status publish loop with reconnect-on-failure, until shutdown.
    let mut client: Option<TrunkStatusPublishServiceClient<tonic::transport::Channel>> = None;
    let mut ticker = tokio::time::interval(config.publish_interval);
    let mut sigterm = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        Ok(s) => s,
        Err(e) => {
            error!(error = %e, "failed to install SIGTERM handler");
            return ExitCode::FAILURE;
        }
    };

    loop {
        tokio::select! {
            _ = ticker.tick() => {}
            _ = tokio::signal::ctrl_c() => break,
            _ = sigterm.recv() => break,
        }

        if client.is_none() {
            match endpoint.connect().await {
                Ok(channel) => {
                    info!(daemon = %config.daemon_grpc_url, "Connected to daemon gRPC");
                    client = Some(TrunkStatusPublishServiceClient::new(channel));
                }
                Err(e) => {
                    warn!(error = %e, "Cannot reach daemon gRPC; will retry");
                    continue;
                }
            }
        }

        let snapshot = build_snapshot(&config, &monitor, &registrar).await;
        let trunk_count = snapshot.health.len().max(snapshot.registrations.len());
        if let Some(ref mut c) = client {
            match c.publish_trunk_status(snapshot).await {
                Ok(resp) => {
                    let resp = resp.into_inner();
                    if resp.accepted {
                        debug!(trunk_count, "Published trunk status");
                    } else {
                        warn!(message = %resp.message, "Daemon rejected trunk status publish");
                    }
                }
                Err(e) => {
                    warn!(error = %e, "Publish failed; dropping connection for retry");
                    client = None;
                }
            }
        }
    }

    info!("shutdown signal received; stopping trunk loops");
    monitor.stop_all();
    registrar.stop_all();
    ExitCode::SUCCESS
}

/// QA: the agent's daemon-gRPC client TLS settings are all-or-none,
/// and a TLS client refuses a plaintext daemon URL (no downgrade).
///
/// ## NIST 800-53 Rev5: IA-3, SC-8
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod daemon_tls_tests {
    use super::{check_daemon_url, daemon_tls_from};

    fn s(v: &str) -> Option<String> {
        v.to_string().into()
    }

    #[test]
    fn qa_daemon_tls_all_or_none() {
        assert!(daemon_tls_from(None, None, None).unwrap().is_none());
        assert!(matches!(
            daemon_tls_from(s("/tls/ca.crt"), s("/tls/tls.crt"), s("/tls/tls.key")),
            Ok(Some(_))
        ));
        let partial = [
            (s("/tls/ca.crt"), None, None),
            (None, s("/tls/tls.crt"), None),
            (None, None, s("/tls/tls.key")),
            (s("/tls/ca.crt"), s("/tls/tls.crt"), None),
            (s("/tls/ca.crt"), None, s("/tls/tls.key")),
            (None, s("/tls/tls.crt"), s("/tls/tls.key")),
        ];
        for (ca, cert, key) in partial {
            let e = daemon_tls_from(ca.clone(), cert.clone(), key.clone()).expect_err(&format!(
                "partial TLS settings must be rejected: {ca:?} {cert:?} {key:?}"
            ));
            assert!(e.contains("SBC_DAEMON_GRPC_TLS"), "{e}");
        }
        // Empty values count as unset (same contract as sbc-api).
        assert!(daemon_tls_from(s(""), s(""), s("")).unwrap().is_none());
    }

    #[test]
    fn qa_daemon_tls_requires_https_url() {
        let tls = daemon_tls_from(s("/tls/ca.crt"), s("/tls/tls.crt"), s("/tls/tls.key"))
            .unwrap()
            .unwrap();
        assert!(check_daemon_url("https://rel-sbc-daemon-grpc:9091", Some(&tls)).is_ok());
        for bad in [
            "http://rel-sbc-daemon-grpc:9091",
            "rel-sbc-daemon-grpc:9091",
        ] {
            assert!(
                check_daemon_url(bad, Some(&tls)).is_err(),
                "{bad} must be refused when TLS is configured"
            );
        }
        // Without TLS settings the plaintext URL keeps working (loopback daemon).
        assert!(check_daemon_url("http://127.0.0.1:9091", None).is_ok());
    }
}

/// How the agent pings the trunks it reads from the database.
///
/// ## NIST 800-53 Rev5: SC-8, SC-23
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod trunk_ping_tests {
    use super::*;
    use serde_json::json;

    pub fn config(trunk_tls: Option<Arc<rustls::ClientConfig>>) -> Config {
        Config {
            postgres_url: String::new(),
            daemon_grpc_url: String::new(),
            daemon_grpc_tls: None,
            grpc_listen: "127.0.0.1:0".parse().unwrap(),
            instance_name: "agent".to_string(),
            poll_interval: Duration::from_secs(30),
            publish_interval: Duration::from_secs(10),
            bind_ip: None,
            contact_ip: None,
            trunk_tls,
            agent_id: "agent".to_string(),
        }
    }

    fn tls_client() -> Arc<rustls::ClientConfig> {
        let roots = rustls::RootCertStore::empty();
        Arc::new(uc_transport::tls::create_client_config(roots).unwrap())
    }

    fn monitored(config: &Config, trunk: &serde_json::Value) -> Option<MonitoredTrunk> {
        monitored_trunk(config, "t1", "192.0.2.1", trunk)
    }

    #[test]
    fn a_trunk_is_pinged_over_its_own_protocol_and_port() {
        let with_tls = config(Some(tls_client()));
        let udp = monitored(&with_tls, &json!({})).unwrap();
        assert!(matches!(udp.transport, PingTransport::Udp));
        assert_eq!(udp.port, 5060);
        let tcp = monitored(&with_tls, &json!({"transport": "tcp", "port": 5070})).unwrap();
        assert!(matches!(tcp.transport, PingTransport::Tcp));
        assert_eq!(tcp.port, 5070);
        let tls = monitored(&with_tls, &json!({"protocol": "tls"})).unwrap();
        assert!(matches!(tls.transport, PingTransport::Tls(_)));
        assert_eq!(tls.port, 5061);
    }

    #[test]
    fn a_tls_trunk_the_agent_cannot_verify_or_authenticate_to_is_not_pinged() {
        let tls = json!({"protocol": "tls"});
        let mutual = json!({"protocol": "tls", "tls_client_cert": true});
        for (config, trunk) in [(config(None), &tls), (config(Some(tls_client())), &mutual)] {
            let monitored = monitored(&config, trunk).unwrap();
            assert!(matches!(
                monitored.transport,
                PingTransport::Unavailable { .. }
            ));
        }
    }

    /// The daemon expires reports by it.
    #[tokio::test]
    async fn a_snapshot_carries_the_publish_interval() {
        let (monitor, registrar) = (TrunkMonitor::new("a"), TrunkRegistrar::new("a"));
        let snapshot = build_snapshot(&config(None), &monitor, &registrar).await;
        assert_eq!(snapshot.publish_interval_secs, 10);
    }

    /// NIST 800-53 Rev5: CP-8 — the agent's TLS settings can differ from
    /// those of the daemon, whose calls may work: not a trunk failure.
    #[tokio::test]
    async fn a_trunk_that_refuses_the_agents_tls_settings_is_not_down() {
        use sbc_trunk_services::ping::{PingFailure, ping};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut conn, _) = listener.accept().await.unwrap();
            let mut hello = [0u8; 4096];
            let _ = conn.read(&mut hello).await.unwrap();
            // Fatal alert protocol_version.
            conn.write_all(&[21, 3, 3, 0, 2, 2, 70]).await.unwrap();
        });
        let trunk = json!({"protocol": "tls", "port": port});
        let config = config(Some(tls_client()));
        let monitored = monitored_trunk(&config, "t1", "127.0.0.1", &trunk).unwrap();
        let failed = ping(&monitored, "agent").await;
        let is_settings = matches!(failed, Err(PingFailure::TlsSettings(_)));
        assert!(is_settings, "{failed:?}");
    }

    #[test]
    fn an_invalid_protocol_or_port_is_not_monitored() {
        for bad in [json!({"protocol": "sctp"}), json!({"port": 70_000})] {
            assert!(monitored(&config(None), &bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn trunk_tls_settings_fail_closed() {
        assert!(trunk_tls_client(None, None).unwrap().is_none());
        assert!(trunk_tls_client(Some(""), Some("")).unwrap().is_none());
        assert!(trunk_tls_client(Some("/nonexistent/ca.pem"), None).is_err());
        assert!(trunk_tls_client(None, Some("1.1")).is_err());
    }
}

/// What an edit of a trunk leaves running.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod reconcile_tests {
    use super::*;
    use serde_json::{Value, json};

    /// A trunk with pings and a registration that nobody answers.
    fn trunk() -> Value {
        json!({
            "id": "t1",
            "host": "127.0.0.1",
            "port": 9,
            "options_ping_enabled": true,
            "register_enabled": true,
            "sip_username": "user",
            "sip_password": "test-only",
        })
    }

    /// Whether the trunk is pinged and registered once `edit` has replaced a
    /// running [`trunk`].
    async fn services_after(edit: Value) -> (bool, bool) {
        let config = trunk_ping_tests::config(None);
        let monitor = TrunkMonitor::new("agent");
        let registrar = TrunkRegistrar::new("agent");
        let mut last_seen = HashMap::new();
        let running = async || {
            let pinged = !monitor.get_all_status().await.is_empty();
            (pinged, registrar.get_status("t1").await.is_some())
        };

        let groups = [json!({ "trunks": [trunk()] })];
        reconcile_trunks(&config, &monitor, &registrar, &mut last_seen, &groups).await;
        let started = async {
            while running().await != (true, true) {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), started)
            .await
            .unwrap();

        let groups = [json!({ "trunks": [edit] })];
        reconcile_trunks(&config, &monitor, &registrar, &mut last_seen, &groups).await;
        // A replaced loop reports its status once it runs.
        tokio::time::sleep(Duration::from_millis(50)).await;
        running().await
    }

    #[tokio::test]
    async fn a_trunk_without_credentials_is_no_longer_registered() {
        for key in ["sip_username", "sip_password"] {
            for value in [json!(""), Value::Null] {
                let mut edit = trunk();
                edit[key] = value;
                assert_eq!(services_after(edit.clone()).await, (true, false), "{key}");
            }
        }
    }

    #[tokio::test]
    async fn a_trunk_without_a_host_is_neither_pinged_nor_registered() {
        let mut edit = trunk();
        edit["host"] = json!("");
        assert_eq!(services_after(edit).await, (false, false));
    }

    #[tokio::test]
    async fn a_trunk_with_new_credentials_stays_registered() {
        let mut edit = trunk();
        edit["sip_password"] = json!("test-only-2");
        assert_eq!(services_after(edit).await, (true, true));
    }
}
