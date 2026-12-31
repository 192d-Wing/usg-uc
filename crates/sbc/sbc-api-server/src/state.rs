//! Application state shared across all sbc-api handlers.
//!
//! Holds the Postgres stores (one per config entity), the three gRPC
//! clients to the daemon's sync services, and a reqwest client used by
//! the reverse-proxy fallback.

use std::sync::Arc;
use std::time::Duration;

use sbc_config_store::{
    PostgresCallingSearchSpaceStore, PostgresDialPlanStore, PostgresDirectoryNumberStore,
    PostgresPartitionStore, PostgresPhoneStore, PostgresRouteListStore, PostgresRoutePatternStore,
    PostgresTrunkGroupStore,
};
use sbc_grpc_api::prelude::{
    CallServiceClient, CdrServiceClient, DialPlanSyncServiceClient, DidMappingSyncServiceClient,
    RegistrationServiceClient, SbcSyncServiceClient, SystemServiceClient, TrunkHealthServiceClient,
    TrunkSyncServiceClient,
};
use thiserror::Error;
use tonic::transport::{Channel, Endpoint};
use tracing::info;
use uc_user_mgmt::encrypt::EncryptedUserStore;
use uc_user_mgmt::postgres::PostgresUserStore;

/// The users store: Postgres with HA1 sealed at rest.
pub type UserStoreImpl = EncryptedUserStore<PostgresUserStore>;

/// Advisory-lock name serializing the HA1 re-encrypt job across replicas.
const HA1_REENCRYPT_LOCK: &str = "uc_user_mgmt.ha1_reencrypt";
/// Give up waiting for a peer replica's re-encrypt lock after this long and
/// exit non-zero (the orchestrator restarts us). NIST 800-53 Rev5: CP-10
const HA1_REENCRYPT_LOCK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

use crate::config::Config;

#[derive(Debug, Error)]
pub enum StateError {
    #[error("postgres init failed: {0}")]
    Postgres(String),
    #[error("daemon grpc channel build failed: {0}")]
    Grpc(String),
    #[error("daemon http client build failed: {0}")]
    Http(String),
    #[error("operator OIDC http client setup failed: {0}")]
    OidcHttp(String),
    #[error("authentication setup failed: {0}")]
    Auth(String),
    #[error("HA1 encryption key: {0}")]
    Ha1Key(String),
    #[error("HA1 re-encryption failed: {0}")]
    Ha1Reencrypt(String),
}

#[derive(Clone)]
pub struct AppState {
    pub phones: Arc<PostgresPhoneStore>,
    pub directory: Arc<PostgresDirectoryNumberStore>,
    pub trunk_groups: Arc<PostgresTrunkGroupStore>,
    pub dial_plans: Arc<PostgresDialPlanStore>,
    /// Postgres-backed user store with `digest_ha1` AES-256-GCM sealed at
    /// rest. sbc-api is the only consumer of the `users` table: sbc-daemon
    /// SIP digest auth does not read it today. If it ever does, the daemon
    /// must also load `SBC_USER_HA1_KEY_FILE` and wrap its store in
    /// `EncryptedUserStore`.
    ///
    /// ## NIST 800-53 Rev5: SC-28(1), IA-5(1)(c)
    pub users: Arc<UserStoreImpl>,
    /// Postgres-backed SBC-routing stores (PR11). sbc-api owns CRUD;
    /// after each write it notifies the daemon via `sbc_sync` so the
    /// live router catches up without a daemon restart.
    pub partitions: Arc<PostgresPartitionStore>,
    /// See [`Self::partitions`].
    pub css: Arc<PostgresCallingSearchSpaceStore>,
    /// See [`Self::partitions`].
    pub route_patterns: Arc<PostgresRoutePatternStore>,
    /// See [`Self::partitions`].
    pub route_lists: Arc<PostgresRouteListStore>,

    /// gRPC clients into the daemon's sync services. Cloning a tonic
    /// client is cheap (Arc<Channel> underneath) so handlers take
    /// `&self.state` and clone on use.
    pub trunk_sync: TrunkSyncServiceClient<Channel>,
    pub dial_plan_sync: DialPlanSyncServiceClient<Channel>,
    pub did_sync: DidMappingSyncServiceClient<Channel>,
    /// gRPC clients for SIP-state reads. These replace the HTTP-proxy
    /// fallback path for `/calls`, `/registrations`, and `/system/*`
    /// reads — sbc-api now talks gRPC directly to the daemon instead
    /// of reverse-proxying HTTP, which lets us delete the daemon's
    /// REST API entirely.
    pub calls: CallServiceClient<Channel>,
    pub registrations: RegistrationServiceClient<Channel>,
    pub system: SystemServiceClient<Channel>,
    /// Runtime trunk-state reads + `RegisterTrunk` trigger. Replaces the
    /// daemon's REST `/trunk-health`, `/trunk-registration`, and
    /// `/trunk-registration/{id}/register` endpoints (PR9).
    pub trunk_health: TrunkHealthServiceClient<Channel>,
    /// SBC-routing sync client (PR11) — sbc-api notifies the daemon
    /// "I changed partition / CSS / route-pattern / route-list X,
    /// please re-apply from Postgres to the live `SbcRouter`".
    pub sbc_sync: SbcSyncServiceClient<Channel>,
    /// Read-only CDR ring queries (`/cdrs`). Replaces the HTTP-proxy
    /// fallback to the daemon's former `/cdrs` stub.
    pub cdrs: CdrServiceClient<Channel>,

    /// HTTP client + base URL used by the reverse-proxy fallback for
    /// endpoints sbc-api doesn't own.
    pub http_client: reqwest::Client,
    pub daemon_http_base: String,
    /// Bearer token for authenticating proxied requests to the daemon's
    /// `/api/v1` routes.  Read from `SBC_API_TOKEN` at startup.
    pub daemon_api_token: Option<String>,

    /// Process start instant, for /system/version uptime reporting.
    pub start_time: std::time::Instant,

    /// Management-plane authenticator (admin login + stateless tokens).
    /// Shared, replica-safe via a common signing key.
    pub auth: Arc<uc_auth::Authenticator>,

    /// Optional operator OIDC validator. When configured, the auth
    /// middleware also accepts `config-admin` bearer tokens, so the
    /// dashboard authenticates once for both the central and per-site APIs.
    pub oidc: Option<Arc<proto_jwt::Validator>>,

    /// Admin login limits (per client IP and account, bounded tables) and
    /// the argon2 verify-slot pool. Per process, not shared across
    /// replicas (POA&M-420).
    pub login_guard: Arc<crate::login_guard::LoginGuard>,

    /// Networks from which the `X-Real-IP` header is trusted (the nginx
    /// pod range). Used to resolve the real client IP for the login guard
    /// without letting a direct caller spoof it. Empty = trust no proxy
    /// (the TCP peer is the client).
    pub trusted_proxies: Arc<Vec<ipnet::IpNet>>,
}

impl AppState {
    #[allow(clippy::too_many_lines)] // flat wiring of all stores + clients
    pub async fn build(cfg: &Config) -> Result<Arc<Self>, StateError> {
        info!(database_url = %scrub_dsn(&cfg.database_url), "connecting to postgres");
        let phones = Arc::new(
            PostgresPhoneStore::new(&cfg.database_url)
                .await
                .map_err(|e| StateError::Postgres(e.to_string()))?,
        );
        let directory = Arc::new(
            PostgresDirectoryNumberStore::new(&cfg.database_url)
                .await
                .map_err(|e| StateError::Postgres(e.to_string()))?,
        );
        let trunk_groups = Arc::new(
            PostgresTrunkGroupStore::new(&cfg.database_url)
                .await
                .map_err(|e| StateError::Postgres(e.to_string()))?,
        );
        let dial_plans = Arc::new(
            PostgresDialPlanStore::new(&cfg.database_url)
                .await
                .map_err(|e| StateError::Postgres(e.to_string()))?,
        );
        // HA1 at rest: key is mandatory (fail closed), then seal any
        // legacy plaintext rows before serving. A startup job, not a SQL
        // migration, because the key never enters the database. Serialized
        // across replicas by a Postgres advisory lock; idempotent.
        // NIST 800-53 Rev5: SC-28(1), SC-12, IA-5(1)(c)
        let ha1_key = crate::ha1_key::load_ha1_key(&cfg.user_ha1_key_file)?;
        uc_audit::log_event(uc_audit::AuditEvent::CryptoKeyOperation(
            uc_audit::event::CryptoKeyOperation::success(
                "sbc-user-ha1",
                uc_audit::event::KeyOperationType::Loaded,
                "AES-256-GCM",
            ),
        ));
        let users = Arc::new(EncryptedUserStore::new(
            PostgresUserStore::new(&cfg.database_url)
                .await
                .map_err(|e| StateError::Postgres(e.to_string()))?,
            ha1_key,
        ));
        let report = users
            .inner()
            .with_advisory_lock(
                HA1_REENCRYPT_LOCK,
                HA1_REENCRYPT_LOCK_TIMEOUT,
                users.reencrypt_plaintext_rows(),
            )
            .await
            .map_err(|e| StateError::Ha1Reencrypt(e.to_string()))?;
        info!(
            scanned = report.scanned,
            encrypted = report.encrypted,
            already = report.already,
            raced = report.raced,
            "HA1 at-rest re-encryption check complete"
        );
        let partitions = Arc::new(
            PostgresPartitionStore::new(&cfg.database_url)
                .await
                .map_err(|e| StateError::Postgres(e.to_string()))?,
        );
        let css = Arc::new(
            PostgresCallingSearchSpaceStore::new(&cfg.database_url)
                .await
                .map_err(|e| StateError::Postgres(e.to_string()))?,
        );
        let route_patterns = Arc::new(
            PostgresRoutePatternStore::new(&cfg.database_url)
                .await
                .map_err(|e| StateError::Postgres(e.to_string()))?,
        );
        let route_lists = Arc::new(
            PostgresRouteListStore::new(&cfg.database_url)
                .await
                .map_err(|e| StateError::Postgres(e.to_string()))?,
        );

        info!(grpc = %cfg.daemon_grpc_url, "dialing daemon gRPC");
        // Lazy connect: tonic doesn't actually open the TCP socket
        // until the first RPC, which is what we want — sbc-api should
        // come up even if the daemon is briefly unavailable (e.g.,
        // mid-restart) and recover when the daemon comes back.
        let mut endpoint = Endpoint::from_shared(cfg.daemon_grpc_url.clone())
            .map_err(|e| StateError::Grpc(e.to_string()))?
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5));
        if let Some(tls) = &cfg.daemon_grpc_tls {
            // mTLS to the daemon (required for CdrService off loopback).
            // NIST 800-53 Rev5: IA-3, SC-8
            // POAM: tonic's rustls defaults are used (TLS 1.2+1.3, default
            // suites) on both ends of this channel, not the uc-transport CNSA
            // 2.0 config; the chart's certificates are ECDSA P-384.
            // POAM: POA&M-387 (SC-12) read once at startup; a rotated client
            // certificate is picked up only after a restart.
            async fn read(p: &std::path::Path) -> Result<String, StateError> {
                tokio::fs::read_to_string(p)
                    .await
                    .map_err(|e| StateError::Grpc(format!("{}: {e}", p.display())))
            }
            let tls_cfg = tonic::transport::ClientTlsConfig::new()
                .ca_certificate(tonic::transport::Certificate::from_pem(
                    read(&tls.ca).await?,
                ))
                .identity(tonic::transport::Identity::from_pem(
                    read(&tls.cert).await?,
                    read(&tls.key).await?,
                ));
            endpoint = endpoint
                .tls_config(tls_cfg)
                .map_err(|e| StateError::Grpc(e.to_string()))?;
            info!("daemon gRPC uses mTLS");
        }
        let channel = endpoint.connect_lazy();
        let trunk_sync = TrunkSyncServiceClient::new(channel.clone());
        let dial_plan_sync = DialPlanSyncServiceClient::new(channel.clone());
        let did_sync = DidMappingSyncServiceClient::new(channel.clone());
        let calls = CallServiceClient::new(channel.clone());
        let registrations = RegistrationServiceClient::new(channel.clone());
        let system = SystemServiceClient::new(channel.clone());
        let trunk_health = TrunkHealthServiceClient::new(channel.clone());
        let cdrs = CdrServiceClient::new(channel.clone());
        let sbc_sync = SbcSyncServiceClient::new(channel);

        let http_client = build_daemon_http_client()?;

        // Fail closed: without admin credentials the management plane
        // cannot authenticate anyone, so refuse to start (forces the Helm
        // chart to mount SBC_ADMIN_PASSWORD[_HASH] + SBC_AUTH_SIGNING_KEY).
        let auth = Arc::new(
            uc_auth::Authenticator::from_env().map_err(|e| StateError::Auth(e.to_string()))?,
        );
        info!("management-plane authentication enabled");

        // NIST 800-53 Rev5: SC-5 — size the argon2 verify slots from the
        // stored hash's memory cost (verification uses the hash's own
        // parameters; SBC_ADMIN_PASSWORD is hashed with the defaults).
        let admin_m_cost_kib = std::env::var("SBC_ADMIN_PASSWORD_HASH")
            .ok()
            .and_then(|h| crate::login_guard::argon2_m_cost_kib(&h));
        let verify_slots = crate::login_guard::verify_slots_for_m_cost(admin_m_cost_kib);
        if verify_slots < crate::login_guard::MAX_CONCURRENT_VERIFY {
            tracing::warn!(
                m_cost_kib = ?admin_m_cost_kib,
                verify_slots,
                budget_kib = crate::login_guard::VERIFY_MEMORY_BUDGET_KIB,
                "admin password hash memory cost lowers concurrent login verifications"
            );
        }
        // POAM: POA&M-420 (AC-7, SC-5) login limits are per replica and
        // cleared on restart.
        let login_guard = Arc::new(crate::login_guard::LoginGuard::new(
            crate::login_guard::LoginGuardConfig {
                max_concurrent_verify: verify_slots,
                ..crate::login_guard::LoginGuardConfig::default()
            },
        ));

        if cfg.trusted_proxies.is_empty() {
            info!(
                "SBC_TRUSTED_PROXIES unset: X-Real-IP is ignored; the client IP is the TCP \
                 peer (the login guard keys on the proxy address behind nginx). Set it \
                 to the frontend nginx pod network."
            );
        } else {
            info!(trusted_proxies = ?cfg.trusted_proxies, "X-Real-IP trusted only from these networks");
        }

        // Optional operator OIDC: accept the same config-admin tokens the
        // central config API takes, so the dashboard signs in once.
        let oidc = match (&cfg.oidc_issuer, &cfg.oidc_audience) {
            (Some(issuer), Some(audience)) => {
                let extra_ca = std::env::var("SBC_OIDC_EXTRA_CA_CERT_FILE")
                    .ok()
                    .filter(|p| !p.trim().is_empty());
                // Fail closed: a client build error stops startup
                // rather than falling back to a client with no extra CA and
                // no timeouts.
                let http = oidc_http_client(extra_ca.as_deref())?;
                // NIST 800-53 Rev5: SC-8 (https issuer only)
                let jwks = proto_jwt::JwksCache::new(http, issuer.clone())
                    .map(Arc::new)
                    .map_err(|e| StateError::Auth(format!("SBC_OIDC_ISSUER: {e}")))?;
                // NIST 800-53 Rev5: IA-2, AC-3 (non-empty iss/aud enforced)
                let validator = proto_jwt::Validator::new(
                    jwks,
                    proto_jwt::ValidatorConfig {
                        issuer: issuer.clone(),
                        audiences: vec![audience.clone()],
                        required_scope: crate::authmw::ADMIN_SCOPE,
                        leeway_secs: 30,
                    },
                )
                .map_err(|e| StateError::Auth(format!("OIDC validator config: {e}")))?;
                info!(issuer = %issuer, "operator OIDC bearer auth enabled");
                Some(Arc::new(validator))
            }
            _ => None,
        };

        Ok(Arc::new(Self {
            phones,
            directory,
            trunk_groups,
            dial_plans,
            users,
            partitions,
            css,
            route_patterns,
            route_lists,
            trunk_sync,
            dial_plan_sync,
            did_sync,
            calls,
            registrations,
            system,
            trunk_health,
            sbc_sync,
            cdrs,
            http_client,
            daemon_http_base: cfg.daemon_http_url.trim_end_matches('/').to_string(),
            daemon_api_token: std::env::var("SBC_API_TOKEN")
                .ok()
                .filter(|s| !s.is_empty()),
            start_time: std::time::Instant::now(),
            auth,
            oidc,
            login_guard,
            trusted_proxies: Arc::new(cfg.trusted_proxies.clone()),
        }))
    }
}

/// HTTP client for the reverse proxy to the daemon REST endpoint. HTTPS
/// uses the CNSA config on the OS trust store; reqwest has no default
/// crypto provider, so plain-HTTP use needs it too.
///
/// ## NIST 800-53 Rev5: SC-8(1), SC-13
fn build_daemon_http_client() -> Result<reqwest::Client, StateError> {
    let tls = uc_transport::https_client::create_https_client_config(
        None,
        uc_transport::tls::MinTlsVersion::V1_2,
    )
    .map_err(|e| StateError::Http(e.to_string()))?;
    reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .use_preconfigured_tls(tls)
        .build()
        .map_err(|e| StateError::Http(e.to_string()))
}

/// Connect bound for the operator OIDC discovery / JWKS client.
// NIST 800-53 Rev5: SC-5 (a slow IdP cannot hold the fetch open)
const OIDC_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Per-request bound for the operator OIDC client. `JwksCache` also bounds
/// a whole refresh (both requests) to `proto_jwt::jwks::DEFAULT_FETCH_TIMEOUT`.
const OIDC_TOTAL_TIMEOUT: Duration = Duration::from_secs(10);

/// HTTP client for the operator OIDC discovery and JWKS fetch, with the
/// standard timeouts. See [`oidc_http_client_with`].
fn oidc_http_client(extra_ca_path: Option<&str>) -> Result<reqwest::Client, StateError> {
    oidc_http_client_with(extra_ca_path, OIDC_CONNECT_TIMEOUT, OIDC_TOTAL_TIMEOUT)
}

/// Builds the OIDC client from a PEM file path: connect and total
/// timeouts, no redirects, CNSA TLS on the OS trust store plus an optional
/// extra trust anchor (PEM, one or more certificates). An extra CA path
/// that cannot be read, is not PEM, or holds no certificate is an error.
///
/// Trust an extra CA for the JWKS fetch when the `IdP` is fronted by an
/// internal CA (`SBC_OIDC_EXTRA_CA_CERT_FILE`), mirroring the daemon.
/// Without it the OS roots can't verify an internal-CA `IdP` and every
/// bearer 401s.
// NIST 800-53 Rev5: SC-5, SC-8 (bounded fetch; keys only from the
// configured issuer URLs, never a redirect target)
fn oidc_http_client_with(
    extra_ca_path: Option<&str>,
    connect_timeout: Duration,
    total_timeout: Duration,
) -> Result<reqwest::Client, StateError> {
    // Fail closed: a configured extra CA that cannot be used would leave
    // every bearer token failing TLS to the IdP with no startup signal.
    let pem = match extra_ca_path {
        Some(path) => {
            let pem = std::fs::read(path).map_err(|e| {
                StateError::OidcHttp(format!("SBC_OIDC_EXTRA_CA_CERT_FILE {path}: {e}"))
            })?;
            info!(path, "loaded extra CA certificate(s) for OIDC JWKS fetch");
            Some(pem)
        }
        None => None,
    };
    build_oidc_http_client_with(pem.as_deref(), connect_timeout, total_timeout).map_err(|e| {
        StateError::OidcHttp(match extra_ca_path {
            Some(path) => format!("SBC_OIDC_EXTRA_CA_CERT_FILE {path}: {e}"),
            None => e,
        })
    })
}

/// HTTP client for the operator OIDC metadata / JWKS fetch: CNSA suites
/// and groups only, OS trust store plus the optional extra CA bundle
/// (`SBC_OIDC_EXTRA_CA_CERT_FILE`), with the standard timeouts and no
/// redirects. A PEM with no certificate, or one that fails to parse, is
/// an error.
///
/// ## NIST 800-53 Rev5: SC-8(1), SC-13, IA-5(2)
fn build_oidc_http_client(extra_ca_pem: Option<&[u8]>) -> Result<reqwest::Client, String> {
    build_oidc_http_client_with(extra_ca_pem, OIDC_CONNECT_TIMEOUT, OIDC_TOTAL_TIMEOUT)
}

/// [`build_oidc_http_client`] with explicit timeouts.
fn build_oidc_http_client_with(
    extra_ca_pem: Option<&[u8]>,
    connect_timeout: Duration,
    total_timeout: Duration,
) -> Result<reqwest::Client, String> {
    let tls = uc_transport::https_client::create_https_client_config(
        extra_ca_pem,
        uc_transport::tls::MinTlsVersion::V1_2,
    )
    .map_err(|e| e.to_string())?;
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .connect_timeout(connect_timeout)
        .timeout(total_timeout)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())
}

/// Strip the password from a Postgres DSN so it can be safely logged.
fn scrub_dsn(dsn: &str) -> String {
    // Naive: replace `user:pass@host` with `user:***@host`. Doesn't
    // handle every DSN form (e.g., URL-encoded creds) but catches the
    // typical postgres://user:pass@host/db shape we emit from Helm.
    if let Some(at) = dsn.find('@')
        && let Some(scheme_end) = dsn.find("://")
    {
        let after_scheme = scheme_end + 3;
        if let Some(colon) = dsn[after_scheme..at].find(':') {
            let mut out = String::with_capacity(dsn.len());
            out.push_str(&dsn[..=(after_scheme + colon)]);
            out.push_str("***");
            out.push_str(&dsn[at..]);
            return out;
        }
    }
    dsn.to_string()
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::*;

    #[test]
    fn oidc_http_client_timeout_consts() {
        assert_eq!(OIDC_CONNECT_TIMEOUT, Duration::from_secs(5));
        assert_eq!(OIDC_TOTAL_TIMEOUT, Duration::from_secs(10));
    }

    #[test]
    fn oidc_http_client_builds_with_defaults() {
        assert!(oidc_http_client(None).is_ok());
    }

    /// Accepts and never answers: the total timeout must end the request.
    #[tokio::test]
    async fn oidc_http_client_has_connect_and_total_timeouts() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((sock, _)) = listener.accept().await {
                // Keep the connection open, never answer.
                tokio::spawn(async move {
                    let _sock = sock;
                    std::future::pending::<()>().await;
                });
            }
        });
        let total = Duration::from_millis(200);
        let http = oidc_http_client_with(None, Duration::from_millis(100), total).unwrap();
        let started = std::time::Instant::now();
        let err = http
            .get(format!("http://{addr}/"))
            .send()
            .await
            .unwrap_err();
        assert!(err.is_timeout(), "{err}");
        assert!(started.elapsed() < total + Duration::from_secs(2));
    }

    /// A 3xx is handed back to the caller; the target is never requested.
    #[tokio::test]
    async fn oidc_http_client_does_not_follow_redirects() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let elsewhere = Arc::new(AtomicUsize::new(0));
        let seen = elsewhere.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                let resp: &[u8] = if buf.starts_with(b"GET /elsewhere ") {
                    seen.fetch_add(1, Ordering::SeqCst);
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    b"HTTP/1.1 302 Found\r\nLocation: /elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = sock.write_all(resp).await;
            }
        });
        let http = oidc_http_client(None).unwrap();
        let resp = http
            .get(format!("http://{addr}/.well-known/openid-configuration"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
        assert_eq!(elsewhere.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn oidc_http_client_missing_extra_ca_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("absent.pem");
        let err = oidc_http_client(Some(path.to_str().unwrap())).unwrap_err();
        assert!(matches!(err, StateError::OidcHttp(_)), "{err}");
    }

    #[test]
    fn oidc_http_client_extra_ca_without_certificate_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("not-a-cert.pem");
        std::fs::write(&path, b"not a certificate\n").unwrap();
        let err = oidc_http_client(Some(path.to_str().unwrap())).unwrap_err();
        assert!(matches!(err, StateError::OidcHttp(_)), "{err}");
    }

    #[test]
    fn oidc_http_client_extra_ca_with_bad_pem_body_fails() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("bad.pem");
        std::fs::write(
            &path,
            b"-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(matches!(
            oidc_http_client(Some(path.to_str().unwrap())),
            Err(StateError::OidcHttp(_))
        ));
    }
}

// SR-16: management-plane HTTP clients are CNSA-only (uc-transport
// `create_https_client_config` via reqwest `use_preconfigured_tls`).
#[cfg(test)]
#[path = "../../../uc/uc-transport/tests/common/cnsa_reqwest_checks.rs"]
mod cnsa_reqwest_checks;

#[cfg(test)]
mod sr16_http_client_tests {
    use super::cnsa_reqwest_checks as checks;

    #[tokio::test]
    async fn sbc_api_server_oidc_http_client_trusts_extra_ca() {
        checks::assert_trusts_extra_ca(super::build_oidc_http_client).await;
    }

    #[tokio::test]
    async fn sbc_api_server_oidc_http_client_refuses_non_cnsa_server() {
        checks::assert_refuses_non_cnsa(super::build_oidc_http_client).await;
    }

    /// Child half (no-op unless re-executed with `SSL_CERT_FILE`).
    #[tokio::test]
    async fn proxy_client_os_roots_child() {
        checks::os_roots_child(super::build_daemon_http_client).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sbc_api_server_proxy_http_client_refuses_non_cnsa_server() {
        let child = checks::fx::test_name(module_path!(), "proxy_client_os_roots_child");
        checks::assert_os_roots_trusted_and_non_cnsa_refused(child, true).await;
    }

    #[test]
    fn sbc_api_server_proxy_http_client_builds_for_plain_http() -> Result<(), super::StateError> {
        // The proxy talks plain HTTP to the daemon in dev setups; building
        // it must not need a process-default provider (reqwest without a
        // provider panics in `build()`).
        super::build_daemon_http_client()?;
        Ok(())
    }
}
