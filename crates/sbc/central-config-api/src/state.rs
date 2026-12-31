//! Shared application state and its construction.

use std::sync::Arc;
use std::time::Instant;

use proto_jwt::{JwksCache, Validator, ValidatorConfig};
use thiserror::Error;

use central_config_store::CentralConfigStore;

use crate::config::Config;

/// The OAuth scope a site's `config-sync` service-account token must
/// carry. A protocol constant, not operator-tunable.
pub const SYNC_SCOPE: &str = "config-sync";

/// The base OAuth scope every operator token must carry to reach the
/// operator surface (the dashboard / admin tooling). This is only the
/// coarse "may use the operator API" gate; *what* an operator may do is
/// decided per-request by ABAC ([`crate::policy`]) from the token's `roles`
/// and `sites` claims. Distinct from [`SYNC_SCOPE`]: a site's pull
/// credential can never reach this surface, and an operator credential can
/// never masquerade as a site's sync agent.
pub const OPERATOR_SCOPE: &str = "config";

/// State init errors.
#[derive(Debug, Error)]
pub enum StateError {
    /// The central store could not be opened or migrated.
    #[error("central store: {0}")]
    Store(String),
    /// The configured extra OIDC CA cert could not be read or parsed. Fatal:
    /// without it, JWKS fetches fail and every token is rejected, so the API
    /// would be uselessly up. Fail fast instead.
    #[error("oidc CA cert: {0}")]
    OidcCa(String),
    /// The OIDC issuer/audience policy was refused (issuer not an https
    /// URL, empty audience). Fatal: neither check can be disabled.
    #[error("oidc validator config: {0}")]
    OidcConfig(String),
}

/// Handler-shared state: the store and the two scope-specific validators.
pub struct AppState {
    /// The central config store (writes + sync reads).
    pub store: CentralConfigStore,
    /// Validates site service-account tokens (requires [`SYNC_SCOPE`]) for
    /// the `/v1/sync` surface.
    pub sync_validator: Arc<Validator>,
    /// Validates operator tokens (requires [`OPERATOR_SCOPE`]) for the
    /// operator surface. Shares the same issuer/audience/JWKS as
    /// `sync_validator`; only the required scope differs. Per-action
    /// authorization is then applied by [`crate::policy`].
    pub admin_validator: Arc<Validator>,
    /// Process start, for uptime in the health endpoint.
    pub start_time: Instant,
}

impl AppState {
    /// Connect the store and build the scope-specific validators.
    ///
    /// # Errors
    /// [`StateError::Store`] if the database can't be reached or migrated,
    /// [`StateError::OidcCa`] if the `IdP` HTTP client cannot be built, or
    /// [`StateError::OidcConfig`] if the issuer or audience is refused.
    pub async fn build(cfg: &Config) -> Result<Arc<Self>, StateError> {
        let store = CentralConfigStore::connect_with(central_config_store::StoreConfig {
            primary_url: &cfg.database_url,
            replica_url: cfg.database_ro_url.as_deref(),
            max_connections: cfg.db_max_connections,
            application_name: "central-config-api",
        })
        .await
        .map_err(|e| StateError::Store(e.to_string()))?;

        // CNSA-only HTTP client for JWKS fetches; one cache, two validators.
        // An extra CA cert is trusted when the IdP is fronted by an internal
        // CA the OS trust store doesn't include.
        let extra_ca = match cfg.oidc_extra_ca_cert_file.as_deref() {
            Some(path) => {
                let pem = tokio::fs::read(path)
                    .await
                    .map_err(|e| StateError::OidcCa(format!("read {path}: {e}")))?;
                tracing::info!(path, "loaded extra CA certificate for IdP JWKS fetch");
                Some(pem)
            }
            None => None,
        };
        let http = build_jwks_http_client(extra_ca.as_deref())?;
        // NIST 800-53 Rev5: SC-8 (https issuer only)
        let jwks = JwksCache::new(http, cfg.oidc_issuer.clone())
            .map(Arc::new)
            .map_err(|e| StateError::OidcConfig(format!("CENTRAL_OIDC_ISSUER: {e}")))?;
        // Prime the JWKS once at startup (best-effort) so /readyz reflects
        // real IdP reachability instead of staying unready until the first
        // token validation triggers a lazy fetch.
        if let Err(e) = jwks.refresh().await {
            tracing::warn!(error = %e, issuer = %cfg.oidc_issuer,
                "initial JWKS prime failed; will refresh on first token use");
        }
        // NIST 800-53 Rev5: IA-2, AC-3 (non-empty iss/aud enforced)
        let validator_for = |scope: &'static str| {
            Validator::new(
                Arc::clone(&jwks),
                ValidatorConfig {
                    issuer: cfg.oidc_issuer.clone(),
                    audiences: vec![cfg.oidc_audience.clone()],
                    required_scope: scope,
                    leeway_secs: 30,
                },
            )
            .map(Arc::new)
            .map_err(|e| StateError::OidcConfig(e.to_string()))
        };

        Ok(Arc::new(Self {
            store,
            sync_validator: validator_for(SYNC_SCOPE)?,
            admin_validator: validator_for(OPERATOR_SCOPE)?,
            start_time: Instant::now(),
        }))
    }
}

/// Builds the `IdP` (OIDC metadata / JWKS) HTTP client: CNSA suites and
/// groups only, OS trust store plus the optional extra CA bundle
/// (`CENTRAL_OIDC_EXTRA_CA_CERT_FILE`), no redirects (only the configured
/// issuer and its `jwks_uri` are requested).
///
/// ## NIST 800-53 Rev5: SC-8(1), SC-13, IA-5(2)
///
/// # Errors
/// [`StateError::OidcCa`] if the extra CA holds no usable certificate, the
/// trust store is empty, or the client cannot be built.
pub fn build_jwks_http_client(extra_ca_pem: Option<&[u8]>) -> Result<reqwest::Client, StateError> {
    let tls = uc_transport::https_client::create_https_client_config(
        extra_ca_pem,
        uc_transport::tls::MinTlsVersion::V1_2,
    )
    .map_err(|e| StateError::OidcCa(e.to_string()))?;
    reqwest::Client::builder()
        .connect_timeout(std::time::Duration::from_secs(5))
        .timeout(std::time::Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .use_preconfigured_tls(tls)
        .build()
        .map_err(|e| StateError::OidcCa(format!("build HTTP client: {e}")))
}

// SR-16: the JWKS HTTP client is CNSA-only (uc-transport
// `create_https_client_config` via reqwest `use_preconfigured_tls`).
#[cfg(test)]
#[path = "../../../uc/uc-transport/tests/common/cnsa_reqwest_checks.rs"]
mod cnsa_reqwest_checks;

#[cfg(test)]
#[allow(clippy::unwrap_used)] // test code
mod sr16_http_client_tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    use super::cnsa_reqwest_checks as checks;

    #[tokio::test]
    async fn central_config_api_http_client_trusts_extra_ca() {
        checks::assert_trusts_extra_ca(super::build_jwks_http_client).await;
    }

    #[tokio::test]
    async fn central_config_api_http_client_refuses_non_cnsa_server() {
        checks::assert_refuses_non_cnsa(super::build_jwks_http_client).await;
    }

    /// A 3xx is handed back to the caller; the target is never requested.
    #[tokio::test]
    async fn central_config_api_http_client_does_not_follow_redirects() {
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
        let http = super::build_jwks_http_client(None).unwrap();
        let resp = http
            .get(format!("http://{addr}/.well-known/openid-configuration"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
        assert_eq!(elsewhere.load(Ordering::SeqCst), 0);
    }
}
