//! sbc-client-config-server — soft-client discovery + provisioning pod.
//!
//! Implements the provisioning service from docs/CLIENT-PROVISIONING-OIDC.md:
//!
//! - `GET /.well-known/sip-client-config` — unauthenticated discovery
//!   document (OIDC issuer/client id, this POP's config endpoint). Served
//!   behind the anycast VIP; this is the soft client's first contact after
//!   the user types the service domain.
//! - `GET /v1/client-config` — per-user SIP configuration (DN, SIP URI,
//!   POP-scoped registrar domain for RFC 3263 NAPTR/SRV resolution).
//!   Authorized by an OIDC bearer token (Keycloak) validated against the
//!   `IdP`'s JWKS: signature, `iss`, `aud`, `exp`, `sip` scope, `dn` claim.
//!
//! Stateless by design — user identity comes from token claims, policy
//! from env — so the pod scales horizontally per POP and needs no
//! database. Runs as its own pod so soft-client sign-in rolls and
//! recovers independently of the SIP-serving daemon.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

mod config;
mod handlers;

use config::Config;
use handlers::AppState;
use proto_jwt::{JwksCache, Validator, ValidatorConfig};

/// Builds the `IdP` (OIDC metadata / JWKS) HTTP client: CNSA suites and
/// groups only, OS trust store plus the optional extra CA bundle
/// (`SBC_CLIENT_CONFIG_EXTRA_CA_CERT_FILE`), no redirects (only the
/// configured issuer and its `jwks_uri` are requested).
///
/// ## NIST 800-53 Rev5: SC-8(1), SC-13, IA-5(2)
fn build_http_client(extra_ca_pem: Option<&[u8]>) -> Result<reqwest::Client, String> {
    let tls = uc_transport::https_client::create_https_client_config(
        extra_ca_pem,
        uc_transport::tls::MinTlsVersion::V1_2,
    )
    .map_err(|e| e.to_string())?;
    reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::none())
        .use_preconfigured_tls(tls)
        .build()
        .map_err(|e| e.to_string())
}

/// Builds the bearer-token validator and warms its key cache.
///
/// A failed warm-up is not an error: readiness gates traffic until the
/// `IdP` answers. A refused issuer or audience is one.
async fn build_verifier(cfg: &Config, http: reqwest::Client) -> Result<Arc<Validator>, String> {
    // NIST 800-53 Rev5: SC-8 (https issuer only)
    let jwks = JwksCache::new(http, cfg.oidc_issuer.clone())
        .map(Arc::new)
        .map_err(|e| format!("SBC_CLIENT_CONFIG_OIDC_ISSUER: {e}"))?;
    if let Err(e) = jwks.refresh().await {
        warn!(issuer = %cfg.oidc_issuer, error = %e, "JWKS prefetch failed; pod stays not-ready until the IdP is reachable");
    }
    // NIST 800-53 Rev5: IA-2, AC-3 (non-empty iss/aud enforced)
    Validator::new(
        jwks,
        ValidatorConfig::new(cfg.oidc_issuer.clone(), vec![cfg.oidc_audience.clone()]),
    )
    .map(Arc::new)
    .map_err(|e| e.to_string())
}

// Linear startup sequence (logging, config, JWKS, router, listener).
#[allow(clippy::too_many_lines)]
#[tokio::main(flavor = "multi_thread")]
async fn main() -> ExitCode {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("info,sbc_client_config_server=debug"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .json()
        .init();

    info!(
        version = env!("CARGO_PKG_VERSION"),
        "sbc-client-config-server starting"
    );

    let cfg = match Config::from_env() {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "config error");
            return ExitCode::from(2);
        }
    };

    let mut extra_ca = None;
    if let Some(ref path) = cfg.extra_ca_cert_file {
        match std::fs::read(path) {
            Ok(pem) => {
                info!(path, "loaded extra CA certificate");
                extra_ca = Some(pem);
            }
            Err(e) => {
                error!(path, error = %e, "failed to read extra CA cert file");
                return ExitCode::from(3);
            }
        }
    }

    let http = match build_http_client(extra_ca.as_deref()) {
        Ok(c) => c,
        Err(e) => {
            error!(error = %e, "http client build failed");
            return ExitCode::from(3);
        }
    };

    let verifier = match build_verifier(&cfg, http).await {
        Ok(v) => v,
        Err(e) => {
            error!(error = %e, "OIDC validator config error");
            return ExitCode::from(2);
        }
    };
    info!(
        issuer = %cfg.oidc_issuer,
        audience = %cfg.oidc_audience,
        pop = %cfg.pop_id,
        registrar = %cfg.registrar_domain,
        "verifier ready"
    );

    let listen_addr = cfg.listen_addr;
    let app = handlers::router(AppState {
        cfg: Arc::new(cfg),
        verifier,
        start_time: std::time::Instant::now(),
    });

    let listener = match tokio::net::TcpListener::bind(listen_addr).await {
        Ok(l) => l,
        Err(e) => {
            error!(addr = %listen_addr, error = %e, "bind failed");
            return ExitCode::from(4);
        }
    };
    info!(addr = %listen_addr, "listening");

    let shutdown = async {
        let ctrl_c = async {
            let _ = tokio::signal::ctrl_c().await;
        };
        #[cfg(unix)]
        let term = async {
            use tokio::signal::unix::{SignalKind, signal};
            if let Ok(mut s) = signal(SignalKind::terminate()) {
                s.recv().await;
            }
        };
        #[cfg(not(unix))]
        let term = std::future::pending::<()>();
        tokio::select! {
            () = ctrl_c => info!("SIGINT received, shutting down"),
            () = term => info!("SIGTERM received, shutting down"),
        }
    };

    if let Err(e) = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown)
        .await
    {
        error!(error = %e, "server error");
        return ExitCode::from(5);
    }
    info!("clean shutdown");
    ExitCode::SUCCESS
}

// SR-16: the JWKS HTTP client is CNSA-only (uc-transport
// `create_https_client_config` via reqwest `use_preconfigured_tls`), and
// the binary links the FIPS module.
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
    async fn sbc_client_config_server_http_client_trusts_extra_ca() {
        checks::assert_trusts_extra_ca(super::build_http_client).await;
    }

    #[tokio::test]
    async fn sbc_client_config_server_http_client_refuses_non_cnsa_server() {
        checks::assert_refuses_non_cnsa(super::build_http_client).await;
    }

    /// A 3xx is handed back to the caller; the target is never requested.
    #[tokio::test]
    async fn sbc_client_config_server_http_client_does_not_follow_redirects() {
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
        let http = super::build_http_client(None).unwrap();
        let resp = http
            .get(format!("http://{addr}/.well-known/openid-configuration"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FOUND);
        assert_eq!(elsewhere.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn sbc_client_config_server_links_fips_provider() {
        // The dev-dep rustls does not enable `fips`; only the binary's own
        // dependency graph (uc-transport `https-client`) can turn it on.
        assert!(
            rustls::crypto::aws_lc_rs::default_provider().fips(),
            "rustls aws-lc-rs provider is not the FIPS module"
        );
    }
}
