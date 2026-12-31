//! Env-only config for sbc-api-server.
//!
//! No TOML, no flags — everything sbc-api needs is supplied by Helm via
//! the Deployment's env / envFrom. Keeps the binary small and removes a
//! config-precedence story we'd otherwise have to document.

use std::net::SocketAddr;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("missing required env var: {0}")]
    Missing(&'static str),
    #[error("invalid {var}: {reason}")]
    Invalid { var: &'static str, reason: String },
}

#[derive(Debug, Clone)]
pub struct Config {
    /// Where to listen for HTTP requests. Defaults to `0.0.0.0:80` to
    /// match the daemon's old API port — the frontend nginx upstream
    /// can stay the same shape after the cutover.
    pub listen_addr: SocketAddr,

    /// Postgres DSN. Same env var the daemon uses; in Helm both pods
    /// mount the same Secret.
    pub database_url: String,

    /// Daemon's gRPC endpoint (`http://host:port`). Used for the three
    /// sync services. No default — sbc-api refuses to start without it
    /// because every write handler needs a working gRPC channel.
    pub daemon_grpc_url: String,

    /// Daemon's REST endpoint (`http://host:port`). Used by the
    /// reverse-proxy fallback for the few read-only endpoints sbc-api
    /// doesn't own (CDRs and dial-plan reads).
    pub daemon_http_url: String,

    /// Optional OIDC issuer. When set (with `oidc_audience`), the auth
    /// middleware *also* accepts operator OIDC bearer tokens (scope
    /// `config-admin`) — so the dashboard uses one token for both the
    /// central config API and this per-site API. The legacy cookie/HMAC
    /// admin login keeps working alongside it. Must be an `https://` URL
    /// (`proto_jwt::check_issuer`); anything else stops startup.
    pub oidc_issuer: Option<String>,
    /// Accepted OIDC audience (required iff `oidc_issuer` is set).
    pub oidc_audience: Option<String>,

    /// Networks (CIDRs) from which an `X-Real-IP` header is trusted —
    /// the frontend nginx pod range. Parsed from `SBC_TRUSTED_PROXIES`
    /// (comma-separated). The login rate limiter keys on the real
    /// client IP only when the request's TCP peer is one of these; a
    /// caller connecting directly to this pod (bypassing nginx) can't
    /// forge its address. Empty = trust no proxy: `X-Real-IP` is ignored
    /// and the limiter keys on the TCP peer.
    pub trusted_proxies: Vec<ipnet::IpNet>,

    /// Client certificate for mTLS to the daemon's gRPC listener
    /// (`SBC_DAEMON_GRPC_TLS_{CA,CERT,KEY}_FILE`, all three or none). The
    /// daemon serves `CdrService` (PII) only over mTLS or loopback.
    ///
    /// ## NIST 800-53 Rev5: IA-3 (Device Identification and Authentication), SC-8
    pub daemon_grpc_tls: Option<GrpcClientTls>,

    /// File holding the AES-256-GCM key (64 hex chars) that seals SIP
    /// digest HA1 values at rest (`SBC_USER_HA1_KEY_FILE`, required).
    /// Must be owner-only and owned by the sbc-api uid.
    ///
    /// ## NIST 800-53 Rev5: SC-28(1), SC-12
    pub user_ha1_key_file: std::path::PathBuf,

    /// Optional hash-chained audit file (`SBC_API_AUDIT_PATH`, absolute).
    /// Unset (or empty): audit records go to the tracing output (target
    /// `audit`) and must be shipped off-host by the log pipeline.
    ///
    /// The file is rotated within the bound read by [`audit_sink_from_env`].
    ///
    /// ## NIST 800-53 Rev5: AU-9, AU-12
    pub audit_path: Option<std::path::PathBuf>,
}

/// PEM file paths for the daemon gRPC mTLS client.
#[derive(Debug, Clone)]
pub struct GrpcClientTls {
    /// CA that signed the daemon's server certificate.
    pub ca: std::path::PathBuf,
    /// Client certificate chain.
    pub cert: std::path::PathBuf,
    /// Client private key.
    pub key: std::path::PathBuf,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let listen_addr = std::env::var("SBC_API_LISTEN_ADDR")
            .unwrap_or_else(|_| "0.0.0.0:80".to_string())
            .parse()
            .map_err(|e: std::net::AddrParseError| ConfigError::Invalid {
                var: "SBC_API_LISTEN_ADDR",
                reason: e.to_string(),
            })?;

        let database_url = std::env::var("SBC_POSTGRES_URL")
            .map_err(|_| ConfigError::Missing("SBC_POSTGRES_URL"))?;

        let daemon_grpc_url = std::env::var("SBC_DAEMON_GRPC_URL")
            .map_err(|_| ConfigError::Missing("SBC_DAEMON_GRPC_URL"))?;

        let daemon_http_url = std::env::var("SBC_DAEMON_HTTP_URL")
            .map_err(|_| ConfigError::Missing("SBC_DAEMON_HTTP_URL"))?;

        let (oidc_issuer, oidc_audience) = parse_oidc(
            std::env::var("SBC_OIDC_ISSUER").ok(),
            std::env::var("SBC_OIDC_AUDIENCE").ok(),
        )?;

        let trusted_proxies = sbc_http_util::parse_cidr_list(
            &std::env::var("SBC_TRUSTED_PROXIES").unwrap_or_default(),
        )
        .map_err(|reason| ConfigError::Invalid {
            var: "SBC_TRUSTED_PROXIES",
            reason,
        })?;

        let tls_var = |k: &'static str| std::env::var(k).ok().filter(|s| !s.is_empty());
        let daemon_grpc_tls = match (
            tls_var("SBC_DAEMON_GRPC_TLS_CA_FILE"),
            tls_var("SBC_DAEMON_GRPC_TLS_CERT_FILE"),
            tls_var("SBC_DAEMON_GRPC_TLS_KEY_FILE"),
        ) {
            (None, None, None) => None,
            (Some(ca), Some(cert), Some(key)) => Some(GrpcClientTls {
                ca: ca.into(),
                cert: cert.into(),
                key: key.into(),
            }),
            _ => {
                return Err(ConfigError::Invalid {
                    var: "SBC_DAEMON_GRPC_TLS_{CA,CERT,KEY}_FILE",
                    reason: "set all three or none".to_string(),
                });
            }
        };

        let user_ha1_key_file = std::env::var("SBC_USER_HA1_KEY_FILE")
            .ok()
            .filter(|s| !s.is_empty())
            .ok_or(ConfigError::Missing("SBC_USER_HA1_KEY_FILE"))?
            .into();

        let audit_path = parse_audit_path(
            "SBC_API_AUDIT_PATH",
            std::env::var("SBC_API_AUDIT_PATH").ok(),
        )?;

        Ok(Self {
            listen_addr,
            database_url,
            daemon_grpc_url,
            daemon_http_url,
            oidc_issuer,
            oidc_audience,
            trusted_proxies,
            daemon_grpc_tls,
            user_ha1_key_file,
            audit_path,
        })
    }
}

/// Operator OIDC settings, in the order (issuer, audience). Both are
/// optional (empty means unset) but must come as a pair, and the issuer
/// must be an `https` URL.
///
/// # Errors
/// [`ConfigError::Invalid`] when only one is set or the issuer is refused.
// NIST 800-53 Rev5: SC-8, CM-6
fn parse_oidc(
    issuer: Option<String>,
    audience: Option<String>,
) -> Result<(Option<String>, Option<String>), ConfigError> {
    let issuer = issuer.filter(|s| !s.is_empty());
    let audience = audience.filter(|s| !s.is_empty());
    if issuer.is_some() != audience.is_some() {
        return Err(ConfigError::Invalid {
            var: "SBC_OIDC_ISSUER/SBC_OIDC_AUDIENCE",
            reason: "set both or neither".to_string(),
        });
    }
    if let Some(iss) = issuer.as_deref() {
        proto_jwt::check_issuer(iss).map_err(|e| ConfigError::Invalid {
            var: "SBC_OIDC_ISSUER",
            reason: e.to_string(),
        })?;
    }
    Ok((issuer, audience))
}

/// Audit file size bound: `SBC_API_AUDIT_MAX_FILE_MB` 1..=4096 (default
/// 64), `SBC_API_AUDIT_MAX_FILES` 1..=1024 (default 16) and
/// `SBC_API_AUDIT_ON_FULL` `overwrite_oldest` (default) or `stop`. On disk
/// at most `(max files + 1) x max file size`.
///
/// ## NIST 800-53 Rev5: AU-4, AU-5, CM-6
///
/// # Errors
/// [`ConfigError::Invalid`] for an out-of-range or unknown value.
pub fn audit_sink_from_env() -> Result<uc_audit::sink::FileSinkOptions, ConfigError> {
    parse_audit_sink(|k| std::env::var(k).ok())
}

/// [`audit_sink_from_env`] over a lookup.
///
/// ## NIST 800-53 Rev5: AU-4, AU-5, CM-6
fn parse_audit_sink(
    get: impl Fn(&'static str) -> Option<String>,
) -> Result<uc_audit::sink::FileSinkOptions, ConfigError> {
    uc_audit::sink::FileSinkOptions::from_env_values(
        [
            "SBC_API_AUDIT_MAX_FILE_MB",
            "SBC_API_AUDIT_MAX_FILES",
            "SBC_API_AUDIT_ON_FULL",
        ],
        get,
    )
    .map_err(|(var, reason)| ConfigError::Invalid { var, reason })
}

/// Parses an optional audit-file path: empty means unset; a set value must
/// be absolute (no working-directory-relative audit trail).
///
/// ## NIST 800-53 Rev5: AU-9 (Protection of Audit Information)
fn parse_audit_path(
    var: &'static str,
    value: Option<String>,
) -> Result<Option<std::path::PathBuf>, ConfigError> {
    let Some(v) = value.filter(|s| !s.trim().is_empty()) else {
        return Ok(None);
    };
    let path = std::path::PathBuf::from(v);
    if !path.is_absolute() {
        return Err(ConfigError::Invalid {
            var,
            reason: "must be an absolute path".to_string(),
        });
    }
    Ok(Some(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SR-42: the audit rotation variables reach the sink options or are
    /// rejected. NIST 800-53 Rev5: AU-4, CM-6
    #[test]
    fn audit_sink_vars_parsed_and_rejected() {
        let o = parse_audit_sink(|_| None).ok().unwrap_or_default();
        assert_eq!(o, uc_audit::sink::FileSinkOptions::default());
        let o = parse_audit_sink(|k| match k {
            "SBC_API_AUDIT_MAX_FILE_MB" => Some("8".into()),
            "SBC_API_AUDIT_MAX_FILES" => Some("4".into()),
            "SBC_API_AUDIT_ON_FULL" => Some("stop".into()),
            _ => None,
        })
        .ok();
        assert_eq!(
            o.map(|o| (o.max_file_bytes, o.max_rotated_files, o.on_full)),
            Some((8 * 1024 * 1024, 4, uc_audit::sink::CapacityAction::Stop))
        );
        assert!(matches!(
            parse_audit_sink(|k| (k == "SBC_API_AUDIT_MAX_FILES").then(|| "0".into())),
            Err(ConfigError::Invalid {
                var: "SBC_API_AUDIT_MAX_FILES",
                ..
            })
        ));
    }

    #[test]
    fn oidc_issuer_must_be_https() {
        let p = |iss: &str| parse_oidc(Some(iss.to_string()), Some("usg-uc-config".to_string()));
        for iss in [
            "http://idp.example/realms/voice",
            "http://[2001:db8::10]:8080/realms/voice",
            "https://qa-user:qa-word@idp.example",
            "idp.example",
            " ",
        ] {
            let err = p(iss).err();
            assert!(
                matches!(
                    err,
                    Some(ConfigError::Invalid {
                        var: "SBC_OIDC_ISSUER",
                        ..
                    })
                ),
                "{iss}: {err:?}"
            );
            let text = err.map_or_else(String::new, |e| e.to_string());
            assert!(!text.contains("qa-"), "{text}");
        }
        let iss = "https://idp.example/realms/voice";
        assert_eq!(
            p(iss).ok(),
            Some((Some(iss.to_string()), Some("usg-uc-config".to_string())))
        );
    }

    #[test]
    fn oidc_is_optional_and_needs_both_values() {
        let s = |v: &str| Some(v.to_string());
        assert_eq!(parse_oidc(None, None).ok(), Some((None, None)));
        assert_eq!(parse_oidc(s(""), s("")).ok(), Some((None, None)));
        assert!(parse_oidc(s("https://idp.example"), None).is_err());
        assert!(parse_oidc(None, s("usg-uc-config")).is_err());
    }

    #[test]
    fn audit_path_empty_is_unset_and_relative_rejected() {
        let p = |v: Option<&str>| parse_audit_path("SBC_API_AUDIT_PATH", v.map(String::from));
        assert!(matches!(p(None), Ok(None)));
        assert!(matches!(p(Some("")), Ok(None)));
        assert!(matches!(p(Some("  ")), Ok(None)));
        assert!(matches!(
            p(Some("audit.log")),
            Err(ConfigError::Invalid {
                var: "SBC_API_AUDIT_PATH",
                ..
            })
        ));
        assert_eq!(
            p(Some("/var/log/sbc-api/audit.log")).ok().flatten(),
            Some(std::path::PathBuf::from("/var/log/sbc-api/audit.log"))
        );
    }
}
