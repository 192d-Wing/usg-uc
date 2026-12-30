//! The `sbc-api-server` binary refuses to start with an OIDC
//! issuer that is not https, before it opens a connection or a listener.
//!
//! NIST 800-53 Rev5: SC-8, CM-6, SC-24. OIDC Discovery §3.
#![allow(clippy::unwrap_used)]

use std::process::{Command, Output};

/// Runs the service with `issuer` and an otherwise valid environment. The
/// listen address is not local, so a service that accepts the issuer ends as
/// well, with another status.
fn start(issuer: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sbc-api-server"))
        .env("RUST_LOG", "info")
        .env("SBC_API_LISTEN_ADDR", "192.0.2.1:9")
        .env("SBC_POSTGRES_URL", "postgres://127.0.0.1:1/x")
        .env("SBC_DAEMON_GRPC_URL", "http://127.0.0.1:1")
        .env("SBC_DAEMON_HTTP_URL", "http://127.0.0.1:1")
        .env("SBC_USER_HA1_KEY_FILE", "/nonexistent/key")
        .env("SBC_OIDC_AUDIENCE", "sbc")
        .env("SBC_API_AUDIT_PATH", "/nonexistent/audit.log")
        .env("SBC_OIDC_ISSUER", issuer)
        .output()
        .unwrap()
}

#[test]
fn plain_http_issuer_stops_the_service() {
    for issuer in [
        "http://idp.example.test/realms/x",
        "HTTP://idp.example.test/realms/x",
        "https://user@idp.example.test/realms/x",
    ] {
        let out = start(issuer);
        let log = String::from_utf8_lossy(&out.stdout);
        assert_eq!(out.status.code(), Some(2), "{issuer}: {log}");
        assert!(log.contains("config error"), "{log}");
        assert!(log.contains("SBC_OIDC_ISSUER"), "{log}");
        assert!(!log.contains("idp.example.test"), "{log}");
        assert!(!log.contains("listening"), "{log}");
    }
}

/// The same environment with an https issuer gets past the configuration, to
/// the audit file that cannot be opened.
#[test]
fn https_issuer_passes_the_configuration() {
    let out = start("https://idp.example.test/realms/x");
    let log = String::from_utf8_lossy(&out.stdout);
    assert_eq!(out.status.code(), Some(5), "{log}");
    assert!(!log.contains("config error"), "{log}");
}
