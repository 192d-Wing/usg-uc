//! The `sbc-client-config-server` binary refuses to start with an OIDC
//! issuer that is not https, before it opens a connection or a listener.
//!
//! NIST 800-53 Rev5: SC-8, CM-6, SC-24. OIDC Discovery §3.
#![allow(clippy::unwrap_used)]

use std::process::{Command, Output};

/// Runs the service with `issuer` and an otherwise valid environment. The
/// listen address is not local, so a service that accepts the issuer ends as
/// well, with another status.
fn start(issuer: &str) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sbc-client-config-server"))
        .env("RUST_LOG", "info")
        .env("SBC_CLIENT_CONFIG_LISTEN_ADDR", "192.0.2.1:9")
        .env("SBC_CLIENT_CONFIG_POP_ID", "pop")
        .env("SBC_CLIENT_CONFIG_PUBLIC_URL", "https://pop.example.test")
        .env("SBC_CLIENT_CONFIG_OIDC_CLIENT_ID", "softclient")
        .env("SBC_CLIENT_CONFIG_SIP_DOMAIN", "example.test")
        .env("SBC_CLIENT_CONFIG_REGISTRAR_DOMAIN", "example.test")
        .env("SBC_CLIENT_CONFIG_OIDC_ISSUER", issuer)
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
        assert!(log.contains("SBC_CLIENT_CONFIG_OIDC_ISSUER"), "{log}");
        assert!(!log.contains("idp.example.test"), "{log}");
        assert!(!log.contains("listening"), "{log}");
    }
}
