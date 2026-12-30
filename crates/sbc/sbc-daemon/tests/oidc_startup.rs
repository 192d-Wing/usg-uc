//! The `sbc-daemon` binary refuses to start in bearer mode with an OIDC
//! issuer that is not https.
//!
//! NIST 800-53 Rev5: SC-8, CM-6, SC-24, AU-2. OIDC Discovery §3.
#![allow(clippy::unwrap_used)]

use std::process::Command;
use std::time::{Duration, Instant};

#[test]
fn bearer_mode_with_plain_http_issuer_stops_the_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("sbc.toml");
    // Loopback only, in case the daemon gets as far as its listeners.
    let settings = "[transport]\nudp_listen = [\"127.0.0.1:0\"]\n\
                    tcp_listen = [\"127.0.0.1:0\"]\n[cdr]\nenabled = false\n";
    std::fs::write(&config, settings).unwrap();
    let log = dir.path().join("log");
    let out = std::fs::File::create(&log).unwrap();
    let mut daemon = Command::new(env!("CARGO_BIN_EXE_sbc-daemon"))
        .arg("--config")
        .arg(&config)
        .current_dir(dir.path())
        .env("RUST_LOG", "info")
        .env("SBC_AUTH_MODE", "bearer")
        .env("SBC_OIDC_ISSUER", "http://idp.example.test/realms/voice")
        .stderr(out.try_clone().unwrap())
        .stdout(out)
        .spawn()
        .unwrap();
    // A daemon that starts does not end by itself.
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut ended = false;
    while !ended && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
        ended = !matches!(daemon.try_wait(), Ok(None));
    }
    let _ = daemon.kill();
    let status = daemon.wait().unwrap();
    let log = std::fs::read_to_string(&log).unwrap();
    assert!(ended, "the daemon started: {log}");
    assert!(!status.success(), "{log}");
    assert!(log.contains("SBC_OIDC_ISSUER"), "{log}");
    assert!(log.contains("invalid issuer"), "audited: {log}");
    assert!(!log.contains("idp.example.test"), "{log}");
}
