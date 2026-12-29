//! Configuration validation.
//!
//! ## NIST 800-53 Rev5: CM-6 (Configuration Settings)
//!
//! Validates configuration settings for correctness and CNSA 2.0 compliance.
//!
//! Stringly-typed enum fields (trunk strategies, dial plan directions, header
//! manipulation actions, ...) are validated against the exact value sets the
//! daemon parses in `sbc-daemon/src/sip_stack.rs`. The daemon's `match`
//! statements have catch-all defaults, so an unknown value would otherwise be
//! silently misinterpreted instead of rejected.

use crate::error::{ConfigError, ConfigResult};
use crate::schema::SbcConfig;
use std::collections::HashSet;
use std::path::Path;
use uc_types::protocol::{CnsaCurve, CnsaHash, CnsaSrtpProfile};

/// Trunk group selection strategies accepted by the daemon
/// (`init_router_from_config`); anything else silently falls back to
/// `priority`.
const VALID_STRATEGIES: &[&str] = &[
    "priority",
    "round_robin",
    "weighted_random",
    "least_connections",
    "best_success_rate",
];

/// Trunk transport protocols accepted by the daemon; anything else silently
/// falls back to `udp`.
const VALID_TRUNK_PROTOCOLS: &[&str] = &["udp", "tcp", "tls"];

/// Bounds for `trunk_groups[].trunks[].options_ping_interval_secs`. The
/// monitor never pings faster than every 5 s.
const MIN_OPTIONS_PING_INTERVAL_SECS: u32 = 5;
const MAX_OPTIONS_PING_INTERVAL_SECS: u32 = 3600;

/// Call/rule directions accepted by the daemon; anything else silently falls
/// back to `outbound` (dial plans) or `both` (header manipulation).
const VALID_DIRECTIONS: &[&str] = &["inbound", "outbound", "both"];

/// Dial plan pattern types accepted by the daemon; anything else silently
/// falls back to `prefix`.
const VALID_PATTERN_TYPES: &[&str] = &["exact", "prefix", "wildcard", "any"];

/// Dial plan destination types accepted by the daemon; anything else silently
/// falls back to `trunk_group`.
const VALID_DESTINATION_TYPES: &[&str] = &["trunk_group", "registered_user", "static_uri"];

/// Number transform types accepted by the daemon; anything else silently
/// falls back to `none`.
const VALID_TRANSFORM_TYPES: &[&str] = &["none", "strip_prefix", "add_prefix", "replace_prefix"];

/// Header manipulation actions accepted by the daemon
/// (`parse_manipulation_action`); anything else silently falls back to `set`.
const VALID_MANIPULATION_ACTIONS: &[&str] =
    &["add", "set", "remove", "replace", "prepend", "append"];

/// Validates the entire configuration.
///
/// ## NIST 800-53 Rev5: CM-6 (Configuration Settings)
///
/// ## Errors
///
/// Returns an error if validation fails.
///
/// # Errors
/// Returns an error if the operation fails.
pub fn validate_config(config: &SbcConfig) -> ConfigResult<()> {
    validate_general(&config.general)?;
    validate_transport(&config.transport)?;
    validate_media(&config.media)?;
    validate_security(&config.security)?;
    validate_logging(&config.logging)?;
    validate_stir_shaken(config)?;
    validate_rate_limit(&config.rate_limit)?;
    validate_vps(config)?;
    validate_zones(&config.zones)?;
    validate_trunk_groups(config)?;
    validate_trunk_tls(config)?;
    validate_routing(config)?;
    validate_header_manipulation(config)?;
    validate_topology_hiding(config)?;
    validate_cdr(&config.cdr)?;
    validate_recording(config)?;
    validate_revocation(config)?;
    validate_digest_auth(&config.digest_auth)?;
    validate_unimplemented(config)?;
    #[cfg(feature = "cluster")]
    validate_cluster_admission(config)?;
    #[cfg(feature = "cluster")]
    validate_cluster_auth(config)?;
    #[cfg(feature = "cluster")]
    validate_storage(config)?;
    if let Some(grpc) = &config.grpc {
        validate_grpc(grpc)?;
    }

    Ok(())
}

/// `[digest_auth]`: REGISTER digest authentication (POA&M-270).
///
/// A half-configured section fails the load in both directions: auth on
/// without a realm or credentials file, and any other key of the section
/// (`realm`, `credentials_file`, `algorithm`, `nonce_ttl_secs`) named while
/// auth is off (an operator must never believe auth is on because a file
/// is named, and no accepted key is silently ignored). The credentials
/// file is not opened here; the daemon loads it at startup, so the config
/// validates where the secret is absent.
///
/// ## NIST 800-53 Rev5: CM-6, IA-5, SI-10; RFC 7616 §3.3
fn validate_digest_auth(cfg: &crate::schema::DigestAuthConfig) -> ConfigResult<()> {
    let err = |message: String| Err(ConfigError::Validation { message });
    if let Some(ttl) = cfg.nonce_ttl_secs
        && !(30..=3600).contains(&ttl)
    {
        return err(format!(
            "digest_auth.nonce_ttl_secs ({ttl}) must be in 30..=3600"
        ));
    }
    if let Some(realm) = &cfg.realm {
        // SI-10: the realm is written into a quoted-string in
        // WWW-Authenticate and is a field of the `:`-separated credentials
        // file, so it may not carry a quote, backslash, colon, whitespace
        // or control character.
        if realm.is_empty() || realm.len() > 255 {
            return err("digest_auth.realm must be 1..=255 bytes".to_string());
        }
        if !realm
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\' | b':'))
        {
            return err(
                "digest_auth.realm must be printable ASCII without '\"', '\\', ':' or whitespace"
                    .to_string(),
            );
        }
    }
    if let Some(path) = &cfg.credentials_file
        && !path.is_absolute()
    {
        return err("digest_auth.credentials_file must be an absolute path".to_string());
    }
    if cfg.require_auth {
        if cfg.realm.is_none() {
            return err("digest_auth.require_auth = true requires digest_auth.realm".to_string());
        }
        if cfg.credentials_file.is_none() {
            return err(
                "digest_auth.require_auth = true requires digest_auth.credentials_file".to_string(),
            );
        }
    } else {
        // Accepted keys must be enforced or rejected, never ignored.
        if cfg.realm.is_some() {
            return err(
                "digest_auth.realm is only valid with digest_auth.require_auth = true".to_string(),
            );
        }
        if cfg.credentials_file.is_some() {
            return err(
                "digest_auth.credentials_file is only valid with digest_auth.require_auth = true"
                    .to_string(),
            );
        }
        if cfg.algorithm.is_some() {
            return err(
                "digest_auth.algorithm is only valid with digest_auth.require_auth = true"
                    .to_string(),
            );
        }
        if cfg.nonce_ttl_secs.is_some() {
            return err(
                "digest_auth.nonce_ttl_secs is only valid with digest_auth.require_auth = true"
                    .to_string(),
            );
        }
    }
    Ok(())
}

/// Rejects config tables that are parsed but not implemented, so an
/// operator is never told by a clean config load that SNMP, syslog,
/// Prometheus or OTLP export (with its TLS and auth headers) is active.
/// The `[telemetry.otlp]` rejection only exists when sbc-config is built
/// with the `telemetry` feature (the daemon enables it); without it the
/// table is dropped as an unknown key, not rejected.
///
/// ## NIST 800-53 Rev5: CM-6, CM-7, SA-8 (POA&M-191)
fn validate_unimplemented(config: &SbcConfig) -> ConfigResult<()> {
    if config.monitoring.is_some() {
        return Err(ConfigError::Validation {
            message: "[monitoring] (metrics_bind, per_call_metrics, scrape_interval_secs, \
                      snmp, syslog) is not implemented; remove it. Prometheus/SNMP/syslog \
                      export is not available; use [cdr.syslog] for CDR forwarding"
                .to_string(),
        });
    }
    #[cfg(feature = "telemetry")]
    if config.telemetry.as_ref().is_some_and(|t| t.otlp.is_some()) {
        return Err(ConfigError::Validation {
            message: "[telemetry.otlp] is not implemented (export, tls and headers are not \
                      applied); remove it"
                .to_string(),
        });
    }
    Ok(())
}

/// `[cluster.auth]` is required when `cluster.enabled`: an enabled cluster
/// without a peer key would accept unauthenticated membership traffic once a
/// peer transport exists (POA&M-241). The key file itself is read by the
/// daemon at startup, so a config can be validated where the key is absent.
///
/// ## NIST 800-53 Rev5: CM-6 (Configuration Settings)
// IA-3, SC-23: prerequisite only, no peer transport (POA&M-241).
#[cfg(feature = "cluster")]
fn validate_cluster_auth(config: &SbcConfig) -> ConfigResult<()> {
    let Some(cluster) = &config.cluster else {
        return Ok(());
    };
    match &cluster.auth {
        None if cluster.enabled => Err(ConfigError::Validation {
            message: "cluster.auth { key_file, key_id } is required when cluster.enabled \
                      (POA&M-241)"
                .to_string(),
        }),
        Some(auth) if auth.key_file.as_os_str().is_empty() => Err(ConfigError::Validation {
            message: "cluster.auth.key_file must not be empty".to_string(),
        }),
        _ => Ok(()),
    }
}

/// `[storage]` transport policy, checked at load so a plaintext Redis or
/// PostgreSQL connection fails with a config error instead of at connect
/// time. Delegates to the uc-storage validators (one source of truth; the
/// connect-time check remains as defence in depth).
///
/// ## NIST 800-53 Rev5: SC-8, SC-8(1) (Cryptographic Protection), CM-6
#[cfg(feature = "cluster")]
fn validate_storage(config: &SbcConfig) -> ConfigResult<()> {
    storage_insecure_transport(config).map(|_| ())
}

/// Reports a `[storage]` backend running on the insecure-transport opt-in.
///
/// Returns `Ok(Some(backend))` when plaintext transport is permitted only by
/// `allow_insecure_transport`, so the daemon can warn at startup (CM-6).
/// `Ok(None)` means TLS with server
/// authentication, the in-memory backend, or no `[storage]` table.
///
/// # Errors
/// Returns [`ConfigError::Validation`] naming the offending key when the
/// selected backend's transport policy is violated or its table is missing.
#[cfg(feature = "cluster")]
pub fn storage_insecure_transport(config: &SbcConfig) -> ConfigResult<Option<&'static str>> {
    use crate::schema::StorageBackendType;
    let Some(storage) = &config.storage else {
        return Ok(None);
    };
    let (name, result) = match storage.backend {
        StorageBackendType::InMemory => return Ok(None),
        StorageBackendType::Redis => (
            "redis",
            storage
                .redis
                .as_ref()
                .map(crate::schema::RedisConfig::validate_transport_security),
        ),
        StorageBackendType::Postgres => (
            "postgres",
            storage
                .postgres
                .as_ref()
                .map(crate::schema::PostgresConfig::validate_transport_security),
        ),
    };
    match result {
        None => Err(ConfigError::Validation {
            message: format!("storage.backend = \"{name}\" requires a [storage.{name}] table"),
        }),
        Some(Err(e)) => Err(ConfigError::Validation {
            message: format!("storage.{name}: {e}"),
        }),
        Some(Ok(true)) => Ok(Some(name)),
        Some(Ok(false)) => Ok(None),
    }
}

/// `cluster.admission`: under `split = "divide"` every divided cap must
/// give each of `expected_nodes` at least one slot, and `expected_nodes`
/// is only accepted where it is enforced.
///
/// ## NIST 800-53 Rev5: CM-6, SC-5, CP-2(2)
#[cfg(feature = "cluster")]
fn validate_cluster_admission(config: &SbcConfig) -> ConfigResult<()> {
    use crate::schema::AdmissionSplit;
    let Some(cluster) = &config.cluster else {
        return Ok(());
    };
    let adm = &cluster.admission;
    match adm.split {
        AdmissionSplit::PerNode => {
            if adm.expected_nodes != 1 {
                return Err(ConfigError::Validation {
                    message:
                        "cluster.admission.expected_nodes is only used with split = \"divide\""
                            .to_string(),
                });
            }
            return Ok(());
        }
        AdmissionSplit::Divide => {}
    }
    if !cluster.enabled {
        return Err(ConfigError::Validation {
            message: "cluster.admission.split = \"divide\" requires cluster.enabled".to_string(),
        });
    }
    let n = adm.expected_nodes;
    if !(1..=uc_cluster::MAX_EXPECTED_NODES).contains(&n) {
        return Err(ConfigError::Validation {
            message: format!(
                "cluster.admission.expected_nodes must be 1-{}",
                uc_cluster::MAX_EXPECTED_NODES
            ),
        });
    }
    let too_small = |what: &str, cap: u32| -> ConfigResult<()> {
        if cap < n {
            return Err(ConfigError::Validation {
                message: format!(
                    "{what} ({cap}) is below cluster.admission.expected_nodes ({n}) with split = \"divide\""
                ),
            });
        }
        Ok(())
    };
    too_small("general.max_calls", config.general.max_calls)?;
    too_small(
        "general.max_registrations",
        config.general.max_registrations,
    )?;
    for group in &config.trunk_groups {
        for trunk in &group.trunks {
            too_small(&format!("trunk '{}' max_calls", trunk.id), trunk.max_calls)?;
        }
    }
    Ok(())
}

/// Most entries accepted in `grpc.allowed_client_names`.
pub const MAX_GRPC_ALLOWED_CLIENT_NAMES: usize = 64;

/// Longest entry in `grpc.allowed_client_names` (DNS name limit; URIs and
/// CNs are capped the same).
pub const MAX_GRPC_CLIENT_NAME_LEN: usize = 253;

/// `grpc.allowed_client_names` is only enforced under `require_mtls`, so a
/// list without it is rejected rather than silently ignored.
///
/// An enabled listener that is not on loopback must require mTLS and name
/// its clients in `allowed_client_names`, so every RPC on every service
/// passes the client-certificate allow-list; `require_mtls` needs all three
/// TLS paths, so a missing one is a startup error instead of a daemon
/// running without its listener.
///
/// ## NIST 800-53 Rev5: CM-6, CM-7, AC-3, IA-3, SC-7, SC-8
fn validate_grpc(config: &crate::schema::GrpcConfig) -> ConfigResult<()> {
    let err = |message: String| Err(ConfigError::Validation { message });
    if config.enabled {
        if !config.require_mtls && !config.listen_addr.ip().is_loopback() {
            return err(format!(
                "grpc.listen_addr {} is not a loopback address; a non-loopback gRPC \
                 listener requires grpc.require_mtls = true",
                config.listen_addr
            ));
        }
        if config.require_mtls
            && (config.tls_cert_path.is_none()
                || config.tls_key_path.is_none()
                || config.tls_ca_path.is_none())
        {
            return err(
                "grpc.require_mtls = true requires grpc.tls_cert_path, grpc.tls_key_path \
                 and grpc.tls_ca_path"
                    .to_string(),
            );
        }
        // Off loopback, chaining to the CA alone would admit any workload
        // the issuer signs for; name the permitted clients.
        if !config.listen_addr.ip().is_loopback() && config.allowed_client_names.is_empty() {
            return err(format!(
                "grpc.listen_addr {} is not a loopback address; grpc.allowed_client_names \
                 must list the permitted client certificate names",
                config.listen_addr
            ));
        }
    }
    if config.allowed_client_names.is_empty() {
        return Ok(());
    }
    if !config.require_mtls {
        return err(
            "grpc.allowed_client_names is only enforced with grpc.require_mtls = true".to_string(),
        );
    }
    if config.allowed_client_names.len() > MAX_GRPC_ALLOWED_CLIENT_NAMES {
        return err(format!(
            "grpc.allowed_client_names has more than {MAX_GRPC_ALLOWED_CLIENT_NAMES} entries"
        ));
    }
    for name in &config.allowed_client_names {
        let printable = name.bytes().all(|b| (0x21..=0x7e).contains(&b));
        if name.is_empty() || name.len() > MAX_GRPC_CLIENT_NAME_LEN || !printable {
            return err(format!(
                "grpc.allowed_client_names entry {name:?} must be 1..={MAX_GRPC_CLIENT_NAME_LEN} \
                 printable ASCII characters without spaces"
            ));
        }
    }
    Ok(())
}

fn validate_general(config: &crate::schema::GeneralConfig) -> ConfigResult<()> {
    if config.instance_name.is_empty() {
        return Err(ConfigError::Validation {
            message: "instance_name cannot be empty".to_string(),
        });
    }

    if config.max_calls == 0 {
        return Err(ConfigError::Validation {
            message: "max_calls must be greater than 0".to_string(),
        });
    }

    // The emergency reserve is enforced by admission control; an
    // out-of-range value is rejected, not ignored.
    //
    // ## 47 CFR 9.16; NIST 800-53 Rev5: CM-6, SC-5
    if let Some(reserve) = config.emergency_reserve_calls
        && !(1..=config.max_calls).contains(&reserve)
    {
        return Err(ConfigError::Validation {
            message: format!(
                "emergency_reserve_calls must be 1-{} (max_calls)",
                config.max_calls
            ),
        });
    }

    if config.max_registrations == 0 {
        return Err(ConfigError::Validation {
            message: "max_registrations must be greater than 0".to_string(),
        });
    }

    if !(1..=crate::schema::MAX_TRUNK_RETRY_AFTER_SECS).contains(&config.trunk_retry_after_max_secs)
    {
        return Err(ConfigError::Validation {
            message: format!(
                "trunk_retry_after_max_secs must be 1-{}",
                crate::schema::MAX_TRUNK_RETRY_AFTER_SECS
            ),
        });
    }

    Ok(())
}

fn validate_transport(config: &crate::schema::TransportConfig) -> ConfigResult<()> {
    // Must have at least one listen address
    let total_listeners = config.udp_listen.len()
        + config.tcp_listen.len()
        + config.tls_listen.len()
        + config.ws_listen.len()
        + config.wss_listen.len();

    if total_listeners == 0 {
        return Err(ConfigError::Validation {
            message: "at least one listen address must be configured".to_string(),
        });
    }

    // The WebSocket transport (RFC 7118) does not terminate TLS itself, so a
    // `wss_listen` entry would silently be plain WS. Refuse it rather than
    // advertise security that is not there.
    if !config.wss_listen.is_empty() {
        return Err(ConfigError::Validation {
            // POAM: POA&M-457 - no in-daemon WSS termination.
            message: "transport.wss_listen is not supported by this build: the WebSocket \
                      transport does not terminate TLS. Terminate TLS at a reverse proxy, \
                      use transport.ws_listen, list the proxy in transport.ws_trusted_proxies \
                      and set transport.ws_client_address; or use transport.tls_listen."
                .to_string(),
        });
    }

    validate_ws_client_address(config)?;

    // Validate timeouts
    if config.tcp_timeout_secs == 0 {
        return Err(ConfigError::Validation {
            message: "tcp_timeout_secs must be greater than 0".to_string(),
        });
    }

    validate_stream_limits(config)
}

/// `transport.ws_trusted_proxies` / `transport.ws_client_address`: every
/// entry is a CIDR or bare IP with a non-zero prefix (see
/// [`parse_trusted_proxy`]), and a mode other than `peer` needs a list (a
/// mode with nobody trusted would never take effect). A list with mode
/// `peer` is accepted; the daemon warns at startup that it is unused, and
/// warns for entries broader than /16 (IPv4) or /48 (IPv6).
/// `transport.ws_max_handshakes_per_proxy` is 1..=`max_connections_per_listener`.
///
/// ## NIST 800-53 Rev5: CM-6, SC-5, SC-7
fn validate_ws_client_address(config: &crate::schema::TransportConfig) -> ConfigResult<()> {
    for entry in &config.ws_trusted_proxies {
        if let Err(why) = parse_trusted_proxy(entry) {
            return Err(ConfigError::Validation {
                message: format!("transport.ws_trusted_proxies entry {entry:?} {why}"),
            });
        }
    }
    if config.ws_client_address != crate::schema::WsClientAddress::Peer
        && config.ws_trusted_proxies.is_empty()
    {
        return Err(ConfigError::Validation {
            message: "transport.ws_client_address other than \"peer\" requires \
                      transport.ws_trusted_proxies to list the reverse proxies"
                .to_string(),
        });
    }
    check_range(
        "transport.ws_max_handshakes_per_proxy",
        config.ws_max_handshakes_per_proxy,
        1,
        config.max_connections_per_listener.max(1),
    )
}

/// Parses one `transport.ws_trusted_proxies` entry (CIDR or bare IP).
///
/// Returns its canonical network address and prefix length. An IPv4-mapped
/// IPv6 entry (`::ffff:a.b.c.d/p`, `p` >= 96) becomes the IPv4 network `/p-96`,
/// so it matches the canonical peer addresses the transports report.
///
/// # Errors
///
/// A short reason (for the validation message) when the entry is not an IP
/// or CIDR, has prefix length 0 (that would trust every address), or is
/// an IPv4-mapped network shorter than /96.
///
/// ## NIST 800-53 Rev5: CM-6, SC-7; RFC 7239 §8.1
pub fn parse_trusted_proxy(entry: &str) -> Result<(std::net::IpAddr, u8), &'static str> {
    if !is_valid_cidr(entry) {
        return Err("is not a valid IP address or CIDR");
    }
    let (addr, prefix) = entry
        .split_once('/')
        .map_or((entry, None), |(a, p)| (a, Some(p)));
    let addr: std::net::IpAddr = addr
        .parse()
        .map_err(|_| "is not a valid IP address or CIDR")?;
    let max = if addr.is_ipv4() { 32u8 } else { 128 };
    let prefix = match prefix {
        Some(p) => p
            .parse::<u8>()
            .map_err(|_| "is not a valid IP address or CIDR")?,
        None => max,
    };
    let (addr, prefix) = match addr {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) if prefix >= 96 => (std::net::IpAddr::V4(v4), prefix - 96),
            Some(_) => return Err("is an IPv4-mapped network shorter than /96"),
            None => (addr, prefix),
        },
        std::net::IpAddr::V4(_) => (addr, prefix),
    };
    if prefix == 0 {
        return Err("has prefix length 0, which would trust every address");
    }
    Ok((addr, prefix))
}

/// Range check helper for numeric settings.
fn check_range<T>(name: &str, value: T, min: T, max: T) -> ConfigResult<()>
where
    T: PartialOrd + std::fmt::Display + Copy,
{
    if value < min || value > max {
        return Err(ConfigError::Validation {
            message: format!("{name} must be in {min}..={max} (got {value})"),
        });
    }
    Ok(())
}

/// Stream connection limits and timeouts.
///
/// ## NIST 800-53 Rev5: SC-5, SC-10, CM-6
fn validate_stream_limits(config: &crate::schema::TransportConfig) -> ConfigResult<()> {
    check_range(
        "transport.tcp_idle_timeout_secs",
        config.tcp_idle_timeout_secs,
        30,
        3600,
    )?;
    check_range(
        "transport.max_connections_per_listener",
        config.max_connections_per_listener,
        1,
        1_000_000,
    )?;
    check_range(
        "transport.max_connections_total",
        config.max_connections_total,
        1,
        4_000_000,
    )?;
    check_range(
        "transport.max_connections_per_source",
        config.max_connections_per_source,
        1,
        config.max_connections_per_listener,
    )?;
    check_range(
        "transport.accept_rate_per_source",
        config.accept_rate_per_source,
        0,
        100_000,
    )?;
    check_range(
        "transport.accept_burst_per_source",
        config.accept_burst_per_source,
        config.accept_rate_per_source.max(1),
        1_000_000,
    )?;
    check_range(
        "transport.max_handshakes_in_flight",
        config.max_handshakes_in_flight,
        0,
        config.max_connections_total,
    )?;
    // Above `max_connections_per_source` is clamped at startup with a
    // warning, so a file that lowers only the connection cap still loads.
    check_range(
        "transport.max_handshakes_per_source",
        config.max_handshakes_per_source,
        1,
        u32::MAX,
    )?;
    check_range(
        "transport.handshake_timeout_secs",
        config.handshake_timeout_secs,
        1,
        60,
    )?;
    check_range(
        "transport.first_message_timeout_secs",
        config.first_message_timeout_secs,
        1,
        config.tcp_idle_timeout_secs,
    )?;
    // SI-10: header block cap, at most one stream message (65,535).
    check_range(
        "transport.max_header_bytes",
        config.max_header_bytes,
        1024,
        65_535,
    )?;
    // SR-58: only an explicitly invalid prefix is rejected. A prefix longer
    // than `rate_limit.ipv6_prefix_len`, and an aggregate cap above
    // `max_connections_per_listener`, are clamped (warned and audited at
    // daemon startup); a cap below `max_connections_per_source` is
    // stricter and kept as configured.
    check_range(
        "transport.v6_aggregate_prefix_len",
        config.v6_aggregate_prefix_len,
        32,
        64,
    )
}

fn validate_media(config: &crate::schema::MediaConfig) -> ConfigResult<()> {
    // Validate port range. This also guarantees the range provides at least
    // two ports (an RTP/RTCP pair): `min < max` implies `max - min + 1 >= 2`.
    if config.rtp_port_min >= config.rtp_port_max {
        return Err(ConfigError::Validation {
            message: format!(
                "rtp_port_min ({}) must be less than rtp_port_max ({}); the range must \
                 provide at least 2 ports",
                config.rtp_port_min, config.rtp_port_max
            ),
        });
    }

    if config.rtp_port_min < 1024 {
        return Err(ConfigError::Validation {
            message: "rtp_port_min should be >= 1024 (non-privileged)".to_string(),
        });
    }

    // Must have at least one codec
    if config.codecs.is_empty() {
        return Err(ConfigError::Validation {
            message: "at least one codec must be configured".to_string(),
        });
    }

    validate_media_enforced(config)?;
    validate_t38(config)?;

    // CNSA 2.0: Validate SRTP profile
    validate_cnsa_srtp(&config.srtp);

    // CNSA 2.0: Validate DTLS fingerprint hash
    validate_cnsa_hash(config.dtls.fingerprint_hash);

    Ok(())
}

/// Rejects media keys this build accepts in the schema but does not act on.
///
/// The live call path always anchors media (`Relay`): there is no media
/// bypass, so `PassThrough`/`SignalingOnly` and per-realm overrides would be
/// silently ignored. There is no SDP codec filtering or transcoding, so a
/// non-default codec list would be ignored too.
///
/// ## NIST 800-53 Rev5: CM-6 (Configuration Settings), CM-7 (Least Functionality)
fn validate_media_enforced(config: &crate::schema::MediaConfig) -> ConfigResult<()> {
    use uc_types::media::MediaMode;

    if config.default_mode != MediaMode::Relay {
        return Err(ConfigError::Validation {
            message: format!(
                "media.default_mode = {:?} is not supported by this build (media is always \
                 relayed; there is no media bypass); remove it or set it to \"Relay\"",
                config.default_mode
            ),
        });
    }

    if !config.realm_modes.is_empty() {
        let mut realms: Vec<&str> = config.realm_modes.keys().map(String::as_str).collect();
        realms.sort_unstable();
        return Err(ConfigError::Validation {
            message: format!(
                "media.realm_modes is not supported by this build (per-realm media modes need \
                 media bypass); remove the entries for: {}",
                realms.join(", ")
            ),
        });
    }

    // Order-insensitive: the list is not used for SDP negotiation, so only
    // its contents matter for "is this the default".
    let mut configured = config.codecs.clone();
    let mut default = crate::schema::MediaConfig::default().codecs;
    configured.sort_unstable_by_key(|c| format!("{c:?}"));
    default.sort_unstable_by_key(|c| format!("{c:?}"));
    if configured != default {
        return Err(ConfigError::Validation {
            message: "media.codecs is not enforced by this build (no SDP codec filtering or \
                      transcoding); remove it or set it to the default list \
                      [\"Opus\", \"G722\", \"G711Ulaw\", \"G711Alaw\"]"
                .to_string(),
        });
    }

    Ok(())
}

/// Validates `[recording]` (SIPREC SRC, RFC 7866).
///
/// Field rules apply whether or not recording is enabled; the enable-only
/// rules (notice, SRS, CA, trigger, TLS listener, SRTP mode) apply when
/// `enabled = true`. Rules that depend on the environment (remote media
/// controller URLs, SRS host resolution, SRS CA parsing) are daemon startup
/// errors, not checked here.
///
/// ## NIST 800-53 Rev5: AU-14, CM-6, CM-7, PT-5, SC-5, SC-8, SC-23
fn validate_recording(config: &SbcConfig) -> ConfigResult<()> {
    let rec = &config.recording;
    let err = |message: String| Err(ConfigError::Validation { message });
    if !(1..=10_000).contains(&rec.max_sessions) {
        return err(format!(
            "recording.max_sessions ({}) must be in 1..=10000",
            rec.max_sessions
        ));
    }
    // RFC 3261 §17.1.1.2: Timer B (64*T1 = 32 s) is the INVITE ceiling.
    if !(1000..=32_000).contains(&rec.rs_invite_timeout_ms) {
        return err(format!(
            "recording.rs_invite_timeout_ms ({}) must be in 1000..=32000",
            rec.rs_invite_timeout_ms
        ));
    }
    let uri_host = match rec.srs_uri.as_deref() {
        Some(uri) => Some(srs_uri_host(uri).map_err(|why| ConfigError::Validation {
            message: format!("recording.srs_uri {why}"),
        })?),
        None => None,
    };
    if let Some(name) = &rec.srs_tls_server_name
        && (name.is_empty()
            || name.len() > 253
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
            || rustls_pki_types::ServerName::try_from(name.as_str()).is_err())
    {
        return err("recording.srs_tls_server_name must be a DNS name or IP address".to_string());
    }
    for tg in &rec.trunk_groups {
        if !config.trunk_groups.iter().any(|g| &g.id == tg) {
            return err(format!(
                "recording.trunk_groups names unknown trunk group {tg:?}"
            ));
        }
    }
    for zone in &rec.zones {
        if !config.zones.iter().any(|z| &z.name == zone) {
            return err(format!("recording.zones names unknown zone {zone:?}"));
        }
    }
    if let Some(zone) = &rec.srs_zone
        && !config.zones.iter().any(|z| &z.name == zone)
    {
        return err(format!("recording.srs_zone names unknown zone {zone:?}"));
    }
    if !rec.enabled {
        return Ok(());
    }
    if !rec.notice_acknowledged {
        return err(
            "recording.enabled = true requires recording.notice_acknowledged = true \
             (operator confirms participants are notified of recording)"
                .to_string(),
        );
    }
    if uri_host.is_none() {
        return err("recording.enabled = true requires recording.srs_uri".to_string());
    }
    match rec.srs_tls_ca_file.as_deref() {
        None => {
            return err("recording.enabled = true requires recording.srs_tls_ca_file".to_string());
        }
        Some(path) if !std::path::Path::new(path).is_file() => {
            return err(format!(
                "recording.srs_tls_ca_file {path:?} does not exist or is not a file"
            ));
        }
        Some(_) => {}
    }
    if !rec.record_all && rec.trunk_groups.is_empty() && rec.zones.is_empty() {
        return err(
            "recording.enabled = true needs record_all = true or at least one entry in \
             recording.trunk_groups or recording.zones"
                .to_string(),
        );
    }
    // RFC 3261 §8.1.1.8, §18.2.2 / RFC 7866 §6.1.1: the RS Via sent-by and
    // Contact name the SBC's TLS listener (same rule as a TLS trunk).
    if config.transport.tls_listen.is_empty() {
        return err(
            "recording.enabled = true needs a transport.tls_listen address (the recording \
             session is signalled over TLS only)"
                .to_string(),
        );
    }
    // CM-6: with media.srtp.required every call is SRTP keyed end to end,
    // so a passthrough relay never has cleartext to fork to the SRS and
    // every matched call would fail recording. Refused at load instead.
    if config.media.srtp.required && config.media.srtp.mode == crate::schema::SrtpMode::Passthrough
    {
        return err(
            "recording.enabled = true with media.srtp.required = true needs \
             media.srtp.mode = Terminate (a Passthrough relay cannot record SRTP calls); \
             set media.srtp.required = false to record cleartext calls only"
                .to_string(),
        );
    }
    Ok(())
}

/// Non-fatal `[recording]` problems, for the daemon to log at load. All
/// apply only when recording is enabled.
///
/// - `media.srtp.mode = passthrough`: only calls whose media is cleartext
///   RTP are recorded; SRTP calls are "not recordable" and are handled per
///   `recording.on_failure` (POA&M-301).
/// - `on_failure = reject` with `recordpref_never = honour`: the fail-closed
///   policy can be bypassed by any call party sending `a=recordpref:off`.
/// - `record_all` with `max_sessions` below this node's `general.max_calls`
///   share: a slot is held from the INVITE, so calls past `max_sessions`
///   (ringing ones included) are refused or left unrecorded.
///
/// ## NIST 800-53 Rev5: CM-6 (Configuration Settings), AU-14, AU-5, SC-5
#[must_use]
pub fn recording_warnings(config: &SbcConfig) -> Vec<String> {
    use crate::schema::{RecordingFailureAction, RecordprefPolicy};
    let rec = &config.recording;
    let mut out = Vec::new();
    if !rec.enabled {
        return out;
    }
    let reject = rec.on_failure == RecordingFailureAction::Reject;
    if config.media.srtp.mode == crate::schema::SrtpMode::Passthrough {
        let outcome = if reject {
            "refused or torn down"
        } else {
            "left unrecorded"
        };
        out.push(format!(
            "recording.enabled with media.srtp.mode = passthrough: only cleartext-RTP calls \
             can be recorded; SRTP calls matching the recording trigger are {outcome} \
             (recording.on_failure)"
        ));
    }
    if reject && rec.recordpref_never == RecordprefPolicy::Honour {
        out.push(
            "recording.on_failure = reject with recording.recordpref_never = honour: any call \
             party can keep its call unrecorded by sending a=recordpref:off; the call stays up \
             and is audited as recording_skipped"
                .to_string(),
        );
    }
    let max_calls = config.effective_max_calls();
    if rec.record_all && rec.max_sessions < max_calls {
        let outcome = if reject {
            "refused with 503"
        } else {
            "left unrecorded"
        };
        out.push(format!(
            "recording.record_all with recording.max_sessions ({}) below general.max_calls \
             ({max_calls} on this node): a session slot is held from the INVITE, so calls \
             beyond max_sessions (ringing calls count) are {outcome}",
            rec.max_sessions
        ));
    }
    out
}

/// RTP/RTCP pairs a relayed call takes from `media.rtp_port_min..=max`
/// (one per leg).
pub const RTP_PAIRS_PER_CALL: u32 = 2;

/// Non-fatal media capacity problems (SR-25).
///
/// Warns when the RTP port range has fewer than [`RTP_PAIRS_PER_CALL`] pairs
/// per admissible call (this node's `general.max_calls` share plus the
/// emergency reserve). Calls past the range are refused with 503 rather than
/// admitted, so this is a sizing warning, not an error: the shipped defaults
/// (16384-32768, 10000 calls) are below it and a hard error would refuse
/// them at load.
///
/// ## NIST 800-53 Rev5: CM-6 (Configuration Settings), SC-5
// POAM: POA&M-482 - a warning, not an error, until the defaults are resized.
#[must_use]
pub fn media_capacity_warnings(config: &SbcConfig) -> Vec<String> {
    let media = &config.media;
    let pairs = if media.rtp_port_max > media.rtp_port_min {
        u32::from(media.rtp_port_max - media.rtp_port_min).div_ceil(2)
    } else {
        0
    };
    let calls = crate::schema::cluster_share(
        config
            .general
            .max_calls
            .saturating_add(config.general.effective_emergency_reserve_calls()),
        config.admission_divisor(),
    );
    let needed = u64::from(calls) * u64::from(RTP_PAIRS_PER_CALL);
    if u64::from(pairs) >= needed {
        return Vec::new();
    }
    vec![format!(
        "media.rtp_port_min..rtp_port_max ({}-{}) gives {pairs} RTP/RTCP pairs, below \
         {needed} ({RTP_PAIRS_PER_CALL} per call for {calls} calls on this node, emergency \
         reserve included): relayed calls beyond {} concurrent are refused with 503",
        media.rtp_port_min,
        media.rtp_port_max,
        pairs / RTP_PAIRS_PER_CALL
    )]
}

/// Returns the host of a `sips:` SRS URI, or why it is refused: not
/// `sips:`, no host, a bad port, an `maddr` parameter (RFC 3261 §19.1.1,
/// would steer the RS away from the configured host) or any `transport`
/// parameter (RFC 5630 §3.2 deprecates `transport=tls`).
// NIST 800-53 Rev5: SC-7 (RS only to the configured SRS), SC-8
fn srs_uri_host(uri: &str) -> Result<String, &'static str> {
    let rest = uri
        .get(..5)
        .filter(|scheme| scheme.eq_ignore_ascii_case("sips:"))
        .and_then(|_| uri.get(5..))
        .ok_or("must use the sips: scheme")?;
    if rest
        .bytes()
        .any(|b| b.is_ascii_control() || b == b' ' || b == b'?')
    {
        return Err("contains control characters, spaces or headers");
    }
    let mut parts = rest.split(';');
    let hostport = parts.next().unwrap_or_default();
    for param in parts {
        let name = param.split_once('=').map_or(param, |(n, _)| n);
        if name.eq_ignore_ascii_case("maddr") {
            return Err("must not carry an maddr parameter");
        }
        // RFC 5630 §3.2: `transport=tls` is deprecated and `sips:` already
        // mandates TLS, so any transport parameter is refused.
        if name.eq_ignore_ascii_case("transport") {
            return Err("must not carry a transport parameter (sips: implies TLS, RFC 5630)");
        }
    }
    let hostport = hostport.rsplit_once('@').map_or(hostport, |(_, h)| h);
    let (host, port) = if let Some(v6) = hostport.strip_prefix('[') {
        let (host, after) = v6
            .split_once(']')
            .ok_or("has an unterminated IPv6 literal")?;
        (host, after.strip_prefix(':'))
    } else {
        match hostport.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (hostport, None),
        }
    };
    if host.is_empty() {
        return Err("must name a host");
    }
    if let Some(port) = port
        && port.parse::<u16>().ok().is_none_or(|p| p == 0)
    {
        return Err("has an invalid port");
    }
    if rustls_pki_types::ServerName::try_from(host).is_err() {
        return Err("host must be a DNS name or IP address");
    }
    Ok(host.to_string())
}

/// Validates `[media.t38]`.
///
/// `media.srtp.mode = Terminate` with T.38 enabled is allowed: image is
/// refused (488) only on DTLS-terminated calls; the daemon logs a warning.
///
/// ## NIST 800-53 Rev5: CM-6, CM-7, SC-5, SC-8 (cleartext acknowledgement)
fn validate_t38(config: &crate::schema::MediaConfig) -> ConfigResult<()> {
    let t38 = &config.t38;
    let err = |message: String| Err(ConfigError::Validation { message });
    // NIST 800-53 Rev5: SC-8 - UDPTL has no SRTP; enabling it under
    // srtp.required needs an explicit operator acknowledgement.
    // POAM: POA&M-291 - UDPTL over DTLS (RFC 7345) and TCP/TPKT unsupported.
    if t38.enabled && config.srtp.required && !t38.allow_cleartext {
        return err(
            "media.t38.enabled = true with media.srtp.required = true needs              media.t38.allow_cleartext = true (UDPTL fax relay is cleartext)"
                .to_string(),
        );
    }
    if !(2400..=33_600).contains(&t38.max_bit_rate) {
        return err(format!(
            "media.t38.max_bit_rate ({}) must be in 2400..=33600",
            t38.max_bit_rate
        ));
    }
    if !(64..=1472).contains(&t38.max_datagram) {
        return err(format!(
            "media.t38.max_datagram ({}) must be in 64..=1472",
            t38.max_datagram
        ));
    }
    if !(64..=65_535).contains(&t38.max_buffer) {
        return err(format!(
            "media.t38.max_buffer ({}) must be in 64..=65535",
            t38.max_buffer
        ));
    }
    if t38.allowed_ec.is_empty() {
        return err("media.t38.allowed_ec must list at least one mode".to_string());
    }
    for (i, ec) in t38.allowed_ec.iter().enumerate() {
        if t38.allowed_ec.iter().skip(i + 1).any(|o| o == ec) {
            return err(format!("media.t38.allowed_ec lists {ec:?} more than once"));
        }
    }
    Ok(())
}

fn validate_security(config: &crate::schema::SecurityConfig) -> ConfigResult<()> {
    // CNSA 2.0: Validate curve
    validate_cnsa_curve(config.curve);

    // TLS material must be configured as a pair.
    //
    // NOTE (relaxed rule): requiring cert/key whenever transport.tls_listen
    // or transport.wss_listen is non-empty would reject `SbcConfig::default()`
    // and every shipped deploy config (all declare a TLS listener with no
    // operator-provided certificate; the daemon skips binding those
    // listeners and logs a warning). We therefore only enforce that the
    // paths are set together.
    match (&config.tls_cert_path, &config.tls_key_path) {
        (Some(_), None) | (None, Some(_)) => {
            return Err(ConfigError::Validation {
                message: "security.tls_cert_path and security.tls_key_path must be set together"
                    .to_string(),
            });
        }
        _ => {}
    }

    // CNSA 2.0: Validate TLS version
    match config.min_tls_version.as_str() {
        "1.3" | "1.2" => {}
        _ => {
            return Err(ConfigError::CnsaViolation {
                message: "minimum TLS version must be 1.2 or 1.3".to_string(),
            });
        }
    }

    // Mutual TLS needs server credentials and a CA to verify clients against.
    if config.require_mtls {
        if config.tls_cert_path.is_none() {
            return Err(ConfigError::Validation {
                message: "security.require_mtls needs security.tls_cert_path / tls_key_path"
                    .to_string(),
            });
        }
        if config.tls_ca_path.is_none() {
            return Err(ConfigError::Validation {
                message: "security.require_mtls needs security.tls_ca_path (PEM bundle of \
                          CAs that issue client certificates)"
                    .to_string(),
            });
        }
    }

    Ok(())
}

fn validate_logging(config: &crate::schema::LoggingConfig) -> ConfigResult<()> {
    match config.level.to_ascii_lowercase().as_str() {
        "trace" | "debug" | "info" | "warn" | "error" => {}
        other => {
            return Err(ConfigError::Validation {
                message: format!(
                    "logging.level must be trace, debug, info, warn or error (got {other:?})"
                ),
            });
        }
    }
    match config.format.to_ascii_lowercase().as_str() {
        "json" | "text" => {}
        other => {
            return Err(ConfigError::Validation {
                message: format!("logging.format must be json or text (got {other:?})"),
            });
        }
    }
    if config.output.trim().is_empty() {
        return Err(ConfigError::Validation {
            message: "logging.output must be stdout, stderr or a file path".to_string(),
        });
    }
    // NIST 800-53 Rev5: AU-4 (audit capacity bound), CM-6
    if !(1..=4096).contains(&config.audit_max_file_mb) {
        return Err(ConfigError::Validation {
            message: format!(
                "logging.audit_max_file_mb must be 1..=4096 (got {})",
                config.audit_max_file_mb
            ),
        });
    }
    if !(1..=1024).contains(&config.audit_max_files) {
        return Err(ConfigError::Validation {
            message: format!(
                "logging.audit_max_files must be 1..=1024 (got {})",
                config.audit_max_files
            ),
        });
    }
    Ok(())
}

/// `[stir_shaken]` and per-trunk `stir_shaken` validation.
///
/// ## NIST 800-53 Rev5: CM-6 (Configuration Settings), SC-13, SC-17, IA-9
fn validate_stir_shaken(config: &SbcConfig) -> ConfigResult<()> {
    use crate::schema::StirAlgorithm;
    let err = |message: String| Err(ConfigError::Validation { message });
    let (ss, _deprecated) = config
        .stir_shaken
        .normalized()
        .map_err(|message| ConfigError::Validation { message })?;

    // CNSA-EXCEPTION: ATIS-1000074 mandates ES256 for ppt=shaken. ES384
    // (bilateral) is reserved and not implemented, so it is rejected rather
    // than silently signing with ES256.
    if ss.algorithm == StirAlgorithm::Es384 {
        return err(
            "stir_shaken.algorithm = \"ES384\" is not supported in this release (SHAKEN requires ES256)"
                .to_string(),
        );
    }

    // An accepted-but-unimplemented key source is rejected even with
    // signing off, so enabling signing later cannot surprise (CM-6).
    if ss.signing.key_source == crate::schema::StirKeySource::Pkcs11 {
        return err("stir_shaken.signing.key_source = \"pkcs11\" is not supported yet".into());
    }
    if ss.signing_enabled {
        validate_stir_signing(&ss.signing)?;
    }
    validate_stir_verification(&ss)?;
    validate_stir_attestation(&ss.attestation)?;

    // Per-trunk switches are enforced or rejected, never silently ignored.
    for g in &config.trunk_groups {
        for t in &g.trunks {
            if t.stir_shaken.sign && !ss.signing_enabled {
                return err(format!(
                    "trunk {}: stir_shaken.sign requires stir_shaken.signing_enabled",
                    t.id
                ));
            }
            if t.stir_shaken.verify && !ss.verification_enabled {
                return err(format!(
                    "trunk {}: stir_shaken.verify requires stir_shaken.verification_enabled",
                    t.id
                ));
            }
        }
    }
    Ok(())
}

fn validate_stir_signing(sig: &crate::schema::StirSigningConfig) -> ConfigResult<()> {
    use crate::schema::StirKeySource;
    let err = |message: String| Err(ConfigError::Validation { message });
    {
        if sig.key_source == StirKeySource::Pkcs11 {
            return err("stir_shaken.signing.key_source = \"pkcs11\" is not supported yet".into());
        }
        if sig.private_key_path.is_none() {
            return err("STIR/SHAKEN signing requires signing.private_key_path".to_string());
        }
        if sig.certificate_path.is_none() {
            return err("STIR/SHAKEN signing requires signing.certificate_path".to_string());
        }
        match sig.certificate_url.as_deref() {
            None => return err("STIR/SHAKEN signing requires signing.certificate_url".to_string()),
            Some(u) if !is_https_url(u) => {
                return err("stir_shaken.signing.certificate_url must be an https:// URL".into());
            }
            Some(_) => {}
        }
    }
    Ok(())
}

fn validate_stir_verification(ss: &crate::schema::StirShakenConfig) -> ConfigResult<()> {
    let err = |message: String| Err(ConfigError::Validation { message });
    let v = &ss.verification;
    if ss.verification_enabled && v.trust_anchors_path.is_none() {
        return err(
            "stir_shaken.verification_enabled requires verification.trust_anchors_path".to_string(),
        );
    }
    let bounded = |name: &str, val: u64, lo: u64, hi: u64| -> ConfigResult<()> {
        if (lo..=hi).contains(&val) {
            Ok(())
        } else {
            err(format!(
                "stir_shaken.verification.{name} must be {lo}..={hi}"
            ))
        }
    };
    bounded("cert_fetch_timeout_ms", v.cert_fetch_timeout_ms, 100, 5000)?;
    bounded(
        "cert_cache_entries",
        v.cert_cache_entries as u64,
        1,
        100_000,
    )?;
    bounded("cert_cache_ttl_secs", v.cert_cache_ttl_secs, 60, 86_400)?;
    bounded(
        "negative_cache_ttl_secs",
        v.negative_cache_ttl_secs,
        1,
        3600,
    )?;
    bounded("max_cert_bytes", v.max_cert_bytes as u64, 1024, 65_536)?;
    bounded(
        "max_concurrent_fetches",
        v.max_concurrent_fetches as u64,
        1,
        1024,
    )?;
    bounded(
        "max_fetches_per_source",
        v.max_fetches_per_source as u64,
        1,
        v.max_concurrent_fetches as u64,
    )?;
    bounded(
        "trust_anchor_refresh_secs",
        v.trust_anchor_refresh_secs,
        60,
        604_800,
    )?;
    bounded("max_passport_age_secs", v.max_passport_age_secs, 10, 300)?;
    if v.x5u_allow_hosts.len() > 256
        || v.x5u_allow_hosts
            .iter()
            .any(|h| h.is_empty() || h.len() > 253 || h.contains(['/', ':', '@', ' ']))
    {
        return err(
            "stir_shaken.verification.x5u_allow_hosts entries must be bare host names (max 256)"
                .into(),
        );
    }
    Ok(())
}

fn validate_stir_attestation(a: &crate::schema::StirAttestationConfig) -> ConfigResult<()> {
    let err = |message: String| Err(ConfigError::Validation { message });
    if a.owned_numbers.len() > 10_000 || a.rules.len() > 1024 {
        return err("stir_shaken.attestation: at most 10000 owned_numbers and 1024 rules".into());
    }
    for n in &a.owned_numbers {
        let digits = n.strip_suffix('*').unwrap_or(n);
        let digits = digits.strip_prefix('+').unwrap_or(digits);
        if digits.is_empty() || digits.len() > 32 || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return err(format!(
                "stir_shaken.attestation.owned_numbers entry {n:?} must be digits with an optional trailing *"
            ));
        }
    }
    for r in &a.rules {
        if let Some(p) = &r.orig_prefix
            && (p.is_empty() || p.len() > 32 || !p.bytes().all(|b| b.is_ascii_digit()))
        {
            return err("stir_shaken.attestation.rules orig_prefix must be digits".into());
        }
    }
    Ok(())
}

fn is_https_url(u: &str) -> bool {
    u.get(..8)
        .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
        && u.len() > 8
        && u.len() <= 1024
        && !u.bytes().any(|b| b.is_ascii_control() || b == b' ')
}

fn validate_vps(config: &SbcConfig) -> ConfigResult<()> {
    if let Some(ref vps) = config.vps {
        vps.validate().map_err(|message| ConfigError::Validation {
            message: format!("vps: {message}"),
        })?;
    }
    Ok(())
}

fn validate_rate_limit(config: &crate::schema::RateLimitConfig) -> ConfigResult<()> {
    if config.enabled {
        if config.global_rps == 0 {
            return Err(ConfigError::Validation {
                message: "global_rps must be greater than 0 when rate limiting is enabled"
                    .to_string(),
            });
        }

        if !config.burst_multiplier.is_finite() || config.burst_multiplier < 1.0 {
            return Err(ConfigError::Validation {
                message: "burst_multiplier must be a finite number >= 1.0".to_string(),
            });
        }

        // NIST 800-53 Rev5: SC-5 — the overflow share sits between one
        // source's and the whole node's budget.
        if config.overflow_rps != 0 {
            check_range(
                "rate_limit.overflow_rps",
                config.overflow_rps,
                config.per_ip_rps,
                config.global_rps.max(config.per_ip_rps),
            )?;
        }

        // NIST 800-53 Rev5: SC-5, CM-6 — a trunk's own bucket sits between
        // one source's and the whole node's budget.
        if config.trunk_rps != 0 {
            check_range(
                "rate_limit.trunk_rps",
                config.trunk_rps,
                config.per_ip_rps,
                config.global_rps.max(config.per_ip_rps),
            )?;
        }
    }

    // Checked even when disabled: the keying prefix also feeds the
    // per-source connection cap.
    check_range(
        "rate_limit.ipv6_prefix_len",
        config.ipv6_prefix_len,
        32,
        128,
    )?;
    check_range(
        "rate_limit.max_tracked_sources",
        config.max_tracked_sources,
        1024,
        4_194_304,
    )?;
    check_range(
        "rate_limit.max_blocked_sources",
        config.max_blocked_sources,
        1,
        config.max_tracked_sources,
    )?;
    check_range(
        "rate_limit.block_duration_secs",
        config.block_duration_secs,
        1,
        86_400,
    )?;
    check_range(
        "rate_limit.sweep_interval_secs",
        config.sweep_interval_secs,
        1,
        300,
    )?;
    check_range(
        "rate_limit.audit_interval_secs",
        config.audit_interval_secs,
        1,
        3600,
    )?;
    check_range(
        "rate_limit.audit_max_records_per_interval",
        config.audit_max_records_per_interval,
        1,
        65_536,
    )?;

    Ok(())
}

fn validate_zones(zones: &[crate::schema::ZoneConfig]) -> ConfigResult<()> {
    let mut seen = HashSet::new();

    for zone in zones {
        if zone.name.is_empty() {
            return Err(ConfigError::Validation {
                message: "zones: zone name cannot be empty".to_string(),
            });
        }

        if !seen.insert(zone.name.as_str()) {
            return Err(ConfigError::Validation {
                message: format!("zones: duplicate zone name '{}'", zone.name),
            });
        }

        if zone.signaling_interface.is_empty() {
            return Err(ConfigError::Validation {
                message: format!("zone '{}': signaling_interface cannot be empty", zone.name),
            });
        }

        if zone.media_interface.is_empty() {
            return Err(ConfigError::Validation {
                message: format!("zone '{}': media_interface cannot be empty", zone.name),
            });
        }

        if let Some(ext) = zone.external_ip.as_deref() {
            validate_zone_external_ip(&zone.name, ext)?;
        }
    }

    Ok(())
}

/// `zones[].external_ip` in STUN form must name an operator-run server as
/// `stun:<ip>:<port>`. There is no default public server, and no host name
/// (re-resolved on every refresh, it would let DNS choose the server).
///
/// ## NIST 800-53 Rev5: SC-7 (Boundary Protection), CM-6, SI-10
fn validate_zone_external_ip(zone: &str, ext: &str) -> ConfigResult<()> {
    if !ext.starts_with("stun") {
        return Ok(());
    }
    let ok = ext
        .strip_prefix("stun:")
        .and_then(|server| server.parse::<std::net::SocketAddr>().ok())
        .is_some_and(|addr| addr.port() != 0 && !addr.ip().is_unspecified());
    if ok {
        Ok(())
    } else {
        Err(ConfigError::Validation {
            message: format!(
                "zone '{zone}': external_ip {ext:?}: STUN discovery needs an operator-run \
                 server as \"stun:<ip>:<port>\" (IP literal, no default server); \
                 or set the public IP directly"
            ),
        })
    }
}

fn validate_trunk_groups(config: &SbcConfig) -> ConfigResult<()> {
    let mut seen_groups = HashSet::new();

    for group in &config.trunk_groups {
        if group.id.is_empty() {
            return Err(ConfigError::Validation {
                message: "trunk_groups: group id cannot be empty".to_string(),
            });
        }

        if !seen_groups.insert(group.id.as_str()) {
            return Err(ConfigError::Validation {
                message: format!("trunk_groups: duplicate trunk group id '{}'", group.id),
            });
        }

        if !VALID_STRATEGIES.contains(&group.strategy.as_str()) {
            return Err(ConfigError::Validation {
                message: format!(
                    "trunk group '{}': unknown strategy '{}' (expected one of: {})",
                    group.id,
                    group.strategy,
                    VALID_STRATEGIES.join(", ")
                ),
            });
        }

        // Cross-check the zone reference only when zones are configured;
        // with no [[zones]] sections, zones may be implicit.
        if let Some(zone) = group.zone.as_deref()
            && !config.zones.is_empty()
            && !config.zones.iter().any(|z| z.name == zone)
        {
            return Err(ConfigError::Validation {
                message: format!(
                    "trunk group '{}': zone '{zone}' does not match any [[zones]] name",
                    group.id
                ),
            });
        }

        validate_trunks(group)?;

        // NIST 800-53 Rev5: SC-8, CM-6 — a TLS-only group (its own flag or the
        // global `security.require_tls_trunks`) without a TLS trunk would
        // reject every call; refuse the config instead (POA&M-48).
        if (group.require_tls || config.security.require_tls_trunks)
            && !group.trunks.iter().any(|t| t.protocol == "tls")
        {
            let why = if group.require_tls {
                "require_tls = true"
            } else {
                "security.require_tls_trunks = true"
            };
            return Err(ConfigError::Validation {
                message: format!(
                    "trunk group '{}': {why} but the group has no trunk with protocol = \"tls\"",
                    group.id
                ),
            });
        }
    }

    Ok(())
}

/// Outbound TLS to trunks: trust anchors, verified name, client cert.
/// Every key is enforced by the egress flow layer or rejected here.
///
/// ## NIST 800-53 Rev5: SC-8, SC-23 (Session Authenticity), IA-3, CM-6
fn validate_trunk_tls(config: &SbcConfig) -> ConfigResult<()> {
    let mut any_tls = false;
    for group in &config.trunk_groups {
        for trunk in &group.trunks {
            let is_tls = trunk.protocol == "tls";
            any_tls |= is_tls;
            let what = |key: &str, why: &str| ConfigError::Validation {
                message: format!("trunk '{}' (group '{}'): {key} {why}", trunk.id, group.id),
            };
            // RFC 3261 §8.1.1.8, §18.2.2, §20.42: the Via sent-by and
            // Contact on a TCP/TLS leg name the SBC's listener of that
            // transport, where the trunk sends in-dialog requests and
            // late responses. Without one the SBC would advertise a port
            // nothing listens on.
            let listener_missing = match trunk.protocol.as_str() {
                "tls" => config.transport.tls_listen.is_empty(),
                "tcp" => config.transport.tcp_listen.is_empty(),
                _ => false,
            };
            if listener_missing {
                return Err(what(
                    "protocol",
                    &format!(
                        "= \"{}\" needs a transport.{}_listen address",
                        trunk.protocol, trunk.protocol
                    ),
                ));
            }
            if let Some(name) = &trunk.tls_server_name {
                if !is_tls {
                    return Err(what("tls_server_name", "requires protocol = \"tls\""));
                }
                // A DNS name (RFC 6125) or IP literal; never a SIP header value.
                if name.is_empty()
                    || name.len() > 253
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
                    // Must also be what rustls will verify against: rejects
                    // "host:5061", "::::" and other non-name/non-IP shapes.
                    || rustls_pki_types::ServerName::try_from(name.as_str()).is_err()
                {
                    return Err(what(
                        "tls_server_name",
                        "must be a DNS name or IP address (letters, digits, '.', '-', ':')",
                    ));
                }
            }
            if trunk.tls_client_cert {
                if !is_tls {
                    return Err(what("tls_client_cert", "requires protocol = \"tls\""));
                }
                if config.security.tls_cert_path.is_none() {
                    return Err(what(
                        "tls_client_cert",
                        "needs security.tls_cert_path / tls_key_path",
                    ));
                }
            }
        }
    }
    match (&config.security.trunk_tls_ca_path, any_tls) {
        (None, true) => Err(ConfigError::Validation {
            message: "a trunk uses protocol = \"tls\" but security.trunk_tls_ca_path is not set \
                      (PEM bundle of CAs that issue trunk server certificates)"
                .to_string(),
        }),
        (Some(p), _) if !p.is_absolute() => Err(ConfigError::Validation {
            message: "security.trunk_tls_ca_path must be an absolute path".to_string(),
        }),
        // A CA with no TLS trunk in this file is allowed: trunks also arrive
        // through the gRPC TrunkSync / management API (the Helm deployment
        // defines none in the config file), and a TLS trunk added that way
        // needs these anchors to connect at all.
        _ => Ok(()),
    }
}

/// NIST 800-53 Rev5: CM-6 — accepted keys are enforced or rejected.
/// Config-file trunks never REGISTER, so the UAC MD5 policy has no consumer
/// here (POA&M-255; set it on the stored trunk instead).
fn reject_trunk_md5_policy(
    group: &crate::schema::TrunkGroupConfig,
    trunk: &crate::schema::TrunkConfigSchema,
) -> ConfigResult<()> {
    if trunk.allow_md5_digest.is_some() {
        return Err(ConfigError::Validation {
            message: format!(
                "trunk '{}' (group '{}'): allow_md5_digest applies only to registering \
                 trunks in the trunk store/API (register_enabled); config-file trunks \
                 do not REGISTER",
                trunk.id, group.id
            ),
        });
    }
    Ok(())
}

fn validate_trunks(group: &crate::schema::TrunkGroupConfig) -> ConfigResult<()> {
    let mut seen_trunks = HashSet::new();

    for trunk in &group.trunks {
        if trunk.id.is_empty() {
            return Err(ConfigError::Validation {
                message: format!("trunk group '{}': trunk id cannot be empty", group.id),
            });
        }

        if !seen_trunks.insert(trunk.id.as_str()) {
            return Err(ConfigError::Validation {
                message: format!(
                    "trunk group '{}': duplicate trunk id '{}'",
                    group.id, trunk.id
                ),
            });
        }

        if trunk.host.is_empty() {
            return Err(ConfigError::Validation {
                message: format!(
                    "trunk '{}' (group '{}'): host cannot be empty",
                    trunk.id, group.id
                ),
            });
        }

        reject_trunk_md5_policy(group, trunk)?;

        if !is_valid_host(&trunk.host) {
            return Err(ConfigError::Validation {
                message: format!(
                    "trunk '{}' (group '{}'): host '{}' contains invalid characters \
                     (allowed: letters, digits, '.', ':', '-', '[', ']')",
                    trunk.id,
                    group.id,
                    trunk.host.escape_default()
                ),
            });
        }

        if trunk.port == 0 {
            return Err(ConfigError::Validation {
                message: format!(
                    "trunk '{}' (group '{}'): port cannot be 0",
                    trunk.id, group.id
                ),
            });
        }

        if !VALID_TRUNK_PROTOCOLS.contains(&trunk.protocol.as_str()) {
            return Err(ConfigError::Validation {
                message: format!(
                    "trunk '{}' (group '{}'): unknown protocol '{}' (expected one of: {})",
                    trunk.id,
                    group.id,
                    trunk.protocol,
                    VALID_TRUNK_PROTOCOLS.join(", ")
                ),
            });
        }

        // max_calls = 0 would make the trunk permanently "at capacity";
        // max_failures = 0 would put it into cooldown on every failure.
        // These keys are enforced by routing, so out-of-range values are
        // rejected rather than accepted and ignored.
        //
        // ## NIST 800-53 Rev5: CM-6 (Configuration Settings), SC-5
        if trunk.max_calls == 0 {
            return Err(ConfigError::Validation {
                message: format!(
                    "trunk '{}' (group '{}'): max_calls must be greater than 0",
                    trunk.id, group.id
                ),
            });
        }
        if let Some(reserve) = trunk.emergency_reserve_calls
            && !(1..=trunk.max_calls).contains(&reserve)
        {
            return Err(ConfigError::Validation {
                message: format!(
                    "trunk '{}' (group '{}'): emergency_reserve_calls must be 1-{} (max_calls)",
                    trunk.id, group.id, trunk.max_calls
                ),
            });
        }
        if trunk.max_failures == 0 {
            return Err(ConfigError::Validation {
                message: format!(
                    "trunk '{}' (group '{}'): max_failures must be greater than 0",
                    trunk.id, group.id
                ),
            });
        }

        // The OPTIONS monitor clamps to >= 5 s; reject values it would
        // silently change rather than ignore them.
        if trunk.options_ping_enabled
            && !(MIN_OPTIONS_PING_INTERVAL_SECS..=MAX_OPTIONS_PING_INTERVAL_SECS)
                .contains(&trunk.options_ping_interval_secs)
        {
            return Err(ConfigError::Validation {
                message: format!(
                    "trunk '{}' (group '{}'): options_ping_interval_secs must be between {} and {}",
                    trunk.id,
                    group.id,
                    MIN_OPTIONS_PING_INTERVAL_SECS,
                    MAX_OPTIONS_PING_INTERVAL_SECS
                ),
            });
        }
    }

    Ok(())
}

fn validate_routing(config: &SbcConfig) -> ConfigResult<()> {
    let group_ids: HashSet<&str> = config.trunk_groups.iter().map(|g| g.id.as_str()).collect();
    // Cross-check trunk group references only when trunk groups are
    // configured; with none, references may be resolved elsewhere.
    let have_groups = !config.trunk_groups.is_empty();

    // A file that sets up only an emergency trunk names no default group.
    if let Some(routing) = &config.routing
        && have_groups
        && !config.trunk_calls_need_auth()
        && !group_ids.contains(routing.default_trunk_group.as_str())
    {
        return Err(ConfigError::Validation {
            message: format!(
                "routing.default_trunk_group '{}' does not match any [[trunk_groups]] id",
                routing.default_trunk_group
            ),
        });
    }

    // 47 CFR 9.16; NIST 800-53 Rev5: CM-6 — the emergency trunk group
    // must exist, or every emergency call would be refused by routing.
    if let Some(eg) = config
        .routing
        .as_ref()
        .and_then(|r| r.emergency_trunk_group.as_deref())
        && !group_ids.contains(eg)
    {
        return Err(ConfigError::Validation {
            message: format!(
                "routing.emergency_trunk_group '{eg}' does not match any [[trunk_groups]] id"
            ),
        });
    }

    if let Some(css) = config
        .routing
        .as_ref()
        .and_then(|r| r.default_css.as_deref())
    {
        validate_default_css(css)?;
    }

    for plan in &config.dial_plans {
        for entry in &plan.entries {
            validate_dial_plan_entry(&plan.id, entry, &group_ids, have_groups)?;
        }
    }

    Ok(())
}

/// Longest `routing.default_css`, in bytes.
const MAX_DEFAULT_CSS_LEN: usize = 128;

/// Checks the form of `routing.default_css`. Whether the CSS exists is
/// checked by the daemon after it has loaded the calling search spaces.
///
/// ## NIST 800-53 Rev5: SI-10 (Information Input Validation), CM-6
fn validate_default_css(css: &str) -> ConfigResult<()> {
    let reason = if css.trim().is_empty() {
        "must not be empty (leave the key out for no default)"
    } else if css.len() > MAX_DEFAULT_CSS_LEN {
        "must be at most 128 bytes"
    } else if css.chars().any(char::is_control) {
        "must not contain control characters"
    } else {
        return Ok(());
    };
    Err(ConfigError::Validation {
        message: format!("routing.default_css {reason}"),
    })
}

/// Resolves a dial-plan `source_trunk` to a trunk-group id: a trunk-group
/// id is returned as is; a trunk id resolves to the group containing it.
/// `None` when it names neither (see [`routing_warnings`]).
///
/// ## NIST 800-53 Rev5: AC-4 (Information Flow Enforcement)
#[must_use]
pub fn resolve_source_trunk<'a>(config: &'a SbcConfig, id: &str) -> Option<&'a str> {
    config
        .trunk_groups
        .iter()
        .find(|g| g.id == id)
        .or_else(|| {
            config
                .trunk_groups
                .iter()
                .find(|g| g.trunks.iter().any(|t| t.id == id))
        })
        .map(|g| g.id.as_str())
}

/// Non-fatal `[media.t38]` problems, for the daemon to log at load:
/// T.38 enabled with `srtp.mode = Terminate` refuses image (488) on every
/// DTLS-terminated call (POA&M-291).
///
/// ## NIST 800-53 Rev5: CM-6 (Configuration Settings)
#[must_use]
pub fn t38_warnings(config: &SbcConfig) -> Vec<String> {
    let mut out = Vec::new();
    if config.media.t38.enabled && config.media.srtp.mode == crate::schema::SrtpMode::Terminate {
        out.push(
            "media.t38.enabled with media.srtp.mode = Terminate: T.38 is refused (488) on \
             DTLS-SRTP terminated calls; only non-terminated calls can switch to fax"
                .to_string(),
        );
    }
    out
}

/// `routing.allow_unauthenticated_trunk_calls` set at a site whose file sets
/// up trunks for normal calls: they are not refused there in the first place.
///
/// ## NIST 800-53 Rev5: CM-6
fn ineffective_allow_warning(config: &SbcConfig) -> Option<String> {
    let set = config
        .routing
        .as_ref()
        .is_some_and(|r| r.allow_unauthenticated_trunk_calls);
    (set && !config.trunk_calls_need_auth()).then(|| {
        "routing.allow_unauthenticated_trunk_calls has no effect: it applies only where \
         the configuration file has no trunk groups, dial plans or other routing keys, \
         an emergency trunk group excepted"
            .to_string()
    })
}

/// The keys of `[routing]` that do not exist, by name: a value may be
/// something that does not belong in a log.
///
/// ## NIST 800-53 Rev5: CM-6, SI-10
fn unknown_key_warning(config: &SbcConfig) -> Option<String> {
    let keys = &config.routing.as_ref()?.unknown_keys;
    (!keys.is_empty()).then(|| format!("unknown keys in [routing] are ignored: {keys:?}"))
}

/// Non-fatal routing configuration problems, for the daemon to log at load.
///
/// - a dial-plan `source_trunk` naming no trunk group or trunk (the entry
///   can then never match);
/// - a signing trunk outside the trust domain;
/// - a `trust_domain = true` group with a non-TLS trunk (its asserted
///   identity rests on source address and transport alone). The warning
///   only steers such peers to TLS; transmission protection (SC-8) is not
///   enforced by it (POA&M-397);
/// - `allow_unauthenticated_trunk_calls` at a site it does not apply to;
/// - unknown keys in `[routing]`.
///
/// ## NIST 800-53 Rev5: CM-6, AC-21
#[must_use]
pub fn routing_warnings(config: &SbcConfig) -> Vec<String> {
    let mut out = Vec::new();
    out.extend(ineffective_allow_warning(config));
    out.extend(unknown_key_warning(config));
    for plan in &config.dial_plans {
        for entry in &plan.entries {
            if let Some(st) = entry.source_trunk.as_deref()
                && resolve_source_trunk(config, st).is_none()
            {
                out.push(format!(
                    "dial plan '{}': source_trunk '{st}' matches no trunk group or trunk id; \
                     the entry will never match",
                    plan.id
                ));
            }
        }
    }
    // RFC 3325 §5 / RFC 3323 §5.1: a signing trunk outside the trust domain
    // gets privacy applied after signing, so Identity is dropped whenever
    // From is anonymized. Allowed (privacy wins) but surfaced at load.
    //
    // NIST 800-53 Rev5: CM-6, AC-21
    for group in config.trunk_groups.iter().filter(|g| !g.trust_domain) {
        for trunk in group.trunks.iter().filter(|t| t.stir_shaken.sign) {
            out.push(format!(
                "trunk group '{}': trunk '{}' has stir_shaken.sign = true but the group has \
                 trust_domain = false (the default when unset; set trust_domain = true if \
                 this peer is inside the RFC 3325 trust domain); RFC 3323 privacy is applied after signing and the \
                 Identity header is dropped when From is anonymized",
                group.id, trunk.id
            ));
        }
    }
    // RFC 3325 §9.1: a trust-domain peer's identity is only as strong as
    // the way it is recognised. Inbound trunks match on source IP and
    // arrival transport; only TLS cannot be spoofed off-path. Allowed (Q3)
    // but surfaced at load. SC-8 is not enforced here: the warning only
    // steers trust-domain peers to TLS.
    //
    // NIST 800-53 Rev5: CM-6, AC-21
    // POAM: POA&M-397 trunk identity is source IP and transport, not a peer
    // certificate.
    for group in config.trunk_groups.iter().filter(|g| g.trust_domain) {
        for trunk in group.trunks.iter().filter(|t| t.protocol != "tls") {
            let udp_note = if trunk.protocol == "udp" {
                " (UDP source addresses can be spoofed off-path)"
            } else {
                ""
            };
            out.push(format!(
                "trunk group '{}': trunk '{}' uses protocol = \"{}\" but the group has \
                 trust_domain = true; its P-Asserted-Identity is kept and may be STIR-signed on \
                 source address and transport alone{udp_note}. Use protocol = \"tls\" for \
                 trust-domain peers (POA&M-397)",
                group.id, trunk.id, trunk.protocol
            ));
        }
    }
    out
}

fn validate_dial_plan_entry(
    plan_id: &str,
    entry: &crate::schema::DialPlanEntryConfig,
    group_ids: &HashSet<&str>,
    have_groups: bool,
) -> ConfigResult<()> {
    if !VALID_DIRECTIONS.contains(&entry.direction.as_str()) {
        return Err(ConfigError::Validation {
            message: format!(
                "dial plan '{plan_id}': unknown direction '{}' (expected one of: {})",
                entry.direction,
                VALID_DIRECTIONS.join(", ")
            ),
        });
    }

    if !VALID_PATTERN_TYPES.contains(&entry.pattern_type.as_str()) {
        return Err(ConfigError::Validation {
            message: format!(
                "dial plan '{plan_id}': unknown pattern_type '{}' (expected one of: {})",
                entry.pattern_type,
                VALID_PATTERN_TYPES.join(", ")
            ),
        });
    }

    if !VALID_DESTINATION_TYPES.contains(&entry.destination_type.as_str()) {
        return Err(ConfigError::Validation {
            message: format!(
                "dial plan '{plan_id}': unknown destination_type '{}' (expected one of: {})",
                entry.destination_type,
                VALID_DESTINATION_TYPES.join(", ")
            ),
        });
    }

    if !VALID_TRANSFORM_TYPES.contains(&entry.transform_type.as_str()) {
        return Err(ConfigError::Validation {
            message: format!(
                "dial plan '{plan_id}': unknown transform_type '{}' (expected one of: {})",
                entry.transform_type,
                VALID_TRANSFORM_TYPES.join(", ")
            ),
        });
    }

    if let Some(dest) = entry.static_destination.as_deref()
        && has_ascii_control(dest)
    {
        return Err(ConfigError::Validation {
            message: format!(
                "dial plan '{plan_id}': static_destination '{}' contains ASCII control \
                 characters",
                dest.escape_default()
            ),
        });
    }

    if entry.destination_type == "trunk_group"
        && have_groups
        && !group_ids.contains(entry.trunk_group.as_str())
    {
        return Err(ConfigError::Validation {
            message: format!(
                "dial plan '{plan_id}': trunk_group '{}' does not match any [[trunk_groups]] id",
                entry.trunk_group
            ),
        });
    }

    Ok(())
}

fn validate_header_manipulation(config: &SbcConfig) -> ConfigResult<()> {
    let Some(manip) = &config.header_manipulation else {
        return Ok(());
    };

    for rule in &manip.global_rules {
        validate_manipulation_rule(&rule.name, &rule.action, &rule.header, &rule.value)?;

        if !VALID_DIRECTIONS.contains(&rule.direction.as_str()) {
            return Err(ConfigError::Validation {
                message: format!(
                    "header manipulation rule '{}': unknown direction '{}' (expected one of: {})",
                    rule.name,
                    rule.direction,
                    VALID_DIRECTIONS.join(", ")
                ),
            });
        }
    }

    for rule in &manip.trunk_rules {
        validate_manipulation_rule(&rule.name, &rule.action, &rule.header, &rule.value)?;
    }

    Ok(())
}

fn validate_manipulation_rule(
    name: &str,
    action: &str,
    header: &str,
    value: &str,
) -> ConfigResult<()> {
    if !VALID_MANIPULATION_ACTIONS.contains(&action) {
        return Err(ConfigError::Validation {
            message: format!(
                "header manipulation rule '{name}': unknown action '{action}' \
                 (expected one of: {})",
                VALID_MANIPULATION_ACTIONS.join(", ")
            ),
        });
    }

    if !is_rfc3261_token(header) {
        return Err(ConfigError::Validation {
            message: format!(
                "header manipulation rule '{name}': header name '{}' is not a valid \
                 RFC 3261 token (allowed: alphanumeric and -.!%*_+`'~)",
                header.escape_default()
            ),
        });
    }

    // POAM: POA&M-152 - Via, Content-Length, CSeq and Call-ID are owned by
    // the SBC's transaction layer; editing them breaks transaction matching
    // and framing. Refused at load (NIST 800-53 Rev5: CM-6, SI-10).
    if SBC_OWNED_HEADERS
        .iter()
        .any(|h| h.eq_ignore_ascii_case(header))
    {
        return Err(ConfigError::Validation {
            message: format!(
                "header manipulation rule '{name}': header '{header}' is owned by the SBC \
                 (Via, Content-Length, CSeq, Call-ID cannot be manipulated)"
            ),
        });
    }

    if has_ascii_control(value) {
        return Err(ConfigError::Validation {
            message: format!(
                "header manipulation rule '{name}': value '{}' contains ASCII control \
                 characters (CRLF injection)",
                value.escape_default()
            ),
        });
    }

    Ok(())
}

/// Headers (full and compact forms) that header manipulation may not target.
const SBC_OWNED_HEADERS: [&str; 6] = ["via", "v", "content-length", "l", "cseq", "call-id"];

fn validate_topology_hiding(config: &SbcConfig) -> ConfigResult<()> {
    let Some(topo) = &config.topology_hiding else {
        return Ok(());
    };
    // NIST 800-53 Rev5: CM-6, CM-7, SC-7 - an accepted mode must be an
    // enforced one. "basic" was accepted but never enforced (POA&M-183),
    // and `enabled = true` with mode "none" silently turns hiding off.
    // Exact, case-sensitive match; a disabled section is not checked so an
    // old config with hiding off still loads.
    if topo.enabled {
        match topo.mode.as_str() {
            "signaling_only" | "full" => {}
            "none" => {
                return Err(ConfigError::Validation {
                    message: "topology_hiding.enabled = true with mode 'none' disables hiding; \
                              set enabled = false or choose a mode (\"signaling_only\" or \"full\")"
                        .to_string(),
                });
            }
            other => {
                return Err(ConfigError::Validation {
                    message: format!(
                        "topology_hiding.mode '{}' is not supported; use \"signaling_only\" or \
                         \"full\" (\"basic\" was never enforced, POA&M-183)",
                        other.escape_default()
                    ),
                });
            }
        }
    }
    if has_ascii_control(&topo.external_host) {
        return Err(ConfigError::Validation {
            message: format!(
                "topology_hiding.external_host '{}' contains ASCII control characters",
                topo.external_host.escape_default()
            ),
        });
    }
    // POAM: POA&M-151 - internal networks/domains are validated at load so
    // a typo cannot silently weaken topology hiding (NIST 800-53 Rev5: CM-6,
    // SC-7).
    if topo.external_tls_port == 0 {
        return Err(ConfigError::Validation {
            message: "topology_hiding.external_tls_port must be non-zero".to_string(),
        });
    }
    for cidr in &topo.internal_networks {
        if !is_valid_cidr(cidr) {
            return Err(ConfigError::Validation {
                message: format!(
                    "topology_hiding.internal_networks: '{}' is not a valid CIDR \
                     (e.g. 10.0.0.0/8, fd00::/8)",
                    cidr.escape_default()
                ),
            });
        }
    }
    for domain in &topo.internal_domains {
        if !is_valid_domain(domain) {
            return Err(ConfigError::Validation {
                message: format!(
                    "topology_hiding.internal_domains: '{}' is not a valid DNS name",
                    domain.escape_default()
                ),
            });
        }
    }

    Ok(())
}

/// `addr/prefix` with prefix <= 32 (IPv4) or <= 128 (IPv6), or a bare IP.
fn is_valid_cidr(s: &str) -> bool {
    let (a, p) = match s.split_once('/') {
        Some((a, p)) => (a, Some(p)),
        None => (s, None),
    };
    let Ok(addr) = a.parse::<std::net::IpAddr>() else {
        return false;
    };
    let max = if addr.is_ipv4() { 32 } else { 128 };
    p.is_none_or(|p| {
        !p.is_empty()
            && p.len() <= 3
            && p.bytes().all(|b| b.is_ascii_digit())
            && p.parse::<u8>().is_ok_and(|n| n <= max)
    })
}

/// Hostname grammar: dot-separated labels of alnum/`-`, no leading or
/// trailing `-`, at most 253 octets (RFC 1123 §2.1).
#[must_use]
pub fn is_valid_domain(s: &str) -> bool {
    let s = s.strip_suffix('.').unwrap_or(s);
    !s.is_empty()
        && s.len() <= 253
        && s.split('.').all(|l| {
            let b = l.as_bytes();
            !b.is_empty()
                && b.len() <= 63
                && b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
                && b.first() != Some(&b'-')
                && b.last() != Some(&b'-')
        })
}

/// Returns `true` if `s` is a non-empty RFC 3261 token
/// (alphanumeric plus ``-.!%*_+`'~``).
/// Validates `[cdr]`.
///
/// ## NIST 800-53 Rev5: AU-4 (Audit Log Storage Capacity), AU-5, SI-12, SC-5
fn validate_cdr(config: &crate::schema::CdrConfig) -> ConfigResult<()> {
    use crate::schema::CdrPiiMode;
    let err = |message: String| Err(ConfigError::Validation { message });
    if !config.enabled {
        return Ok(());
    }
    if !config.directory.is_absolute() {
        return err(format!(
            "cdr.directory must be an absolute path (got {})",
            config.directory.display()
        ));
    }
    if let Some(id) = &config.node_id {
        let ok = !id.is_empty()
            && id.len() <= 64
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
        if !ok {
            return err("cdr.node_id must be 1-64 characters of [A-Za-z0-9._-]".to_string());
        }
    }
    if !(1..=4096).contains(&config.rotate_size_mb) {
        return err(format!(
            "cdr.rotate_size_mb must be 1..=4096 (got {})",
            config.rotate_size_mb
        ));
    }
    match config.rotate_interval_secs() {
        Some(0) => {}
        Some(s) if (300..=86_400).contains(&s) => {}
        _ => {
            return err(format!(
                "cdr.rotate_interval must be \"0\" or 5m..=24h (got {:?})",
                config.rotate_interval
            ));
        }
    }
    if config.fsync_interval_ms > 60_000 {
        return err(format!(
            "cdr.fsync_interval_ms must be 0..=60000 (got {})",
            config.fsync_interval_ms
        ));
    }
    if !(64..=1_000_000).contains(&config.queue_capacity) {
        return err(format!(
            "cdr.queue_capacity must be 64..=1000000 (got {})",
            config.queue_capacity
        ));
    }
    if config.ring_capacity > 200_000 {
        return err(format!(
            "cdr.ring_capacity must be 0..=200000 (got {})",
            config.ring_capacity
        ));
    }
    match (config.pii, &config.pii_hash_key_file) {
        (CdrPiiMode::Hash, None) => {
            return err("cdr.pii = \"hash\" requires cdr.pii_hash_key_file".to_string());
        }
        (CdrPiiMode::Hash, Some(p)) if !p.is_absolute() => {
            return err("cdr.pii_hash_key_file must be an absolute path".to_string());
        }
        (CdrPiiMode::Full | CdrPiiMode::MaskCaller, Some(_)) => {
            // Accepted keys must be enforced or rejected, never ignored.
            return err("cdr.pii_hash_key_file is only valid with cdr.pii = \"hash\"".to_string());
        }
        _ => {}
    }
    if config.retention_files == 0 && config.retention_days == 0 {
        // AU-4/AU-11: one bound is required so CDRs cannot fill the volume
        // unchecked (STIG: retention >= 1).
        return err(
            "cdr.retention_files and cdr.retention_days cannot both be 0 (unlimited); \
             size retention_files * rotate_size_mb to the CDR volume"
                .to_string(),
        );
    }
    validate_cdr_retention(config)?;
    validate_cdr_syslog(&config.syslog)
}

/// `[cdr]` retention: attempts keys only with `separate_attempts`, and the
/// count cap of each stream covers its `retention_days` at the configured
/// rotation.
///
/// ## NIST 800-53 Rev5: AU-11 (Audit Record Retention), AU-4, CM-6
fn validate_cdr_retention(config: &crate::schema::CdrConfig) -> ConfigResult<()> {
    let err = |message: String| Err(ConfigError::Validation { message });
    let defaults = crate::schema::CdrConfig::default();
    if config.separate_attempts {
        // SC-5, AU-4: the attempts stream is attacker-drivable, so its file
        // count is always capped (its byte bound is files x size).
        if config.attempts_retention_files == 0 {
            return err("cdr.attempts_retention_files must be at least 1 with \
                 cdr.separate_attempts = true (the attempts stream needs a byte bound)"
                .to_string());
        }
        if !(1..=4096).contains(&config.attempts_rotate_size_mb) {
            return err(format!(
                "cdr.attempts_rotate_size_mb must be 1..=4096 (got {})",
                config.attempts_rotate_size_mb
            ));
        }
    } else if config.attempts_retention_files != defaults.attempts_retention_files
        || config.attempts_retention_days != defaults.attempts_retention_days
        || config.attempts_rotate_size_mb != defaults.attempts_rotate_size_mb
    {
        // Accepted keys must be enforced or rejected, never ignored.
        return err(
            "cdr.attempts_retention_files, cdr.attempts_retention_days and \
             cdr.attempts_rotate_size_mb are only valid with cdr.separate_attempts = true"
                .to_string(),
        );
    }
    // AU-11: retention_days is authoritative; the count cap is a safety
    // bound and must not cut retention short at the configured rotation.
    let interval = config.rotate_interval_secs().unwrap_or(0);
    let mut streams = vec![(
        "retention_files",
        "retention_days",
        "rotate_size_mb",
        " (or 0 for no cap)",
        config.retention_files,
        config.retention_days,
    )];
    if config.separate_attempts {
        streams.push((
            "attempts_retention_files",
            "attempts_retention_days",
            "attempts_rotate_size_mb",
            "",
            config.attempts_retention_files,
            config.attempts_retention_days,
        ));
    }
    for (files_key, days_key, size_key, no_cap, files, days) in streams {
        if interval > 0
            && files > 0
            && days > 0
            && u64::from(files).saturating_mul(interval) < u64::from(days) * 86_400
        {
            let needed = (u64::from(days) * 86_400).div_ceil(interval);
            return err(format!(
                "cdr.{files_key} ({files}) x cdr.rotate_interval ({}) covers less than \
                 cdr.{days_key} ({days}); the count cap would delete CDRs early. Set \
                 {files_key} >= {needed}{no_cap} and size the CDR volume for \
                 {files_key} x {size_key}",
                config.rotate_interval
            ));
        }
    }
    Ok(())
}

/// Non-fatal `[cdr]` findings, logged at startup.
///
/// With size-only rotation (`rotate_interval = "0"`) a count cap cannot be
/// checked against the age bound: under load the cap may delete CDRs before
/// `retention_days` (each such deletion is audited as early).
///
/// ## NIST 800-53 Rev5: CM-6 (Configuration Settings), AU-11, AU-4
#[must_use]
pub fn cdr_warnings(config: &SbcConfig) -> Vec<String> {
    let cdr = &config.cdr;
    let mut out = Vec::new();
    if !cdr.enabled || cdr.rotate_interval_secs() != Some(0) {
        return out;
    }
    let (calls_max, attempts_max) = cdr.worst_case_bytes();
    let mut streams = vec![(
        "retention_files",
        cdr.retention_files,
        cdr.retention_days,
        calls_max,
    )];
    if cdr.separate_attempts {
        streams.push((
            "attempts_retention_files",
            cdr.attempts_retention_files,
            cdr.attempts_retention_days,
            attempts_max,
        ));
    }
    for (key, files, days, max) in streams {
        if files > 0 && days > 0 {
            let mib = max.map_or(0, |b| b / (1024 * 1024));
            out.push(format!(
                "cdr.{key} = {files} with cdr.rotate_interval = \"0\" (size-only rotation): \
                 the count cap cannot be checked against {days} retention days and may delete \
                 CDRs early under load (worst case on disk {mib} MiB); set a rotate_interval \
                 or size {key} for the peak rate"
            ));
        }
    }
    out
}

/// `[cdr.syslog]` keys are validated even when syslog is disabled: accepted
/// keys must be enforced or rejected, never silently ignored.
///
/// ## NIST 800-53 Rev5: CM-6 (Configuration Settings)
fn validate_cdr_syslog(syslog: &crate::schema::CdrSyslogConfig) -> ConfigResult<()> {
    let err = |message: String| Err(ConfigError::Validation { message });
    let config = syslog;
    {
        let Some(rest) = config.target.strip_prefix("tls://") else {
            // RFC 5425: CDRs carry PII; TLS is mandatory off-host.
            return err("cdr.syslog.target must be tls://host:port (RFC 5425)".to_string());
        };
        let valid = rest.rsplit_once(':').is_some_and(|(host, port)| {
            let host = host.trim_start_matches('[').trim_end_matches(']');
            !host.is_empty()
                && !has_ascii_control(host)
                && !host.contains('/')
                && port.parse::<u16>().is_ok_and(|p| p != 0)
        });
        if !valid {
            return err(format!(
                "cdr.syslog.target must be tls://host:port (got {:?})",
                config.target
            ));
        }
        if config.facility > 23 {
            return err("cdr.syslog.facility must be 0..=23".to_string());
        }
        if config.ca_path.as_ref().is_some_and(|p| !p.is_absolute()) {
            return err("cdr.syslog.ca_path must be an absolute path".to_string());
        }
    }
    Ok(())
}

fn is_rfc3261_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'-' | b'.' | b'!' | b'%' | b'*' | b'_' | b'+' | b'`' | b'\'' | b'~'
                )
        })
}

/// Returns `true` if `s` contains any ASCII control character
/// (0x00-0x1F or 0x7F), including CR and LF.
fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b.is_ascii_control())
}

/// Returns `true` if `s` is a plausible host: a non-empty string of
/// letters, digits, `.`, `:`, `-`, `[`, `]` (IPv6 literals allowed).
fn is_valid_host(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'-' | b'[' | b']'))
}

/// Validates CNSA 2.0 SRTP profile compliance.
///
/// The match is exhaustive: adding a non-CNSA variant to
/// [`CnsaSrtpProfile`] fails to compile here, forcing an explicit
/// compliance decision.
const fn validate_cnsa_srtp(config: &crate::schema::SrtpConfig) {
    match config.profile {
        CnsaSrtpProfile::AeadAes256Gcm => (),
    }
}

/// CRL paths and `[security.revocation]` (SR-29, POA&M-401 phase (a)).
///
/// - Every CRL path is absolute.
/// - A CRL path needs its TLS path: `security.tls_crl_path` needs
///   `security.require_mtls` (and so `tls_ca_path`);
///   `security.trunk_tls_crl_path` needs `security.trunk_tls_ca_path`;
///   `recording.srs_tls_crl_file` needs `recording.enabled`;
///   `cdr.syslog.crl_path` needs `cdr.enabled` and `cdr.syslog.enabled`.
///   A CRL that would be silently unused is an error (CM-6).
/// - `security.revocation.require = true`: every enabled TLS path that
///   verifies a peer certificate has a CRL path.
///
/// CRL file contents are checked at startup by the daemon.
///
/// ## NIST 800-53 Rev5: IA-5(2), CM-6, SI-10
fn validate_revocation(config: &SbcConfig) -> ConfigResult<()> {
    let err = |message: String| Err(ConfigError::Validation { message });
    let sec = &config.security;
    let srs_crl = config.recording.srs_tls_crl_file.as_deref().map(Path::new);
    let syslog = &config.cdr.syslog;
    for (key, path) in [
        ("security.tls_crl_path", sec.tls_crl_path.as_deref()),
        (
            "security.trunk_tls_crl_path",
            sec.trunk_tls_crl_path.as_deref(),
        ),
        ("recording.srs_tls_crl_file", srs_crl),
        ("cdr.syslog.crl_path", syslog.crl_path.as_deref()),
    ] {
        if let Some(p) = path {
            if !p.is_absolute() {
                return err(format!("{key} must be an absolute path"));
            }
            if has_ascii_control(&p.to_string_lossy()) {
                return err(format!("{key} must not contain control characters"));
            }
        }
    }
    if sec.tls_crl_path.is_some() && !(sec.require_mtls && sec.tls_ca_path.is_some()) {
        return err(
            "security.tls_crl_path needs security.require_mtls = true and \
             security.tls_ca_path (client certificates are only requested with mutual TLS)"
                .to_string(),
        );
    }
    if sec.trunk_tls_crl_path.is_some() && sec.trunk_tls_ca_path.is_none() {
        return err("security.trunk_tls_crl_path needs security.trunk_tls_ca_path".to_string());
    }
    if srs_crl.is_some() && !config.recording.enabled {
        return err("recording.srs_tls_crl_file needs recording.enabled = true".to_string());
    }
    let syslog_on = config.cdr.enabled && syslog.enabled;
    if syslog.crl_path.is_some() && !syslog_on {
        return err(
            "cdr.syslog.crl_path needs cdr.enabled = true and cdr.syslog.enabled = true"
                .to_string(),
        );
    }
    if sec.revocation.require {
        let missing = [
            (
                sec.require_mtls && sec.tls_crl_path.is_none(),
                "security.tls_crl_path (security.require_mtls is on)",
            ),
            (
                sec.trunk_tls_ca_path.is_some() && sec.trunk_tls_crl_path.is_none(),
                "security.trunk_tls_crl_path (security.trunk_tls_ca_path is set)",
            ),
            (
                config.recording.enabled && srs_crl.is_none(),
                "recording.srs_tls_crl_file (recording is enabled)",
            ),
            (
                syslog_on && syslog.crl_path.is_none(),
                "cdr.syslog.crl_path (cdr.syslog is enabled)",
            ),
        ];
        if let Some((_, key)) = missing.iter().find(|(m, _)| *m) {
            return err(format!("security.revocation.require = true needs {key}"));
        }
    }
    Ok(())
}

/// Validates CNSA 2.0 hash algorithm compliance.
///
/// The match is exhaustive: adding a non-CNSA variant to [`CnsaHash`]
/// fails to compile here, forcing an explicit compliance decision.
const fn validate_cnsa_hash(hash: CnsaHash) {
    match hash {
        CnsaHash::Sha384 | CnsaHash::Sha512 => (),
    }
}

/// Validates CNSA 2.0 elliptic curve compliance.
///
/// The match is exhaustive: adding a non-CNSA variant to [`CnsaCurve`]
/// fails to compile here, forcing an explicit compliance decision.
const fn validate_cnsa_curve(curve: CnsaCurve) {
    match curve {
        CnsaCurve::P384 | CnsaCurve::P521 => (),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::field_reassign_with_default
)]
mod tests {
    use super::*;
    use crate::schema::{
        DialPlanConfig, DialPlanEntryConfig, HeaderManipulationConfig, ManipulationRuleConfig,
        RoutingConfig, TopologyHidingConfig, TrunkConfigSchema, TrunkGroupConfig,
        TrunkManipulationRuleConfig, ZoneConfig,
    };
    use uc_types::media::MediaMode;

    fn recording_enabled_config(ca: &str) -> SbcConfig {
        let mut c = SbcConfig::default();
        // Passthrough recording needs required SRTP off (see
        // validate_rejects_recording_with_passthrough_and_required).
        c.media.srtp.required = false;
        c.recording.enabled = true;
        c.recording.notice_acknowledged = true;
        c.recording.srs_uri = Some("sips:srs.example.net:5061".to_string());
        c.recording.srs_tls_ca_file = Some(ca.to_string());
        c.recording.record_all = true;
        c
    }

    fn recording_err(c: &SbcConfig) -> String {
        validate_config(c).unwrap_err().to_string()
    }

    #[test]
    fn recording_defaults_off() {
        let c = SbcConfig::default();
        assert!(!c.recording.enabled);
        assert!(!c.recording.notice_acknowledged);
        // AU-14: a participant opt-out is honoured only by explicit choice.
        assert_eq!(
            c.recording.recordpref_never,
            crate::schema::RecordprefPolicy::Ignore
        );
        assert_eq!(
            c.recording.on_failure,
            crate::schema::RecordingFailureAction::Reject
        );
        assert_eq!(c.recording.srs_zone, None);
        assert!(validate_config(&c).is_ok());
        assert_eq!(recording_warnings(&c), Vec::<String>::new());
        let parsed: SbcConfig = toml::from_str("[recording]\n").unwrap();
        assert_eq!(parsed.recording, c.recording);
        // AU-5: an enabled table that does not name a policy fails closed.
        let parsed: SbcConfig = toml::from_str("[recording]\nenabled = true\n").unwrap();
        assert_eq!(
            parsed.recording.on_failure,
            crate::schema::RecordingFailureAction::Reject
        );
    }

    #[test]
    fn recording_enabled_rules() {
        // A file that exists stands in for the CA bundle.
        let ca = env!("CARGO_MANIFEST_PATH");
        let full = recording_enabled_config(ca);
        // Every rule satisfied: loads (POA&M-300 gate removed).
        assert!(
            validate_config(&full).is_ok(),
            "{:?}",
            validate_config(&full)
        );

        let mut c = full.clone();
        c.recording.notice_acknowledged = false;
        assert!(recording_err(&c).contains("notice_acknowledged"));

        let mut c = full.clone();
        c.recording.srs_uri = None;
        assert!(recording_err(&c).contains("requires recording.srs_uri"));

        let mut c = full.clone();
        c.recording.srs_tls_ca_file = None;
        assert!(recording_err(&c).contains("srs_tls_ca_file"));
        c.recording.srs_tls_ca_file = Some("/nonexistent/srs-ca.pem".to_string());
        assert!(recording_err(&c).contains("does not exist"));

        let mut c = full.clone();
        c.recording.record_all = false;
        assert!(recording_err(&c).contains("record_all"));

        // The RS Via/Contact need a TLS sent-by.
        let mut c = full;
        c.transport.tls_listen.clear();
        assert!(recording_err(&c).contains("transport.tls_listen"));
        c.recording.enabled = false;
        assert!(validate_config(&c).is_ok());
    }

    #[test]
    fn recording_srs_zone_must_name_a_zone() {
        let ca = env!("CARGO_MANIFEST_PATH");
        // Checked whether or not recording is enabled.
        for enabled in [false, true] {
            let mut c = recording_enabled_config(ca);
            c.recording.enabled = enabled;
            c.zones = vec![zone("inside")];
            c.recording.srs_zone = Some("nope".to_string());
            let e = recording_err(&c);
            assert!(e.contains("recording.srs_zone names unknown zone"), "{e}");
            c.recording.srs_zone = Some("inside".to_string());
            assert!(validate_config(&c).is_ok());
        }
    }

    #[test]
    fn recording_passthrough_srtp_is_a_warning_not_an_error() {
        let ca = env!("CARGO_MANIFEST_PATH");
        let mut c = recording_enabled_config(ca);
        c.recording.max_sessions = 10_000;
        c.media.srtp.mode = crate::schema::SrtpMode::Passthrough;
        assert!(validate_config(&c).is_ok());
        let w = recording_warnings(&c);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("refused or torn down"), "{}", w[0]);
        c.recording.on_failure = crate::schema::RecordingFailureAction::Continue;
        assert!(recording_warnings(&c)[0].contains("left unrecorded"));
        c.media.srtp.mode = crate::schema::SrtpMode::Terminate;
        assert_eq!(recording_warnings(&c), Vec::<String>::new());
        c.media.srtp.mode = crate::schema::SrtpMode::Passthrough;
        c.recording.enabled = false;
        assert_eq!(recording_warnings(&c), Vec::<String>::new());
    }

    // SEC-002: `honour` under `reject` lets a call party bypass the
    // fail-closed policy; SEC-003: a slot is held from the INVITE, so a
    // broad trigger needs `max_sessions` sized to `max_calls`.
    #[test]
    fn recording_policy_bypass_and_capacity_warnings() {
        use crate::schema::{RecordingFailureAction, RecordprefPolicy};
        let ca = env!("CARGO_MANIFEST_PATH");
        let mut c = recording_enabled_config(ca);
        c.media.srtp.mode = crate::schema::SrtpMode::Terminate;
        c.recording.max_sessions = 10_000;
        assert_eq!(recording_warnings(&c), Vec::<String>::new());

        c.recording.recordpref_never = RecordprefPolicy::Honour;
        let w = recording_warnings(&c);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("recordpref_never = honour"), "{}", w[0]);
        assert!(w[0].contains("a=recordpref:off"), "{}", w[0]);
        c.recording.on_failure = RecordingFailureAction::Continue;
        assert_eq!(recording_warnings(&c), Vec::<String>::new());
        c.recording.on_failure = RecordingFailureAction::Reject;
        c.recording.recordpref_never = RecordprefPolicy::Ignore;

        c.recording.max_sessions = 256;
        let w = recording_warnings(&c);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("max_sessions (256)"), "{}", w[0]);
        assert!(w[0].contains("refused with 503"), "{}", w[0]);
        c.recording.on_failure = RecordingFailureAction::Continue;
        assert!(recording_warnings(&c)[0].contains("left unrecorded"));
        // The bound is this node's share of max_calls.
        c.general.max_calls = 256;
        assert_eq!(recording_warnings(&c), Vec::<String>::new());
        // A narrow trigger is not judged.
        c.general.max_calls = 10_000;
        c.trunk_groups = vec![trunk_group("carriers")];
        c.recording.record_all = false;
        c.recording.trunk_groups = vec!["carriers".to_string()];
        assert_eq!(recording_warnings(&c), Vec::<String>::new());
        c.recording.record_all = true;
        c.recording.enabled = false;
        assert_eq!(recording_warnings(&c), Vec::<String>::new());
    }

    #[test]
    fn recording_field_rules_apply_when_disabled() {
        for (uri, why) in [
            ("sip:srs.example.net", "sips:"),
            ("sips:srs.example.net;transport=tcp", "transport"),
            ("sips:srs.example.net;transport=udp", "transport"),
            ("sips:srs.example.net;transport=tls", "transport"),
            ("sips:srs.example.net;TRANSPORT=TLS", "transport"),
            ("sips:srs.example.net;maddr=192.0.2.9", "maddr"),
            ("sips:", "host"),
            ("sips:srs.example.net:0", "port"),
            ("sips:srs.example.net:99999", "port"),
            ("sips:srs.example.net\r\nVia: x", "control"),
        ] {
            let mut c = SbcConfig::default();
            c.recording.srs_uri = Some(uri.to_string());
            let e = recording_err(&c);
            assert!(e.contains(why), "{uri}: {e}");
        }
        for ok in [
            "sips:srs.example.net",
            "sips:rec@srs.example.net:5061",
            "sips:[2001:db8::1]:5061",
        ] {
            let mut c = SbcConfig::default();
            c.recording.srs_uri = Some(ok.to_string());
            assert!(validate_config(&c).is_ok(), "{ok}");
        }

        for (n, ok) in [(0, false), (1, true), (10_000, true), (10_001, false)] {
            let mut c = SbcConfig::default();
            c.recording.max_sessions = n;
            assert_eq!(validate_config(&c).is_ok(), ok, "max_sessions {n}");
        }
        for (ms, ok) in [(999, false), (1000, true), (32_000, true), (32_001, false)] {
            let mut c = SbcConfig::default();
            c.recording.rs_invite_timeout_ms = ms;
            assert_eq!(validate_config(&c).is_ok(), ok, "timeout {ms}");
        }

        let mut c = SbcConfig::default();
        c.recording.trunk_groups = vec!["nope".to_string()];
        assert!(recording_err(&c).contains("unknown trunk group"));
        let mut c = SbcConfig::default();
        c.recording.zones = vec!["nope".to_string()];
        assert!(recording_err(&c).contains("unknown zone"));
        let mut c = SbcConfig::default();
        c.recording.srs_tls_server_name = Some("bad\r\nname".to_string());
        assert!(recording_err(&c).contains("srs_tls_server_name"));
    }

    /// QA: a zone trigger (no `record_all`) satisfies the trigger rule; a
    /// known zone is accepted enabled or disabled.
    #[test]
    fn recording_zone_trigger_and_known_refs_accepted() {
        let ca = env!("CARGO_MANIFEST_PATH");
        let mut c = recording_enabled_config(ca);
        c.zones = vec![zone("inside")];
        c.recording.record_all = false;
        c.recording.zones = vec!["inside".to_string()];
        assert!(validate_config(&c).is_ok());
        c.recording.zones.clear();
        assert!(recording_err(&c).contains("record_all"));
        c.recording.zones = vec!["inside".to_string()];
        c.recording.enabled = false;
        assert!(validate_config(&c).is_ok());
    }

    /// QA: `srs_tls_server_name` accepts DNS names and IP literals and
    /// rejects empty, oversized and non-hostname values.
    #[test]
    fn recording_srs_tls_server_name_rules() {
        for (name, ok) in [
            ("srs.example.net", true),
            ("192.0.2.10", true),
            ("2001:db8::1", true),
            ("", false),
            ("srs example", false),
            ("srs_example!", false),
            (&"a".repeat(254) as &str, false),
        ] {
            let mut c = SbcConfig::default();
            c.recording.srs_tls_server_name = Some(name.to_string());
            assert_eq!(validate_config(&c).is_ok(), ok, "{name:?}");
        }
    }

    /// QA: every enum key parses its documented tokens and rejects others;
    /// a full TOML table round-trips.
    #[test]
    fn recording_toml_keys_parse() {
        let t = "[recording]\nenabled = false\nnotice_acknowledged = true\n\
            srs_uri = \"sips:srs.example.net:5061\"\nsrs_tls_ca_file = \"/x.pem\"\n\
            srs_tls_server_name = \"srs.example.net\"\nrecord_all = true\n\
            trunk_groups = []\nzones = []\nmax_sessions = 7\n\
            rs_invite_timeout_ms = 2000\non_failure = \"reject\"\n\
            recordpref_never = \"ignore\"\nsrs_zone = \"inside\"\n\
            [[zones]]\nname = \"inside\"\nsignaling_interface = \"eth0\"\n\
            media_interface = \"eth1\"\n";
        let c: SbcConfig = toml::from_str(t).unwrap();
        assert_eq!(c.recording.srs_zone.as_deref(), Some("inside"));
        // Round trip: serialize and parse back to the same table.
        let back: SbcConfig = toml::from_str(&toml::to_string(&c).unwrap()).unwrap();
        assert_eq!(back.recording, c.recording);
        let t = "[recording]\non_failure = \"continue\"\n";
        let cont: SbcConfig = toml::from_str(t).unwrap();
        assert_eq!(
            cont.recording.on_failure,
            crate::schema::RecordingFailureAction::Continue
        );
        assert_eq!(c.recording.max_sessions, 7);
        assert_eq!(c.recording.rs_invite_timeout_ms, 2000);
        assert_eq!(
            c.recording.on_failure,
            crate::schema::RecordingFailureAction::Reject
        );
        assert_eq!(
            c.recording.recordpref_never,
            crate::schema::RecordprefPolicy::Ignore
        );
        assert!(validate_config(&c).is_ok());
        for bad in [
            "[recording]\nrecordpref_never = \"maybe\"\n",
            "[recording]\nhonour_recordpref_never = true\n",
            "[recording]\nmax_sessions = -1\n",
            "[recording]\nenabled = \"yes\"\n",
            "[recording]\nsrs_zone = 3\n",
        ] {
            assert!(toml::from_str::<SbcConfig>(bad).is_err(), "{bad}");
        }
    }

    /// QA: scheme check is case-insensitive but exact; lookalikes refused.
    #[test]
    fn recording_srs_uri_scheme_lookalikes() {
        for (uri, ok) in [
            ("SIPS:srs.example.net", true),
            ("sipss:srs.example.net", false),
            ("tel:+15551234", false),
            ("sips:srs.example.net?Route=x", false),
            ("sips:srs.example.net;MADDR=1.2.3.4", false),
            ("sips:[2001:db8::1", false),
            ("sips:srs.example.net:abc", false),
        ] {
            let mut c = SbcConfig::default();
            c.recording.srs_uri = Some(uri.to_string());
            assert_eq!(validate_config(&c).is_ok(), ok, "{uri}");
        }
    }

    #[test]
    fn recording_rejects_unknown_field() {
        let r: Result<SbcConfig, _> = toml::from_str("[recording]\nenable = true\n");
        assert!(r.is_err());
        let r: Result<SbcConfig, _> = toml::from_str("[recording]\non_failure = \"retry\"\n");
        assert!(r.is_err());
    }

    fn digest_cfg(realm: Option<&str>, file: Option<&str>, on: bool) -> SbcConfig {
        let mut config = SbcConfig::default();
        config.digest_auth.require_auth = on;
        config.digest_auth.realm = realm.map(str::to_string);
        config.digest_auth.credentials_file = file.map(Into::into);
        config
    }

    #[test]
    fn digest_auth_absent_is_off_and_valid() {
        let config: SbcConfig = toml::from_str("").unwrap();
        assert!(!config.digest_auth.require_auth);
        assert_eq!(config.digest_auth.realm, None);
        assert_eq!(config.digest_auth.credentials_file, None);
        assert_eq!(config.digest_auth.nonce_ttl_secs, None);
        assert_eq!(config.digest_auth.nonce_ttl_secs(), 300);
        assert_eq!(config.digest_auth.algorithm, None);
        assert_eq!(
            config.digest_auth.algorithm(),
            crate::schema::DigestAuthAlgorithm::Sha256
        );
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn digest_auth_half_configured_is_rejected() {
        let file = Some("/etc/usg-sbc/digest.ha1");
        assert_rejected(&digest_cfg(None, file, true), "digest_auth.realm");
        assert_rejected(
            &digest_cfg(Some("sip.example.mil"), None, true),
            "digest_auth.credentials_file",
        );
        assert_rejected(&digest_cfg(None, None, true), "digest_auth.realm");
        // Auth off with a realm or a file named: rejected, not ignored.
        assert_rejected(
            &digest_cfg(Some("sip.example.mil"), None, false),
            "digest_auth.realm is only valid",
        );
        assert_rejected(
            &digest_cfg(None, file, false),
            "digest_auth.credentials_file is only valid",
        );
        assert!(validate_config(&digest_cfg(Some("sip.example.mil"), file, true)).is_ok());
    }

    #[test]
    fn digest_auth_realm_charset() {
        let file = Some("/etc/usg-sbc/digest.ha1");
        let long = "r".repeat(256);
        for bad in [
            "",
            "a\"b",
            "a\\b",
            "a:b",
            "a b",
            "a\tb",
            "a\u{7f}b",
            "a\nb",
            "r\u{e9}alm",
            long.as_str(),
        ] {
            assert_rejected(&digest_cfg(Some(bad), file, true), "digest_auth.realm");
        }
        let max = "r".repeat(255);
        assert!(validate_config(&digest_cfg(Some(&max), file, true)).is_ok());
    }

    #[test]
    fn digest_auth_path_and_ttl_bounds() {
        assert_rejected(
            &digest_cfg(Some("sip.example.mil"), Some("digest.ha1"), true),
            "digest_auth.credentials_file must be an absolute path",
        );
        let mut config = digest_cfg(
            Some("sip.example.mil"),
            Some("/etc/usg-sbc/digest.ha1"),
            true,
        );
        for bad in [0, 29, 3601] {
            config.digest_auth.nonce_ttl_secs = Some(bad);
            assert_rejected(&config, "digest_auth.nonce_ttl_secs");
        }
        for ok in [30, 3600] {
            config.digest_auth.nonce_ttl_secs = Some(ok);
            assert!(validate_config(&config).is_ok());
            assert_eq!(config.digest_auth.nonce_ttl_secs(), ok);
        }
        // With auth off the key is refused whatever its value (no silently
        // ignored value).
        for ttl in [5, 300] {
            let mut off = SbcConfig::default();
            off.digest_auth.nonce_ttl_secs = Some(ttl);
            assert_rejected(&off, "digest_auth.nonce_ttl_secs");
        }
    }

    #[test]
    fn digest_auth_algorithm_policy() {
        for (bad, needle) in [
            ("MD5", "MD5 is not accepted"),
            ("md5", "MD5 is not accepted"),
            ("MD5-sess", "MD5 is not accepted"),
            ("SHA-256-sess", "-sess algorithms are not accepted"),
            ("SHA-512-256-sess", "-sess algorithms are not accepted"),
            ("SHA-384", "must be \"SHA-256\" or \"SHA-512-256\""),
            ("sha-256", "must be \"SHA-256\" or \"SHA-512-256\""),
        ] {
            let toml = format!("[digest_auth]\nalgorithm = \"{bad}\"\n");
            let msg = crate::load_from_str(&toml).unwrap_err().to_string();
            assert!(msg.contains(needle), "{bad}: {msg}");
        }
        for (ok, want) in [
            ("SHA-256", crate::schema::DigestAuthAlgorithm::Sha256),
            (
                "SHA-512-256",
                crate::schema::DigestAuthAlgorithm::Sha512_256,
            ),
        ] {
            let toml = format!(
                "[digest_auth]\nrequire_auth = true\nrealm = \"sip.example.mil\"\n\
                 credentials_file = \"/etc/usg-sbc/digest.ha1\"\nalgorithm = \"{ok}\"\n"
            );
            assert_eq!(
                crate::load_from_str(&toml).unwrap().digest_auth.algorithm(),
                want
            );
        }
    }

    #[test]
    fn digest_auth_rejects_unknown_field_and_round_trips() {
        let r: Result<SbcConfig, _> = toml::from_str("[digest_auth]\nrequire = true\n");
        assert!(r.is_err());
        let r: Result<SbcConfig, _> = toml::from_str("[digest_auth]\nallow_md5 = true\n");
        assert!(r.is_err());

        let toml = "[digest_auth]\n\
                    require_auth = true\n\
                    realm = \"sip.example.mil\"\n\
                    algorithm = \"SHA-512-256\"\n\
                    credentials_file = \"/etc/usg-sbc/digest.ha1\"\n\
                    nonce_ttl_secs = 120\n";
        let config = crate::load_from_str(toml).unwrap();
        let d = &config.digest_auth;
        assert!(d.require_auth);
        assert_eq!(d.realm.as_deref(), Some("sip.example.mil"));
        assert_eq!(
            d.algorithm(),
            crate::schema::DigestAuthAlgorithm::Sha512_256
        );
        assert_eq!(d.nonce_ttl_secs(), 120);
        let back: SbcConfig = toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
        assert_eq!(back.digest_auth, config.digest_auth);
        assert!(toml::to_string(&config).unwrap().contains("SHA-512-256"));
    }

    // QA POA&M-270: the three coupled keys in every combination, through
    // the TOML loader an operator's file goes through. Only "all three" and
    // "none" load; every other combination names a `digest_auth.` key.
    #[test]
    fn qa_digest_auth_toml_combination_matrix() {
        for on in [None, Some(false), Some(true)] {
            for realm in [false, true] {
                for file in [false, true] {
                    let mut toml = String::from("[digest_auth]\n");
                    if let Some(on) = on {
                        toml.push_str(if on {
                            "require_auth = true\n"
                        } else {
                            "require_auth = false\n"
                        });
                    }
                    if realm {
                        toml.push_str("realm = \"sip.example.mil\"\n");
                    }
                    if file {
                        toml.push_str("credentials_file = \"/etc/usg-sbc/digest.ha1\"\n");
                    }
                    let is_on = on == Some(true);
                    let want_ok = (is_on && realm && file) || (!is_on && !realm && !file);
                    match crate::load_from_str(&toml) {
                        Ok(c) => {
                            assert!(want_ok, "must be rejected:\n{toml}");
                            assert_eq!(c.digest_auth.require_auth, is_on);
                        }
                        Err(e) => {
                            assert!(!want_ok, "must load:\n{toml}\n{e}");
                            let msg = e.to_string();
                            let key = if is_on {
                                if realm {
                                    "digest_auth.credentials_file"
                                } else {
                                    "digest_auth.realm"
                                }
                            } else {
                                "only valid with digest_auth.require_auth = true"
                            };
                            assert!(msg.contains(key), "{toml}: {msg}");
                        }
                    }
                }
            }
        }
    }

    // QA POA&M-270: no key outside the five documented ones is accepted in
    // `[digest_auth]` (no inline secrets, no MD5 switch, no POA&M-271 key,
    // no case variants), and a wrong value type fails the load.
    #[test]
    fn qa_digest_auth_unknown_keys_and_wrong_types_fail_load() {
        for key in [
            "password = \"x\"",
            "credentials = \"alice:pw\"",
            "users = [\"alice\"]",
            "ha1 = \"00\"",
            "allow_md5 = true",
            "allow_md5_digest = true",
            "invite = \"endpoints\"",
            "Realm = \"sip.example.mil\"",
            "require-auth = true",
            "credentials_path = \"/etc/usg-sbc/digest.ha1\"",
            "nonce_ttl = 300",
        ] {
            let toml = format!("[digest_auth]\n{key}\n");
            assert!(crate::load_from_str(&toml).is_err(), "accepted: {key}");
        }
        assert!(crate::load_from_str("[digest_auth.users]\nalice = \"pw\"\n").is_err());
        for bad in [
            "require_auth = \"true\"",
            "require_auth = 1",
            "realm = 5",
            "algorithm = 256",
            "algorithm = \"\"",
            "credentials_file = [\"/etc/usg-sbc/digest.ha1\"]",
            "nonce_ttl_secs = -1",
            "nonce_ttl_secs = \"300\"",
            "nonce_ttl_secs = 300.0",
        ] {
            let toml = format!("[digest_auth]\n{bad}\n");
            assert!(crate::load_from_str(&toml).is_err(), "accepted: {bad}");
        }
    }

    // QA POA&M-270 (SI-10): a realm that could split the WWW-Authenticate
    // header (CR, LF, CRLF + header, NUL) or a credentials line is refused,
    // and so is a credentials path that is not absolute.
    #[test]
    fn qa_digest_auth_realm_injection_and_relative_paths() {
        let file = Some("/etc/usg-sbc/digest.ha1");
        for bad in [
            "a\rb",
            "a\r\nWWW-Authenticate: Digest realm=x",
            "a\0b",
            " sip.example.mil",
            "sip.example.mil ",
            "sip.example.mil\n",
            "\"",
        ] {
            assert_rejected(&digest_cfg(Some(bad), file, true), "digest_auth.realm");
        }
        // The same realm rule holds through TOML escapes.
        let toml = "[digest_auth]\nrequire_auth = true\nrealm = \"a\\r\\nb\"\n\
                    credentials_file = \"/etc/usg-sbc/digest.ha1\"\n";
        let msg = crate::load_from_str(toml).unwrap_err().to_string();
        assert!(msg.contains("digest_auth.realm"), "{msg}");

        for bad in ["", "./digest.ha1", "../digest.ha1", "~/digest.ha1", "etc/x"] {
            assert_rejected(
                &digest_cfg(Some("sip.example.mil"), Some(bad), true),
                "digest_auth.credentials_file must be an absolute path",
            );
        }
    }

    // QA POA&M-270, changed in fix round 1 (F3 / NIST-004 / SEC-007):
    // `algorithm` and `nonce_ttl_secs` follow the same half-configured rule
    // as `realm` / `credentials_file`. Named while auth is off they fail the
    // load, even with the default value, so no accepted key is ignored.
    #[test]
    fn qa_digest_auth_algorithm_and_ttl_are_rejected_while_off() {
        for (toml, key) in [
            ("algorithm = \"SHA-512-256\"\n", "digest_auth.algorithm"),
            ("algorithm = \"SHA-256\"\n", "digest_auth.algorithm"),
            ("nonce_ttl_secs = 60\n", "digest_auth.nonce_ttl_secs"),
            ("nonce_ttl_secs = 300\n", "digest_auth.nonce_ttl_secs"),
            (
                "require_auth = false\nalgorithm = \"SHA-256\"\n",
                "digest_auth.algorithm",
            ),
            (
                "require_auth = false\nnonce_ttl_secs = 300\n",
                "digest_auth.nonce_ttl_secs",
            ),
        ] {
            let msg = crate::load_from_str(&format!("[digest_auth]\n{toml}"))
                .unwrap_err()
                .to_string();
            assert!(msg.contains(key), "{toml}: {msg}");
            assert!(msg.contains("only valid with"), "{toml}: {msg}");
        }
        // An MD5 algorithm is refused even while off, with the MD5 message.
        let msg = crate::load_from_str("[digest_auth]\nalgorithm = \"MD5\"\n")
            .unwrap_err()
            .to_string();
        assert!(msg.contains("MD5 is not accepted"), "{msg}");
        // Off with nothing else, and on with both keys, load; a default
        // (off) section serializes without the two keys.
        let off = crate::load_from_str("[digest_auth]\nrequire_auth = false\n").unwrap();
        assert!(!off.digest_auth.require_auth);
        let out = toml::to_string(&off.digest_auth).unwrap();
        assert_eq!(out.trim(), "require_auth = false");
        let back = crate::load_from_str(&toml::to_string(&off).unwrap()).unwrap();
        assert_eq!(back.digest_auth, off.digest_auth);
        let on = crate::load_from_str(
            "[digest_auth]\nrequire_auth = true\nrealm = \"sip.example.mil\"\n\
             credentials_file = \"/etc/usg-sbc/digest.ha1\"\n\
             algorithm = \"SHA-512-256\"\nnonce_ttl_secs = 60\n",
        )
        .unwrap();
        assert_eq!(on.digest_auth.nonce_ttl_secs(), 60);
    }

    #[test]
    fn t38_defaults_fail_closed_and_validate() {
        let config = SbcConfig::default();
        assert!(!config.media.t38.enabled);
        assert!(!config.media.t38.allow_cleartext);
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn t38_enabled_with_srtp_required_needs_cleartext_ack() {
        let mut config = SbcConfig::default();
        config.media.srtp.required = true;
        config.media.t38.enabled = true;
        let err = validate_config(&config).unwrap_err().to_string();
        assert!(err.contains("media.t38.allow_cleartext"), "{err}");
        config.media.t38.allow_cleartext = true;
        assert!(validate_config(&config).is_ok());
        config.media.t38.allow_cleartext = false;
        config.media.srtp.required = false;
        assert!(validate_config(&config).is_ok());
    }

    // CM-6: with media.srtp.required, a passthrough relay cannot fork
    // cleartext for recording (every call is SRTP keyed end to end), so
    // recording.enabled needs mode = Terminate or required = false.
    #[test]
    fn validate_rejects_recording_with_passthrough_and_required() {
        let ca = env!("CARGO_MANIFEST_PATH");
        let mut c = recording_enabled_config(ca);
        c.media.srtp.required = true;
        c.media.srtp.mode = crate::schema::SrtpMode::Passthrough;
        let e = recording_err(&c);
        assert!(e.contains("recording.enabled"), "{e}");
        assert!(e.contains("media.srtp.required"), "{e}");
        assert!(e.to_ascii_lowercase().contains("passthrough"), "{e}");
        c.media.srtp.mode = crate::schema::SrtpMode::Terminate;
        assert!(validate_config(&c).is_ok(), "{:?}", validate_config(&c));
        c.media.srtp.mode = crate::schema::SrtpMode::Passthrough;
        c.media.srtp.required = false;
        assert!(validate_config(&c).is_ok(), "{:?}", validate_config(&c));
        // Recording off: the combination is not checked.
        c.media.srtp.required = true;
        c.recording.enabled = false;
        assert!(validate_config(&c).is_ok(), "{:?}", validate_config(&c));
    }

    #[test]
    fn t38_terminate_mode_is_not_an_error() {
        let mut config = SbcConfig::default();
        config.media.srtp.mode = crate::schema::SrtpMode::Terminate;
        config.media.t38.enabled = true;
        config.media.t38.allow_cleartext = true;
        assert!(validate_media(&config.media).is_ok());
        assert_eq!(t38_warnings(&config).len(), 1);
        config.media.srtp.mode = crate::schema::SrtpMode::Passthrough;
        assert_eq!(t38_warnings(&config), Vec::<String>::new());
    }

    #[test]
    fn t38_ranges_rejected() {
        use crate::schema::T38EcMode;
        type Mutator = fn(&mut crate::schema::T38Config);
        let cases: &[(Mutator, &str)] = &[
            (|t| t.max_bit_rate = 2399, "max_bit_rate"),
            (|t| t.max_bit_rate = 33_601, "max_bit_rate"),
            (|t| t.max_datagram = 63, "max_datagram"),
            (|t| t.max_datagram = 1473, "max_datagram"),
            (|t| t.max_buffer = 63, "max_buffer"),
            (|t| t.max_buffer = 65_536, "max_buffer"),
            (|t| t.allowed_ec.clear(), "allowed_ec"),
            (
                |t| t.allowed_ec = vec![T38EcMode::Fec, T38EcMode::Fec],
                "allowed_ec",
            ),
        ];
        for (mutate, key) in cases {
            let mut config = SbcConfig::default();
            mutate(&mut config.media.t38);
            let err = validate_config(&config).unwrap_err().to_string();
            assert!(err.contains(key), "{key}: {err}");
        }
    }

    /// QA: every `[media.t38]` key is enforced at both range edges, and
    /// unknown EC names and wrong types are rejected at load.
    #[test]
    fn t38_config_matrix_boundaries() {
        use crate::schema::T38EcMode;
        type Mutator = fn(&mut crate::schema::T38Config);
        let ok: &[Mutator] = &[
            |t| t.max_bit_rate = 2400,
            |t| t.max_bit_rate = 33_600,
            |t| t.max_datagram = 64,
            |t| t.max_datagram = 1472,
            |t| t.max_buffer = 64,
            |t| t.max_buffer = 65_535,
            |t| t.allowed_ec = vec![T38EcMode::NoEc],
            |t| {
                t.enabled = true;
                t.allow_cleartext = true;
            },
        ];
        for mutate in ok {
            let mut config = SbcConfig::default();
            mutate(&mut config.media.t38);
            assert!(validate_config(&config).is_ok(), "{:?}", config.media.t38);
        }
        // Range checks apply even while T.38 is disabled (fail at load, not
        // at the first fax).
        let mut config = SbcConfig::default();
        assert!(!config.media.t38.enabled);
        config.media.t38.max_datagram = 0;
        assert!(validate_config(&config).is_err());

        for bad in [
            "[media.t38]\nallowed_ec = [\"t38UDPMagic\"]\n",
            "[media.t38]\nallowed_ec = [\"redundancy\"]\n",
            "[media.t38]\nenabled = \"yes\"\n",
            "[media.t38]\nmax_datagram = 70000\n",
            "[media.t38]\nmax_bit_rate = -1\n",
        ] {
            assert!(toml::from_str::<SbcConfig>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn t38_toml_round_trip() {
        let toml_in = r#"
[media.t38]
enabled = true
allow_cleartext = true
max_bit_rate = 9600
max_datagram = 512
max_buffer = 2048
allowed_ec = ["t38UDPRedundancy", "t38UDPNoEC"]
"#;
        let config: SbcConfig = toml::from_str(toml_in).unwrap();
        let t38 = &config.media.t38;
        assert!(t38.enabled && t38.allow_cleartext);
        assert_eq!(
            (t38.max_bit_rate, t38.max_datagram, t38.max_buffer),
            (9600, 512, 2048)
        );
        assert_eq!(
            t38.allowed_ec,
            vec![
                crate::schema::T38EcMode::Redundancy,
                crate::schema::T38EcMode::NoEc
            ]
        );
        let back: SbcConfig = toml::from_str(&toml::to_string(&config).unwrap()).unwrap();
        assert_eq!(back.media.t38, config.media.t38);
        assert!(
            toml::from_str::<SbcConfig>(
                "[media.t38]
bogus = 1
"
            )
            .is_err()
        );
    }

    /// SR-33: STUN discovery needs an operator-pinned server given as an
    /// IP literal; bare "stun" (formerly a public default) and host names
    /// fail the load. Literal IPs and interface names are unaffected.
    #[test]
    fn zone_external_ip_stun_requires_pinned_ip_server() {
        for bad in [
            "stun",
            "stun:",
            "stun:stun.example.com:3478",
            "stun:192.0.2.1",
            "stun:192.0.2.1:0",
            "stun:0.0.0.0:3478",
            "stunx",
        ] {
            let mut z = zone("outside");
            z.external_ip = Some(bad.to_string());
            let e = validate_zones(&[z]).unwrap_err().to_string();
            assert!(e.contains("operator-run"), "{bad}: {e}");
        }
        for good in [
            "stun:192.0.2.1:3478",
            "stun:[2001:db8::1]:3478",
            "203.0.113.10",
            "eth2",
        ] {
            let mut z = zone("outside");
            z.external_ip = Some(good.to_string());
            validate_zones(&[z]).unwrap();
        }
        assert!(
            !SbcConfig::default()
                .transport
                .stun_accept_external_ip_change
        );
    }

    fn zone(name: &str) -> ZoneConfig {
        ZoneConfig {
            name: name.to_string(),
            signaling_interface: "eth0".to_string(),
            media_interface: "eth1".to_string(),
            external_ip: None,
        }
    }

    fn trunk(id: &str) -> TrunkConfigSchema {
        TrunkConfigSchema {
            id: id.to_string(),
            host: "sip.example.com".to_string(),
            ..Default::default()
        }
    }

    fn trunk_group(id: &str) -> TrunkGroupConfig {
        TrunkGroupConfig {
            id: id.to_string(),
            name: id.to_string(),
            strategy: "priority".to_string(),
            trunks: vec![trunk("t1")],
            zone: None,
            require_tls: false,
            trust_domain: true,
        }
    }

    fn global_rule() -> ManipulationRuleConfig {
        ManipulationRuleConfig {
            name: "rule-1".to_string(),
            direction: "both".to_string(),
            action: "set".to_string(),
            header: "User-Agent".to_string(),
            value: "USG-SBC/1.0".to_string(),
        }
    }

    fn trunk_rule() -> TrunkManipulationRuleConfig {
        TrunkManipulationRuleConfig {
            trunk_id: "t1".to_string(),
            name: "trunk-rule-1".to_string(),
            action: "remove".to_string(),
            header: "X-Internal-ID".to_string(),
            value: String::new(),
        }
    }

    fn assert_rejected(config: &SbcConfig, needle: &str) {
        let err = validate_config(config).expect_err("config should be rejected");
        let msg = err.to_string();
        assert!(
            msg.contains(needle),
            "error '{msg}' should mention '{needle}'"
        );
    }

    #[test]
    fn wss_listen_is_rejected_as_unsupported() {
        let mut config = SbcConfig::default();
        config.transport.wss_listen = vec!["0.0.0.0:7443".parse().unwrap()];
        let err = validate_config(&config).unwrap_err().to_string();
        assert!(err.contains("wss_listen"), "{err}");
        config.transport.wss_listen.clear();
        config.transport.ws_listen = vec!["0.0.0.0:7080".parse().unwrap()];
        assert!(
            validate_config(&config).is_ok(),
            "plain ws_listen is supported"
        );
    }

    #[test]
    fn require_mtls_needs_certificate_and_client_ca() {
        let mut config = SbcConfig::default();
        config.security.require_mtls = true;
        assert!(
            validate_config(&config)
                .unwrap_err()
                .to_string()
                .contains("tls_cert_path")
        );
        config.security.tls_cert_path = Some("/etc/sbc/tls.crt".into());
        config.security.tls_key_path = Some("/etc/sbc/tls.key".into());
        assert!(
            validate_config(&config)
                .unwrap_err()
                .to_string()
                .contains("tls_ca_path")
        );
        config.security.tls_ca_path = Some("/etc/sbc/clients-ca.pem".into());
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn logging_fields_are_validated() {
        let mut config = SbcConfig::default();
        config.logging.format = "yaml".to_string();
        assert!(
            validate_config(&config)
                .unwrap_err()
                .to_string()
                .contains("logging.format")
        );
        config.logging.format = "text".to_string();
        config.logging.level = "loud".to_string();
        assert!(
            validate_config(&config)
                .unwrap_err()
                .to_string()
                .contains("logging.level")
        );
        config.logging.level = "warn".to_string();
        config.logging.output = " ".to_string();
        assert!(
            validate_config(&config)
                .unwrap_err()
                .to_string()
                .contains("logging.output")
        );
        config.logging.output = "/var/log/sbc/sbc.log".to_string();
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn test_valid_default_config() {
        let config = SbcConfig::default();
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn test_empty_instance_name() {
        let mut config = SbcConfig::default();
        config.general.instance_name = String::new();
        assert!(validate_config(&config).is_err());
    }

    /// SR-25: an RTP range too small for the admitted calls is reported.
    #[test]
    fn media_capacity_warning_when_range_below_calls() {
        let mut c = SbcConfig::default();
        c.general.max_calls = 1000;
        c.general.emergency_reserve_calls = Some(100);
        c.media.rtp_port_min = 20000;
        c.media.rtp_port_max = 20000 + 4400 - 1;
        assert!(
            media_capacity_warnings(&c).is_empty(),
            "2200 pairs fit 1100 calls"
        );
        c.media.rtp_port_max = 20000 + 4000 - 1;
        let w = media_capacity_warnings(&c);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("2000 RTP/RTCP pairs"), "{w:?}");
        assert!(w[0].contains("beyond 1000 concurrent"), "{w:?}");
        // The shipped defaults are below the bound: warned, not refused.
        let d = SbcConfig::default();
        assert_eq!(media_capacity_warnings(&d).len(), 1);
        assert!(validate_config(&d).is_ok());
    }

    #[test]
    fn test_invalid_port_range() {
        let mut config = SbcConfig::default();
        config.media.rtp_port_min = 50000;
        config.media.rtp_port_max = 40000;
        assert!(validate_config(&config).is_err());
    }

    #[test]
    fn test_single_port_rtp_range_rejected() {
        // The range must provide at least 2 ports (RTP/RTCP pair).
        let mut config = SbcConfig::default();
        config.media.rtp_port_min = 20000;
        config.media.rtp_port_max = 20000;
        assert_rejected(&config, "rtp_port_min");
    }

    #[test]
    fn test_no_codecs() {
        let mut config = SbcConfig::default();
        config.media.codecs.clear();
        assert!(validate_config(&config).is_err());
    }

    #[test]
    fn test_stir_shaken_signing_without_cert() {
        let mut config = SbcConfig::default();
        config.stir_shaken.signing_enabled = true;
        assert!(validate_config(&config).is_err());
    }

    fn stir_signing_ok() -> SbcConfig {
        let mut config = SbcConfig::default();
        let s = &mut config.stir_shaken;
        s.signing_enabled = true;
        s.signing.private_key_path = Some("/etc/sbc/sti.key".into());
        s.signing.certificate_path = Some("/etc/sbc/sti.pem".into());
        s.signing.certificate_url = Some("https://cert.example.invalid/sti.pem".into());
        config
    }

    #[test]
    fn stir_defaults_are_off_and_valid() {
        let config = SbcConfig::default();
        assert!(!config.stir_shaken.verification_enabled);
        assert!(!config.stir_shaken.signing_enabled);
        assert_eq!(
            config.stir_shaken.attestation.default,
            crate::schema::StirAttestation::C
        );
        validate_config(&config).unwrap();
    }

    #[test]
    fn stir_signing_rules() {
        validate_config(&stir_signing_ok()).unwrap();
        let mut c = stir_signing_ok();
        c.stir_shaken.signing.certificate_url = Some("http://cert.example.invalid/a".into());
        assert_rejected(&c, "https");
        let mut c = stir_signing_ok();
        c.stir_shaken.signing.key_source = crate::schema::StirKeySource::Pkcs11;
        assert_rejected(&c, "pkcs11");
        let mut c = stir_signing_ok();
        c.stir_shaken.algorithm = crate::schema::StirAlgorithm::Es384;
        assert_rejected(&c, "ES384");
    }

    #[test]
    fn stir_verification_rules() {
        let mut c = SbcConfig::default();
        c.stir_shaken.verification_enabled = true;
        assert_rejected(&c, "trust_anchors_path");
        c.stir_shaken.verification.trust_anchors_path = Some("/etc/sbc/sti-cr".into());
        validate_config(&c).unwrap();
        c.stir_shaken.verification.cert_fetch_timeout_ms = 50;
        assert_rejected(&c, "cert_fetch_timeout_ms");
        c.stir_shaken.verification.cert_fetch_timeout_ms = 1500;
        c.stir_shaken.verification.cert_cache_entries = 0;
        assert_rejected(&c, "cert_cache_entries");
        c.stir_shaken.verification.cert_cache_entries = 100_001;
        assert_rejected(&c, "cert_cache_entries");
        c.stir_shaken.verification.cert_cache_entries = 10;
        c.stir_shaken.verification.x5u_allow_hosts = vec!["https://x".into()];
        assert_rejected(&c, "x5u_allow_hosts");
    }

    #[test]
    fn stir_trunk_switch_requires_global() {
        let mut c = SbcConfig::default();
        c.trunk_groups.push(crate::schema::TrunkGroupConfig {
            id: "g".into(),
            name: String::new(),
            strategy: "priority".into(),
            trunks: vec![TrunkConfigSchema {
                id: "t1".into(),
                host: "192.0.2.1".into(),
                stir_shaken: crate::schema::TrunkStirConfig {
                    sign: true,
                    ..Default::default()
                },
                ..Default::default()
            }],
            zone: None,
            require_tls: false,
            trust_domain: true,
        });
        assert_rejected(&c, "signing_enabled");
    }

    #[test]
    fn stir_deprecated_aliases() {
        let toml_src = r#"
[stir_shaken]
signing_enabled = true
certificate_path = "/etc/sbc/sti.pem"
private_key_path = "/etc/sbc/sti.key"
certificate_url = "https://cert.example.invalid/sti.pem"
default_attestation = "B"
max_passport_age_secs = 30
"#;
        let c: SbcConfig = toml::from_str(toml_src).unwrap();
        let (n, used) = c.stir_shaken.normalized().unwrap();
        assert_eq!(used.len(), 5);
        assert_eq!(
            n.signing.certificate_path.as_deref(),
            Some(std::path::Path::new("/etc/sbc/sti.pem"))
        );
        assert_eq!(n.attestation.default, crate::schema::StirAttestation::B);
        assert_eq!(n.verification.max_passport_age_secs, 30);
        validate_config(&c).unwrap();

        let mut bad = c.clone();
        bad.stir_shaken.signing.certificate_path = Some("/other".into());
        assert_rejected(&bad, "conflicts");
        let mut bad = c;
        bad.stir_shaken.default_attestation = Some("Z".into());
        assert_rejected(&bad, "default_attestation");
    }

    fn stir_verify_ok() -> SbcConfig {
        let mut c = SbcConfig::default();
        c.stir_shaken.verification_enabled = true;
        c.stir_shaken.verification.trust_anchors_path = Some("/etc/sbc/sti-cr".into());
        c
    }

    /// QA: every numeric bound, both edges, one key at a time.
    #[test]
    fn qa_stir_every_verification_bound() {
        type Set = fn(&mut crate::schema::StirVerificationConfig, u64);
        let cases: &[(&str, Set, u64, u64)] = &[
            (
                "cert_fetch_timeout_ms",
                |v, x| v.cert_fetch_timeout_ms = x,
                100,
                5000,
            ),
            (
                "cert_cache_entries",
                |v, x| v.cert_cache_entries = usize::try_from(x).unwrap(),
                1,
                100_000,
            ),
            (
                "cert_cache_ttl_secs",
                |v, x| v.cert_cache_ttl_secs = x,
                60,
                86_400,
            ),
            (
                "negative_cache_ttl_secs",
                |v, x| v.negative_cache_ttl_secs = x,
                1,
                3600,
            ),
            (
                "max_cert_bytes",
                |v, x| v.max_cert_bytes = usize::try_from(x).unwrap(),
                1024,
                65_536,
            ),
            (
                "max_concurrent_fetches",
                |v, x| {
                    v.max_concurrent_fetches = usize::try_from(x).unwrap();
                    v.max_fetches_per_source = 1;
                },
                1,
                1024,
            ),
            (
                "trust_anchor_refresh_secs",
                |v, x| v.trust_anchor_refresh_secs = x,
                60,
                604_800,
            ),
            (
                "max_passport_age_secs",
                |v, x| v.max_passport_age_secs = x,
                10,
                300,
            ),
        ];
        for &(name, set, lo, hi) in cases {
            for ok in [lo, hi] {
                let mut c = stir_verify_ok();
                set(&mut c.stir_shaken.verification, ok);
                assert!(validate_config(&c).is_ok(), "{name}={ok}");
            }
            for bad in [lo - 1, hi + 1] {
                let mut c = stir_verify_ok();
                set(&mut c.stir_shaken.verification, bad);
                assert_rejected(&c, name);
            }
        }
        // Bounds apply even when verification is off (no silent acceptance).
        let mut c = SbcConfig::default();
        c.stir_shaken.verification.cert_fetch_timeout_ms = 0;
        assert_rejected(&c, "cert_fetch_timeout_ms");
    }

    /// POA&M-190: per-source fetch budget is `1..=max_concurrent_fetches`.
    #[test]
    fn stir_max_fetches_per_source_bounds() {
        let mut c = stir_verify_ok();
        assert_eq!(c.stir_shaken.verification.max_fetches_per_source, 4);
        for bad in [0, c.stir_shaken.verification.max_concurrent_fetches + 1] {
            c.stir_shaken.verification.max_fetches_per_source = bad;
            assert_rejected(&c, "max_fetches_per_source");
        }
        c.stir_shaken.verification.max_fetches_per_source =
            c.stir_shaken.verification.max_concurrent_fetches;
        assert!(validate_config(&c).is_ok());
        c.stir_shaken.verification.max_concurrent_fetches = 2;
        c.stir_shaken.verification.max_fetches_per_source = 3;
        assert_rejected(&c, "max_fetches_per_source");
    }

    /// POA&M-191: unimplemented `[monitoring]` keys are rejected at load,
    /// each on its own; `[cdr.syslog]` (implemented) is unaffected.
    #[test]
    fn monitoring_table_rejected_at_load() {
        for body in [
            "[monitoring]\n",
            "[monitoring]\nmetrics_bind = \"127.0.0.1:9090\"\n",
            "[monitoring]\nper_call_metrics = true\n",
            "[monitoring]\nscrape_interval_secs = 30\n",
            "[monitoring.snmp]\n",
            "[monitoring.syslog]\n",
        ] {
            let e = crate::load_from_str(body).unwrap_err().to_string();
            assert!(e.contains("monitoring"), "{body}: {e}");
        }
        assert!(crate::load_from_str("").is_ok(), "default config loads");
    }

    /// POA&M-191: `[telemetry.otlp]` is rejected; `[telemetry]` alone loads.
    #[cfg(feature = "telemetry")]
    #[test]
    fn telemetry_otlp_rejected_at_load() {
        let e = crate::load_from_str(
            "[telemetry.otlp]\nendpoint = \"https://otel.example.com:4317\"\n",
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("telemetry.otlp"), "{e}");
        assert!(crate::load_from_str("[telemetry]\n").is_ok());
    }

    #[test]
    fn qa_stir_allow_hosts_and_attestation_syntax() {
        for bad in ["", "a b", "h:443", "u@h", "h/p"] {
            let mut c = stir_verify_ok();
            c.stir_shaken.verification.x5u_allow_hosts = vec![bad.into()];
            assert_rejected(&c, "x5u_allow_hosts");
        }
        let mut c = stir_verify_ok();
        c.stir_shaken.verification.x5u_allow_hosts = vec!["cert.example.com".into()];
        validate_config(&c).unwrap();
        c.stir_shaken.verification.x5u_allow_hosts = vec!["h".into(); 257];
        assert_rejected(&c, "x5u_allow_hosts");

        for good in ["+1202555*", "1202555", "1*"] {
            let mut c = SbcConfig::default();
            c.stir_shaken.attestation.owned_numbers = vec![good.into()];
            assert!(validate_config(&c).is_ok(), "{good}");
        }
        for bad in ["", "*", "+", "12a", "1*2", &"1".repeat(33)] {
            let mut c = SbcConfig::default();
            c.stir_shaken.attestation.owned_numbers = vec![bad.to_string()];
            assert_rejected(&c, "owned_numbers");
        }
        let toml_src = r#"
[stir_shaken.attestation]
default = "A"
[[stir_shaken.attestation.rules]]
orig_prefix = "12x"
attest = "A"
"#;
        let c: SbcConfig = toml::from_str(toml_src).unwrap();
        assert_rejected(&c, "orig_prefix");
        assert!(
            toml::from_str::<SbcConfig>("[stir_shaken.attestation]\ndefault = \"D\"\n").is_err(),
            "attestation.default is a typed enum"
        );
    }

    #[test]
    fn qa_stir_trunk_verify_requires_global_and_unknown_trunk_key() {
        let toml_src = r#"
[[trunk_groups]]
id = "g"
strategy = "priority"
[[trunk_groups.trunks]]
id = "t1"
host = "192.0.2.1"
stir_shaken = { verify = true }
"#;
        let c: SbcConfig = toml::from_str(toml_src).unwrap();
        assert_rejected(&c, "verification_enabled");
        // deny_unknown_fields on the per-trunk table.
        let typo = toml_src.replace("verify = true", "verfy = true");
        assert!(toml::from_str::<SbcConfig>(&typo).is_err());
    }

    #[test]
    fn qa_stir_failure_policy_and_algorithm_strings() {
        for (s, want) in [
            (
                "pass-through",
                crate::schema::StirFailurePolicy::PassThrough,
            ),
            ("mark", crate::schema::StirFailurePolicy::Mark),
            ("reject", crate::schema::StirFailurePolicy::Reject),
        ] {
            let c: SbcConfig = toml::from_str(&format!(
                "[stir_shaken.verification]\nfailure_policy = \"{s}\"\n"
            ))
            .unwrap();
            assert_eq!(c.stir_shaken.verification.failure_policy, want);
        }
        assert!(
            toml::from_str::<SbcConfig>("[stir_shaken.verification]\nfailure_policy = \"drop\"\n")
                .is_err()
        );
        let c: SbcConfig = toml::from_str("[stir_shaken]\nalgorithm = \"ES384\"\n").unwrap();
        assert_rejected(&c, "ES384");
        let c: SbcConfig =
            toml::from_str("[stir_shaken.signing]\nkey_source = \"pkcs11\"\n").unwrap();
        // NIST-008: pkcs11 is rejected even with signing off.
        assert_rejected(&c, "pkcs11");
    }

    #[test]
    fn qa_stir_ca_bundle_alias_and_conflicts() {
        let toml_src = r#"
[stir_shaken]
verification_enabled = true
ca_bundle_path = "/etc/sbc/sti-cr"
"#;
        let c: SbcConfig = toml::from_str(toml_src).unwrap();
        let (n, used) = c.stir_shaken.normalized().unwrap();
        assert_eq!(used, vec!["ca_bundle_path"]);
        assert_eq!(
            n.verification.trust_anchors_path.as_deref(),
            Some(std::path::Path::new("/etc/sbc/sti-cr"))
        );
        validate_config(&c).unwrap();
        // Same value under both: accepted, not a conflict.
        let mut same = c.clone();
        same.stir_shaken.verification.trust_anchors_path = Some("/etc/sbc/sti-cr".into());
        validate_config(&same).unwrap();
        let mut bad = c;
        bad.stir_shaken.verification.trust_anchors_path = Some("/other".into());
        assert_rejected(&bad, "ca_bundle_path");
    }

    /// QA: the deprecated top-level `max_passport_age_secs` silently wins
    /// over a different nested value; every other alias reports a conflict.
    #[test]
    fn qa_stir_max_age_alias_conflict_is_reported() {
        let toml_src = "
[stir_shaken]
max_passport_age_secs = 30
[stir_shaken.verification]
max_passport_age_secs = 120
";
        let c: SbcConfig = toml::from_str(toml_src).unwrap();
        assert!(c.stir_shaken.normalized().is_err());
        // Alias alone, or agreeing with the nested key, still folds.
        let c: SbcConfig = toml::from_str("[stir_shaken]\nmax_passport_age_secs = 30\n").unwrap();
        let (n, used) = c.stir_shaken.normalized().unwrap();
        assert_eq!(n.verification.max_passport_age_secs, 30);
        assert_eq!(used, vec!["max_passport_age_secs"]);
        let c: SbcConfig = toml::from_str(
            "[stir_shaken]\nmax_passport_age_secs = 30\n[stir_shaken.verification]\nmax_passport_age_secs = 30\n",
        )
        .unwrap();
        assert!(c.stir_shaken.normalized().is_ok());
        let c: SbcConfig = toml::from_str(
            "[stir_shaken]\ndefault_attestation = \"A\"\n[stir_shaken.attestation]\ndefault = \"B\"\n",
        )
        .unwrap();
        assert!(c.stir_shaken.normalized().is_err());
    }

    /// `[stir_shaken]` and its nested tables reject unknown keys; the
    /// deprecated flat aliases are still accepted.
    #[test]
    fn stir_unknown_keys_rejected() {
        for src in [
            "[stir_shaken]\nsigning_enabeld = true\n",
            "[stir_shaken.signing]\nprivate_key = \"/k\"\n",
            "[stir_shaken.attestation]\ndefualt = \"A\"\n",
            "[stir_shaken.verification]\nmax_age = 30\n",
        ] {
            assert!(toml::from_str::<SbcConfig>(src).is_err(), "{src}");
        }
        let ok = "[stir_shaken]\ncertificate_path = \"/c\"\nprivate_key_path = \"/k\"\n\
                  certificate_url = \"https://x/c\"\nca_bundle_path = \"/a\"\n\
                  default_attestation = \"B\"\nmax_passport_age_secs = 30\n";
        assert!(toml::from_str::<SbcConfig>(ok).is_ok());
    }

    #[test]
    fn test_invalid_tls_version() {
        let mut config = SbcConfig::default();
        config.security.min_tls_version = "1.0".to_string();
        assert!(validate_config(&config).is_err());
    }

    #[test]
    fn test_security_cert_without_key() {
        let mut config = SbcConfig::default();
        config.security.tls_cert_path = Some("/etc/sbc/tls.crt".into());
        assert_rejected(&config, "security.tls_cert_path");

        config.security.tls_key_path = Some("/etc/sbc/tls.key".into());
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn test_security_key_without_cert() {
        let mut config = SbcConfig::default();
        config.security.tls_key_path = Some("/etc/sbc/tls.key".into());
        assert_rejected(&config, "security.tls_key_path");
    }

    #[test]
    fn test_zones_valid() {
        let mut config = SbcConfig::default();
        config.zones = vec![zone("inside"), zone("outside")];
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn test_zone_empty_name_rejected() {
        let mut config = SbcConfig::default();
        config.zones = vec![zone("")];
        assert_rejected(&config, "zone name cannot be empty");
    }

    #[test]
    fn test_zone_duplicate_name_rejected() {
        let mut config = SbcConfig::default();
        config.zones = vec![zone("inside"), zone("inside")];
        assert_rejected(&config, "duplicate zone name 'inside'");
    }

    #[test]
    fn test_zone_empty_signaling_interface_rejected() {
        let mut config = SbcConfig::default();
        let mut z = zone("inside");
        z.signaling_interface = String::new();
        config.zones = vec![z];
        assert_rejected(&config, "signaling_interface cannot be empty");
    }

    #[test]
    fn test_zone_empty_media_interface_rejected() {
        let mut config = SbcConfig::default();
        let mut z = zone("inside");
        z.media_interface = String::new();
        config.zones = vec![z];
        assert_rejected(&config, "media_interface cannot be empty");
    }

    // ── Trunk groups ───────────────────────────────────────────────

    #[test]
    fn test_trunk_group_valid() {
        let mut config = SbcConfig::default();
        config.trunk_groups = vec![trunk_group("tg1")];
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn test_trunk_group_empty_id_rejected() {
        let mut config = SbcConfig::default();
        config.trunk_groups = vec![trunk_group("")];
        assert_rejected(&config, "group id cannot be empty");
    }

    #[test]
    fn test_trunk_group_duplicate_id_rejected() {
        let mut config = SbcConfig::default();
        config.trunk_groups = vec![trunk_group("tg1"), trunk_group("tg1")];
        assert_rejected(&config, "duplicate trunk group id 'tg1'");
    }

    #[test]
    fn test_trunk_group_strategies() {
        let mut config = SbcConfig::default();
        for strategy in super::VALID_STRATEGIES {
            let mut group = trunk_group("tg1");
            group.strategy = (*strategy).to_string();
            config.trunk_groups = vec![group];
            assert!(validate_config(&config).is_ok(), "strategy {strategy}");
        }

        // Daemon matching is case-sensitive: "Round_Robin" would silently
        // fall back to priority, so it must be rejected.
        for strategy in ["roundrobin", "Round_Robin", "fastest", ""] {
            let mut group = trunk_group("tg1");
            group.strategy = strategy.to_string();
            config.trunk_groups = vec![group];
            assert_rejected(&config, "unknown strategy");
        }
    }

    #[test]
    fn test_trunk_empty_id_rejected() {
        let mut config = SbcConfig::default();
        let mut group = trunk_group("tg1");
        group.trunks = vec![trunk("")];
        config.trunk_groups = vec![group];
        assert_rejected(&config, "trunk id cannot be empty");
    }

    #[test]
    fn test_trunk_duplicate_id_within_group_rejected() {
        let mut config = SbcConfig::default();
        let mut group = trunk_group("tg1");
        group.trunks = vec![trunk("t1"), trunk("t1")];
        config.trunk_groups = vec![group];
        assert_rejected(&config, "duplicate trunk id 't1'");
    }

    #[test]
    fn test_trunk_empty_host_rejected() {
        let mut config = SbcConfig::default();
        let mut group = trunk_group("tg1");
        group.trunks[0].host = String::new();
        config.trunk_groups = vec![group];
        assert_rejected(&config, "host cannot be empty");
    }

    #[test]
    fn test_trunk_host_charset() {
        let mut config = SbcConfig::default();

        // IPv6 literal and IPv4/hostname forms are accepted.
        for host in [
            "[2001:db8::1]",
            "2001:db8::1",
            "192.0.2.10",
            "sip-1.example.com",
        ] {
            let mut group = trunk_group("tg1");
            group.trunks[0].host = host.to_string();
            config.trunk_groups = vec![group];
            assert!(validate_config(&config).is_ok(), "host {host}");
        }

        for host in [
            "evil\r\nhost",
            "host with space",
            "host;param",
            "host_under",
        ] {
            let mut group = trunk_group("tg1");
            group.trunks[0].host = host.to_string();
            config.trunk_groups = vec![group];
            assert_rejected(&config, "invalid characters");
        }
    }

    #[test]
    fn test_trunk_port_zero_rejected() {
        let mut config = SbcConfig::default();
        let mut group = trunk_group("tg1");
        group.trunks[0].port = 0;
        config.trunk_groups = vec![group];
        assert_rejected(&config, "port cannot be 0");
    }

    #[test]
    fn test_trunk_protocols() {
        let mut config = SbcConfig::default();
        for protocol in super::VALID_TRUNK_PROTOCOLS {
            let mut group = trunk_group("tg1");
            group.trunks[0].protocol = (*protocol).to_string();
            config.trunk_groups = vec![group];
            config.security.trunk_tls_ca_path =
                (*protocol == "tls").then(|| "/etc/sbc/trunk-ca.pem".into());
            assert!(validate_config(&config).is_ok(), "protocol {protocol}");
        }

        // Daemon matching is case-sensitive: "UDP" would silently fall back
        // to udp, but "TLS" would too -- a security downgrade. Reject all.
        for protocol in ["sctp", "UDP", "TLS", ""] {
            let mut group = trunk_group("tg1");
            group.trunks[0].protocol = protocol.to_string();
            config.trunk_groups = vec![group];
            assert_rejected(&config, "unknown protocol");
        }
    }

    #[test]
    fn test_trunk_group_zone_reference() {
        let mut config = SbcConfig::default();
        let mut group = trunk_group("tg1");
        group.zone = Some("outside".to_string());

        // No zones configured: cross-check is skipped (zones may be implicit).
        config.trunk_groups = vec![group.clone()];
        assert!(validate_config(&config).is_ok());

        // Zones configured and reference resolves: ok.
        config.zones = vec![zone("inside"), zone("outside")];
        assert!(validate_config(&config).is_ok());

        // Zones configured and reference dangles: rejected.
        group.zone = Some("dmz".to_string());
        config.trunk_groups = vec![group];
        assert_rejected(&config, "zone 'dmz' does not match");
    }

    // ── Routing / dial plans ───────────────────────────────────────

    fn config_with_entry(entry: DialPlanEntryConfig) -> SbcConfig {
        let mut config = SbcConfig::default();
        config.dial_plans = vec![DialPlanConfig {
            id: "main".to_string(),
            name: "Main".to_string(),
            active: true,
            entries: vec![entry],
        }];
        config
    }

    #[test]
    fn emergency_trunk_group_must_exist() {
        let mut config = SbcConfig::default();
        config.trunk_groups = vec![trunk_group("default"), trunk_group("e911")];
        config.routing = Some(crate::schema::RoutingConfig {
            emergency_trunk_group: Some("e911".to_string()),
            ..Default::default()
        });
        assert!(validate_config(&config).is_ok());
        if let Some(r) = config.routing.as_mut() {
            r.emergency_trunk_group = Some("nope".to_string());
        }
        assert_rejected(&config, "routing.emergency_trunk_group 'nope'");
    }

    #[test]
    fn default_css_form_is_checked() {
        let with = |css: &str| {
            let mut config = SbcConfig::default();
            config.routing = Some(crate::schema::RoutingConfig {
                default_css: Some(css.to_string()),
                ..Default::default()
            });
            config
        };
        // Existence is a runtime matter: any well-formed id loads.
        assert!(validate_config(&with("css-phones")).is_ok());
        assert!(validate_config(&with(&"a".repeat(128))).is_ok());
        for bad in ["", "  ", "a\nb", &"a".repeat(129)] {
            assert_rejected(&with(bad), "routing.default_css");
        }
    }

    #[test]
    fn default_css_is_read_from_toml_and_optional() {
        let loaded = crate::load_from_str("[routing]\ndefault_css = \"css-phones\"\n").unwrap();
        let routing = loaded.routing.unwrap();
        assert_eq!(routing.default_css.as_deref(), Some("css-phones"));
        // The other keys keep their defaults.
        assert_eq!(
            routing.default_trunk_group,
            crate::schema::RoutingConfig::default().default_trunk_group
        );
        let without = crate::load_from_str("[routing]\nuse_dial_plan = true\n").unwrap();
        assert!(without.routing.unwrap().default_css.is_none());
    }

    /// Which files set up trunk routing of their own. The two keys that only
    /// refine it do not count, so they leave the default group unset too.
    #[test]
    fn a_file_without_routing_of_its_own_is_recognised() {
        let plan = "[[dial_plans]]\nid = \"p\"\n";
        for (file, saved_only) in [
            ("", true),
            ("[routing]\ndefault_css = \"css\"\n", true),
            (
                "[routing]\nallow_unauthenticated_trunk_calls = true\n",
                true,
            ),
            (
                "[routing]\ndefault_css = \"css\"\nallow_unauthenticated_trunk_calls = false\n",
                true,
            ),
            ("[routing]\n", false),
            ("[routing]\nuse_dial_plan = true\n", false),
            ("[routing]\nmax_failover_attempts = 3\n", false),
            (
                "[routing]\ndefault_css = \"css\"\ndefault_trunk_group = \"\"\n",
                false,
            ),
            (plan, false),
        ] {
            let config = crate::load_from_str(file).unwrap();
            assert_eq!(config.saved_trunks_only(), saved_only, "{file}");
            if saved_only {
                assert_eq!(config.effective_routing().default_trunk_group, "", "{file}");
            }
        }
        let mut config = SbcConfig::default();
        assert!(config.saved_trunks_only());
        config.trunk_groups = vec![trunk_group("default")];
        assert!(!config.saved_trunks_only());
        assert_eq!(config.effective_routing().default_trunk_group, "default");
    }

    /// Which files set up no trunks for the calls of phones: an emergency
    /// trunk does not count. A file with only that trunk has no default trunk
    /// group either; every other file that loads keeps the one it had.
    #[test]
    fn a_file_with_only_an_emergency_trunk_sets_up_no_normal_calls() {
        let group = |id: &str| {
            format!(
                "[[trunk_groups]]\nid = \"{id}\"\nname = \"G\"\n\
                 [[trunk_groups.trunks]]\nid = \"{id}-t\"\nhost = \"192.0.2.1\"\n"
            )
        };
        let e911 = group("e911");
        let default = group("default");
        let emergency = "[routing]\nemergency_trunk_group = \"e911\"\n";
        let css = "default_css = \"css\"\n";
        let own_default = "default_trunk_group = \"e911\"\n";
        let plan = "[[dial_plans]]\nid = \"p\"\n";
        let typo = "default_ccs = \"x\"\n";
        for (file, need_auth, loads) in [
            (String::new(), true, true),
            (format!("[routing]\n{typo}"), true, true),
            (format!("{emergency}{typo}{e911}"), true, true),
            (format!("[routing]\n{css}"), true, true),
            (format!("{emergency}{e911}"), true, true),
            (format!("{emergency}{css}{e911}"), true, true),
            // A saved group: such a file does not load.
            (emergency.to_string(), true, false),
            // The default group carries normal calls, and next to these keys
            // it has to be a group of the file.
            (format!("{emergency}{plan}{e911}"), false, false),
            (
                format!("{emergency}use_dial_plan = true\n{e911}"),
                false,
                false,
            ),
            (format!("{emergency}{own_default}{e911}"), false, true),
            (format!("{emergency}{own_default}{plan}{e911}"), false, true),
            (format!("{emergency}{e911}{default}"), false, true),
            (
                format!("[routing]\nemergency_trunk_group = \"default\"\n{default}"),
                false,
                true,
            ),
            (e911, false, true),
            ("[routing]\n".to_string(), false, true),
        ] {
            let config: SbcConfig = toml::from_str(&file).unwrap();
            assert_eq!(config.trunk_calls_need_auth(), need_auth, "{file}");
            assert_eq!(crate::load_from_str(&file).is_ok(), loads, "{file}");
            let emergency_only = need_auth && loads && !config.trunk_groups.is_empty();
            let named = config.routing.clone().unwrap_or_default();
            let expected = if config.saved_trunks_only() || emergency_only {
                String::new()
            } else {
                named.default_trunk_group
            };
            let default_group = config.effective_routing().default_trunk_group;
            assert_eq!(default_group, expected, "{file}");
        }
    }

    /// Unknown keys are named in a warning, without their value. They set
    /// nothing up, and the default trunk group stays as it was.
    #[test]
    fn unknown_routing_keys_are_warned_about() {
        for (file, need_auth) in [
            ("[routing]\ndefault_ccs = \"hidden\"\n", true),
            (
                "[routing]\nallow_unauthenticated_trunk_call = false\n",
                true,
            ),
            (
                "[routing]\ndefault_ccs = {a = [1]}\ndefault_css = \"c\"\n",
                true,
            ),
            ("[routing]\ndefault_ccs = 1\nuse_dial_plan = true\n", false),
        ] {
            let config = crate::load_from_str(file).unwrap();
            assert_eq!(config.trunk_calls_need_auth(), need_auth, "{file}");
            let warnings = routing_warnings(&config);
            assert_eq!(warnings.len(), 1, "{warnings:?}");
            let named = ["default_ccs", "allow_unauthenticated_trunk_call"]
                .iter()
                .any(|key| warnings[0].contains(&format!("\"{key}\"")));
            assert!(named && !warnings[0].contains("hidden"), "{warnings:?}");
        }
        let unknown_only = "[routing]\ndefault_ccs = \"x\"\n";
        let config = crate::load_from_str(unknown_only).unwrap();
        assert_eq!(config.effective_routing().default_trunk_group, "default");
        // The known keys are read as strictly as before.
        assert!(crate::load_from_str("[routing]\nmax_failover_attempts = -1\n").is_err());
        assert!(crate::load_from_str("[routing]\nuse_dial_plan = \"yes\"\n").is_err());
        assert_eq!(
            routing_warnings(&SbcConfig::default()),
            Vec::<String>::new()
        );
    }

    #[test]
    fn allowing_unauthenticated_trunk_calls_is_off_and_warned_where_it_does_nothing() {
        assert!(!crate::schema::RoutingConfig::default().allow_unauthenticated_trunk_calls);
        let allow = "[routing]\nallow_unauthenticated_trunk_calls = true\n";
        let config = crate::load_from_str(allow).unwrap();
        assert!(config.effective_routing().allow_unauthenticated_trunk_calls);
        assert_eq!(routing_warnings(&config), Vec::<String>::new());
        let own = format!("{allow}default_trunk_group = \"\"\n");
        let warnings = routing_warnings(&crate::load_from_str(&own).unwrap());
        assert!(warnings[0].contains("no effect"), "{warnings:?}");
    }

    #[test]
    fn source_trunk_resolves_group_or_trunk_and_warns_on_unknown() {
        let mut config = SbcConfig::default();
        let mut g = trunk_group("carriers");
        // TLS: a trusted non-TLS trunk would add its own warning (SR-04).
        g.trunks[0].protocol = "tls".to_string();
        config.trunk_groups = vec![g];
        assert_eq!(resolve_source_trunk(&config, "carriers"), Some("carriers"));
        assert_eq!(resolve_source_trunk(&config, "t1"), Some("carriers"));
        assert_eq!(resolve_source_trunk(&config, "x"), None);
        config.dial_plans = vec![DialPlanConfig {
            id: "main".to_string(),
            name: "Main".to_string(),
            active: true,
            entries: vec![DialPlanEntryConfig {
                source_trunk: Some("ghost".to_string()),
                trunk_group: "carriers".to_string(),
                ..Default::default()
            }],
        }];
        let w = routing_warnings(&config);
        assert_eq!(w.len(), 1);
        assert!(w[0].contains("ghost"));
    }

    /// RFC 3325 §9.1 trust domain, fail-closed: a missing `trust_domain`
    /// is `false`; an explicit `true` parses.
    #[test]
    fn trust_domain_defaults_false_and_parses_true() {
        let c: SbcConfig = toml::from_str(
            "[[trunk_groups]]\nid = \"a\"\n\n[[trunk_groups]]\nid = \"b\"\ntrust_domain = true\n",
        )
        .unwrap();
        assert!(!c.trunk_groups[0].trust_domain);
        assert!(c.trunk_groups[1].trust_domain);
        let round: SbcConfig = toml::from_str(&toml::to_string(&c).unwrap()).unwrap();
        assert!(!round.trunk_groups[0].trust_domain);
        assert!(round.trunk_groups[1].trust_domain);
    }

    /// CM-6: an unset `trust_domain` on a signing trunk's group is surfaced
    /// at load (upgrade visibility), not rejected.
    #[test]
    fn signing_trunk_with_unset_trust_domain_warns() {
        let c: SbcConfig = toml::from_str(
            "[[trunk_groups]]\nid = \"g\"\n[[trunk_groups.trunks]]\nid = \"t\"\nhost = \"192.0.2.1\"\n[trunk_groups.trunks.stir_shaken]\nsign = true\n",
        )
        .unwrap();
        let w = routing_warnings(&c);
        assert!(
            w.iter().any(|x| x.contains("the default when unset")),
            "{w:?}"
        );
    }

    /// CM-6: `stir_shaken.sign = true` on an untrusted group is warned
    /// about (privacy wins over Identity); a trusted group is not.
    #[test]
    fn signing_trunk_outside_trust_domain_warns() {
        let mut config = SbcConfig::default();
        let mut g = trunk_group("carriers");
        g.trunks[0].stir_shaken.sign = true;
        // TLS: a trusted non-TLS trunk would add its own warning (SR-04).
        g.trunks[0].protocol = "tls".to_string();
        config.trunk_groups = vec![g.clone()];
        assert_eq!(routing_warnings(&config), Vec::<String>::new());
        g.trust_domain = false;
        config.trunk_groups = vec![g];
        let w = routing_warnings(&config);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("trust_domain = false") && w[0].contains("carriers"));
    }

    /// QA: `trust_domain` is a strict bool; a string or integer is a parse
    /// error, never silently coerced to trusted.
    #[test]
    fn qa_trust_domain_rejects_non_bool() {
        for v in ["\"false\"", "0", "\"no\""] {
            let src = format!("[[trunk_groups]]\nid = \"a\"\ntrust_domain = {v}\n");
            assert!(toml::from_str::<SbcConfig>(&src).is_err(), "{v}");
        }
    }

    /// QA: the warning fires per signing trunk only; a non-signing trunk
    /// in an untrusted group is silent.
    #[test]
    fn qa_untrusted_group_warns_per_signing_trunk_only() {
        let mut config = SbcConfig::default();
        let mut g = trunk_group("carriers");
        g.trust_domain = false;
        g.trunks = vec![trunk("plain"), trunk("s1"), trunk("s2")];
        config.trunk_groups = vec![g.clone()];
        assert_eq!(routing_warnings(&config), Vec::<String>::new());
        g.trunks[1].stir_shaken.sign = true;
        g.trunks[2].stir_shaken.sign = true;
        config.trunk_groups = vec![g];
        let w = routing_warnings(&config);
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w[0].contains("'s1'") && w[1].contains("'s2'"));
        assert!(!w.iter().any(|x| x.contains("'plain'")));
    }

    /// Builds a one-trunk group with `trust_domain` and trunk `protocol`.
    fn trust_group(trust_domain: bool, protocol: &str) -> SbcConfig {
        let mut config = SbcConfig::default();
        let mut g = trunk_group("carriers");
        g.trust_domain = trust_domain;
        g.trunks[0].protocol = protocol.to_string();
        if protocol == "tls" {
            // A TLS trunk needs trunk trust anchors (POA&M-5).
            g.trunks[0].port = 5061;
            config.security.trunk_tls_ca_path = Some("/etc/sbc/trunk-ca.pem".into());
        }
        config.trunk_groups = vec![g];
        config
    }

    /// SR-04 (Q3), CM-6/AC-21: a trust-domain trunk recognised by a
    /// spoofable source (UDP) is a load warning naming the spoofing risk.
    #[test]
    fn trust_domain_on_udp_trunk_warns() {
        let config = trust_group(true, "udp");
        let w = routing_warnings(&config);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].contains("trust_domain = true")
                && w[0].contains("udp")
                && w[0].contains("spoofed")
                && w[0].contains("'t1'")
                && w[0].contains("POA&M-397"),
            "{w:?}"
        );
        assert!(validate_config(&config).is_ok(), "a warning, not an error");
    }

    /// TCP is warned about too (no peer identity), without the UDP note.
    #[test]
    fn trust_domain_on_tcp_trunk_warns() {
        let config = trust_group(true, "tcp");
        let w = routing_warnings(&config);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("protocol = \"tcp\"") && !w[0].contains("spoofed"));
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn trust_domain_on_tls_trunk_no_warning() {
        let config = trust_group(true, "tls");
        assert_eq!(routing_warnings(&config), Vec::<String>::new());
        assert!(validate_config(&config).is_ok());
    }

    /// Known-answer text of the SR-04 `trust_domain` warning (operators grep
    /// for it; the log field is the full string).
    #[test]
    fn trust_domain_warning_known_answer_text() {
        let w = routing_warnings(&trust_group(true, "udp"));
        assert_eq!(
            w,
            vec![
                "trunk group 'carriers': trunk 't1' uses protocol = \"udp\" but the group has \
                 trust_domain = true; its P-Asserted-Identity is kept and may be STIR-signed on \
                 source address and transport alone (UDP source addresses can be spoofed \
                 off-path). Use protocol = \"tls\" for trust-domain peers (POA&M-397)"
                    .to_string()
            ]
        );
        let w = routing_warnings(&trust_group(true, "tcp"));
        assert_eq!(
            w,
            vec![
                "trunk group 'carriers': trunk 't1' uses protocol = \"tcp\" but the group has \
                 trust_domain = true; its P-Asserted-Identity is kept and may be STIR-signed on \
                 source address and transport alone. Use protocol = \"tls\" for trust-domain \
                 peers (POA&M-397)"
                    .to_string()
            ]
        );
    }

    /// One warning per non-TLS trunk of each trusted group; TLS trunks and
    /// untrusted groups add none.
    #[test]
    fn trust_domain_warns_once_per_non_tls_trunk() {
        let mut config = SbcConfig::default();
        config.security.trunk_tls_ca_path = Some("/etc/sbc/trunk-ca.pem".into());
        let mut trusted = trunk_group("carriers");
        let mut t2 = trusted.trunks[0].clone();
        t2.id = "t2".to_string();
        t2.protocol = "tls".to_string();
        t2.port = 5061;
        let mut t3 = trusted.trunks[0].clone();
        t3.id = "t3".to_string();
        t3.protocol = "tcp".to_string();
        trusted.trunks.push(t2);
        trusted.trunks.push(t3);
        let mut untrusted = trunk_group("plain-carriers");
        untrusted.trust_domain = false;
        untrusted.trunks[0].id = "u1".to_string();
        config.trunk_groups = vec![trusted, untrusted];
        let w = routing_warnings(&config);
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(
            w[0].contains("trunk 't1'") && w[0].contains("spoofed"),
            "{w:?}"
        );
        assert!(
            w[1].contains("trunk 't3'") && !w[1].contains("spoofed"),
            "{w:?}"
        );
        assert!(!w.iter().any(|x| x.contains("'t2'") || x.contains("'u1'")));
        assert!(validate_config(&config).is_ok(), "warnings, not errors");
    }

    #[test]
    fn untrusted_udp_trunk_no_warning() {
        let config = trust_group(false, "udp");
        assert_eq!(routing_warnings(&config), Vec::<String>::new());
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn test_dial_plan_entry_valid_enums() {
        for direction in super::VALID_DIRECTIONS {
            for pattern_type in super::VALID_PATTERN_TYPES {
                let entry = DialPlanEntryConfig {
                    direction: (*direction).to_string(),
                    pattern_type: (*pattern_type).to_string(),
                    ..Default::default()
                };
                assert!(validate_config(&config_with_entry(entry)).is_ok());
            }
        }
    }

    #[test]
    fn test_dial_plan_invalid_direction_rejected() {
        let entry = DialPlanEntryConfig {
            direction: "Inbound".to_string(),
            ..Default::default()
        };
        assert_rejected(&config_with_entry(entry), "unknown direction 'Inbound'");
    }

    #[test]
    fn test_dial_plan_invalid_pattern_type_rejected() {
        let entry = DialPlanEntryConfig {
            pattern_type: "regex".to_string(),
            ..Default::default()
        };
        assert_rejected(&config_with_entry(entry), "unknown pattern_type 'regex'");
    }

    #[test]
    fn test_dial_plan_invalid_destination_type_rejected() {
        let entry = DialPlanEntryConfig {
            destination_type: "voicemail".to_string(),
            ..Default::default()
        };
        assert_rejected(
            &config_with_entry(entry),
            "unknown destination_type 'voicemail'",
        );
    }

    #[test]
    fn test_dial_plan_invalid_transform_type_rejected() {
        let entry = DialPlanEntryConfig {
            transform_type: "strip-prefix".to_string(),
            ..Default::default()
        };
        assert_rejected(
            &config_with_entry(entry),
            "unknown transform_type 'strip-prefix'",
        );
    }

    #[test]
    fn test_dial_plan_static_destination_crlf_rejected() {
        let entry = DialPlanEntryConfig {
            destination_type: "static_uri".to_string(),
            static_destination: Some("sip:a@b\r\nVia: evil".to_string()),
            ..Default::default()
        };
        assert_rejected(&config_with_entry(entry), "static_destination");
    }

    #[test]
    fn test_dial_plan_trunk_group_reference() {
        // No trunk groups configured: cross-check skipped.
        let entry = DialPlanEntryConfig {
            trunk_group: "anywhere".to_string(),
            ..Default::default()
        };
        assert!(validate_config(&config_with_entry(entry.clone())).is_ok());

        // Trunk groups configured and reference dangles: rejected.
        let mut config = config_with_entry(entry);
        config.trunk_groups = vec![trunk_group("tg1")];
        assert_rejected(&config, "trunk_group 'anywhere' does not match");

        // Resolving reference: ok.
        config.dial_plans[0].entries[0].trunk_group = "tg1".to_string();
        assert!(validate_config(&config).is_ok());

        // Non-trunk_group destinations do not use the trunk_group field.
        config.dial_plans[0].entries[0].trunk_group = String::new();
        config.dial_plans[0].entries[0].destination_type = "registered_user".to_string();
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn test_routing_default_trunk_group_reference() {
        let mut config = SbcConfig::default();
        config.routing = Some(RoutingConfig::default()); // default_trunk_group = "default"

        // No trunk groups configured: cross-check skipped.
        assert!(validate_config(&config).is_ok());

        // Trunk groups configured and reference dangles: rejected.
        config.trunk_groups = vec![trunk_group("tg1")];
        assert_rejected(&config, "routing.default_trunk_group 'default'");

        // Resolving reference: ok.
        if let Some(routing) = config.routing.as_mut() {
            routing.default_trunk_group = "tg1".to_string();
        }
        assert!(validate_config(&config).is_ok());
    }

    // ── Header manipulation ────────────────────────────────────────

    // POAM-152: SBC-owned headers cannot be manipulated.
    #[test]
    fn test_header_manipulation_sbc_owned_rejected() {
        for header in [
            "Via",
            "v",
            "Content-Length",
            "l",
            "CSeq",
            "Call-ID",
            "call-id",
        ] {
            let mut rule = global_rule();
            rule.header = header.to_string();
            assert_rejected(&config_with_global_rule(rule), "owned by the SBC");
        }
    }

    // POAM-151: internal networks/domains validated.
    #[test]
    fn test_topology_hiding_internal_networks() {
        let mut config = SbcConfig::default();
        config.topology_hiding = Some(TopologyHidingConfig {
            enabled: true,
            mode: "full".to_string(),
            external_host: "sbc.example.com".to_string(),
            internal_networks: vec!["10.20.0.0/16".into(), "fd00::/8".into(), "192.0.2.1".into()],
            internal_domains: vec!["corp.example".into()],
            ..Default::default()
        });
        assert!(validate_config(&config).is_ok());
        for bad in [
            "10.0.0.0/33",
            "::/129",
            "10.0.0.0/8x",
            "garbage",
            "10.0.0.0/",
        ] {
            let mut c = config.clone();
            if let Some(t) = c.topology_hiding.as_mut() {
                t.internal_networks = vec![bad.to_string()];
            }
            assert_rejected(&c, "internal_networks");
        }
        for bad in ["", "-bad.example", "a..b", "x y"] {
            let mut c = config.clone();
            if let Some(t) = c.topology_hiding.as_mut() {
                t.internal_domains = vec![bad.to_string()];
            }
            assert_rejected(&c, "internal_domains");
        }
    }

    // POAM-151 (QA): external_tls_port = 0 refused; boundary prefixes and
    // trunk-scoped SBC-owned header rules handled.
    #[test]
    fn qa_topology_tls_port_and_prefix_boundaries() {
        let mut config = SbcConfig::default();
        config.topology_hiding = Some(TopologyHidingConfig {
            enabled: true,
            mode: "full".to_string(),
            external_host: "sbc.example.com".to_string(),
            internal_networks: vec!["10.0.0.0/32".into(), "::/128".into(), "0.0.0.0/0".into()],
            ..Default::default()
        });
        assert!(validate_config(&config).is_ok());
        let mut c = config.clone();
        if let Some(t) = c.topology_hiding.as_mut() {
            t.external_tls_port = 0;
        }
        assert_rejected(&c, "external_tls_port");
        for bad in ["10.0.0.0/-1", "10.0.0.0/0032", "10.0.0.0/ 8", "fd00::/8/8"] {
            let mut c = config.clone();
            if let Some(t) = c.topology_hiding.as_mut() {
                t.internal_networks = vec![bad.to_string()];
            }
            assert_rejected(&c, "internal_networks");
        }
        let mut rule = global_rule();
        rule.header = "VIA".to_string();
        assert_rejected(&config_with_global_rule(rule), "owned by the SBC");
        let mut rule = global_rule();
        rule.header = "X-Via".to_string();
        assert!(validate_config(&config_with_global_rule(rule)).is_ok());
    }

    fn config_with_global_rule(rule: ManipulationRuleConfig) -> SbcConfig {
        let mut config = SbcConfig::default();
        config.header_manipulation = Some(HeaderManipulationConfig {
            global_rules: vec![rule],
            trunk_rules: Vec::new(),
        });
        config
    }

    #[test]
    fn test_header_manipulation_valid() {
        for action in super::VALID_MANIPULATION_ACTIONS {
            let mut rule = global_rule();
            rule.action = (*action).to_string();
            assert!(
                validate_config(&config_with_global_rule(rule)).is_ok(),
                "action {action}"
            );
        }

        let mut config = SbcConfig::default();
        config.header_manipulation = Some(HeaderManipulationConfig {
            global_rules: Vec::new(),
            trunk_rules: vec![trunk_rule()],
        });
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn test_header_manipulation_invalid_action_rejected() {
        let mut rule = global_rule();
        rule.action = "delete".to_string();
        assert_rejected(&config_with_global_rule(rule), "unknown action 'delete'");

        let mut config = SbcConfig::default();
        let mut t_rule = trunk_rule();
        t_rule.action = "Set".to_string();
        config.header_manipulation = Some(HeaderManipulationConfig {
            global_rules: Vec::new(),
            trunk_rules: vec![t_rule],
        });
        assert_rejected(&config, "unknown action 'Set'");
    }

    #[test]
    fn test_header_manipulation_invalid_direction_rejected() {
        let mut rule = global_rule();
        rule.direction = "egress".to_string();
        assert_rejected(&config_with_global_rule(rule), "unknown direction 'egress'");
    }

    #[test]
    fn test_header_manipulation_invalid_header_name_rejected() {
        for header in ["", "X Header", "X-Header:", "Via\r\nEvil", "héader"] {
            let mut rule = global_rule();
            rule.header = header.to_string();
            assert_rejected(&config_with_global_rule(rule), "RFC 3261 token");
        }

        // Token specials are allowed.
        let mut rule = global_rule();
        rule.header = "X-Custom.Hdr!%*_+`'~-1".to_string();
        assert!(validate_config(&config_with_global_rule(rule)).is_ok());
    }

    #[test]
    fn test_header_manipulation_value_crlf_rejected() {
        let mut rule = global_rule();
        rule.value = "ok\r\nVia: injected".to_string();
        assert_rejected(&config_with_global_rule(rule), "control characters");

        let mut config = SbcConfig::default();
        let mut t_rule = trunk_rule();
        t_rule.action = "set".to_string();
        t_rule.value = "bad\u{0}value".to_string();
        config.header_manipulation = Some(HeaderManipulationConfig {
            global_rules: Vec::new(),
            trunk_rules: vec![t_rule],
        });
        assert_rejected(&config, "control characters");
    }

    // ── Topology hiding ────────────────────────────────────────────

    #[test]
    fn test_topology_hiding_external_host_control_chars_rejected() {
        let mut config = SbcConfig::default();
        config.topology_hiding = Some(TopologyHidingConfig {
            enabled: true,
            mode: "full".to_string(),
            external_host: "sbc.example.com\r\nVia: evil".to_string(),
            external_port: 5060,
            obfuscate_call_id: false,
            ..Default::default()
        });
        assert_rejected(&config, "topology_hiding.external_host");

        if let Some(topo) = config.topology_hiding.as_mut() {
            topo.external_host = "sbc.example.com".to_string();
        }
        assert!(validate_config(&config).is_ok());
    }

    // ── STIR/SHAKEN ────────────────────────────────────────────────

    #[test]
    fn test_repo_deploy_configs_validate() {
        for rel in ["deploy/config/config.toml", "deploy/test/sbc-test.toml"] {
            let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../..")
                .join(rel);
            let text = std::fs::read_to_string(&path).expect(rel);
            let config = crate::load_from_str(&text).expect(rel);
            let result = validate_config(&config);
            assert!(result.is_ok(), "{rel} must validate: {result:?}");
        }
    }

    #[test]
    fn test_media_default_mode_must_be_relay() {
        for mode in [MediaMode::PassThrough, MediaMode::SignalingOnly] {
            let mut config = SbcConfig::default();
            config.media.default_mode = mode;
            assert_rejected(&config, "media.default_mode");
        }
    }

    #[test]
    fn test_media_realm_modes_rejected() {
        let mut config = SbcConfig::default();
        config
            .media
            .realm_modes
            .insert("external".to_string(), MediaMode::Relay);
        assert_rejected(&config, "media.realm_modes");
        assert_rejected(&config, "external");
    }

    #[test]
    fn test_media_codecs_must_equal_default_set() {
        use uc_types::codec::CodecId;

        let mut config = SbcConfig::default();
        config.media.codecs.reverse();
        validate_config(&config).expect("reordered default codecs are accepted");

        config.media.codecs = vec![CodecId::G711Ulaw, CodecId::G711Alaw, CodecId::G722];
        assert_rejected(&config, "media.codecs");

        config.media.codecs = vec![
            CodecId::Opus,
            CodecId::G722,
            CodecId::G711Ulaw,
            CodecId::G711Alaw,
            CodecId::G711Alaw,
        ];
        assert_rejected(&config, "media.codecs");
    }

    #[test]
    fn test_trunk_limits_must_be_positive() {
        let mut config = SbcConfig::default();
        let mut group = trunk_group("tg");
        group.trunks[0].max_calls = 0;
        config.trunk_groups = vec![group];
        assert_rejected(&config, "max_calls");

        let mut group = trunk_group("tg");
        group.trunks[0].max_failures = 0;
        config.trunk_groups = vec![group];
        assert_rejected(&config, "max_failures");
    }

    #[test]
    fn emergency_reserve_calls_default_and_bounds() {
        let mut config = SbcConfig::default();
        assert_eq!(config.general.emergency_reserve_calls, None);
        assert_eq!(config.general.effective_emergency_reserve_calls(), 1000);
        config.general.max_calls = 5;
        assert_eq!(config.general.effective_emergency_reserve_calls(), 1);
        for ok in [1, 5] {
            config.general.emergency_reserve_calls = Some(ok);
            assert!(super::validate_config(&config).is_ok(), "{ok}");
            assert_eq!(config.general.effective_emergency_reserve_calls(), ok);
        }
        for bad in [0, 6, u32::MAX] {
            config.general.emergency_reserve_calls = Some(bad);
            assert_rejected(&config, "emergency_reserve_calls");
        }
        config.general.emergency_reserve_calls = None;

        let mut group = trunk_group("tg");
        group.trunks[0].max_calls = 20;
        assert_eq!(group.trunks[0].effective_emergency_reserve_calls(), 2);
        group.trunks[0].emergency_reserve_calls = Some(20);
        config.trunk_groups = vec![group.clone()];
        assert!(super::validate_config(&config).is_ok());
        for bad in [0, 21] {
            group.trunks[0].emergency_reserve_calls = Some(bad);
            config.trunk_groups = vec![group.clone()];
            assert_rejected(&config, "emergency_reserve_calls");
        }

        let parsed =
            crate::load_from_str("[general]\nmax_calls = 100\nemergency_reserve_calls = 7\n")
                .unwrap();
        assert_eq!(parsed.general.effective_emergency_reserve_calls(), 7);
    }

    #[test]
    fn test_trunk_options_ping_interval_bounds() {
        let mut config = SbcConfig::default();
        let mut group = trunk_group("tg");
        group.trunks[0].options_ping_enabled = true;
        group.trunks[0].options_ping_interval_secs = 30;
        config.trunk_groups = vec![group.clone()];
        validate_config(&config).expect("30 s ping interval is valid");

        for bad in [0, 4, 3601] {
            group.trunks[0].options_ping_interval_secs = bad;
            config.trunk_groups = vec![group.clone()];
            assert_rejected(&config, "options_ping_interval_secs");
        }

        // Not checked while pinging is off.
        group.trunks[0].options_ping_enabled = false;
        group.trunks[0].options_ping_interval_secs = 0;
        config.trunk_groups = vec![group];
        validate_config(&config).expect("interval ignored when disabled");
    }

    #[test]
    fn cdr_defaults_valid() {
        let config = SbcConfig::default();
        assert!(config.cdr.enabled);
        assert!(validate_config(&config).is_ok());
        assert_eq!(config.cdr.rotate_interval_secs(), Some(3600));
    }

    #[test]
    fn cdr_relative_directory_rejected() {
        let mut config = SbcConfig::default();
        config.cdr.directory = "cdr".into();
        assert_rejected(&config, "cdr.directory");
        config.cdr.enabled = false;
        assert!(validate_config(&config).is_ok());
    }

    #[test]
    fn cdr_pii_hash_requires_key_file() {
        use crate::schema::CdrPiiMode;
        let mut config = SbcConfig::default();
        config.cdr.pii = CdrPiiMode::Hash;
        assert_rejected(&config, "pii_hash_key_file");
        config.cdr.pii_hash_key_file = Some("key".into());
        assert_rejected(&config, "absolute");
        config.cdr.pii_hash_key_file = Some("/etc/usg-sbc/cdr.key".into());
        assert!(validate_config(&config).is_ok());
        config.cdr.pii = CdrPiiMode::Full;
        assert_rejected(&config, "only valid with");
    }

    #[test]
    fn cdr_unlimited_retention_rejected() {
        let mut c = SbcConfig::default();
        c.cdr.retention_files = 0;
        c.cdr.retention_days = 0;
        assert_rejected(&c, "cannot both be 0");
        c.cdr.retention_days = 1;
        assert!(validate_config(&c).is_ok());
    }

    // ── SR-42/43 (QA-first): CDR retention coverage, attempts stream and
    // audit file rotation keys. NIST 800-53 Rev5: AU-4, AU-5, AU-11, CM-6 ──

    /// Plan 8: with a time rotation, `retention_files x rotate_interval`
    /// shorter than `retention_days` is rejected (the count cap would
    /// silently cut retention), for the calls and the attempts stream.
    #[test]
    fn cdr_retention_files_times_interval_shorter_than_days_rejected() {
        let mut c = SbcConfig::default();
        c.cdr.rotate_interval = "1h".to_string();
        c.cdr.retention_days = 90;
        c.cdr.retention_files = 2159;
        assert_rejected(&c, "retention_files");
        c.cdr.retention_files = 2160;
        validate_config(&c).expect("90 days of hourly files");
        c.cdr.rotate_interval = "24h".to_string();
        c.cdr.retention_files = 89;
        assert_rejected(&c, "retention_days");
        c.cdr.retention_files = 90;
        validate_config(&c).expect("90 daily files");
        // Either bound off (0) disables the rule; size-only rotation warns
        // instead (cdr_warnings).
        c.cdr.retention_files = 0;
        validate_config(&c).expect("no count cap");
        c.cdr.retention_files = 1;
        c.cdr.retention_days = 0;
        validate_config(&c).expect("no age bound");
        c.cdr.retention_days = 90;
        c.cdr.rotate_interval = "0".to_string();
        validate_config(&c).expect("size-only rotation is not rejected");

        // Attempts stream, same rule on its own keys.
        let mut c = SbcConfig::default();
        c.cdr.rotate_interval = "1h".to_string();
        c.cdr.attempts_retention_days = 90;
        c.cdr.attempts_retention_files = 10;
        assert_rejected(&c, "attempts_retention_files");
        c.cdr.attempts_retention_files = 2160;
        validate_config(&c).expect("attempts cover 90 days");
    }

    /// Plan 8: size-only rotation (`rotate_interval = "0"`) with a count
    /// cap cannot be checked against `retention_days`, so it warns.
    #[test]
    fn cdr_size_only_rotation_with_count_cap_warns() {
        assert_eq!(cdr_warnings(&SbcConfig::default()), Vec::<String>::new());
        let mut c = SbcConfig::default();
        c.cdr.rotate_interval = "0".to_string();
        c.cdr.retention_files = 100;
        c.cdr.retention_days = 90;
        validate_config(&c).expect("accepted with a warning");
        let w = cdr_warnings(&c);
        assert_ne!(w, Vec::<String>::new());
        assert!(
            w.iter()
                .any(|m| m.contains("retention_files") && m.contains("rotate_interval")),
            "{w:?}"
        );
        // No count cap on either stream: nothing to warn about.
        c.cdr.retention_files = 0;
        c.cdr.attempts_retention_files = 0;
        assert!(cdr_warnings(&c).is_empty(), "{:?}", cdr_warnings(&c));
        // CDRs off: silent.
        c.cdr.retention_files = 100;
        c.cdr.enabled = false;
        assert_eq!(cdr_warnings(&c), Vec::<String>::new());
    }

    /// Plan 8: shipped defaults keep `retention_days` (90) on both streams
    /// (calls: 2232 hourly files = 93 days) and validate without warnings.
    #[test]
    fn cdr_defaults_cover_retention_days() {
        let c = SbcConfig::default();
        let cdr = &c.cdr;
        assert_eq!(cdr.retention_files, 2232);
        assert_eq!(cdr.retention_days, 90);
        assert_eq!(cdr.rotate_interval, "1h");
        assert!(cdr.separate_attempts);
        assert_eq!(cdr.attempts_retention_days, 90);
        let secs = cdr.rotate_interval_secs().unwrap();
        for (files, days) in [
            (cdr.retention_files, cdr.retention_days),
            (cdr.attempts_retention_files, cdr.attempts_retention_days),
        ] {
            assert!(
                u64::from(files) * secs >= u64::from(days) * 86_400,
                "{files} files x {secs}s < {days} days"
            );
        }
        validate_config(&c).expect("defaults valid");
        assert_eq!(cdr_warnings(&c), Vec::<String>::new());
    }

    /// Plan 8 (SR-42b): `logging.audit_max_file_mb` 1..=4096 (default 64),
    /// `audit_max_files` 1..=1024 (16), `audit_on_full` `overwrite_oldest`
    /// (default, decision a) or `stop`; every key enforced or rejected.
    #[test]
    fn audit_rotation_keys_bounds() {
        let d = SbcConfig::default().logging;
        assert_eq!(d.audit_max_file_mb, 64);
        assert_eq!(d.audit_max_files, 16);
        let explicit: SbcConfig = toml::from_str(
            "[logging]\naudit_max_file_mb = 64\naudit_max_files = 16\n\
             audit_on_full = \"overwrite_oldest\"\n",
        )
        .unwrap();
        assert_eq!(explicit.logging, d, "documented defaults");
        let load = |kv: &str| -> Result<SbcConfig, String> {
            let c: SbcConfig =
                toml::from_str(&format!("[logging]\n{kv}\n")).map_err(|e| e.to_string())?;
            validate_config(&c).map_err(|e| e.to_string())?;
            Ok(c)
        };
        for ok in [
            "audit_max_file_mb = 1",
            "audit_max_file_mb = 4096",
            "audit_max_files = 1",
            "audit_max_files = 1024",
            "audit_on_full = \"stop\"",
            "audit_on_full = \"overwrite_oldest\"",
        ] {
            load(ok).map_err(|e| format!("{ok}: {e}")).unwrap();
        }
        let stop = load("audit_on_full = \"stop\"").unwrap();
        assert_ne!(stop.logging, d, "stop is a distinct setting");
        for (bad, key) in [
            ("audit_max_file_mb = 0", "audit_max_file_mb"),
            ("audit_max_file_mb = 4097", "audit_max_file_mb"),
            ("audit_max_files = 0", "audit_max_files"),
            ("audit_max_files = 1025", "audit_max_files"),
            ("audit_on_full = \"halt\"", "audit_on_full"),
            ("audit_on_full = \"\"", "audit_on_full"),
        ] {
            let e = load(bad).expect_err(bad);
            assert!(
                e.contains(key) || e.contains("unknown variant"),
                "{bad}: {e}"
            );
        }
    }

    /// Plan 8: attempts keys are rejected when `separate_attempts = false`
    /// (accepted keys are enforced or rejected, never ignored), and both
    /// attempts bounds 0 is rejected like the calls stream.
    #[test]
    fn attempts_keys_require_separate_attempts() {
        let mut c = SbcConfig::default();
        c.cdr.separate_attempts = false;
        validate_config(&c).expect("single stream with default attempts keys");
        let mut f = c.clone();
        f.cdr.attempts_retention_files = 5000;
        assert_rejected(&f, "separate_attempts");
        let mut d = c;
        d.cdr.attempts_retention_days = 30;
        assert_rejected(&d, "separate_attempts");

        let mut z = SbcConfig::default();
        z.cdr.attempts_retention_files = 0;
        z.cdr.attempts_retention_days = 0;
        assert_rejected(&z, "attempts_retention");
        // SEC-009: the attempts count cap is required with separate_attempts.
        z.cdr.attempts_retention_days = 1;
        assert_rejected(&z, "attempts_retention_files");
        z.cdr.attempts_retention_files = 24;
        validate_config(&z).expect("attempts capped and aged");
        let mut size = SbcConfig::default();
        size.cdr.attempts_rotate_size_mb = 0;
        assert_rejected(&size, "attempts_rotate_size_mb");
        size.cdr.attempts_rotate_size_mb = 4097;
        assert_rejected(&size, "attempts_rotate_size_mb");
        size.cdr.attempts_rotate_size_mb = 8;
        size.cdr.separate_attempts = false;
        assert_rejected(&size, "separate_attempts");
        let d = SbcConfig::default().cdr;
        assert_eq!(
            d.worst_case_bytes(),
            (Some(2233 * 100 * 1024 * 1024), Some(2233 * 4 * 1024 * 1024))
        );
    }

    #[test]
    fn cdr_syslog_keys_validated_while_disabled() {
        let base = SbcConfig::default();
        assert!(!base.cdr.syslog.enabled);
        let mut c = base.clone();
        c.cdr.syslog.target = "udp://collector:514".to_string();
        assert_rejected(&c, "cdr.syslog.target");
        let mut c = base.clone();
        c.cdr.syslog.facility = 24;
        assert_rejected(&c, "facility");
        let mut c = base;
        c.cdr.syslog.ca_path = Some("ca.pem".into());
        assert_rejected(&c, "ca_path");
    }

    #[test]
    fn cdr_ranges_enforced() {
        let base = SbcConfig::default();
        let mut c = base.clone();
        c.cdr.rotate_size_mb = 0;
        assert_rejected(&c, "rotate_size_mb");
        let mut c = base.clone();
        c.cdr.rotate_size_mb = 5000;
        assert_rejected(&c, "rotate_size_mb");
        for bad in ["1m", "25h", "abc", "", "-5m", "1d"] {
            let mut c = base.clone();
            c.cdr.rotate_interval = bad.to_string();
            assert_rejected(&c, "rotate_interval");
        }
        for good in ["0", "5m", "300", "24h", "3600s"] {
            let mut c = base.clone();
            c.cdr.rotate_interval = good.to_string();
            // SR-43: no calls count cap, so the retention-coverage rule is
            // off; the attempts cap is required (SEC-009) and covers 90 days
            // at 5 minutes.
            c.cdr.retention_files = 0;
            c.cdr.attempts_retention_files = 25_920;
            assert!(validate_config(&c).is_ok(), "{good}");
        }
        let mut c = base.clone();
        c.cdr.queue_capacity = 10;
        assert_rejected(&c, "queue_capacity");
        let mut c = base.clone();
        c.cdr.ring_capacity = 200_001;
        assert_rejected(&c, "ring_capacity");
        let mut c = base.clone();
        c.cdr.fsync_interval_ms = 60_001;
        assert_rejected(&c, "fsync_interval_ms");
        let mut c = base;
        c.cdr.node_id = Some("../etc".into());
        assert_rejected(&c, "node_id");
    }

    #[test]
    fn cdr_syslog_requires_tls() {
        let mut config = SbcConfig::default();
        config.cdr.syslog.enabled = true;
        assert!(validate_config(&config).is_ok());
        config.cdr.syslog.target = "udp://collector:514".into();
        assert_rejected(&config, "tls://");
        config.cdr.syslog.target = "tls://collector".into();
        assert_rejected(&config, "tls://");
        config.cdr.syslog.target = "tls://[2001:db8::1]:6514".into();
        assert!(validate_config(&config).is_ok());
        config.cdr.syslog.facility = 24;
        assert_rejected(&config, "facility");
    }
    // NIST 800-53 Rev5: SC-8, SC-23 — outbound trunk TLS keys are enforced
    // or rejected, never ignored.
    // RFC-001 (RFC 3261 §18.2.2, §20.42): a TCP/TLS trunk needs a listener
    // of that transport, or the Via/Contact would name a dead port.
    #[test]
    fn stream_trunk_requires_matching_listener() {
        for (proto, port) in [("tls", 5061), ("tcp", 5060)] {
            let mut c = SbcConfig::default();
            let mut g = trunk_group("g1");
            g.trunks[0].protocol = proto.to_string();
            g.trunks[0].port = port;
            c.trunk_groups = vec![g];
            if proto == "tls" {
                c.security.trunk_tls_ca_path = Some("/etc/sbc/trunk-ca.pem".into());
            }
            super::validate_config(&c).unwrap();
            if proto == "tls" {
                c.transport.tls_listen.clear();
            } else {
                c.transport.tcp_listen.clear();
            }
            let err = super::validate_config(&c).unwrap_err().to_string();
            assert!(err.contains(&format!("transport.{proto}_listen")), "{err}");
        }
        // A UDP trunk needs no stream listener.
        let mut c = SbcConfig::default();
        c.transport.tcp_listen.clear();
        c.transport.tls_listen.clear();
        c.trunk_groups = vec![trunk_group("g1")];
        super::validate_config(&c).unwrap();
    }

    #[test]
    fn trunk_tls_keys_validated() {
        let tls_cfg = || {
            let mut c = SbcConfig::default();
            let mut g = trunk_group("g1");
            g.trunks[0].protocol = "tls".to_string();
            g.trunks[0].port = 5061;
            c.trunk_groups = vec![g];
            c
        };
        // A TLS trunk needs trunk trust anchors.
        let c = tls_cfg();
        let err = super::validate_config(&c).unwrap_err().to_string();
        assert!(err.contains("trunk_tls_ca_path"), "{err}");
        let mut c = tls_cfg();
        c.security.trunk_tls_ca_path = Some("trunks.pem".into());
        assert!(
            super::validate_config(&c).is_err(),
            "relative path rejected"
        );
        c.security.trunk_tls_ca_path = Some("/etc/sbc/trunk-ca.pem".into());
        super::validate_config(&c).unwrap();

        // Server name: TLS only, no header metacharacters.
        c.trunk_groups[0].trunks[0].tls_server_name = Some("sip.example.net".to_string());
        super::validate_config(&c).unwrap();
        c.trunk_groups[0].trunks[0].tls_server_name = Some("bad\r\nVia: x".to_string());
        assert!(super::validate_config(&c).is_err());
        c.trunk_groups[0].trunks[0].tls_server_name = None;

        // mTLS to the trunk needs the SBC certificate.
        c.trunk_groups[0].trunks[0].tls_client_cert = true;
        assert!(super::validate_config(&c).is_err());
        c.security.tls_cert_path = Some("/etc/sbc/cert.pem".into());
        c.security.tls_key_path = Some("/etc/sbc/key.pem".into());
        super::validate_config(&c).unwrap();

        // POA&M-255: the UAC MD5 policy has no consumer on config-file
        // trunks (they never REGISTER); any value is rejected.
        for v in [true, false] {
            let mut m = c.clone();
            m.trunk_groups[0].trunks[0].allow_md5_digest = Some(v);
            let err = super::validate_config(&m).unwrap_err().to_string();
            assert!(err.contains("allow_md5_digest"), "{err}");
        }

        // TLS-only keys on a UDP trunk are rejected, as is an unused CA.
        let mut c = SbcConfig::default();
        c.trunk_groups = vec![trunk_group("g1")];
        c.trunk_groups[0].trunks[0].tls_server_name = Some("sip.example.net".to_string());
        assert!(super::validate_config(&c).is_err());
        c.trunk_groups[0].trunks[0].tls_server_name = None;
        c.trunk_groups[0].trunks[0].tls_client_cert = true;
        assert!(super::validate_config(&c).is_err());
        c.trunk_groups[0].trunks[0].tls_client_cert = false;
        c.security.trunk_tls_ca_path = Some("/etc/sbc/trunk-ca.pem".into());
        // An unused CA is allowed (trunks may arrive via TrunkSync).
        super::validate_config(&c).unwrap();
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod qa_trunk_tls_edges {
    use crate::schema::{SbcConfig, TrunkConfigSchema, TrunkGroupConfig};

    fn group(id: &str, proto: &str) -> TrunkGroupConfig {
        TrunkGroupConfig {
            id: id.to_string(),
            name: id.to_string(),
            strategy: "priority".to_string(),
            trunks: vec![TrunkConfigSchema {
                id: format!("{id}-t"),
                host: "sip.example.net".to_string(),
                port: if proto == "tls" { 5061 } else { 5060 },
                protocol: proto.to_string(),
                ..TrunkConfigSchema::default()
            }],
            zone: None,
            require_tls: false,
            trust_domain: true,
        }
    }

    fn cfg(groups: Vec<TrunkGroupConfig>, ca: Option<&str>) -> SbcConfig {
        let mut c = SbcConfig {
            trunk_groups: groups,
            ..SbcConfig::default()
        };
        c.security.trunk_tls_ca_path = ca.map(Into::into);
        c
    }

    fn err(c: &SbcConfig) -> String {
        super::validate_config(c).unwrap_err().to_string()
    }

    // POA&M-48 (SC-8): require_tls validation.
    #[test]
    fn require_tls_group_needs_a_tls_trunk() {
        let ca = Some("/etc/sbc/trunk-ca.pem");
        let mut g = group("a", "udp");
        g.require_tls = true;
        assert!(err(&cfg(vec![g.clone()], ca)).contains("require_tls"));
        g.trunks.clear();
        assert!(err(&cfg(vec![g.clone()], ca)).contains("require_tls"));
        // Mixed group is fine.
        let mut g = group("a", "udp");
        g.require_tls = true;
        g.trunks.extend(group("b", "tls").trunks);
        super::validate_config(&cfg(vec![g], ca)).unwrap();
    }

    #[test]
    fn global_require_tls_trunks_applies_to_every_group() {
        let ca = Some("/etc/sbc/trunk-ca.pem");
        let mut c = cfg(vec![group("a", "tls"), group("b", "tcp")], ca);
        super::validate_config(&c).unwrap();
        c.security.require_tls_trunks = true;
        assert!(err(&c).contains("security.require_tls_trunks"));
        c.trunk_groups.truncate(1);
        super::validate_config(&c).unwrap();
    }

    #[test]
    fn require_tls_absent_key_defaults_false() {
        let c = crate::load_from_str(
            "[[trunk_groups]]\nid = \"g\"\n[[trunk_groups.trunks]]\nid = \"t\"\nhost = \"sip.example.net\"\n",
        )
        .unwrap();
        assert!(!c.trunk_groups[0].require_tls);
        assert!(!c.security.require_tls_trunks);
    }

    #[test]
    fn tls_trunk_in_a_later_group_still_needs_ca() {
        let c = cfg(vec![group("a", "udp"), group("b", "tls")], None);
        assert!(err(&c).contains("trunk_tls_ca_path"));
        let c = cfg(
            vec![group("a", "udp"), group("b", "tls")],
            Some("/etc/sbc/trunk-ca.pem"),
        );
        super::validate_config(&c).unwrap();
    }

    #[test]
    fn trunk_ca_path_empty_or_relative_rejected() {
        for p in ["", "trunk-ca.pem", "./trunk-ca.pem", "../etc/ca.pem"] {
            let c = cfg(vec![group("a", "tls")], Some(p));
            assert!(err(&c).contains("absolute"), "{p:?}");
        }
    }

    #[test]
    fn trunk_ca_without_tls_trunk_in_file_is_allowed() {
        // TLS trunks may arrive later via TrunkSync; the CA must be loadable
        // up front. It must still be absolute.
        let c = cfg(vec![group("a", "tcp")], Some("/etc/sbc/trunk-ca.pem"));
        super::validate_config(&c).unwrap();
        let c = cfg(Vec::new(), Some("/etc/sbc/trunk-ca.pem"));
        super::validate_config(&c).unwrap();
        let c = cfg(Vec::new(), Some("trunk-ca.pem"));
        assert!(err(&c).contains("absolute"));
    }

    #[test]
    fn tls_server_name_shapes() {
        // 253 octets in labels of at most 63 (RFC 1035 §2.3.4).
        let max_name = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61));
        assert_eq!(max_name.len(), 253);
        for ok in ["sip.example.net", "192.0.2.10", "2001:db8::1", &max_name] {
            let mut c = cfg(vec![group("a", "tls")], Some("/etc/sbc/trunk-ca.pem"));
            c.trunk_groups[0].trunks[0].tls_server_name = Some(ok.to_string());
            assert!(super::validate_config(&c).is_ok(), "{ok:?} rejected");
        }
        for bad in [
            "",
            &"a".repeat(254),
            "sip example.net",
            "sip_example.net",
            "sip.example.net\r\n",
            "sip.example.net;transport=udp",
            "*.example.net",
            "sip.example.net/",
            "host:5061",
            "::::",
            "sip..example.net",
            &"a".repeat(64),
        ] {
            let mut c = cfg(vec![group("a", "tls")], Some("/etc/sbc/trunk-ca.pem"));
            c.trunk_groups[0].trunks[0].tls_server_name = Some(bad.to_string());
            assert!(super::validate_config(&c).is_err(), "{bad:?} accepted");
        }
    }

    #[test]
    fn tls_keys_rejected_on_tcp_trunk() {
        let mut c = cfg(vec![group("a", "tcp")], None);
        c.trunk_groups[0].trunks[0].tls_server_name = Some("sip.example.net".to_string());
        assert!(err(&c).contains("requires protocol"));
        let mut c = cfg(vec![group("a", "tcp")], None);
        c.trunk_groups[0].trunks[0].tls_client_cert = true;
        assert!(err(&c).contains("requires protocol"));
    }

    #[test]
    fn tls_client_cert_needs_cert_and_key_pair() {
        let mut c = cfg(vec![group("a", "tls")], Some("/etc/sbc/trunk-ca.pem"));
        c.trunk_groups[0].trunks[0].tls_client_cert = true;
        c.security.tls_cert_path = Some("/etc/sbc/cert.pem".into());
        assert!(super::validate_config(&c).is_err(), "cert without key");
        c.security.tls_cert_path = None;
        c.security.tls_key_path = Some("/etc/sbc/key.pem".into());
        assert!(super::validate_config(&c).is_err(), "key without cert");
    }
}

/// Tests that the shipped deploy configurations still validate.
///
/// Fixtures are extracted from:
/// - `deploy/config/config.toml`
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod deploy_config_tests {
    /// `deploy/config/config.toml` (comments stripped).
    const DEPLOY_CONFIG_TOML: &str = r#"
[general]
instance_name = "sbc-01"
max_calls = 10000
max_registrations = 50000

[transport]
udp_listen = ["[::]:5060"]
tcp_listen = ["[::]:5060"]
tls_listen = ["[::]:5061"]
ws_listen = []
wss_listen = []
tcp_timeout_secs = 30
tcp_idle_timeout_secs = 300

[api]
listen_addr = "0.0.0.0:8443"

[media]
default_mode = "Relay"
codecs = ["Opus", "G722", "G711Ulaw", "G711Alaw"]
rtp_port_min = 16384
rtp_port_max = 32768

[media.srtp]
required = true
profile = "AeadAes256Gcm"

[media.dtls]
fingerprint_hash = "Sha384"

[security]
curve = "P384"
min_tls_version = "1.3"
require_mtls = false

[stir_shaken]
signing_enabled = false
verification_enabled = false

[rate_limit]
enabled = true
global_rps = 10000
per_ip_rps = 100
per_user_rps = 50
burst_multiplier = 2.0

[logging]
level = "info"
format = "json"
output = "stdout"
audit_enabled = true

[cdr]
enabled = true
format = "jsonl"
directory = "/var/lib/usg-sbc/cdr"
rotate_size_mb = 100
rotate_interval = "1h"
retention_files = 2232
retention_days = 90
fsync_interval_ms = 1000
queue_capacity = 8192
ring_capacity = 10000
hash_chain = true
record_unanswered = "all"
record_auth_challenges = false
pii = "full"
on_failure = "continue"

[cdr.syslog]
enabled = false
target = "tls://collector.example.net:6514"
facility = 16
"#;

    #[test]
    fn test_deploy_config_toml_validates() {
        let config = crate::load_from_str(DEPLOY_CONFIG_TOML).expect("deploy/config/config.toml");
        assert_eq!(config.general.instance_name, "sbc-01");
        super::validate_config(&config).expect("deploy/config/config.toml must validate");
    }

    #[test]
    fn trunk_retry_after_max_secs_bounds() {
        let mut config = crate::SbcConfig::default();
        assert_eq!(config.general.trunk_retry_after_max_secs, 300);
        for ok in [1, 300, 3600] {
            config.general.trunk_retry_after_max_secs = ok;
            assert!(super::validate_config(&config).is_ok(), "{ok}");
        }
        for bad in [0, 3601, u32::MAX] {
            config.general.trunk_retry_after_max_secs = bad;
            assert!(super::validate_config(&config).is_err(), "{bad}");
        }
    }

    #[test]
    fn emergency_numbers_parse_default_and_reject_invalid() {
        let config = crate::load_from_str("[vps]\nenabled = true\n").unwrap();
        assert_eq!(
            config.vps.as_ref().unwrap().emergency_numbers,
            vec!["911", "933", "112"]
        );
        let config = crate::load_from_str(
            "[general]\ntrunk_retry_after_max_secs = 60\n[vps]\nemergency_numbers = [\"911\", \"+999\"]\n",
        )
        .unwrap();
        assert_eq!(config.general.trunk_retry_after_max_secs, 60);
        assert_eq!(
            config.vps.as_ref().unwrap().emergency_numbers,
            vec!["911", "+999"]
        );
        assert!(super::validate_config(&config).is_ok());
        let mut bad = config;
        bad.vps.as_mut().unwrap().emergency_numbers = vec!["9-1-1".to_string()];
        assert!(super::validate_config(&bad).is_err());
        assert!(crate::load_from_str("[general]\ntrunk_retry_after_max_secs = 0\n").is_err());
    }
}

#[cfg(all(test, feature = "cluster"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod cluster_admission_tests {
    use super::*;
    use crate::schema::{
        AdmissionSplit, ClusterAuthConfig, ClusterConfig, SbcClusterConfig, TrunkConfigSchema,
        TrunkGroupConfig, cluster_share,
    };

    /// Valid `[cluster.auth]` table appended to TOML fixtures.
    const AUTH: &str = "[cluster.auth]\nkey_file = \"/etc/sbc/cluster.key\"\nkey_id = 1\n";

    fn divided(n: u32) -> SbcConfig {
        let mut config = SbcConfig::default();
        let mut cluster = ClusterConfig {
            enabled: true,
            ..ClusterConfig::default()
        };
        cluster.admission.split = AdmissionSplit::Divide;
        cluster.admission.expected_nodes = n;
        config.cluster = Some(SbcClusterConfig {
            inner: cluster,
            auth: Some(ClusterAuthConfig {
                key_file: "/etc/sbc/cluster.key".into(),
                key_id: 1,
            }),
        });
        config
    }

    fn rejected(config: &SbcConfig, needle: &str) {
        let msg = validate_config(config).expect_err("rejected").to_string();
        assert!(msg.contains(needle), "'{msg}' should mention '{needle}'");
    }

    #[test]
    fn share_arithmetic() {
        assert_eq!(cluster_share(100, 0), 100);
        assert_eq!(cluster_share(100, 1), 100);
        assert_eq!(cluster_share(100, 3), 33);
        assert_eq!(cluster_share(2, 3), 1);
        assert_eq!(cluster_share(u32::MAX, 64), u32::MAX / 64);
    }

    #[test]
    fn per_node_default_keeps_configured_caps() {
        let config = SbcConfig::default();
        validate_config(&config).unwrap();
        assert_eq!(config.admission_divisor(), 1);
        assert_eq!(config.effective_max_calls(), config.general.max_calls);
        assert_eq!(
            config.effective_max_registrations(),
            config.general.max_registrations
        );
        let mut c = divided(1);
        c.cluster.as_mut().unwrap().admission.split = AdmissionSplit::PerNode;
        validate_config(&c).unwrap();
        assert_eq!(c.admission_divisor(), 1);
    }

    #[test]
    fn divide_splits_caps_but_not_emergency_reserve() {
        let mut config = divided(3);
        config.general.max_calls = 1000;
        config.general.max_registrations = 3000;
        validate_config(&config).unwrap();
        assert_eq!(config.effective_max_calls(), 333);
        assert_eq!(config.effective_max_registrations(), 1000);
        // 47 CFR 9.16: the reserve stays per node, sized from the configured cap.
        assert_eq!(config.general.effective_emergency_reserve_calls(), 100);
    }

    #[test]
    fn divide_rejects_bad_values() {
        rejected(&divided(0), "expected_nodes must be 1-64");
        rejected(&divided(65), "expected_nodes must be 1-64");
        let mut c = divided(3);
        c.general.max_calls = 2;
        rejected(&c, "general.max_calls");
        let mut c = divided(3);
        c.general.max_registrations = 2;
        rejected(&c, "general.max_registrations");
        let mut c = divided(3);
        c.trunk_groups.push(TrunkGroupConfig {
            id: "g".to_string(),
            require_tls: false,
            trust_domain: true,
            name: "g".to_string(),
            strategy: "priority".to_string(),
            trunks: vec![TrunkConfigSchema {
                id: "t1".to_string(),
                host: "sip.example.com".to_string(),
                max_calls: 2,
                ..Default::default()
            }],
            zone: None,
        });
        rejected(&c, "trunk 't1' max_calls");
        let mut c = divided(3);
        c.cluster.as_mut().unwrap().enabled = false;
        rejected(&c, "requires cluster.enabled");
        let mut c = divided(3);
        c.cluster.as_mut().unwrap().admission.split = AdmissionSplit::PerNode;
        rejected(&c, "only used with split");
    }

    #[test]
    fn toml_round_trip() {
        let parsed = crate::load_from_str(&format!(
            "[cluster]\nenabled = true\n[cluster.admission]\nsplit = \"divide\"\nexpected_nodes = 4\n{AUTH}"
        ))
        .unwrap();
        assert_eq!(parsed.admission_divisor(), 4);
        assert_eq!(parsed.effective_max_calls(), 2500);
    }

    #[test]
    fn qa_share_boundaries() {
        // N = 1 identity, exact and uneven division, cap == N gives 1.
        for cap in [0, 1, 7, 1000, u32::MAX] {
            assert_eq!(cluster_share(cap, 1), cap);
        }
        assert_eq!(cluster_share(1000, 4), 250);
        assert_eq!(cluster_share(1001, 4), 250);
        assert_eq!(cluster_share(1003, 4), 250);
        assert_eq!(cluster_share(64, 64), 1);
        assert_eq!(cluster_share(127, 64), 1);
        assert_eq!(cluster_share(128, 64), 2);
        // Floor never exceeds the cluster total.
        for n in 1..=64u32 {
            for cap in [n, n + 1, 2 * n - 1, 999, 50_000] {
                let s = cluster_share(cap, n);
                assert!(s >= 1 && u64::from(s) * u64::from(n) <= u64::from(cap.max(n)));
            }
        }
    }

    #[test]
    fn misspelled_admission_key_rejected() {
        // NIST 800-53 Rev5: CM-6 — NIST-001.
        let err = crate::load_from_str(
            "[cluster]\nenabled = true\n[cluster.admission]\nsplit = \"divide\"\nexpected_node = 3\n",
        );
        assert!(err.is_err());
    }

    #[test]
    fn qa_divide_one_node_is_identity_and_accepted() {
        let config = divided(1);
        validate_config(&config).unwrap();
        assert_eq!(config.admission_divisor(), 1);
        assert_eq!(config.effective_max_calls(), config.general.max_calls);
        assert_eq!(
            config.effective_max_registrations(),
            config.general.max_registrations
        );
    }

    #[test]
    fn qa_divide_cap_equal_to_n_accepted_below_rejected() {
        let mut c = divided(64);
        c.general.max_calls = 64;
        c.general.max_registrations = 64;
        validate_config(&c).unwrap();
        assert_eq!(c.effective_max_calls(), 1);
        assert_eq!(c.effective_max_registrations(), 1);
        c.general.max_calls = 63;
        rejected(&c, "general.max_calls (63)");
        let mut c = divided(4);
        c.general.max_registrations = 3;
        rejected(&c, "general.max_registrations (3)");
    }

    #[test]
    fn qa_divide_trunk_cap_equal_to_n_accepted() {
        let mut c = divided(3);
        c.trunk_groups.push(TrunkGroupConfig {
            id: "g".to_string(),
            require_tls: false,
            trust_domain: true,
            name: "g".to_string(),
            strategy: "priority".to_string(),
            trunks: vec![
                TrunkConfigSchema {
                    id: "ok".to_string(),
                    host: "sip.example.com".to_string(),
                    max_calls: 3,
                    ..Default::default()
                },
                TrunkConfigSchema {
                    id: "small".to_string(),
                    host: "sip2.example.com".to_string(),
                    max_calls: 2,
                    ..Default::default()
                },
            ],
            zone: None,
        });
        rejected(&c, "trunk 'small' max_calls");
        c.trunk_groups[0].trunks.pop();
        validate_config(&c).unwrap();
    }

    #[test]
    fn qa_per_node_caps_below_n_irrelevant() {
        // per_node with expected_nodes = 1 does not apply the cap >= N rule.
        let mut c = divided(1);
        c.cluster.as_mut().unwrap().admission.split = AdmissionSplit::PerNode;
        c.general.max_calls = 1;
        c.general.max_registrations = 1;
        validate_config(&c).unwrap();
        // per_node under a disabled cluster is fine too.
        c.cluster.as_mut().unwrap().enabled = false;
        validate_config(&c).unwrap();
    }

    #[test]
    fn qa_toml_backward_compat_and_rejections() {
        // Existing [cluster] without an admission table: per_node, divisor 1.
        let parsed = crate::load_from_str(&format!("[cluster]\nenabled = true\n{AUTH}")).unwrap();
        let adm = &parsed.cluster.as_ref().unwrap().admission;
        assert_eq!(adm.split, AdmissionSplit::PerNode);
        assert_eq!(adm.expected_nodes, 1);
        assert_eq!(parsed.admission_divisor(), 1);
        assert_eq!(parsed.effective_max_calls(), parsed.general.max_calls);
        // No [cluster] at all.
        let parsed = crate::load_from_str("").unwrap();
        assert_eq!(parsed.admission_divisor(), 1);
        // Explicit per_node.
        let parsed = crate::load_from_str(&format!(
            "[cluster]\nenabled = true\n[cluster.admission]\nsplit = \"per_node\"\n{AUTH}"
        ))
        .unwrap();
        assert_eq!(parsed.admission_divisor(), 1);
        // Rejections through the loader.
        for bad in [
            "[cluster]\nenabled = true\n[cluster.admission]\nsplit = \"bogus\"\n",
            "[cluster]\nenabled = true\n[cluster.admission]\nsplit = \"divide\"\nexpected_nodes = 0\n",
            "[cluster]\nenabled = true\n[cluster.admission]\nsplit = \"divide\"\nexpected_nodes = 65\n",
            "[cluster]\nenabled = true\n[cluster.admission]\nexpected_nodes = 3\n",
            "[cluster]\nenabled = false\n[cluster.admission]\nsplit = \"divide\"\nexpected_nodes = 2\n",
            "[cluster]\nenabled = true\n[cluster.admission]\nsplit = \"divide\"\nexpected_nodes = -1\n",
            "[general]\nmax_registrations = 3\n[cluster]\nenabled = true\n[cluster.admission]\nsplit = \"divide\"\nexpected_nodes = 4\n",
        ] {
            // With a valid [cluster.auth] so the rejection is the admission one.
            let bad = format!("{bad}{AUTH}");
            assert!(crate::load_from_str(&bad).is_err(), "accepted: {bad}");
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::field_reassign_with_default)]
mod transport_dos_limits {
    use super::validate_config;
    use crate::schema::SbcConfig;

    #[test]
    fn defaults_validate() {
        let c = SbcConfig::default();
        assert_eq!(c.rate_limit.ipv6_prefix_len, 64);
        assert_eq!(c.rate_limit.max_blocked_sources, 16_384);
        assert_eq!(c.rate_limit.block_duration_secs, 60);
        assert_eq!(c.transport.max_connections_per_source, 128);
        assert_eq!(c.transport.max_connections_total, 20_000);
        assert_eq!(c.rate_limit.effective_overflow_rps(), 1_000);
        let mut hi = c.rate_limit.clone();
        hi.per_ip_rps = 10_000;
        hi.global_rps = 50_000;
        assert_eq!(hi.effective_overflow_rps(), 10_000);
        assert!(c.transport.ws_require_sip_subprotocol);
        validate_config(&c).unwrap();
    }

    #[test]
    fn old_config_without_new_keys_loads() {
        let c: SbcConfig = toml::from_str(
            "[rate_limit]\nenabled = true\nglobal_rps = 10000\nper_ip_rps = 100\n\
             [transport]\nudp_listen = [\"0.0.0.0:5060\"]\n",
        )
        .unwrap();
        assert_eq!(c.rate_limit.audit_interval_secs, 60);
        assert_eq!(c.transport.first_message_timeout_secs, 30);
    }

    #[test]
    fn serde_round_trip_keeps_new_keys() {
        let mut c = SbcConfig::default();
        c.rate_limit.ipv6_prefix_len = 48;
        c.transport.max_connections_per_source = 7;
        let text = toml::to_string(&c).unwrap();
        let back: SbcConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.rate_limit.ipv6_prefix_len, 48);
        assert_eq!(back.transport.max_connections_per_source, 7);
    }

    #[test]
    fn out_of_range_values_rejected() {
        let cases: Vec<fn(&mut SbcConfig)> = vec![
            |c| c.rate_limit.ipv6_prefix_len = 16,
            |c| c.rate_limit.max_tracked_sources = 10,
            |c| c.rate_limit.max_blocked_sources = 0,
            |c| c.rate_limit.overflow_rps = 1,
            |c| c.rate_limit.overflow_rps = 1_000_000,
            |c| c.rate_limit.block_duration_secs = 0,
            |c| c.rate_limit.sweep_interval_secs = 0,
            |c| c.rate_limit.audit_interval_secs = 0,
            |c| c.rate_limit.audit_max_records_per_interval = 0,
            |c| c.transport.max_connections_per_source = 0,
            |c| c.transport.max_connections_per_source = 20_000,
            |c| c.transport.max_connections_per_listener = 0,
            |c| c.transport.max_connections_total = 0,
            |c| c.transport.handshake_timeout_secs = 0,
            |c| c.transport.handshake_timeout_secs = 61,
            |c| c.transport.first_message_timeout_secs = 0,
            |c| c.transport.first_message_timeout_secs = 301,
            |c| c.transport.tcp_idle_timeout_secs = 5,
        ];
        for (i, mutate) in cases.into_iter().enumerate() {
            let mut c = SbcConfig::default();
            mutate(&mut c);
            assert!(validate_config(&c).is_err(), "case {i} should fail");
        }
    }

    // SR-54: bytes buffered before CRLFCRLF on a stream connection.
    #[test]
    fn max_header_bytes_default_and_range() {
        let c = SbcConfig::default();
        assert_eq!(c.transport.max_header_bytes, 16_384);
        validate_config(&c).unwrap();
        for ok in [1_024, 65_535] {
            let mut c = SbcConfig::default();
            c.transport.max_header_bytes = ok;
            validate_config(&c).unwrap();
        }
        for bad in [0, 1_023, 65_536] {
            let mut c = SbcConfig::default();
            c.transport.max_header_bytes = bad;
            assert!(validate_config(&c).is_err(), "{bad} accepted");
        }
        let old: SbcConfig =
            toml::from_str("[transport]\nudp_listen = [\"0.0.0.0:5060\"]\n").unwrap();
        assert_eq!(old.transport.max_header_bytes, 16_384);
        let mut c = SbcConfig::default();
        c.transport.max_header_bytes = 32_768;
        let back: SbcConfig = toml::from_str(&toml::to_string(&c).unwrap()).unwrap();
        assert_eq!(back.transport.max_header_bytes, 32_768);
    }
}

/// SR-56 accept-admission keys (`accept_rate_per_source`,
/// `accept_burst_per_source`, `max_handshakes_in_flight`,
/// `max_handshakes_per_source`).
///
/// ## NIST 800-53 Rev5: SC-5, CM-6
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::field_reassign_with_default)]
mod sr56_accept_admission_keys {
    use super::validate_config;
    use crate::schema::SbcConfig;

    #[test]
    fn accept_and_handshake_defaults() {
        let c = SbcConfig::default();
        assert_eq!(c.transport.accept_rate_per_source, 20);
        assert_eq!(c.transport.accept_burst_per_source, 50);
        assert_eq!(c.transport.max_handshakes_in_flight, 0, "0 = auto-size");
        assert_eq!(c.transport.max_handshakes_per_source, 16);
        validate_config(&c).unwrap();
        // Old files without the keys get the defaults (#[serde(default)]).
        let old: SbcConfig = toml::from_str("[transport]\nudp_listen = [\"[::]:5060\"]\n").unwrap();
        assert_eq!(old.transport, c.transport);
    }

    #[test]
    fn accept_and_handshake_boundaries_accepted() {
        let cases: Vec<fn(&mut SbcConfig)> = vec![
            // 0 turns the accept bucket off.
            |c| c.transport.accept_rate_per_source = 0,
            |c| {
                c.transport.accept_rate_per_source = 100_000;
                c.transport.accept_burst_per_source = 100_000;
            },
            |c| c.transport.accept_burst_per_source = 1_000_000,
            // burst == rate is allowed.
            |c| {
                c.transport.accept_rate_per_source = 50;
                c.transport.accept_burst_per_source = 50;
            },
            |c| c.transport.max_handshakes_per_source = 1,
            |c| c.transport.max_handshakes_per_source = c.transport.max_connections_per_source,
            // Above the per-source connection cap: clamped at startup.
            |c| c.transport.max_handshakes_per_source = c.transport.max_connections_per_source + 1,
            |c| c.transport.max_connections_per_source = 8,
            |c| c.transport.max_handshakes_in_flight = c.transport.max_connections_total,
            |c| c.transport.max_handshakes_in_flight = 1,
        ];
        for (i, mutate) in cases.into_iter().enumerate() {
            let mut c = SbcConfig::default();
            mutate(&mut c);
            assert!(validate_config(&c).is_ok(), "case {i} should pass");
        }
    }

    #[test]
    fn accept_and_handshake_ranges_rejected() {
        let cases: Vec<fn(&mut SbcConfig)> = vec![
            |c| c.transport.accept_burst_per_source = 0,
            |c| c.transport.accept_burst_per_source = 1_000_001,
            |c| c.transport.accept_rate_per_source = 100_001,
            // burst below rate.
            |c| {
                c.transport.accept_rate_per_source = 60;
                c.transport.accept_burst_per_source = 50;
            },
            |c| c.transport.max_handshakes_per_source = 0,
            |c| c.transport.max_handshakes_in_flight = c.transport.max_connections_total + 1,
        ];
        for (i, mutate) in cases.into_iter().enumerate() {
            let mut c = SbcConfig::default();
            mutate(&mut c);
            assert!(validate_config(&c).is_err(), "case {i} should fail");
        }
    }

    #[test]
    fn accept_and_handshake_keys_round_trip() {
        let mut c = SbcConfig::default();
        c.transport.accept_rate_per_source = 7;
        c.transport.accept_burst_per_source = 9;
        c.transport.max_handshakes_in_flight = 100;
        c.transport.max_handshakes_per_source = 3;
        let back: SbcConfig = toml::from_str(&toml::to_string(&c).unwrap()).unwrap();
        assert_eq!(back.transport, c.transport);
    }
}

/// SR-58: `[transport]` aggregate connection-cap keys, driven through the
/// TOML loader. Only an explicitly invalid prefix (outside 32..=64) is
/// rejected. A prefix longer than the per-source prefix and a cap above
/// the listener pool are clamped; a cap below the per-source cap is kept.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod sr58_aggregate_keys_toml {
    use crate::load_from_str;

    fn load(rate_limit: &str, transport: &str) -> crate::error::ConfigResult<crate::SbcConfig> {
        load_from_str(&format!(
            "[rate_limit]\n{rate_limit}\n[transport]\nudp_listen = [\"0.0.0.0:5060\"]\n{transport}\n"
        ))
    }

    #[test]
    fn v6_aggregate_prefix_out_of_range_rejected() {
        // Below 32.
        assert!(load("", "v6_aggregate_prefix_len = 30").is_err());
        // Above 64: an aggregate narrower than a /64 is explicitly invalid.
        assert!(load("", "v6_aggregate_prefix_len = 72").is_err());
    }

    #[test]
    fn v6_aggregate_prefix_longer_than_per_source_clamped() {
        // Cross-section: a /56 aggregate under a /48 per-source key loads,
        // and the aggregate in effect is the /48 (it must contain its
        // sources).
        let c = load("ipv6_prefix_len = 48", "v6_aggregate_prefix_len = 56").unwrap();
        assert_eq!(c.transport.v6_aggregate_prefix_len, 56);
        assert_eq!(
            c.transport
                .effective_v6_aggregate_prefix_len(c.rate_limit.ipv6_prefix_len),
            48
        );
        // Not clamped when it fits.
        let c = load("", "v6_aggregate_prefix_len = 56").unwrap();
        assert_eq!(
            c.transport
                .effective_v6_aggregate_prefix_len(c.rate_limit.ipv6_prefix_len),
            56
        );
    }

    #[test]
    fn aggregate_caps_below_per_source_honoured() {
        // Default per-source 128: a stricter aggregate cap is applied as
        // configured (SEC-003), never raised.
        let c = load("", "max_connections_per_v6_aggregate = 64").unwrap();
        assert_eq!(c.transport.effective_max_connections_per_v6_aggregate(), 64);
        let c = load("", "max_connections_per_v4_24 = 1").unwrap();
        assert_eq!(c.transport.effective_max_connections_per_v4_24(), 1);
    }

    #[test]
    fn aggregate_caps_above_listener_pool_clamped() {
        // Default listener pool 10,000.
        let c = load("", "max_connections_per_v6_aggregate = 10001").unwrap();
        assert_eq!(
            c.transport.effective_max_connections_per_v6_aggregate(),
            10_000
        );
        let c = load("", "max_connections_per_v4_24 = 10001").unwrap();
        assert_eq!(c.transport.effective_max_connections_per_v4_24(), 10_000);
    }

    #[test]
    fn aggregate_caps_zero_and_in_range_not_clamped() {
        let c = load(
            "",
            "max_connections_per_v6_aggregate = 0\nmax_connections_per_v4_24 = 2048",
        )
        .unwrap();
        assert_eq!(c.transport.effective_max_connections_per_v6_aggregate(), 0);
        assert_eq!(c.transport.effective_max_connections_per_v4_24(), 2048);
    }

    /// Guards (pass before and after): valid values still load.
    #[test]
    fn aggregate_keys_valid_values_load() {
        load("", "v6_aggregate_prefix_len = 56").unwrap();
        load("", "v6_aggregate_prefix_len = 32").unwrap();
        load("", "v6_aggregate_prefix_len = 64").unwrap();
        load("ipv6_prefix_len = 56", "v6_aggregate_prefix_len = 56").unwrap();
        load("", "max_connections_per_v6_aggregate = 0").unwrap();
        load("", "max_connections_per_v4_24 = 0").unwrap();
        load("", "max_connections_per_v6_aggregate = 128").unwrap();
        load("", "max_connections_per_v4_24 = 10000").unwrap();
    }
}

/// SR-58: the aggregate keys on `TransportConfig`. Compile-red until the
/// fields `v6_aggregate_prefix_len: u8`, `max_connections_per_v6_aggregate:
/// u32` and `max_connections_per_v4_24: u32` exist.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::field_reassign_with_default)]
mod sr58_aggregate_keys_api {
    use super::validate_config;
    use crate::schema::SbcConfig;

    /// (mutate, effective prefix, effective v6 cap, effective v4 cap).
    type ClampCase = (fn(&mut SbcConfig), u8, u32, u32);

    #[test]
    fn aggregate_keys_defaults_and_ranges() {
        let c = SbcConfig::default();
        assert_eq!(c.transport.v6_aggregate_prefix_len, 48);
        assert_eq!(c.transport.max_connections_per_v6_aggregate, 1024);
        assert_eq!(c.transport.max_connections_per_v4_24, 1024);
        validate_config(&c).unwrap();

        for bad in [30u8, 72] {
            let mut c = SbcConfig::default();
            c.transport.v6_aggregate_prefix_len = bad;
            assert!(validate_config(&c).is_err(), "prefix {bad} should fail");
        }

        // Valid; clamped only where wider than the per-source prefix or the
        // listener pool (a stricter cap is kept): (mutate, effective
        // prefix, effective v6 cap, effective v4 cap).
        let clamped: Vec<ClampCase> = vec![
            (
                |c| {
                    c.rate_limit.ipv6_prefix_len = 48;
                    c.transport.v6_aggregate_prefix_len = 56;
                },
                48,
                1024,
                1024,
            ),
            (
                |c| c.transport.max_connections_per_v6_aggregate = 127,
                48,
                127,
                1024,
            ),
            (|c| c.transport.max_connections_per_v4_24 = 1, 48, 1024, 1),
            (
                |c| c.transport.max_connections_per_v6_aggregate = 10_001,
                48,
                10_000,
                1024,
            ),
            (
                |c| c.transport.max_connections_per_v4_24 = 10_001,
                48,
                1024,
                10_000,
            ),
        ];
        for (i, (mutate, prefix, v6, v4)) in clamped.into_iter().enumerate() {
            let mut c = SbcConfig::default();
            mutate(&mut c);
            assert!(validate_config(&c).is_ok(), "clamped case {i} should load");
            let t = &c.transport;
            assert_eq!(
                (
                    t.effective_v6_aggregate_prefix_len(c.rate_limit.ipv6_prefix_len),
                    t.effective_max_connections_per_v6_aggregate(),
                    t.effective_max_connections_per_v4_24(),
                ),
                (prefix, v6, v4),
                "clamped case {i}"
            );
        }

        let ok: Vec<fn(&mut SbcConfig)> = vec![
            |c| c.transport.v6_aggregate_prefix_len = 32,
            |c| c.transport.v6_aggregate_prefix_len = 64,
            |c| c.transport.max_connections_per_v6_aggregate = 0,
            |c| c.transport.max_connections_per_v4_24 = 0,
            |c| c.transport.max_connections_per_v6_aggregate = 128,
            |c| c.transport.max_connections_per_v4_24 = 10_000,
        ];
        for (i, mutate) in ok.into_iter().enumerate() {
            let mut c = SbcConfig::default();
            mutate(&mut c);
            assert!(validate_config(&c).is_ok(), "ok case {i} should pass");
        }
    }

    #[test]
    fn aggregate_keys_round_trip_and_old_config_defaults() {
        let mut c = SbcConfig::default();
        c.transport.v6_aggregate_prefix_len = 56;
        c.transport.max_connections_per_v6_aggregate = 2048;
        c.transport.max_connections_per_v4_24 = 512;
        let back: SbcConfig = toml::from_str(&toml::to_string(&c).unwrap()).unwrap();
        assert_eq!(back.transport.v6_aggregate_prefix_len, 56);
        assert_eq!(back.transport.max_connections_per_v6_aggregate, 2048);
        assert_eq!(back.transport.max_connections_per_v4_24, 512);

        let old: SbcConfig =
            toml::from_str("[transport]\nudp_listen = [\"0.0.0.0:5060\"]\n").unwrap();
        assert_eq!(old.transport.v6_aggregate_prefix_len, 48);
        assert_eq!(old.transport.max_connections_per_v6_aggregate, 1024);
        assert_eq!(old.transport.max_connections_per_v4_24, 1024);
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod topology_mode {
    use super::validate_config;
    use crate::schema::{SbcConfig, TopologyHidingConfig};

    fn with_mode(enabled: bool, mode: &str) -> SbcConfig {
        SbcConfig {
            topology_hiding: Some(TopologyHidingConfig {
                enabled,
                mode: mode.to_string(),
                external_host: "sbc.example.com".to_string(),
                ..TopologyHidingConfig::default()
            }),
            ..SbcConfig::default()
        }
    }

    #[test]
    fn topology_mode_basic_rejected() {
        let err = validate_config(&with_mode(true, "basic"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("basic"), "{err}");
        assert!(
            err.contains("signaling_only") && err.contains("full"),
            "{err}"
        );
    }

    #[test]
    fn topology_enabled_mode_none_rejected() {
        let err = validate_config(&with_mode(true, "none"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("enabled = false"), "{err}");
    }

    #[test]
    fn topology_disabled_any_mode_accepted() {
        for mode in ["basic", "none", "Full", ""] {
            validate_config(&with_mode(false, mode)).unwrap();
        }
    }

    #[test]
    fn topology_mode_case_sensitive() {
        assert!(validate_config(&with_mode(true, "Full")).is_err());
        assert!(validate_config(&with_mode(true, "SIGNALING_ONLY")).is_err());
    }

    #[test]
    fn topology_supported_modes_accepted() {
        validate_config(&with_mode(true, "signaling_only")).unwrap();
        validate_config(&with_mode(true, "full")).unwrap();
    }

    #[test]
    fn topology_mode_error_escapes_control_chars() {
        let err = validate_config(&with_mode(true, "full\r\nX: y"))
            .unwrap_err()
            .to_string();
        assert!(!err.contains('\r') && !err.contains('\n'), "{err}");
    }
}

#[cfg(all(test, feature = "cluster"))]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod cluster_auth_storage_tests {
    use super::*;
    use crate::load_from_str;
    use crate::schema::{ClusterAuthConfig, PostgresConfig, RedisConfig, StorageConfig};

    fn err_containing(toml: &str, needle: &str) {
        let msg = load_from_str(toml).expect_err("rejected").to_string();
        assert!(msg.contains(needle), "'{msg}' should mention '{needle}'");
    }

    #[test]
    fn enabled_cluster_without_auth_rejected() {
        err_containing("[cluster]\nenabled = true\n", "cluster.auth");
    }

    #[test]
    fn enabled_cluster_with_auth_accepted() {
        let config = load_from_str(
            "[cluster]\nenabled = true\n[cluster.auth]\nkey_file = \"/etc/sbc/cluster.key\"\nkey_id = 7\n",
        )
        .expect("valid");
        let cluster = config.cluster.expect("cluster");
        assert!(cluster.enabled);
        assert_eq!(
            cluster.auth,
            Some(ClusterAuthConfig {
                key_file: "/etc/sbc/cluster.key".into(),
                key_id: 7,
            })
        );
    }

    #[test]
    fn disabled_cluster_without_auth_accepted() {
        load_from_str("[cluster]\nenabled = false\n").expect("valid");
    }

    #[test]
    fn empty_key_file_rejected() {
        err_containing(
            "[cluster]\nenabled = true\n[cluster.auth]\nkey_file = \"\"\nkey_id = 1\n",
            "cluster.auth.key_file",
        );
    }

    #[test]
    fn unknown_key_under_cluster_auth_rejected() {
        err_containing(
            "[cluster]\nenabled = true\n[cluster.auth]\nkey_file = \"/k\"\nkey_id = 1\nkey = \"x\"\n",
            "cluster.auth",
        );
    }

    #[test]
    fn missing_key_id_rejected() {
        err_containing(
            "[cluster]\nenabled = true\n[cluster.auth]\nkey_file = \"/k\"\n",
            "key_id",
        );
    }

    /// Guards the hand-written Deserialize: nested `deny_unknown_fields`
    /// tables inside `[cluster]` must still reject typos.
    #[test]
    fn unknown_key_under_cluster_admission_still_rejected() {
        err_containing(
            "[cluster]\nenabled = false\n[cluster.admission]\nexpected_node = 2\n",
            "expected_node",
        );
    }

    #[test]
    fn cluster_round_trips() {
        let config = load_from_str(
            "[cluster]\nenabled = true\nnode_id = \"n1\"\n[cluster.auth]\nkey_file = \"/k\"\nkey_id = 3\n",
        )
        .expect("valid");
        let text = toml::to_string(&config).expect("serialize");
        let back = load_from_str(&text).expect("reparse");
        assert_eq!(config.cluster, back.cluster);
    }

    fn with_storage(storage: StorageConfig) -> SbcConfig {
        SbcConfig {
            storage: Some(storage),
            ..SbcConfig::default()
        }
    }

    #[test]
    fn plaintext_redis_rejected() {
        let c = with_storage(StorageConfig::redis("redis://cache.example.invalid:6379"));
        let msg = validate_config(&c).expect_err("rejected").to_string();
        assert!(msg.contains("storage.redis"), "{msg}");
        assert!(msg.contains("allow_insecure_transport"), "{msg}");
    }

    #[test]
    fn tls_redis_accepted() {
        let c = with_storage(StorageConfig::redis("rediss://cache.example.invalid:6379"));
        validate_config(&c).expect("valid");
        assert_eq!(storage_insecure_transport(&c).expect("ok"), None);
    }

    #[test]
    fn plaintext_redis_with_opt_in_accepted_and_reported() {
        let mut redis = RedisConfig::new("redis://cache.example.invalid:6379");
        redis.allow_insecure_transport = true;
        let c = with_storage(StorageConfig {
            backend: crate::schema::StorageBackendType::Redis,
            redis: Some(redis),
            ..StorageConfig::default()
        });
        validate_config(&c).expect("valid");
        assert_eq!(storage_insecure_transport(&c).expect("ok"), Some("redis"));
    }

    #[test]
    fn plaintext_redis_rejected_from_toml() {
        err_containing(
            "[storage]\nbackend = \"redis\"\n[storage.redis]\nurl = \"redis://cache.example.invalid\"\n",
            "storage.redis",
        );
    }

    #[test]
    fn postgres_without_server_auth_rejected() {
        let mut pg = PostgresConfig::new("postgres://db.example.invalid/sbc");
        pg.ssl_mode = crate::schema::PostgresSslMode::Require;
        let c = with_storage(StorageConfig {
            backend: crate::schema::StorageBackendType::Postgres,
            postgres: Some(pg.clone()),
            ..StorageConfig::default()
        });
        let msg = validate_config(&c).expect_err("rejected").to_string();
        assert!(msg.contains("storage.postgres"), "{msg}");

        pg.allow_insecure_transport = true;
        let c = with_storage(StorageConfig {
            backend: crate::schema::StorageBackendType::Postgres,
            postgres: Some(pg),
            ..StorageConfig::default()
        });
        assert_eq!(
            storage_insecure_transport(&c).expect("ok"),
            Some("postgres")
        );
    }

    #[test]
    fn postgres_verify_full_accepted() {
        let mut pg = PostgresConfig::new("postgres://db.example.invalid/sbc");
        pg.ssl_mode = crate::schema::PostgresSslMode::VerifyFull;
        let c = with_storage(StorageConfig {
            backend: crate::schema::StorageBackendType::Postgres,
            postgres: Some(pg),
            ..StorageConfig::default()
        });
        validate_config(&c).expect("valid");
    }

    #[test]
    fn missing_backend_table_rejected() {
        let c = with_storage(StorageConfig {
            backend: crate::schema::StorageBackendType::Redis,
            ..StorageConfig::default()
        });
        let msg = validate_config(&c).expect_err("rejected").to_string();
        assert!(msg.contains("[storage.redis]"), "{msg}");
    }

    #[test]
    fn memory_backend_accepted() {
        validate_config(&with_storage(StorageConfig::in_memory())).expect("valid");
    }
}

// SR-55: `[rate_limit] udp_auto_block` / `trunk_rps` and
// `effective_trunk_rps()`.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::field_reassign_with_default)]
mod sr55_rate_limit_keys {
    use super::validate_config;
    use crate::schema::SbcConfig;

    #[test]
    fn udp_auto_block_defaults_false() {
        let c = SbcConfig::default();
        assert!(!c.rate_limit.udp_auto_block);
        assert_eq!(c.rate_limit.trunk_rps, 0);
        let old: SbcConfig =
            toml::from_str("[rate_limit]\nenabled = true\nper_ip_rps = 100\n").unwrap();
        assert!(!old.rate_limit.udp_auto_block);
        let on: SbcConfig = toml::from_str("[rate_limit]\nudp_auto_block = true\n").unwrap();
        assert!(on.rate_limit.udp_auto_block);
    }

    #[test]
    fn trunk_rps_auto_and_range() {
        let c = SbcConfig::default();
        // Auto: max(per_ip_rps * 10, 1000) clamped to global_rps.
        assert_eq!(c.rate_limit.effective_trunk_rps(), 1_000);
        let mut r = c.rate_limit;
        r.per_ip_rps = 500;
        assert_eq!(r.effective_trunk_rps(), 5_000);
        r.per_ip_rps = 100;
        r.global_rps = 600;
        assert_eq!(r.effective_trunk_rps(), 600);
        r.trunk_rps = 300;
        assert_eq!(r.effective_trunk_rps(), 300);

        let mut ok = SbcConfig::default();
        ok.rate_limit.trunk_rps = 2_000;
        validate_config(&ok).unwrap();
        ok.rate_limit.trunk_rps = 0;
        validate_config(&ok).unwrap();
        let mut low = SbcConfig::default();
        low.rate_limit.trunk_rps = 5;
        assert!(validate_config(&low).is_err(), "below per_ip_rps accepted");
        let mut high = SbcConfig::default();
        high.rate_limit.trunk_rps = 1_000_000;
        assert!(validate_config(&high).is_err(), "above global_rps accepted");
    }
}

// SR-55: the same keys through the TOML loader.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod sr55_rate_limit_keys_loader {
    use crate::schema::SbcConfig;

    #[test]
    fn sr55_keys_survive_round_trip() {
        let c: SbcConfig =
            toml::from_str("[rate_limit]\nudp_auto_block = true\ntrunk_rps = 2000\n").unwrap();
        let text = toml::to_string(&c).unwrap();
        assert!(text.contains("udp_auto_block = true"), "{text}");
        assert!(text.contains("trunk_rps = 2000"), "{text}");
    }

    #[test]
    fn trunk_rps_out_of_range_rejected_by_loader() {
        assert!(crate::load_from_str("[rate_limit]\ntrunk_rps = 5\n").is_err());
        assert!(crate::load_from_str("[rate_limit]\ntrunk_rps = 1000000\n").is_err());
        crate::load_from_str("[rate_limit]\ntrunk_rps = 2000\n").unwrap();
    }
}

/// SR-59 (D3): `transport.ws_trusted_proxies` / `transport.ws_client_address`
/// validation, driven through TOML so it runs against today's schema
/// (unknown `[transport]` keys load and are ignored on main, so these fail
/// on assertion, not compilation).
///
/// ## NIST 800-53 Rev5: CM-6, SC-7
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod sr59_ws_proxy_keys_toml {
    use super::validate_config;
    use crate::schema::SbcConfig;

    /// Loads `[transport]` extras on top of one WS listener and validates.
    fn check(extra: &str) -> Result<(), String> {
        let text = format!("[transport]\nws_listen = [\"127.0.0.1:7080\"]\n{extra}\n");
        let c: SbcConfig = toml::from_str(&text).map_err(|e| e.to_string())?;
        validate_config(&c).map_err(|e| e.to_string())
    }

    #[test]
    fn ws_proxy_keys_validated_bad_cidr() {
        for bad in [
            "10.0.0.0/33",
            "2001:db8::/129",
            "not-an-ip",
            "10.0.0.0/",
            "",
            "10.0.0.0/8 ",
            "10.0.0.0/-1",
            "proxy.example.mil",
        ] {
            let r = check(&format!(
                "ws_trusted_proxies = [\"10.0.0.1\", \"{bad}\"]\n\
                 ws_client_address = \"x_forwarded_for\""
            ));
            assert!(r.is_err(), "CIDR {bad:?} accepted");
            let err = r.unwrap_err();
            assert!(err.contains("ws_trusted_proxies"), "{bad}: {err}");
        }
    }

    #[test]
    fn ws_proxy_keys_validated_mode_requires_list() {
        for mode in ["proxy_v2", "x_forwarded_for", "forwarded"] {
            for list in ["", "ws_trusted_proxies = []"] {
                let r = check(&format!("{list}\nws_client_address = \"{mode}\""));
                assert!(r.is_err(), "mode {mode} without a list accepted ({list:?})");
                let err = r.unwrap_err();
                assert!(
                    err.contains("ws_trusted_proxies") && err.contains("ws_client_address"),
                    "{mode}: {err}"
                );
            }
        }
    }

    #[test]
    fn ws_proxy_keys_validated_unknown_mode() {
        for mode in ["x-real-ip", "X_FORWARDED_FOR", "proxy_v1", ""] {
            let r = check(&format!(
                "ws_trusted_proxies = [\"10.0.0.0/8\"]\nws_client_address = \"{mode}\""
            ));
            assert!(r.is_err(), "mode {mode:?} must be refused");
        }
    }

    #[test]
    fn ws_proxy_keys_validated_type_errors() {
        // A bare string instead of a list must fail the load (CM-6).
        assert!(
            check("ws_trusted_proxies = \"10.0.0.0/8\"\nws_client_address = \"proxy_v2\"").is_err()
        );
        assert!(check("ws_trusted_proxies = [\"10.0.0.0/8\"]\nws_client_address = 1").is_err());
    }

    // Guards (green on main and after): the default and valid configs load.
    #[test]
    fn ws_proxy_keys_valid_configs_accepted() {
        check("").unwrap();
        for mode in ["proxy_v2", "x_forwarded_for", "forwarded"] {
            check(&format!(
                "ws_trusted_proxies = [\"10.0.0.0/8\", \"2001:db8::/32\", \"192.0.2.7\", \"::1\"]\n\
                 ws_client_address = \"{mode}\""
            ))
            .unwrap();
        }
        // A list with the default mode is accepted (startup warning only).
        check("ws_trusted_proxies = [\"10.0.0.0/8\"]\nws_client_address = \"peer\"").unwrap();
        check("ws_trusted_proxies = [\"10.0.0.0/8\"]").unwrap();
    }

    #[test]
    fn wss_listen_message_points_to_trusted_proxies() {
        let mut config = SbcConfig::default();
        config.transport.wss_listen = vec!["0.0.0.0:7443".parse().unwrap()];
        let err = validate_config(&config).unwrap_err().to_string();
        assert!(err.contains("wss_listen"), "{err}");
        assert!(err.contains("ws_trusted_proxies"), "{err}");
        assert!(err.contains("ws_client_address"), "{err}");
    }
}

/// SR-59 (D3): the new `TransportConfig` fields (compile-red until they
/// exist).
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod sr59_ws_proxy_keys_api {
    use super::validate_config;
    use crate::schema::{SbcConfig, WsClientAddress};

    #[test]
    fn ws_proxy_key_defaults() {
        let c = SbcConfig::default();
        assert_eq!(c.transport.ws_trusted_proxies, Vec::<String>::new());
        assert_eq!(c.transport.ws_client_address, WsClientAddress::Peer);
        assert_eq!(WsClientAddress::default(), WsClientAddress::Peer);
        validate_config(&c).unwrap();
    }

    #[test]
    fn ws_proxy_keys_load_and_round_trip() {
        for (text, want) in [
            ("peer", WsClientAddress::Peer),
            ("proxy_v2", WsClientAddress::ProxyV2),
            ("x_forwarded_for", WsClientAddress::XForwardedFor),
            ("forwarded", WsClientAddress::Forwarded),
        ] {
            let c: SbcConfig = toml::from_str(&format!(
                "[transport]\nws_listen = [\"127.0.0.1:7080\"]\n\
                 ws_trusted_proxies = [\"10.0.0.0/8\", \"2001:db8::/32\"]\n\
                 ws_client_address = \"{text}\"\n"
            ))
            .unwrap();
            assert_eq!(c.transport.ws_client_address, want);
            assert_eq!(
                c.transport.ws_trusted_proxies,
                vec!["10.0.0.0/8".to_string(), "2001:db8::/32".to_string()]
            );
            let back: SbcConfig = toml::from_str(&toml::to_string(&c).unwrap()).unwrap();
            assert_eq!(back.transport.ws_client_address, want);
            assert_eq!(
                back.transport.ws_trusted_proxies,
                c.transport.ws_trusted_proxies
            );
        }
    }

    #[test]
    fn ws_proxy_keys_struct_validation() {
        let mut c = SbcConfig::default();
        c.transport.ws_client_address = WsClientAddress::Forwarded;
        assert!(validate_config(&c).is_err(), "mode without a list");
        c.transport.ws_trusted_proxies = vec!["192.0.2.0/24".into()];
        validate_config(&c).unwrap();
        c.transport.ws_trusted_proxies.push("192.0.2.0/40".into());
        assert!(validate_config(&c).is_err(), "bad CIDR");
    }
}

/// SR-59 fix round: trusted-proxy prefix rules and the per-proxy
/// pre-handshake cap.
///
/// ## NIST 800-53 Rev5: CM-6, SC-5, SC-7
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::field_reassign_with_default)]
mod sr59_ws_proxy_fix_round {
    use super::{parse_trusted_proxy, validate_config};
    use crate::schema::{SbcConfig, WsClientAddress};
    use std::net::IpAddr;

    fn with_proxies(list: &[&str]) -> SbcConfig {
        let mut c = SbcConfig::default();
        c.transport.ws_listen = vec!["127.0.0.1:7080".parse().unwrap()];
        c.transport.ws_client_address = WsClientAddress::XForwardedFor;
        c.transport.ws_trusted_proxies = list.iter().map(|s| (*s).to_string()).collect();
        c
    }

    #[test]
    fn ws_trusted_proxies_prefix_zero_refused() {
        for bad in [
            "0.0.0.0/0",
            "10.0.0.0/0",
            "::/0",
            "2001:db8::/0",
            "::ffff:0.0.0.0/96",
        ] {
            let err = validate_config(&with_proxies(&["192.0.2.7", bad]))
                .unwrap_err()
                .to_string();
            assert!(err.contains("ws_trusted_proxies"), "{bad}: {err}");
            assert!(err.contains(bad), "{bad}: {err}");
        }
        // Broad but non-zero prefixes load (the daemon warns at startup).
        validate_config(&with_proxies(&["10.0.0.0/8", "2001:db8::/32", "1.0.0.0/1"])).unwrap();
    }

    #[test]
    fn ws_trusted_proxies_v4_mapped_canonicalised() {
        let v4 = |s: &str| s.parse::<IpAddr>().unwrap();
        assert_eq!(
            parse_trusted_proxy("::ffff:10.0.0.0/104"),
            Ok((v4("10.0.0.0"), 8))
        );
        assert_eq!(
            parse_trusted_proxy("::ffff:192.0.2.7"),
            Ok((v4("192.0.2.7"), 32))
        );
        assert_eq!(parse_trusted_proxy("192.0.2.7"), Ok((v4("192.0.2.7"), 32)));
        assert_eq!(
            parse_trusted_proxy("2001:db8::/32"),
            Ok((v4("2001:db8::"), 32))
        );
        assert!(parse_trusted_proxy("::ffff:0.0.0.0/80").is_err());
        assert!(validate_config(&with_proxies(&["::ffff:10.0.0.0/88"])).is_err());
        validate_config(&with_proxies(&["::ffff:10.0.0.0/104"])).unwrap();
    }

    #[test]
    fn ws_max_handshakes_per_proxy_default_and_range() {
        let c = SbcConfig::default();
        assert_eq!(c.transport.ws_max_handshakes_per_proxy, 1024);
        validate_config(&c).unwrap();
        let mut c = with_proxies(&["10.0.0.0/8"]);
        c.transport.ws_max_handshakes_per_proxy = 0;
        let err = validate_config(&c).unwrap_err().to_string();
        assert!(err.contains("ws_max_handshakes_per_proxy"), "{err}");
        c.transport.ws_max_handshakes_per_proxy = c.transport.max_connections_per_listener + 1;
        assert!(validate_config(&c).is_err());
        c.transport.ws_max_handshakes_per_proxy = c.transport.max_connections_per_listener;
        validate_config(&c).unwrap();
        let loaded = crate::load_from_str(
            "[transport]\nws_listen = [\"127.0.0.1:7080\"]\n\
             ws_trusted_proxies = [\"10.0.0.0/8\"]\nws_client_address = \"proxy_v2\"\n\
             ws_max_handshakes_per_proxy = 64\n",
        )
        .unwrap();
        assert_eq!(loaded.transport.ws_max_handshakes_per_proxy, 64);
        assert!(crate::load_from_str("[transport]\nws_max_handshakes_per_proxy = 0\n").is_err());
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::field_reassign_with_default
)]
mod revocation_tests {
    //! `validate_revocation` and the `[security.revocation]` schema
    //! (SR-29, POA&M-401 phase (a)).
    use super::*;
    use crate::schema::{ExpiredCrlPolicy, RevocationCheckDepth, RevocationUnknown};
    use std::path::PathBuf;

    fn mtls() -> SbcConfig {
        let mut c = SbcConfig::default();
        c.security.tls_cert_path = Some(PathBuf::from("/etc/sbc/tls.crt"));
        c.security.tls_key_path = Some(PathBuf::from("/etc/sbc/tls.key"));
        c.security.require_mtls = true;
        c.security.tls_ca_path = Some(PathBuf::from("/etc/sbc/client-ca.pem"));
        c
    }

    fn rev_err(c: &SbcConfig) -> String {
        match validate_revocation(c) {
            Err(ConfigError::Validation { message }) => message,
            other => panic!("expected a validation error, got {other:?}"),
        }
    }

    #[test]
    fn default_config_has_no_revocation_and_validates() {
        let c = SbcConfig::default();
        assert!(c.security.revocation.is_default());
        validate_revocation(&c).unwrap();
        // Defaults per D1-D4: chain, deny, deny, reject, not required.
        let r = c.security.revocation;
        assert_eq!(r.check_depth, RevocationCheckDepth::Chain);
        assert_eq!(r.client_unknown, RevocationUnknown::Deny);
        assert_eq!(r.server_unknown, RevocationUnknown::Deny);
        assert_eq!(r.expired_crl, ExpiredCrlPolicy::Reject);
        assert!(!r.require);
    }

    #[test]
    fn client_crl_needs_mtls_and_ca() {
        let mut c = mtls();
        c.security.tls_crl_path = Some(PathBuf::from("/etc/sbc/client-crl"));
        validate_revocation(&c).unwrap();
        validate_security(&c.security).unwrap();
        c.security.require_mtls = false;
        assert!(rev_err(&c).contains("require_mtls"));
        let mut c = mtls();
        c.security.tls_crl_path = Some(PathBuf::from("/etc/sbc/client-crl"));
        c.security.tls_ca_path = None;
        assert!(rev_err(&c).contains("tls_ca_path"));
    }

    #[test]
    fn trunk_crl_needs_trunk_ca() {
        let mut c = SbcConfig::default();
        c.security.trunk_tls_crl_path = Some(PathBuf::from("/etc/sbc/trunk-crl"));
        assert!(rev_err(&c).contains("trunk_tls_ca_path"));
        c.security.trunk_tls_ca_path = Some(PathBuf::from("/etc/sbc/trunk-ca.pem"));
        validate_revocation(&c).unwrap();
    }

    #[test]
    fn srs_crl_needs_recording() {
        let mut c = SbcConfig::default();
        c.recording.srs_tls_crl_file = Some("/etc/sbc/srs-crl.pem".to_string());
        assert!(rev_err(&c).contains("recording.enabled"));
        c.recording.enabled = true;
        validate_revocation(&c).unwrap();
    }

    #[test]
    fn syslog_crl_needs_syslog() {
        let mut c = SbcConfig::default();
        c.cdr.syslog.crl_path = Some(PathBuf::from("/etc/sbc/syslog-crl"));
        c.cdr.enabled = true;
        assert!(rev_err(&c).contains("cdr.syslog.enabled"));
        c.cdr.syslog.enabled = true;
        validate_revocation(&c).unwrap();
        c.cdr.enabled = false;
        assert!(rev_err(&c).contains("cdr.enabled"));
    }

    #[test]
    fn crl_paths_must_be_absolute() {
        let mut c = mtls();
        c.security.tls_crl_path = Some(PathBuf::from("client-crl"));
        assert!(rev_err(&c).contains("security.tls_crl_path must be an absolute path"));
        let mut c = SbcConfig::default();
        c.security.trunk_tls_ca_path = Some(PathBuf::from("/ca.pem"));
        c.security.trunk_tls_crl_path = Some(PathBuf::from("crl"));
        assert!(rev_err(&c).contains("trunk_tls_crl_path must be an absolute"));
        let mut c = SbcConfig::default();
        c.recording.enabled = true;
        c.recording.srs_tls_crl_file = Some("srs.pem".to_string());
        assert!(rev_err(&c).contains("srs_tls_crl_file must be an absolute"));
        let mut c = SbcConfig::default();
        c.cdr.enabled = true;
        c.cdr.syslog.enabled = true;
        c.cdr.syslog.crl_path = Some(PathBuf::from("x.crl"));
        assert!(rev_err(&c).contains("cdr.syslog.crl_path must be an absolute"));
        let mut c = SbcConfig::default();
        c.security.trunk_tls_ca_path = Some(PathBuf::from("/ca.pem"));
        c.security.trunk_tls_crl_path = Some(PathBuf::from("/crl\nx"));
        assert!(rev_err(&c).contains("control characters"));
    }

    #[test]
    fn require_needs_a_crl_on_every_enabled_path() {
        let mut c = SbcConfig::default();
        c.security.revocation.require = true;
        // Nothing enabled: nothing required.
        validate_revocation(&c).unwrap();

        let mut c = mtls();
        c.security.revocation.require = true;
        assert!(rev_err(&c).contains("security.tls_crl_path"));
        c.security.tls_crl_path = Some(PathBuf::from("/etc/sbc/client-crl"));
        validate_revocation(&c).unwrap();

        c.security.trunk_tls_ca_path = Some(PathBuf::from("/etc/sbc/trunk-ca.pem"));
        assert!(rev_err(&c).contains("trunk_tls_crl_path"));
        c.security.trunk_tls_crl_path = Some(PathBuf::from("/etc/sbc/trunk-crl"));
        validate_revocation(&c).unwrap();

        c.recording.enabled = true;
        assert!(rev_err(&c).contains("srs_tls_crl_file"));
        c.recording.srs_tls_crl_file = Some("/etc/sbc/srs-crl.pem".to_string());
        validate_revocation(&c).unwrap();

        c.cdr.enabled = true;
        c.cdr.syslog.enabled = true;
        assert!(rev_err(&c).contains("cdr.syslog.crl_path"));
        c.cdr.syslog.crl_path = Some(PathBuf::from("/etc/sbc/syslog-crl"));
        validate_revocation(&c).unwrap();
    }

    #[test]
    fn validate_config_runs_the_revocation_rules() {
        let mut c = SbcConfig::default();
        c.security.trunk_tls_crl_path = Some(PathBuf::from("/etc/sbc/trunk-crl"));
        let e = validate_config(&c).unwrap_err().to_string();
        assert!(e.contains("trunk_tls_crl_path"), "{e}");
    }

    #[test]
    fn toml_round_trip_and_unknown_keys() {
        let text = r#"
[security]
trunk_tls_ca_path = "/etc/sbc/trunk-ca.pem"
trunk_tls_crl_path = "/etc/sbc/trunk-crl"

[security.revocation]
check_depth = "end_entity"
client_unknown = "allow"
server_unknown = "deny"
expired_crl = "ignore"
require = true
"#;
        let c: SbcConfig = toml::from_str(text).unwrap();
        let r = c.security.revocation;
        assert_eq!(r.check_depth, RevocationCheckDepth::EndEntity);
        assert_eq!(r.client_unknown, RevocationUnknown::Allow);
        assert_eq!(r.expired_crl, ExpiredCrlPolicy::Ignore);
        assert!(r.require);
        let back: SbcConfig = toml::from_str(&toml::to_string(&c).unwrap()).unwrap();
        assert_eq!(back.security, c.security);
        // Default policy is not written out.
        let out = toml::to_string(&SbcConfig::default()).unwrap();
        assert!(!out.contains("revocation"), "{out}");

        let bad = "[security.revocation]\ncheck_depth = \"chain\"\nrequired = true\n";
        assert!(toml::from_str::<SbcConfig>(bad).is_err());
        let bad_value = "[security.revocation]\ncheck_depth = \"leaf\"\n";
        assert!(toml::from_str::<SbcConfig>(bad_value).is_err());
        let rec = "[recording]\nsrs_tls_crl_file = \"/x.pem\"\n";
        let c: SbcConfig = toml::from_str(rec).unwrap();
        assert_eq!(c.recording.srs_tls_crl_file.as_deref(), Some("/x.pem"));
        let cdr = "[cdr.syslog]\ncrl_path = \"/etc/sbc/syslog-crl\"\n";
        let c: SbcConfig = toml::from_str(cdr).unwrap();
        assert_eq!(
            c.cdr.syslog.crl_path.as_deref(),
            Some(Path::new("/etc/sbc/syslog-crl"))
        );
    }
}
