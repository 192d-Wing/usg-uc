//! Main SBC daemon process.
//!
//! This binary runs the Session Border Controller daemon, coordinating
//! all SBC components for SIP signaling and media processing.
//!
//! ## Usage
//!
//! ```text
//! sbc-daemon [OPTIONS]
//!
//! Options:
//!     -c, --config <FILE>    Configuration file path
//!     -v, --verbose          Increase verbosity
//!     --version              Print version information
//!     --help                 Print help information
//! ```
//!
//! ## NIST 800-53 Rev5 Controls
//!
//! - **AU-2**: Event Logging - All significant events are logged
//! - **CM-2**: Baseline Configuration - Configuration loaded at startup
//! - **SC-5**: `DoS` Protection - Rate limiting enabled

#![forbid(unsafe_code)]
// Allow dead code for methods that will be used in future integration
#![allow(dead_code)]
// Allow significant_drop_tightening for async RwLock guards that are legitimately held
#![allow(clippy::significant_drop_tightening)]
// Allow future_not_send for async functions that don't need Send bounds
#![allow(clippy::future_not_send)]
// Allow unused_async for functions that are part of async trait implementations
#![allow(clippy::unused_async)]
// Allow needless_pass_by_ref_mut for async methods that may need mutation in future
#![allow(clippy::needless_pass_by_ref_mut)]
// Allow unused_self for methods that are part of trait implementations or future use
#![allow(clippy::unused_self)]
// Allow doc_markdown for gRPC service names and protocol identifiers
#![allow(clippy::doc_markdown)]
// Allow missing_const_for_fn for methods that may change in future
#![allow(clippy::missing_const_for_fn)]
// Allow cast_possible_truncation/wrap for protobuf i32 conversions
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_precision_loss
)]
// Allow complex type for Axum router type
#![allow(clippy::type_complexity)]
// Allow too_many_lines for gRPC service implementations
#![allow(clippy::too_many_lines)]
// Allow match_same_arms for gRPC status conversions
#![allow(clippy::match_same_arms)]
// Allow u64-to-i64 cast for protobuf timestamps
#![allow(clippy::cast_sign_loss)]

#[cfg(feature = "grpc")]
mod announcement_client;
mod announcement_local;
mod api_server;
mod args;
mod cdr;
#[cfg(feature = "cluster")]
mod cluster;
mod config_stores;
mod conn_limit;
mod digest_credentials;
mod digest_throttle;
#[cfg(all(test, feature = "grpc"))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests"
)]
mod e2e_tests;
mod fd_limit;
mod flow;
mod flows;
#[cfg(feature = "grpc")]
mod grpc_server;
mod recording;
mod routing_policy;
mod runtime;
mod saved_config;
mod sdp_dtls;
mod server;
mod shutdown;
mod signaling_audit;
mod sip_stack;
mod stir;
mod stir_binding;
mod stream_framer;
mod t38;
mod tls_revocation;
mod trunk_ping;
mod trunk_services;
mod user_limiter;
mod zone;

// The media plane (RTP/SRTP relay, DTLS-SRTP termination, the MediaController
// gRPC boundary) now lives in the sbc-media-core crate so the sbc-media binary
// can host it out of process. sbc-daemon links it (see Cargo.toml) for the
// shared boundary types and the GrpcMediaController client, referenced as
// `sbc_media_core::…` from server.rs and sip_stack.rs.

// Extracted subsystems, re-exported under their old module paths so call
// sites keep reading `crate::announcement::…` / `crate::trunk_monitor::…`.
// The same code now also runs in the sbc-announcement-server and
// sbc-trunk-agent pods; these aliases are the daemon's in-process mode.
pub(crate) use sbc_announcement as announcement;
pub(crate) use sbc_trunk_services::monitor as trunk_monitor;
pub(crate) use sbc_trunk_services::registrar as trunk_registrar;

use args::Args;
use runtime::Runtime;

fn main() {
    let args = Args::parse();

    if args.version {
        println!("sbc-daemon {}", env!("CARGO_PKG_VERSION"));
        return;
    }

    if args.help {
        Args::print_help();
        return;
    }

    // Logging follows [logging] in the configuration file when one exists;
    // -v flags raise the level above it. A broken config file is reported
    // by Runtime::new below, after logging is up.
    let logging = peek_logging_config(&args);
    init_tracing(args.verbose, &logging);

    // Install the process-level rustls CryptoProvider (aws-lc, FIPS). With
    // multiple provider crate features enabled rustls cannot pick one
    // automatically and panics at first use (e.g. the API HTTPS listener).
    if rustls::crypto::aws_lc_rs::default_provider()
        .install_default()
        .is_err()
    {
        eprintln!("rustls CryptoProvider was already installed");
    }

    // NIST 800-53 Rev5: CM-6, SC-7 -- the in-process announcement
    // destination allow-list (SBC_ANNOUNCEMENT_ALLOWED_DEST_CIDRS).
    if let Err(e) = announcement_local::init_local_policy() {
        tracing::error!("Announcement destination configuration: {e}");
        std::process::exit(2);
    }
    // NIST 800-53 Rev5: CM-6, SC-8 -- the announcement pod channel is mTLS
    // with an https:// URL (plaintext only to loopback); a bad setting stops
    // startup instead of degrading at the first announcement.
    #[cfg(feature = "grpc")]
    if let Err(e) = announcement_client::init_announcement_tls() {
        tracing::error!("Announcement client configuration: {e}");
        std::process::exit(2);
    }

    // Create tokio runtime and run the daemon
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("sbc-worker")
        .build()
        .unwrap_or_else(|e| {
            eprintln!("Failed to create tokio runtime: {e}");
            std::process::exit(1);
        });

    rt.block_on(async {
        match Runtime::new(args).await {
            Ok(mut runtime) => {
                if let Err(e) = runtime.run().await {
                    tracing::error!("Fatal error: {e}");
                    exit_after_audit(1).await;
                }
            }
            Err(e) => {
                tracing::error!("Initialization failed: {e}");
                exit_after_audit(e.exit_code()).await;
            }
        }
    });
}

/// Longest wait for the audit queue before the process exits on an error.
const AUDIT_FLUSH_LIMIT: std::time::Duration = std::time::Duration::from_secs(2);

/// Ends the process with `code` once the queued audit records are written,
/// or after [`AUDIT_FLUSH_LIMIT`]: the audit writer has its own thread, which
/// `exit` would stop with records still in the queue. The exits before the
/// runtime starts do not need this, since [`Runtime::new`] starts the audit
/// trail.
///
/// ## NIST 800-53 Rev5: AU-5, AU-12
async fn exit_after_audit(code: i32) -> ! {
    // `flush` blocks, so it runs off the async workers. The outer limit also
    // covers the wait for a free blocking thread.
    let flush = tokio::task::spawn_blocking(|| uc_audit::flush(AUDIT_FLUSH_LIMIT));
    if !matches!(
        tokio::time::timeout(AUDIT_FLUSH_LIMIT, flush).await,
        Ok(Ok(true))
    ) {
        tracing::error!("Audit queue not drained before exit; audit records may be lost");
    }
    std::process::exit(code)
}

/// Reads only the `[logging]` section of the configuration file so the
/// subscriber can be set up before anything else logs. Falls back to the
/// defaults when the file is missing or unreadable (the full load in
/// `Runtime::new` reports the actual error).
fn peek_logging_config(args: &Args) -> sbc_config::schema::LoggingConfig {
    let path = args.effective_config_path();
    if path.exists() {
        sbc_config::load_from_file(&path)
            .map(|c| c.logging)
            .unwrap_or_default()
    } else {
        sbc_config::schema::LoggingConfig::default()
    }
}

/// Builds the daemon log filter: `RUST_LOG` when set and valid, otherwise
/// `sbc=<level>,warn`. An invalid `RUST_LOG` is reported once on stderr and
/// the default is used.
///
/// The `audit` target (records written by `uc_audit::sink::TracingSink`) is
/// always admitted at `info`, whatever `level` or `RUST_LOG` say:
/// `add_directive` replaces a same-target directive, so neither `off` nor
/// `audit=off` suppresses it. Audit is switched off only through
/// `logging.audit_enabled = false`, which is visible in the configuration.
///
/// ## NIST 800-53 Rev5: AU-2, AU-12 (audit records always emitted)
fn env_filter(level: &str, rust_log: Option<&str>) -> tracing_subscriber::EnvFilter {
    use tracing_subscriber::EnvFilter;
    use tracing_subscriber::filter::Directive;

    let default = || EnvFilter::new(format!("sbc={level},warn"));
    let base = match rust_log {
        Some(raw) if !raw.trim().is_empty() => EnvFilter::try_new(raw).unwrap_or_else(|e| {
            eprintln!("invalid RUST_LOG {raw:?}: {e}; using sbc={level},warn");
            default()
        }),
        _ => default(),
    };
    match "audit=info".parse::<Directive>() {
        Ok(directive) => base.add_directive(directive),
        // A constant directive; parsing cannot fail, but never panic here.
        Err(_) => base,
    }
}

/// Initializes the tracing subscriber from `[logging]`: `level` (overridden
/// upwards by `-v`/`-vv`, and by `RUST_LOG` when set), `format` (`json` or
/// `text`) and `output` (`stdout`, `stderr` or a file that is appended to).
fn init_tracing(verbose: u8, logging: &sbc_config::schema::LoggingConfig) {
    use tracing_subscriber::fmt::writer::BoxMakeWriter;

    let level = match verbose {
        0 => logging.level.to_ascii_lowercase(),
        1 => "debug".to_string(),
        _ => "trace".to_string(),
    };
    let filter = env_filter(&level, std::env::var("RUST_LOG").ok().as_deref());

    let writer = match logging.output.trim() {
        "" | "stdout" => BoxMakeWriter::new(std::io::stdout),
        "stderr" => BoxMakeWriter::new(std::io::stderr),
        path => match std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
        {
            Ok(file) => BoxMakeWriter::new(std::sync::Mutex::new(file)),
            Err(e) => {
                eprintln!("cannot open logging.output {path}: {e}; logging to stderr");
                BoxMakeWriter::new(std::io::stderr)
            }
        },
    };

    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .with_thread_ids(true)
        .with_file(true)
        .with_line_number(true)
        .with_writer(writer);
    if logging.format.eq_ignore_ascii_case("json") {
        builder.json().init();
    } else {
        builder.init();
    }
}

/// QA: audit records (`target: "audit"`, emitted by
/// `uc_audit::sink::TracingSink`) always pass the daemon log filter,
/// whatever `logging.level` or `RUST_LOG` say; other targets keep the
/// default filtering.
///
/// ## NIST 800-53 Rev5: AU-2, AU-12
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod audit_filter_tests {
    use super::env_filter;
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use uc_audit::sink::{AuditSink, TracingSink};

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);

    impl Write for Buf {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Runs `emit` with a daemon-filtered capture as this thread's default
    /// and returns what it wrote.
    ///
    /// Registers a no-op global default first, once per process, so that
    /// the capture is never the only registered dispatcher. When it is,
    /// `tracing-core` takes the cached interest of a callsite reached for
    /// the first time from the default of the thread that reached it.
    /// `Runtime::new` tests send audit records through `TracingSink` on
    /// the audit writer thread, which has no subscriber: had that thread
    /// reached the `audit` callsite first, it would be cached as "never"
    /// for the whole process and the record would be missing here.
    fn captured(level: &str, rust_log: Option<&str>, emit: impl FnOnce()) -> String {
        static GLOBAL_DEFAULT: std::sync::Once = std::sync::Once::new();
        GLOBAL_DEFAULT.call_once(|| {
            // An error means a global default is already set, which
            // serves the same purpose.
            let _ = tracing::subscriber::set_global_default(
                tracing::subscriber::NoSubscriber::default(),
            );
        });
        let buf = Buf::default();
        let writer = buf.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(env_filter(level, rust_log))
            .with_ansi(false)
            .with_writer(move || writer.clone())
            .finish();
        tracing::subscriber::with_default(subscriber, emit);
        String::from_utf8(buf.0.lock().unwrap().clone()).unwrap()
    }

    fn record() -> uc_audit::AuditRecord {
        let event =
            uc_audit::AuditEvent::ConfigurationChange(uc_audit::event::ConfigurationChange {
                admin: "qa".into(),
                change_type: uc_audit::event::ConfigChangeType::Loaded,
                description: "qa audit filter probe".into(),
            });
        uc_audit::AuditRecord::new(1, event, chrono::Utc::now(), [0u8; 48])
    }

    #[test]
    fn qa_audit_record_passes_daemon_filter() {
        let cases: [(&str, Option<&str>); 7] = [
            ("info", None),
            ("warn", None),
            ("error", None),
            ("info", Some("off")),
            ("info", Some("audit=off")),
            ("info", Some("sbc=trace")),
            ("info", Some("not a filter")),
        ];
        for (level, rust_log) in cases {
            let out = captured(level, rust_log, || {
                TracingSink.write(&record()).unwrap();
            });
            assert!(
                out.contains("audit event"),
                "audit record dropped with level={level} RUST_LOG={rust_log:?}: {out:?}"
            );
        }
    }

    #[test]
    fn qa_non_audit_info_still_filtered_by_default() {
        let out = captured("info", None, || {
            tracing::info!(target: "other", "qa non-audit probe");
            tracing::info!(target: "sbc_daemon", "qa sbc probe");
        });
        assert!(!out.contains("qa non-audit probe"), "{out:?}");
        assert!(out.contains("qa sbc probe"), "{out:?}");
    }
}
