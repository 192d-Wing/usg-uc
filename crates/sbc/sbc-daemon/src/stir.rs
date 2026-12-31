//! STIR/SHAKEN in the call path.
//!
//! - **Inbound** (A-leg ingress from a trunk with `stir_shaken.verify`):
//!   parse Identity, resolve the `x5u` certificate through the bounded
//!   [`uc_sti::cache::StiCertCache`], verify (RFC 8224 §6.2), and apply the
//!   failure policy. The outcome feeds VPS screening, the B-leg `verstat`
//!   (ATIS-1000074 §5.3.1) and the CDR.
//! - **Outbound** (B-leg egress to a trunk with `stir_shaken.sign`): decide
//!   the attestation from policy and add an ES256 Identity header over the
//!   `orig`/`dest` that actually go on the wire.
//!
//! A certificate cache miss awaits the fetch on the INVITE's own task with
//! a deadline (`cert_fetch_timeout_ms`); the fetch itself runs on a separate
//! task with a global concurrency cap, so no thread blocks and a flood of
//! unique `x5u` values fails fast (`cert-fetch-busy`).
// POAM: on TCP/TLS connections the SIP stack processes messages of one
// connection in order, so a parked INVITE delays later messages on that same
// connection by up to cert_fetch_timeout_ms (UDP is per-message).
//!
//! CNSA-EXCEPTION: ATIS-1000074 mandates ES256 (see `uc_crypto::interop`).
//!
//! ## NIST 800-53 Rev5: IA-9, SC-8, SC-23, SC-5, SC-7, AU-2, SI-10

use proto_sip::header::{Header, HeaderName, Headers};
use proto_sip::message::SipRequest;
use proto_sip::split_list;
use proto_stir_shaken::{
    Attestation, CallContext, FailureReason, KeyResolver, TelephoneNumber, Verifier, Verstat,
    canonicalize_tn,
};
use sbc_config::{
    SbcConfig, StirAttestation, StirFailurePolicy, StirShakenConfig, TrunkStirConfig,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};
use uc_sti::aggregate::FailureAggregator;
use uc_sti::anchors::{AnchorStore, load_anchors};
use uc_sti::cache::{CacheConfig, StiCertCache, unix_now};
use uc_sti::fetch::{HttpsFetcher, SystemResolver};
use uc_sti::policy::{AttestRule, AttestationPolicy};
use uc_sti::signer::FileSigner;

/// Audit aggregation window for verification failures.
const AUDIT_WINDOW: Duration = Duration::from_secs(10);

/// Counters exported as gauges (bounded names, no per-host labels).
///
/// ## NIST 800-53 Rev5: SI-4 (System Monitoring)
#[derive(Debug, Default)]
pub struct StirMetrics {
    /// INVITEs signed.
    pub sign_ok: AtomicU64,
    /// Signing attempts that failed (sent unsigned).
    pub sign_failed: AtomicU64,
    /// Verifications passed.
    pub verify_passed: AtomicU64,
    /// Verifications failed.
    pub verify_failed: AtomicU64,
    /// INVITEs on verify trunks with no SHAKEN Identity.
    pub verify_absent: AtomicU64,
    /// INVITEs rejected by the failure policy.
    pub verify_rejected: AtomicU64,
    /// INVITEs currently waiting on a certificate fetch.
    pub parked: AtomicI64,
}

struct SigningSide {
    signer: FileSigner,
    policy: AttestationPolicy,
}

struct VerifySide {
    cache: Arc<StiCertCache>,
    verifier: Verifier,
    failure_policy: StirFailurePolicy,
    require_identity: bool,
    fetch_timeout: Duration,
    anchors_path: PathBuf,
    refresh: Duration,
}

/// The per-node STIR/SHAKEN service.
pub struct StirService {
    signing: Option<SigningSide>,
    verifying: Option<VerifySide>,
    /// Ingress trunk by source key (canonical IP and the trunk's configured
    /// transport, the same key SIP-stack trunk admission resolves):
    /// (trunk group id, trunk id, settings). Two trunks of one group on one
    /// key are merged to the most restrictive settings (load warning).
    ///
    /// ## NIST 800-53 Rev5: AC-4, SC-7, IA-9
    trunk_by_source: HashMap<crate::sip_stack::TrunkSourceKey, (String, String, TrunkStirConfig)>,
    /// Egress trunk settings by trunk id.
    trunk_by_id: HashMap<String, TrunkStirConfig>,
    /// Verification-failure audit limiter (ingress trunk, reason).
    agg: FailureAggregator,
    /// Signing-failure audit limiter (egress trunk, reason).
    sign_agg: FailureAggregator,
    /// [`Self::audit_events_dropped`] at the last flush (NIST-012 delta).
    dropped_reported: AtomicU64,
    /// Counters.
    pub metrics: StirMetrics,
}

impl std::fmt::Debug for StirService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StirService")
            .field("signing", &self.signing.is_some())
            .field("verifying", &self.verifying.is_some())
            .finish_non_exhaustive()
    }
}

/// Inbound verification outcome for one INVITE.
#[derive(Debug, Default, Clone)]
pub struct InboundStir {
    /// Status for VPS screening.
    pub vps_status: uc_vps::StirShakenStatus,
    /// verstat to put on the B-leg (None: do not add one).
    pub egress_verstat: Option<Verstat>,
    /// The number the verified PASSporT covers (Some only when passed). A
    /// passed `egress_verstat` holds for this number and for no other.
    pub covered_tn: Option<TelephoneNumber>,
    /// verstat recorded in the CDR (None: verification not applicable).
    pub cdr_verstat: Option<Verstat>,
    /// Failure reason, if any.
    pub reason: Option<FailureReason>,
    /// Attestation of the verified PASSporT.
    pub inbound_attest: Option<Attestation>,
    /// `x5u` host (CDR).
    pub x5u_host: Option<String>,
    /// Reject the INVITE with this reason's SIP code.
    pub reject: Option<FailureReason>,
    /// Identity headers to relay verbatim (trusted ingress trunk only).
    pub passthrough_identity: Vec<String>,
}

/// Caller facts for the attestation decision.
#[derive(Debug, Clone, Copy)]
pub struct SignCtx<'a> {
    /// Egress trunk id.
    pub egress_trunk: &'a str,
    /// Ingress trunk group (None for registered endpoints).
    pub source_trunk: Option<&'a str>,
    /// Ingress zone.
    pub source_realm: Option<&'a str>,
    /// The caller is a registered (authenticated) endpoint.
    pub authenticated: bool,
    /// Canonical TN provisioned for the caller's registration (AOR), if any.
    pub assigned_tn: Option<&'a proto_stir_shaken::TelephoneNumber>,
    /// A-leg Call-ID (hashed for audit).
    pub call_id: &'a str,
}

/// Per-call facts for the B-leg STIR step, kept with the call so a
/// failover can redo the step for the next trunk (fresh `iat`, that
/// trunk's `sign` switch) instead of re-sending the first trunk's Identity.
#[derive(Debug, Clone, Default)]
pub struct StirEgress {
    /// P-Asserted-Identity to add on `sign = true` trunks (built by
    /// [`caller_identity`]; never raw request bytes).
    pub caller_pai: Option<String>,
    /// Ingress trunk group (None for registered endpoints).
    pub source_trunk: Option<String>,
    /// Ingress zone.
    pub source_realm: Option<String>,
    /// The caller is a registered (authenticated) endpoint.
    pub authenticated: bool,
    /// Canonical TN provisioned for the caller's registration (AOR); full
    /// attestation needs the signed `orig` to equal it.
    pub assigned_tn: Option<proto_stir_shaken::TelephoneNumber>,
    /// A-leg Call-ID (hashed for audit).
    pub call_id: String,
    /// B-leg Request-URI user (`dest`).
    pub dest_user: String,
    /// Identity headers relayed verbatim from a trusted ingress trunk.
    pub passthrough_identity: Vec<String>,
    /// verstat to put on the B-leg.
    pub verstat: Option<Verstat>,
    /// The number a passed `verstat` holds for ([`InboundStir::covered_tn`]).
    pub covered_tn: Option<TelephoneNumber>,
}

/// The caller's number for the B-leg P-Asserted-Identity on signed trunks.
///
/// RFC 3325 §5: an A-leg P-Asserted-Identity is honoured only from a
/// trust-domain peer (a configured trunk, `trusted_peer`); from anyone else
/// it is ignored (stripped). Without a usable trusted PAI, a trunk's A-leg
/// From user is used ([`asserted_identity`], the same choice verification
/// makes). For an endpoint only `endpoint_tn`, the number
/// provisioned for the registration the INVITE is bound to, is used; the
/// endpoint's From/PAI bytes are never asserted. The result is rebuilt from
/// the canonical TN and the SBC's own `domain`, so no request bytes reach
/// the B-leg header.
///
/// ## NIST 800-53 Rev5: IA-9, SI-10
pub fn caller_identity(
    a_leg: &Headers,
    trusted_peer: bool,
    endpoint_tn: Option<&str>,
    domain: &str,
) -> Option<String> {
    let (uri, tn) = if trusted_peer {
        asserted_identity(a_leg).ok()?
    } else {
        endpoint_tn.and_then(|uri| Some((uri, canonicalize_tn(uri)?)))?
    };
    let user = tn_user(uri, &tn);
    Some(format!("<sip:{user}@{domain};user=phone>"))
}

/// Why a request asserts no caller number. Fixed text, no header content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NoIdentity {
    /// A P-Asserted-Identity value or the From cannot be read.
    Unreadable,
    /// No value is a telephone number.
    NotANumber,
}

impl NoIdentity {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Unreadable => "unreadable identity header",
            Self::NotANumber => "no telephone number",
        }
    }
}

/// The caller a trunk's request asserts, as URI and canonical number: the
/// P-Asserted-Identity value with the best [`NumberForm`], the first of
/// several with the same, else the From. A set may name the caller twice, as
/// a SIP and as a tel URI, and a number without a leading `+` may be a local
/// one.
///
/// Fails when none of them is a number, or when any P-Asserted-Identity
/// value cannot be read, before or after a readable one: it may be the
/// labelled one, and the choice must not depend on the order.
///
/// The only place that makes this choice, so the number a PASSporT is
/// checked against is the number the SBC asserts on the B-leg. The request
/// has no P-Asserted-Identity when its sender is outside the trust domain
/// (`sanitize_inbound_identity` at ingress).
///
/// ## NIST 800-53 Rev5: IA-9, SC-23, SI-10
///
/// ## RFC 3325 §5, §9.1; RFC 8224 §6.2 steps 2 and 5, §8.1; ATIS-1000074 §5.3.1
fn asserted_identity(headers: &Headers) -> Result<(&str, TelephoneNumber), NoIdentity> {
    let mut best: Option<(NumberForm, &str, TelephoneNumber)> = None;
    // Bounded by the header count and size limits of the SIP parser.
    for value in headers
        .get_all(&HeaderName::PAssertedIdentity)
        .flat_map(|h| split_list(&h.value))
    {
        let uri = value.map_or("", uri_of);
        if uri.is_empty() {
            return Err(NoIdentity::Unreadable);
        }
        if let Some(tn) = canonicalize_tn(uri) {
            let form = NumberForm::of(uri);
            if best.as_ref().is_none_or(|(found, ..)| form < *found) {
                best = Some((form, uri, tn));
            }
        }
    }
    if let Some((_, uri, tn)) = best {
        return Ok((uri, tn));
    }
    let uri = headers.get_value(&HeaderName::From).map_or("", uri_of);
    if uri.is_empty() {
        return Err(NoIdentity::Unreadable);
    }
    canonicalize_tn(uri)
        .map(|tn| (uri, tn))
        .ok_or(NoIdentity::NotANumber)
}

/// How a URI writes a telephone number, the most certain form first.
///
/// RFC 8224 §8.1: what is not a valid E.164 number is to be treated as a SIP
/// URI, so a number that says it is global wins.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum NumberForm {
    /// A leading `+` in a tel URI (RFC 3966 §5.1.4) or in the user part of a
    /// SIP URI.
    Global,
    /// A tel URI or `user=phone` (RFC 3261 §19.1.1) without a `+`: may be a
    /// local number (RFC 3966 §5.1.5).
    Labelled,
    /// Digits that nothing says are a telephone number.
    Digits,
}

impl NumberForm {
    fn of(uri: &str) -> Self {
        let Some((scheme, rest)) = uri.trim().split_once(':') else {
            return Self::Digits;
        };
        if scheme.eq_ignore_ascii_case("tel") {
            return if rest.starts_with('+') {
                Self::Global
            } else {
                Self::Labelled
            };
        }
        if !scheme.eq_ignore_ascii_case("sip") && !scheme.eq_ignore_ascii_case("sips") {
            return Self::Digits;
        }
        let Some((user, host)) = rest.rsplit_once('@') else {
            return Self::Digits;
        };
        let params = host.split('?').next().unwrap_or_default();
        if user.starts_with('+') {
            Self::Global
        } else if params
            .split(';')
            .skip(1)
            .any(|p| p.trim().eq_ignore_ascii_case("user=phone"))
        {
            Self::Labelled
        } else {
            Self::Digits
        }
    }
}

/// User part for `tn`, with the leading `+` when the `uri` it was read from
/// has one.
fn tn_user(uri: &str, tn: &TelephoneNumber) -> String {
    let lower = uri.trim().to_ascii_lowercase();
    let rest = ["tel:", "sips:", "sip:"]
        .iter()
        .find_map(|p| lower.strip_prefix(p))
        .unwrap_or(&lower);
    let plus = if rest.starts_with('+') { "+" } else { "" };
    format!("{plus}{}", tn.as_str())
}

const fn attest_of(a: StirAttestation) -> Attestation {
    match a {
        StirAttestation::A => Attestation::Full,
        StirAttestation::B => Attestation::Partial,
        StirAttestation::C => Attestation::Gateway,
    }
}

/// CDR mapping.
pub const fn cdr_attestation(a: Attestation) -> uc_cdr::Attestation {
    match a {
        Attestation::Full => uc_cdr::Attestation::A,
        Attestation::Partial => uc_cdr::Attestation::B,
        Attestation::Gateway => uc_cdr::Attestation::C,
    }
}

/// CDR mapping.
pub const fn cdr_verstat(v: Verstat) -> uc_cdr::Verstat {
    match v {
        Verstat::Passed => uc_cdr::Verstat::TnValidationPassed,
        Verstat::Failed => uc_cdr::Verstat::TnValidationFailed,
        Verstat::NoValidation => uc_cdr::Verstat::NoTnValidation,
    }
}

/// Hex SHA-384 prefix (8 bytes) of a Call-ID on the stack, so a failure that
/// the aggregator suppresses costs no allocation.
struct CallIdHash([u8; 16]);

impl CallIdHash {
    fn of(call_id: &str) -> Self {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = [b'0'; 16];
        let (pairs, _) = out.as_chunks_mut::<2>();
        for ([hi, lo], b) in pairs
            .iter_mut()
            .zip(uc_crypto::hash::sha384(call_id.as_bytes()).iter())
        {
            *hi = HEX[usize::from(b >> 4)];
            *lo = HEX[usize::from(b & 0x0f)];
        }
        Self(out)
    }

    fn as_str(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or_default()
    }
}

/// Loud warning for verify trunks with an empty `x5u` allow-list: any
/// public host is fetched, so the fetch pool is protected only by the
/// per-host and per-source budgets. Not an error: SHAKEN certificates are
/// served from STI-CA-chosen hosts. RFC 8224 §7.3 only asks for caution
/// when dereferencing `info` URIs; host restriction is ATIS-1000080 /
/// local policy. `None` when no warning applies.
///
/// ## NIST 800-53 Rev5: SC-5, SC-7, CM-6 (POA&M-190)
pub fn allow_list_warning(config: &SbcConfig) -> Option<String> {
    let ss = &config.stir_shaken;
    let v = &ss.verification;
    let verify_trunks = config
        .trunk_groups
        .iter()
        .flat_map(|g| &g.trunks)
        .filter(|t| t.stir_shaken.verify)
        .count();
    (ss.verification_enabled && verify_trunks > 0 && v.x5u_allow_hosts.is_empty()).then(|| {
        format!(
            "stir_shaken.verification.x5u_allow_hosts is EMPTY with {verify_trunks} verify \
             trunk(s): x5u certificates are fetched from ANY public host; fetch pool \
             bounded only by max_concurrent_fetches={}, {} per x5u host and \
             max_fetches_per_source={} per SIP source. Set x5u_allow_hosts to the \
             STI-CA repositories you trust",
            v.max_concurrent_fetches,
            uc_sti::cache::MAX_FETCHES_PER_HOST,
            v.max_fetches_per_source,
        )
    })
}

impl StirService {
    /// Builds the service from configuration. Returns `Ok(None)` when both
    /// signing and verification are disabled.
    ///
    /// Blocking file I/O (key, certificate, anchors): call at startup.
    ///
    /// # Errors
    /// A configured key/certificate/anchor set cannot be loaded. The daemon
    /// refuses to start rather than run with STIR silently off (CM-6).
    pub fn from_config(config: &SbcConfig) -> Result<Option<Self>, String> {
        Self::build(config, HttpsFetcher::system_tls_config)
    }

    /// [`Self::from_config`] with an explicit `x5u` TLS client config.
    fn build(
        config: &SbcConfig,
        tls: impl FnOnce() -> Result<Arc<rustls::ClientConfig>, String>,
    ) -> Result<Option<Self>, String> {
        let (ss, deprecated): (StirShakenConfig, _) = config.stir_shaken.normalized()?;
        for key in deprecated {
            warn!(
                key,
                "stir_shaken.{key} is deprecated; move it under [stir_shaken.signing], \
                 [stir_shaken.attestation] or [stir_shaken.verification]"
            );
        }
        if !ss.signing_enabled && !ss.verification_enabled {
            return Ok(None);
        }
        let now = unix_now();

        let signing = if ss.signing_enabled {
            let s = &ss.signing;
            let (Some(key), Some(cert), Some(url)) = (
                s.private_key_path.as_ref(),
                s.certificate_path.as_ref(),
                s.certificate_url.as_ref(),
            ) else {
                return Err("stir_shaken signing settings incomplete".into());
            };
            let signer = FileSigner::load(key, cert, url, now)
                .map_err(|e| format!("stir_shaken signing key: {e}"))?;
            uc_audit::log_event(uc_audit::AuditEvent::StirKeyLoaded(
                uc_audit::event::StirKeyLoaded {
                    cert_fingerprint_sha384: signer.cert_fingerprint_sha384.clone(),
                    not_after: signer.not_after,
                },
            ));
            info!(
                fingerprint = %signer.cert_fingerprint_sha384,
                not_after = signer.not_after,
                "STIR/SHAKEN signing key loaded"
            );
            let a = &ss.attestation;
            let rules = a
                .rules
                .iter()
                .map(|r| AttestRule {
                    source_trunk: r.source_trunk.clone(),
                    source_realm: r.source_realm.clone(),
                    authenticated: r.authenticated,
                    orig_prefix: r.orig_prefix.clone(),
                    attest: attest_of(r.attest),
                })
                .collect();
            Some(SigningSide {
                signer,
                policy: AttestationPolicy::new(attest_of(a.default), &a.owned_numbers, rules),
            })
        } else {
            None
        };

        let verifying = if ss.verification_enabled {
            let v = &ss.verification;
            let path = v
                .trust_anchors_path
                .clone()
                .ok_or("stir_shaken.verification.trust_anchors_path is required")?;
            let set = load_anchors(&path).map_err(|e| format!("stir_shaken trust anchors: {e}"))?;
            uc_audit::log_event(uc_audit::AuditEvent::StirTrustAnchorsReloaded(
                uc_audit::event::StirTrustAnchorsReloaded {
                    count: set.count as u64,
                    sha384: set.sha384.clone(),
                },
            ));
            info!(anchors = set.count, "STIR/SHAKEN trust anchors loaded");
            let tls = tls()?;
            let fetcher = HttpsFetcher::new(tls, Arc::new(SystemResolver), v.max_cert_bytes);
            let cache = StiCertCache::new(
                CacheConfig {
                    entries: v.cert_cache_entries,
                    ttl_secs: v.cert_cache_ttl_secs,
                    negative_ttl_secs: v.negative_cache_ttl_secs,
                    fetch_timeout: Duration::from_millis(v.cert_fetch_timeout_ms),
                    max_concurrent_fetches: v.max_concurrent_fetches,
                    allow_hosts: v.x5u_allow_hosts.clone(),
                    max_fetches_per_source: v.max_fetches_per_source,
                },
                Arc::new(fetcher),
                Arc::new(AnchorStore::new(set)),
            );
            Some(VerifySide {
                cache,
                verifier: Verifier {
                    max_age_secs: v.max_passport_age_secs,
                    ..Verifier::default()
                },
                failure_policy: v.failure_policy,
                require_identity: v.require_identity,
                fetch_timeout: Duration::from_millis(v.cert_fetch_timeout_ms),
                anchors_path: path,
                refresh: Duration::from_secs(v.trust_anchor_refresh_secs),
            })
        } else {
            None
        };

        let mut egress = HashMap::new();
        // POAM: POA&M-34, trunks registered through the API have no STIR
        // settings; only `[[trunk_groups]]` trunks sign or verify.
        for g in &config.trunk_groups {
            for t in &g.trunks {
                egress.insert(t.id.clone(), t.stir_shaken);
            }
        }
        let ingress = ingress_trunks(config);
        if let Some(msg) = allow_list_warning(config) {
            warn!("{msg}");
        }
        Ok(Some(Self {
            signing,
            verifying,
            trunk_by_source: ingress,
            trunk_by_id: egress,
            agg: FailureAggregator::new(AUDIT_WINDOW),
            sign_agg: FailureAggregator::new(AUDIT_WINDOW),
            dropped_reported: AtomicU64::new(0),
            metrics: StirMetrics::default(),
        }))
    }

    /// Cached certificates (metrics/status).
    pub fn cert_cache_entries(&self) -> usize {
        self.verifying.as_ref().map_or(0, |v| v.cache.len())
    }

    /// Seconds until the signing certificate expires (negative = expired).
    pub fn signing_cert_expiry_secs(&self) -> Option<i64> {
        self.signing.as_ref().map(|s| {
            let left = i128::from(s.signer.not_after) - i128::from(unix_now());
            i64::try_from(left).unwrap_or(i64::MAX)
        })
    }

    /// Reloads trust anchors from disk (SIGHUP / periodic). Keeps the
    /// previous set on failure. Audited either way.
    ///
    /// ## NIST 800-53 Rev5: SC-17, AU-2
    pub async fn reload_anchors(&self) {
        let Some(v) = self.verifying.as_ref() else {
            return;
        };
        let path = v.anchors_path.clone();
        let loaded = tokio::task::spawn_blocking(move || load_anchors(&path))
            .await
            .unwrap_or_else(|e| Err(format!("reload task failed: {e}")));
        match loaded {
            Ok(set) if set.sha384 == v.cache.anchors().current().sha384 => {
                // Unchanged bundle (the periodic refresh): keep the cache;
                // swapping and clearing would force a refetch storm.
                debug!(anchors = set.count, "STIR/SHAKEN trust anchors unchanged");
            }
            Ok(set) => {
                uc_audit::log_event(uc_audit::AuditEvent::StirTrustAnchorsReloaded(
                    uc_audit::event::StirTrustAnchorsReloaded {
                        count: set.count as u64,
                        sha384: set.sha384.clone(),
                    },
                ));
                info!(anchors = set.count, "STIR/SHAKEN trust anchors reloaded");
                v.cache.anchors().swap(set);
                // Re-validate every chain against the new anchor set; fetches
                // already running under the old set cannot store (SEC-003).
                v.cache.invalidate();
            }
            Err(reason) => {
                warn!(%reason, "STIR/SHAKEN trust-anchor reload failed; keeping previous set");
                uc_audit::log_event(uc_audit::AuditEvent::StirTrustAnchorReloadFailed(
                    uc_audit::event::StirTrustAnchorReloadFailed { reason },
                ));
            }
        }
    }

    /// STIR failure audit events dropped because an aggregation table was
    /// full (metric).
    pub fn audit_events_dropped(&self) -> u64 {
        self.agg.dropped().saturating_add(self.sign_agg.dropped())
    }

    /// Action token recorded for a verification failure of `reason`.
    fn verify_action(&self, reason: &str) -> &'static str {
        match self.verifying.as_ref().map(|v| v.failure_policy) {
            _ if reason == FailureReason::Missing.as_str() => "reject",
            Some(StirFailurePolicy::Reject) => "reject",
            Some(StirFailurePolicy::Mark) => "mark",
            _ => "pass",
        }
    }

    /// Emits one audit event per aggregation key whose window closed with
    /// suppressed failures, so a burst that stops is still accounted for.
    ///
    /// ## NIST 800-53 Rev5: AU-2, AU-4, AU-5, SC-5
    pub fn flush_audit(&self, now: Instant) {
        // AU-5: events dropped because a table was full are themselves an
        // audit-capacity alert, reported once per tick with the delta.
        let total = self.audit_events_dropped();
        let delta = total.saturating_sub(self.dropped_reported.swap(total, Ordering::Relaxed));
        if delta > 0 {
            warn!(
                dropped = delta,
                total, "STIR failure audit events dropped (aggregation table full)"
            );
            uc_audit::log_event(uc_audit::AuditEvent::StirAuditEventsDropped(
                uc_audit::event::StirAuditEventsDropped {
                    count: delta,
                    total,
                },
            ));
        }
        for p in self.agg.flush(now) {
            uc_audit::log_event(uc_audit::AuditEvent::StirVerifyFailure(
                uc_audit::event::StirVerifyFailure {
                    call_id_hash: p.last_call_id_hash,
                    source_trunk: p.trunk,
                    source_ip: p.last_source_ip,
                    x5u_host: None,
                    reason: p.reason.to_owned(),
                    action: self.verify_action(p.reason).to_owned(),
                    count: p.count,
                },
            ));
        }
        for p in self.sign_agg.flush(now) {
            uc_audit::log_event(uc_audit::AuditEvent::StirSignFailure(
                uc_audit::event::StirSignFailure {
                    call_id_hash: p.last_call_id_hash,
                    trunk: p.trunk,
                    reason: p.reason.to_owned(),
                    count: p.count,
                },
            ));
        }
    }

    /// Spawns the periodic audit-aggregation flush task.
    pub fn spawn_audit_flush(self: &Arc<Self>) {
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(AUDIT_WINDOW);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                this.flush_audit(Instant::now());
            }
        });
    }

    /// Spawns the periodic trust-anchor reload task.
    pub fn spawn_anchor_refresh(self: &Arc<Self>) {
        let Some(refresh) = self.verifying.as_ref().map(|v| v.refresh) else {
            return;
        };
        let this = Arc::clone(self);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(refresh);
            tick.tick().await; // first tick is immediate; anchors just loaded
            loop {
                tick.tick().await;
                this.reload_anchors().await;
            }
        });
    }

    /// Verifies the inbound INVITE (RFC 8224 §6.2). `trunk` is the trunk
    /// entry SIP-stack admission resolved for the source (its key, i.e.
    /// canonical IP and the trunk's configured transport, and its current
    /// trunk group); `None` for an endpoint, including a UDP datagram from a
    /// TLS trunk's address. The configured settings are those of that key
    /// and apply only while it is still a trunk of the group they were
    /// loaded for. `source` is the packet's address (fetch attribution).
    ///
    /// NIST 800-53 Rev5: AC-4, CM-3, SC-7
    pub async fn inbound(
        &self,
        req: &SipRequest,
        source: IpAddr,
        trunk: Option<(crate::sip_stack::TrunkSourceKey, &str)>,
        call_id: &str,
    ) -> InboundStir {
        let mut out = InboundStir::default();
        let Some((trunk_id, trunk)) =
            trunk.and_then(|(key, group)| self.ingress_settings(key, group))
        else {
            return out;
        };
        let identities: Vec<&str> = req
            .headers
            .get_all(&HeaderName::Identity)
            .map(|h| h.value.as_str())
            .take(8)
            .collect();
        if !trunk.strip_inbound_identity {
            // Trusted trunk: relay its Identity verbatim and do not re-sign.
            out.passthrough_identity = identities.iter().map(|s| (*s).to_owned()).collect();
        }
        let Some(v) = self.verifying.as_ref().filter(|_| trunk.verify) else {
            return out;
        };

        let outcome = if identities.is_empty() {
            self.metrics.verify_absent.fetch_add(1, Ordering::Relaxed);
            if v.require_identity {
                Err(FailureReason::Missing)
            } else {
                Ok(None)
            }
        } else {
            match v.verifier.prepare(identities.iter().copied()) {
                Err(r) => Err(r),
                // Only non-SHAKEN Identity values (e.g. `ppt=div`): no
                // SHAKEN identity to verify, so `require_identity` still
                // answers 428 (RFC 8224 §6.2.2, RFC 8588 §6).
                // NIST 800-53 Rev5: IA-9, SC-7 (POA&M-511)
                Ok(None) if v.require_identity => {
                    self.metrics.verify_absent.fetch_add(1, Ordering::Relaxed);
                    Err(FailureReason::Missing)
                }
                Ok(None) => Ok(None),
                Ok(Some(p)) => {
                    out.x5u_host = uc_sti::x5u_host(p.x5u());
                    let key = if let Some(k) = v.cache.cached(p.x5u()) {
                        Ok(k)
                    } else {
                        self.metrics.parked.fetch_add(1, Ordering::Relaxed);
                        // POA&M-190: new fetches are charged to the SIP
                        // source's budget (SC-5).
                        // POAM: POA&M-196, on UDP trunks the source IP can be
                        // spoofed (bounded: it must still match a verify
                        // trunk address), so attribution is best effort.
                        let r = v
                            .cache
                            .get_or_fetch_from(source, p.x5u(), v.fetch_timeout)
                            .await;
                        self.metrics.parked.fetch_sub(1, Ordering::Relaxed);
                        r.map_err(|e| e.reason())
                    };
                    match key {
                        Err(r) => Err(r),
                        Ok(key) => {
                            let ctx = call_context(req);
                            let r = v.verifier.verify(&p, &ctx, &key, unix_now());
                            r.reason.map_or(Ok(Some((r.attest, r.orig))), Err)
                        }
                    }
                }
            }
        };

        match outcome {
            Ok(None) => {
                out.cdr_verstat = Some(Verstat::NoValidation);
                out.egress_verstat = Some(Verstat::NoValidation);
            }
            Ok(Some((attest, covered))) => {
                self.metrics.verify_passed.fetch_add(1, Ordering::Relaxed);
                out.cdr_verstat = Some(Verstat::Passed);
                out.egress_verstat = Some(Verstat::Passed);
                out.covered_tn = covered;
                out.inbound_attest = attest;
                out.vps_status = match attest {
                    Some(Attestation::Full) => uc_vps::StirShakenStatus::VerifiedA,
                    Some(Attestation::Partial) => uc_vps::StirShakenStatus::VerifiedB,
                    Some(Attestation::Gateway) => uc_vps::StirShakenStatus::VerifiedC,
                    None => uc_vps::StirShakenStatus::NotPresent,
                };
            }
            Err(reason) => {
                self.metrics.verify_failed.fetch_add(1, Ordering::Relaxed);
                out.cdr_verstat = Some(Verstat::Failed);
                out.reason = Some(reason);
                out.vps_status = uc_vps::StirShakenStatus::Failed;
                let reject = reason == FailureReason::Missing
                    || v.failure_policy == StirFailurePolicy::Reject;
                let action = if reject {
                    out.reject = Some(reason);
                    self.metrics.verify_rejected.fetch_add(1, Ordering::Relaxed);
                    "reject"
                } else if v.failure_policy == StirFailurePolicy::Mark {
                    out.egress_verstat = Some(Verstat::Failed);
                    "mark"
                } else {
                    "pass"
                };
                debug!(
                    call_id,
                    reason = reason.as_str(),
                    action,
                    "STIR verification failed"
                );
                let hash = CallIdHash::of(call_id);
                if let Some(count) = self.agg.record_seen(
                    trunk_id,
                    reason.as_str(),
                    Instant::now(),
                    uc_sti::aggregate::Seen {
                        source_ip: Some(source),
                        call_id_hash: hash.as_str(),
                    },
                ) {
                    uc_audit::log_event(uc_audit::AuditEvent::StirVerifyFailure(
                        uc_audit::event::StirVerifyFailure {
                            call_id_hash: hash.as_str().to_owned(),
                            source_trunk: trunk_id.clone(),
                            source_ip: Some(source),
                            x5u_host: out.x5u_host.clone(),
                            reason: reason.as_str().to_owned(),
                            action: action.to_owned(),
                            count,
                        },
                    ));
                }
            }
        }
        out
    }

    /// Inbound settings for the trunk entry admission resolved: the exact
    /// key's entry when it belongs to `group`. On a miss (for example an API
    /// resync changed a config trunk's protocol, so admission resolves a key
    /// the config-built table lacks), the entries of the same `group` on the
    /// same canonical IP under the other trunk transports, merged to the
    /// strictest settings (verify on if any verifies), with strip always
    /// on: a sibling's passthrough is never extended to another transport.
    /// Never another group's entry. At most three probes, no
    /// allocation.
    ///
    /// ## NIST 800-53 Rev5: AC-4, SC-7, IA-9 (SEC-005)
    fn ingress_settings(
        &self,
        key: crate::sip_stack::TrunkSourceKey,
        group: &str,
    ) -> Option<(&String, TrunkStirConfig)> {
        if let Some((g, id, cfg)) = self.trunk_by_source.get(&key)
            && g == group
        {
            return Some((id, *cfg));
        }
        [
            uc_types::address::TransportType::Udp,
            uc_types::address::TransportType::Tcp,
            uc_types::address::TransportType::Tls,
        ]
        .into_iter()
        .filter(|t| *t != key.transport())
        .filter_map(|t| crate::sip_stack::TrunkSourceKey::new(key.ip(), t))
        .filter_map(|k| self.trunk_by_source.get(&k))
        .filter(|(g, _, _)| g == group)
        .fold(None, |acc, (_, id, cfg)| {
            Some(match acc {
                None => (id, *cfg),
                Some((first, merged)) => (first, strictest(merged, *cfg)),
            })
        })
        // A sibling's passthrough trust is for its own transport only: a
        // fallback hit always strips (SEC-R2-2).
        .map(|(id, cfg)| {
            (
                id,
                TrunkStirConfig {
                    strip_inbound_identity: true,
                    ..cfg
                },
            )
        })
    }

    /// Whether egress trunk `trunk_id` has `stir_shaken.sign` (and signing
    /// is configured).
    pub fn signs(&self, trunk_id: &str) -> bool {
        self.signing.is_some() && self.trunk_by_id.get(trunk_id).is_some_and(|t| t.sign)
    }

    /// The whole B-leg STIR step on a request built without it: strip any
    /// Identity, relay a trusted trunk's Identity, otherwise on a
    /// `sign = true` egress trunk add the caller's P-Asserted-Identity (if
    /// header manipulation did not set one) and sign; then set or strip
    /// verstat. Runs for the first attempt and again on every failover, so
    /// each attempt carries a fresh `iat` and only what its trunk allows.
    ///
    /// ## NIST 800-53 Rev5: IA-9; RFC 8224 §5; ATIS-1000074 §5.3.1
    pub fn apply_egress(
        &self,
        headers: &mut Headers,
        egress_trunk: Option<&str>,
        e: &StirEgress,
    ) -> Option<Attestation> {
        headers.remove(&HeaderName::Identity);
        let mut signed = None;
        if e.passthrough_identity.is_empty() {
            if let Some(trunk) = egress_trunk {
                if self.signs(trunk)
                    && !headers.contains(&HeaderName::PAssertedIdentity)
                    && let Some(pai) = e.caller_pai.as_ref()
                {
                    headers.add(Header::new(HeaderName::PAssertedIdentity, pai.clone()));
                }
                signed = self.sign_outbound(
                    headers,
                    &e.dest_user,
                    &SignCtx {
                        egress_trunk: trunk,
                        source_trunk: e.source_trunk.as_deref(),
                        source_realm: e.source_realm.as_deref(),
                        authenticated: e.authenticated,
                        assigned_tn: e.assigned_tn.as_ref(),
                        call_id: &e.call_id,
                    },
                );
            }
        } else {
            for value in &e.passthrough_identity {
                headers.add(Header::new(HeaderName::Identity, value.clone()));
            }
        }
        apply_verstat(headers, e.verstat, e.covered_tn.as_ref());
        signed
    }

    /// Signs the B-leg INVITE when the egress trunk has `sign = true`.
    /// Returns the attestation used, or `None` when not signed.
    ///
    /// RFC 8224 §5: `orig` is the B-leg P-Asserted-Identity (or From) user
    /// and `dest` the B-leg Request-URI user, canonicalised (§8.3), so the
    /// signature covers exactly what goes on the wire.
    pub fn sign_outbound(
        &self,
        headers: &mut Headers,
        dest_user: &str,
        ctx: &SignCtx<'_>,
    ) -> Option<Attestation> {
        let side = self.signing.as_ref()?;
        if !self
            .trunk_by_id
            .get(ctx.egress_trunk)
            .is_some_and(|t| t.sign)
        {
            return None;
        }
        // Aggregated per (egress trunk, reason) like verification
        // failures: a caller can trigger one per INVITE (e.g. bad-number),
        // so neither the log nor the audit trail is per-call (AU-4, SC-5).
        let fail = |reason: &'static str| {
            self.metrics.sign_failed.fetch_add(1, Ordering::Relaxed);
            let hash = CallIdHash::of(ctx.call_id);
            if let Some(count) = self.sign_agg.record_seen(
                ctx.egress_trunk,
                reason,
                Instant::now(),
                uc_sti::aggregate::Seen {
                    source_ip: None,
                    call_id_hash: hash.as_str(),
                },
            ) {
                warn!(
                    trunk = ctx.egress_trunk,
                    reason, count, "STIR signing failed; INVITE sent unsigned"
                );
                uc_audit::log_event(uc_audit::AuditEvent::StirSignFailure(
                    uc_audit::event::StirSignFailure {
                        call_id_hash: hash.as_str().to_owned(),
                        trunk: ctx.egress_trunk.to_owned(),
                        reason: reason.to_owned(),
                        count,
                    },
                ));
            }
            None
        };
        let now = unix_now();
        if now >= side.signer.not_after {
            return fail("cert-expired");
        }
        let orig_src = headers
            .get_value(&HeaderName::PAssertedIdentity)
            .or_else(|| headers.get_value(&HeaderName::From))
            .map(uri_of)
            .unwrap_or_default();
        let (Some(orig), Some(dest)) = (canonicalize_tn(orig_src), canonicalize_tn(dest_user))
        else {
            return fail("bad-number");
        };
        let attest = side.policy.decide(&uc_sti::policy::AttestCtx {
            source_trunk: ctx.source_trunk,
            source_realm: ctx.source_realm,
            authenticated: ctx.authenticated,
            tn_assigned: ctx.assigned_tn == Some(&orig),
            orig: &orig,
        });
        uc_sti::sign_identity(&side.signer, &side.signer.x5u, attest, orig, dest, now).map_or_else(
            |_| fail("key-unusable"),
            |value| {
                headers.remove(&HeaderName::Identity);
                headers.add(Header::new(HeaderName::Identity, value));
                // RFC 8224 §4.1/§6.1: the Date header must correspond to
                // `iat`; replace any relayed A-leg Date (possibly skewed).
                if let Some(date) = sip_date(now) {
                    headers.set(HeaderName::Date, date);
                }
                self.metrics.sign_ok.fetch_add(1, Ordering::Relaxed);
                Some(attest)
            },
        )
    }
}

/// RFC 3261 §20.17 / RFC 1123 SIP-date (`Sun, 06 Nov 1994 08:49:37 GMT`).
fn sip_date(unix_secs: u64) -> Option<String> {
    let dt = chrono::DateTime::from_timestamp(i64::try_from(unix_secs).ok()?, 0)?;
    Some(dt.format("%a, %d %b %Y %H:%M:%S GMT").to_string())
}

/// Byte range of the URI in a name-addr: from the first `<` outside a quoted
/// display name (RFC 3261 §25.1) to the next `>`. `None` for an addr-spec.
fn uri_span(value: &str) -> Option<std::ops::Range<usize>> {
    let (mut quoted, mut escaped) = (false, false);
    let open = value.bytes().position(|b| {
        if quoted {
            quoted = escaped || b != b'"';
            escaped = !escaped && b == b'\\';
            return false;
        }
        quoted = b == b'"';
        b == b'<'
    })?;
    let start = open.checked_add(1)?;
    let len = value.get(start..)?.find('>')?;
    Some(start..start.checked_add(len)?)
}

/// URI inside a name-addr (or the bare addr-spec before header params);
/// empty when the value has an angle bracket but no `<URI>`.
fn uri_of(value: &str) -> &str {
    match uri_span(value) {
        Some(span) => value.get(span).unwrap_or(""),
        None if value.contains('<') => "",
        None => value.split(';').next().unwrap_or("").trim(),
    }
}

/// Canonical TNs from the request for `orig`/`dest` binding: the one
/// asserted caller ([`asserted_identity`]) for `orig`, Request-URI and To
/// for `dest`. Without a caller no PASSporT can pass; the reason is logged.
fn call_context(req: &SipRequest) -> CallContext {
    let orig = asserted_identity(&req.headers)
        .map(|(_, tn)| tn)
        .inspect_err(|why| {
            debug!(
                call_id = req.headers.call_id().unwrap_or(""),
                reason = why.as_str(),
                "Request asserts no caller number to verify"
            );
        })
        .ok();
    let mut ctx = CallContext {
        orig,
        ..CallContext::default()
    };
    if let Some(tn) = req.uri.user.as_deref().and_then(canonicalize_tn) {
        ctx.dest.push(tn);
    }
    if let Some(tn) = req
        .headers
        .get_value(&HeaderName::To)
        .and_then(|v| canonicalize_tn(uri_of(v)))
    {
        ctx.dest.push(tn);
    }
    ctx
}

/// Sets (or, with `None`, strips) `;verstat=` on the caller identity
/// (ATIS-1000074 §5.3.1): every P-Asserted-Identity when there is one (the
/// From, the SBC's own URI, is then left without verstat), else the From.
/// A passed verstat goes only on a value that carries `covered`, the number
/// the PASSporT covers; any other value is left without one. The value comes
/// from a fixed enum, so no request bytes reach the header.
///
/// ## NIST 800-53 Rev5: IA-9, SC-23
pub fn apply_verstat(
    headers: &mut Headers,
    verstat: Option<Verstat>,
    covered: Option<&TelephoneNumber>,
) {
    let mark = |value: &str| match verstat {
        Some(Verstat::Passed)
            if covered.is_none() || canonicalize_tn(uri_of(value)).as_ref() != covered =>
        {
            rewrite_verstat(value, None)
        }
        v => rewrite_verstat(value, v),
    };
    let has_pai = headers.contains(&HeaderName::PAssertedIdentity);
    for name in [HeaderName::From, HeaderName::PAssertedIdentity] {
        let values: Vec<String> = headers.get_all(&name).map(|h| h.value.clone()).collect();
        let rewritten: Vec<String> = if name == HeaderName::PAssertedIdentity {
            values.iter().flat_map(|v| each_value(v, mark)).collect()
        } else if has_pai {
            values.iter().map(|v| rewrite_verstat(v, None)).collect()
        } else {
            values.iter().map(|v| mark(v)).collect()
        };
        if rewritten == values {
            continue;
        }
        headers.remove(&name);
        for v in rewritten {
            headers.add(Header::new(name.clone(), v));
        }
    }
}

/// `mark` applied to each value of a comma-separated header (RFC 3261
/// §7.3.1). A header that cannot be split carries no known number: it stays
/// one value, without verstat.
fn each_value(header: &str, mark: impl Fn(&str) -> String) -> Vec<String> {
    split_list(header)
        .map(|v| v.map(&mark))
        .collect::<Result<_, _>>()
        .unwrap_or_else(|_| vec![rewrite_verstat(header, None)])
}

/// `value` with its URI's `verstat` parameter replaced by `verstat`, or
/// removed. One written as a header parameter is removed as well.
fn rewrite_verstat(value: &str, verstat: Option<Verstat>) -> String {
    let param = verstat.map_or_else(String::new, |v| format!(";verstat={}", v.as_param()));
    let span = uri_span(value);
    let parts = span.and_then(|s| {
        Some((
            value.get(..s.start)?,
            value.get(s.clone())?,
            value.get(s.end..)?,
        ))
    });
    if let Some((prefix, uri, suffix)) = parts {
        let uri = join_without_verstat(uri.split(';'));
        let suffix = without_verstat(suffix);
        return format!("{prefix}{uri}{param}{suffix}");
    }
    // addr-spec form: parameters after the URI belong to the header, so the
    // URI must be wrapped before adding a URI parameter.
    let value = without_verstat(value);
    if param.is_empty() {
        return value;
    }
    let (uri, params) = value.split_at(value.find(';').unwrap_or(value.len()));
    format!("<{}{param}>{params}", uri.trim())
}

/// `text`, header parameters, without its `;verstat` parameters. A semicolon
/// in a quoted string separates nothing (RFC 3261 §25.1); when a quote is not
/// closed every semicolon does, so that the quote hides no parameter.
fn without_verstat(text: &str) -> String {
    let (mut quoted, mut escaped) = (false, false);
    let parts: Vec<&str> = text
        .split(|c: char| {
            if quoted {
                quoted = escaped || c != '"';
                escaped = !escaped && c == '\\';
                return false;
            }
            quoted = c == '"';
            c == ';'
        })
        .collect();
    if quoted {
        return join_without_verstat(text.split(';'));
    }
    join_without_verstat(parts.into_iter())
}

/// The parameters `parts` joined again, without those named `verstat`. The
/// first part is not a parameter and is kept.
fn join_without_verstat<'a>(mut parts: impl Iterator<Item = &'a str>) -> String {
    let is_verstat = |p: &str| {
        p.split('=')
            .next()
            .is_some_and(|n| n.trim().eq_ignore_ascii_case("verstat"))
    };
    let mut out = parts.next().unwrap_or("").to_owned();
    for p in parts.filter(|p| !is_verstat(p)) {
        out.push(';');
        out.push_str(p);
    }
    out
}

/// The stricter inbound settings of `a` and `b`: verify on if either
/// verifies, strip on if either strips (`sign` is egress-only; `a`'s kept).
const fn strictest(a: TrunkStirConfig, b: TrunkStirConfig) -> TrunkStirConfig {
    TrunkStirConfig {
        sign: a.sign,
        verify: a.verify || b.verify,
        strip_inbound_identity: a.strip_inbound_identity || b.strip_inbound_identity,
    }
}

/// Ingress STIR settings by trunk source key (see
/// `StirService::trunk_by_source`). A key configured on two trunks of one
/// group takes the most restrictive settings (verify on if either verifies,
/// strip on if either strips) and is warned about: a trunk's Identity is
/// never relayed or left unverified because a sibling on the same address
/// and transport is trusted. A key in a later group replaces an earlier
/// group's, as the SIP-stack trunk map does.
///
/// ## NIST 800-53 Rev5: AC-4, SC-7, IA-9, CM-6
fn ingress_trunks(
    config: &SbcConfig,
) -> HashMap<crate::sip_stack::TrunkSourceKey, (String, String, TrunkStirConfig)> {
    let mut ingress: HashMap<crate::sip_stack::TrunkSourceKey, (String, String, TrunkStirConfig)> =
        HashMap::new();
    for g in &config.trunk_groups {
        for t in &g.trunks {
            for ip in crate::sip_stack::resolve_trunk_host_ips(&t.host) {
                let Some(key) = crate::sip_stack::config_trunk_key(ip, &t.protocol) else {
                    continue;
                };
                match ingress.get_mut(&key) {
                    Some((group, first, cfg)) if *group == g.id => {
                        let ours = t.stir_shaken;
                        let merged = strictest(*cfg, ours);
                        if cfg.verify != ours.verify
                            || cfg.strip_inbound_identity != ours.strip_inbound_identity
                        {
                            warn!(
                                trunk_group = %g.id,
                                trunk = %t.id,
                                other_trunk = %first,
                                transport = %key.transport(),
                                verify = merged.verify,
                                strip_inbound_identity = merged.strip_inbound_identity,
                                "Two trunks of one group share a host and protocol with different inbound STIR settings; using the most restrictive"
                            );
                        }
                        *cfg = merged;
                    }
                    _ => {
                        ingress.insert(key, (g.id.clone(), t.id.clone(), t.stir_shaken));
                    }
                }
            }
        }
    }
    ingress
}

/// Test fixtures: an rcgen STI PKI on disk and a config using it.
#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
pub mod test_support {
    use rcgen::{
        BasicConstraints, CertificateParams, CustomExtension, IsCa, KeyPair, PKCS_ECDSA_P256_SHA256,
    };

    /// Files written for one test.
    pub struct StiFiles {
        /// Keeps the directory alive.
        pub dir: tempfile::TempDir,
        /// Trust-anchor PEM.
        pub anchors: std::path::PathBuf,
        /// Signing key (0600).
        pub key: std::path::PathBuf,
        /// Signing certificate.
        pub cert: std::path::PathBuf,
    }

    /// PEM-encodes a DER certificate (RFC 7468).
    fn pem(der: &[u8]) -> String {
        const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut b64 = String::new();
        for chunk in der.chunks(3) {
            let n = chunk
                .iter()
                .enumerate()
                .fold(0u32, |acc, (i, &b)| acc | (u32::from(b) << (16 - 8 * i)));
            for i in 0..4 {
                if i <= chunk.len() {
                    b64.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    b64.push('=');
                }
            }
        }
        let mut out = String::from("-----BEGIN CERTIFICATE-----\n");
        for line in b64.as_bytes().chunks(64) {
            out.push_str(std::str::from_utf8(line).unwrap_or(""));
            out.push('\n');
        }
        out.push_str("-----END CERTIFICATE-----\n");
        out
    }

    /// Writes a CA + TNAuthList end-entity cert + key.
    pub fn sti_files() -> StiFiles {
        use std::os::unix::fs::PermissionsExt;
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let ee_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ee = CertificateParams::new(Vec::<String>::new()).unwrap();
        // TNAuthList { spc "1234" }
        ee.custom_extensions = vec![CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 5, 5, 7, 1, 26],
            vec![0x30, 8, 0xA0, 6, 0x16, 4, b'1', b'2', b'3', b'4'],
        )];
        let ee_cert = ee.signed_by(&ee_key, &ca_cert, &ca_key).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let anchors = dir.path().join("ca.pem");
        let key = dir.path().join("sti.key");
        let cert = dir.path().join("sti.pem");
        std::fs::write(&anchors, pem(ca_cert.der())).unwrap();
        std::fs::write(&key, ee_key.serialize_der()).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::write(&cert, pem(ee_cert.der())).unwrap();
        StiFiles {
            dir,
            anchors,
            key,
            cert,
        }
    }

    /// Builds the service with an empty-root TLS config (no network).
    pub fn service(config: &sbc_config::SbcConfig) -> super::StirService {
        super::StirService::build(config, || {
            uc_sti::fetch::HttpsFetcher::tls_config(rustls::RootCertStore::empty())
        })
        .unwrap()
        .unwrap()
    }

    /// Test double for the `x5u` fetch: serves `body` after `delay`.
    pub struct FakeSource {
        /// PEM chain served for every URL.
        pub body: String,
        /// Delay before answering.
        pub delay: std::time::Duration,
        /// Fetches started.
        pub calls: std::sync::atomic::AtomicUsize,
    }

    impl uc_sti::fetch::CertSource for FakeSource {
        fn fetch<'a>(
            &'a self,
            _url: &'a uc_sti::ssrf::X5uUrl,
            _timeout: std::time::Duration,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<uc_sti::fetch::Fetched, uc_sti::FetchError>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                tokio::time::sleep(self.delay).await;
                Ok(uc_sti::fetch::Fetched {
                    body: bytes::Bytes::from(self.body.clone()),
                    max_age_secs: None,
                })
            })
        }
    }

    /// [`service`] with the verify-side cache rebuilt over `source`, so the
    /// daemon path can reach a real chain without network or SSRF bypass.
    /// Test-only: reaches the private `verifying` field from this child
    /// module; production code is unchanged.
    pub fn service_with_source(
        config: &sbc_config::SbcConfig,
        source: std::sync::Arc<dyn uc_sti::fetch::CertSource>,
    ) -> super::StirService {
        let mut svc = service(config);
        let v = &config.stir_shaken.verification;
        if let Some(side) = svc.verifying.as_mut() {
            let anchors = std::sync::Arc::clone(side.cache.anchors());
            side.cache = uc_sti::cache::StiCertCache::new(
                uc_sti::cache::CacheConfig {
                    entries: v.cert_cache_entries,
                    ttl_secs: v.cert_cache_ttl_secs,
                    negative_ttl_secs: v.negative_cache_ttl_secs,
                    fetch_timeout: std::time::Duration::from_millis(v.cert_fetch_timeout_ms),
                    max_concurrent_fetches: v.max_concurrent_fetches,
                    allow_hosts: v.x5u_allow_hosts.clone(),
                    max_fetches_per_source: v.max_fetches_per_source,
                },
                source,
                anchors,
            );
        }
        svc
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn disabled_config_builds_nothing() {
        assert!(
            StirService::from_config(&SbcConfig::default())
                .unwrap()
                .is_none()
        );
    }

    /// POA&M-190: loud warning only when verification is on, a trunk
    /// verifies, and the allow-list is empty.
    #[test]
    fn allow_list_warning_only_for_open_verify() {
        let mut c = SbcConfig::default();
        c.stir_shaken.verification_enabled = true;
        assert!(allow_list_warning(&c).is_none(), "no verify trunk");
        c.trunk_groups.push(sbc_config::TrunkGroupConfig {
            id: "g".into(),
            name: String::new(),
            strategy: "priority".into(),
            trunks: vec![sbc_config::TrunkConfigSchema {
                id: "v".into(),
                host: "192.0.2.10".into(),
                stir_shaken: TrunkStirConfig {
                    verify: true,
                    ..TrunkStirConfig::default()
                },
                ..Default::default()
            }],
            zone: None,
            require_tls: false,
            trust_domain: true,
        });
        let msg = allow_list_warning(&c).unwrap();
        assert!(msg.contains("x5u_allow_hosts is EMPTY"), "{msg}");
        assert!(msg.contains("max_fetches_per_source=4"), "{msg}");
        c.stir_shaken.verification.x5u_allow_hosts = vec!["cr.example.com".into()];
        assert!(allow_list_warning(&c).is_none());
        c.stir_shaken.verification.x5u_allow_hosts.clear();
        c.stir_shaken.verification_enabled = false;
        assert!(allow_list_warning(&c).is_none());
    }

    #[test]
    fn bad_key_refuses_startup() {
        let f = test_support::sti_files();
        let mut c = SbcConfig::default();
        c.stir_shaken.signing_enabled = true;
        c.stir_shaken.signing.private_key_path = Some(f.cert.clone());
        c.stir_shaken.signing.certificate_path = Some(f.cert);
        c.stir_shaken.signing.certificate_url = Some("https://cert.example.com/a".into());
        assert!(StirService::from_config(&c).is_err());
    }

    #[test]
    fn sign_outbound_adds_identity_on_sign_trunks_only() {
        let f = test_support::sti_files();
        let mut c = SbcConfig::default();
        c.stir_shaken.signing_enabled = true;
        c.stir_shaken.signing.private_key_path = Some(f.key.clone());
        c.stir_shaken.signing.certificate_path = Some(f.cert);
        c.stir_shaken.signing.certificate_url = Some("https://cert.example.com/a.pem".into());
        c.trunk_groups.push(sbc_config::TrunkGroupConfig {
            id: "g".into(),
            name: String::new(),
            strategy: "priority".into(),
            trunks: vec![
                sbc_config::TrunkConfigSchema {
                    id: "signed".into(),
                    host: "192.0.2.10".into(),
                    stir_shaken: TrunkStirConfig {
                        sign: true,
                        ..TrunkStirConfig::default()
                    },
                    ..Default::default()
                },
                sbc_config::TrunkConfigSchema {
                    id: "plain".into(),
                    host: "192.0.2.11".into(),
                    ..Default::default()
                },
            ],
            zone: None,
            require_tls: false,
            trust_domain: true,
        });
        let svc = test_support::service(&c);
        let ctx = |trunk| SignCtx {
            egress_trunk: trunk,
            source_trunk: None,
            source_realm: None,
            authenticated: false,
            assigned_tn: None,
            call_id: "c1",
        };
        let mut h = Headers::new();
        h.add(Header::new(HeaderName::From, "<sip:sbc@sbc.test>;tag=1"));
        h.add(Header::new(
            HeaderName::PAssertedIdentity,
            "<sip:+12025550100@sbc.test;user=phone>",
        ));
        // A relayed, skewed A-leg Date is replaced by one matching iat.
        h.add(Header::new(
            HeaderName::Date,
            "Sun, 06 Nov 1994 08:49:37 GMT",
        ));
        assert_eq!(
            svc.sign_outbound(&mut h, "+12025550101", &ctx("signed")),
            Some(Attestation::Gateway)
        );
        let id = h.get_value(&HeaderName::Identity).unwrap().to_owned();
        let p = Verifier::default().prepare([id.as_str()]).unwrap().unwrap();
        assert_eq!(p.passport.claims.orig.as_str(), "12025550100");
        assert_eq!(p.passport.claims.dest[0].as_str(), "12025550101");
        assert_eq!(svc.metrics.sign_ok.load(Ordering::Relaxed), 1);
        // RFC 8224 §4.1: Date corresponds to iat (one Date header).
        assert_eq!(h.get_all(&HeaderName::Date).count(), 1);
        assert_eq!(
            h.get_value(&HeaderName::Date).map(str::to_owned),
            sip_date(p.passport.claims.iat)
        );

        let mut h2 = Headers::new();
        h2.add(Header::new(HeaderName::From, "<sip:sbc@sbc.test>;tag=1"));
        assert_eq!(
            svc.sign_outbound(&mut h2, "+12025550101", &ctx("plain")),
            None
        );
        // From user is not a TN: signing fails closed (unsigned, audited).
        assert_eq!(
            svc.sign_outbound(&mut h2, "+12025550101", &ctx("signed")),
            None
        );
        assert!(!h2.contains(&HeaderName::Identity));
        assert_eq!(svc.metrics.sign_failed.load(Ordering::Relaxed), 1);
    }

    fn signing_config(f: &test_support::StiFiles) -> SbcConfig {
        let mut c = SbcConfig::default();
        c.stir_shaken.signing_enabled = true;
        c.stir_shaken.signing.private_key_path = Some(f.key.clone());
        c.stir_shaken.signing.certificate_path = Some(f.cert.clone());
        c.stir_shaken.signing.certificate_url = Some("https://cert.example.com/a.pem".into());
        c.trunk_groups.push(sbc_config::TrunkGroupConfig {
            id: "g".into(),
            name: String::new(),
            strategy: "priority".into(),
            trunks: vec![sbc_config::TrunkConfigSchema {
                id: "signed".into(),
                host: "192.0.2.10".into(),
                stir_shaken: TrunkStirConfig {
                    sign: true,
                    ..TrunkStirConfig::default()
                },
                ..Default::default()
            }],
            zone: None,
            require_tls: false,
            trust_domain: true,
        });
        c
    }

    // NIST 800-53 Rev5: AC-4, CM-3
    /// An ingress trunk's STIR settings apply only while its source address
    /// is still a trunk of the group they were configured for.
    #[tokio::test]
    async fn inbound_settings_follow_current_trunk_group() {
        let f = test_support::sti_files();
        let mut c = signing_config(&f);
        c.trunk_groups[0].trunks[0]
            .stir_shaken
            .strip_inbound_identity = false;
        let svc = test_support::service(&c);
        let uri: proto_sip::uri::SipUri = "sip:+12025550100@sbc.test".parse().unwrap();
        let mut req = SipRequest::new(proto_sip::Method::Invite, uri);
        req.headers.add(Header::new(
            HeaderName::Identity,
            "e30.e30.sig;info=<https://x/a.pem>",
        ));
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let key = crate::sip_stack::config_trunk_key(ip, "udp");
        let at = |group| key.map(|k| (k, group));

        let same = svc.inbound(&req, ip, at("g"), "c1").await;
        assert_eq!(same.passthrough_identity.len(), 1, "configured group");
        let moved = svc.inbound(&req, ip, at("other"), "c2").await;
        assert!(
            moved.passthrough_identity.is_empty(),
            "moved to another group"
        );
        let removed = svc.inbound(&req, ip, None, "c3").await;
        assert!(removed.passthrough_identity.is_empty(), "no longer a trunk");
    }

    /// A verification-only config whose groups are `(group id, [(trunk id,
    /// protocol, verify, strip)])`, every trunk on host 192.0.2.20.
    fn shared_host_config(
        f: &test_support::StiFiles,
        groups: &[(&str, &[(&str, &str, bool, bool)])],
    ) -> SbcConfig {
        let mut c = SbcConfig::default();
        c.stir_shaken.verification_enabled = true;
        c.stir_shaken.verification.trust_anchors_path = Some(f.anchors.clone());
        for (gid, trunks) in groups {
            c.trunk_groups.push(sbc_config::TrunkGroupConfig {
                id: (*gid).into(),
                name: String::new(),
                strategy: "priority".into(),
                trunks: trunks
                    .iter()
                    .map(|(id, proto, verify, strip)| sbc_config::TrunkConfigSchema {
                        id: (*id).into(),
                        host: "192.0.2.20".into(),
                        protocol: (*proto).into(),
                        stir_shaken: TrunkStirConfig {
                            sign: false,
                            verify: *verify,
                            strip_inbound_identity: *strip,
                        },
                        ..Default::default()
                    })
                    .collect(),
                zone: None,
                require_tls: false,
                trust_domain: true,
            });
        }
        c
    }

    fn invite_with(identity: Option<&str>) -> SipRequest {
        let uri: proto_sip::uri::SipUri = "sip:+12025550100@sbc.test".parse().unwrap();
        let mut req = SipRequest::new(proto_sip::Method::Invite, uri);
        if let Some(id) = identity {
            req.headers.add(Header::new(HeaderName::Identity, id));
        }
        req
    }

    fn shared_key(proto: &str) -> crate::sip_stack::TrunkSourceKey {
        crate::sip_stack::config_trunk_key("192.0.2.20".parse().unwrap(), proto).unwrap()
    }

    // NIST 800-53 Rev5: AC-4, SC-7, IA-9 (SEC-001 / RFC-3)
    /// (a) One group, one host: `c-udp` verifies and strips, `c-tls` is
    /// trusted (passthrough). A UDP INVITE gets c-udp's settings: its
    /// Identity is verified and never relayed; TLS gets c-tls's.
    #[tokio::test]
    async fn inbound_settings_follow_trunk_transport_in_one_group() {
        let f = test_support::sti_files();
        let c = shared_host_config(
            &f,
            &[(
                "g",
                &[("c-udp", "udp", true, true), ("c-tls", "tls", false, false)],
            )],
        );
        let svc = test_support::service(&c);
        let ip: IpAddr = "192.0.2.20".parse().unwrap();
        let req = invite_with(Some("e30.e30.sig;info=<https://x/a.pem>"));
        let udp = svc
            .inbound(&req, ip, Some((shared_key("udp"), "g")), "c1")
            .await;
        assert!(
            udp.passthrough_identity.is_empty(),
            "UDP Identity not relayed"
        );
        assert!(udp.cdr_verstat.is_some(), "UDP Identity verified");
        let tls = svc
            .inbound(&req, ip, Some((shared_key("tls"), "g")), "c2")
            .await;
        assert_eq!(tls.passthrough_identity.len(), 1, "TLS trunk is trusted");
        assert!(tls.cdr_verstat.is_none(), "TLS trunk does not verify");
    }

    // NIST 800-53 Rev5: AC-4, SC-7, IA-9 (SEC-001 / RFC-3)
    /// (b) Two groups on one host: UDP group `ga` verifies, TLS group `gb`
    /// does not. With `require_identity`, a UDP INVITE without Identity is
    /// rejected under ga's policy (never skipped because gb's entry won).
    #[tokio::test]
    async fn inbound_two_groups_on_one_host_keep_their_policy() {
        let f = test_support::sti_files();
        let mut c = shared_host_config(
            &f,
            &[
                ("ga", &[("a-udp", "udp", true, true)]),
                ("gb", &[("b-tls", "tls", false, true)]),
            ],
        );
        c.stir_shaken.verification.require_identity = true;
        let svc = test_support::service(&c);
        let ip: IpAddr = "192.0.2.20".parse().unwrap();
        let req = invite_with(None);
        let udp = svc
            .inbound(&req, ip, Some((shared_key("udp"), "ga")), "c1")
            .await;
        assert_eq!(udp.reject, Some(FailureReason::Missing));
        let tls = svc
            .inbound(&req, ip, Some((shared_key("tls"), "gb")), "c2")
            .await;
        assert_eq!(tls.reject, None, "gb does not verify");
        // A mismatched group never borrows another group's entry.
        let wrong = svc
            .inbound(&req, ip, Some((shared_key("udp"), "gb")), "c3")
            .await;
        assert_eq!(wrong.reject, None);
    }

    // NIST 800-53 Rev5: IA-9, SC-7 (SR-36, POA&M-511)
    /// With `require_identity`, an INVITE whose only Identity values are
    /// non-SHAKEN (`ppt=div`, or a token whose header names another ppt) is
    /// rejected as Missing (428), never passed as No-TN-Validation. Without
    /// `require_identity` it stays No-TN-Validation.
    #[tokio::test]
    async fn require_identity_rejects_non_shaken_only_identity() {
        let f = test_support::sti_files();
        let mut c = shared_host_config(&f, &[("ga", &[("a-udp", "udp", true, true)])]);
        c.stir_shaken.verification.require_identity = true;
        let svc = test_support::service(&c);
        let ip: IpAddr = "192.0.2.20".parse().unwrap();
        for id in [
            "a.b.c;info=<https://x/c>;ppt=div",
            // ppt "div" in the PASSporT header, no ppt param.
            "eyJhbGciOiJFUzI1NiIsInBwdCI6ImRpdiIsInR5cCI6InBhc3Nwb3J0IiwieDV1IjoiaHR0cHM6Ly94L2MifQ.e30.sig;info=<https://x/c>",
        ] {
            let req = invite_with(Some(id));
            let r = svc
                .inbound(&req, ip, Some((shared_key("udp"), "ga")), "c1")
                .await;
            assert_eq!(r.reject, Some(FailureReason::Missing), "{id}");
            assert_eq!(r.cdr_verstat, Some(Verstat::Failed), "{id}");
        }
        c.stir_shaken.verification.require_identity = false;
        let svc = test_support::service(&c);
        let req = invite_with(Some("a.b.c;info=<https://x/c>;ppt=div"));
        let r = svc
            .inbound(&req, ip, Some((shared_key("udp"), "ga")), "c2")
            .await;
        assert_eq!(r.reject, None);
        assert_eq!(r.cdr_verstat, Some(Verstat::NoValidation));
    }

    // NIST 800-53 Rev5: AC-4, SC-7, IA-9 (SEC-005)
    /// Exact-key miss: fall back to the same group on the same address
    /// (strictest wins), never to another group's entry.
    #[tokio::test]
    async fn inbound_miss_falls_back_within_group_only() {
        let f = test_support::sti_files();
        let mut c = shared_host_config(
            &f,
            &[
                ("ga", &[("a-udp", "udp", true, true)]),
                ("gb", &[("b-tls", "tls", false, false)]),
            ],
        );
        c.stir_shaken.verification.require_identity = true;
        let svc = test_support::service(&c);
        let ip: IpAddr = "192.0.2.20".parse().unwrap();
        let req = invite_with(None);
        // ga resynced to TCP: ga's UDP entry applies (verify, require).
        let ga = svc
            .inbound(&req, ip, Some((shared_key("tcp"), "ga")), "c1")
            .await;
        assert_eq!(ga.reject, Some(FailureReason::Missing));
        // gb on TCP: gb's own TLS entry (no verify); ga's is never borrowed.
        let gb = svc
            .inbound(&req, ip, Some((shared_key("tcp"), "gb")), "c2")
            .await;
        assert_eq!(gb.reject, None);
        // gb's TLS entry is passthrough (strip off), but a fallback hit
        // always strips: a TCP Identity is not relayed (SEC-R2-2). The exact
        // TLS key still relays.
        let signed = invite_with(Some("e30.e30.sig;info=<https://x/a.pem>"));
        let gb_tcp = svc
            .inbound(&signed, ip, Some((shared_key("tcp"), "gb")), "c4")
            .await;
        assert!(
            gb_tcp.passthrough_identity.is_empty(),
            "fallback never relays"
        );
        let gb_tls = svc
            .inbound(&signed, ip, Some((shared_key("tls"), "gb")), "c5")
            .await;
        assert_eq!(gb_tls.passthrough_identity.len(), 1, "exact key relays");
        // A group with no entry on this address: nothing.
        let gc = svc
            .inbound(&req, ip, Some((shared_key("tcp"), "gc")), "c3")
            .await;
        assert_eq!(gc.reject, None);
        assert!(gc.cdr_verstat.is_none(), "no settings applied");
    }

    /// Two trunks of one group on one host and protocol with different
    /// settings: the most restrictive (verify on, strip on) is used.
    #[tokio::test]
    async fn inbound_same_key_in_one_group_takes_most_restrictive() {
        let f = test_support::sti_files();
        let c = shared_host_config(
            &f,
            &[(
                "g",
                &[("open", "udp", false, false), ("strict", "udp", true, true)],
            )],
        );
        let svc = test_support::service(&c);
        let (_, _, cfg) = svc.trunk_by_source.get(&shared_key("udp")).unwrap();
        assert!(cfg.verify && cfg.strip_inbound_identity, "{cfg:?}");
        let req = invite_with(Some("e30.e30.sig;info=<https://x/a.pem>"));
        let out = svc
            .inbound(
                &req,
                "192.0.2.20".parse().unwrap(),
                Some((shared_key("udp"), "g")),
                "c1",
            )
            .await;
        assert!(
            out.passthrough_identity.is_empty(),
            "stricter sibling strips"
        );
        assert!(out.cdr_verstat.is_some(), "stricter sibling verifies");
    }

    fn sign_failures(events: &[uc_audit::AuditEvent]) -> Vec<(String, String, u64)> {
        events
            .iter()
            .filter_map(|e| match e {
                uc_audit::AuditEvent::StirSignFailure(f) => {
                    Some((f.trunk.clone(), f.reason.clone(), f.count))
                }
                _ => None,
            })
            .collect()
    }

    /// NIST-003/NIST-009: sign failures are audited once per (egress trunk,
    /// reason) per window, and the suppressed count is flushed afterwards.
    #[test]
    fn sign_failures_are_aggregated_and_flushed() {
        let f = test_support::sti_files();
        let svc = test_support::service(&signing_config(&f));
        let cap = uc_audit::capture::start();
        let ctx = SignCtx {
            egress_trunk: "signed",
            source_trunk: None,
            source_realm: None,
            authenticated: false,
            assigned_tn: None,
            call_id: "c1",
        };
        for _ in 0..5 {
            let mut h = Headers::new();
            h.add(Header::new(HeaderName::From, "<sip:sbc@sbc.test>;tag=1"));
            assert_eq!(svc.sign_outbound(&mut h, "+12025550101", &ctx), None);
        }
        assert_eq!(svc.metrics.sign_failed.load(Ordering::Relaxed), 5);
        assert_eq!(
            sign_failures(&cap.events()),
            vec![("signed".to_owned(), "bad-number".to_owned(), 1)]
        );
        svc.flush_audit(Instant::now() + AUDIT_WINDOW + Duration::from_secs(1));
        assert_eq!(
            sign_failures(&cap.events()),
            vec![
                ("signed".to_owned(), "bad-number".to_owned(), 1),
                ("signed".to_owned(), "bad-number".to_owned(), 4),
            ]
        );
        assert_eq!(svc.audit_events_dropped(), 0);
    }

    /// NIST-012: drops past the aggregation cap raise one warn + audit
    /// event per flush with the delta since the last one; NIST-013: the
    /// flushed sign event names the latest suppressed Call-ID hash.
    #[test]
    fn dropped_audit_events_are_reported_per_flush() {
        let f = test_support::sti_files();
        let svc = test_support::service(&signing_config(&f));
        let cap = uc_audit::capture::start();
        let now = Instant::now();
        for i in 0..uc_sti::aggregate::MAX_KEYS + 3 {
            let _ = svc.sign_agg.record(&format!("t{i}"), "x", now);
        }
        assert_eq!(svc.audit_events_dropped(), 3);
        let dropped = |events: &[uc_audit::AuditEvent]| -> Vec<(u64, u64)> {
            events
                .iter()
                .filter_map(|e| match e {
                    uc_audit::AuditEvent::StirAuditEventsDropped(d) => Some((d.count, d.total)),
                    _ => None,
                })
                .collect()
        };
        svc.flush_audit(now);
        assert_eq!(dropped(&cap.events()), vec![(3, 3)]);
        // Nothing new: no second report.
        svc.flush_audit(now);
        assert_eq!(dropped(&cap.events()), vec![(3, 3)]);
        let _ = svc
            .sign_agg
            .record("late", "x", now + Duration::from_millis(1));
        svc.flush_audit(now);
        assert_eq!(dropped(&cap.events()), vec![(3, 3), (1, 4)]);

        let ctx = |call_id| SignCtx {
            egress_trunk: "signed",
            source_trunk: None,
            source_realm: None,
            authenticated: false,
            assigned_tn: None,
            call_id,
        };
        let svc = test_support::service(&signing_config(&f));
        for id in ["first", "second", "last"] {
            let mut h = Headers::new();
            h.add(Header::new(HeaderName::From, "<sip:sbc@sbc.test>;tag=1"));
            let _ = svc.sign_outbound(&mut h, "+12025550101", &ctx(id));
        }
        svc.flush_audit(Instant::now() + AUDIT_WINDOW + Duration::from_secs(1));
        let last = cap.events().into_iter().rev().find_map(|e| match e {
            uc_audit::AuditEvent::StirSignFailure(f) => Some(f),
            _ => None,
        });
        let last = last.unwrap();
        assert_eq!(last.count, 2);
        assert_eq!(last.call_id_hash, CallIdHash::of("last").as_str());
    }

    /// SEC-001: only a number provisioned for the caller's own registration
    /// is attested A; another owned number from an authenticated caller is B.
    #[test]
    fn full_attestation_needs_assigned_tn() {
        let f = test_support::sti_files();
        let mut c = signing_config(&f);
        c.stir_shaken.attestation.owned_numbers = vec!["+1202555*".into()];
        let svc = test_support::service(&c);
        let mine = canonicalize_tn("+12025550100").unwrap();
        let sign = |pai: &str, assigned: Option<&proto_stir_shaken::TelephoneNumber>| {
            let mut h = Headers::new();
            h.add(Header::new(HeaderName::From, "<sip:sbc@sbc.test>;tag=1"));
            h.add(Header::new(HeaderName::PAssertedIdentity, pai));
            svc.sign_outbound(
                &mut h,
                "+13015550100",
                &SignCtx {
                    egress_trunk: "signed",
                    source_trunk: None,
                    source_realm: None,
                    authenticated: true,
                    assigned_tn: assigned,
                    call_id: "c",
                },
            )
        };
        let own = "<sip:+12025550100@sbc.test;user=phone>";
        let other = "<sip:+12025550199@sbc.test;user=phone>";
        assert_eq!(sign(own, Some(&mine)), Some(Attestation::Full));
        assert_eq!(sign(other, Some(&mine)), Some(Attestation::Partial));
        assert_eq!(sign(own, None), Some(Attestation::Partial));
    }

    /// PERF-002/SEC-003/NIST-009: an unchanged bundle neither audits nor
    /// clears the cache; a changed one audits, swaps and bumps the cache
    /// generation.
    #[tokio::test]
    async fn anchor_reload_skips_unchanged_and_audits_change() {
        let f = test_support::sti_files();
        let mut c = SbcConfig::default();
        c.stir_shaken.verification_enabled = true;
        c.stir_shaken.verification.trust_anchors_path = Some(f.anchors.clone());
        let svc = test_support::service(&c);
        let cache = Arc::clone(&svc.verifying.as_ref().unwrap().cache);
        let cap = uc_audit::capture::start();
        let reloads = |events: &[uc_audit::AuditEvent]| {
            events
                .iter()
                .filter(|e| matches!(e, uc_audit::AuditEvent::StirTrustAnchorsReloaded(_)))
                .count()
        };
        let g0 = cache.generation();
        svc.reload_anchors().await;
        assert_eq!(reloads(&cap.events()), 0, "unchanged: no audit");
        assert_eq!(cache.generation(), g0, "unchanged: cache kept");

        let other = test_support::sti_files();
        std::fs::copy(&other.anchors, &f.anchors).unwrap();
        svc.reload_anchors().await;
        assert_eq!(reloads(&cap.events()), 1);
        assert_eq!(cache.generation(), g0 + 1);
        let sha = uc_sti::anchors::load_anchors(&other.anchors)
            .unwrap()
            .sha384;
        assert_eq!(cache.anchors().current().sha384, sha);
    }

    #[test]
    fn sip_date_is_rfc1123() {
        assert_eq!(
            sip_date(784_111_777).as_deref(),
            Some("Sun, 06 Nov 1994 08:49:37 GMT")
        );
    }

    #[test]
    fn verstat_rewrite() {
        assert_eq!(
            rewrite_verstat("<sip:+12025550100@h>;tag=1", Some(Verstat::Passed)),
            "<sip:+12025550100@h;verstat=TN-Validation-Passed>;tag=1"
        );
        assert_eq!(
            rewrite_verstat(
                "\"A\" <sip:+1@h;user=phone;verstat=TN-Validation-Passed>;tag=1",
                Some(Verstat::Failed)
            ),
            "\"A\" <sip:+1@h;user=phone;verstat=TN-Validation-Failed>;tag=1"
        );
        assert_eq!(
            rewrite_verstat("<sip:+1@h;verstat=TN-Validation-Passed>", None),
            "<sip:+1@h>"
        );
        assert_eq!(
            rewrite_verstat("sip:+1@h;tag=9", Some(Verstat::NoValidation)),
            "<sip:+1@h;verstat=No-TN-Validation>;tag=9"
        );
        assert_eq!(rewrite_verstat("sip:+1@h;tag=9", None), "sip:+1@h;tag=9");
        for value in [
            "<sip:+1@h>;verstat=TN-Validation-Passed;tag=9",
            "<sip:+1@h;VERSTAT = TN-Validation-Passed;verstat>;tag=9",
        ] {
            assert_eq!(rewrite_verstat(value, None), "<sip:+1@h>;tag=9");
        }
    }

    /// RFC 3261 §25.1: a semicolon inside a quoted string separates no
    /// parameters. A quote that is not closed hides none.
    #[test]
    fn verstat_removal_keeps_quoted_parameter_values() {
        for (value, want) in [
            (
                "<sip:+1@h>;x=\"a;verstat=b;c\";verstat=No-TN-Validation;tag=9",
                "<sip:+1@h>;x=\"a;verstat=b;c\";tag=9",
            ),
            (
                "<sip:+1@h>;x=\"a\\\";verstat=b\";verstat=\"c;d\";tag=9",
                "<sip:+1@h>;x=\"a\\\";verstat=b\";tag=9",
            ),
            (
                "sip:+1@h;x=\"a;verstat=b\";verstat=c",
                "sip:+1@h;x=\"a;verstat=b\"",
            ),
            ("<sip:+1@h>;x=\"a;verstat=b;tag=9", "<sip:+1@h>;x=\"a;tag=9"),
        ] {
            assert_eq!(rewrite_verstat(value, None), want, "{value}");
        }
    }

    #[test]
    fn apply_to_headers() {
        let mut h = Headers::new();
        h.add(Header::new(HeaderName::From, "<sip:sbc@h>;tag=1"));
        h.add(Header::new(
            HeaderName::PAssertedIdentity,
            "<tel:+12025550100;verstat=TN-Validation-Passed>",
        ));
        apply_verstat(&mut h, Some(Verstat::Failed), None);
        // PAI present: verstat on the PAI only; From stays the SBC URI.
        assert_eq!(h.get_value(&HeaderName::From), Some("<sip:sbc@h>;tag=1"));
        assert_eq!(
            h.get_value(&HeaderName::PAssertedIdentity),
            Some("<tel:+12025550100;verstat=TN-Validation-Failed>")
        );
        let mut f = Headers::new();
        f.add(Header::new(HeaderName::From, "<sip:sbc@h>;tag=1"));
        let covered = canonicalize_tn("tel:+12025550100").unwrap();
        // The SBC's own From carries no number: it is never marked passed.
        apply_verstat(&mut f, Some(Verstat::Passed), Some(&covered));
        assert_eq!(f.get_value(&HeaderName::From), Some("<sip:sbc@h>;tag=1"));
        apply_verstat(&mut f, Some(Verstat::Failed), None);
        assert_eq!(
            f.get_value(&HeaderName::From),
            Some("<sip:sbc@h;verstat=TN-Validation-Failed>;tag=1")
        );
    }

    /// A passed verstat goes on the values that carry the covered number,
    /// and any verstat the others came with is removed.
    #[test]
    fn passed_verstat_needs_the_covered_number() {
        let covered = canonicalize_tn("tel:+12025550100").unwrap();
        let list =
            "\"A, <B>\" <sip:+12025550100@h>, <sip:+12025550111@h;verstat=TN-Validation-Passed>";
        let with = |covered: Option<&TelephoneNumber>| {
            let mut h = Headers::new();
            h.add(Header::new(HeaderName::PAssertedIdentity, list));
            apply_verstat(&mut h, Some(Verstat::Passed), covered);
            h.get_all(&HeaderName::PAssertedIdentity)
                .map(|h| h.value.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            with(Some(&covered)),
            [
                "\"A, <B>\" <sip:+12025550100@h;verstat=TN-Validation-Passed>",
                "<sip:+12025550111@h>"
            ]
        );
        assert_eq!(
            with(None),
            ["\"A, <B>\" <sip:+12025550100@h>", "<sip:+12025550111@h>"]
        );
        // A header that cannot be split is never marked.
        let mut h = Headers::new();
        h.add(Header::new(
            HeaderName::PAssertedIdentity,
            "\"open <sip:+12025550100@h;verstat=TN-Validation-Passed>",
        ));
        apply_verstat(&mut h, Some(Verstat::Passed), Some(&covered));
        let value = h.get_value(&HeaderName::PAssertedIdentity).unwrap();
        assert!(!value.contains("verstat"), "{value}");
    }

    /// RFC 3261 §25.1: the URI is in the first angle brackets outside the
    /// quoted display name.
    #[test]
    fn uri_of_skips_a_quoted_display_name() {
        for (value, uri) in [
            ("\"<sip:+1@x>\" <sip:+2@h>;tag=1", "sip:+2@h"),
            ("\"a\\\"<sip:+1@x>\" <sip:+2@h>", "sip:+2@h"),
            ("sip:+2@h;tag=1", "sip:+2@h"),
            ("<sip:+2@h", ""),
            ("\"<sip:+1@x>\"", ""),
            ("", ""),
        ] {
            assert_eq!(uri_of(value), uri, "{value}");
        }
    }

    /// Verification and the caller asserted on the B-leg use one number.
    #[test]
    fn verified_caller_is_the_asserted_caller() {
        let p = "P-Asserted-Identity";
        for (headers, user) in [
            (vec![("From", "<sip:+12025550111@h>")], Some("+12025550111")),
            (
                vec![
                    ("From", "<sip:+12025550111@h>"),
                    (p, "<sip:desk@h>, <sip:+12025550100@h>"),
                ],
                Some("+12025550100"),
            ),
            (
                vec![
                    ("From", "<sip:+12025550111@h>"),
                    (p, "<sip:desk@h>"),
                    (p, "<sip:+12025550122@h>, <sip:+12025550100@h>"),
                ],
                Some("+12025550122"),
            ),
            // RFC 8224 §8.1: labelled by a tel URI, `user=phone` or `+`.
            (
                vec![
                    ("From", "<sip:+12025550111@h>"),
                    (p, "<sip:1001@h>, <TEL:+1-202-555-0100>"),
                ],
                Some("+12025550100"),
            ),
            (
                vec![
                    ("From", "<sip:+12025550111@h>"),
                    (p, "<sip:1001@h>"),
                    (p, "<SIPS:+12025550100@h:5061;User=Phone?x=y>;q=1"),
                ],
                Some("+12025550100"),
            ),
            // RFC 3966 §5.1.4, §5.1.5: a global number before a local one,
            // in either order.
            (
                vec![(p, "<sip:2025550100@h;user=phone>, <tel:+12025550100>")],
                Some("+12025550100"),
            ),
            (
                vec![(p, "<sip:+12025550100@h>, <tel:1001;phone-context=h>")],
                Some("+12025550100"),
            ),
            (
                vec![(p, "<tel:1001;phone-context=h>, <sip:+12025550100@h>")],
                Some("+12025550100"),
            ),
            // Without one, a labelled number before bare digits.
            (
                vec![(p, "<sip:1001@h>, <sip:2025550100@h;user=phone>")],
                Some("2025550100"),
            ),
            // Digits without a label count when no other value has one.
            (
                vec![
                    ("From", "<sip:+12025550111@h>"),
                    (p, "<sip:desk@h>, <sip:1002@h;x=user=phone>"),
                    (p, "<sip:1001@h>"),
                ],
                Some("1002"),
            ),
            // An unreadable value, before or after the labelled one.
            (
                vec![("From", "<sip:+12025550111@h>"), (p, "<sip:+1202@h")],
                None,
            ),
            (vec![(p, "<sip:+1202@h"), (p, "<tel:+12025550100>")], None),
            (vec![(p, "<tel:+12025550100>"), (p, "<sip:+1202@h")], None),
            (vec![(p, "<tel:+12025550100>, \"<x>\"")], None),
            (vec![("From", "<sip:alice@h>")], None),
        ] {
            let mut req = SipRequest::new(
                proto_sip::Method::Invite,
                proto_sip::uri::SipUri::new("sbc.test"),
            );
            for (name, value) in &headers {
                let name = if *name == p {
                    HeaderName::PAssertedIdentity
                } else {
                    HeaderName::From
                };
                req.headers.add(Header::new(name, *value));
            }
            let orig = call_context(&req).orig;
            assert_eq!(
                orig.as_ref().map(TelephoneNumber::as_str),
                user.map(|u| u.trim_start_matches('+')),
                "{headers:?}"
            );
            assert_eq!(
                caller_identity(&req.headers, true, None, "sbc.test"),
                user.map(|u| format!("<sip:{u}@sbc.test;user=phone>")),
                "{headers:?}"
            );
        }
    }

    #[test]
    fn caller_identity_honours_trust_domain() {
        let mut h = Headers::new();
        h.add(Header::new(
            HeaderName::From,
            "<sip:+12025550199@pbx>;tag=1",
        ));
        h.add(Header::new(
            HeaderName::PAssertedIdentity,
            "\"x\" <sip:+1 (202) 555-0100@pbx;user=phone>",
        ));
        // Trusted peer: PAI wins, rebuilt on the SBC domain.
        assert_eq!(
            caller_identity(&h, true, None, "sbc.test").as_deref(),
            Some("<sip:+12025550100@sbc.test;user=phone>")
        );
        // Bound endpoint (not a trust-domain peer): PAI and From ignored,
        // only the number provisioned for its registration is asserted.
        assert_eq!(
            caller_identity(&h, false, Some("+12025550123"), "sbc.test").as_deref(),
            Some("<sip:+12025550123@sbc.test;user=phone>")
        );
        // Unbound endpoint: nothing asserted, whatever its PAI/From say.
        assert_eq!(caller_identity(&h, false, None, "sbc.test"), None);
        // Non-TN users are not asserted; injection attempts never parse.
        let mut bad = Headers::new();
        bad.add(Header::new(HeaderName::From, "<sip:alice@pbx>;tag=1"));
        bad.add(Header::new(
            HeaderName::PAssertedIdentity,
            "<sip:+1202\r\nX: y@pbx>",
        ));
        assert_eq!(caller_identity(&bad, true, Some("alice"), "sbc.test"), None);
        let mut tel = Headers::new();
        tel.add(Header::new(
            HeaderName::PAssertedIdentity,
            "<tel:2025550100>",
        ));
        assert_eq!(
            caller_identity(&tel, true, None, "d").as_deref(),
            Some("<sip:2025550100@d;user=phone>")
        );
    }

    #[test]
    fn uri_and_context() {
        assert_eq!(uri_of("\"x\" <sip:+1@h>;tag=1"), "sip:+1@h");
        assert_eq!(uri_of("sip:+1@h;tag=1"), "sip:+1@h");
        let h = CallIdHash::of("abc");
        assert_eq!(h.as_str().len(), 16);
        assert!(h.as_str().bytes().all(|b| b.is_ascii_hexdigit()));
        // Same digest prefix as before the stack buffer (sha384("abc")).
        assert_eq!(h.as_str(), "cb00753f45a35e8b");
    }
}
