//! Refused registrations, and periodic eviction of expired registrations.
//!
//! A REGISTER evicts expired bindings itself, a bounded number each time.
//! This pass covers what no REGISTER reaches: AORs that never return, and a
//! node that gets no REGISTER at all. The SIP stack keeps two tables, the
//! registrar's and the in-process location service that routing reads.
//!
//! ## NIST 800-53 Rev5: SC-5 (Denial-of-Service Protection), AU-2, AU-12
//!
//! ## RFC 3261 §10.3

use super::{
    ProcessResult, REGISTRATION_CAPACITY_RETRY_AFTER_SECS, SipStack, audit, client_of,
    create_response_from_request,
};
use crate::flow::Flow;
use crate::signaling_audit::{REGISTER_CONTACTS_LOG, audit_field};
use proto_sip::message::SipRequest;
use proto_sip::{HeaderName, SipMessage, StatusCode};
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};
use tracing::warn;
use uc_types::address::SbcSocketAddr;

/// Time between two passes.
pub const EVICTION_INTERVAL: Duration = Duration::from_secs(1);

/// AORs evicted from one table in one pass. A backlog larger than this
/// takes several passes, so a pass never holds a lock for long.
const MAX_EVICTED_AORS_PER_PASS: usize = 512;

/// The identity a refused REGISTER is audited under, unless the record names
/// the token subject: the AOR once digest or a token verified the request,
/// otherwise `unauthenticated:<aor>`, since anyone may write that To header.
///
/// ## NIST 800-53 Rev5: AU-3
pub(super) fn registrant_identity(authenticated: bool, aor: &str) -> String {
    if authenticated {
        aor.to_string()
    } else {
        format!("unauthenticated:{aor}")
    }
}

impl SipStack {
    /// Refuses a REGISTER that would add bindings past
    /// `general.max_registrations` with 503 and `Retry-After`, audited.
    /// `bindings` is the number the node holds.
    ///
    /// ## NIST 800-53 Rev5: SC-5, AU-2, AU-3; RFC 3261 §21.5.4
    pub(super) fn refuse_over_capacity(
        &self,
        req: &SipRequest,
        authenticated: bool,
        aor: &str,
        source: SbcSocketAddr,
        bindings: usize,
    ) -> ProcessResult {
        warn!(
            aor = %aor,
            bindings,
            max_registrations = self.config.max_registrations,
            "Registration capacity reached, rejecting REGISTER with 503"
        );
        audit(uc_audit::AuditEvent::AuthorizationDecision(
            uc_audit::event::AuthorizationDecision {
                identity: registrant_identity(authenticated, aor),
                resource: req.uri.to_string(),
                action: "REGISTER".to_string(),
                granted: false,
                policy: "max-registrations".to_string(),
                source_ip: Some(client_of(source).ip()),
            },
        ));
        let mut unavailable = create_response_from_request(req, StatusCode::SERVICE_UNAVAILABLE);
        unavailable.headers.set(
            HeaderName::RetryAfter,
            REGISTRATION_CAPACITY_RETRY_AFTER_SECS.to_string(),
        );
        ProcessResult::Response {
            message: SipMessage::Response(unavailable),
            destination: source,
            flow: Flow::Reply,
        }
    }

    /// Refuses the Contact set of a REGISTER with a bare 400, audited and
    /// logged at a limited rate. `identity` is the subject of a verified
    /// token, else [`registrant_identity`]. `reason` is a fixed text: nothing
    /// of the Contact set is logged (SI-11).
    ///
    /// ## NIST 800-53 Rev5: AU-2, AU-3, AU-12, SC-5, SI-11
    ///
    /// ## RFC 3261 §10.3 step 6
    pub(super) fn refuse_contacts(
        &self,
        req: &SipRequest,
        identity: &str,
        aor: &str,
        source: SbcSocketAddr,
        reason: &str,
    ) -> ProcessResult {
        if let Some(suppressed) = REGISTER_CONTACTS_LOG.allow() {
            warn!(
                aor = %audit_field(aor),
                source = %client_of(source),
                reason,
                suppressed,
                "Contact set of REGISTER refused, 400"
            );
        }
        self.signaling_audit.register_contacts_reject(
            req,
            identity,
            aor,
            client_of(source),
            Instant::now(),
        );
        ProcessResult::Response {
            message: SipMessage::Response(create_response_from_request(
                req,
                StatusCode::BAD_REQUEST,
            )),
            destination: source,
            flow: Flow::Reply,
        }
    }

    /// Evicts the bindings that have expired at `now` from both tables, for
    /// at most [`MAX_EVICTED_AORS_PER_PASS`] AORs each, and publishes the
    /// number of bindings left. Returns the number evicted.
    ///
    /// Never waits, so it cannot delay the call timers it runs beside: a
    /// table in use is left to the next pass (or to the REGISTER that holds
    /// it). The two locks are never held together.
    pub fn evict_expired_registrations(&self, now: Instant) -> usize {
        // The guard is gone at the end of the statement, before the next lock.
        let mut evicted = self.registrar.try_write().map_or(0, |mut registrar| {
            registrar.evict_expired(now, MAX_EVICTED_AORS_PER_PASS)
        });
        if let Ok(mut loc) = self.location_service.try_write() {
            evicted = evicted.saturating_add(loc.evict_expired(now, MAX_EVICTED_AORS_PER_PASS));
            // Stored under the lock, as `handle_register` does.
            self.registrations_active
                .store(loc.total_bindings() as u64, Ordering::Relaxed);
        }
        evicted
    }
}
