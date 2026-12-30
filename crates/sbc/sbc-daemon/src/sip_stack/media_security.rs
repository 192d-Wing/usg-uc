//! Call-leg SDP media security for the SIP stack: the glue between
//! [`proto_b2bua::media_policy`] and the SIP outcome of a refusal.
//!
//! Every SDP body that crosses the B2BUA (initial INVITE offer, 183/200
//! answer, re-INVITE/UPDATE offer and answer, PRACK and other relayed
//! bodies) goes through [`apply_media_security`] with the signalling
//! transport of the two hops it crosses. Only `TransportType::Tls` counts as
//! confidential (RFC 4568 §8.3).
//!
//! Refusal by message:
//!
//! - an offer (initial or in-dialog): 488 + `Warning` to the offerer, not
//!   forwarded; an in-dialog refusal keeps the session as it was (RFC 3261
//!   §14.2). Under `media.srtp.required` an initial INVITE without an SDP
//!   offer is refused the same way (`delayed_offer`), and with
//!   `media.srtp.mode = Terminate` but no DTLS identity every new call is
//!   (`dtls_termination_unavailable`);
//! - a 183 answer: CANCEL to the callee, 488 to the caller (RFC 3261 §9).
//!   A reliable 183 carrying the offer is first PRACKed with an answer that
//!   declines every stream (RFC 3262 §5);
//! - an initial 2xx answer, or one on which the relay would start no relay
//!   ([`SipStack::secure_initial_answer`]): ACK + BYE to the callee, 488 to
//!   the caller, who never sees the 2xx, and no relay is started (RFC 3261
//!   §13.2.2.4, §15). When that 2xx carried an offer (the INVITE had none),
//!   the ACK carries an answer that declines every stream (RFC 3264 §6);
//! - an in-dialog 2xx answer: the dialog is committed, so the answerer is
//!   ACKed, the originator gets 488 and both legs get a BYE. In an early
//!   dialog (UPDATE before the 2xx, RFC 3311) there is nothing to BYE: the
//!   UPDATE gets 488, the callee a CANCEL and the caller's INVITE 488.
//!
//! The SIP stack does not walk MIME parts on in-dialog bodies it relays
//! opaquely: a `multipart/*` body with an SDP part is refused
//! (`sdp_in_multipart`), and so is a body with a non-identity
//! `Content-Encoding` or a non-SDP body that mentions `a=crypto` or
//! `a=key-mgmt` (`unpoliced_body`). INVITE, re-INVITE, UPDATE, 18x and 2xx bodies are
//! policed whole, whatever their `Content-Type`.
//!
//! Emergency calls (47 CFR 9.16) are exempt from `media.srtp.required`
//! and, under `media.srtp.mode = Terminate` without a DTLS identity, are
//! relayed opaquely instead of refused. Either bypass is audited once the
//! call is routed and its offer re-anchored, as a granted
//! `media_security:emergency_cleartext` decision; the fingerprint and SDES
//! rules still apply. Under `media.srtp.required` the no-route announcement
//! (cleartext RTP) is replaced by a 480.
//!
//! Each refusal is audited as a denied `AuthorizationDecision` with policy
//! `media_security:<label>`. No log line, audit record or `Warning` carries
//! SDP content, key material or fingerprints (SI-11).
//!
//! An SDP body that cannot be re-anchored on the SBC's media address
//! ([`reanchored`]) is refused in the same way, by message type; no body
//! crosses with an address of the peer because its rewrite failed. A stream
//! the relay cannot carry (MSRP or WebSocket) is declined with port 0; a body
//! with no other active stream is refused as an unsupported protocol.
//!
//! ## NIST 800-53 Rev5: SC-7, SC-8, SC-12, SC-13, SC-24, CM-6, AU-2, SI-10, SI-11
//!
//! ## RFC 4568 §8; RFC 3261 §9, §13.2.2.4, §14.2, §15, §20.43; RFC 3264 §6
// POAM: POA&M-347 - refusals are audited per message, not aggregated per
// source and reason; no `sbc_media_security_*` counters are exported, and
// an offer the policy rewrote is visible only in a debug log line.

use super::{
    B_LEG_INVITE_CSEQ, CallAddresses, PendingReinvite, PendingRelay, ProcessResult, ReleasedCalls,
    SipStack, audit, audit_call_terminated, build_a_leg_response, build_b_leg_cancel,
    create_response_from_request, ext_header_value, extract_param, is_sip_token, lists_option,
    lock_leaf, parse_rseq, relayable_header_value, with_tag,
};
use crate::flow::Flow;
use proto_b2bua::media_policy::{
    KeyingMode, LegContext, LegKeying, MediaPolicyViolation, MediaSecurityPolicy, SdpRole, Secured,
    apply_media_security,
};
use proto_b2bua::{CallId, MediaAddress, SdpRewriteError};
use proto_sip::message::{SipRequest, SipResponse};
use proto_sip::{HeaderName, Headers, Method, SipMessage, StatusCode};
use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};
use tracing::{debug, error, info, warn};
use uc_types::address::{SbcSocketAddr, TransportType as AddrTransport};

/// `[media.srtp]` as the SIP stack enforces it.
///
/// ## NIST 800-53 Rev5: SC-8, CM-6
#[derive(Debug)]
pub(super) struct SrtpPolicy {
    /// `media.srtp.required`. Default `true` (fail closed), as in
    /// `SrtpConfig`.
    required: bool,
    /// `media.srtp.mode = Terminate` was configured. Terminate also applies
    /// whenever a DTLS identity is attached (only done for Terminate).
    terminate: bool,
    /// The "Terminate without a DTLS identity" error was logged.
    unavailable_logged: AtomicBool,
}

impl Default for SrtpPolicy {
    fn default() -> Self {
        Self {
            required: true,
            terminate: false,
            unavailable_logged: AtomicBool::new(false),
        }
    }
}

impl SrtpPolicy {
    /// Takes `required` and `mode` from the configuration. `profile` has a
    /// single value (`AEAD_AES_256_GCM`); it constrains SDES lines only, as
    /// DTLS-SRTP endpoints negotiate `use_srtp` between themselves.
    pub(super) fn configure(&mut self, srtp: &sbc_config::schema::SrtpConfig) {
        self.required = srtp.required;
        self.terminate = srtp.mode == sbc_config::schema::SrtpMode::Terminate;
    }
}

/// What the initial INVITE carries as an offer.
enum InitialOffer<'a> {
    /// An `application/sdp` body (or a body without `Content-Type`).
    Sdp(&'a [u8]),
    /// A `multipart/*` body with an SDP part ([`multipart_carries_sdp`]):
    /// policed whole once routed ([`SipStack::secure_initial_offer`]).
    Multipart(&'a [u8]),
    /// No body, or a body of another type, `multipart/*` without an SDP
    /// part included: no offer (RFC 3261 §13.2.1, RFC 5621 §3).
    None,
}

impl<'a> InitialOffer<'a> {
    fn of(req: &'a SipRequest) -> Self {
        let Some(body) = req.body.as_deref().filter(|b| !b.is_empty()) else {
            return Self::None;
        };
        match req.headers.get_value(&HeaderName::ContentType) {
            None => Self::Sdp(body),
            Some(ct) if super::is_sdp_content_type(ct) => Self::Sdp(body),
            Some(ct) if multipart_carries_sdp(ct, body) => Self::Multipart(body),
            Some(_) => Self::None,
        }
    }

    const fn body(&self) -> Option<&'a [u8]> {
        match *self {
            Self::Sdp(b) | Self::Multipart(b) => Some(b),
            Self::None => None,
        }
    }
}

/// The initial INVITE's body when it is an offer ([`InitialOffer`]), the
/// only body the B-leg INVITE may carry as `application/sdp`. Any other
/// body is not relayed, so it is never relabelled as SDP.
///
/// ## NIST 800-53 Rev5: SI-10
///
/// ## RFC 3261 §13.2.1; RFC 3264 §5
pub(super) fn initial_offer_body(req: &SipRequest) -> Option<&[u8]> {
    InitialOffer::of(req).body()
}

/// How the media relay of a call starts at 200-OK time
/// ([`SipStack::relay_plan`]).
pub(super) enum RelayPlan {
    /// Terminate DTLS-SRTP on both legs: the A-leg's, then the B-leg's
    /// peer fingerprint and the SBC's DTLS role.
    Terminate(
        sbc_media_core::media_pipeline::LegDtlsParams,
        sbc_media_core::media_pipeline::LegDtlsParams,
    ),
    /// Forward RTP/SRTP opaquely.
    Opaque,
    /// Start no relay: a leg is not keyed as the policy requires.
    Refuse(MediaPolicyViolation),
}

/// Names the plan only: no fingerprint reaches a log line (SI-11).
impl std::fmt::Debug for RelayPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Terminate(..) => f.write_str("Terminate(..)"),
            Self::Opaque => f.write_str("Opaque"),
            Self::Refuse(v) => write!(f, "Refuse({v:?})"),
        }
    }
}

/// Why an SDP body does not cross, and so how the call is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Refusal {
    /// The sender's body breaks the policy or cannot be read: 488 with a
    /// `Warning`, audited against the sender.
    Policy(MediaPolicyViolation),
    /// The SBC's own media address cannot be written into SDP: 500. No
    /// decision about the sender was made, so none is audited against it.
    LocalAddress,
}

impl From<MediaPolicyViolation> for Refusal {
    fn from(violation: MediaPolicyViolation) -> Self {
        Self::Policy(violation)
    }
}

impl Refusal {
    /// Bounded label for log lines.
    pub(super) const fn as_str(&self) -> &'static str {
        match self {
            Self::Policy(v) => v.as_str(),
            Self::LocalAddress => "local_media_address",
        }
    }

    /// The status the offerer or the caller gets.
    pub(super) const fn status(self) -> StatusCode {
        match self {
            Self::Policy(_) => StatusCode::NOT_ACCEPTABLE_HERE,
            Self::LocalAddress => StatusCode::SERVER_INTERNAL_ERROR,
        }
    }

    /// The violation to audit against the sender of the body, if any.
    pub(super) const fn violation(self) -> Option<MediaPolicyViolation> {
        match self {
            Self::Policy(v) => Some(v),
            Self::LocalAddress => None,
        }
    }

    /// Release cause of an INVITE refused before a call exists.
    pub(super) const fn release_cause(self) -> uc_cdr::ReleaseCause {
        match self {
            Self::Policy(_) => uc_cdr::ReleaseCause::PolicyDenied,
            Self::LocalAddress => uc_cdr::ReleaseCause::MediaFailure,
        }
    }

    /// How the refused call ends in its CDR.
    const fn cdr_end(self) -> crate::cdr::CdrEnd {
        match self {
            Self::Policy(_) => crate::cdr::CdrEnd::media_security(),
            Self::LocalAddress => crate::cdr::CdrEnd::media_failure(),
        }
    }

    /// How the refused call ends in the audit trail.
    const fn termination(self) -> uc_audit::event::TerminationReason {
        match self {
            Self::Policy(_) => uc_audit::event::TerminationReason::PolicyTerminated,
            Self::LocalAddress => uc_audit::event::TerminationReason::Failed,
        }
    }

    /// Log text for a call this refusal ends: `policy` when the policy
    /// refused, else that the SBC's own media address did.
    pub(super) const fn why(self, policy: &'static str) -> &'static str {
        match self {
            Self::Policy(_) => policy,
            Self::LocalAddress => "SDP not re-anchored: local media address not usable",
        }
    }

    /// Puts the `Warning` of a policy refusal on `response`.
    fn warn_on(self, response: &mut SipResponse, host: &str) {
        if let Self::Policy(v) = self {
            response.headers.set(HeaderName::Warning, warning(v, host));
        }
    }
}

/// The SDP as re-anchored on the SBC's media address, or why the call is
/// refused: the body of a failed rewrite is never sent. Only the fixed
/// error text is logged (SI-11). A body without a stream the relay can carry
/// is refused like one with an unsupported transport protocol; as in other
/// refusals of a whole body, the index is 0.
///
/// ## NIST 800-53 Rev5: SC-7, SI-10, SC-24 (fail closed)
///
/// ## RFC 8866 §5, §5.14
pub(super) fn reanchored(rewrite: Result<String, SdpRewriteError>) -> Result<String, Refusal> {
    rewrite.map_err(|e| {
        if e == SdpRewriteError::InvalidLocalAddress {
            error!(error = %e, "SDP not re-anchored; check the zone media addresses");
            return Refusal::LocalAddress;
        }
        warn!(error = %e, "SDP not re-anchored; refused");
        Refusal::Policy(match e {
            SdpRewriteError::NoRelayableStream => {
                MediaPolicyViolation::UnsupportedProtocol { index: 0 }
            }
            _ => MediaPolicyViolation::MalformedSdp,
        })
    })
}

/// Signalling confidentiality of the hop an SDP arrives on (`from`) and
/// the hop it is sent on (`to`). Only TLS counts (RFC 4568 §8.3).
// WSS is not offered (`wss_listen` is rejected at config load), so WS/WSS
// legs count as not confidential. `WebSocketSecure` may only be admitted
// here once the SBC itself terminates that leg's TLS.
pub(super) fn legs(from: AddrTransport, to: AddrTransport) -> LegContext {
    LegContext {
        from_confidential: from == AddrTransport::Tls,
        to_confidential: to == AddrTransport::Tls,
    }
}

/// The hops an SDP from one leg of `addrs` to the other crosses.
pub(super) fn legs_for(addrs: &CallAddresses, from_a_leg: bool) -> LegContext {
    let (a, b) = (addrs.a_leg_flow.transport, addrs.b_leg_flow.transport);
    if from_a_leg { legs(a, b) } else { legs(b, a) }
}

/// RFC 3261 §20.43 `Warning` value: fixed code and text, the SBC's host.
pub(super) fn warning(violation: MediaPolicyViolation, host: &str) -> String {
    format!(
        "{} {host} \"{}\"",
        violation.warning_code(),
        violation.warning_text()
    )
}

/// The `AuthorizationDecision` policy label of a refusal.
pub(super) fn policy_label(violation: MediaPolicyViolation) -> String {
    format!("media_security:{}", violation.as_str())
}

/// Applies the media security policy to `body` (SDP), which is malformed
/// when it is not UTF-8 (SI-10).
///
/// ## NIST 800-53 Rev5: SC-8, SC-12, SC-13, CM-6
fn apply<'b>(
    body: &'b [u8],
    role: SdpRole,
    policy: &MediaSecurityPolicy,
    legs: &LegContext,
) -> Result<Secured<'b>, MediaPolicyViolation> {
    let sdp = std::str::from_utf8(body).map_err(|_| MediaPolicyViolation::MalformedSdp)?;
    apply_media_security(sdp, role, policy, legs)
}

/// [`apply`] to a body of the call `call_id` that is to cross. What the
/// policy strips is logged at debug level. Keying offered only as a
/// capability (RFC 5939) is a warning, once per body: the anchored rewrite
/// removes it, so the stream may stay cleartext where the peers could have
/// agreed on SRTP. Counts only, no SDP content (SI-11).
///
/// ## NIST 800-53 Rev5: SC-8, SC-12, SC-13, CM-6
fn check<'b>(
    call_id: &str,
    body: &'b [u8],
    role: SdpRole,
    policy: &MediaSecurityPolicy,
    legs: &LegContext,
) -> Result<Secured<'b>, MediaPolicyViolation> {
    let secured = apply(body, role, policy, legs)?;
    if secured.capability_keying > 0 {
        warn!(
            call_id,
            ?role,
            removed = secured.capability_keying,
            "SRTP keying offered in SDP capability attributes is not relayed; attributes removed"
        );
    }
    if matches!(secured.sdp, Cow::Owned(_)) {
        debug!(
            ?role,
            stripped_crypto = secured.stripped_crypto,
            stripped_key_mgmt = secured.stripped_key_mgmt,
            stripped_fingerprints = secured.stripped_fingerprints,
            "SDP keying lines stripped by media security policy"
        );
    }
    Ok(secured)
}

/// Whether a relayed body is `multipart/*` with an SDP part, or with a
/// nested multipart that could hide one. Parts are not walked: any mention
/// of either media type in the body counts (fail closed, SI-10).
pub(super) fn multipart_carries_sdp(content_type: &str, body: &[u8]) -> bool {
    let is_multipart = content_type
        .trim_start()
        .get(..10)
        .is_some_and(|t| t.eq_ignore_ascii_case("multipart/"));
    let mentions = |needle: &[u8]| {
        body.windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
    };
    is_multipart && (mentions(b"application/sdp") || mentions(b"multipart/"))
}

/// Whether every `Content-Encoding` coding on the message is `identity`
/// (RFC 3261 §20.12; case-insensitive). No header is identity.
fn content_encoding_is_identity(headers: &Headers) -> bool {
    headers.get_all(&HeaderName::ContentEncoding).all(|h| {
        h.value
            .split(',')
            .map(str::trim)
            .all(|c| c.is_empty() || c.eq_ignore_ascii_case("identity"))
    })
}

/// Why a relayed in-dialog body (PRACK, INFO, MESSAGE, NOTIFY and their
/// responses) may not cross unwalked, or `None`. An `application/sdp` body
/// is policed by the caller; this only covers what that check cannot see:
///
/// - a non-identity `Content-Encoding` (gzip and the like) hides the
///   content, whatever its type;
/// - a `multipart/*` body with an SDP part ([`multipart_carries_sdp`]);
/// - any other body that mentions `a=crypto` or `a=key-mgmt` (ASCII
///   case-insensitive), whatever its `Content-Type`.
///
/// ## NIST 800-53 Rev5: SC-8, SC-12, SI-10
///
/// ## RFC 4568 §8; RFC 4567 §3; RFC 3261 §20.12
pub(super) fn unpoliced_body_violation(
    headers: &Headers,
    content_type: &str,
    body: &[u8],
) -> Option<MediaPolicyViolation> {
    if !content_encoding_is_identity(headers) {
        return Some(MediaPolicyViolation::UnpolicedBody);
    }
    if super::is_sdp_content_type(content_type) {
        return None;
    }
    if multipart_carries_sdp(content_type, body) {
        return Some(MediaPolicyViolation::SdpInMultipart);
    }
    let mentions = |needle: &[u8]| {
        body.windows(needle.len())
            .any(|w| w.eq_ignore_ascii_case(needle))
    };
    (mentions(b"a=crypto") || mentions(b"a=key-mgmt"))
        .then_some(MediaPolicyViolation::UnpolicedBody)
}

/// The role of a callee's SDP in a 18x/2xx to the initial INVITE: an
/// answer, or an offer when the INVITE carried none (RFC 3264 §5).
pub(super) fn initial_response_role(addrs: &CallAddresses) -> SdpRole {
    if addrs.b_leg_last_sdp.as_ref().is_some_and(|b| !b.is_empty()) {
        SdpRole::Answer
    } else {
        SdpRole::Offer
    }
}

/// The role of an SDP body in a relayed in-dialog request. A PRACK before
/// the call is answered, on a call whose INVITE carried no offer, answers
/// the offer in the reliable 1xx (RFC 3262 §5); every other body is an
/// offer.
pub(super) fn relayed_request_role(method: &Method, addrs: &CallAddresses) -> SdpRole {
    if *method == Method::Prack
        && !addrs.b_leg_answered
        && initial_response_role(addrs) == SdpRole::Offer
    {
        SdpRole::Answer
    } else {
        SdpRole::Offer
    }
}

/// The `AuthorizationDecision` identity (the answerer) and resource (the
/// other party) for a refused answer.
fn answer_parties(addrs: &CallAddresses, answerer_is_b_leg: bool) -> (String, String) {
    let to_uri = super::extract_uri_from_header(&addrs.b_leg_to);
    let from_uri = super::extract_uri_from_header(&addrs.a_leg_from);
    if answerer_is_b_leg {
        (to_uri, from_uri)
    } else {
        (from_uri, to_uri)
    }
}

/// 488 + `Warning` for a refused offer, to the offerer (RFC 3261 §14.2,
/// §20.43); 500 when the fault is the SBC's own ([`Refusal`]).
pub(super) fn offer_refusal(
    req: &SipRequest,
    source: SbcSocketAddr,
    refusal: impl Into<Refusal>,
    host: &str,
) -> ProcessResult {
    let refusal = refusal.into();
    let mut r = create_response_from_request(req, refusal.status());
    refusal.warn_on(&mut r, host);
    ProcessResult::Response {
        message: SipMessage::Response(r),
        destination: source,
        flow: Flow::Reply,
    }
}

/// Denied `AuthorizationDecision` for a refused body. `action` is the SIP
/// method, or `answer` for a response. A fault of the SBC's own is no
/// decision about the sender and is in the error log only.
///
/// ## NIST 800-53 Rev5: AU-2, AU-3, AU-12
fn audit_refusal(
    identity: &str,
    resource: &str,
    action: &str,
    source_ip: std::net::IpAddr,
    refusal: Refusal,
) {
    let Some(violation) = refusal.violation() else {
        return;
    };
    audit(uc_audit::AuditEvent::AuthorizationDecision(
        uc_audit::event::AuthorizationDecision {
            identity: identity.to_string(),
            resource: resource.to_string(),
            action: action.to_string(),
            granted: false,
            policy: policy_label(violation),
            source_ip: Some(source_ip),
        },
    ));
}

impl ReleasedCalls {
    /// Records that `to_tag` of a released call's 2xx already got the SBC's
    /// BYE, so a retransmission of that 2xx is re-ACKed only.
    fn note_byed(&mut self, call_id: &str, to_tag: &str) {
        if let Some(e) = self.by_call_id.get_mut(call_id)
            && !e.answered_tags.iter().any(|t| t == to_tag)
            && e.answered_tags.len() < super::RELEASED_CALL_MAX_TAGS
        {
            e.answered_tags.push(to_tag.to_string());
        }
    }
}

impl SipStack {
    /// An in-dialog SDP re-anchored on `local`, the SBC's media address on
    /// the other leg ([`reanchored`]).
    pub(super) fn anchored_offer(
        &self,
        sdp: &str,
        local: &MediaAddress,
    ) -> Result<String, Refusal> {
        reanchored(
            self.sdp_rewriter
                .rewrite_reinvite(sdp, local)
                .map(|r| r.rewritten),
        )
    }

    /// An SDP answer re-anchored on `local`, the SBC's media address on the
    /// offerer's leg ([`reanchored`]).
    pub(super) fn anchored_answer(
        &self,
        sdp: &str,
        local: &MediaAddress,
    ) -> Result<String, Refusal> {
        reanchored(
            self.sdp_rewriter
                .rewrite_answer_for_a_leg(sdp, local)
                .map(|r| r.rewritten),
        )
    }

    /// The configured policy: terminate when `media.srtp.mode = Terminate`
    /// or the SBC holds a DTLS identity, else passthrough; SRTP required per
    /// `media.srtp.required`.
    ///
    /// ## NIST 800-53 Rev5: SC-8, CM-6
    pub(super) fn media_security_policy(&self) -> MediaSecurityPolicy {
        self.policy_for(false)
    }

    /// The policy for one call. An emergency call (47 CFR 9.16) is exempt
    /// from `media.srtp.required`, and is relayed opaquely when
    /// `media.srtp.mode = Terminate` has no DTLS identity to terminate with;
    /// the DTLS fingerprint and SDES rules still apply to it.
    ///
    /// ## NIST 800-53 Rev5: SC-8, CM-6
    pub(super) fn policy_for(&self, emergency: bool) -> MediaSecurityPolicy {
        MediaSecurityPolicy {
            mode: if (self.media_srtp.terminate && !emergency)
                || self.dtls_fingerprint_source.is_some()
            {
                KeyingMode::Terminate
            } else {
                KeyingMode::Passthrough
            },
            require_srtp: self.media_srtp.required && !emergency,
        }
    }

    /// The policy for an established or ringing call.
    pub(super) fn call_policy(&self, addrs: &CallAddresses) -> MediaSecurityPolicy {
        self.policy_for(addrs.emergency)
    }

    /// `media.srtp.mode = Terminate` with no DTLS identity to terminate with
    /// (the remote media plane reported no fingerprint): no call could be
    /// keyed as configured, so new calls are refused (fail closed). Logged
    /// at error level once.
    ///
    /// ## NIST 800-53 Rev5: SC-8, SC-24, CM-6
    fn termination_unavailable(&self) -> bool {
        let unavailable = self.terminate_without_identity();
        if unavailable
            && !self
                .media_srtp
                .unavailable_logged
                .swap(true, Ordering::Relaxed)
        {
            error!(
                "media.srtp.mode = Terminate but no DTLS-SRTP identity is attached; refusing new calls"
            );
        }
        unavailable
    }

    /// `media.srtp.mode = Terminate` and no DTLS identity attached.
    fn terminate_without_identity(&self) -> bool {
        self.media_srtp.terminate && self.dtls_fingerprint_source.is_none()
    }

    /// Why the configured policy would have refused an emergency call that
    /// its exemption admitted, or `None`: Terminate without a DTLS identity
    /// (the call is relayed opaquely), a delayed offer under
    /// `media.srtp.required`, or an offer that is not keyed as
    /// `media.srtp.required` needs toward the routed B-leg (`legs`).
    fn emergency_bypass(
        &self,
        req: &SipRequest,
        legs: &LegContext,
    ) -> Option<MediaPolicyViolation> {
        if self.terminate_without_identity() {
            return Some(MediaPolicyViolation::TerminationUnavailable);
        }
        if !self.media_srtp.required {
            return None;
        }
        let Some(body) = InitialOffer::of(req).body() else {
            return Some(MediaPolicyViolation::DelayedOffer);
        };
        apply(body, SdpRole::Offer, &self.policy_for(false), legs).err()
    }

    /// Checks the initial INVITE's offer before routing for the rules that
    /// do not depend on the B-leg, so no slot or port is taken for a call
    /// they refuse:
    ///
    /// - `media.srtp.mode = Terminate` without a DTLS identity
    ///   (`dtls_termination_unavailable`);
    /// - under `media.srtp.required`, an INVITE without an SDP offer
    ///   (`delayed_offer`): a body that is neither `application/sdp` nor
    ///   `multipart/*` with an SDP part is no offer either;
    /// - cleartext media under `media.srtp.required` and the DTLS
    ///   fingerprint rule, on an `application/sdp` body (or one without
    ///   `Content-Type`); a body that is not UTF-8 is malformed. A
    ///   `multipart/*` body with an SDP part is policed whole by
    ///   [`Self::secure_initial_offer`] once routed.
    ///
    /// Both hops are taken as confidential, so a refusal here holds
    /// whatever B-leg the call would take. The SDES rules are reported by
    /// [`Self::secure_initial_offer`] once the B-leg is known (their
    /// `Warning` depends on its transport).
    ///
    /// An emergency call is exempt from `media.srtp.required` and from the
    /// Terminate-without-identity refusal (it is relayed opaquely); the
    /// fingerprint rule still applies. The exemption is audited by
    /// [`Self::audit_emergency_exemption`], once the call is routed and its
    /// offer was re-anchored.
    ///
    /// ## NIST 800-53 Rev5: SC-8, SC-13, CM-6; 47 CFR 9.16
    // POAM: POA&M-351 - a delayed offer is not supported under
    // media.srtp.required (the answer in the caller's ACK is not policed);
    // with required = false the ACK answer still crosses unchecked.
    pub(super) fn precheck_initial_offer(
        &self,
        req: &SipRequest,
        emergency: bool,
    ) -> Result<(), MediaPolicyViolation> {
        // Evaluated (and logged once) for emergency calls too.
        if self.termination_unavailable() && !emergency {
            return Err(MediaPolicyViolation::TerminationUnavailable);
        }
        let required = self.media_srtp.required && !emergency;
        let body = match InitialOffer::of(req) {
            InitialOffer::Sdp(body) => body,
            InitialOffer::Multipart(_) => return Ok(()),
            InitialOffer::None if required => return Err(MediaPolicyViolation::DelayedOffer),
            InitialOffer::None => return Ok(()),
        };
        let sdp = std::str::from_utf8(body).map_err(|_| MediaPolicyViolation::MalformedSdp)?;
        let any_tls = LegContext {
            from_confidential: true,
            to_confidential: true,
        };
        let policy = MediaSecurityPolicy {
            require_srtp: required,
            ..self.policy_for(emergency)
        };
        match apply_media_security(sdp, SdpRole::Offer, &policy, &any_tls) {
            Err(
                v @ (MediaPolicyViolation::CleartextMedia { .. }
                | MediaPolicyViolation::UnsupportedProtocol { .. }
                | MediaPolicyViolation::FingerprintMissing { .. }
                | MediaPolicyViolation::FingerprintHashNotAllowed { .. }),
            ) => Err(v),
            _ => Ok(()),
        }
    }

    /// A call nothing routes would get the no-route announcement, which
    /// answers with cleartext `RTP/AVP` whatever the offer was. Under
    /// `media.srtp.required` (emergency calls excepted) the caller gets 480
    /// instead, the final response the announcement path falls back to.
    ///
    /// ## NIST 800-53 Rev5: SC-8, CM-6
    pub(super) async fn no_route_response(
        &self,
        req: &SipRequest,
        source: SbcSocketAddr,
        transport: AddrTransport,
        emergency: bool,
        announcement: crate::announcement::AnnouncementType,
    ) -> ProcessResult {
        if self.policy_for(emergency).require_srtp {
            info!(
                call_id = req.headers.call_id().unwrap_or(""),
                "No route; announcement skipped (cleartext media, SRTP required), 480"
            );
            let unavailable =
                create_response_from_request(req, StatusCode::TEMPORARILY_UNAVAILABLE);
            return ProcessResult::Response {
                message: SipMessage::Response(unavailable),
                destination: source,
                flow: Flow::Reply,
            };
        }
        self.play_announcement_to_caller(req, source, transport, announcement)
            .await
    }

    /// Checks the callee's SDP in a 18x/2xx to the initial INVITE, from the
    /// B-leg to the A-leg. Returns the body to relay when the policy
    /// rewrote it (`None`: relay as received). An answer of an audio call
    /// may not put an active `m=image` where the offer had another stream
    /// ([`Self::check_answer_media_types`]).
    pub(super) fn secure_initial_response(
        &self,
        body: &[u8],
        addrs: &CallAddresses,
    ) -> Result<Option<String>, MediaPolicyViolation> {
        let role = initial_response_role(addrs);
        let secured = check(
            &addrs.a_leg_sip_call_id,
            body,
            role,
            &self.call_policy(addrs),
            &legs_for(addrs, false),
        )?;
        if role == SdpRole::Answer {
            self.check_answer_media_types(&secured.sdp, addrs)?;
        }
        Ok(match secured.sdp {
            Cow::Owned(s) => Some(s),
            Cow::Borrowed(_) => None,
        })
    }

    /// Checks the callee's 2xx to the initial INVITE before the A-leg 2xx
    /// is built: the policy ([`Self::secure_initial_response`]), then the
    /// relay plan the 2xx would start ([`SipStack::relay_plan`]). A plan
    /// that starts no relay refuses the answer here, so a call is never
    /// answered without media. Returns the body to relay when rewritten.
    ///
    /// ## NIST 800-53 Rev5: SC-8, SC-24 (fail closed)
    pub(super) fn secure_initial_answer(
        &self,
        body: Option<&[u8]>,
        addrs: &CallAddresses,
    ) -> Result<Option<String>, MediaPolicyViolation> {
        let Some(body) = body.filter(|b| !b.is_empty()) else {
            return Ok(None);
        };
        let secured = self.secure_initial_response(body, addrs)?;
        // The same condition under which `anchor_answer_relay` calls
        // `start_media_relay`.
        if self.media_pipeline.is_some()
            && addrs.media_a_leg_port.is_some()
            && addrs.initial_offer_kind == crate::t38::CallMediaKind::Audio
        {
            let sdp = secured
                .as_deref()
                .map_or_else(|| String::from_utf8_lossy(body), Cow::Borrowed);
            if let RelayPlan::Refuse(v) = Self::relay_plan(
                &self.call_policy(addrs),
                self.dtls_fingerprint_source.is_some(),
                addrs.dtls_caller_fingerprint.as_ref(),
                addrs.dtls_caller_setup,
                &sdp,
            ) {
                return Err(v);
            }
        }
        Ok(secured)
    }

    /// RFC 3264 §6: an answer's m-line `i` has the offer's media type. On an
    /// audio call, an active `m=image` where the offer (as sent to the
    /// callee) had another stream is refused unless it is `udptl` and the
    /// T.38 rules accept it (`media.t38.enabled`, not a DTLS-terminated
    /// call, `check_answer`). Anything else would let an image stream cross
    /// where the policy checked audio.
    ///
    /// ## NIST 800-53 Rev5: SC-8, SI-10
    fn check_answer_media_types(
        &self,
        answer: &str,
        addrs: &CallAddresses,
    ) -> Result<(), MediaPolicyViolation> {
        if addrs.initial_offer_kind != crate::t38::CallMediaKind::Audio {
            return Ok(());
        }
        let offer = addrs
            .b_leg_last_sdp
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .unwrap_or("");
        let offered_image: Vec<bool> = mlines(offer)
            .map(|(media, _, _)| media.eq_ignore_ascii_case("image"))
            .collect();
        for (index, (media, active, proto)) in mlines(answer).enumerate() {
            if !active
                || !media.eq_ignore_ascii_case("image")
                || offered_image.get(index).copied().unwrap_or(false)
            {
                continue;
            }
            let t38_accepted = proto.eq_ignore_ascii_case("udptl")
                && self.t38.enabled
                && self.call_policy(addrs).mode != KeyingMode::Terminate
                && matches!(
                    crate::t38::check_answer(
                        answer,
                        index,
                        crate::t38::CallMediaKind::Image,
                        &self.t38
                    ),
                    crate::t38::AnswerCheck::Accepted(_)
                );
            if !t38_accepted {
                return Err(MediaPolicyViolation::UnsupportedProtocol { index });
            }
        }
        Ok(())
    }

    /// Checks an in-dialog offer (re-INVITE, UPDATE) from one leg to the
    /// other; only acceptable keying crosses. Returns the body to forward.
    pub(super) fn secure_in_dialog_offer<'b>(
        &self,
        body: &'b [u8],
        addrs: &CallAddresses,
        from_a_leg: bool,
    ) -> Result<Cow<'b, str>, MediaPolicyViolation> {
        self.secure_in_dialog_body(body, addrs, from_a_leg, SdpRole::Offer)
    }

    /// Checks an in-dialog request body from one leg to the other: an
    /// offer (re-INVITE, UPDATE, most PRACKs) or, for `role` Answer, a
    /// PRACK's answer to a reliable 1xx offer. Returns the body to forward.
    pub(super) fn secure_in_dialog_body<'b>(
        &self,
        body: &'b [u8],
        addrs: &CallAddresses,
        from_a_leg: bool,
        role: SdpRole,
    ) -> Result<Cow<'b, str>, MediaPolicyViolation> {
        check(
            &addrs.a_leg_sip_call_id,
            body,
            role,
            &self.call_policy(addrs),
            &legs_for(addrs, from_a_leg),
        )
        .map(|s| s.sdp)
    }

    /// Checks the far leg's SDP answer to a relayed in-dialog request whose
    /// originator is the A-leg when `originator_from_a_leg`. Returns the
    /// body to relay.
    pub(super) fn secure_relayed_answer<'b>(
        &self,
        body: &'b [u8],
        addrs: &CallAddresses,
        originator_from_a_leg: bool,
    ) -> Result<Cow<'b, str>, MediaPolicyViolation> {
        check(
            &addrs.a_leg_sip_call_id,
            body,
            SdpRole::Answer,
            &self.call_policy(addrs),
            &legs_for(addrs, !originator_from_a_leg),
        )
        .map(|s| s.sdp)
    }

    /// Checks the initial INVITE's offer ([`initial_offer_body`]) toward
    /// the routed B-leg (`legs`) under the call's policy
    /// ([`Self::policy_for`]). A `multipart/*` offer is policed whole.
    /// Returns the body to forward when the policy rewrote it (`None`:
    /// forward as received) and whether an SDES key crosses. The T.38
    /// classification's copy of the offer gets the same rewrite.
    ///
    /// ## NIST 800-53 Rev5: SC-8, SC-12, SC-13, CM-6; 47 CFR 9.16
    pub(super) fn secure_initial_offer(
        &self,
        req: &SipRequest,
        legs: &LegContext,
        t38: Option<&mut crate::t38::Classified>,
        emergency: bool,
    ) -> Result<(Option<String>, bool), MediaPolicyViolation> {
        let Some(body) = initial_offer_body(req) else {
            return Ok((None, false));
        };
        let policy = self.policy_for(emergency);
        let call_id = req.headers.call_id().unwrap_or("");
        let secured = check(call_id, body, SdpRole::Offer, &policy, legs)?;
        let sdes_crossed = secured.keying == LegKeying::Sdes;
        if let Some(c) = t38 {
            let rewritten = match apply_media_security(&c.sdp, SdpRole::Offer, &policy, legs)?.sdp {
                Cow::Owned(s) => Some(s),
                Cow::Borrowed(_) => None,
            };
            if let Some(s) = rewritten {
                c.sdp = s;
            }
        }
        let rewritten = match secured.sdp {
            Cow::Owned(s) => Some(s),
            Cow::Borrowed(_) => None,
        };
        Ok((rewritten, sdes_crossed))
    }

    /// For an emergency call the configured policy would have refused
    /// ([`Self::emergency_bypass`]): a warning log and a granted
    /// `media_security:emergency_cleartext` decision. Called once per call,
    /// after the call is routed, its offer passed the remaining rules and was
    /// re-anchored: an offer refused by either is no granted exemption.
    ///
    /// ## NIST 800-53 Rev5: AU-2, AU-3, SC-8; 47 CFR 9.16
    pub(super) fn audit_emergency_exemption(
        &self,
        req: &SipRequest,
        source: SbcSocketAddr,
        legs: &LegContext,
        emergency: bool,
    ) {
        if emergency && let Some(why) = self.emergency_bypass(req, legs) {
            audit_emergency_cleartext(req, source, why);
        }
    }

    /// Refuses an in-dialog offer (re-INVITE, UPDATE, PRACK or another
    /// relayed body) with 488; the session stays as it was (RFC 3261
    /// §14.2).
    ///
    /// ## NIST 800-53 Rev5: SC-8, SC-12, AU-2
    pub(super) fn refuse_insecure_in_dialog_offer(
        &self,
        req: &SipRequest,
        source: SbcSocketAddr,
        addrs: &CallAddresses,
        from_a_leg: bool,
        refusal: impl Into<Refusal>,
    ) -> ProcessResult {
        let refusal = refusal.into();
        warn!(
            method = %req.method,
            call_id = %addrs.a_leg_sip_call_id,
            status = refusal.status().code(),
            reason = refusal.as_str(),
            "In-dialog SDP offer refused"
        );
        let identity = req
            .headers
            .get_value(&HeaderName::From)
            .map_or_else(|| source.to_string(), super::extract_uri_from_header);
        audit_refusal(
            &identity,
            &req.uri.to_string(),
            req.method.as_str(),
            source.ip(),
            refusal,
        );
        offer_refusal(req, source, refusal, addrs.leg_sent_by(!from_a_leg))
    }

    /// The callee's 2xx to the initial INVITE carries SDP that may not
    /// cross: the 2xx is not relayed and no relay is started. The callee's
    /// dialog is confirmed with an ACK and ended with a BYE (RFC 3261
    /// §13.2.2.4, §15); the caller, who never sees a 2xx, gets 488 with a
    /// `Warning`. A retransmission of the refused 2xx is re-ACKed only.
    /// When the 2xx carried an offer, the ACK carries the answer it needs
    /// (RFC 3264 §5): every stream declined.
    ///
    /// ## NIST 800-53 Rev5: SC-8, SC-12, SC-24, AU-2
    pub(super) async fn refuse_insecure_answer(
        &self,
        resp: &SipResponse,
        internal_id: &CallId,
        addrs: &CallAddresses,
        refusal: impl Into<Refusal>,
    ) -> ProcessResult {
        let refusal = refusal.into();
        let mut a_response = build_a_leg_response(refusal.status(), addrs);
        refusal.warn_on(&mut a_response, addrs.leg_sent_by(false));
        let mut ack = Self::initial_invite_ack(resp, addrs);
        if initial_response_role(addrs) == SdpRole::Offer {
            attach_declined_answer(&mut ack, resp, addrs);
        }
        let bye = self.reserved_leg_bye(internal_id, addrs, true).await;
        self.fail_call_record(internal_id, refusal).await;
        self.cleanup_terminated_call(internal_id, false, refusal.cdr_end())
            .await;
        // This to-tag already got our BYE: a retransmitted 2xx gets an ACK
        // only (RFC 3261 §13.2.2.4).
        if let Some(tag) = resp
            .headers
            .get_value(&HeaderName::To)
            .and_then(|t| extract_param(t, "tag"))
        {
            lock_leaf(&self.released_invites).note_byed(&addrs.b_leg_sip_call_id, tag);
        }
        warn!(
            call_id = %addrs.a_leg_sip_call_id,
            status = refusal.status().code(),
            reason = refusal.as_str(),
            "Callee answer refused; ACK + BYE callee, caller's INVITE failed"
        );
        let (identity, resource) = answer_parties(addrs, true);
        audit_refusal(
            &identity,
            &resource,
            "answer",
            addrs.b_leg_destination.ip(),
            refusal,
        );
        audit_call_terminated(addrs, refusal.termination());
        ProcessResult::Multiple(vec![
            ProcessResult::Response {
                message: SipMessage::Response(a_response),
                destination: addrs.a_leg_source,
                flow: addrs.a_leg_flow.clone().into(),
            },
            ProcessResult::Forward {
                message: SipMessage::Request(ack),
                destination: addrs.b_leg_destination,
                flow: addrs.b_leg_flow.clone().into(),
            },
            ProcessResult::Forward {
                message: SipMessage::Request(bye),
                destination: addrs.b_leg_destination,
                flow: addrs.b_leg_flow.clone().into(),
            },
        ])
    }

    /// The callee's 18x carries SDP that may not cross, before any final
    /// response: CANCEL toward the callee (RFC 3261 §9) and 488 with a
    /// `Warning` on the caller's INVITE. The early answer is not relayed.
    /// A 2xx that crosses the CANCEL is ACKed and BYEd by the released-call
    /// path. A reliable 18x carrying the offer of a call whose INVITE had
    /// none is first PRACKed with an answer declining every stream
    /// (RFC 3262 §5, RFC 3264 §6). The PRACK's CSeq is reserved on the
    /// live record before the call is released, so the BYE for a 2xx that
    /// crosses the CANCEL takes a higher one (RFC 3261 §12.2.1.1).
    ///
    /// ## NIST 800-53 Rev5: SC-8, SC-12, SC-24, AU-2
    pub(super) async fn refuse_insecure_early_answer(
        &self,
        resp: &SipResponse,
        internal_id: &CallId,
        addrs: &CallAddresses,
        refusal: impl Into<Refusal>,
    ) -> ProcessResult {
        let refusal = refusal.into();
        let mut prack = (initial_response_role(addrs) == SdpRole::Offer)
            .then(|| declined_offer_prack(resp, addrs))
            .flatten();
        if prack.is_some() {
            // A call already gone has no early dialog left to PRACK.
            match self.reserve_leg_cseq(internal_id, true).await {
                Some(n) => {
                    if let Some(p) = prack.as_mut() {
                        p.headers.set(HeaderName::CSeq, format!("{n} PRACK"));
                    }
                }
                None => prack = None,
            }
        }
        let ended = self
            .end_early_dialog(internal_id, addrs, refusal, true)
            .await;
        match prack {
            Some(prack) => ProcessResult::Multiple(vec![
                ProcessResult::Forward {
                    message: SipMessage::Request(prack),
                    destination: addrs.b_leg_destination,
                    flow: addrs.b_leg_flow.clone().into(),
                },
                ended,
            ]),
            None => ended,
        }
    }

    /// CANCEL toward the callee and 488 on the caller's INVITE for an
    /// answer refused before the call is answered; the refusal is audited
    /// against the answering leg (`answerer_is_b_leg`).
    async fn end_early_dialog(
        &self,
        internal_id: &CallId,
        addrs: &CallAddresses,
        refusal: Refusal,
        answerer_is_b_leg: bool,
    ) -> ProcessResult {
        let mut a_response = build_a_leg_response(refusal.status(), addrs);
        refusal.warn_on(&mut a_response, addrs.leg_sent_by(false));
        let cancel = build_b_leg_cancel(addrs);
        self.fail_call_record(internal_id, refusal).await;
        self.cleanup_terminated_call(internal_id, false, refusal.cdr_end())
            .await;
        warn!(
            call_id = %addrs.a_leg_sip_call_id,
            status = refusal.status().code(),
            reason = refusal.as_str(),
            "Early answer refused; CANCEL callee, caller's INVITE failed"
        );
        let (identity, resource) = answer_parties(addrs, answerer_is_b_leg);
        audit_refusal(
            &identity,
            &resource,
            "answer",
            addrs.leg_target(answerer_is_b_leg).0.ip(),
            refusal,
        );
        audit_call_terminated(addrs, refusal.termination());
        ProcessResult::Multiple(vec![
            ProcessResult::Response {
                message: SipMessage::Response(a_response),
                destination: addrs.a_leg_source,
                flow: addrs.a_leg_flow.clone().into(),
            },
            ProcessResult::Forward {
                message: SipMessage::Request(cancel),
                destination: addrs.b_leg_destination,
                flow: addrs.b_leg_flow.clone().into(),
            },
        ])
    }

    /// A relayed re-INVITE/UPDATE got a 2xx whose SDP may not cross. The
    /// answerer's dialog is committed: its re-INVITE 2xx is ACKed, the
    /// originator gets 488 with a `Warning`, and the call is torn down
    /// with a BYE on both legs (`PolicyTerminated`). Before the call is
    /// answered (an UPDATE in the early dialog, RFC 3311 §5.1) no BYE is
    /// allowed: the UPDATE gets 488, the callee a CANCEL and the caller's
    /// INVITE 488 (RFC 3261 §9, §15).
    ///
    /// ## NIST 800-53 Rev5: SC-8, SC-12, SC-24, AU-2
    pub(super) async fn refuse_insecure_in_dialog_answer(
        &self,
        internal_id: &CallId,
        addrs: &CallAddresses,
        pending: &PendingReinvite,
        refusal: impl Into<Refusal>,
    ) -> ProcessResult {
        let refusal = refusal.into();
        let (mut refused, orig_dest) =
            Self::build_reinvite_response(refusal.status(), pending, addrs);
        refusal.warn_on(&mut refused, addrs.leg_sent_by(!pending.from_a_leg));
        let mut out = vec![ProcessResult::Response {
            message: SipMessage::Response(refused),
            destination: orig_dest,
            flow: addrs.leg_flow(!pending.from_a_leg).into(),
        }];
        if !addrs.b_leg_answered {
            out.push(
                self.end_early_dialog(internal_id, addrs, refusal, pending.from_a_leg)
                    .await,
            );
            return ProcessResult::Multiple(out);
        }
        // POAM: POA&M-350 - the call is released right after this ACK, so a
        // retransmission of the refused re-INVITE 2xx (our ACK lost) finds
        // no call and is not re-ACKed; the far end's BYE handling ends it.
        if pending.method == Method::Invite {
            let ack = Self::build_leg_in_dialog_request(
                addrs,
                pending.from_a_leg,
                &Method::Ack,
                pending.fwd_cseq,
                None,
            );
            let (dest, flow) = addrs.leg_target(pending.from_a_leg);
            out.push(ProcessResult::Forward {
                message: SipMessage::Request(ack),
                destination: dest,
                flow: flow.into(),
            });
        }
        let (answerer, _) = addrs.leg_target(pending.from_a_leg);
        let (identity, resource) = answer_parties(addrs, pending.from_a_leg);
        audit_refusal(&identity, &resource, "answer", answerer.ip(), refusal);
        let (byes, snapshot) = self
            .terminate_call(
                &internal_id.to_string(),
                refusal.cdr_end(),
                refusal.termination(),
                refusal.why("in-dialog answer refused by media security policy"),
                true,
            )
            .await;
        out.extend(byes);
        if let Some(snapshot) = snapshot {
            for r in &mut out {
                self.apply_egress_topology(r, None, std::slice::from_ref(&snapshot))
                    .await;
            }
        }
        ProcessResult::Multiple(out)
    }

    /// The far leg's response to a relayed in-dialog request (PRACK and
    /// the like) carries SDP that may not cross. The originator gets 488
    /// with a `Warning` instead, and the call ends: BYE on both legs once
    /// answered, else CANCEL toward the callee and 488 on the caller's
    /// INVITE.
    ///
    /// ## NIST 800-53 Rev5: SC-8, SC-12, SC-24, AU-2
    pub(super) async fn refuse_insecure_relayed_answer(
        &self,
        internal_id: &CallId,
        addrs: &CallAddresses,
        pending: &PendingRelay,
        refusal: impl Into<Refusal>,
    ) -> ProcessResult {
        let refusal = refusal.into();
        let (mut refused, orig_dest) = Self::originator_response(
            refusal.status(),
            pending.from_a_leg,
            &pending.orig_via,
            &pending.orig_from,
            &pending.orig_to,
            &pending.orig_cseq,
            addrs,
        );
        refusal.warn_on(&mut refused, addrs.leg_sent_by(!pending.from_a_leg));
        let mut out = vec![ProcessResult::Response {
            message: SipMessage::Response(refused),
            destination: orig_dest,
            flow: addrs.leg_flow(!pending.from_a_leg).into(),
        }];
        if addrs.b_leg_answered {
            let (answerer, _) = addrs.leg_target(pending.from_a_leg);
            let (identity, resource) = answer_parties(addrs, pending.from_a_leg);
            audit_refusal(&identity, &resource, "answer", answerer.ip(), refusal);
            let (byes, snapshot) = self
                .terminate_call(
                    &internal_id.to_string(),
                    refusal.cdr_end(),
                    refusal.termination(),
                    refusal.why("relayed answer refused by media security policy"),
                    true,
                )
                .await;
            out.extend(byes);
            if let Some(snapshot) = snapshot {
                for r in &mut out {
                    self.apply_egress_topology(r, None, std::slice::from_ref(&snapshot))
                        .await;
                }
            }
        } else {
            out.push(
                self.end_early_dialog(internal_id, addrs, refusal, pending.from_a_leg)
                    .await,
            );
        }
        ProcessResult::Multiple(out)
    }

    /// Marks the B2BUA call failed with the refusal's status before its state is removed.
    async fn fail_call_record(&self, internal_id: &CallId, refusal: Refusal) {
        let mut calls = self.calls.write().await;
        if let Some(call) = calls.get_mut(internal_id) {
            let status = refusal.status();
            call.fail(status.code(), status.reason_phrase());
        }
    }
}

/// `AuthorizationDecision` (granted) for an emergency call admitted past
/// `media.srtp.required` (a cleartext or delayed offer) or relayed opaquely
/// for want of a DTLS identity under `media.srtp.mode = Terminate`, with a
/// warning log, so every bypass is on the audit trail with its source.
///
/// ## NIST 800-53 Rev5: AU-2, AU-3, SC-8; 47 CFR 9.16
fn audit_emergency_cleartext(req: &SipRequest, source: SbcSocketAddr, why: MediaPolicyViolation) {
    warn!(
        call_id = req.headers.call_id().unwrap_or(""),
        reason = why.as_str(),
        "Emergency call admitted past the media security policy (SRTP not enforced)"
    );
    audit(uc_audit::AuditEvent::AuthorizationDecision(
        uc_audit::event::AuthorizationDecision {
            identity: req
                .headers
                .get_value(&HeaderName::From)
                .map_or_else(|| source.to_string(), super::extract_uri_from_header),
            resource: req.uri.to_string(),
            action: "INVITE".to_string(),
            granted: true,
            policy: "media_security:emergency_cleartext".to_string(),
            source_ip: Some(source.ip()),
        },
    ));
}

/// The m-lines of `sdp` as `(media, active, proto)`, tokenized as the
/// policy does (`m=` case-insensitive, fields split at any Unicode
/// whitespace). A line that does not parse is reported inactive with an
/// empty protocol.
fn mlines(sdp: &str) -> impl Iterator<Item = (&str, bool, &str)> {
    sdp.lines().filter_map(|line| {
        let line = line.trim();
        let rest = line
            .get(..2)
            .filter(|p| p.eq_ignore_ascii_case("m="))
            .and_then(|_| line.get(2..))?;
        let mut fields = rest.split_whitespace();
        let media = fields.next().unwrap_or("");
        let port = fields.next().unwrap_or("0");
        let port = port.split_once('/').map_or(port, |(p, _)| p);
        let active = port.parse::<u16>().is_ok_and(|p| p != 0);
        Some((media, active, fields.next().unwrap_or("")))
    })
}

/// The PRACK for a refused reliable 18x that carried an offer: in that
/// fork's early dialog, acknowledging its `RSeq`, carrying an answer that
/// declines every offered stream with the SBC's B-leg media address
/// (RFC 3262 §5, §7.2; RFC 3264 §6). `None` when the 18x is not reliable,
/// its To-tag is not relayable, or the offer cannot be read; the CANCEL
/// still ends the early dialog. The caller sets the CSeq it reserved.
///
/// Addressed like a relayed PRACK: Request-URI and destination are the
/// B-leg's stored next hop, without the fork's Contact or Record-Route,
/// which the SBC does not keep per early dialog.
// POAM: POA&M-54 - PRACKs (relayed or SBC-built) do not use the early
// dialog's remote target and route set (RFC 3261 §12.1.2, RFC-007).
fn declined_offer_prack(resp: &SipResponse, addrs: &CallAddresses) -> Option<SipRequest> {
    if !lists_option(&resp.headers, &HeaderName::Require, "100rel") {
        return None;
    }
    let rseq = ext_header_value(&resp.headers, "RSeq").and_then(parse_rseq)?;
    let tag = resp
        .headers
        .to_tag()
        .filter(|t| is_sip_token(t) && relayable_header_value("tag", t))?;
    let offer = resp
        .body
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())?;
    let ip = addrs.media_b_leg_ip.parse::<std::net::IpAddr>().ok()?;
    let answer = proto_b2bua::media_policy::declined_answer(offer, ip)?;
    let mut prack = SipStack::build_leg_in_dialog_request(
        addrs,
        true,
        &Method::Prack,
        addrs.b_leg_local_cseq,
        Some(answer.as_bytes()),
    );
    // RFC 3262 §7.2: no Contact; the RAck names the B-leg INVITE.
    prack.headers.remove(&HeaderName::Contact);
    prack.headers.set(
        HeaderName::Custom("RAck".to_string()),
        format!("{rseq} {B_LEG_INVITE_CSEQ} INVITE"),
    );
    prack.headers.set(
        HeaderName::To,
        with_tag(&addrs.b_leg_to, Some(tag.as_str())),
    );
    Some(prack)
}

/// Puts on `ack` an answer that declines every stream of the offer in the
/// refused 2xx (RFC 3264 §6), with the SBC's B-leg media address. Nothing
/// from the offer but plain m-line tokens is echoed; when the offer cannot
/// be read the ACK goes without a body, and the BYE still ends the dialog.
fn attach_declined_answer(ack: &mut SipRequest, resp: &SipResponse, addrs: &CallAddresses) {
    let answer = resp
        .body
        .as_deref()
        .and_then(|b| std::str::from_utf8(b).ok())
        .zip(addrs.media_b_leg_ip.parse::<std::net::IpAddr>().ok())
        .and_then(|(offer, ip)| proto_b2bua::media_policy::declined_answer(offer, ip));
    if let Some(answer) = answer {
        ack.headers.set(HeaderName::ContentType, "application/sdp");
        ack.headers
            .set(HeaderName::ContentLength, answer.len().to_string());
        ack.body = Some(bytes::Bytes::from(answer));
    }
}
