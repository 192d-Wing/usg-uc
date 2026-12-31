//! Audit event types per NIST 800-53 Rev5 AU-2.
//!
//! ## NIST 800-53 Rev5: AU-2 (Event Logging)
//!
//! The organization determines that the information system is capable of
//! auditing the following events:
//!
//! - Authentication attempts (success/failure)
//! - Authorization decisions
//! - System configuration changes
//! - Cryptographic key operations
//! - Call establishment and termination
//! - Security-relevant events

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use uc_types::attestation::AttestationLevel;
use uc_types::identifier::CallId;

/// Audit event category.
///
/// ## NIST 800-53 Rev5: AU-2 (Event Logging)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditEventType {
    /// Call-related events.
    Call,
    /// Authentication events.
    Authentication,
    /// Authorization events.
    Authorization,
    /// Configuration changes.
    Configuration,
    /// Cryptographic operations.
    Cryptographic,
    /// Security alerts and violations.
    Security,
    /// System lifecycle events.
    System,
}

/// Auditable event.
///
/// ## NIST 800-53 Rev5: AU-3 (Content of Audit Records)
///
/// Each event contains:
/// - Type of event
/// - When the event occurred (added by [`AuditRecord`](crate::record::AuditRecord))
/// - Where the event occurred (source)
/// - Source of the event (identity)
/// - Outcome of the event (success/failure)
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AuditEvent {
    /// Call attempt initiated.
    CallAttempt(CallAttempt),

    /// Call successfully established.
    CallEstablished(CallEstablished),

    /// Call terminated.
    CallTerminated(CallTerminated),

    /// Authentication attempt.
    AuthenticationAttempt(AuthenticationAttempt),

    /// Authorization decision.
    AuthorizationDecision(AuthorizationDecision),

    /// Configuration change.
    ConfigurationChange(ConfigurationChange),

    /// Cryptographic key operation.
    CryptoKeyOperation(CryptoKeyOperation),

    /// Denial of Service detected.
    DosDetected(DosDetected),

    /// STIR/SHAKEN verification result.
    StirShakenVerification(StirShakenVerification),

    /// Rate limit triggered.
    RateLimitTriggered(RateLimitTriggered),

    /// System startup.
    SystemStartup(SystemStartup),

    /// System shutdown.
    SystemShutdown(SystemShutdown),

    /// A call failed over from one trunk to the next.
    TrunkFailover(TrunkFailover),

    /// A trunk became reachable or unreachable.
    TrunkReachabilityChanged(TrunkReachabilityChanged),

    /// The CDR pipeline failed to write or is dropping records.
    CdrSinkFailure(CdrSinkFailure),

    /// A CDR file was closed and its digest sidecar written.
    CdrFileRotated(CdrFileRotated),

    /// A CDR file was deleted by retention (age or the count safety cap).
    CdrFileDeleted(CdrFileDeleted),

    /// The audit file reached its size bound and was closed; chained as the
    /// first record of the new file.
    AuditFileRotated(AuditFileRotated),

    /// A rotated audit file was deleted to stay within the capacity bound.
    AuditFileDeleted(AuditFileDeleted),

    /// CDRs were read in bulk through the management plane.
    CdrExport(CdrExport),

    /// Outbound `PASSporT` signing failed (call continues unsigned).
    StirSignFailure(StirSignFailure),

    /// Inbound Identity verification failed (aggregated per trunk + reason).
    StirVerifyFailure(StirVerifyFailure),

    /// STI-CR trust anchors (re)loaded.
    StirTrustAnchorsReloaded(StirTrustAnchorsReloaded),

    /// STI-CR trust-anchor reload failed; the previous set stays active.
    StirTrustAnchorReloadFailed(StirTrustAnchorReloadFailed),

    /// The STIR signing key and certificate were loaded and self-checked.
    StirKeyLoaded(StirKeyLoaded),

    /// STIR failure audit events were dropped because an aggregation table
    /// was full (AU-5 capacity alert).
    StirAuditEventsDropped(StirAuditEventsDropped),

    /// A managed user account was created, modified or removed (or the
    /// attempt failed).
    AccountManagement(AccountManagement),

    /// Audit records were lost (queue full, sink write failure) or a torn
    /// tail was found at startup. Chained by the writer so the loss is
    /// visible inside the trail itself.
    AuditRecordsDropped(AuditRecordsDropped),

    /// A call's anchored media switched between audio and T.38 fax (image),
    /// or the switchover was refused or failed.
    MediaSwitchover(MediaSwitchover),

    /// A SIPREC recording session (RFC 7866) became active for a call.
    RecordingStarted(RecordingStarted),

    /// An active recording session ended.
    RecordingStopped(RecordingStopped),

    /// A call that matched the recording trigger could not be recorded, or
    /// its recording session failed; carries the policy action taken.
    RecordingFailed(RecordingFailed),

    /// A call that matched the recording trigger was deliberately not
    /// recorded (participant opt-out).
    RecordingSkipped(RecordingSkipped),

    /// CRLs were loaded for a TLS path at startup (SR-29).
    TlsRevocationListLoaded(TlsRevocationListLoaded),

    /// Peer certificates were refused by the revocation check (aggregated
    /// per role and reason).
    TlsPeerCertificateRejected(TlsPeerCertificateRejected),
}

impl AuditEvent {
    /// Returns the event type category.
    #[must_use]
    pub const fn event_type(&self) -> AuditEventType {
        match self {
            Self::CallAttempt(_)
            | Self::CallEstablished(_)
            | Self::CallTerminated(_)
            | Self::MediaSwitchover(_)
            | Self::RecordingStarted(_)
            | Self::RecordingStopped(_)
            | Self::RecordingFailed(_)
            | Self::RecordingSkipped(_) => AuditEventType::Call,
            Self::AuthenticationAttempt(_) => AuditEventType::Authentication,
            Self::AuthorizationDecision(_) | Self::CdrExport(_) => AuditEventType::Authorization,
            Self::CryptoKeyOperation(_) | Self::StirSignFailure(_) | Self::StirKeyLoaded(_) => {
                AuditEventType::Cryptographic
            }
            Self::DosDetected(_)
            | Self::StirShakenVerification(_)
            | Self::RateLimitTriggered(_)
            | Self::StirVerifyFailure(_)
            | Self::StirAuditEventsDropped(_)
            | Self::AuditRecordsDropped(_)
            | Self::TlsPeerCertificateRejected(_) => AuditEventType::Security,
            Self::ConfigurationChange(_)
            | Self::TlsRevocationListLoaded(_)
            | Self::StirTrustAnchorsReloaded(_)
            | Self::StirTrustAnchorReloadFailed(_)
            | Self::AccountManagement(_) => AuditEventType::Configuration,
            Self::SystemStartup(_)
            | Self::SystemShutdown(_)
            | Self::TrunkFailover(_)
            | Self::TrunkReachabilityChanged(_)
            | Self::CdrSinkFailure(_)
            | Self::CdrFileRotated(_)
            | Self::CdrFileDeleted(_)
            | Self::AuditFileRotated(_)
            | Self::AuditFileDeleted(_) => AuditEventType::System,
        }
    }
}

/// Call attempt event.
///
/// ## NIST 800-53 Rev5: AU-3 (Content of Audit Records)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallAttempt {
    /// Call identifier.
    pub call_id: CallId,
    /// Calling party URI.
    pub from_uri: String,
    /// Called party URI.
    pub to_uri: String,
    /// Source IP address.
    pub source_ip: IpAddr,
    /// STIR/SHAKEN attestation level, if present.
    pub attestation: Option<AttestationLevel>,
}

/// Call established event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallEstablished {
    /// Call identifier.
    pub call_id: CallId,
    /// Time call was established.
    pub established_at: DateTime<Utc>,
}

/// Call termination reason.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TerminationReason {
    /// Normal hangup by caller.
    CallerHangup,
    /// Normal hangup by callee.
    CalleeHangup,
    /// Call rejected by callee.
    Rejected,
    /// Call canceled before answer.
    Canceled,
    /// Call failed (network error, etc.).
    Failed,
    /// Call timed out.
    Timeout,
    /// Terminated by policy.
    PolicyTerminated,
}

/// Call terminated event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CallTerminated {
    /// Call identifier.
    pub call_id: CallId,
    /// Call duration in seconds.
    pub duration_secs: u64,
    /// Termination reason.
    pub reason: TerminationReason,
}

/// Authentication attempt event.
///
/// ## NIST 800-53 Rev5: IA-2 (Identification and Authentication)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthenticationAttempt {
    /// Username or identity attempting authentication.
    pub identity: String,
    /// Source IP address.
    pub source_ip: IpAddr,
    /// Whether authentication succeeded.
    pub success: bool,
    /// Failure reason if unsuccessful.
    pub failure_reason: Option<String>,
    /// Authentication method used.
    pub method: AuthMethod,
}

/// Authentication method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthMethod {
    /// SIP Digest authentication.
    Digest,
    /// TLS client certificate.
    TlsCertificate,
    /// API key.
    ApiKey,
    /// JWT token.
    Jwt,
    /// Username and password (management-plane admin login).
    Password,
    /// Management-plane session token (HMAC bearer or `sbc_session`
    /// cookie).
    Session,
}

/// Authorization decision event.
///
/// ## NIST 800-53 Rev5: AC-3 (Access Enforcement)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthorizationDecision {
    /// Identity making the request.
    pub identity: String,
    /// Resource being accessed.
    pub resource: String,
    /// Action being performed.
    pub action: String,
    /// Whether access was granted.
    pub granted: bool,
    /// Policy that made the decision.
    pub policy: String,
    /// Source IP address of the request, when known (additive; absent in
    /// records written before it existed).
    ///
    /// ## NIST 800-53 Rev5: AU-3 (Content of Audit Records)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
}

/// Configuration change type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConfigChangeType {
    /// Configuration loaded.
    Loaded,
    /// Configuration reloaded.
    Reloaded,
    /// Configuration modified.
    Modified,
}

/// Configuration change event.
///
/// ## NIST 800-53 Rev5: CM-6 (Configuration Settings)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigurationChange {
    /// Administrator who made the change.
    pub admin: String,
    /// Type of change.
    pub change_type: ConfigChangeType,
    /// Description of what changed.
    pub description: String,
}

/// Cryptographic key operation type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyOperationType {
    /// Key generated.
    Generated,
    /// Key loaded.
    Loaded,
    /// Key rotated.
    Rotated,
    /// Key destroyed.
    Destroyed,
}

/// Cryptographic key operation event.
///
/// ## NIST 800-53 Rev5: SC-12 (Cryptographic Key Establishment)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CryptoKeyOperation {
    /// Key identifier.
    pub key_id: String,
    /// Type of operation.
    pub operation: KeyOperationType,
    /// Algorithm associated with the key.
    pub algorithm: String,
    /// Outcome of the operation. Omitted from the serialized form on
    /// success so records written before this field existed re-serialize
    /// byte-identically (canonical form, see `record::parse_canonical`).
    ///
    /// NIST 800-53 Rev5: AU-3 (outcome of the event)
    #[serde(default, skip_serializing_if = "KeyOperationOutcome::is_success")]
    pub outcome: KeyOperationOutcome,
    /// Failure reason (sanitized: no CR/LF, bounded length). Must never
    /// contain key material or full file paths.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// Maximum length (bytes) of [`CryptoKeyOperation::reason`].
pub const MAX_KEY_OPERATION_REASON_LEN: usize = 256;

impl CryptoKeyOperation {
    /// Successful key operation.
    #[must_use]
    pub fn success(
        key_id: impl Into<String>,
        operation: KeyOperationType,
        algorithm: impl Into<String>,
    ) -> Self {
        Self {
            key_id: key_id.into(),
            operation,
            algorithm: algorithm.into(),
            outcome: KeyOperationOutcome::Success,
            reason: None,
        }
    }

    /// Failed key operation. `reason` is sanitized: control characters
    /// (including CR/LF) are replaced and it is truncated to
    /// [`MAX_KEY_OPERATION_REASON_LEN`] bytes on a char boundary.
    ///
    /// NIST 800-53 Rev5: AU-3, SI-10 (no log injection via reason)
    #[must_use]
    pub fn failure(
        key_id: impl Into<String>,
        operation: KeyOperationType,
        algorithm: impl Into<String>,
        reason: &str,
    ) -> Self {
        Self {
            key_id: key_id.into(),
            operation,
            algorithm: algorithm.into(),
            outcome: KeyOperationOutcome::Failure,
            reason: Some(sanitize_reason(reason)),
        }
    }
}

fn sanitize_reason(reason: &str) -> String {
    let mut out = String::with_capacity(reason.len().min(MAX_KEY_OPERATION_REASON_LEN));
    for c in reason.chars() {
        let c = if c.is_control() { ' ' } else { c };
        if out.len() + c.len_utf8() > MAX_KEY_OPERATION_REASON_LEN {
            break;
        }
        out.push(c);
    }
    out
}

/// Outcome of a [`CryptoKeyOperation`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyOperationOutcome {
    /// Operation succeeded.
    #[default]
    Success,
    /// Operation failed.
    Failure,
}

impl KeyOperationOutcome {
    /// `true` for [`KeyOperationOutcome::Success`].
    #[must_use]
    pub const fn is_success(&self) -> bool {
        matches!(self, Self::Success)
    }
}

/// `DoS` attack type.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DosType {
    /// Global rate limit exceeded.
    GlobalRateExceeded,
    /// Per-IP rate limit exceeded.
    IpRateExceeded,
    /// Malformed message flood.
    MalformedFlood,
    /// SYN flood detected.
    SynFlood,
}

/// Denial of Service detected event.
///
/// ## NIST 800-53 Rev5: SC-5 (Denial of Service Protection)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DosDetected {
    /// Source IP address.
    pub source_ip: IpAddr,
    /// Type of attack detected.
    pub attack_type: DosType,
    /// Additional details.
    pub details: String,
}

/// STIR/SHAKEN verification result event.
///
/// ## NIST 800-53 Rev5: IA-9 (Service Identification)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StirShakenVerification {
    /// Call identifier.
    pub call_id: CallId,
    /// Whether verification succeeded.
    pub success: bool,
    /// Attestation level if successful.
    pub attestation: Option<AttestationLevel>,
    /// Failure reason if unsuccessful.
    pub failure_reason: Option<String>,
}

/// Rate limit triggered event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RateLimitTriggered {
    /// Source IP address.
    pub source_ip: IpAddr,
    /// Rate limit that was exceeded.
    pub limit_name: String,
    /// Current request count.
    pub request_count: u64,
    /// Limit threshold.
    pub threshold: u64,
}

/// System startup event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemStartup {
    /// Version of the SBC.
    pub version: String,
    /// Configuration file path.
    pub config_path: String,
}

/// System shutdown event.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemShutdown {
    /// Shutdown reason.
    pub reason: String,
    /// Whether shutdown was graceful.
    pub graceful: bool,
}

/// Why a call failed over to the next trunk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailoverReason {
    /// The trunk answered with a failover status (408/5xx).
    Status(u16),
    /// No response before Timer B (RFC 3261 §17.1.1.2).
    Timeout,
    /// The INVITE could not be sent (RFC 3261 §8.1.3.1).
    TransportError,
}

/// Trunk failover event.
///
/// ## NIST 800-53 Rev5: CP-8 (Telecommunications Services), AU-2
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrunkFailover {
    /// Call identifier (A-leg Call-ID).
    pub call_id: CallId,
    /// Trunk group of the failed trunk.
    pub group_id: String,
    /// Trunk that failed.
    pub failed_trunk_id: String,
    /// Why the trunk failed.
    pub reason: FailoverReason,
    /// Trunk tried next.
    pub next_trunk_id: String,
}

/// Where a trunk reachability change was detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReachabilitySource {
    /// Local SIP OPTIONS health probe.
    Options,
    /// Trunk-services agent status publish.
    Agent,
    /// The agent stopped reporting the trunk, so its last "down" no longer
    /// counts.
    AgentSilent,
}

/// Trunk reachability change event.
///
/// ## NIST 800-53 Rev5: CP-8 (Telecommunications Services), AU-2
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrunkReachabilityChanged {
    /// Trunk identifier.
    pub trunk_id: String,
    /// New reachability.
    pub reachable: bool,
    /// Detector of the change.
    pub source: ReachabilitySource,
}

/// CDR pipeline failure.
///
/// ## NIST 800-53 Rev5: AU-5 (Response to Audit Logging Process Failures)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdrSinkFailure {
    /// `"write_error"`, `"queue_full"` or `"writer_dead"`.
    pub reason: String,
    /// Error text or drop count; never record content.
    pub detail: String,
}

/// CDR file rotation.
///
/// ## NIST 800-53 Rev5: AU-9 (Protection of Audit Information), AU-11
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdrFileRotated {
    /// Closed file path.
    pub file: String,
    /// Hex SHA-384 of the closed file.
    pub sha384: String,
}

/// A CDR file was deleted by retention.
///
/// ## NIST 800-53 Rev5: AU-11 (Audit Record Retention), AU-4, SI-12
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdrFileDeleted {
    /// Deleted file path.
    pub file: String,
    /// CDR stream of the file: `calls` or `attempts`.
    pub stream: String,
    /// `age` (older than `retention_days`) or `count_cap` (safety cap).
    pub reason: String,
    /// File age at deletion, in seconds.
    pub age_secs: u64,
    /// Deleted by the count cap before `retention_days` elapsed.
    pub early: bool,
}

/// The audit file was closed at its size bound and a new file started.
///
/// ## NIST 800-53 Rev5: AU-4, AU-9 (chain continues across files)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFileRotated {
    /// Path the closed file was renamed to.
    pub file: String,
    /// Hex SHA-384 of the closed file.
    pub sha384: String,
    /// Sequence of the last record in the closed file.
    pub last_sequence: u64,
}

/// A rotated audit file was deleted.
///
/// ## NIST 800-53 Rev5: AU-4, AU-5 (capacity action is itself audited)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditFileDeleted {
    /// Deleted file path.
    pub file: String,
    /// Why: `capacity` (oldest file dropped at the capacity bound) or
    /// `disk_full` (dropped to reclaim space after a failed write).
    pub reason: String,
    /// First sequence in the deleted file (from its name), when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_sequence: Option<u64>,
    /// Last sequence in the deleted file (the next file's first, minus one),
    /// when known. Together with `first_sequence` the lost range (AU-5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_sequence: Option<u64>,
}

/// Account-management action.
///
/// ## NIST 800-53 Rev5: AC-2 (Account Management)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccountAction {
    /// Account created.
    Create,
    /// Account modified (attributes, credential or enabled flag).
    Update,
    /// Account removed.
    Delete,
}

/// A management-plane change to a managed (SIP) user account.
///
/// Never carries the password, HA1 or any other authenticator.
///
/// ## NIST 800-53 Rev5: AC-2 (Account Management), AC-2(4) (Automated Audit
/// Actions), AU-3 (Content of Audit Records)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountManagement {
    /// Authenticated principal that requested the change.
    pub actor: String,
    /// Issuer that authenticated `actor` (OIDC `iss`), when applicable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_issuer: Option<String>,
    /// Target account identifier (empty when not yet assigned/unknown).
    pub target_user_id: String,
    /// Target account username, when known.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_username: String,
    /// What was attempted.
    pub action: AccountAction,
    /// Whether the change was applied.
    pub success: bool,
    /// Fixed failure token (`not_found`, `already_exists`, `invalid`,
    /// `storage`); `None` on success. Never contains backend error text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    /// Source IP address of the request, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_ip: Option<IpAddr>,
    /// Which attribute groups an update touched (`password`, `enabled`,
    /// `username`, `profile`), so credential resets and enable/disable are
    /// distinguishable from edits. Names only, never values.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changed: Vec<String>,
}

/// Bulk CDR read (export) by a management user. CDRs carry PII.
///
/// ## NIST 800-53 Rev5: AU-2, AC-3, SI-12
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CdrExport {
    /// Authenticated principal: the REST user in sbc-api; in the daemon the
    /// gRPC client certificate name (`cert:<name>`), or `unauthenticated`
    /// on a loopback listener without mTLS.
    pub user: String,
    /// End user the authenticated principal says it acts for (gRPC
    /// `x-sbc-user`). Caller-asserted, never the principal. Additive.
    ///
    /// ## NIST 800-53 Rev5: AU-3 (Content of Audit Records)
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub on_behalf_of: String,
    /// Filter as given (query string form).
    pub filter: String,
    /// Records returned.
    pub count: u64,
    /// Export format.
    pub format: String,
    /// Outcome: `success`, `truncated`, `failed`, `busy` or `denied`.
    ///
    /// ## NIST 800-53 Rev5: AU-3 (Content of Audit Records)
    #[serde(default)]
    pub outcome: String,
}

/// Outbound STIR signing failure.
///
/// ## NIST 800-53 Rev5: AU-2, AU-3, SC-13
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StirSignFailure {
    /// Hex SHA-384 prefix of the A-leg Call-ID (no raw Call-ID).
    pub call_id_hash: String,
    /// Egress trunk.
    pub trunk: String,
    /// Fixed reason token: `key-unusable`, `cert-expired`, `no-attestation`,
    /// `bad-number`.
    pub reason: String,
    /// Failures folded into this event (>= 1); one event is emitted per
    /// (`trunk`, `reason`) per aggregation window.
    pub count: u64,
}

/// Inbound STIR verification failures, aggregated.
///
/// One event is emitted per (`source_trunk`, `reason`) per aggregation window
/// so an attacker sending bad Identity headers cannot flood the audit log.
///
/// ## NIST 800-53 Rev5: AU-2, AU-3, IA-9, SI-10
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StirVerifyFailure {
    /// Hex SHA-384 prefix of the first Call-ID in the window.
    pub call_id_hash: String,
    /// Ingress trunk.
    pub source_trunk: String,
    /// Source IP of the first failure in the window.
    pub source_ip: Option<IpAddr>,
    /// Host of the `x5u` URL (no path), if known.
    pub x5u_host: Option<String>,
    /// Fixed failure reason token (see `proto_stir_shaken::FailureReason`).
    pub reason: String,
    /// Action taken: `pass`, `mark` or `reject`.
    pub action: String,
    /// Failures folded into this event (>= 1).
    pub count: u64,
}

/// Trust-anchor set loaded.
///
/// ## NIST 800-53 Rev5: SC-17 (PKI Certificates), CM-6
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StirTrustAnchorsReloaded {
    /// Anchors loaded.
    pub count: u64,
    /// Hex SHA-384 over the concatenated anchor DER.
    pub sha384: String,
}

/// Trust-anchor reload failure.
///
/// ## NIST 800-53 Rev5: SC-17, AU-5
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StirTrustAnchorReloadFailed {
    /// Error text (path / parse error; never key material).
    pub reason: String,
}

/// STIR failure events dropped since the previous report because an
/// aggregation table was full of live keys.
///
/// ## NIST 800-53 Rev5: AU-5 (Response to Audit Logging Process Failures)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StirAuditEventsDropped {
    /// Events dropped since the previous report (>= 1).
    pub count: u64,
    /// Total dropped since startup.
    pub total: u64,
}

/// Audit records lost since the previous marker of the same reason.
///
/// ## NIST 800-53 Rev5: AU-5 (Response to Audit Logging Process Failures), AU-9
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditRecordsDropped {
    /// Records lost since the previous marker of this reason (0 for a torn
    /// tail whose fragment was not a whole record).
    pub count: u64,
    /// Total lost for this reason since startup.
    pub total: u64,
    /// Why the records were lost.
    pub reason: AuditDropReason,
}

/// Cause of an [`AuditRecordsDropped`] marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditDropReason {
    /// The bounded writer queue was full.
    QueueFull,
    /// The sink failed to persist the record (e.g. ENOSPC).
    SinkWriteFailed,
    /// The audit file ended in an unterminated or unreadable tail at open
    /// (crash-torn write or tamper); the chain resumes after the last good
    /// record.
    TornTail,
    /// The sink refused the record because the audit capacity bound was
    /// reached (`stop` capacity action) or the volume is full.
    CapacityExhausted,
    /// The aggregator's key table was full of live keys, so a rate-limited
    /// failure record was not emitted (SC-5).
    Aggregated,
}

/// CRLs loaded for one TLS path at startup.
///
/// ## NIST 800-53 Rev5: IA-5(2), SC-17, CM-6, AU-3
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsRevocationListLoaded {
    /// TLS path: `sip_tls`, `trunk_tls`, `srs_tls` or `cdr_syslog`.
    pub role: String,
    /// Configured CRL file or directory.
    pub path: String,
    /// CRLs loaded.
    pub crl_count: u64,
    /// Revoked entries across the CRLs.
    pub revoked_entries: u64,
    /// Earliest `nextUpdate` (Unix seconds), if any CRL has one.
    pub next_update: Option<i64>,
    /// CRLs already past `nextUpdate` at load.
    pub expired_count: u64,
    /// Policy applied: `check_depth`, `unknown`, `expired_crl` tokens,
    /// e.g. `chain,deny,reject`.
    pub policy: String,
}

/// Peer certificates refused by the revocation check, aggregated.
///
/// One event per (`role`, `reason`) per aggregation window (60 s); later
/// rejections in the window are carried on `count`.
///
/// ## NIST 800-53 Rev5: IA-5(2), IA-3, AU-2, AU-3, SC-5
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TlsPeerCertificateRejected {
    /// TLS path: `sip_tls`, `trunk_tls`, `srs_tls` or `cdr_syslog`.
    pub role: String,
    /// `revoked`, `unknown_status`, `crl_expired` or `crl_invalid`.
    pub reason: String,
    /// Peer address of the latest rejection, if known.
    pub peer: Option<IpAddr>,
    /// Rejections folded into this event (>= 1).
    pub count: u64,
}

/// Signing key loaded.
///
/// ## NIST 800-53 Rev5: SC-12, SC-17
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StirKeyLoaded {
    /// Hex SHA-384 fingerprint of the signing certificate.
    pub cert_fingerprint_sha384: String,
    /// Certificate `notAfter` (Unix seconds).
    pub not_after: u64,
}

/// Media kind of an anchored call stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchoverMediaKind {
    /// Audio (RTP).
    Audio,
    /// Image (T.38 fax over UDPTL, RFC 3362).
    Image,
}

/// Which call leg sent the switchover offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchoverOriginator {
    /// The A-leg (caller side).
    ALeg,
    /// The B-leg (callee side).
    BLeg,
}

/// Outcome of a media switchover.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchoverOutcome {
    /// The far side accepted and the relay now carries the new kind.
    Accepted,
    /// The SBC refused the offer locally (488, not forwarded).
    RejectedLocal,
    /// The far side refused (non-2xx or declined stream); media unchanged.
    RejectedRemote,
    /// The switchover was accepted in signalling but the SBC could not
    /// anchor it; the call is torn down.
    Failed,
}

/// Why a media switchover was refused or failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchoverReason {
    /// `media.t38.enabled = false`.
    T38Disabled,
    /// The leg is DTLS-SRTP terminated; UDPTL cannot be carried.
    SrtpTerminate,
    /// The image stream uses a transport other than `udptl`.
    UnsupportedTransport,
    /// The T.38 SDP attributes were malformed.
    MalformedT38Sdp,
    /// `T38FaxUdpEC` is not in `media.t38.allowed_ec`.
    EcNotAllowed,
    /// The far side answered 488 Not Acceptable Here.
    #[serde(rename = "remote_488")]
    Remote488,
    /// The far side's dialog is gone (408 or 481, RFC 5057 §5.2).
    RemoteDialogLost,
    /// The far side answered any other non-2xx final response (e.g. 5xx).
    RemoteRejected,
    /// The far side declined the stream (port 0) or kept the old kind.
    #[serde(rename = "remote_port0")]
    RemotePort0,
    /// The media relay could not be updated.
    RelayUpdateFailed,
    /// The call has an active recording session and
    /// `recording.on_failure = reject`: T.38 cannot be recorded, so the
    /// switch is refused locally (488) rather than ending the recording.
    RecordingActive,
}

/// Transport of the switched-to stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwitchoverTransport {
    /// UDPTL (ITU-T T.38 Annex D).
    Udptl,
}

/// Media switchover (audio <-> T.38 fax) event.
///
/// Every field is an SBC-chosen enum or number; no SIP-supplied string is
/// written to the record (audit-injection safe).
///
/// ## NIST 800-53 Rev5: AU-2, AU-3, AU-12; CM-7 (fail-closed T.38 gate)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MediaSwitchover {
    /// Internal SBC session identifier (correlates with the call's other
    /// audit records; not the raw SIP Call-ID).
    pub call_id: String,
    /// Media kind before the switchover.
    pub from_kind: SwitchoverMediaKind,
    /// Media kind requested.
    pub to_kind: SwitchoverMediaKind,
    /// Leg that sent the offer.
    pub originator: SwitchoverOriginator,
    /// Outcome.
    pub outcome: SwitchoverOutcome,
    /// Reason, for any outcome other than `accepted`.
    pub reason: Option<SwitchoverReason>,
    /// Transport of the image stream, when switching to image.
    pub transport: Option<SwitchoverTransport>,
    /// `T38MaxBitRate` forwarded after clamping, if present.
    pub max_bit_rate: Option<u32>,
    /// New remote media address of the answering leg, as validated by the
    /// SBC (source-admitted), on an accepted switchover (AU-3 "where").
    #[serde(default)]
    pub remote_media: Option<std::net::SocketAddr>,
}

/// How the SBC relays the recorded call's media (which tap feeds the
/// recording fork).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordingRelay {
    /// Opaque relay of cleartext RTP.
    Opaque,
    /// DTLS-SRTP terminated at the SBC on each leg.
    DtlsTerminated,
}

/// Why an active recording session ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordingStopReason {
    /// The recorded call ended (RFC 3261 §15: the SRC sends BYE on the RS).
    CallEnded,
    /// The SRS ended the recording session with a BYE.
    SrsBye,
    /// The call's media changed to a kind the SBC cannot record (T.38
    /// switch under `on_failure = continue`).
    MediaNotRecordable,
    /// The SBC is shutting down.
    Shutdown,
}

/// Why a call that matched the recording trigger was not (or is no longer)
/// recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordingFailReason {
    /// `recording.max_sessions` reached (SC-5).
    NoSessionSlot,
    /// The SBC cannot read the call's media (SRTP passthrough, direct T.38,
    /// no in-process media pipeline).
    MediaNotRecordable,
    /// The media fork could not be prepared or activated.
    ForkSetup,
    /// The RS INVITE could not be sent to the SRS (connect failure).
    SrsUnreachable,
    /// The TLS handshake with the SRS failed (certificate or name check).
    SrsTls,
    /// The SRS answered the RS INVITE with a non-2xx final response other
    /// than 488.
    SrsRejected,
    /// The SRS answered 488 Not Acceptable Here (typically an SRS without
    /// `AEAD_AES_256_GCM` SRTP).
    #[serde(rename = "srs_not_acceptable_488")]
    SrsNotAcceptable488,
    /// No final response within `recording.rs_invite_timeout_ms` or Timer B
    /// (RFC 3261 §17.1.1.2).
    SrsTimeout,
    /// The SRS 2xx carried no usable SDP answer (RFC 4568 §6, RFC 7866 §7).
    SrsBadAnswer,
    /// The SRS ended the recording session before the call ended.
    SrsBye,
    /// The media controller does not implement the recording fork (remote
    /// media node).
    RemoteMediaUnsupported,
    /// The call ended on its own before the recording session was
    /// established (the RS INVITE was still unanswered, or the fork was not
    /// active yet). Not an SRS failure; nothing was recorded.
    CallEndedDuringSetup,
}

impl RecordingFailReason {
    /// Every reason, in declaration order (for fixed-name metric export).
    pub const ALL: [Self; 12] = [
        Self::NoSessionSlot,
        Self::MediaNotRecordable,
        Self::ForkSetup,
        Self::SrsUnreachable,
        Self::SrsTls,
        Self::SrsRejected,
        Self::SrsNotAcceptable488,
        Self::SrsTimeout,
        Self::SrsBadAnswer,
        Self::SrsBye,
        Self::RemoteMediaUnsupported,
        Self::CallEndedDuringSetup,
    ];

    /// The serialized token (identical to the serde form).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoSessionSlot => "no_session_slot",
            Self::MediaNotRecordable => "media_not_recordable",
            Self::ForkSetup => "fork_setup",
            Self::SrsUnreachable => "srs_unreachable",
            Self::SrsTls => "srs_tls",
            Self::SrsRejected => "srs_rejected",
            Self::SrsNotAcceptable488 => "srs_not_acceptable_488",
            Self::SrsTimeout => "srs_timeout",
            Self::SrsBadAnswer => "srs_bad_answer",
            Self::SrsBye => "srs_bye",
            Self::RemoteMediaUnsupported => "remote_media_unsupported",
            Self::CallEndedDuringSetup => "call_ended_during_setup",
        }
    }
}

/// What `recording.on_failure` did with the call after a recording failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordingFailAction {
    /// The call was refused or torn down (`on_failure = reject`).
    CallRejected,
    /// The call continues unrecorded (`on_failure = continue`).
    ContinuedUnrecorded,
    /// An emergency call continues unrecorded regardless of policy.
    EmergencyContinued,
    /// The call had already ended when the failure was recorded: the policy
    /// had nothing to act on.
    CallAlreadyEnded,
}

/// Why a matched call was deliberately not recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecordingSkipReason {
    /// A participant's SDP carried `a=recordpref:off` (RFC 7866 §7.1.3; or
    /// the non-standard alias `never`) and
    /// `recording.recordpref_never = honour`.
    ParticipantOptOut,
}

/// Recording session started.
///
/// Every field is an SBC-chosen enum, number or internal identifier; no
/// SIP-supplied string is written to the record (audit-injection safe).
///
/// ## NIST 800-53 Rev5: AU-14 (Session Audit), AU-2, AU-3, AU-12
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordingStarted {
    /// Internal SBC session identifier (as in `media_switchover`; not the
    /// raw SIP Call-ID).
    pub call_id: String,
    /// RFC 7865 recording session identifier (SBC-generated; not the RS
    /// Call-ID).
    pub recording_session_id: String,
    /// Milliseconds between the call's answer and the recording session
    /// becoming active (the unrecorded window at call start).
    pub start_offset_ms: u64,
    /// Relay mode feeding the fork.
    pub relay: RecordingRelay,
}

/// Recording session stopped.
///
/// ## NIST 800-53 Rev5: AU-14, AU-2, AU-3, AU-12
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordingStopped {
    /// Internal SBC session identifier.
    pub call_id: String,
    /// RFC 7865 recording session identifier.
    pub recording_session_id: String,
    /// Why the recording ended.
    pub reason: RecordingStopReason,
    /// How long the recording session was active, in milliseconds.
    pub duration_ms: u64,
}

/// Recording failed; `action` is what the failure policy did with the call.
///
/// ## NIST 800-53 Rev5: AU-5 (Response to Audit Logging Process Failures),
/// AU-14, AU-2, AU-3, AU-12, SC-24
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordingFailed {
    /// Internal SBC session identifier.
    pub call_id: String,
    /// RFC 7865 recording session identifier, when one was allocated
    /// before the failure.
    #[serde(default)]
    pub recording_session_id: Option<String>,
    /// Why recording failed.
    pub reason: RecordingFailReason,
    /// What happened to the call.
    pub action: RecordingFailAction,
    /// Final SIP status from the SRS, when the failure was a response.
    #[serde(default)]
    pub sip_status: Option<u16>,
}

/// Recording skipped for a matched call.
///
/// ## NIST 800-53 Rev5: AU-14, AU-2, AU-3, AU-12; PT-5
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordingSkipped {
    /// Internal SBC session identifier.
    pub call_id: String,
    /// Why recording was skipped.
    pub reason: RecordingSkipReason,
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    #[test]
    fn media_switchover_serializes_enums_only() {
        let e = AuditEvent::MediaSwitchover(MediaSwitchover {
            call_id: "sess-1".into(),
            from_kind: SwitchoverMediaKind::Audio,
            to_kind: SwitchoverMediaKind::Image,
            originator: SwitchoverOriginator::ALeg,
            outcome: SwitchoverOutcome::RejectedRemote,
            reason: Some(SwitchoverReason::Remote488),
            transport: Some(SwitchoverTransport::Udptl),
            max_bit_rate: Some(14400),
            remote_media: None,
        });
        assert_eq!(e.event_type(), AuditEventType::Call);
        let json = serde_json::to_string(&e).unwrap();
        for needle in [
            r#""type":"media_switchover""#,
            r#""from_kind":"audio""#,
            r#""to_kind":"image""#,
            r#""originator":"a_leg""#,
            r#""outcome":"rejected_remote""#,
            r#""reason":"remote_488""#,
            r#""transport":"udptl""#,
        ] {
            assert!(json.contains(needle), "{json}");
        }
        let r = serde_json::to_string(&SwitchoverReason::RemotePort0).unwrap();
        assert_eq!(r, r#""remote_port0""#);
        let r = serde_json::to_string(&SwitchoverReason::MalformedT38Sdp).unwrap();
        assert_eq!(r, r#""malformed_t38_sdp""#);
        let r = serde_json::to_string(&SwitchoverReason::RecordingActive).unwrap();
        assert_eq!(r, r#""recording_active""#);
    }

    #[test]
    fn recording_started_serializes_enums_only() {
        let e = AuditEvent::RecordingStarted(RecordingStarted {
            call_id: "sess-1".into(),
            recording_session_id: "rs-1".into(),
            start_offset_ms: 42,
            relay: RecordingRelay::DtlsTerminated,
        });
        assert_eq!(e.event_type(), AuditEventType::Call);
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"type":"recording_started","call_id":"sess-1","recording_session_id":"rs-1","start_offset_ms":42,"relay":"dtls_terminated"}"#
        );
        let r = serde_json::to_string(&RecordingRelay::Opaque).unwrap();
        assert_eq!(r, r#""opaque""#);
    }

    #[test]
    fn recording_stopped_serializes_enums_only() {
        let e = AuditEvent::RecordingStopped(RecordingStopped {
            call_id: "sess-1".into(),
            recording_session_id: "rs-1".into(),
            reason: RecordingStopReason::CallEnded,
            duration_ms: 9000,
        });
        assert_eq!(e.event_type(), AuditEventType::Call);
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"type":"recording_stopped","call_id":"sess-1","recording_session_id":"rs-1","reason":"call_ended","duration_ms":9000}"#
        );
        for (reason, token) in [
            (RecordingStopReason::CallEnded, "call_ended"),
            (RecordingStopReason::SrsBye, "srs_bye"),
            (
                RecordingStopReason::MediaNotRecordable,
                "media_not_recordable",
            ),
            (RecordingStopReason::Shutdown, "shutdown"),
        ] {
            let json = serde_json::to_string(&reason).unwrap();
            assert_eq!(json, format!("\"{token}\""));
        }
    }

    #[test]
    fn recording_failed_serializes_enums_only() {
        let e = AuditEvent::RecordingFailed(RecordingFailed {
            call_id: "sess-1".into(),
            recording_session_id: Some("rs-1".into()),
            reason: RecordingFailReason::SrsNotAcceptable488,
            action: RecordingFailAction::CallRejected,
            sip_status: Some(488),
        });
        assert_eq!(e.event_type(), AuditEventType::Call);
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"type":"recording_failed","call_id":"sess-1","recording_session_id":"rs-1","reason":"srs_not_acceptable_488","action":"call_rejected","sip_status":488}"#
        );
        // Failure before any RS exists: no session ID, no status.
        let e = AuditEvent::RecordingFailed(RecordingFailed {
            call_id: "sess-2".into(),
            recording_session_id: None,
            reason: RecordingFailReason::NoSessionSlot,
            action: RecordingFailAction::EmergencyContinued,
            sip_status: None,
        });
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"type":"recording_failed","call_id":"sess-2","recording_session_id":null,"reason":"no_session_slot","action":"emergency_continued","sip_status":null}"#
        );
        let a = serde_json::to_string(&RecordingFailAction::ContinuedUnrecorded).unwrap();
        assert_eq!(a, r#""continued_unrecorded""#);
        let a = serde_json::to_string(&RecordingFailAction::CallAlreadyEnded).unwrap();
        assert_eq!(a, r#""call_already_ended""#);
        // The optional fields may be absent on read.
        let back: AuditEvent = serde_json::from_str(
            r#"{"type":"recording_failed","call_id":"s","reason":"srs_tls","action":"call_rejected"}"#,
        )
        .unwrap();
        assert!(matches!(
            back,
            AuditEvent::RecordingFailed(RecordingFailed {
                recording_session_id: None,
                reason: RecordingFailReason::SrsTls,
                sip_status: None,
                ..
            })
        ));
    }

    /// The metric-name token of every failure reason is its serde token,
    /// and `ALL` lists each reason once.
    #[test]
    fn recording_fail_reason_tokens_match_serde() {
        let expected = [
            "no_session_slot",
            "media_not_recordable",
            "fork_setup",
            "srs_unreachable",
            "srs_tls",
            "srs_rejected",
            "srs_not_acceptable_488",
            "srs_timeout",
            "srs_bad_answer",
            "srs_bye",
            "remote_media_unsupported",
            "call_ended_during_setup",
        ];
        assert_eq!(RecordingFailReason::ALL.len(), expected.len());
        for (reason, token) in RecordingFailReason::ALL.into_iter().zip(expected) {
            assert_eq!(reason.as_str(), token);
            let json = serde_json::to_string(&reason).unwrap();
            assert_eq!(json, format!("\"{token}\""));
            let back: RecordingFailReason = serde_json::from_str(&json).unwrap();
            assert_eq!(back, reason);
        }
    }

    #[test]
    fn recording_skipped_serializes_enums_only() {
        let e = AuditEvent::RecordingSkipped(RecordingSkipped {
            call_id: "sess-1".into(),
            reason: RecordingSkipReason::ParticipantOptOut,
        });
        assert_eq!(e.event_type(), AuditEventType::Call);
        assert_eq!(
            serde_json::to_string(&e).unwrap(),
            r#"{"type":"recording_skipped","call_id":"sess-1","reason":"participant_opt_out"}"#
        );
    }

    #[test]
    fn stir_events_serialize_and_categorize() {
        let e = AuditEvent::StirVerifyFailure(StirVerifyFailure {
            call_id_hash: "ab".into(),
            source_trunk: "carrier".into(),
            source_ip: None,
            x5u_host: Some("cert.example.invalid".into()),
            reason: "bad-signature".into(),
            action: "mark".into(),
            count: 3,
        });
        assert_eq!(e.event_type(), AuditEventType::Security);
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains(r#""type":"stir_verify_failure""#), "{json}");
        let k = AuditEvent::StirKeyLoaded(StirKeyLoaded {
            cert_fingerprint_sha384: "00".into(),
            not_after: 1,
        });
        assert_eq!(k.event_type(), AuditEventType::Cryptographic);
        let d = AuditEvent::StirAuditEventsDropped(StirAuditEventsDropped { count: 2, total: 5 });
        assert_eq!(d.event_type(), AuditEventType::Security);
        let json = serde_json::to_string(&d).unwrap();
        assert!(
            json.contains(r#""type":"stir_audit_events_dropped""#),
            "{json}"
        );
    }

    use super::*;

    #[test]
    fn tls_revocation_events_serialize_and_categorize() {
        let l = AuditEvent::TlsRevocationListLoaded(TlsRevocationListLoaded {
            role: "trunk_tls".into(),
            path: "/etc/sbc/trunk-crl".into(),
            crl_count: 2,
            revoked_entries: 5,
            next_update: Some(1),
            expired_count: 0,
            policy: "chain,deny,reject".into(),
        });
        assert_eq!(l.event_type(), AuditEventType::Configuration);
        let json = serde_json::to_string(&l).unwrap();
        assert!(
            json.contains(r#""type":"tls_revocation_list_loaded""#),
            "{json}"
        );
        let r = AuditEvent::TlsPeerCertificateRejected(TlsPeerCertificateRejected {
            role: "sip_tls".into(),
            reason: "revoked".into(),
            peer: Some(IpAddr::from([192, 0, 2, 1])),
            count: 3,
        });
        assert_eq!(r.event_type(), AuditEventType::Security);
        let json = serde_json::to_string(&r).unwrap();
        assert!(
            json.contains(r#""type":"tls_peer_certificate_rejected""#),
            "{json}"
        );
        assert!(json.contains(r#""count":3"#), "{json}");
    }

    #[test]
    fn crypto_key_operation_success_is_byte_compatible() {
        // Golden: pre-outcome-field serialization must be unchanged.
        let e = AuditEvent::CryptoKeyOperation(CryptoKeyOperation::success(
            "k",
            KeyOperationType::Loaded,
            "ECDSA-P384",
        ));
        let json = serde_json::to_string(&e).unwrap();
        assert_eq!(
            json,
            r#"{"type":"crypto_key_operation","key_id":"k","operation":"Loaded","algorithm":"ECDSA-P384"}"#
        );
        let back: AuditEvent = serde_json::from_str(&json).unwrap();
        let op = match back {
            AuditEvent::CryptoKeyOperation(op) => Some(op),
            _ => None,
        }
        .unwrap();
        assert_eq!(op.outcome, KeyOperationOutcome::Success);
        assert!(op.reason.is_none());
    }

    #[test]
    fn crypto_key_operation_failure_round_trips_and_sanitizes() {
        let long = format!("bad\r\nINJECT {}", "x".repeat(400));
        let op = CryptoKeyOperation::failure("k", KeyOperationType::Loaded, "ECDSA-P384", &long);
        let r = op.reason.clone().unwrap();
        assert!(!r.contains('\n') && !r.contains('\r'));
        assert!(r.len() <= MAX_KEY_OPERATION_REASON_LEN);
        let e = AuditEvent::CryptoKeyOperation(op);
        assert_eq!(e.event_type(), AuditEventType::Cryptographic);
        let json = serde_json::to_string(&e).unwrap();
        assert!(json.contains(r#""outcome":"failure""#), "{json}");
        let back: AuditEvent = serde_json::from_str(&json).unwrap();
        let op = match back {
            AuditEvent::CryptoKeyOperation(op) => Some(op),
            _ => None,
        }
        .unwrap();
        assert_eq!(op.outcome, KeyOperationOutcome::Failure);
    }

    #[test]
    fn audit_records_dropped_serializes_snake_case_and_is_security() {
        let d = AuditEvent::AuditRecordsDropped(AuditRecordsDropped {
            count: 3,
            total: 7,
            reason: AuditDropReason::QueueFull,
        });
        assert_eq!(d.event_type(), AuditEventType::Security);
        let json = serde_json::to_string(&d).unwrap();
        assert_eq!(
            json,
            r#"{"type":"audit_records_dropped","count":3,"total":7,"reason":"queue_full"}"#
        );
        let json = serde_json::to_string(&AuditDropReason::SinkWriteFailed).unwrap();
        assert_eq!(json, r#""sink_write_failed""#);
        let json = serde_json::to_string(&AuditDropReason::TornTail).unwrap();
        assert_eq!(json, r#""torn_tail""#);
    }

    #[test]
    fn test_event_type_categorization() {
        let call_event = AuditEvent::CallAttempt(CallAttempt {
            call_id: CallId::new("test"),
            from_uri: "sip:a@example.com".to_string(),
            to_uri: "sip:b@example.com".to_string(),
            source_ip: "::1".parse().expect("valid loopback"),
            attestation: None,
        });

        assert_eq!(call_event.event_type(), AuditEventType::Call);
    }

    #[test]
    fn test_event_serialization() {
        let event = AuditEvent::AuthenticationAttempt(AuthenticationAttempt {
            identity: "alice".to_string(),
            source_ip: "::1".parse().expect("valid loopback"),
            success: true,
            failure_reason: None,
            method: AuthMethod::Digest,
        });

        let json = serde_json::to_string(&event).expect("serialize event");
        assert!(json.contains("authentication_attempt"));
        assert!(json.contains("alice"));
    }

    fn as_authz(event: AuditEvent) -> Option<AuthorizationDecision> {
        match event {
            AuditEvent::AuthorizationDecision(d) => Some(d),
            _ => None,
        }
    }

    #[test]
    fn authorization_decision_source_ip_is_additive() {
        let old = r#"{"type":"authorization_decision","identity":"a","resource":"sip:911@x","action":"INVITE","granted":false,"policy":"vps"}"#;
        let d = as_authz(serde_json::from_str(old).unwrap()).unwrap();
        assert_eq!(d.source_ip, None);
        let none = serde_json::to_string(&AuditEvent::AuthorizationDecision(d.clone())).unwrap();
        assert!(!none.contains("source_ip"));

        let with = AuditEvent::AuthorizationDecision(AuthorizationDecision {
            source_ip: Some("192.0.2.7".parse().unwrap()),
            ..d
        });
        let json = serde_json::to_string(&with).unwrap();
        assert!(json.contains(r#""source_ip":"192.0.2.7""#));
        let back = as_authz(serde_json::from_str(&json).unwrap()).unwrap();
        assert_eq!(back.source_ip, Some("192.0.2.7".parse().unwrap()));
    }

    #[test]
    fn cdr_export_is_authorization_and_outcome_is_additive() {
        let old = r#"{"user":"op1","filter":"","count":2,"format":"csv"}"#;
        let e: CdrExport = serde_json::from_str(old).unwrap();
        assert_eq!(e.outcome, "");
        assert_eq!(e.on_behalf_of, "");
        let json = serde_json::to_string(&e).unwrap();
        assert!(!json.contains("on_behalf_of"), "{json}");
        assert_eq!(
            AuditEvent::CdrExport(e).event_type(),
            AuditEventType::Authorization
        );
    }

    #[test]
    fn trunk_events_serialize_and_categorize() {
        let failover = AuditEvent::TrunkFailover(TrunkFailover {
            call_id: CallId::new("c\"1"),
            group_id: "g".to_string(),
            failed_trunk_id: "t1".to_string(),
            reason: FailoverReason::Status(503),
            next_trunk_id: "t2".to_string(),
        });
        assert_eq!(failover.event_type(), AuditEventType::System);
        let json = serde_json::to_string(&failover).unwrap();
        assert!(json.contains(r#""type":"trunk_failover""#));
        assert!(json.contains(r#""reason":{"status":503}"#));
        assert!(json.contains(r#"c\"1"#), "call_id JSON-escaped: {json}");
        let t = serde_json::to_string(&FailoverReason::TransportError).unwrap();
        assert_eq!(t, r#""transport_error""#);

        let reach = AuditEvent::TrunkReachabilityChanged(TrunkReachabilityChanged {
            trunk_id: "t1".to_string(),
            reachable: false,
            source: ReachabilitySource::Options,
        });
        assert_eq!(reach.event_type(), AuditEventType::System);
        let json = serde_json::to_string(&reach).unwrap();
        assert!(json.contains(r#""type":"trunk_reachability_changed""#));
        assert!(json.contains(r#""source":"options""#));
        let silent = serde_json::to_string(&ReachabilitySource::AgentSilent).unwrap();
        assert_eq!(silent, r#""agent_silent""#);
        let back: AuditEvent = serde_json::from_str(&json).unwrap();
        assert!(matches!(back, AuditEvent::TrunkReachabilityChanged(r) if !r.reachable));
    }

    #[test]
    fn account_management_serializes_without_secrets() {
        let ev = AuditEvent::AccountManagement(AccountManagement {
            actor: "op1".to_string(),
            actor_issuer: Some("https://idp.example.invalid".to_string()),
            target_user_id: "u-1".to_string(),
            target_username: "alice".to_string(),
            action: AccountAction::Create,
            success: false,
            failure_reason: Some("already_exists".to_string()),
            source_ip: None,
            changed: vec!["password".to_string()],
        });
        assert_eq!(ev.event_type(), AuditEventType::Configuration);
        let json = serde_json::to_string(&ev).unwrap();
        assert!(json.contains(r#""type":"account_management""#), "{json}");
        assert!(json.contains(r#""action":"create""#), "{json}");
        assert!(!json.contains("source_ip"), "{json}");
        assert!(json.contains(r#""changed":["password"]"#), "{json}");
        assert!(json.contains(r#""actor_issuer""#), "{json}");
        let back: AuditEvent = serde_json::from_str(&json).unwrap();
        assert!(matches!(back, AuditEvent::AccountManagement(a) if !a.success));
    }

    /// QA (POA&M-166, SI-10): every control char is replaced, the cap is
    /// exact, and truncation never splits a multi-byte char.
    #[test]
    fn qa_key_operation_reason_sanitization_edges() {
        let f = |r: &str| {
            CryptoKeyOperation::failure("k", KeyOperationType::Loaded, "ECDSA-P384", r)
                .reason
                .unwrap()
        };
        let r = f("a\tb\0c\x1bd\x7fe\u{85}f");
        assert!(!r.chars().any(char::is_control), "{r:?}");
        assert_eq!(r, "a b c d e f");
        let exact = "x".repeat(MAX_KEY_OPERATION_REASON_LEN);
        assert_eq!(f(&exact), exact);
        let r = f(&format!(
            "{}\u{20ac}",
            "x".repeat(MAX_KEY_OPERATION_REASON_LEN - 1)
        ));
        assert_eq!(r.len(), MAX_KEY_OPERATION_REASON_LEN - 1);
        let r = f(&"\u{20ac}".repeat(200));
        assert!(r.len() <= MAX_KEY_OPERATION_REASON_LEN);
        assert_eq!(r.len() % 3, 0);
        assert_eq!(f(""), "");
    }

    /// SR-42/43 (QA-first): rotation, capacity deletion and CDR deletion
    /// events round-trip, are `System` events, and carry only paths,
    /// digests, counters and static labels. The new drop reason is
    /// `capacity_exhausted`.
    /// NIST 800-53 Rev5: AU-2, AU-5, AU-9, AU-11
    #[test]
    fn new_events_round_trip_and_are_system_type() {
        let sha = "ab".repeat(48);
        let rotated = AuditEvent::AuditFileRotated(AuditFileRotated {
            file: "/var/log/sbc/audit.log.00000000000000000042".into(),
            sha384: sha.clone(),
            last_sequence: 57,
        });
        let deleted = AuditEvent::AuditFileDeleted(AuditFileDeleted {
            file: "/var/log/sbc/audit.log.00000000000000000000".into(),
            reason: "capacity".into(),
            first_sequence: None,
            last_sequence: None,
        });
        let cdr = AuditEvent::CdrFileDeleted(CdrFileDeleted {
            file: "/var/lib/usg-sbc/cdr/cdra-n1-20261101T000000.jsonl".into(),
            stream: "attempts".into(),
            reason: "count_cap".into(),
            age_secs: 3_600,
            early: true,
        });
        for (e, tag) in [
            (&rotated, "audit_file_rotated"),
            (&deleted, "audit_file_deleted"),
            (&cdr, "cdr_file_deleted"),
        ] {
            assert_eq!(e.event_type(), AuditEventType::System, "{tag}");
            let json = serde_json::to_string(e).unwrap();
            assert!(json.starts_with(&format!(r#"{{"type":"{tag}""#)), "{json}");
            let back: AuditEvent = serde_json::from_str(&json).unwrap();
            assert_eq!(serde_json::to_string(&back).unwrap(), json, "{tag}");
        }
        let json = serde_json::to_string(&rotated).unwrap();
        assert!(json.contains(&format!(r#""sha384":"{sha}""#)), "{json}");
        assert!(json.contains(r#""last_sequence":57"#), "{json}");
        let json = serde_json::to_string(&deleted).unwrap();
        assert!(json.contains(r#""reason":"capacity""#), "{json}");
        let json = serde_json::to_string(&cdr).unwrap();
        for field in [
            r#""stream":"attempts""#,
            r#""reason":"count_cap""#,
            r#""age_secs":3600"#,
            r#""early":true"#,
        ] {
            assert!(json.contains(field), "{json} lacks {field}");
        }
        assert_eq!(
            serde_json::to_string(&AuditDropReason::CapacityExhausted).unwrap(),
            r#""capacity_exhausted""#
        );
        let back: AuditDropReason = serde_json::from_str(r#""capacity_exhausted""#).unwrap();
        assert_eq!(back, AuditDropReason::CapacityExhausted);
    }

    /// SR-40: admin password login is its own method; additive serde token.
    #[test]
    fn auth_method_password_round_trips() {
        assert_eq!(
            serde_json::to_string(&AuthMethod::Password).unwrap(),
            r#""Password""#
        );
        let e = AuditEvent::AuthenticationAttempt(AuthenticationAttempt {
            identity: "admin".into(),
            source_ip: std::net::IpAddr::from([192, 0, 2, 1]),
            success: false,
            failure_reason: Some("invalid_credentials".into()),
            method: AuthMethod::Password,
        });
        let json = serde_json::to_string(&e).unwrap();
        let back: AuditEvent = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            back,
            AuditEvent::AuthenticationAttempt(AuthenticationAttempt {
                method: AuthMethod::Password,
                success: false,
                ..
            })
        ));
        // Existing tokens are unchanged.
        let m: AuthMethod = serde_json::from_str(r#""Jwt""#).unwrap();
        assert_eq!(m, AuthMethod::Jwt);
    }
}
