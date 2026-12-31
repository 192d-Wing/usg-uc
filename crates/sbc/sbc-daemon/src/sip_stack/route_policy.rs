//! Policy routing of one INVITE: a registered phone, a trunk, or a refusal.
//!
//! A call that no registered phone answers goes to a trunk through these
//! stages: the SBC router (calling search space, partition, route pattern,
//! route list), then the dial plan with the default trunk group. An
//! emergency call has its own order, in which no stage refuses it.
//!
//! ## NIST 800-53 Rev5: AC-3 (Access Enforcement), AC-4, CP-8; 47 CFR 9.16

use super::dial_target::{is_malformed_number, transformed_user, trunk_user, without_parameters};
use super::{
    AddrTransport, Admission, Arc, CallRouteContext, Direction, FailoverTarget, Flow, HeaderName,
    Instant, LegFlow, LegRegistration, Ordering, ProcessResult, Router, RoutingError, RwLock,
    SbcRouteOutcome, SbcSocketAddr, SipMessage, SipRequest, SipResponse, SipStack, StatusCode,
    TRUNK_UNAVAILABLE_RETRY_AFTER_SECS, TrunkEndpoint, TrunkLease, TrunkOutcome, TrunkRoute,
    acquire_next_target, aor_user_part, audit_emergency_route, audit_invite_denied,
    audit_route_blocked, binding_target, client_of, create_response_from_request, debug, error,
    extract_uri_from_header, final_status, info, warn,
};
use crate::signaling_audit::{LogThrottle, audit_field};
use uc_routing::{RoutingDecision, RoutingResult, SbcRoutingResult};

/// `Retry-After` (seconds) of the 500 sent while the saved routing policy is
/// not loaded: the interval at which loading is retried. Not a 503, after
/// which the caller's side would send this server nothing for that long,
/// emergency calls included (RFC 3261 §21.5.1, §21.5.4, §20.33).
///
/// ## 47 CFR 9.16
pub(super) const POLICY_UNAVAILABLE_RETRY_AFTER_SECS: u32 = 30;

/// The saved policy was not loaded from the database.
const GAP_DATABASE: u8 = 1;
/// The seed file could not be used.
const GAP_SEED: u8 = 2;
/// Some part of the configuration saved in the database is not loaded.
const GAP_SAVED: u8 = 4;

/// Throttle of the per-call warning about a missing calling search space.
static UNRESOLVED_CSS_LOG: LogThrottle = LogThrottle::new();
/// Throttle of the per-call warning about a routing policy not loaded.
static POLICY_UNAVAILABLE_LOG: LogThrottle = LogThrottle::new();
/// Throttle of the per-call warning about a call whose route may be missing.
static SAVED_CONFIG_PENDING_LOG: LogThrottle = LogThrottle::new();
/// Throttle of the per-call warning about a refused call of a phone.
static UNAUTHENTICATED_LOG: LogThrottle = LogThrottle::new();
/// Throttle of the warning about a REGISTER for an emergency number.
static EMERGENCY_REGISTER_LOG: LogThrottle = LogThrottle::new();

/// Inputs to [`SipStack::route_to_trunk`] for one INVITE.
pub(super) struct TrunkCall<'a> {
    /// The INVITE (for audit identity only).
    pub(super) req: &'a SipRequest,
    /// Where it came from (audit).
    pub(super) source: SbcSocketAddr,
    /// Arrival transport and connection (audit subject lookup).
    pub(super) transport: AddrTransport,
    pub(super) conn: Option<crate::stir_binding::ConnId>,
    /// Canonical dialled number: the routing key.
    pub(super) dialed: &'a uc_types::DialedNumber,
    /// Request-URI host (dial-plan `domain_pattern`).
    pub(super) domain: &'a str,
    /// Trunk group the call arrived on (`Inbound` direction), if any.
    pub(super) inbound_trunk_group: Option<&'a str>,
    /// CSS for the SBC router.
    pub(super) css: Option<&'a str>,
    pub(super) admission: Admission,
    pub(super) tls_only: bool,
    /// Emergency-classified (47 CFR 9.16).
    pub(super) emergency: bool,
}

/// Outcome of trunk routing for an INVITE no registered user answers.
pub(super) enum TrunkRouting {
    Routed(Box<TrunkRoute>),
    /// No pattern / dial plan entry / trunk group matches the number.
    NoRoute,
    /// A route matched but every trunk is down, cooling down or at
    /// `max_calls`. `tls_required`: a `require_tls` group refused its only
    /// usable (non-TLS) trunks (NIST 800-53 Rev5: SC-8, POA&M-48).
    Unavailable {
        tls_required: bool,
    },
    /// The transformed number is unsafe to put in a Request-URI.
    InvalidTranslation,
    /// A blocked route pattern matched: refuse with 403, no dial-plan or
    /// default-trunk-group fallback (NIST 800-53 Rev5: AC-3).
    Blocked {
        pattern_id: String,
        partition_id: String,
    },
    /// The saved routing policy could not be loaded at start, so it is not
    /// known whether the call is blocked (NIST 800-53 Rev5: AC-3, SC-24).
    PolicyUnavailable,
    /// No route is known, but part of the saved configuration is not loaded,
    /// so there may be one (NIST 800-53 Rev5: SC-24).
    RouteUnknown,
    /// Calls of registered phones to trunks are refused here, see
    /// [`SipStack::refuse_unauthenticated_trunk_calls`] (NIST 800-53 Rev5:
    /// AC-3, IA-2).
    Unauthenticated,
    /// A VPS deny rule matched the translated (wire) number
    /// (NIST 800-53 Rev5: AC-3, POA&M-532).
    VpsDenied {
        status_code: u16,
        reason: String,
        rule: String,
    },
}

/// Why an INVITE is refused, for the caller and the CDR.
pub(super) struct Refusal {
    pub(super) result: ProcessResult,
    pub(super) status: u16,
    pub(super) cause: uc_cdr::ReleaseCause,
}

/// The leg to a registered phone.
pub(super) struct PhoneLeg {
    pub(super) flow: LegFlow,
    pub(super) destination: SbcSocketAddr,
    pub(super) registration: Arc<LegRegistration>,
    /// Request-URI user: the one the phone registered with, else (reached
    /// through a DID mapping) the dialled DID.
    pub(super) user: String,
}

/// Who answers the dialled number on this SBC.
pub(super) enum LocalCallee {
    /// A registered phone.
    Registered(PhoneLeg),
    /// A registered phone whose binding names no reachable address.
    Unreachable,
    /// Nobody: the call goes to a trunk.
    None,
}

/// One attempt to route an emergency call, in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EmergencyStage {
    /// `routing.emergency_trunk_group`, without any transform.
    TrunkGroup,
    /// The routes of the call's CSS, blocked patterns left out.
    RoutePattern,
    DialPlan,
    /// `routing.default_trunk_group`, also when a dial-plan group matched
    /// but could not take the call. Outbound calls only (AC-4).
    DefaultTrunkGroup,
}

impl EmergencyStage {
    pub(super) const ALL: [Self; 4] = [
        Self::TrunkGroup,
        Self::RoutePattern,
        Self::DialPlan,
        Self::DefaultTrunkGroup,
    ];
}

/// The outcome of one routing stage: a reserved trunk, or
/// [`TrunkRouting::Unavailable`] (a route matched, no trunk can take the
/// call) or [`TrunkRouting::NoRoute`].
fn stage_outcome(
    result: RoutingResult<RoutingDecision>,
    stage: &'static str,
) -> Result<RoutingDecision, TrunkRouting> {
    result.map_err(|e| match e {
        RoutingError::AllTrunksFailed {
            trunks_tried,
            tls_required,
        } if trunks_tried > 0 || tls_required => TrunkRouting::Unavailable { tls_required },
        e => {
            warn!(stage, error = %e, "No route from this routing stage");
            TrunkRouting::NoRoute
        }
    })
}

/// A final response to `source`.
pub(super) fn reply(message: SipResponse, source: SbcSocketAddr) -> ProcessResult {
    ProcessResult::Response {
        message: SipMessage::Response(message),
        destination: source,
        flow: Flow::Reply,
    }
}

impl TrunkCall<'_> {
    /// What the dial plan and the default trunk group decide on.
    pub(super) fn route_context(&self) -> CallRouteContext<'_> {
        CallRouteContext {
            destination: self.dialed.as_str(),
            domain: self.domain,
            direction: self.direction(),
            source_trunk_group: self.inbound_trunk_group,
        }
    }

    /// Call-ID, as `handle_invite` keys the in-flight INVITEs.
    fn call_id(&self) -> &str {
        self.req.headers.call_id().unwrap_or("unknown")
    }

    /// The user part for the number as dialled, if it may go to a trunk.
    fn dialed_user(&self) -> Option<String> {
        trunk_user(self.dialed, self.req.uri.user.as_deref().unwrap_or(""))
    }

    const fn direction(&self) -> Direction {
        if self.inbound_trunk_group.is_some() {
            Direction::Inbound
        } else {
            Direction::Outbound
        }
    }

    /// The number the carrier receives for `destination`, which is the
    /// dialled number or the result of a transform, and the user part that
    /// carries it. An emergency call whose transform result cannot be sent
    /// goes out with the number as dialled (47 CFR 9.16).
    pub(super) fn wire_number(
        &self,
        destination: &str,
    ) -> Option<(uc_types::DialedNumber, String)> {
        let as_dialed = || Some((self.dialed.clone(), self.dialed_user()?));
        if destination == self.dialed.as_str() {
            return as_dialed();
        }
        transformed_user(destination).or_else(|| self.emergency.then(as_dialed).flatten())
    }
}

impl SipStack {
    /// The SBC router (CSS, partitions, route patterns, route lists). There
    /// is one per stack: what the start-up load, the gRPC sync and the REST
    /// API write is what calls are routed by.
    pub const fn sbc_router(&self) -> &Arc<RwLock<uc_routing::SbcRouter>> {
        &self.sbc_router
    }

    /// Sets the CSS of calls that have none (`routing.default_css`), before
    /// the stack is shared.
    ///
    /// ## NIST 800-53 Rev5: CM-6, AC-3
    pub(super) fn set_default_css(&self, css: Option<&str>) {
        let Some(css) = css else { return };
        if let Ok(mut router) = self.sbc_router.try_write() {
            router.set_default_css(css);
        } else {
            // The strictest scope then stays in force: every block applies.
            error!(css, "SBC router is in use; routing.default_css was not set");
        }
    }

    /// Records whether the routing policy saved in the database is in the
    /// router. While it is not, non-emergency calls to trunks are refused
    /// with 500 and `Retry-After`.
    ///
    /// ## NIST 800-53 Rev5: AC-3, SC-24 (Fail in Known State)
    pub fn set_route_policy_loaded(&self, loaded: bool) {
        if loaded {
            self.route_policy_gaps
                .fetch_and(!GAP_DATABASE, Ordering::AcqRel);
        } else {
            self.route_policy_gaps
                .fetch_or(GAP_DATABASE, Ordering::AcqRel);
        }
    }

    /// Records that the seed file, which may hold blocks, cannot be used.
    /// Calls are refused as for [`Self::set_route_policy_loaded`], until the
    /// daemon is restarted with a good file: loading the database does not
    /// lift it.
    ///
    /// ## NIST 800-53 Rev5: AC-3, SC-24 (Fail in Known State)
    pub fn set_route_seed_unusable(&self) {
        self.route_policy_gaps.fetch_or(GAP_SEED, Ordering::AcqRel);
    }

    /// Whether calls to trunks may be routed: the policy of the database and
    /// of the seed file are both in the router, as far as there are any.
    pub fn route_policy_loaded(&self) -> bool {
        self.route_policy_gaps.load(Ordering::Acquire) & (GAP_DATABASE | GAP_SEED) == 0
    }

    /// Records whether any part of the configuration saved in the database
    /// (DIDs, dial plans, trunk groups, routing policy) is not loaded. Then a
    /// non-emergency call without a route is refused as one that may succeed
    /// later, with 500 and `Retry-After`.
    ///
    /// ## NIST 800-53 Rev5: SC-24 (Fail in Known State)
    pub fn set_saved_config_pending(&self, pending: bool) {
        if pending {
            self.route_policy_gaps.fetch_or(GAP_SAVED, Ordering::AcqRel);
        } else {
            self.route_policy_gaps
                .fetch_and(!GAP_SAVED, Ordering::AcqRel);
        }
    }

    /// Whether part of the saved configuration is not loaded.
    pub fn saved_config_pending(&self) -> bool {
        self.route_policy_gaps.load(Ordering::Acquire) & GAP_SAVED != 0
    }

    /// Whether there is a trunk that a call could be sent to.
    pub async fn has_trunks(&self) -> bool {
        match self.router.as_ref() {
            Some(router) => router.read().await.has_trunks(),
            None => false,
        }
    }

    /// Whether trunk group `id` is in force.
    pub async fn has_trunk_group(&self, id: &str) -> bool {
        match self.router.as_ref() {
            Some(router) => router.read().await.get_trunk_group(id).is_some(),
            None => false,
        }
    }

    /// Refuses non-emergency calls of registered phones to trunks for as long
    /// as this stack lives. For a site whose file sets up no trunks for them
    /// and whose REGISTER is not authenticated: such a phone is not known to
    /// be one of the site. Calls from trunks, calls to registered phones and
    /// emergency calls (47 CFR 9.16) are not affected. `&mut`: decided while
    /// the stack is built, and no sync can change it.
    ///
    /// ## NIST 800-53 Rev5: AC-3 (Access Enforcement), IA-2, CM-6
    pub const fn refuse_unauthenticated_trunk_calls(&mut self) {
        self.trunk_calls_need_auth = true;
    }

    /// Whether [`Self::refuse_unauthenticated_trunk_calls`] is in force.
    pub const fn refuses_unauthenticated_trunk_calls(&self) -> bool {
        self.trunk_calls_need_auth
    }

    /// Screens the translated number of a trunk-routed call: the
    /// route-pattern blocks of the call's CSS and the VPS deny rules run
    /// again on the number the carrier will receive, so a transform cannot
    /// turn an allowed dialed number into a denied one. Returns the refusal,
    /// or `None` when the number is unchanged, the call is an emergency
    /// call (47 CFR 9.16), or nothing blocks it.
    ///
    /// ## NIST 800-53 Rev5: AC-3 (Access Enforcement), SI-10
    async fn screen_translated(
        &self,
        call: &TrunkCall<'_>,
        wire: &uc_types::DialedNumber,
    ) -> Option<TrunkRouting> {
        if call.emergency {
            return None;
        }
        if wire.as_str() == call.dialed.as_str() {
            return None;
        }
        let outcome = self.sbc_router.read().await.route(wire.as_str(), call.css);
        if let SbcRouteOutcome::Blocked {
            pattern_id,
            partition_id,
        } = outcome
        {
            return Some(TrunkRouting::Blocked {
                pattern_id,
                partition_id,
            });
        }
        let vps = self.vps.as_ref()?;
        let mut attempt = uc_vps::CallAttempt::new(client_of(call.source).ip().to_canonical())
            .with_callee(call.dialed.screening_key())
            .with_request_uri(call.req.uri.to_string())
            .with_direction(if call.inbound_trunk_group.is_some() {
                uc_vps::CallDirection::Inbound
            } else {
                uc_vps::CallDirection::Unknown
            });
        if let Some(from) = call.req.headers.get_value(&HeaderName::From) {
            attempt = attempt.with_from_uri(extract_uri_from_header(from));
        }
        let verdict = vps
            .lock()
            .await
            .screen_translated(&attempt, wire.screening_key());
        match verdict.action() {
            uc_vps::VpsAction::Reject {
                status_code,
                reason,
            } => Some(TrunkRouting::VpsDenied {
                status_code: *status_code,
                reason: reason.clone(),
                rule: verdict.matched_rule().unwrap_or("-").to_string(),
            }),
            uc_vps::VpsAction::Allow | uc_vps::VpsAction::Drop => None,
        }
    }

    /// The registered phone that answers the dialled number: through a DID
    /// mapping, looked up on the dialled host and then on the SBC's own zone
    /// addresses, or as a registered address-of-record.
    ///
    /// An emergency call is never answered by a registration or a DID
    /// mapping: it goes to a trunk (47 CFR 9.16). Route-pattern blocks do
    /// not apply to calls answered here.
    ///
    /// ## NIST 800-53 Rev5: AC-3, CP-8
    pub(super) async fn resolve_local_callee(&self, call: &TrunkCall<'_>) -> LocalCallee {
        if call.emergency {
            return LocalCallee::None;
        }
        let dest_user = call.req.uri.user.as_deref().unwrap_or("");
        let dest_host = &call.req.uri.host;
        // Check DID → user mapping first (e.g., +15550100123 → alice)
        let mapped_user = match self.lookup_did(dest_user).await {
            None if call.dialed.as_str() != dest_user => {
                self.lookup_did(call.dialed.as_str()).await
            }
            found => found,
        };
        // Zones are tried in this order after the dialled host.
        let hosts: Vec<String> = match (&mapped_user, &self.zone_registry) {
            (Some(_), Some(zones)) => ["inside", "outside", "oobm"]
                .iter()
                .filter_map(|zone| zones.signaling_ip(zone))
                .map(|ip| ip.to_string())
                .collect(),
            _ => Vec::new(),
        };
        let user = mapped_user.as_deref().unwrap_or(dest_user);
        let binding = {
            let locations = self.location_service.read().await;
            std::iter::once(dest_host.as_str())
                .chain(hosts.iter().map(String::as_str))
                .find_map(|host| {
                    let bindings = locations.lookup(&format!("sip:{user}@{host}"));
                    bindings.first().map(|b| (*b).clone())
                })
        };
        let Some(binding) = binding else {
            if mapped_user.is_some() {
                warn!(did = %dest_user, user = %user, "DID mapped but user not registered on any zone");
            }
            return LocalCallee::None;
        };
        info!(user = %user, contact = %binding.contact_uri(), "Routing to registered user");
        match binding_target(&binding) {
            Some((flow, destination)) => LocalCallee::Registered(PhoneLeg {
                flow,
                destination,
                registration: LegRegistration::of(&binding),
                // The lookup above used the dialled user as it is, `;`
                // included, so the phone gets exactly that.
                user: match mapped_user {
                    Some(_) => without_parameters(dest_user),
                    None => dest_user,
                }
                .to_string(),
            }),
            None => LocalCallee::Unreachable,
        }
    }

    /// Routes a number no registered user answers to a trunk: the SBC
    /// router's route groups (CSS / partition / route pattern / route list)
    /// first, then the dial plan (direction, source trunk group and
    /// Request-URI host enforced), then `default_trunk_group` for outbound
    /// calls. Reserves a `max_calls` slot on the chosen trunk; a trunk whose
    /// URI does not resolve counts as failed and the next failover target
    /// is tried.
    ///
    /// A blocked route pattern ends routing ([`TrunkRouting::Blocked`]): no
    /// dial-plan or default-group fallback. So does a routing policy that
    /// is not loaded ([`TrunkRouting::PolicyUnavailable`]). Neither applies
    /// to emergency calls, see [`Self::route_emergency_to_trunk`].
    ///
    /// Without a route, the answer depends on whether the saved configuration
    /// is complete ([`TrunkRouting::RouteUnknown`]).
    ///
    /// ## NIST 800-53 Rev5: AC-3, AC-4, CP-8
    pub(super) async fn route_to_trunk(&self, call: &TrunkCall<'_>) -> TrunkRouting {
        // A user that looks like a telephone number but did not canonicalise
        // (`+19005551234x`), is empty / oversize, or has characters that may
        // not cross to a trunk is never matched against route patterns, the
        // dial plan or the default trunk group: deny screening could not see
        // the number a carrier would dial (CWE-180). The same holds for
        // digits behind other punctuation; an emergency call is not refused
        // for that.
        //
        // ## NIST 800-53 Rev5: AC-3, SI-10, AU-2
        let malformed = !call.emergency && is_malformed_number(call.dialed);
        if malformed || call.dialed_user().is_none() {
            debug!("Dialled user cannot be sent to a trunk; no trunk route");
            audit_invite_denied(call.req, call.source, "dialled-user-invalid");
            return TrunkRouting::NoRoute;
        }
        let Some(router_lock) = self.router.as_ref() else {
            warn!("No router configured on SIP stack");
            return TrunkRouting::NoRoute;
        };
        if call.emergency {
            return self.route_emergency_to_trunk(router_lock, call).await;
        }
        match self.route_call_to_trunk(router_lock, call).await {
            TrunkRouting::NoRoute if self.saved_config_pending() => TrunkRouting::RouteUnknown,
            routing => routing,
        }
    }

    /// [`Self::route_to_trunk`] for a non-emergency call whose dialled user
    /// can be sent to a trunk.
    ///
    /// ## NIST 800-53 Rev5: AC-3, AC-4, IA-2
    async fn route_call_to_trunk(
        &self,
        router_lock: &RwLock<Router>,
        call: &TrunkCall<'_>,
    ) -> TrunkRouting {
        if !self.route_policy_loaded() {
            return TrunkRouting::PolicyUnavailable;
        }
        let outcome = self.match_sbc_pattern(call).await;
        if let SbcRouteOutcome::Blocked {
            pattern_id,
            partition_id,
        } = outcome
        {
            return TrunkRouting::Blocked {
                pattern_id,
                partition_id,
            };
        }
        // Below this, a call of an unauthenticated phone gets no trunk.
        if self.trunk_calls_need_auth && call.inbound_trunk_group.is_none() {
            return self
                .refuse_unauthenticated(router_lock, call, &outcome)
                .await;
        }
        let matched = match outcome {
            SbcRouteOutcome::Routed(result) => {
                Self::route_via_sbc_pattern(router_lock, call, &result).await
            }
            SbcRouteOutcome::NoMatch | SbcRouteOutcome::Blocked { .. } => {
                Err(TrunkRouting::NoRoute)
            }
        };
        let decision = match matched {
            // The pattern names no existing trunk group: as without a match.
            Err(TrunkRouting::NoRoute) => Self::route_via_dial_plan(router_lock, call).await,
            other => other,
        };
        match decision {
            Ok(decision) => {
                self.finish_trunk_routing(router_lock, call, decision, &mut Vec::new())
                    .await
            }
            Err(refused) => refused,
        }
    }

    /// Why a call of a phone that is not authenticated gets no trunk. It is
    /// refused for that when it has a route, whether or not a trunk of it can
    /// take a call now. Else the number is not in service, which is not
    /// known while saved configuration is missing: its route, or the phone
    /// that has the number, may be in that part. Reserves and counts nothing.
    ///
    /// ## RFC 3261 §21.4.4; NIST 800-53 Rev5: AC-3, IA-2
    async fn refuse_unauthenticated(
        &self,
        router_lock: &RwLock<Router>,
        call: &TrunkCall<'_>,
        outcome: &SbcRouteOutcome,
    ) -> TrunkRouting {
        if self.saved_config_pending() {
            return TrunkRouting::NoRoute;
        }
        let router = router_lock.read().await;
        let by_pattern = match outcome {
            SbcRouteOutcome::Routed(result) => {
                router.any_has_trunk(result.route_group_ids.iter().map(String::as_str))
            }
            SbcRouteOutcome::NoMatch | SbcRouteOutcome::Blocked { .. } => false,
        };
        if by_pattern || router.has_route(&call.route_context()) {
            TrunkRouting::Unauthenticated
        } else {
            TrunkRouting::NoRoute
        }
    }

    /// Evaluates the route patterns for a non-emergency call. A CSS that
    /// does not exist is counted and logged: such a call gets the blocks of
    /// every partition and no route.
    ///
    /// ## NIST 800-53 Rev5: AC-3, CM-6, SI-4
    async fn match_sbc_pattern(&self, call: &TrunkCall<'_>) -> SbcRouteOutcome {
        let (outcome, unresolved) = {
            let sbc = self.sbc_router.read().await;
            (
                sbc.route(call.dialed.as_str(), call.css),
                sbc.unresolved_css(call.css).map(str::to_string),
            )
        };
        if let Some(css) = unresolved {
            self.routing_counters
                .route_css_unresolved
                .fetch_add(1, Ordering::Relaxed);
            if let Some(suppressed) = UNRESOLVED_CSS_LOG.allow() {
                warn!(css = %css.escape_default(), suppressed, "Calling search space does not exist; blocked patterns of every partition apply");
            }
        }
        outcome
    }

    /// Routes an emergency call (47 CFR 9.16). Every stage is tried until
    /// one gives a trunk that can take the call; blocked patterns, a policy
    /// that is not loaded and number screening do not stop it. A trunk host
    /// whose name did not resolve is looked up once per call, however many
    /// stages lead to it: each lookup can take seconds.
    ///
    /// The stages after the one that gave the trunk become failover targets,
    /// see [`Self::add_later_stages`].
    ///
    /// ## 47 CFR 9.16; NIST 800-53 Rev5: CP-8 (Telecommunications Services)
    async fn route_emergency_to_trunk(
        &self,
        router_lock: &RwLock<Router>,
        call: &TrunkCall<'_>,
    ) -> TrunkRouting {
        let mut last = TrunkRouting::NoRoute;
        let mut unresolved = Vec::new();
        for stage in EmergencyStage::ALL {
            let found = match stage {
                EmergencyStage::TrunkGroup => {
                    let group = self.emergency_trunk_group.as_deref();
                    Self::route_via_group(router_lock, call, group).await
                }
                EmergencyStage::RoutePattern => {
                    self.route_emergency_pattern(router_lock, call).await
                }
                EmergencyStage::DialPlan => Self::route_via_dial_plan(router_lock, call).await,
                EmergencyStage::DefaultTrunkGroup => {
                    let group = router_lock
                        .read()
                        .await
                        .config()
                        .default_trunk_group
                        .clone();
                    let group = group.filter(|_| call.inbound_trunk_group.is_none());
                    Self::route_via_group(router_lock, call, group.as_deref()).await
                }
            };
            let outcome = match found {
                Ok(decision) => {
                    self.finish_trunk_routing(router_lock, call, decision, &mut unresolved)
                        .await
                }
                Err(outcome) => outcome,
            };
            match outcome {
                TrunkRouting::Routed(mut route) => {
                    if stage == EmergencyStage::TrunkGroup {
                        self.routing_counters
                            .emergency_force_routed_trunk
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    self.add_later_stages(router_lock, call, stage, &unresolved, &mut route)
                        .await;
                    info!(?stage, trunk_group = %route.lease.group_id, failover_targets = route.failover.len(), "Emergency call routed");
                    return TrunkRouting::Routed(route);
                }
                TrunkRouting::NoRoute => {}
                unavailable => {
                    error!(
                        ?stage,
                        "Emergency route matched but no trunk can take the call; trying the next"
                    );
                    last = unavailable;
                }
            }
        }
        last
    }

    /// Reserves a trunk of one group for the number as dialled.
    async fn route_via_group(
        router_lock: &RwLock<Router>,
        call: &TrunkCall<'_>,
        group: Option<&str>,
    ) -> Result<RoutingDecision, TrunkRouting> {
        let Some(group) = group else {
            return Err(TrunkRouting::NoRoute);
        };
        let result = router_lock.write().await.route_to_groups_for_tls(
            call.dialed.as_str(),
            &[group.to_string()],
            call.admission,
            call.tls_only,
        );
        stage_outcome(result, "trunk group")
    }

    /// The route patterns for an emergency call, blocks left out. A block
    /// that would have refused the call is counted and audited.
    ///
    /// ## 47 CFR 9.16; NIST 800-53 Rev5: AU-2, SI-4
    async fn route_emergency_pattern(
        &self,
        router_lock: &RwLock<Router>,
        call: &TrunkCall<'_>,
    ) -> Result<RoutingDecision, TrunkRouting> {
        let found = self
            .sbc_router
            .read()
            .await
            .route_emergency(call.dialed.as_str(), call.css);
        if let Some(pattern_id) = found.ignored_block {
            warn!(pattern = %pattern_id, "Emergency call matched a blocked route pattern; block ignored");
            self.routing_counters
                .emergency_force_routed_blocked_ignored
                .fetch_add(1, Ordering::Relaxed);
            let subject = self.trunk_call_subject(call).await;
            audit_emergency_route(call.req, call.source, subject, "route:blocked-ignored");
        }
        match found.route {
            Some(result) => Self::route_via_sbc_pattern(router_lock, call, &result).await,
            None => Err(TrunkRouting::NoRoute),
        }
    }

    /// Reserves a trunk in the route groups of a matched route pattern.
    async fn route_via_sbc_pattern(
        router_lock: &RwLock<Router>,
        call: &TrunkCall<'_>,
        result: &SbcRoutingResult,
    ) -> Result<RoutingDecision, TrunkRouting> {
        info!(
            pattern = %result.pattern_id,
            partition = %result.partition_id,
            destination = %result.transformed_number,
            css = ?call.css,
            "Routed via SBC CSS/Partition"
        );
        // RFC 3261 §26.2.2: a `sips:` call is TLS-only in every group
        // (NIST 800-53 Rev5: SC-8).
        let decision = router_lock.write().await.route_to_groups_for_tls(
            &result.transformed_number,
            &result.route_group_ids,
            call.admission,
            call.tls_only,
        );
        stage_outcome(decision, "route pattern")
    }

    /// Reserves a trunk through the dial plan, else the default trunk group.
    ///
    /// NIST 800-53 Rev5: AC-4 — entry direction / source trunk group /
    /// domain filters are enforced; the default trunk group serves outbound
    /// calls only.
    async fn route_via_dial_plan(
        router_lock: &RwLock<Router>,
        call: &TrunkCall<'_>,
    ) -> Result<RoutingDecision, TrunkRouting> {
        let ctx = call.route_context();
        let decision = router_lock
            .write()
            .await
            .route_call(&ctx, call.admission, call.tls_only);
        stage_outcome(decision, "dial plan")
    }

    /// Checks the number the carrier will receive and picks the first trunk
    /// of `decision` whose address resolves. Gives the reserved slot back
    /// when the call is refused.
    ///
    /// The number is always written from its canonical form, and deny
    /// screening runs again when a transform changed it (POA&M-532).
    ///
    /// ## NIST 800-53 Rev5: AC-3, AC-4, SI-10
    async fn finish_trunk_routing(
        &self,
        router_lock: &RwLock<Router>,
        call: &TrunkCall<'_>,
        decision: RoutingDecision,
        unresolved: &mut Vec<Arc<str>>,
    ) -> TrunkRouting {
        let lease = TrunkLease {
            group_id: decision.trunk_group_id,
            trunk_id: decision.trunk_id,
            started: Instant::now(),
            admission: call.admission,
            tls_only: call.tls_only,
        };
        let wire = call.wire_number(&decision.destination);
        let (refused, translated) = if let Some((wire, user)) = wire {
            (self.screen_translated(call, &wire).await, user)
        } else {
            warn!(
                dest = %call.dialed,
                translated = %decision.destination.escape_default(),
                "Number transform produced an invalid Request-URI user; rejecting call"
            );
            (Some(TrunkRouting::InvalidTranslation), String::new())
        };
        if let Some(refused) = refused {
            router_lock.write().await.release_trunk(
                &lease.group_id,
                &lease.trunk_id,
                TrunkOutcome::Abandoned,
            );
            return refused;
        }
        let failover = decision.failover_targets.into_iter();
        let failover = failover.map(FailoverTarget::same_route).collect();
        Self::first_resolving_trunk(router_lock, lease, failover, translated, unresolved).await
    }

    /// The leased trunk, or the first failover target whose URI resolves.
    ///
    /// `unresolved` holds the hosts that already failed to resolve for this
    /// call, at most one per trunk tried. They are not looked up again, and
    /// that is no further failure of the trunk.
    ///
    /// Bounded by `failover`: every further turn takes one target out of it.
    async fn first_resolving_trunk(
        router_lock: &RwLock<Router>,
        mut lease: TrunkLease,
        mut failover: Vec<FailoverTarget>,
        translated: String,
        unresolved: &mut Vec<Arc<str>>,
    ) -> TrunkRouting {
        for _ in 0..=failover.len() {
            // Endpoint from the trunk's config (keeps the hostname as the TLS
            // server name); DNS runs outside the router lock.
            let endpoint =
                TrunkEndpoint::of(&*router_lock.read().await, &lease.group_id, &lease.trunk_id);
            let known = endpoint
                .as_ref()
                .is_some_and(|e| unresolved.contains(&e.host));
            let destination = endpoint
                .as_ref()
                .filter(|_| !known)
                .and_then(TrunkEndpoint::resolve);
            if let (Some(endpoint), Some(destination)) = (&endpoint, destination) {
                info!(
                    trunk_group = %lease.group_id,
                    trunk_id = %lease.trunk_id,
                    destination = %translated,
                    failover_targets = failover.len(),
                    "Routed to trunk"
                );
                return TrunkRouting::Routed(Box::new(TrunkRoute {
                    lease,
                    destination,
                    endpoint: endpoint.clone(),
                    failover,
                    translated,
                }));
            }
            warn!(trunk_id = %lease.trunk_id, "Could not resolve trunk URI; trying next trunk");
            let outcome = if known {
                TrunkOutcome::Abandoned
            } else {
                unresolved.extend(endpoint.map(|e| e.host));
                TrunkOutcome::Failed
            };
            let next = {
                let mut router = router_lock.write().await;
                router.release_trunk(&lease.group_id, &lease.trunk_id, outcome);
                acquire_next_target(&mut router, &mut failover, lease.admission, lease.tls_only)
            };
            let Some(next) = next else { break };
            lease = next.lease;
        }
        TrunkRouting::Unavailable {
            tls_required: false,
        }
    }

    /// Audit subject of the caller.
    pub(super) async fn trunk_call_subject(&self, call: &TrunkCall<'_>) -> String {
        self.invite_audit_subject(
            call.req,
            call.source,
            call.transport,
            call.conn,
            call.inbound_trunk_group,
        )
        .await
    }

    /// Ends an INVITE that `routing` gives no destination: counts, logs and
    /// audits the reason, releases the in-flight entry and the VPS callee
    /// slot, and builds the answer. The caller writes the CDR.
    pub(super) async fn refuse_unrouted(
        &self,
        call: &TrunkCall<'_>,
        routing: TrunkRouting,
        vps_callee: Option<&str>,
    ) -> Refusal {
        let unrouted = matches!(
            routing,
            TrunkRouting::NoRoute | TrunkRouting::Unavailable { .. }
        );
        let refused = if call.emergency && unrouted {
            Some(self.emergency_unrouted_response(call).await)
        } else {
            self.trunk_refusal_response(call, routing).await
        };
        self.in_flight_invites.write().await.remove(call.call_id());
        self.release_slots(None, vps_callee, TrunkOutcome::Abandoned)
            .await;
        if let Some((response, cause)) = refused {
            return Refusal {
                status: response.status.code(),
                result: reply(response, call.source),
                cause,
            };
        }
        warn!(call_id = call.call_id(), dest = %call.dialed, "No route found — playing announcement");
        let result = self
            .no_route_response(
                call.req,
                call.source,
                call.transport,
                call.emergency,
                crate::announcement::AnnouncementType::NumberNotInService,
            )
            .await;
        Refusal {
            status: final_status(&result),
            result,
            cause: uc_cdr::ReleaseCause::NoRoute,
        }
    }

    /// 47 CFR 9.16: an emergency call nothing can carry is refused with 503
    /// and no Retry-After, loudly.
    async fn emergency_unrouted_response(
        &self,
        call: &TrunkCall<'_>,
    ) -> (SipResponse, uc_cdr::ReleaseCause) {
        error!(call_id = call.call_id(), dest = %call.dialed, "Emergency call has no usable route; rejecting with 503");
        self.routing_counters
            .emergency_unrouted
            .fetch_add(1, Ordering::Relaxed);
        let subject = self.trunk_call_subject(call).await;
        audit_emergency_route(call.req, call.source, subject, "emergency_unrouted");
        (
            create_response_from_request(call.req, StatusCode::SERVICE_UNAVAILABLE),
            uc_cdr::ReleaseCause::NoRoute,
        )
    }

    /// Logs and audits a refusal by trunk routing and builds its response;
    /// `None` for a number without a route, which gets an announcement.
    ///
    /// ## NIST 800-53 Rev5: AC-3, AU-2, SI-11
    async fn trunk_refusal_response(
        &self,
        call: &TrunkCall<'_>,
        routing: TrunkRouting,
    ) -> Option<(SipResponse, uc_cdr::ReleaseCause)> {
        use uc_cdr::ReleaseCause;
        let (req, source) = (call.req, call.source);
        let refused = match routing {
            TrunkRouting::Routed(_) | TrunkRouting::NoRoute => return None,
            TrunkRouting::Unavailable { tls_required } => (
                trunks_unavailable_response(call, tls_required),
                ReleaseCause::NoRoute,
            ),
            TrunkRouting::PolicyUnavailable => (
                policy_unavailable_response(call),
                ReleaseCause::PolicyDenied,
            ),
            TrunkRouting::RouteUnknown => (route_unknown_response(call), ReleaseCause::NoRoute),
            TrunkRouting::Unauthenticated => {
                (unauthenticated_response(call), ReleaseCause::PolicyDenied)
            }
            TrunkRouting::Blocked {
                pattern_id,
                partition_id,
            } => {
                // RFC 3261 §21.4.4: understood but refused; no fallback
                // routing. The pattern id stays on the audit trail (SI-11).
                warn!(call_id = call.call_id(), pattern = %pattern_id, partition = %partition_id, "Blocked route pattern; rejecting INVITE with 403");
                self.routing_counters
                    .route_blocked
                    .fetch_add(1, Ordering::Relaxed);
                let subject = self.trunk_call_subject(call).await;
                audit_route_blocked(req, source, subject, &pattern_id);
                let r = create_response_from_request(req, StatusCode::FORBIDDEN);
                (r, ReleaseCause::PolicyDenied)
            }
            TrunkRouting::VpsDenied {
                status_code,
                reason,
                rule,
            } => {
                // POA&M-532
                warn!(call_id = call.call_id(), status_code, reason = %reason, rule = %rule, "VPS rejected INVITE on translated number");
                audit_invite_denied(req, source, &format!("vps:{rule}"));
                let status =
                    StatusCode::new(status_code).unwrap_or(StatusCode::SERVER_INTERNAL_ERROR);
                let r = create_response_from_request(req, status);
                (r, ReleaseCause::PolicyDenied)
            }
            TrunkRouting::InvalidTranslation => {
                audit_invite_denied(req, source, "number-translation-invalid");
                let r = create_response_from_request(req, StatusCode::SERVER_INTERNAL_ERROR);
                (r, ReleaseCause::NoRoute)
            }
        };
        Some(refused)
    }

    /// 403 for a REGISTER whose address-of-record is an emergency number,
    /// also when it only removes a binding. Called after authentication, so
    /// an unauthenticated sender still gets its challenge.
    ///
    /// Emergency calls never use a registration, so such a binding could
    /// only mislead. An installation where one of these numbers is an
    /// extension changes `[vps] emergency_numbers`.
    ///
    /// ## RFC 3261 §10.3 step 4; NIST 800-53 Rev5: AC-3, AU-2, AU-3; 47 CFR 9.16
    pub(super) fn refuse_emergency_registration(
        &self,
        req: &SipRequest,
        aor: &str,
        source: SbcSocketAddr,
    ) -> Option<ProcessResult> {
        let number = uc_types::DialedNumber::parse(aor_user_part(aor));
        if !self.config.emergency_numbers.matches_number(&number) {
            return None;
        }
        self.routing_counters
            .register_emergency_refused
            .fetch_add(1, Ordering::Relaxed);
        if let Some(suppressed) = EMERGENCY_REGISTER_LOG.allow() {
            warn!(number = %number, source = %source, suppressed, "REGISTER for an emergency number refused; if it is an extension here, change [vps] emergency_numbers");
        }
        // The Request-URI of a REGISTER names only the registrar, so the
        // record names the address-of-record.
        self.signaling_audit.reject_with_resource(
            req,
            client_of(source),
            "emergency-number-registration",
            Instant::now(),
            audit_field(&format!("aor={aor}")),
        );
        let forbidden = create_response_from_request(req, StatusCode::FORBIDDEN);
        Some(reply(forbidden, source))
    }
}

/// 403 for a phone's call to a trunk at a site that does not authenticate
/// phones (RFC 3261 §21.4.4: understood but refused; retrying does not help).
///
/// ## NIST 800-53 Rev5: AC-3, IA-2, AU-2, SI-11
fn unauthenticated_response(call: &TrunkCall<'_>) -> SipResponse {
    if let Some(suppressed) = UNAUTHENTICATED_LOG.allow() {
        warn!(call_id = call.call_id(), dest = %call.dialed, suppressed, "REGISTER is not authenticated here; rejecting a phone's INVITE to a trunk with 403");
    }
    audit_invite_denied(call.req, call.source, "trunk-calls-unauthenticated");
    create_response_from_request(call.req, StatusCode::FORBIDDEN)
}

/// 500 with `Retry-After` for a call without a route while part of the saved
/// configuration is not loaded.
///
/// ## NIST 800-53 Rev5: SC-24, AU-2
fn route_unknown_response(call: &TrunkCall<'_>) -> SipResponse {
    if let Some(suppressed) = SAVED_CONFIG_PENDING_LOG.allow() {
        warn!(call_id = call.call_id(), dest = %call.dialed, suppressed, "No route found and the saved configuration is not fully loaded; rejecting INVITE with 500");
    }
    audit_invite_denied(call.req, call.source, "saved-config-unavailable");
    retry_later_response(call)
}

/// 500 with `Retry-After` while the saved routing policy is not loaded.
///
/// ## NIST 800-53 Rev5: AC-3, SC-24, AU-2
fn policy_unavailable_response(call: &TrunkCall<'_>) -> SipResponse {
    if let Some(suppressed) = POLICY_UNAVAILABLE_LOG.allow() {
        warn!(call_id = call.call_id(), dest = %call.dialed, suppressed, "Saved route patterns are not loaded; rejecting INVITE to a trunk with 500");
    }
    audit_invite_denied(call.req, call.source, "route-policy-unavailable");
    retry_later_response(call)
}

/// 500 that asks to retry after the next attempt to load the saved
/// configuration, see [`POLICY_UNAVAILABLE_RETRY_AFTER_SECS`].
fn retry_later_response(call: &TrunkCall<'_>) -> SipResponse {
    let mut response = create_response_from_request(call.req, StatusCode::SERVER_INTERNAL_ERROR);
    response.headers.set(
        HeaderName::RetryAfter,
        POLICY_UNAVAILABLE_RETRY_AFTER_SECS.to_string(),
    );
    response
}

/// 503 when every trunk of the matched route is down, cooling down or at
/// `max_calls` (RFC 3261 §21.5.4), no queuing. A `require_tls` group whose
/// only usable trunks are UDP/TCP takes the same path: the call is refused,
/// never sent in clear.
///
/// ## NIST 800-53 Rev5: SC-5, SI-17 (Fail-Safe Procedures), SC-8
/// (POA&M-48), AU-2/AU-3 ("no-tls-trunk" reason)
fn trunks_unavailable_response(call: &TrunkCall<'_>, tls_required: bool) -> SipResponse {
    let mut response = create_response_from_request(call.req, StatusCode::SERVICE_UNAVAILABLE);
    if tls_required {
        warn!(call_id = call.call_id(), dest = %call.dialed, "require_tls: no usable TLS trunk; rejecting INVITE with 503");
        audit_invite_denied(call.req, call.source, "no-tls-trunk");
        // RFC 3261 §21.5.4: a lasting policy refusal carries no Retry-After
        // (retrying cannot help). RFC 3326 §2, RFC 6432: a Q.850 Reason (79,
        // service not implemented) states the cause.
        response
            .headers
            .set(HeaderName::Reason, "Q.850;cause=79;text=\"no TLS trunk\"");
    } else {
        warn!(call_id = call.call_id(), dest = %call.dialed, "No usable trunk (all down or at capacity), rejecting INVITE with 503");
        audit_invite_denied(call.req, call.source, "no-usable-trunk");
        response.headers.set(
            HeaderName::RetryAfter,
            TRUNK_UNAVAILABLE_RETRY_AFTER_SECS.to_string(),
        );
    }
    response
}
