//! Failover of an emergency call past the trunks of its first route.
//!
//! [`SipStack::route_emergency_to_trunk`] takes the first stage that has a
//! trunk for the call. When that trunk and its failover trunks do not carry
//! the call after all, the later stages are tried here: their trunks follow
//! as failover targets, so the call reaches a saved route when, for example,
//! no emergency trunk answers. Such a call waits only [`ANSWER_WAIT`] for a
//! trunk that sends nothing.
//!
//! No fallback to clear text: once a TLS trunk is among the trunks of the
//! call, a later stage adds TLS trunks only.
//!
//! ## NIST 800-53 Rev5: CP-8 (Telecommunications Services), SC-8, SC-5; RFC 3261 §9.1, §13.2.2.4

use std::borrow::Cow;
use std::time::Duration;

use super::route_policy::EmergencyStage;
use super::{
    AddrTransport, Arc, CallAddresses, CallId, ClientInvitePhase, ClientInviteState, FailoverCause,
    Instant, Method, Ordering, ProcessResult, Router, RwLock, SbcSocketAddr, SipMessage, SipStack,
    SipUri, TransactionKey, TrunkCall, TrunkEndpoint, TrunkLease, TrunkRoute,
    emergency_route_decision, extract_uri_from_header, lock_leaf, warn,
};
use uc_audit::event::AuthorizationDecision;

/// How long an emergency call waits for any response of a trunk while there
/// is another one to try. A trunk in service sends `100 Trying` within
/// fractions of a second; over UDP four copies of the INVITE have gone out
/// by then (at 0, 0.5, 1.5 and 3.5 s). The last trunk gets all of Timer B.
pub(super) const ANSWER_WAIT: Duration = Duration::from_secs(4);

/// Longest name lookup for a failover of an emergency call. It runs in the
/// task that drives the timers of every call.
const LOOKUP_WAIT: Duration = Duration::from_secs(2);

/// Most failover targets of an emergency call that has later stages: 8
/// INVITEs with the first one.
const MAX_TARGETS: usize = 7;

/// A trunk to try when the current one fails the call.
#[derive(Clone, Debug)]
pub(super) struct FailoverTarget {
    pub(super) group_id: String,
    pub(super) trunk_id: String,
    /// Request-URI user for this trunk; `None`: the one of the call's route.
    pub(super) user: Option<Arc<str>>,
    /// Only over TLS, whatever the trunk's configuration says by then.
    pub(super) tls_only: bool,
    /// Record of the block that this target's stage ignores, written when
    /// the target is used.
    pub(super) ignored_block: Option<Arc<AuthorizationDecision>>,
}

impl FailoverTarget {
    /// Takes the ignored block off the `later` targets if this one reports
    /// it: once per call.
    pub(super) fn drop_reported_block(&self, later: &mut [Self]) {
        if self.ignored_block.is_some() {
            for target in later {
                target.ignored_block = None;
            }
        }
    }

    /// A trunk of the route the call already has.
    pub(super) fn same_route((group_id, trunk_id): (String, String)) -> Self {
        Self {
            group_id,
            trunk_id,
            user: None,
            tls_only: false,
            ignored_block: None,
        }
    }

    /// The STIR facts of the call with the number this trunk receives.
    pub(super) fn stir_egress<'a>(
        &self,
        egress: &'a crate::stir::StirEgress,
    ) -> Cow<'a, crate::stir::StirEgress> {
        match self.user.as_deref() {
            Some(user) if user != egress.dest_user => Cow::Owned(crate::stir::StirEgress {
                dest_user: user.to_string(),
                ..egress.clone()
            }),
            _ => Cow::Borrowed(egress),
        }
    }
}

/// A failover target with a slot reserved on its trunk.
pub(super) struct AcquiredTarget {
    pub(super) lease: TrunkLease,
    /// The trunk's SIP URI (log).
    pub(super) uri: String,
    pub(super) target: FailoverTarget,
}

/// What a stage would do with the call.
struct StageRoute {
    groups: Vec<String>,
    /// The number after the stage's transform.
    destination: String,
}

/// When to stop waiting for the trunk an INVITE goes to: only for the
/// initial INVITE of an emergency call that has another trunk to try.
pub(super) fn give_up_at(addrs: &CallAddresses, branch: &str, now: Instant) -> Option<Instant> {
    let applies = addrs.emergency
        && !addrs.b_leg_answered
        && !addrs.failover_targets.is_empty()
        && addrs.b_leg_branch == branch;
    now.checked_add(ANSWER_WAIT).filter(|_| applies)
}

/// The To header `to` with `user` as the user of its URI. `None` when the
/// URI cannot be read; To does not route the request (RFC 3261 §8.1.1.2).
pub(super) fn to_with_user(to: &str, user: &str) -> Option<String> {
    let uri: SipUri = extract_uri_from_header(to).parse().ok()?;
    Some(format!("<{}>", uri.with_user(user)))
}

/// The dial plan or the default trunk group for an emergency call. The
/// other stages are not the router's.
fn peek_router_stage(
    router: &Router,
    call: &TrunkCall<'_>,
    stage: EmergencyStage,
) -> Option<StageRoute> {
    let (group, destination) = match stage {
        EmergencyStage::TrunkGroup | EmergencyStage::RoutePattern => None,
        EmergencyStage::DialPlan => router.call_candidate(&call.route_context()),
        // AC-4: not for calls that come from a trunk.
        EmergencyStage::DefaultTrunkGroup => {
            let group = router.config().default_trunk_group.clone();
            group
                .filter(|_| call.inbound_trunk_group.is_none())
                .map(|group| (group, call.dialed.as_str().to_string()))
        }
    }?;
    Some(StageRoute {
        groups: vec![group],
        destination,
    })
}

/// The trunks an emergency call has so far, as later stages are added.
struct Listed<'a> {
    /// A trunk of the call uses TLS, or the call requires it: no clear-text
    /// trunk may follow.
    tls_only: bool,
    /// `(trunk group, trunk)`.
    trunks: Vec<(String, String)>,
    /// Where these trunks are, and the number each receives. The same
    /// carrier can be saved in several groups.
    endpoints: Vec<(TrunkEndpoint, Arc<str>)>,
    /// Hosts that did not resolve for this call.
    unresolved: &'a [Arc<str>],
}

impl Listed<'_> {
    /// Reads the endpoints of the trunks so far, which receive `user`.
    fn read_endpoints(&mut self, router: &Router, user: &str) {
        let user: Arc<str> = user.into();
        let trunks = self.trunks.iter();
        self.endpoints = trunks
            .filter_map(|(group, trunk)| TrunkEndpoint::of(router, group, trunk))
            .map(|e| (e, Arc::clone(&user)))
            .collect();
        let mut endpoints = self.endpoints.iter();
        self.tls_only |= endpoints.any(|(e, _)| e.flow.transport == AddrTransport::Tls);
    }

    /// The trunks of `groups` that may follow, in try order.
    ///
    /// ## NIST 800-53 Rev5: SC-8 (no TLS-to-clear downgrade)
    fn add(
        &mut self,
        router: &Router,
        call: &TrunkCall<'_>,
        groups: &[String],
        user: &Arc<str>,
        ignored_block: Option<&Arc<AuthorizationDecision>>,
    ) -> Vec<FailoverTarget> {
        let mut targets = Vec::new();
        for id in router.usable_trunks(groups, call.admission, self.tls_only) {
            let Some(endpoint) = TrunkEndpoint::of(router, &id.0, &id.1) else {
                continue;
            };
            let tls = endpoint.flow.transport == AddrTransport::Tls;
            let entry = (endpoint, Arc::clone(user));
            let known = self.trunks.contains(&id)
                || self.unresolved.contains(&entry.0.host)
                || self.endpoints.contains(&entry);
            if known || (self.tls_only && !tls) {
                continue;
            }
            self.endpoints.push(entry);
            self.tls_only |= tls;
            self.trunks.push(id.clone());
            targets.push(FailoverTarget {
                user: Some(Arc::clone(user)),
                tls_only: self.tls_only,
                ignored_block: ignored_block.cloned(),
                ..FailoverTarget::same_route(id)
            });
        }
        targets
    }
}

/// Shares the [`MAX_TARGETS`]: a stage gets as many as it would
/// have by itself (`per_stage`), and every later stage keeps at least one.
/// `later` has no empty stage.
fn share_attempts(
    first: &mut Vec<FailoverTarget>,
    later: Vec<Vec<FailoverTarget>>,
    per_stage: usize,
) {
    let mut waiting = later.len();
    if waiting == 0 {
        return;
    }
    first.truncate(MAX_TARGETS.saturating_sub(waiting));
    for stage in later {
        waiting = waiting.saturating_sub(1);
        let room = MAX_TARGETS.saturating_sub(first.len().saturating_add(waiting));
        first.extend(stage.into_iter().take(room.min(per_stage)));
    }
}

impl ClientInviteState {
    /// Whether the wait for this INVITE's trunk ends now without any
    /// response. True once.
    pub(super) fn take_silence(&mut self, now: Instant) -> bool {
        if self.give_up_at.is_none_or(|at| now < at) {
            return false;
        }
        self.give_up_at = None;
        self.transaction.state() == ClientInvitePhase::Calling
    }

    /// The trunk that the call left early and that has not responded until
    /// Timer B either.
    pub(super) fn take_given_up(&mut self) -> Option<DeadTrunk> {
        let (group_id, trunk_id) = self.given_up.take()?;
        let SipMessage::Request(invite) = &self.request else {
            return None;
        };
        Some(DeadTrunk {
            trunk: (group_id, trunk_id),
            call_id: invite.headers.call_id()?.to_string(),
        })
    }
}

/// See [`ClientInviteState::take_given_up`].
pub(super) struct DeadTrunk {
    /// `(trunk group, trunk)`.
    trunk: (String, String),
    /// Call-ID of the INVITE it did not respond to.
    call_id: String,
}

impl TrunkEndpoint {
    /// [`Self::resolve`] for at most [`LOOKUP_WAIT`].
    pub(super) async fn resolve_in_time(&self) -> Option<SbcSocketAddr> {
        let host = self.host.trim_start_matches('[').trim_end_matches(']');
        let lookup = tokio::net::lookup_host((host, self.port));
        let found = tokio::time::timeout(LOOKUP_WAIT, lookup).await.ok()?;
        found.ok()?.next().map(SbcSocketAddr::from)
    }
}

impl SipStack {
    /// Adds the trunks of the stages after `first` to the failover targets
    /// of an emergency call: those that can take the call now, each once. A
    /// host in `unresolved` is left out: every lookup can take seconds.
    /// Nothing is reserved.
    ///
    /// ## NIST 800-53 Rev5: CP-8, SC-8, SC-5
    pub(super) async fn add_later_stages(
        &self,
        router_lock: &RwLock<Router>,
        call: &TrunkCall<'_>,
        first: EmergencyStage,
        unresolved: &[Arc<str>],
        route: &mut TrunkRoute,
    ) {
        let own = route.failover.iter();
        let own = own.map(|t| (t.group_id.clone(), t.trunk_id.clone()));
        let current = (route.lease.group_id.clone(), route.lease.trunk_id.clone());
        let mut listed = Listed {
            tls_only: call.tls_only,
            trunks: std::iter::once(current).chain(own).collect(),
            endpoints: Vec::new(),
            unresolved,
        };
        listed.read_endpoints(&*router_lock.read().await, &route.translated);
        let mut later = Vec::new();
        let mut ignored_block = None;
        let stages = EmergencyStage::ALL.into_iter();
        for stage in stages.skip_while(|s| *s != first).skip(1) {
            let found = if stage == EmergencyStage::RoutePattern {
                let (found, block) = self.peek_route_pattern(call).await;
                ignored_block = block;
                found
            } else {
                peek_router_stage(&*router_lock.read().await, call, stage)
            };
            let Some(found) = found else { continue };
            let Some((_, user)) = call.wire_number(&found.destination) else {
                continue;
            };
            let user = user.into();
            let router = router_lock.read().await;
            let targets = listed.add(&router, call, &found.groups, &user, ignored_block.as_ref());
            if !targets.is_empty() {
                later.push(targets);
            }
        }
        let per_stage = router_lock.read().await.config().max_failover_attempts;
        share_attempts(&mut route.failover, later, per_stage.saturating_add(1));
    }

    /// The route patterns for an emergency call, and the record of the block
    /// they would ignore.
    async fn peek_route_pattern(
        &self,
        call: &TrunkCall<'_>,
    ) -> (Option<StageRoute>, Option<Arc<AuthorizationDecision>>) {
        let found = self
            .sbc_router()
            .read()
            .await
            .route_emergency(call.dialed.as_str(), call.css);
        let block = if found.ignored_block.is_some() {
            let subject = self.trunk_call_subject(call).await;
            let policy = "route:blocked-ignored";
            let record = emergency_route_decision(call.req, call.source, subject, policy);
            Some(Arc::new(record))
        } else {
            None
        };
        let route = found.route.map(|r| StageRoute {
            groups: r.route_group_ids,
            destination: r.transformed_number,
        });
        (route, block)
    }

    /// Counts and audits the block that the use of `target` ignores.
    ///
    /// ## 47 CFR 9.16; NIST 800-53 Rev5: AU-2, SI-4
    pub(super) fn report_ignored_block(&self, target: &FailoverTarget) {
        let Some(record) = target.ignored_block.as_deref() else {
            return;
        };
        warn!("Emergency call matched a blocked route pattern; block ignored");
        self.routing_counters
            .emergency_force_routed_blocked_ignored
            .fetch_add(1, Ordering::Relaxed);
        super::audit(uc_audit::AuditEvent::AuthorizationDecision(record.clone()));
    }

    /// Whether `branch` is still the attempt that the call waits for.
    pub(super) async fn is_current_attempt(&self, call: &CallId, branch: &str) -> bool {
        let corr = self.call_correlation.read().await;
        let addrs = corr.addresses.get(call);
        addrs.is_some_and(|a| a.b_leg_branch == branch)
    }

    /// Counts the trunks that emergency calls left as silent and that stayed
    /// silent until Timer B as failed. An answer can still come: the records
    /// that end it are kept for their full time from here on.
    ///
    /// ## RFC 3261 §13.2.2.4; NIST 800-53 Rev5: CP-8
    pub(super) async fn count_dead_trunks(&self, dead: Vec<DeadTrunk>, now: Instant) {
        for DeadTrunk { trunk, call_id } in dead {
            lock_leaf(&self.released_invites).renew(&call_id, now);
            if let Some(router) = self.router.as_ref() {
                let mut router = router.write().await;
                router.note_trunk_failure(&trunk.0, &trunk.1);
            }
        }
    }

    /// Whether the B-leg INVITE `branch` has drawn no response yet.
    pub(super) async fn is_invite_unanswered(&self, branch: &str) -> bool {
        let key = TransactionKey::client(branch, Method::Invite.to_string());
        let txns = self.transactions.read().await;
        txns.client_invite
            .get(&key)
            .is_some_and(|st| st.transaction.state() == ClientInvitePhase::Calling)
    }

    /// The trunk of an emergency call has sent nothing for [`ANSWER_WAIT`]:
    /// sends the call to the next trunk, if one can take it. Else the call
    /// stays with this trunk until Timer B.
    ///
    /// The INVITE that is given up gets its CANCEL when the trunk first
    /// responds (RFC 3261 §9.1). A 2xx that comes all the same gets ACK and
    /// BYE (§13.2.2.4).
    ///
    /// ## NIST 800-53 Rev5: CP-8 (Telecommunications Services)
    pub(super) async fn leave_silent_trunk(
        &self,
        branch: &str,
        call: &CallId,
    ) -> Vec<ProcessResult> {
        let addrs = {
            let corr = self.call_correlation.read().await;
            match corr.addresses.get(call) {
                Some(a) if a.b_leg_branch == branch => a.clone(),
                _ => return Vec::new(),
            }
        };
        let retry = self.try_failover(call, &addrs, FailoverCause::Silent).await;
        // Anything else: no other trunk, or the call has moved on by itself.
        let Some(retry @ ProcessResult::Forward { .. }) = retry else {
            return Vec::new();
        };
        if let Some(left) = addrs.trunk_lease.as_ref() {
            let key = TransactionKey::client(branch, Method::Invite.to_string());
            let mut txns = self.transactions.write().await;
            if let Some(st) = txns.client_invite.get_mut(&key) {
                st.given_up = Some((left.group_id.clone(), left.trunk_id.clone()));
            }
        }
        let mut out = vec![retry];
        out.extend(self.b_leg_cancel(call, &addrs).await);
        out
    }
}
