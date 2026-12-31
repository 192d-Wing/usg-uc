//! Failover of an emergency call to the stages after the one that gave its
//! first trunk, and the short wait for a trunk that sends nothing.
//!
//! ## NIST 800-53 Rev5: CP-8, SC-8; 47 CFR 9.16; RFC 3261 §9.1, §13.2.2.4

use super::route_policy::psap;
use super::*;
use crate::sip_stack::emergency_failover::ANSWER_WAIT;
use uc_routing::{
    CallingSearchSpace, NumberTransform, Partition, RoutePattern, SbcRouter, TrunkProtocol,
};

fn sent_to(results: &[ProcessResult]) -> Option<(String, SbcSocketAddr)> {
    forwarded(results, &Method::Invite)
        .map(|(req, to)| (req.uri.user.clone().unwrap_or_default(), to))
}

fn invite_of(results: &[ProcessResult]) -> SipRequest {
    forwarded(results, &Method::Invite)
        .expect("INVITE")
        .0
        .clone()
}

/// Ends the wait of every INVITE that has one, as if its time were over.
async fn wait_is_over(stack: &SipStack) -> Vec<ProcessResult> {
    for st in stack.transactions.write().await.client_invite.values_mut() {
        st.give_up_at = st.give_up_at.map(|_| Instant::now());
    }
    flatten(ProcessResult::Multiple(stack.poll_timers().await))
}

async fn waits(stack: &SipStack) -> usize {
    let txns = stack.transactions.read().await;
    let all = txns.client_invite.values();
    all.filter(|st| st.give_up_at.is_some()).count()
}

async fn answer(
    stack: &SipStack,
    invite: &SipRequest,
    status: u16,
    from: SbcSocketAddr,
) -> Vec<ProcessResult> {
    let msg = response_to(invite, status, (status > 100).then_some("x"), None);
    flatten(stack.process_message(&msg, from, None).await)
}

/// Timer B of the call's current INVITE.
async fn timer_b(stack: &SipStack, call_id: &str, invite: &SipRequest) -> Vec<ProcessResult> {
    let call = stack
        .call_correlation
        .read()
        .await
        .a_leg
        .get(call_id)
        .cloned();
    let branch = invite.headers.via_branch().unwrap();
    stack.fail_timed_out_request(&branch, &call.unwrap()).await
}

/// `group` with trunks at 127.0.1.1 and up, in this order.
async fn put_group(stack: &SipStack, id: &str, protocols: &[TrunkProtocol]) {
    let mut group = TrunkGroup::new(id, id);
    for (n, protocol) in (1u32..).zip(protocols) {
        let mut config = TrunkConfig::new(format!("{id}-{n}"), format!("127.0.1.{n}"));
        config.protocol = *protocol;
        config.priority = n;
        group.add_trunk(uc_routing::Trunk::new(config));
    }
    stack.router().unwrap().write().await.add_trunk_group(group);
}

/// A route for 911 to "carriers" that sends it as 9911, and a block for it.
async fn saved_route(stack: &SipStack) {
    let mut sbc = SbcRouter::new();
    sbc.add_partition(Partition::new("open", "Open"));
    sbc.add_route_pattern(
        RoutePattern::new("rp-911", DialPattern::exact("911"), "open")
            .with_route_group("carriers")
            .with_transform(NumberTransform::add_prefix("9")),
    );
    sbc.add_route_pattern(
        RoutePattern::new("rp-block", DialPattern::prefix("9"), "open").with_block(true),
    );
    let mut css = CallingSearchSpace::new("css", "Css");
    css.add_partition("open");
    sbc.add_css(css);
    sbc.set_default_css("css");
    *stack.sbc_router().write().await = sbc;
}

fn ignored_blocks(events: &[uc_audit::AuditEvent]) -> usize {
    let events = authz_events(events);
    let ignored = events
        .iter()
        .filter(|e| e.policy == "route:blocked-ignored");
    ignored.count()
}

/// The emergency trunk sends nothing: the call goes to the saved route, in
/// the number form of that route. The INVITE given up is cancelled when the
/// trunk first responds, and an answer that comes anyway is ended.
#[tokio::test]
async fn a_silent_emergency_trunk_gives_way_to_the_saved_route() {
    let stack = blocking_stack(&[], true, true).await;
    saved_route(&stack).await;
    let r = invite_user(&stack, "911", "silent@em").await;
    assert_eq!(sent_to(&r), Some(("911".into(), psap())));
    let given_up = invite_of(&r);
    assert!(
        sent_to(&stack.poll_timers().await).is_none(),
        "the wait is not over"
    );

    let r = wait_is_over(&stack).await;
    assert_eq!(sent_to(&r), Some(("9911".into(), t1())));
    let next = invite_of(&r);
    let to = next.headers.get_value(&HeaderName::To).unwrap();
    assert!(to.contains("sip:9911@") && !to.contains("tag="), "{to}");
    assert_ne!(next.headers.call_id(), given_up.headers.call_id());
    // RFC 3261 §9.1: no CANCEL before a provisional response.
    assert!(forwarded(&r, &Method::Cancel).is_none(), "{r:?}");
    assert_eq!(active(&stack, "t1").await, 1);

    let r = answer(&stack, &given_up, 100, psap()).await;
    let (cancel, to) = forwarded(&r, &Method::Cancel).expect("CANCEL");
    assert_eq!(to, psap());
    assert_eq!(cancel.headers.via_branch(), given_up.headers.via_branch());
    // §13.2.2.4
    let r = answer(&stack, &given_up, 200, psap()).await;
    assert_eq!(forwarded(&r, &Method::Ack).expect("ACK").1, psap());
    assert!(forwarded(&r, &Method::Bye).is_some(), "{r:?}");
    assert!(responded(&r, 200).is_none(), "not the caller's answer");

    // The call lives on at the saved route.
    let r = answer(&stack, &next, 180, t1()).await;
    assert!(responded(&r, 180).is_some(), "{r:?}");
}

/// A late failure of the INVITE that was given up is not one of the call.
#[tokio::test]
async fn a_late_error_of_the_silent_trunk_changes_nothing() {
    let stack = blocking_stack(&[], true, true).await;
    let given_up = invite_of(&invite_user(&stack, "911", "late@em").await);
    let r = wait_is_over(&stack).await;
    assert_eq!(sent_to(&r), Some(("911".into(), t1())));
    let r = answer(&stack, &given_up, 503, psap()).await;
    assert!(forwarded(&r, &Method::Ack).is_some(), "{r:?}");
    assert!(
        sent_to(&r).is_none() && responded(&r, 503).is_none(),
        "{r:?}"
    );
    assert!(timer_b(&stack, "late@em", &given_up).await.is_empty());
    assert_eq!(active(&stack, "t1").await, 1);
}

/// A trunk that responded, `100 Trying` included, keeps the call.
#[tokio::test]
async fn a_trunk_that_responded_keeps_the_emergency_call() {
    let stack = blocking_stack(&[], true, true).await;
    let first = invite_of(&invite_user(&stack, "911", "trying@em").await);
    answer(&stack, &first, 100, psap()).await;
    assert!(sent_to(&wait_is_over(&stack).await).is_none());
    // It responds between the end of the wait and the failover.
    let call = stack
        .call_correlation
        .read()
        .await
        .a_leg
        .get("trying@em")
        .cloned();
    let branch = first.headers.via_branch().unwrap();
    let r = stack.leave_silent_trunk(&branch, &call.unwrap()).await;
    assert!(r.is_empty(), "{r:?}");
    assert_eq!(active(&stack, "t1").await, 0, "its slot is given back");
}

/// Only emergency calls with another trunk to try have the short wait.
#[tokio::test]
async fn other_calls_wait_for_timer_b() {
    let stack = blocking_stack(&[], true, true).await;
    let before = Instant::now();
    invite_user(&stack, "12025550100", "normal@em").await;
    assert_eq!(waits(&stack).await, 0, "a normal call with a second trunk");
    invite_user(&stack, "911", "short@em").await;
    {
        let txns = stack.transactions.read().await;
        let at = txns.client_invite.values().find_map(|st| st.give_up_at);
        let wait = at.expect("a wait") - before;
        assert!(wait >= ANSWER_WAIT && wait < ANSWER_WAIT * 2, "{wait:?}");
    }
    assert_eq!(
        sent_to(&wait_is_over(&stack).await).map(|s| s.1),
        Some(t1())
    );
    assert_eq!(
        sent_to(&wait_is_over(&stack).await).map(|s| s.1),
        Some(t2())
    );
    assert_eq!(waits(&stack).await, 0, "the last trunk has all of Timer B");
}

/// No other trunk can take the call when the wait is over: it stays with
/// the first one until Timer B, then the caller gets 408.
#[tokio::test]
async fn without_another_usable_trunk_the_first_keeps_the_call() {
    let stack = blocking_stack(&[], true, true).await;
    let first = invite_of(&invite_user(&stack, "911", "alone@em").await);
    for trunk in ["t1", "t2"] {
        stack.set_trunk_reachable(trunk, false).await;
    }
    let r = wait_is_over(&stack).await;
    assert!(
        sent_to(&r).is_none() && responded(&r, 408).is_none(),
        "{r:?}"
    );
    let r = timer_b(&stack, "alone@em", &first).await;
    assert!(responded(&r, 408).is_some(), "{r:?}");
    assert_all_released(&stack).await;
}

/// A 503 and Timer B lead to the later stages too, each trunk once.
#[tokio::test]
async fn every_failure_leads_to_the_later_stages() {
    let stack = blocking_stack(&[], true, true).await;
    let first = invite_of(&invite_user(&stack, "911", "all@em").await);
    let r = answer(&stack, &first, 503, psap()).await;
    assert_eq!(sent_to(&r), Some(("911".into(), t1())));
    let r = answer(&stack, &invite_of(&r), 500, t1()).await;
    assert_eq!(sent_to(&r), Some(("911".into(), t2())));
    let r = timer_b(&stack, "all@em", &invite_of(&r)).await;
    assert!(sent_to(&r).is_none(), "{r:?}");
    assert!(responded(&r, 408).is_some(), "{r:?}");
    assert_all_released(&stack).await;
}

/// The number form of the later stage is what To and STIR carry.
#[test]
fn a_target_carries_the_number_of_its_stage() {
    use crate::sip_stack::emergency_failover::to_with_user;
    let to = to_with_user("\"PSAP\" <sip:911@sbc.local>", "9911");
    assert_eq!(to.as_deref(), Some("<sip:9911@sbc.local>"));
    assert_eq!(to_with_user("not a uri", "9911"), None);

    let egress = crate::stir::StirEgress {
        dest_user: "911".to_string(),
        ..Default::default()
    };
    let mut target = FailoverTarget::same_route(("g".into(), "t".into()));
    assert_eq!(target.stir_egress(&egress).dest_user, "911");
    target.user = Some("9911".into());
    assert_eq!(target.stir_egress(&egress).dest_user, "9911");
}

/// The block of the saved policy is reported when a call passes it, once,
/// and not for a call the emergency trunk takes.
#[tokio::test]
async fn an_ignored_block_is_reported_when_the_call_passes_it() {
    let stack = blocking_stack(&["9"], true, true).await;
    let capture = uc_audit::capture::start();
    invite_user(&stack, "911", "block@em").await;
    assert_eq!(
        ignored_blocks(&capture.events()),
        0,
        "the emergency trunk has it"
    );
    for to in [t1(), t2()] {
        assert_eq!(sent_to(&wait_is_over(&stack).await).map(|s| s.1), Some(to));
        assert_eq!(ignored_blocks(&capture.events()), 1);
    }
}

/// SC-8: after a TLS trunk, only TLS trunks follow from later stages.
#[tokio::test]
async fn an_emergency_call_does_not_leave_tls_for_clear_text() {
    use TrunkProtocol::{Tls, Udp};
    for (n, (emergency, saved, expected)) in [
        (vec![Tls], vec![Udp, Tls], Some("carriers-2")),
        (vec![Udp], vec![Tls, Udp], Some("carriers-1")),
        (vec![Tls], vec![Udp], None),
    ]
    .into_iter()
    .enumerate()
    {
        let stack = blocking_stack(&[], true, true).await;
        put_group(&stack, "e911", &emergency).await;
        put_group(&stack, "carriers", &saved).await;
        let id = format!("tls-{n}@em");
        invite_user(&stack, "911", &id).await;
        let r = wait_is_over(&stack).await;
        assert_eq!(sent_to(&r).is_some(), expected.is_some(), "case {n}: {r:?}");
        let Some(trunk) = expected else { continue };
        assert_eq!(active(&stack, trunk).await, 1, "case {n}");
    }
}

/// SC-8: a trunk listed for its TLS is not used once a sync took TLS away.
#[tokio::test]
async fn a_target_that_lost_tls_is_passed_over() {
    use TrunkProtocol::{Tls, Udp};
    let stack = blocking_stack(&[], true, true).await;
    put_group(&stack, "e911", &[Tls]).await;
    put_group(&stack, "carriers", &[Tls]).await;
    invite_user(&stack, "911", "resync@em").await;
    put_group(&stack, "carriers", &[Udp]).await;
    assert!(sent_to(&wait_is_over(&stack).await).is_none());
}

/// Four emergency trunks, the most the chart allows, use up
/// `max_failover_attempts`; the saved route still gets its turn.
#[tokio::test]
async fn a_full_emergency_group_leaves_room_for_the_saved_route() {
    for (trunks, expected) in [(4, 6), (12, 8)] {
        let stack = blocking_stack(&[], true, true).await;
        let config = uc_routing::RouterConfig {
            max_failover_attempts: trunks - 1,
            ..stack.router().unwrap().read().await.config().clone()
        };
        {
            let mut router = stack.router().unwrap().write().await;
            let carriers = router.remove_trunk_group("carriers").unwrap();
            *router = Router::new(config);
            router.add_trunk_group(carriers);
        }
        put_group(&stack, "e911", &vec![TrunkProtocol::Udp; trunks]).await;
        saved_route(&stack).await;
        let mut r = invite_user(&stack, "911", "full@em").await;
        let mut tried = Vec::new();
        while let Some((_, to)) = sent_to(&r) {
            tried.push(to);
            assert!(tried.len() <= 8, "{tried:?}");
            r = wait_is_over(&stack).await;
        }
        assert_eq!(tried.len(), expected, "{tried:?}");
        assert!(tried.contains(&t1()), "{tried:?}");
    }
}

async fn failures(stack: &SipStack, group: &str, trunk: &str) -> u32 {
    let router = stack.router().unwrap().read().await;
    let trunk = router.get_trunk_group(group).unwrap().get_trunk(trunk);
    trunk.unwrap().stats().consecutive_failures
}

/// A trunk that an emergency call left has not failed for other calls
/// before Timer B. Its slot is free at once, and released once.
/// (Waits for one real Timer B.)
#[tokio::test]
async fn a_silent_trunk_counts_as_failed_at_timer_b() {
    let stack = blocking_stack(&[], true, true).await;
    let other = invite_of(&invite_user(&stack, "911", "other@em").await);
    answer(&stack, &other, 100, psap()).await;
    let given_up = invite_of(&invite_user(&stack, "911", "count@em").await);
    wait_is_over(&stack).await;
    let router = stack.router().unwrap();
    assert_eq!(
        router.read().await.trunk_active_calls("e911", "psap"),
        Some(1)
    );
    assert_eq!(failures(&stack, "e911", "psap").await, 0);

    tokio::time::sleep(std::time::Duration::from_millis(32_100)).await;
    let r = flatten(ProcessResult::Multiple(stack.poll_timers().await));
    let to_psap = |r: &ProcessResult| {
        matches!(r, ProcessResult::Forward { message: SipMessage::Request(m), .. }
            if m.headers.call_id() == given_up.headers.call_id())
    };
    assert!(!r.iter().any(to_psap), "{r:?}");
    assert_eq!(failures(&stack, "e911", "psap").await, 1);
    assert_eq!(
        router.read().await.trunk_active_calls("e911", "psap"),
        Some(1)
    );
}

/// RFC 3261 §13.2.2.4: the record that ends a late answer is kept from
/// Timer B, or from the CANCEL, on, not only from the switch.
#[tokio::test]
async fn a_late_answer_is_ended_as_long_as_one_can_come() {
    for cancelled in [false, true] {
        let stack = blocking_stack(&[], true, true).await;
        let given_up = invite_of(&invite_user(&stack, "911", "renew@em").await);
        wait_is_over(&stack).await;
        // The switch was almost the full time ago.
        let almost = Instant::now()
            .checked_sub(RELEASED_CALL_TTL.checked_sub(ANSWER_WAIT).unwrap())
            .unwrap();
        let id = given_up.headers.call_id().unwrap().to_string();
        lock_leaf(&stack.released_invites).renew(&id, almost);
        if cancelled {
            answer(&stack, &given_up, 100, psap()).await;
        } else {
            let key = TransactionKey::client(given_up.headers.via_branch().unwrap(), "INVITE");
            let mut txns = stack.transactions.write().await;
            let dead = txns.client_invite.get_mut(&key).unwrap().take_given_up();
            drop(txns);
            let dead = dead.into_iter().collect();
            stack.count_dead_trunks(dead, Instant::now()).await;
        }
        let later = Instant::now() + ANSWER_WAIT * 2;
        lock_leaf(&stack.released_invites).prune(later);
        let r = answer(&stack, &given_up, 200, psap()).await;
        assert!(forwarded(&r, &Method::Ack).is_some(), "{cancelled}: {r:?}");
        assert!(forwarded(&r, &Method::Bye).is_some(), "{cancelled}: {r:?}");
    }
}

/// A failure report that comes after the call has left the trunk does not
/// end the call, also when its snapshot has no other trunk to offer.
#[tokio::test]
async fn an_outdated_failure_does_not_end_the_call() {
    let stack = blocking_stack(&[], true, true).await;
    invite_user(&stack, "911", "stale@em").await;
    let call = stack.call_correlation.read().await.a_leg["stale@em"].clone();
    let mut addrs = stack.call_correlation.read().await.addresses[&call].clone();
    wait_is_over(&stack).await;
    addrs.failover_targets.clear();
    let cause = FailoverCause::Status(503, None);
    let r = stack.try_failover(&call, &addrs, cause).await;
    assert!(matches!(r, Some(ProcessResult::NoAction)), "{r:?}");
}

/// AU-3: the CDR names the route the call ended on.
#[tokio::test]
async fn the_cdr_has_the_route_the_call_moved_to() {
    let stack = blocking_stack(&[], true, true).await;
    saved_route(&stack).await;
    invite_user(&stack, "911", "cdr@em").await;
    wait_is_over(&stack).await;
    let corr = stack.call_correlation.read().await;
    let cdr = &corr.addresses[&corr.a_leg["cdr@em"]].cdr;
    assert_eq!(cdr.trunk_group.as_deref(), Some("carriers"));
    assert_eq!(cdr.callee_translated.as_deref(), Some("9911"));
}

/// The emergency trunk is also saved in another group: it is not asked a
/// second time for the same number.
#[tokio::test]
async fn the_same_carrier_is_tried_once() {
    use TrunkProtocol::Udp;
    let stack = blocking_stack(&[], true, true).await;
    put_group(&stack, "e911", &[Udp]).await;
    put_group(&stack, "carriers", &[Udp, Udp]).await;
    invite_user(&stack, "911", "twice@em").await;
    let r = wait_is_over(&stack).await;
    let (_, to) = sent_to(&r).expect("the second trunk");
    assert_eq!(to.ip().to_string(), "127.0.1.2");
    assert!(sent_to(&wait_is_over(&stack).await).is_none());
}

/// An address needs no lookup, and a name that does not resolve gives none.
#[tokio::test]
async fn a_lookup_ends_in_time() {
    let endpoint = |host: &str| TrunkEndpoint {
        host: host.into(),
        port: 5060,
        flow: LegFlow::inbound(AddrTransport::Udp),
    };
    for host in ["127.0.0.4", "::1", "[::1]"] {
        assert!(endpoint(host).resolve_in_time().await.is_some(), "{host}");
    }
    let before = Instant::now();
    assert!(endpoint("psap.invalid").resolve_in_time().await.is_none());
    assert!(before.elapsed() < ANSWER_WAIT);
}
