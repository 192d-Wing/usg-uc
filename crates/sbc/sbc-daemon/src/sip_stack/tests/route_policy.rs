//! Trunk routing policy through `process_message`: which calls a blocked
//! route pattern refuses, how emergency calls are routed, which number a
//! trunk receives, and REGISTER for an emergency number.
//!
//! ## NIST 800-53 Rev5: AC-3, AC-4, CP-8, SC-24; 47 CFR 9.16

use super::*;
use uc_routing::{CallingSearchSpace, NumberTransform, Partition, RoutePattern, SbcRouter};

/// Where the emergency group's trunk of [`blocking_stack`] listens.
pub fn psap() -> SbcSocketAddr {
    SbcSocketAddr::new_v4(std::net::Ipv4Addr::new(127, 0, 0, 4), 5060)
}

/// Binds `user` at `host` to a phone at [`bob`].
async fn bind_phone(stack: &SipStack, user: &str, host: &str) {
    stack
        .location_service
        .write()
        .await
        .add_binding(proto_registrar::Binding::new(
            format!("sip:{user}@{host}"),
            format!("sip:{user}@127.0.0.1:5060"),
            "phone@test",
            1,
        ))
        .unwrap();
}

/// A block in a partition that no CSS lists, and no default CSS.
fn unlisted_block(pattern: DialPattern) -> SbcRouter {
    let mut sbc = SbcRouter::new();
    sbc.add_partition(Partition::new("pt", "Pt"));
    sbc.add_route_pattern(RoutePattern::new("rp-block", pattern, "pt").with_block(true));
    sbc
}

/// Adds a CSS `css` over partition `open` with one route to `group`.
fn add_open_css(sbc: &mut SbcRouter, route: RoutePattern) {
    sbc.add_partition(Partition::new("open", "Open"));
    sbc.add_route_pattern(route);
    let mut css = CallingSearchSpace::new("css", "Css");
    css.add_partition("open");
    sbc.add_css(css);
}

fn to_group(id: &str, pattern: DialPattern, group: &str) -> RoutePattern {
    RoutePattern::new(id, pattern, "open").with_route_group(group)
}

fn sent_to(results: &[ProcessResult]) -> Option<(String, SbcSocketAddr)> {
    forwarded(results, &Method::Invite)
        .map(|(req, to)| (req.uri.user.clone().unwrap_or_default(), to))
}

#[tokio::test]
async fn a_block_refuses_a_call_without_a_css_or_default_css() {
    let stack = blocking_stack(&[], false, true).await;
    *stack.sbc_router().write().await = unlisted_block(DialPattern::prefix("1900"));
    let r = invite_user(&stack, "19005550100", "nocss@test").await;
    assert!(responded(&r, 403).is_some(), "{r:?}");
    assert!(sent_to(&r).is_none());
    let r = invite_user(&stack, "12025550100", "nocss-ok@test").await;
    assert_eq!(sent_to(&r), Some(("12025550100".into(), t1())));
}

#[tokio::test]
async fn an_unknown_default_css_applies_every_block() {
    let stack = blocking_stack(&[], false, true).await;
    {
        let mut sbc = stack.sbc_router().write().await;
        *sbc = unlisted_block(DialPattern::prefix("1900"));
        sbc.set_default_css("missing");
    }
    let r = invite_user(&stack, "19005550100", "badcss@test").await;
    assert!(responded(&r, 403).is_some());
    let r = invite_user(&stack, "12025550100", "badcss-ok@test").await;
    assert!(sent_to(&r).is_some());
    let unresolved = &stack.routing_counters().route_css_unresolved;
    assert_eq!(unresolved.load(Ordering::Relaxed), 2);
}

#[tokio::test]
async fn a_default_css_narrows_the_blocks_to_its_partitions() {
    let stack = blocking_stack(&[], false, true).await;
    {
        let mut sbc = stack.sbc_router().write().await;
        *sbc = unlisted_block(DialPattern::prefix("1900"));
        add_open_css(
            &mut sbc,
            to_group("rp", DialPattern::prefix("1202"), "carriers"),
        );
        sbc.set_default_css("css");
    }
    let r = invite_user(&stack, "19005550100", "narrow@test").await;
    assert!(
        sent_to(&r).is_some(),
        "the block is outside the default CSS"
    );
}

/// Blocks are for calls that leave to a trunk: a registered phone, and a
/// DID whose user is registered, stay reachable. The same DID with its user
/// offline would go to a trunk, so the block applies.
#[tokio::test]
async fn a_block_does_not_apply_to_calls_a_registered_phone_answers() {
    let stack = blocking_stack(&[], false, true).await;
    *stack.sbc_router().write().await = unlisted_block(DialPattern::Any);
    bind_phone(&stack, "5550101", "sbc.local").await;
    bind_phone(&stack, "bob", "sbc.local").await;
    stack.add_did_mapping("+12025550142", "bob").await;
    stack.add_did_mapping("+12025550143", "carol").await;

    let r = invite_user(&stack, "5550101", "phone@test").await;
    assert_eq!(sent_to(&r).map(|s| s.1), Some(bob()));
    let r = invite_user(&stack, "+12025550142", "did@test").await;
    assert_eq!(sent_to(&r).map(|s| s.1), Some(bob()));
    let r = invite_user(&stack, "+12025550143", "did-offline@test").await;
    assert!(responded(&r, 403).is_some());
    assert!(sent_to(&r).is_none());
}

#[tokio::test]
async fn without_the_saved_policy_only_calls_to_trunks_are_refused() {
    // An unusable seed file refuses the same calls and no others.
    let seedless = blocking_stack(&[], false, true).await;
    bind_phone(&seedless, "5550101", "sbc.local").await;
    seedless.set_route_seed_unusable();
    let r = invite_user(&seedless, "12025550100", "seed@test").await;
    assert!(responded(&r, 500).is_some());
    let r = invite_user(&seedless, "911", "seed-911@test").await;
    assert_eq!(sent_to(&r), Some(("911".into(), t1())));
    let r = invite_user(&seedless, "5550101", "seed-phone@test").await;
    assert_eq!(sent_to(&r).map(|s| s.1), Some(bob()));

    let stack = blocking_stack(&[], false, true).await;
    bind_phone(&stack, "5550101", "sbc.local").await;
    stack.set_route_policy_loaded(false);

    let capture = uc_audit::capture::start();
    let r = invite_user(&stack, "12025550100", "unloaded@test").await;
    let (resp, _) = responded(&r, 500).expect("500");
    assert_eq!(resp.headers.get_value(&HeaderName::RetryAfter), Some("30"));
    assert!(sent_to(&r).is_none());
    assert!(
        authz_events(&capture.events())
            .iter()
            .any(|e| !e.granted && e.policy.contains("route-policy-unavailable"))
    );
    assert_eq!(stack.admitted_call_slots(), 0);
    assert_eq!(active(&stack, "t1").await, 0);

    let r = invite_user(&stack, "911", "unloaded-911@test").await;
    assert_eq!(sent_to(&r), Some(("911".into(), t1())));
    let r = invite_user(&stack, "5550101", "unloaded-phone@test").await;
    assert_eq!(sent_to(&r).map(|s| s.1), Some(bob()));

    stack.set_route_policy_loaded(true);
    let r = invite_user(&stack, "12025550100", "loaded@test").await;
    assert!(sent_to(&r).is_some());
}

/// 47 CFR 9.16: neither a registration nor a DID for the number takes an
/// emergency call, with and without an emergency trunk group.
#[tokio::test]
async fn an_emergency_call_is_not_answered_by_a_registration_or_did() {
    for (group, to) in [(true, psap()), (false, t1())] {
        let stack = blocking_stack(&[], group, true).await;
        bind_phone(&stack, "911", "sbc.local").await;
        bind_phone(&stack, "bob", "sbc.local").await;
        stack.add_did_mapping("911", "bob").await;
        for user in ["911", "9-1-1"] {
            let r = invite_user(&stack, user, &format!("em-{user}@test")).await;
            assert_eq!(sent_to(&r), Some(("911".into(), to)), "{user}");
        }
    }
}

#[tokio::test]
async fn an_emergency_call_passes_every_kind_of_block() {
    for (i, block) in [
        DialPattern::Any,
        DialPattern::exact("911"),
        DialPattern::prefix("9"),
    ]
    .into_iter()
    .enumerate()
    {
        let stack = blocking_stack(&[], false, true).await;
        *stack.sbc_router().write().await = unlisted_block(block);
        let r = invite_user(&stack, "911", &format!("em-block-{i}@test")).await;
        assert_eq!(sent_to(&r), Some(("911".into(), t1())), "block {i}");
    }
}

/// The emergency group is down: the later stages carry the call.
#[tokio::test]
async fn an_emergency_call_leaves_a_group_that_is_down() {
    let stack = blocking_stack(&["9"], true, true).await;
    assert_eq!(stack.set_trunk_reachable("psap", false).await, 1);
    let r = invite_user(&stack, "911", "em-down@test").await;
    assert_eq!(sent_to(&r), Some(("911".into(), t1())));
}

/// The emergency group's host name does not resolve: the later stages carry
/// the call. (Name resolution needs the multi-threaded runtime.)
#[tokio::test(flavor = "multi_thread")]
async fn an_emergency_call_leaves_a_group_whose_name_does_not_resolve() {
    let stack = blocking_stack(&["9"], true, true).await;
    let mut group = TrunkGroup::new("e911", "E911");
    group.add_trunk(uc_routing::Trunk::new(TrunkConfig::new(
        "psap",
        "psap.invalid",
    )));
    stack.router().unwrap().write().await.add_trunk_group(group);
    let r = invite_user(&stack, "911", "em-dns@test").await;
    assert_eq!(sent_to(&r), Some(("911".into(), t1())));
}

/// Two stages lead to the same host name that does not resolve: it is looked
/// up once, so the second trunk has no failure, and the third stage carries
/// the call.
#[tokio::test(flavor = "multi_thread")]
async fn an_emergency_call_looks_up_a_failed_host_once() {
    let stack = blocking_stack(&[], true, true).await;
    {
        let mut router = stack.router().unwrap().write().await;
        for (group, trunk) in [("e911", "psap"), ("second", "s1")] {
            let mut group = TrunkGroup::new(group, group);
            let config = TrunkConfig::new(trunk, "psap.invalid");
            group.add_trunk(uc_routing::Trunk::new(config));
            router.add_trunk_group(group);
        }
    }
    {
        let mut sbc = stack.sbc_router().write().await;
        *sbc = SbcRouter::new();
        add_open_css(
            &mut sbc,
            to_group("rp", DialPattern::exact("911"), "second"),
        );
        sbc.set_default_css("css");
    }
    let r = invite_user(&stack, "911", "em-once@test").await;
    assert_eq!(sent_to(&r), Some(("911".into(), t1())));
    let router = stack.router().unwrap().read().await;
    for (group, trunk, failures) in [("e911", "psap", 1), ("second", "s1", 0)] {
        let trunk = router.get_trunk_group(group).unwrap().get_trunk(trunk);
        let trunk = trunk.unwrap();
        assert_eq!(trunk.stats().consecutive_failures, failures, "{group}");
        assert_eq!(trunk.stats().active_calls, 0, "{group}");
    }
}

/// A transform that leaves nothing to send does not stop the call: the
/// number goes out as dialled.
#[tokio::test]
async fn an_emergency_call_survives_an_unusable_transform() {
    let stack = blocking_stack(&[], false, false).await;
    {
        let mut sbc = stack.sbc_router().write().await;
        *sbc = SbcRouter::new();
        let route = to_group("rp-em", DialPattern::prefix("9"), "carriers")
            .with_transform(NumberTransform::strip_prefix(3));
        add_open_css(&mut sbc, route);
        sbc.set_default_css("css");
    }
    let r = invite_user(&stack, "911", "em-strip@test").await;
    assert_eq!(sent_to(&r), Some(("911".into(), t1())));
}

/// Failover after a 503 sends the emergency number again, not a block.
#[tokio::test]
async fn an_emergency_call_fails_over_with_blocks_in_force() {
    let stack = blocking_stack(&["9"], false, true).await;
    let r = invite_user(&stack, "9-1-1", "em-failover@test").await;
    let first = forwarded(&r, &Method::Invite).unwrap().0.clone();
    let r = flatten(
        stack
            .process_message(&response_to(&first, 503, Some("x"), None), t1(), None)
            .await,
    );
    assert_eq!(sent_to(&r), Some(("911".into(), t2())));
    assert!(responded(&r, 403).is_none());
}

/// A trunk receives the canonical number in the Request-URI and the To of
/// the first and of the failover INVITE, whatever form was dialled.
#[tokio::test]
async fn a_trunk_receives_the_screened_number_on_every_attempt() {
    for (i, (dialled, sent)) in [
        ("+1-555-123-4567", "+15551234567"),
        ("%2B1(555)123.4567", "+15551234567"),
        ("+15551234567;ext=99", "+15551234567"),
        ("5550100;phone-context=+1202", "5550100"),
        ("*67%235550100", "*67%235550100"),
    ]
    .into_iter()
    .enumerate()
    {
        let stack = blocking_stack(&[], false, true).await;
        let r = invite_user(&stack, dialled, &format!("canon-{i}@test")).await;
        let first = forwarded(&r, &Method::Invite)
            .unwrap_or_else(|| panic!("{dialled}: {r:?}"))
            .0
            .clone();
        let r = flatten(
            stack
                .process_message(&response_to(&first, 503, Some("x"), None), t1(), None)
                .await,
        );
        let second = forwarded(&r, &Method::Invite).unwrap().0;
        for inv in [&first, second] {
            assert_eq!(inv.uri.user.as_deref(), Some(sent), "{dialled}");
            let to = inv.headers.get_value(&HeaderName::To).unwrap();
            assert!(to.contains(&format!("sip:{sent}@")), "{dialled}: {to}");
            assert!(!to.contains("ext") && !to.contains("phone-context"), "{to}");
        }
    }
}

#[tokio::test]
async fn an_unsendable_user_has_no_trunk_route() {
    let stack = blocking_stack(&[], false, true).await;
    let users = ["a%40b", "a%0D%0Ab", "+15551234567x", "$15551234567", "_1"];
    for (i, user) in users.iter().enumerate() {
        let capture = uc_audit::capture::start();
        let r = invite_user(&stack, user, &format!("unsafe-{i}@test")).await;
        assert!(sent_to(&r).is_none(), "{user}");
        let audited = authz_events(&capture.events());
        let audited = audited
            .iter()
            .filter(|e| !e.granted && e.policy.contains("dialled-user-invalid"));
        assert_eq!(audited.count(), 1, "{user}");
    }
    assert_eq!(stack.admitted_call_slots(), 0);
}

/// Names go to a trunk as dialled, also those made of dial letters, and an
/// emergency number in any form is not held up by the check of the user.
#[tokio::test]
async fn names_and_emergency_numbers_are_sent() {
    let stack = blocking_stack(&[], false, true).await;
    for (i, (user, sent)) in [
        ("alice2", "alice2"),
        ("_a1", "_a1"),
        ("abba", "abba"),
        ("Dad", "Dad"),
        ("911", "911"),
        ("9.1.1", "911"),
        ("%39%31%31", "911"),
        ("911;x=$1", "911"),
    ]
    .into_iter()
    .enumerate()
    {
        let r = invite_user(&stack, user, &format!("named-{i}@test")).await;
        assert_eq!(sent_to(&r), Some((sent.into(), t1())), "{user}");
    }
}

#[tokio::test]
async fn a_registered_phone_keeps_the_user_it_registered() {
    let stack = blocking_stack(&[], false, true).await;
    bind_phone(&stack, "5-55", "sbc.local").await;
    let r = invite_user(&stack, "5-55", "keep@test").await;
    let (user, to) = sent_to(&r).unwrap();
    assert_eq!((user.as_str(), to), ("5-55", bob()));

    // RFC 3261 §19.1.1: `;` may be part of the user.
    bind_phone(&stack, "5-55;line=2", "sbc.local").await;
    let r = invite_user(&stack, "5-55;line=2", "keep-param@test").await;
    let (user, to) = sent_to(&r).unwrap();
    assert_eq!((user.as_str(), to), ("5-55;line=2", bob()));
}

/// The PASSporT names the number that is sent.
#[tokio::test]
async fn the_signed_destination_is_the_sent_number() {
    let q = qa_stir_stack(sbc_config::StirFailurePolicy::Mark, 0, 500, true, false).await;
    let raw = String::from_utf8_lossy(&qa_invite("stir-canon@test", None))
        .replace(DIALED, "+1-555-123-4567");
    let r = flatten(
        q.stack
            .process_message(&Bytes::from(raw), alice(), None)
            .await,
    );
    let (inv, _) = forwarded(&r, &Method::Invite).unwrap();
    assert_eq!(inv.uri.user.as_deref(), Some("+15551234567"));
    let identity = inv
        .headers
        .get_value(&HeaderName::Identity)
        .expect("signed");
    let prepared = proto_stir_shaken::Verifier::default()
        .prepare([identity])
        .unwrap()
        .unwrap();
    let dest: Vec<_> = prepared
        .passport
        .claims
        .dest
        .iter()
        .map(|tn| tn.as_str().to_owned())
        .collect();
    assert_eq!(dest, ["15551234567"]);
}

#[tokio::test]
async fn a_cdr_keeps_the_dialled_form_and_names_a_changed_number() {
    let (stack, em) = cdr_stack().await;
    let r = invite_user(&stack, "+1-555-123-4567", "cdr-canon@test").await;
    let inv = forwarded(&r, &Method::Invite).unwrap().0.clone();
    stack
        .process_message(&response_to(&inv, 486, Some("x"), None), t1(), None)
        .await;
    let c = one_cdr(&em);
    assert_eq!(c.callee_dialed, "+1-555-123-4567");
    assert_eq!(
        c.callee_translated, None,
        "separators are not a translation"
    );
}

/// Calls in progress on the emergency group's trunk.
async fn active_psap(stack: &SipStack) -> u32 {
    stack.trunk_active_calls("e911", "psap").await.unwrap()
}

/// `[routing] default_css` from the configuration decides the scope of calls
/// without a CSS: every block until that CSS is loaded, then its own.
#[tokio::test]
async fn the_configured_default_css_is_enforced() {
    for (configured, loaded_css, refused) in [
        (None, true, true),
        (Some("css"), true, false),
        (Some("css"), false, true),
        (Some("other"), true, true),
    ] {
        let mut stack = SipStack::new(SipStackConfig::default());
        let (mut routing, dial_plans, groups) = carrier_routing(10, ("none", ""), ["udp", "udp"]);
        routing.default_css = configured.map(String::from);
        stack.init_router_from_config(&routing, &dial_plans, &groups);
        let source = [("192.168.1.1".to_string(), AddrTransport::Udp)];
        stack.register_inbound_trunk("pbx", None, &source).await;
        {
            let mut sbc = stack.sbc_router().write().await;
            sbc.add_route_pattern(
                RoutePattern::new("rp-block", DialPattern::prefix("1202"), "pt").with_block(true),
            );
            if loaded_css {
                let route = to_group("rp", DialPattern::prefix("+1202"), "carriers");
                add_open_css(&mut sbc, route);
            }
        }
        let r = invite_user(&stack, "+12025550100", "cfg-css@test").await;
        let case = format!("default_css {configured:?}, CSS loaded: {loaded_css}");
        assert_eq!(responded(&r, 403).is_some(), refused, "{case}");
        assert_eq!(sent_to(&r).is_none(), refused, "{case}");
        let blocked = &stack.routing_counters().route_blocked;
        assert_eq!(
            blocked.load(Ordering::Relaxed),
            u64::from(refused),
            "{case}"
        );
    }
}

/// A trunk with a CSS: its routes and transforms are used, the translated
/// number is screened by the blocks of that CSS, and nothing stays reserved
/// after a refusal.
#[tokio::test]
async fn a_trunk_with_a_css_uses_its_routes_and_blocks() {
    let stack = blocking_stack(&[], true, true).await;
    {
        let mut sbc = stack.sbc_router().write().await;
        *sbc = unlisted_block(DialPattern::prefix("8"));
        let route = to_group("rp-out", DialPattern::prefix("8"), "e911")
            .with_transform(NumberTransform::strip_prefix(1));
        add_open_css(&mut sbc, route);
        sbc.add_route_pattern(
            RoutePattern::new("rp-wire", DialPattern::prefix("1900"), "open").with_block(true),
        );
    }
    let source = [("192.168.1.1".to_string(), AddrTransport::Udp)];
    stack
        .register_inbound_trunk("pbx", Some("css"), &source)
        .await;

    // The block on `8` is outside the CSS; the route sends to its group.
    let r = invite_user(&stack, "812025550100", "css-route@test").await;
    assert_eq!(sent_to(&r), Some(("12025550100".into(), psap())));
    let held = active_psap(&stack).await;

    let r = invite_user(&stack, "819005550100", "css-wire@test").await;
    assert!(responded(&r, 403).is_some(), "blocked after the transform");
    assert!(sent_to(&r).is_none());
    assert_eq!(active_psap(&stack).await, held, "slot given back");

    // The trunk names a CSS that does not exist: every block, no route.
    stack
        .register_inbound_trunk("pbx", Some("missing"), &source)
        .await;
    let r = invite_user(&stack, "812025550100", "css-missing@test").await;
    assert!(responded(&r, 403).is_some());
    let r = invite_user(&stack, "12025550100", "css-missing-ok@test").await;
    assert_eq!(sent_to(&r), Some(("12025550100".into(), t1())));
}

/// Only the canonical number crosses: no userinfo password, and no part of
/// the dialled user in any header the trunk receives.
#[tokio::test]
async fn nothing_else_of_the_dialled_user_reaches_a_trunk() {
    let stack = blocking_stack(&[], false, true).await;
    let user = "+1-202-555-0100;ext=4477:pw-marker";
    let r = invite_user(&stack, user, "userinfo@test").await;
    let (inv, _) = forwarded(&r, &Method::Invite).expect("routed");
    assert_eq!(inv.uri.user.as_deref(), Some("+12025550100"));
    assert_eq!(inv.uri.password, None);
    let wire = String::from_utf8_lossy(&SipMessage::Request(inv.clone()).to_bytes()).into_owned();
    for absent in ["pw-marker", "4477", "1-202-555"] {
        assert!(!wire.contains(absent), "{absent}: {wire}");
    }
}

/// Limits of the dialled user: 32 digits and a 64-byte name go out, one more
/// and an oversize user do not, and nothing stays reserved.
#[tokio::test]
async fn the_length_limits_of_a_dialled_user_hold() {
    let stack = blocking_stack(&[], false, true).await;
    for (i, (user, routed)) in [
        ("2".repeat(32), true),
        ("2".repeat(33), false),
        ("a".repeat(64), true),
        ("a".repeat(65), false),
        ("2".repeat(257), false),
        ("a".repeat(4000), false),
    ]
    .iter()
    .enumerate()
    {
        let held = stack.admitted_call_slots();
        let r = invite_user(&stack, user, &format!("len-{i}@test")).await;
        assert_eq!(sent_to(&r).is_some(), *routed, "{} bytes", user.len());
        if !routed {
            assert_eq!(stack.admitted_call_slots(), held, "{} bytes", user.len());
        }
    }
}

/// Every trunk is down and the policy is not loaded: the emergency call is
/// refused for lack of a trunk only, which is counted and audited, and every
/// reservation is given back.
#[tokio::test]
async fn an_emergency_call_without_any_usable_trunk_is_reported() {
    let stack = blocking_stack(&["9"], true, true).await;
    stack.set_route_policy_loaded(false);
    for trunk in ["psap", "t1", "t2"] {
        assert_eq!(stack.set_trunk_reachable(trunk, false).await, 1);
    }
    let capture = uc_audit::capture::start();
    let r = invite_user(&stack, "911", "em-none@test").await;
    let (resp, _) = responded(&r, 503).expect("503");
    assert!(resp.headers.get_value(&HeaderName::RetryAfter).is_none());
    let audited = authz_events(&capture.events());
    assert!(
        audited
            .iter()
            .any(|e| e.policy.contains("emergency_unrouted"))
    );
    assert!(!audited.iter().any(|e| e.policy.contains("unavailable")));
    let unrouted = &stack.routing_counters().emergency_unrouted;
    assert_eq!(unrouted.load(Ordering::Relaxed), 1);
    assert_eq!(stack.admitted_call_slots(), 0);
    assert_eq!(active_psap(&stack).await, 0);
    for trunk in ["t1", "t2"] {
        assert_eq!(active(&stack, trunk).await, 0, "{trunk}");
    }
    // One trunk comes back: the next call goes out.
    stack.set_trunk_reachable("t2", true).await;
    let r = invite_user(&stack, "911", "em-back@test").await;
    assert_eq!(sent_to(&r), Some(("911".into(), t2())));
}

/// The audit record of a refused call names the pattern.
#[tokio::test]
async fn a_refusal_by_a_block_is_audited() {
    let stack = blocking_stack(&[], false, true).await;
    *stack.sbc_router().write().await = unlisted_block(DialPattern::prefix("1900"));
    let capture = uc_audit::capture::start();
    let r = invite_user(&stack, "19005550100", "audit@test").await;
    assert!(responded(&r, 403).is_some());
    let events = authz_events(&capture.events());
    let refused: Vec<_> = events
        .iter()
        .filter(|e| e.policy.contains("route:blocked"))
        .collect();
    assert_eq!(refused.len(), 1, "{events:?}");
    assert!(!refused[0].granted);
    assert!(format!("{:?}", refused[0]).contains("rp-block"));
}

// ── REGISTER for an emergency number ───────────────────────────────────────

#[tokio::test]
async fn a_register_for_an_emergency_number_is_refused() {
    let stack = SipStack::new(SipStackConfig::default());
    let capture = uc_audit::capture::start();
    for (i, user) in ["911", "9-1-1", "%39%31%31", "112", "+911", "911;x=1"]
        .iter()
        .enumerate()
    {
        let id = format!("em-reg-{i}");
        let (code, _) = register_status(&stack, &register_msg(user, &id, 1, 3600)).await;
        assert_eq!(code, 403, "{user}");
        let (code, _) = register_status(&stack, &register_msg(user, &id, 2, 0)).await;
        assert_eq!(code, 403, "{user}: de-registration");
    }
    let refused = &stack.routing_counters().register_emergency_refused;
    assert_eq!(refused.load(Ordering::Relaxed), 12);
    let audited = authz_events(&capture.events());
    let record = audited
        .iter()
        .find(|e| e.policy.contains("emergency-number-registration"))
        .expect("audited");
    assert!(record.resource.contains("aor=sip:911@"), "{record:?}");
    let (code, _) = register_status(&stack, &register_msg("9111", "em-near", 1, 3600)).await;
    assert_eq!(code, 200, "a longer extension registers");
}

#[tokio::test]
async fn the_configured_emergency_numbers_decide_which_registers_are_refused() {
    let stack = SipStack::new(SipStackConfig {
        emergency_numbers: uc_vps::EmergencyNumbers::new(&["999".to_string()]),
        ..SipStackConfig::default()
    });
    let (code, _) = register_status(&stack, &register_msg("999", "em-c1", 1, 3600)).await;
    assert_eq!(code, 403);
    let (code, _) = register_status(&stack, &register_msg("911", "em-c2", 1, 3600)).await;
    assert_eq!(code, 200);
}

/// The refusal comes after authentication: no credentials, a challenge.
#[tokio::test]
async fn an_unauthenticated_register_for_an_emergency_number_is_challenged() {
    let pw = random_secret();
    let stack = SipStack::new(SipStackConfig {
        require_auth: true,
        auth_realm: "example.com".to_string(),
        digest_credentials: Some(test_digest_store("example.com", &[("911", &pw)])),
        ..Default::default()
    });
    let www = digest_challenge(&stack, "911", 1).await;
    let nonce = www_param(&www, "nonce").unwrap();
    let auth = sha256_auth("911", &pw, &nonce, "sip:sbc.local", 1);
    let r = register_with(&stack, "911", 2, &auth).await;
    assert!(responded(&r, 403).is_some(), "{r:?}");
}

/// RFC 3261 §8.2.6.2: a response gets a To tag unless the request's To
/// header has the parameter; tag-like text in the user or the display name
/// is not one.
#[tokio::test]
async fn a_response_gets_a_to_tag_whatever_the_user_or_name_says() {
    let stack = blocking_stack(&["1900"], false, true).await;
    for (i, to) in [
        "<sip:19005550100;tag=x@sbc.local>",
        "\"a;tag=x\" <sip:19005550100@sbc.local>",
    ]
    .iter()
    .enumerate()
    {
        let id = format!("totag-{i}@test");
        let raw = caller_request("INVITE", "19005550100", &id, 1, None, Some(ALICE_SDP));
        let raw = String::from_utf8_lossy(&raw).replacen(
            "To: <sip:19005550100@sbc.local>",
            &format!("To: {to}"),
            1,
        );
        let r = flatten(
            stack
                .process_message(&Bytes::from(raw), alice(), None)
                .await,
        );
        let (resp, _) = responded(&r, 403).expect("403");
        let got = resp.headers.get_value(&HeaderName::To).unwrap();
        assert!(got.starts_with(to), "{got}");
        assert!(proto_sip::header_tag(got).is_some(), "{got}");
    }
}

/// SEC-017: an empty default trunk group is none, for every use of it: an
/// ordinary call, the guard, an emergency call and the check at start. A
/// group that has the built-in default name is not used instead.
#[tokio::test]
async fn an_empty_default_trunk_group_is_none() {
    let built_in = sbc_config::RoutingConfig::default().default_trunk_group;
    for name in [String::new(), built_in.clone()] {
        let used = !name.is_empty();
        let mut stack = SipStack::new(SipStackConfig::default());
        let routing = sbc_config::RoutingConfig {
            default_trunk_group: name,
            ..sbc_config::RoutingConfig::default()
        };
        stack.init_router_from_config(&routing, &[], &[]);
        let default = stack.router().unwrap().read().await.config().clone();
        assert_eq!(default.default_trunk_group.is_some(), used);
        let mut group = TrunkGroup::new(&built_in, "Saved");
        group.add_trunk(uc_routing::Trunk::new(TrunkConfig::new("t9", "127.0.0.2")));
        stack.add_trunk_group_to_router(group).await;
        register_flow(&stack, "alice", alice()).await;
        for user in ["12025550100", "911"] {
            let r = invite_user(&stack, user, &format!("none-{user}@test")).await;
            assert_eq!(sent_to(&r).is_some(), used, "{user}: {r:?}");
        }
        assert_eq!(stack.check_emergency_routability().await == 0, used);
        stack.refuse_unauthenticated_trunk_calls();
        let (refused, _) = refusals(&stack, "12025550100", "none-guard@test").await;
        let guarded = refused.iter().any(|p| p == "trunk-calls-unauthenticated");
        assert_eq!(guarded, used, "{refused:?}");
    }
}

/// 47 CFR 9.16: the start-up check counts a route only when it leads to a
/// trunk, and reports every emergency number when nothing does.
#[tokio::test]
async fn the_emergency_check_needs_a_group_with_a_trunk() {
    let numbers = SipStackConfig::default().emergency_numbers.numbers().len();
    assert_ne!(numbers, 0);
    let stack = SipStack::new(SipStackConfig::default());
    assert_eq!(stack.check_emergency_routability().await, numbers);

    let mut stack = SipStack::new(SipStackConfig::default());
    let (mut routing, plans, _) = carrier_routing(10, ("none", ""), ["udp", "udp"]);
    routing.emergency_trunk_group = Some("e911".to_string());
    stack.init_router_from_config(&routing, &plans, &[]);
    assert_eq!(stack.check_emergency_routability().await, numbers);
    for (trunks, unroutable) in [(0, numbers), (1, 0)] {
        let mut group = TrunkGroup::new("e911", "E911");
        for _ in 0..trunks {
            group.add_trunk(uc_routing::Trunk::new(TrunkConfig::new("t", "192.0.2.1")));
        }
        stack.router().unwrap().write().await.add_trunk_group(group);
        assert_eq!(stack.check_emergency_routability().await, unroutable);
    }
}

// ── Calls of phones at a site that does not authenticate them ──────────────

/// A stack as [`blocking_stack`] that refuses unauthenticated trunk calls,
/// with a phone registered as `bob`. Alice calls from her registered flow:
/// her address is no trunk source.
async fn guarded_stack(emergency_group: bool) -> SipStack {
    let mut stack = blocking_stack(&[], emergency_group, true).await;
    stack.remove_trunk_group_from_router("pbx").await;
    register_flow(&stack, "alice", alice()).await;
    bind_phone(&stack, "bob", "sbc.local").await;
    stack.refuse_unauthenticated_trunk_calls();
    stack
}

/// Registers `user` from `source` with a REGISTER.
async fn register_flow(stack: &SipStack, user: &str, source: SbcSocketAddr) {
    let raw = format!(
        "REGISTER sip:sbc.local SIP/2.0\r\n\
         Via: SIP/2.0/UDP {source};branch=z9hG4bK-guard-{user}\r\n\
         From: <sip:{user}@sbc.local>;tag=r-{user}\r\n\
         To: <sip:{user}@sbc.local>\r\n\
         Call-ID: guard-{user}@test\r\n\
         CSeq: 1 REGISTER\r\n\
         Contact: <sip:{user}@{source}>\r\n\
         Expires: 3600\r\n\
         Content-Length: 0\r\n\r\n"
    );
    let r = flatten(stack.process_message(&Bytes::from(raw), source, None).await);
    assert!(responded(&r, 200).is_some(), "{r:?}");
}

/// How the stack of [`guard_stack`] authenticates REGISTER.
#[derive(Debug, Clone, Copy)]
pub enum RegisterAuth {
    None,
    Digest,
    Bearer,
}

/// For server tests: [`guarded_stack`] without a decision about the guard.
pub async fn guard_stack(auth: RegisterAuth) -> SipStack {
    let mut stack = blocking_stack(&[], false, true).await;
    stack.remove_trunk_group_from_router("pbx").await;
    // Before authentication is on, so that no credentials are needed.
    register_flow(&stack, "alice", alice()).await;
    bind_phone(&stack, "bob", "sbc.local").await;
    match auth {
        RegisterAuth::None => {}
        RegisterAuth::Digest => stack.config.require_auth = true,
        RegisterAuth::Bearer => stack.bearer = unauth_audit::bearer_stack().bearer,
    }
    stack
}

/// For server tests: asserts whether the trunk calls of a registered phone
/// are `refused`, and that nothing else is: calls to a phone, emergency
/// calls, and calls from a trunk. The same again with trunks and routes that
/// arrive later.
pub async fn assert_guard(stack: &SipStack, refused: bool, case: &str) {
    for later in [false, true] {
        if later {
            stack.remove_trunk_group_from_router("pbx").await;
            stack.remove_trunk_group_from_router("carriers").await;
            let mut group = TrunkGroup::new("later", "Later");
            group.add_trunk(uc_routing::Trunk::new(TrunkConfig::new("t9", "127.0.0.2")));
            stack.add_trunk_group_to_router(group).await;
            let mut sbc = stack.sbc_router().write().await;
            *sbc = SbcRouter::new();
            add_open_css(&mut sbc, to_group("rp", DialPattern::Any, "later"));
            sbc.set_default_css("css");
        }
        let id = |what: &str| format!("{what}-{later}@test");
        let r = invite_user(stack, "12025550100", &id("trunk")).await;
        assert_eq!(responded(&r, 403).is_some(), refused, "{case} {later}");
        assert_eq!(sent_to(&r).is_none(), refused, "{case} {later}");
        let r = invite_user(stack, "bob", &id("phone")).await;
        assert_eq!(sent_to(&r).map(|s| s.1), Some(bob()), "{case} {later}");
        let r = invite_user(stack, "911", &id("911")).await;
        let sent = sent_to(&r).map(|(user, to)| (user, to.ip()));
        assert_eq!(sent, Some(("911".into(), t1().ip())), "{case} {later}");
        let source = [("192.168.1.1".to_string(), AddrTransport::Udp)];
        stack.register_inbound_trunk("pbx", None, &source).await;
        let r = invite_user(stack, "12025550100", &id("from-trunk")).await;
        let sent = sent_to(&r).map(|(user, to)| (user, to.ip()));
        let trunk = ("12025550100".into(), t1().ip());
        assert_eq!(sent, Some(trunk), "{case} {later}");
    }
}

#[tokio::test]
async fn a_guarded_site_refuses_only_the_trunk_calls_of_its_phones() {
    for emergency_group in [false, true] {
        let stack = Box::pin(guarded_stack(emergency_group)).await;
        let capture = uc_audit::capture::start();
        let r = invite_user(&stack, "12025550100", "guard@test").await;
        assert!(responded(&r, 403).is_some(), "{r:?}");
        assert!(sent_to(&r).is_none());
        assert!(
            authz_events(&capture.events())
                .iter()
                .any(|e| !e.granted && e.policy == "trunk-calls-unauthenticated")
        );
        assert_eq!(stack.admitted_call_slots(), 0);
        assert_eq!(active(&stack, "t1").await, 0);

        // 47 CFR 9.16
        let r = invite_user(&stack, "911", "guard-911@test").await;
        let psap = if emergency_group { psap() } else { t1() };
        assert_eq!(sent_to(&r), Some(("911".into(), psap)));
        let r = invite_user(&stack, "bob", "guard-phone@test").await;
        assert_eq!(sent_to(&r).map(|s| s.1), Some(bob()));

        // The same call from the address of a configured trunk.
        let source = [("192.168.1.1".to_string(), AddrTransport::Udp)];
        stack.register_inbound_trunk("pbx", None, &source).await;
        let r = invite_user(&stack, "12025550100", "guard-trunk@test").await;
        assert_eq!(sent_to(&r), Some(("12025550100".into(), t1())));
    }
}

/// What a sync brings later (trunks, routes, a default CSS, a loaded policy)
/// does not let such calls through.
#[tokio::test]
async fn a_sync_does_not_lift_the_guard() {
    let stack = Box::pin(guarded_stack(false)).await;
    let mut group = TrunkGroup::new("later", "Later");
    group.add_trunk(uc_routing::Trunk::new(TrunkConfig::new("t9", "127.0.0.9")));
    stack.add_trunk_group_to_router(group).await;
    {
        let mut sbc = stack.sbc_router().write().await;
        add_open_css(
            &mut sbc,
            to_group("rp", DialPattern::prefix("1202"), "later"),
        );
        sbc.set_default_css("css");
    }
    stack.set_route_policy_loaded(false);
    stack.set_route_policy_loaded(true);
    let r = invite_user(&stack, "12025550100", "guard-sync@test").await;
    assert!(responded(&r, 403).is_some(), "{r:?}");
    assert!(sent_to(&r).is_none());
}

/// Without any trunk a guarded site answers as before: the number is not in
/// service.
#[tokio::test]
async fn a_guarded_site_without_trunks_has_no_route() {
    let stack = Box::pin(guarded_stack(false)).await;
    stack.remove_trunk_group_from_router("carriers").await;
    let r = invite_user(&stack, "12025550100", "guard-none@test").await;
    assert!(responded(&r, 403).is_none(), "{r:?}");
    assert!(sent_to(&r).is_none());
}

/// A guarded stack without a default trunk group: only `1202…` (route
/// pattern) and `9…` (dial plan) have a route, `1900…` is blocked.
async fn guarded_stack_with_two_routes() -> SipStack {
    let mut stack = Box::pin(guarded_stack(false)).await;
    let (mut routing, plans, groups) = carrier_routing(10, ("none", ""), ["udp", "udp"]);
    routing.default_trunk_group = String::new();
    stack.init_router_from_config(&routing, &plans, &groups);
    stack.remove_trunk_group_from_router("pbx").await;
    let mut sbc = SbcRouter::new();
    add_open_css(
        &mut sbc,
        to_group("rp", DialPattern::prefix("1202"), "carriers"),
    );
    let block = RoutePattern::new("rp-block", DialPattern::prefix("1900"), "open");
    sbc.add_route_pattern(block.with_block(true));
    sbc.set_default_css("css");
    *stack.sbc_router().write().await = sbc;
    stack
}

/// The policies that refused a call to `user`, and its results.
async fn refusals(stack: &SipStack, user: &str, id: &str) -> (Vec<String>, Vec<ProcessResult>) {
    let capture = uc_audit::capture::start();
    let r = invite_user(stack, user, id).await;
    let refused = authz_events(&capture.events())
        .into_iter()
        .filter(|e| !e.granted)
        .map(|e| e.policy)
        .collect();
    (refused, r)
}

/// RFC 3261 §21.4.4: a guarded site answers 403 to a call that has a route
/// or is blocked, and to others that the number is not in service. Finding
/// that out reserves and counts nothing, and audits once.
#[tokio::test]
async fn a_guarded_site_refuses_only_calls_that_have_a_route() {
    let stack = Box::pin(guarded_stack_with_two_routes()).await;
    let guard = "trunk-calls-unauthenticated";
    for (user, forbidden, policy) in [
        ("12025550100", true, guard),
        ("95550100", true, guard),
        ("19005550100", true, "route-pattern-blocked"),
        ("5550199", false, ""),
    ] {
        let (refused, r) = refusals(&stack, user, &format!("route-{user}@test")).await;
        assert_eq!(responded(&r, 403).is_some(), forbidden, "{user}: {r:?}");
        assert!(sent_to(&r).is_none(), "{user}");
        let guarded = refused.iter().filter(|p| *p == guard).count();
        assert_eq!(guarded, usize::from(policy == guard), "{user}: {refused:?}");
        assert_eq!(refused.len(), usize::from(forbidden), "{user}: {refused:?}");
    }
    let requests = stack.router().unwrap().read().await.stats().requests;
    assert_eq!(requests, 0, "no routing request was counted");
    assert_eq!(active(&stack, "t1").await, 0);
    assert_eq!(stack.admitted_call_slots(), 0);

    // A route whose trunks cannot take a call at the moment is one too.
    let mut down = TrunkGroup::new("carriers", "Carriers");
    let mut trunk = uc_routing::Trunk::new(TrunkConfig::new("t1", "127.0.0.2"));
    trunk.start_cooldown();
    down.add_trunk(trunk);
    stack.add_trunk_group_to_router(down).await;
    let (refused, _) = refusals(&stack, "12025550100", "route-down@test").await;
    assert_eq!(refused, [guard]);
}

/// While saved configuration is missing, a guarded site gives no final
/// answer (RFC 3261 §21.5.1), except to a number known to be blocked. Calls
/// to phones and emergency calls (47 CFR 9.16) go through.
#[tokio::test]
async fn a_guarded_site_gives_no_final_answer_while_something_is_not_loaded() {
    let stack = Box::pin(guarded_stack_with_two_routes()).await;
    stack.set_saved_config_pending(true);
    for (user, code) in [("12025550100", 500), ("5550199", 500), ("19005550100", 403)] {
        let r = invite_user(&stack, user, &format!("gap-{user}@test")).await;
        assert!(responded(&r, code).is_some(), "{user}: {r:?}");
        assert!(sent_to(&r).is_none(), "{user}");
    }
    stack.set_route_policy_loaded(false);
    let r = invite_user(&stack, "12025550100", "gap-policy@test").await;
    assert!(responded(&r, 500).is_some(), "{r:?}");
    assert!(sent_to(&r).is_none());
    let r = invite_user(&stack, "bob", "gap-phone@test").await;
    assert_eq!(sent_to(&r).map(|s| s.1), Some(bob()));
    assert!(stack.emergency_admissions() == 0, "control");
    let r = invite_user(&stack, "911", "gap-911@test").await;
    assert!(responded(&r, 403).is_none() && responded(&r, 500).is_none());
    stack.set_route_policy_loaded(true);
    let mut sbc = stack.sbc_router().write().await;
    sbc.add_route_pattern(to_group("rp-911", DialPattern::exact("911"), "carriers"));
    drop(sbc);
    for policy in [true, false] {
        stack.set_route_policy_loaded(policy);
        let r = invite_user(&stack, "911", &format!("gap-911-{policy}@test")).await;
        let sent = sent_to(&r).map(|(user, _)| user);
        assert_eq!(sent.as_deref(), Some("911"), "{policy}: {r:?}");
    }
}

// ── Part of the saved configuration is missing ─────────────────────────────

/// RFC 3261 §21.5.1: a call without a route gets 500 with `Retry-After`
/// while the route may be in the part that is not loaded. An emergency call
/// keeps its 503, and a user no trunk could be sent keeps its answer.
#[tokio::test]
async fn no_route_is_not_final_while_something_is_not_loaded() {
    let stack = blocking_stack(&[], false, false).await;
    stack.remove_trunk_group_from_router("carriers").await;
    let settled = invite_user(&stack, "12025550100", "settled@test").await;
    assert!(responded(&settled, 500).is_none(), "{settled:?}");

    stack.set_saved_config_pending(true);
    assert!(stack.route_policy_loaded(), "the policy itself is there");
    let capture = uc_audit::capture::start();
    let r = invite_user(&stack, "12025550100", "pending@test").await;
    let (resp, _) = responded(&r, 500).expect("500");
    assert_eq!(resp.headers.get_value(&HeaderName::RetryAfter), Some("30"));
    assert!(
        authz_events(&capture.events())
            .iter()
            .any(|e| !e.granted && e.policy == "saved-config-unavailable")
    );
    assert_eq!(stack.admitted_call_slots(), 0);
    let r = invite_user(&stack, "911", "pending-911@test").await;
    let (resp, _) = responded(&r, 503).expect("503");
    assert!(resp.headers.get_value(&HeaderName::RetryAfter).is_none());
    let r = invite_user(&stack, "+12025550100x", "pending-bad@test").await;
    assert!(responded(&r, 500).is_none(), "{r:?}");

    stack.set_saved_config_pending(false);
    let r = invite_user(&stack, "12025550100", "loaded@test").await;
    assert!(responded(&r, 500).is_none(), "{r:?}");
}

/// A call that has a route is not held back by another part that is missing.
#[tokio::test]
async fn a_known_route_is_used_while_something_is_not_loaded() {
    let stack = blocking_stack(&[], false, true).await;
    stack.set_saved_config_pending(true);
    let r = invite_user(&stack, "12025550100", "pending-ok@test").await;
    assert_eq!(sent_to(&r), Some(("12025550100".into(), t1())));
}
