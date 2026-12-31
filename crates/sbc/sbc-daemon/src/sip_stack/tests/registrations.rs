//! Limits on registrations: Contacts per REGISTER, and expired bindings
//! that leave both tables.
//!
//! RFC 3261 §7.3.1, §10.2.2, §10.3. NIST 800-53 Rev5: SC-5, SI-10.

use super::*;
use proto_registrar::{Binding, MAX_CONTACTS_PER_REGISTER};
use std::time::Duration;

const AOR: &str = "sip:bob@sbc.local";

fn register(cseq: u32, contacts: &[String], expires: u32) -> Bytes {
    let mut msg = format!(
        "REGISTER sip:sbc.local SIP/2.0\r\n\
         Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-limits-{cseq}\r\n\
         From: <{AOR}>;tag=r1\r\nTo: <{AOR}>\r\nCall-ID: limits@test\r\n\
         CSeq: {cseq} REGISTER\r\nExpires: {expires}\r\n"
    );
    for c in contacts {
        let _ = write!(msg, "Contact: {c}\r\n");
    }
    msg.push_str("Content-Length: 0\r\n\r\n");
    Bytes::from(msg)
}

fn contact(i: usize) -> String {
    format!("<sip:bob@127.0.0.1:{}>", 10_000 + i)
}

fn contact_list(n: usize) -> String {
    (0..n).map(contact).collect::<Vec<_>>().join(", ")
}

fn status(result: ProcessResult) -> u16 {
    match result {
        ProcessResult::Response {
            message: SipMessage::Response(resp),
            ..
        } => resp.status.code(),
        other => panic!("response expected, got {other:?}"),
    }
}

fn parsed(contacts: &[&str]) -> proto_sip::SipResult<Vec<ContactInfo>> {
    let mut req = SipRequest::new(Method::Register, SipUri::new("sbc.local"));
    for c in contacts {
        req.headers
            .add(Header::new(HeaderName::Contact, (*c).to_string()));
    }
    parse_contacts_from_request(&req)
}

/// A binding that has already expired.
fn lapsed(i: usize) -> Binding {
    let mut b = Binding::new(
        format!("sip:user{i}@sbc.local"),
        contact(i),
        format!("lapsed-{i}"),
        1,
    );
    b.expire();
    b
}

/// For the server's timer loop: a stack whose routing table holds one
/// expired binding.
pub async fn stack_with_lapsed_binding() -> SipStack {
    let stack = SipStack::new(SipStackConfig::default());
    stack
        .location_service
        .write()
        .await
        .add_binding(lapsed(0))
        .unwrap();
    stack
}

/// Bindings in the table routing reads, expired ones included.
pub async fn routing_bindings(stack: &SipStack) -> usize {
    stack.location_service.read().await.total_bindings()
}

/// More Contacts than the limit, in one header or in many: 400, answered
/// while another task holds the registrar, and nothing changes.
#[tokio::test]
async fn register_above_the_contact_limit_is_refused_without_the_registrar() {
    let stack = SipStack::new(SipStackConfig::default());
    let first = stack
        .process_message(&register(1, &[contact(0)], 3600), bob(), None)
        .await;
    assert_eq!(status(first), 200);
    let over = MAX_CONTACTS_PER_REGISTER + 1;
    let many: Vec<String> = (0..over).map(contact).collect();
    for (cseq, contacts) in [(2, vec![contact_list(over)]), (3, many)] {
        let msg = register(cseq, &contacts, 3600);
        let registrar = stack.registrar.write().await;
        let refused = tokio::time::timeout(
            Duration::from_secs(5),
            stack.process_message(&msg, bob(), None),
        )
        .await
        .expect("answered without the registrar lock");
        drop(registrar);
        assert_eq!(status(refused), 400);
    }
    assert_eq!(stack.registrar.read().await.total_bindings(), 1);
    assert_eq!(stack.location_service.read().await.total_bindings(), 1);
}

#[test]
fn contact_parsing_is_bounded_over_all_headers() {
    let half = contact_list(MAX_CONTACTS_PER_REGISTER / 2);
    assert_eq!(
        parsed(&[&half, &half]).unwrap().len(),
        MAX_CONTACTS_PER_REGISTER
    );
    assert!(parsed(&[&half, &half, "<sip:one@h>"]).is_err());
}

/// RFC 3261 §7.3.1, §25.1: a comma separates values only outside quotes and
/// angle brackets.
#[test]
fn contact_comma_inside_quotes_or_brackets_does_not_split() {
    let contacts =
        parsed(&["\"Smith, Bob\" <sip:bob@192.0.2.1>;expires=60, <sip:a,b@192.0.2.2>;q=0.5"])
            .unwrap();
    let uris: Vec<&str> = contacts.iter().map(|c| c.uri.as_str()).collect();
    assert_eq!(uris, ["sip:bob@192.0.2.1", "sip:a,b@192.0.2.2"]);
    assert_eq!(contacts[0].expires, Some(60));
    assert_eq!(contacts[1].q_value, Some(0.5));
}

#[tokio::test]
async fn register_with_unreadable_contacts_is_refused_with_400() {
    let stack = SipStack::new(SipStackConfig::default());
    for (cseq, bad) in [
        (1, "\"Bob <sip:bob@127.0.0.1:5060>"),
        (2, "<sip:bob@127.0.0.1:5060"),
        // RFC 3261 §10.3 step 6: `*` stands alone.
        (3, "*, <sip:bob@127.0.0.1:5060>"),
    ] {
        let msg = register(cseq, &[bad.to_string()], 0);
        let result = stack.process_message(&msg, bob(), None).await;
        assert_eq!(status(result), 400, "{bad}");
    }
    assert_eq!(stack.location_service.read().await.total_bindings(), 0);
}

/// The pass empties both tables of what has expired by the given time, and
/// only of that, and publishes the count.
#[tokio::test]
async fn periodic_pass_evicts_expired_bindings_from_both_tables() {
    let stack = SipStack::new(SipStackConfig::default());
    let msg = register(1, &[contact(0)], 3600);
    assert_eq!(status(stack.process_message(&msg, bob(), None).await), 200);
    let count = || stack.registrations_active.load(Ordering::Relaxed);
    assert_eq!(count(), 1);

    let now = Instant::now();
    assert_eq!(stack.evict_expired_registrations(now), 0);
    assert_eq!(stack.registrar.read().await.total_bindings(), 1);
    assert_eq!(count(), 1);

    let later = now + Duration::from_hours(2);
    assert_eq!(stack.evict_expired_registrations(later), 2);
    assert_eq!(stack.registrar.read().await.total_bindings(), 0);
    assert_eq!(stack.location_service.read().await.total_bindings(), 0);
    assert_eq!(count(), 0);
}

/// The pass does not wait for a table that is in use; the next one does the
/// work.
#[tokio::test]
async fn periodic_pass_leaves_a_busy_table_to_the_next_pass() {
    let stack = SipStack::new(SipStackConfig::default());
    let msg = register(1, &[contact(0)], 3600);
    assert_eq!(status(stack.process_message(&msg, bob(), None).await), 200);
    let later = Instant::now() + Duration::from_hours(2);

    let registrar = stack.registrar.read().await;
    let loc = stack.location_service.read().await;
    assert_eq!(stack.evict_expired_registrations(later), 0);
    drop(loc);
    assert_eq!(stack.evict_expired_registrations(later), 1);
    drop(registrar);
    assert_eq!(stack.evict_expired_registrations(later), 1);
    assert_eq!(stack.registrar.read().await.total_bindings(), 0);
}

/// One pass does a bounded amount of work; a backlog takes several.
#[tokio::test]
async fn periodic_pass_is_bounded() {
    let stack = SipStack::new(SipStackConfig::default());
    {
        let mut loc = stack.location_service.write().await;
        for i in 0..600 {
            loc.add_binding(lapsed(i)).unwrap();
        }
    }
    assert_eq!(stack.evict_expired_registrations(Instant::now()), 512);
    assert_eq!(stack.evict_expired_registrations(Instant::now()), 88);
    assert_eq!(stack.location_service.read().await.total_bindings(), 0);
}

/// A REGISTER evicts expired bindings of other AORs from the table routing
/// reads, not only from the registrar's.
#[tokio::test]
async fn register_evicts_expired_bindings_from_the_routing_table() {
    let stack = SipStack::new(SipStackConfig::default());
    {
        let mut loc = stack.location_service.write().await;
        for i in 0..10 {
            loc.add_binding(lapsed(i)).unwrap();
        }
    }
    let msg = register(1, &[contact(0)], 3600);
    assert_eq!(status(stack.process_message(&msg, bob(), None).await), 200);
    let loc = stack.location_service.read().await;
    assert_eq!(loc.total_bindings(), 1);
    assert!(loc.has_bindings(AOR));
    assert_eq!(stack.registrations_active.load(Ordering::Relaxed), 1);
}

/// Bindings in the registrar and in the table routing reads, and the
/// published count.
async fn table_sizes(stack: &SipStack) -> (usize, usize, u64) {
    (
        stack.registrar.read().await.total_bindings(),
        stack.location_service.read().await.total_bindings(),
        stack.registrations_active.load(Ordering::Relaxed),
    )
}

/// REGISTER for `sip:{user}@sbc.local`, one phone per Call-ID. Each is a new
/// transaction with a higher CSeq, not a retransmission.
fn register_user(user: &str, i: usize, expires: u32) -> Bytes {
    static CSEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1);
    let cseq = CSEQ.fetch_add(1, Ordering::Relaxed);
    let msg = register(cseq, &[contact(i)], expires);
    let msg = String::from_utf8_lossy(&msg)
        .replace("sip:bob@sbc.local", &format!("sip:{user}@sbc.local"))
        .replace("limits@test", &format!("{user}-{i}@test"));
    Bytes::from(msg)
}

/// Where phone `i` sends from: its own address, so that it has a binding of
/// its own in the table routing reads.
fn phone(i: usize) -> SbcSocketAddr {
    let port = 10_000 + u16::try_from(i).unwrap();
    SbcSocketAddr::new_v4(std::net::Ipv4Addr::LOCALHOST, port)
}

async fn register_phone(stack: &SipStack, user: &str, i: usize) -> u16 {
    register_phone_for(stack, user, i, 3600).await
}

async fn register_phone_for(stack: &SipStack, user: &str, i: usize, expires: u32) -> u16 {
    let msg = register_user(user, i, expires);
    status(stack.process_message(&msg, phone(i), None).await)
}

/// When the live bindings of `aor` end, earliest first: in the registrar,
/// and in the table routing reads.
async fn expiries(stack: &SipStack, aor: &str) -> [Vec<Instant>; 2] {
    let of = |table: &proto_registrar::LocationService| {
        let mut ends: Vec<Instant> = table.lookup(aor).iter().map(|b| b.expires_at()).collect();
        ends.sort_unstable();
        ends
    };
    let registrar = stack.registrar.read().await;
    let loc = stack.location_service.read().await;
    [of(registrar.location()), of(&loc)]
}

/// Whether phone `i` may place calls from its registered flow.
async fn may_call(stack: &SipStack, i: usize) -> bool {
    let ingress = Ingress {
        source: phone(i),
        transport: AddrTransport::Udp,
        conn: None,
    };
    stack.admit_invite_source(&ingress).await == SourceAdmission::RegisteredFlow
}

/// Marks every binding of `sip:{user}@sbc.local` expired in both tables.
async fn lapse(stack: &SipStack, user: &str) {
    let aor = format!("sip:{user}@sbc.local");
    let mut registrar = stack.registrar.write().await;
    let mut loc = stack.location_service.write().await;
    for table in [registrar.registrar_mut().location_mut(), &mut *loc] {
        let uris: Vec<String> = table
            .lookup(&aor)
            .iter()
            .map(|b| b.contact_uri().to_string())
            .collect();
        assert!(!uris.is_empty(), "{aor} is registered");
        for uri in uris {
            table.get_binding_mut(&aor, &uri).unwrap().expire();
        }
    }
}

/// The limit counts the values of all Contact headers together: 64 over four
/// headers pass, one more is refused and changes neither table.
#[tokio::test]
async fn contact_limit_is_over_all_headers_of_the_request() {
    let stack = SipStack::new(SipStackConfig::default());
    // All but one are removals, so only the limit per request is reached and
    // not the one per AOR.
    let removals = |from: usize, n: usize| {
        let one = |i| format!("{};expires=0", contact(i));
        (from..from + n).map(one).collect::<Vec<_>>().join(", ")
    };
    let quarter = MAX_CONTACTS_PER_REGISTER / 4;
    let mut headers = vec![
        removals(100, quarter),
        removals(200, quarter),
        removals(300, quarter),
        format!("{}, {}", removals(400, quarter - 1), contact(0)),
    ];
    let full = register(1, &headers, 3600);
    assert_eq!(status(stack.process_message(&full, bob(), None).await), 200);
    assert_eq!(table_sizes(&stack).await, (1, 1, 1));

    headers.push(contact(1));
    let over = register(2, &headers, 3600);
    assert_eq!(status(stack.process_message(&over, bob(), None).await), 400);
    assert_eq!(table_sizes(&stack).await, (1, 1, 1));
}

/// RFC 3261 §10.2.2, §10.3 step 6: `*` stands alone and with `Expires: 0`.
/// Anything else is 400 and leaves both tables alone.
#[tokio::test]
async fn wildcard_rules_hold_for_both_tables() {
    let stack = SipStack::new(SipStackConfig::default());
    for i in 0..2 {
        assert_eq!(register_phone(&stack, "bob", i).await, 200);
    }
    assert_eq!(table_sizes(&stack).await, (2, 2, 2));

    let star = || "*".to_string();
    let no_expires = {
        let msg = register(9, &[star()], 0);
        Bytes::from(String::from_utf8_lossy(&msg).replace("Expires: 0\r\n", ""))
    };
    let refused = [
        ("alone, not zero", register(2, &[star()], 3600)),
        ("alone, no Expires", no_expires),
        ("two headers", register(3, &[star(), contact(0)], 0)),
        ("contact first", register(4, &[contact(5), star()], 3600)),
        (
            "one header",
            register(5, &[format!("*, {}", contact(5))], 0),
        ),
        ("twice", register(6, &[star(), star()], 0)),
        ("own expiry", register(7, &["*;expires=60".to_string()], 0)),
    ];
    for (what, msg) in refused {
        let result = stack.process_message(&msg, bob(), None).await;
        assert_eq!(status(result), 400, "{what}");
        assert_eq!(table_sizes(&stack).await, (2, 2, 2), "{what}");
    }

    let msg = register(8, &[star()], 0);
    assert_eq!(status(stack.process_message(&msg, bob(), None).await), 200);
    assert_eq!(table_sizes(&stack).await, (0, 0, 0));
}

/// `general.max_registrations` counts live registrations only, and still
/// refuses one more than that.
#[tokio::test]
async fn expired_registrations_do_not_use_up_the_node_capacity() {
    let stack = SipStack::new(SipStackConfig {
        max_registrations: 2,
        ..SipStackConfig::default()
    });
    for (i, user) in ["ann", "ben"].into_iter().enumerate() {
        assert_eq!(register_phone(&stack, user, i).await, 200);
    }
    assert_eq!(register_phone(&stack, "cat", 2).await, 503, "at capacity");
    lapse(&stack, "ann").await;
    assert_eq!(register_phone(&stack, "cat", 2).await, 200);
    assert_eq!(table_sizes(&stack).await, (2, 2, 2), "ann is gone");
    assert_eq!(register_phone(&stack, "dan", 3).await, 503, "both are live");
    // A live phone still refreshes at the cap.
    assert_eq!(register_phone(&stack, "ben", 1).await, 200);
}

/// The limit of contacts per AOR counts live ones only, in both tables.
#[tokio::test]
async fn expired_contacts_do_not_use_up_the_limit_of_the_aor() {
    let stack = SipStack::new(SipStackConfig::default());
    let max = proto_registrar::MAX_CONTACTS_PER_AOR;
    for i in 0..max {
        assert_eq!(register_phone(&stack, "bob", i).await, 200, "{i}");
    }
    assert_ne!(
        register_phone(&stack, "bob", max).await,
        200,
        "at the limit"
    );
    assert_eq!(table_sizes(&stack).await.0, max);
    lapse(&stack, "bob").await;
    assert_eq!(register_phone(&stack, "bob", max).await, 200);
    assert_eq!(table_sizes(&stack).await, (1, 1, 1));
}

/// A sender that has not authenticated is challenged; it does not learn
/// what is wrong with its Contacts.
#[tokio::test]
async fn authentication_comes_before_the_contact_limit() {
    let stack = digest_stack(&random_secret(), &random_secret());
    for contacts in [
        vec![contact_list(MAX_CONTACTS_PER_REGISTER + 1)],
        vec!["*".to_string(), contact(0)],
    ] {
        let msg = register(1, &contacts, 0);
        assert_eq!(status(stack.process_message(&msg, bob(), None).await), 401);
    }
}

/// A registration for the shortest lifetime the registrar accepts ends in
/// both tables at the same instant. After that it is neither routed to nor
/// admitted as a caller, and takes no memory.
#[tokio::test]
async fn shortest_registration_ends_in_both_tables_at_once() {
    let stack = SipStack::new(SipStackConfig::default());
    assert_eq!(register_phone_for(&stack, "ann", 1, 60).await, 200);
    let registered = Instant::now();
    let [registrar, routing] = expiries(&stack, "sip:ann@sbc.local").await;
    assert_eq!(registrar.len(), 1);
    assert_eq!(routing, registrar);
    assert!(routing[0] <= registered + Duration::from_mins(1));
    assert!(may_call(&stack, 1).await, "the registration is live");
    assert_eq!(stack.evict_expired_registrations(registered), 0);

    let later = registered + Duration::from_secs(61);
    assert_eq!(stack.evict_expired_registrations(later), 2);
    assert_eq!(table_sizes(&stack).await, (0, 0, 0));
    let live = expiries(&stack, "sip:ann@sbc.local").await;
    assert!(live.iter().all(Vec::is_empty), "{live:?}");
    assert!(
        !may_call(&stack, 1).await,
        "no flow of a lapsed registration"
    );
}

/// A REGISTER of one device leaves the lifetime of the user's other device
/// as it was, also when that has less than the minimum left.
#[tokio::test]
async fn register_keeps_the_lifetime_of_the_other_device() {
    let stack = SipStack::new(SipStackConfig::default());
    assert_eq!(register_phone_for(&stack, "ann", 1, 60).await, 200);
    let registered = Instant::now();
    assert_eq!(register_phone(&stack, "ann", 2).await, 200);
    let [registrar, routing] = expiries(&stack, "sip:ann@sbc.local").await;
    assert_eq!(registrar.len(), 2);
    assert_eq!(routing, registrar);

    let later = registered + Duration::from_secs(61);
    assert_eq!(stack.evict_expired_registrations(later), 2);
    assert_eq!(table_sizes(&stack).await, (1, 1, 1));
    assert!(!may_call(&stack, 1).await, "the first device is gone");
    assert!(may_call(&stack, 2).await, "the second one stays");
}

/// Denied decisions about the Contact set of a REGISTER.
fn contact_denials(events: &[uc_audit::AuditEvent]) -> Vec<uc_audit::event::AuthorizationDecision> {
    let denied = events.iter().filter_map(|e| match e {
        uc_audit::AuditEvent::AuthorizationDecision(d) if !d.granted => Some(d.clone()),
        _ => None,
    });
    denied
        .filter(|d| d.policy.starts_with("register-contacts"))
        .collect()
}

/// One Contact set of each refused kind, with the `Expires` it needs: too
/// many, unreadable, and a wildcard beside another Contact.
fn refused_contact_sets() -> [(Vec<String>, u32); 3] {
    [
        (vec![contact_list(MAX_CONTACTS_PER_REGISTER + 1)], 3600),
        (vec!["<sip:open@192.0.2.1".to_string()], 3600),
        (vec!["*".to_string(), contact(0)], 0),
    ]
}

/// Each kind of refused Contact set is audited with the AOR, the source and
/// a fixed reason; repeats from one source are counted, not written one by
/// one. Without registration authentication the identity is marked as not
/// authenticated.
///
/// NIST 800-53 Rev5: AU-3
#[tokio::test]
async fn refused_contact_set_is_audited() {
    let claimed = format!("unauthenticated:{AOR}");
    for (contacts, expires) in refused_contact_sets() {
        let stack = SipStack::new(SipStackConfig::default());
        let capture = uc_audit::capture::start();
        for cseq in 1..=5 {
            // The From may name anyone; it is not recorded.
            let msg = String::from_utf8_lossy(&register(cseq, &contacts, expires))
                .replace(&format!("From: <{AOR}>"), "From: <sip:eve@sbc.local>");
            let msg = Bytes::from(msg);
            assert_eq!(status(stack.process_message(&msg, bob(), None).await), 400);
        }
        let first = contact_denials(&capture.events());
        assert_eq!(first.len(), 1, "{first:?}");
        assert_eq!(first[0].policy, "register-contacts");
        assert_eq!(first[0].identity, claimed);
        assert_eq!(first[0].resource, AOR);
        assert_eq!(first[0].action, "REGISTER");
        assert_eq!(first[0].source_ip, Some(bob().ip()));

        let audit = stack.signaling_audit();
        audit.flush(Instant::now() + audit.window() + Duration::from_secs(1));
        let all = contact_denials(&capture.events());
        assert_eq!(all.len(), 2, "{all:?}");
        assert_eq!(all[1].policy, "register-contacts;count=4");
        assert_eq!(all[1].identity, claimed);
        assert_eq!(all[1].resource, AOR);
    }
}

const ALICE: &str = "sip:alice@example.com";

/// `digest_register` for alice with `contacts` and `Expires: expires`.
fn alice_register(cseq: u32, contacts: &[String], expires: u32, auth: Option<&str>) -> Bytes {
    let fields = contacts.iter().map(|c| format!("Contact: {c}\r\n"));
    let fields = fields.collect::<String>() + &format!("Expires: {expires}\r\n");
    let contact = "Contact: <sip:alice@client.example.com:5060>\r\n";
    let msg = String::from_utf8_lossy(&digest_register("alice", cseq, auth)).into_owned();
    assert!(msg.contains(contact), "{msg}");
    Bytes::from(msg.replace(contact, &fields))
}

/// Alice's REGISTER with a valid digest answer to a fresh challenge.
async fn authenticated_register(
    stack: &SipStack,
    pw: &str,
    contacts: &[String],
    expires: u32,
) -> Bytes {
    let www = digest_challenge(stack, "alice", 1).await;
    let nonce = www_param(&www, "nonce").unwrap();
    let auth = sha256_auth("alice", pw, &nonce, "sip:sbc.local", 1);
    alice_register(2, contacts, expires, Some(&auth))
}

/// A stack without the daemon's digest verifier, whose registrar checks
/// digest itself (what is left when the nonce key cannot be set up).
fn registrar_digest_stack() -> SipStack {
    let mut stack = digest_stack(&random_secret(), &random_secret());
    stack.digest = None;
    let config = RegistrarConfig {
        realm: "example.com".to_string(),
        require_auth: true,
        ..RegistrarConfig::default()
    };
    let registrar = AuthenticatedRegistrar::new(config).with_password_lookup(|_, _| None);
    stack.registrar = RwLock::new(registrar);
    stack
}

/// A Contact set refused after digest authentication is recorded under the
/// AOR itself, whichever check refused it.
///
/// NIST 800-53 Rev5: AU-3
#[tokio::test]
async fn refused_contact_set_of_an_authenticated_user_names_the_aor() {
    for (contacts, expires) in refused_contact_sets() {
        let pw = random_secret();
        let stack = digest_stack(&pw, &random_secret());
        let msg = authenticated_register(&stack, &pw, &contacts, expires).await;
        let capture = uc_audit::capture::start();
        assert_eq!(status(stack.process_message(&msg, bob(), None).await), 400);
        let denied = contact_denials(&capture.events());
        assert_eq!(denied.len(), 1, "{denied:?}");
        assert_eq!(denied[0].identity, ALICE);
        assert_eq!(denied[0].resource, ALICE);
    }
}

/// When the registrar checks digest itself, a Contact set that cannot be
/// read is refused before that check, so its record is marked as not
/// authenticated, with credentials in the request or without. A set that can
/// be read is challenged first and gets no such record.
///
/// NIST 800-53 Rev5: AU-3, IA-2
#[tokio::test]
async fn contact_set_refused_before_authentication_is_marked() {
    let auth = sha256_auth(
        "alice",
        &random_secret(),
        &random_secret(),
        "sip:sbc.local",
        1,
    );
    let [too_many, unreadable, wildcard] = refused_contact_sets();
    for ((contacts, expires), refused) in [(too_many, true), (unreadable, true), (wildcard, false)]
    {
        for auth in [None, Some(auth.as_str())] {
            let stack = registrar_digest_stack();
            let capture = uc_audit::capture::start();
            let msg = alice_register(1, &contacts, expires, auth);
            let got = status(stack.process_message(&msg, bob(), None).await);
            let expected: &[u16] = if refused { &[400] } else { &[401, 403] };
            assert!(expected.contains(&got), "{got}");
            let denied = contact_denials(&capture.events());
            assert_eq!(denied.len(), usize::from(refused), "{denied:?}");
            for d in denied {
                assert_eq!(d.identity, format!("unauthenticated:{ALICE}"));
                assert_eq!(d.resource, ALICE);
            }
        }
    }
}

/// The record of a REGISTER refused at `max_registrations` marks an AOR
/// that nothing verified, and only that one.
///
/// NIST 800-53 Rev5: AU-3
#[tokio::test]
async fn capacity_refusal_marks_an_unverified_aor() {
    let pw = random_secret();
    let mut with_digest = digest_stack(&pw, &random_secret());
    with_digest.config.max_registrations = 0;
    let verified = authenticated_register(&with_digest, &pw, &[contact(0)], 3600).await;
    let open = SipStack::new(SipStackConfig {
        max_registrations: 0,
        ..SipStackConfig::default()
    });
    let claimed = alice_register(1, &[contact(0)], 3600, None);
    for (stack, msg, identity) in [
        (with_digest, verified, ALICE.to_string()),
        (open, claimed, format!("unauthenticated:{ALICE}")),
    ] {
        let capture = uc_audit::capture::start();
        assert_eq!(status(stack.process_message(&msg, bob(), None).await), 503);
        let records = capture.events().into_iter().filter_map(|e| match e {
            uc_audit::AuditEvent::AuthorizationDecision(d) => Some((d.policy, d.identity)),
            _ => None,
        });
        let records: Vec<_> = records.collect();
        assert_eq!(records, [("max-registrations".to_string(), identity)]);
    }
}
