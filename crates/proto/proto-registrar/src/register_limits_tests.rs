//! Tests of the limits a REGISTER is held to: the number of contacts, the
//! use of `Contact: *`, and bindings that have expired.

use crate::location::LocationService;
use crate::registrar::{
    AuthenticatedRegistrar, ContactInfo, RegisterRequest, Registrar, RegistrarConfig,
};
use crate::{Binding, EVICT_PER_REGISTER, MAX_CONTACTS_PER_REGISTER, MIN_EXPIRES};
use std::time::{Duration, Instant};

const ALICE: &str = "sip:alice@example.com";

fn contact(n: usize) -> String {
    format!("sip:ua{n}@[2001:db8::{n:x}]:5060")
}

fn aor(n: usize) -> String {
    format!("sip:user{n}@example.com")
}

/// A REGISTER for contacts `0..count`, asking for an hour.
fn request(aor: &str, count: usize) -> RegisterRequest {
    let contacts = (0..count).map(|n| ContactInfo::new(contact(n))).collect();
    let mut request = RegisterRequest::new(aor)
        .with_contacts(contacts)
        .with_call_id("new@client");
    request.expires = Some(3600);
    request
}

/// A binding that expired one second ago.
fn expired(aor: &str, uri: &str) -> Binding {
    let mut binding = Binding::new(aor, uri, "old@client", 5);
    binding.set_expires(MIN_EXPIRES).unwrap();
    binding.backdate(Duration::from_secs(u64::from(MIN_EXPIRES) + 1));
    assert!(binding.is_expired());
    binding
}

fn live(aor: &str, uri: &str) -> Binding {
    Binding::new(aor, uri, "old@client", 5)
}

fn after(seconds: u64) -> Instant {
    Instant::now() + Duration::from_secs(seconds)
}

// ---------------------------------------------------------------------------
// Expired bindings
// ---------------------------------------------------------------------------

#[test]
fn expired_bindings_do_not_count_against_the_contact_limit() {
    let mut service = LocationService::with_max_contacts(1);
    service.add_binding(expired(ALICE, "sip:a@h1")).unwrap();
    service.add_binding(live(ALICE, "sip:a@h2")).unwrap();
    assert_eq!(service.total_bindings(), 1);
    // A live binding still does.
    assert!(service.add_binding(live(ALICE, "sip:a@h3")).is_err());
    assert_eq!(service.total_bindings(), 1);
}

#[test]
fn register_succeeds_when_all_other_contacts_have_expired() {
    let mut registrar = Registrar::with_defaults();
    for n in 0..registrar.config().max_contacts {
        let old = expired(ALICE, &format!("sip:old{n}@h"));
        registrar.location_mut().add_binding(old).unwrap();
    }
    let response = registrar.process_register(&request(ALICE, 1)).unwrap();
    assert_eq!(response.status_code, 200);
    assert_eq!(response.contacts.len(), 1);
    assert_eq!(registrar.total_bindings(), 1);
}

#[test]
fn expired_bindings_do_not_count_against_admission() {
    const CAP: usize = 100;
    const { assert!(CAP > EVICT_PER_REGISTER) };
    let config = RegistrarConfig {
        max_contacts: MAX_CONTACTS_PER_REGISTER,
        ..RegistrarConfig::default()
    };
    let mut registrar = AuthenticatedRegistrar::new(config);
    let location = registrar.registrar_mut().location_mut();
    for n in 0..CAP {
        location.add_binding(expired(&aor(n), "sip:a@h")).unwrap();
    }
    // The largest request there is fits in a table full of expired bindings.
    let full = request(ALICE, MAX_CONTACTS_PER_REGISTER);
    let response = registrar
        .process_register_with_admission(&full, |total, new| total + new <= CAP)
        .unwrap();
    assert_eq!(response.map(|r| r.status_code), Some(200));
    assert_eq!(registrar.total_bindings(), CAP);
    registrar
        .registrar_mut()
        .location_mut()
        .assert_index_is_exact();
}

#[test]
fn register_evicts_the_expired_bindings_of_other_aors() {
    let mut registrar = Registrar::with_defaults();
    let location = registrar.location_mut();
    location.add_binding(expired(&aor(1), "sip:a@h")).unwrap();
    location.add_binding(live(&aor(2), "sip:a@h")).unwrap();
    registrar.process_register(&request(ALICE, 1)).unwrap();
    assert!(!registrar.location().has_bindings(&aor(1)));
    assert!(registrar.location().has_bindings(&aor(2)));
    assert_eq!(registrar.aor_count(), 2);
}

#[test]
fn evict_expired_removes_an_aor_that_never_returns() {
    let mut registrar = AuthenticatedRegistrar::new(RegistrarConfig::default());
    registrar.process_register(&request(ALICE, 2)).unwrap();
    assert_eq!(registrar.evict_expired(after(3590), usize::MAX), 0);
    assert_eq!(registrar.total_bindings(), 2);
    assert_eq!(registrar.evict_expired(after(3601), usize::MAX), 2);
    assert_eq!(registrar.total_bindings(), 0);
    assert_eq!(registrar.aor_count(), 0);
}

#[test]
fn eviction_looks_at_no_live_aor_beyond_the_first() {
    let mut service = LocationService::new();
    for n in 0..500 {
        service.add_binding(live(&aor(n), "sip:a@h")).unwrap();
    }
    assert_eq!(service.evict_expired(Instant::now(), 64), 0);
    assert_eq!(service.aors_examined, 1);

    for n in 500..503 {
        service.add_binding(expired(&aor(n), "sip:a@h")).unwrap();
    }
    service.aors_examined = 0;
    assert_eq!(service.evict_expired(Instant::now(), 64), 3);
    assert_eq!(service.aors_examined, 4);
    assert_eq!(service.total_bindings(), 500);
}

#[test]
fn eviction_stops_at_the_requested_number_of_aors() {
    let mut service = LocationService::new();
    for n in 0..5 {
        service.add_binding(expired(&aor(n), "sip:a@h")).unwrap();
    }
    assert_eq!(service.evict_expired(Instant::now(), 0), 0);
    assert_eq!(service.evict_expired(Instant::now(), 2), 2);
    assert_eq!(service.aors_examined, 2);
    assert_eq!(service.aor_count(), 3);
    assert_eq!(service.cleanup_expired(), 3);
}

#[test]
fn eviction_keeps_the_live_bindings_of_an_aor() {
    let mut service = LocationService::new();
    service.add_binding(live(ALICE, "sip:a@h1")).unwrap();
    service.add_binding(expired(ALICE, "sip:a@h2")).unwrap();
    assert_eq!(service.evict_expired(Instant::now(), 1), 1);
    assert_eq!(service.lookup(ALICE).len(), 1);
    // The AOR moved to the expiry of the binding it kept.
    assert_eq!(service.evict_expired(Instant::now(), 1), 0);
    assert_eq!(service.evict_expired(after(3601), 1), 1);
    assert!(!service.has_bindings(ALICE));
}

#[test]
fn refresh_moves_the_expiry() {
    let mut registrar = Registrar::with_defaults();
    let mut first = request(ALICE, 1);
    first.expires = Some(60);
    registrar.process_register(&first).unwrap();
    registrar
        .process_register(&request(ALICE, 1).with_cseq(2))
        .unwrap();
    assert_eq!(registrar.location_mut().evict_expired(after(61), 64), 0);
    assert_eq!(registrar.location_mut().evict_expired(after(3601), 64), 1);
}

#[test]
fn change_through_a_mutable_reference_reaches_the_index() {
    let mut service = LocationService::new();
    for n in 0..3 {
        service.add_binding(live(&aor(n), "sip:a@h")).unwrap();
    }
    service
        .get_binding_mut(&aor(0), "sip:a@h")
        .unwrap()
        .expire();
    service
        .get_binding_by_key_mut(&aor(1), "sip:a@h")
        .unwrap()
        .remove();
    assert_eq!(service.evict_expired(Instant::now(), 2), 2);
    assert_eq!(service.aors().collect::<Vec<_>>(), [aor(2)]);
    service.assert_index_is_exact();
}

// RFC 3261 §10.3 step 7 orders requests against a binding that exists; one
// that has expired no longer does.
#[test]
fn expired_binding_does_not_order_later_requests() {
    let mut registrar = Registrar::with_defaults();
    let old = expired(ALICE, &contact(0));
    registrar.location_mut().add_binding(old).unwrap();
    let again = request(ALICE, 1).with_call_id("old@client").with_cseq(1);
    let response = registrar.process_register(&again).unwrap();
    assert_eq!(response.status_code, 200);
    assert_eq!(registrar.total_bindings(), 1);
}

/// Repeatable pseudo-random numbers (xorshift64) below `limit`.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from(self.0 % limit as u64).unwrap()
    }
}

/// One random operation on a table with few AORs, so that keys collide.
/// Whether it finds a binding to work on is a matter of chance.
fn random_operation(service: &mut LocationService, random: &mut Random) {
    let aor = aor(random.below(6));
    let uri = contact(random.below(5));
    let past = Duration::from_secs(random.below(200) as u64);
    let expires = 60 + u32::try_from(random.below(120)).unwrap();
    match random.below(10) {
        0..=3 => {
            let mut binding = live(&aor, &uri);
            binding.set_expires(expires).unwrap();
            binding.backdate(past);
            let _ = service.add_binding(binding);
        }
        4 => {
            let _ = service.remove_binding(&aor, &uri);
        }
        5 => {
            let _ = service.remove_binding_by_key(&aor, &uri);
        }
        6 => {
            let _ = service.remove_all_bindings(&aor);
        }
        7 => {
            if let Some(binding) = service.get_binding_mut(&aor, &uri) {
                binding.set_expires(expires).unwrap();
                binding.backdate(past);
            }
        }
        8 => {
            let _ = service.update_binding_by_key(&aor, &uri, |b| b.refresh("r", 9, expires));
        }
        _ => {
            let _ = service.evict_expired(after(random.below(100) as u64), random.below(3));
        }
    }
}

#[test]
fn index_equals_a_full_recount_after_random_operations() {
    for seed in 1..=50 {
        let mut random = Random(seed);
        let mut service = LocationService::with_max_contacts(3);
        for step in 0..200 {
            random_operation(&mut service, &mut random);
            // Not after each step: a change through a mutable reference
            // has to stay visible to the operations that follow it.
            if step % 7 == 0 {
                service.assert_index_is_exact();
            }
        }
        service.evict_expired(after(3600), usize::MAX);
        service.assert_index_is_exact();
        assert_eq!(service.total_bindings(), 0, "seed {seed}");
    }
}

// ---------------------------------------------------------------------------
// Contacts per REGISTER
// ---------------------------------------------------------------------------

#[test]
fn more_contacts_than_the_limit_are_refused_with_400() {
    let config = RegistrarConfig {
        max_contacts: 100,
        ..RegistrarConfig::default()
    };
    let over = request(ALICE, MAX_CONTACTS_PER_REGISTER + 1);

    let mut plain = Registrar::new(config.clone());
    assert_eq!(plain.process_register(&over).unwrap().status_code, 400);
    assert_eq!(plain.total_bindings(), 0);
    assert_eq!(plain.new_binding_count(&over), 0);

    let mut registrar = AuthenticatedRegistrar::new(config);
    let mut asked = false;
    let response = registrar
        .process_register_with_admission(&over, |_, _| {
            asked = true;
            true
        })
        .unwrap();
    assert_eq!(response.map(|r| r.status_code), Some(400));
    assert!(!asked, "refused before the bindings are counted");
    assert_eq!(registrar.total_bindings(), 0);
}

#[test]
fn as_many_contacts_as_the_limit_are_counted() {
    let mut registrar = AuthenticatedRegistrar::new(RegistrarConfig::default());
    let mut counted = Vec::new();
    let mut at_limit = request(ALICE, MAX_CONTACTS_PER_REGISTER);
    for _ in 0..2 {
        let response = registrar
            .process_register_with_admission(&at_limit, |total, new| {
                counted.push((total, new));
                false
            })
            .unwrap();
        assert!(response.is_none());
        // Second round: each contact twice, half as many keys.
        for (n, info) in at_limit.contacts.iter_mut().enumerate() {
            info.uri = contact(n / 2);
        }
    }
    let all = MAX_CONTACTS_PER_REGISTER;
    assert_eq!(counted, [(0, all), (0, all / 2)]);
}

// ---------------------------------------------------------------------------
// Contact: * (RFC 3261 §10.2.2, §10.3 step 6)
// ---------------------------------------------------------------------------

fn wildcard_request(contacts: Vec<ContactInfo>, expires: Option<u32>) -> RegisterRequest {
    let mut request = request(ALICE, 0).with_contacts(contacts).with_cseq(2);
    request.expires = expires;
    request
}

#[test]
fn invalid_wildcard_is_refused_and_changes_nothing() {
    let star = || ContactInfo::new("*");
    let bound = || ContactInfo::new(contact(0));
    let cases = [
        ("then a contact", vec![star(), bound()], Some(3600)),
        ("after a contact", vec![bound(), star()], Some(3600)),
        ("with a contact, zero", vec![star(), bound()], Some(0)),
        ("twice", vec![star(), star()], Some(0)),
        ("non-zero Expires", vec![star()], Some(3600)),
        ("no Expires", vec![star()], None),
        ("zero parameter only", vec![star().with_expires(0)], None),
        ("non-zero parameter", vec![star().with_expires(60)], Some(0)),
    ];
    for (name, contacts, expires) in cases {
        let bad = wildcard_request(contacts, expires);
        let mut registrar = AuthenticatedRegistrar::new(RegistrarConfig::default());
        registrar.process_register(&request(ALICE, 2)).unwrap();

        let response = registrar.process_register(&bad).unwrap();
        assert_eq!(response.status_code, 400, "{name}");
        let response = registrar
            .process_register_with_admission(&bad, |_, _| true)
            .unwrap();
        assert_eq!(response.map(|r| r.status_code), Some(400), "{name}");

        let stored = registrar.location().get_bindings(ALICE).unwrap();
        let uris: Vec<_> = stored.iter().map(Binding::contact_uri).collect();
        assert_eq!(uris, [contact(0), contact(1)], "{name}");
    }
}

#[test]
fn wildcard_with_zero_expiry_removes_all_bindings() {
    for star in [ContactInfo::new("*"), ContactInfo::new("*").with_expires(0)] {
        let mut registrar = AuthenticatedRegistrar::new(RegistrarConfig::default());
        registrar.process_register(&request(ALICE, 2)).unwrap();
        let removal = wildcard_request(vec![star], Some(0));
        let response = registrar
            .process_register_with_admission(&removal, |_, _| false)
            .unwrap();
        assert_eq!(response.map(|r| r.status_code), Some(200));
        assert_eq!(registrar.total_bindings(), 0);
    }
}

#[test]
fn authentication_comes_before_the_contact_checks() {
    let config = RegistrarConfig::new().with_auth_required(true);
    let mut registrar = AuthenticatedRegistrar::new(config);
    let over = request(ALICE, MAX_CONTACTS_PER_REGISTER + 1);
    let star = wildcard_request(vec![ContactInfo::new("*")], Some(3600));
    for bad in [over, star] {
        let response = registrar.process_register(&bad).unwrap();
        assert_eq!(response.status_code, 401);
        let response = registrar
            .process_register_with_admission(&bad, |_, _| true)
            .unwrap();
        assert_eq!(response.map(|r| r.status_code), Some(401));
    }
}

/// A copy of a binding expires when the original does, also with less than
/// the shortest lifetime a request may ask for.
#[test]
fn a_copied_lifetime_ends_with_the_original() {
    for elapsed in [0, 1, 30, 59, 61] {
        let mut original = Binding::new(ALICE, contact(1), "reg@client", 1);
        original.set_expires(MIN_EXPIRES).unwrap();
        original.backdate(Duration::from_secs(elapsed));
        let mut copy = Binding::new(ALICE, contact(2), "reg@client", 1);
        copy.set_lifetime_from(&original);
        assert_eq!(copy.expires_at(), original.expires_at(), "{elapsed} s");
        assert_eq!(copy.is_expired(), elapsed > 60, "{elapsed} s");
    }
    // One that was marked as expired leaves no live copy.
    let mut original = Binding::new(ALICE, contact(1), "reg@client", 1);
    original.expire();
    let mut copy = Binding::new(ALICE, contact(2), "reg@client", 1);
    copy.set_lifetime_from(&original);
    assert_eq!(copy.expires_at(), original.expires_at());
    assert!(copy.is_expired());
}
