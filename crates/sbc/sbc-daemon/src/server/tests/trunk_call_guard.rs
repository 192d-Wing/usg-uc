//! Which configurations refuse the trunk calls of registered phones.
//!
//! ## NIST 800-53 Rev5: AC-3, IA-2, CM-6

use super::super::*;

/// The stack of a server started with `toml`, and what was audited about
/// the guard: whether it allowed the calls.
fn start(toml: &str) -> (Arc<SipStack>, Vec<bool>) {
    let config = sbc_config::load_from_str(toml).unwrap();
    let capture = uc_audit::capture::start();
    let server = Server::new(config, ShutdownSignal::new(), None).unwrap();
    let audited = capture
        .events()
        .iter()
        .filter_map(|e| match e {
            uc_audit::AuditEvent::AuthorizationDecision(d) if d.policy == TRUNK_CALL_GUARD => {
                Some(d.granted)
            }
            _ => None,
        })
        .collect();
    (Arc::clone(server.sip_stack()), audited)
}

const ALLOW: &str = "allow_unauthenticated_trunk_calls = true\n";
const E911: &str = "[[trunk_groups]]\nid = \"e911\"\nname = \"E\"\n\
     [[trunk_groups.trunks]]\nid = \"psap\"\nhost = \"192.0.2.9\"\n";
const GROUP: &str = "[[trunk_groups]]\nid = \"default\"\nname = \"D\"\n\
     [[trunk_groups.trunks]]\nid = \"t\"\nhost = \"192.0.2.1\"\n";

#[test]
fn a_site_with_saved_trunks_only_is_guarded() {
    for toml in [
        "",
        "[routing]\ndefault_css = \"css\"\n",
        "[routing]\nallow_unauthenticated_trunk_calls = false\n",
        "[routing]\ndefault_ccs = \"css\"\n",
        &format!("[routing]\nemergency_trunk_group = \"e911\"\n{E911}"),
    ] {
        let (stack, audited) = start(toml);
        assert!(stack.refuses_unauthenticated_trunk_calls(), "{toml}");
        assert_eq!(audited, [false], "{toml}");
    }
}

#[test]
fn the_setting_allows_the_calls_and_is_audited() {
    for toml in [
        format!("[routing]\n{ALLOW}"),
        format!("[routing]\ndefault_css = \"css\"\n{ALLOW}"),
    ] {
        let (stack, audited) = start(&toml);
        assert!(!stack.refuses_unauthenticated_trunk_calls(), "{toml}");
        assert_eq!(audited, [true], "{toml}");
    }
}

/// Routing, trunks or a dial plan in the file: as before the guard.
#[test]
fn a_site_with_its_own_routing_is_not_guarded() {
    for toml in [
        "[routing]\n",
        "[routing]\nuse_dial_plan = true\n",
        "[routing]\ndefault_trunk_group = \"\"\n",
        "[[dial_plans]]\nid = \"p\"\n",
        GROUP,
    ] {
        let (stack, audited) = start(toml);
        assert!(!stack.refuses_unauthenticated_trunk_calls(), "{toml}");
        assert_eq!(audited, Vec::<bool>::new(), "{toml}");
    }
}

/// With digest or bearer authentication of REGISTER there is no guard.
#[test]
fn an_authenticated_site_is_not_guarded() {
    let guarded = |require_auth: bool| {
        let mut stack = SipStack::new(SipStackConfig {
            require_auth,
            ..SipStackConfig::default()
        });
        Server::guard_trunk_calls(&mut stack, &SbcConfig::default());
        stack.refuses_unauthenticated_trunk_calls()
    };
    assert!(guarded(false), "control");
    assert!(!guarded(true));

    let mut stack = crate::sip_stack::tests::unauth_audit::bearer_stack();
    Server::guard_trunk_calls(&mut stack, &SbcConfig::default());
    assert!(!stack.refuses_unauthenticated_trunk_calls());
}

/// Every kind of file, with every kind of authentication, through real calls.
#[tokio::test]
async fn the_guard_applies_to_unauthenticated_sites_with_saved_trunks_only() {
    use crate::sip_stack::tests::route_policy::{RegisterAuth, assert_guard, guard_stack};
    let css = "default_css = \"css\"\n";
    let deny = "allow_unauthenticated_trunk_calls = false\n";
    let own = "use_dial_plan = true\n";
    let plan = "[[dial_plans]]\nid = \"p\"\n";
    let emergency = "emergency_trunk_group = \"e911\"\n";
    let e911_default = "default_trunk_group = \"e911\"\n";
    let own_group = "emergency_trunk_group = \"default\"\n";
    let typo = "allow_unauthenticated_trunk_call = false\n";
    let files = [
        // (file, no trunks for normal calls in it, setting)
        (String::new(), true, false),
        (format!("[routing]\n{css}"), true, false),
        (format!("[routing]\n{deny}"), true, false),
        (format!("[routing]\n{css}{deny}"), true, false),
        (format!("[routing]\n{ALLOW}"), true, true),
        (format!("[routing]\n{css}{ALLOW}"), true, true),
        ("[routing]\n".to_string(), false, false),
        (format!("[routing]\n{own}"), false, false),
        (format!("[routing]\n{own}{css}{deny}"), false, false),
        (format!("[routing]\n{own}{ALLOW}"), false, true),
        (plan.to_string(), false, false),
        (format!("{plan}[routing]\n{css}"), false, false),
        (GROUP.to_string(), false, false),
        (format!("{GROUP}[routing]\n{css}{deny}"), false, false),
        (format!("{GROUP}[routing]\n{ALLOW}"), false, true),
        // D-10: an emergency trunk is not one for normal calls,
        (format!("[routing]\n{emergency}{E911}"), true, false),
        (
            format!("[routing]\n{emergency}{css}{deny}{E911}"),
            true,
            false,
        ),
        (format!("[routing]\n{emergency}{typo}{E911}"), true, false),
        (format!("[routing]\n{emergency}{ALLOW}{E911}"), true, true),
        // unless it is the default group too, or there is more.
        (
            format!("[routing]\n{emergency}{e911_default}{E911}"),
            false,
            false,
        ),
        (format!("[routing]\n{own_group}{GROUP}"), false, false),
        (format!("[routing]\n{emergency}{E911}{GROUP}"), false, false),
        (
            format!("[routing]\n{emergency}{e911_default}{E911}{plan}"),
            false,
            false,
        ),
        // Unknown keys set nothing up.
        (format!("[routing]\n{typo}"), true, false),
        (format!("[routing]\n{typo}{css}"), true, false),
        (format!("[routing]\n{typo}{ALLOW}"), true, true),
        (format!("[routing]\n{typo}{own}"), false, false),
    ];
    for (file, no_trunks, allowed) in &files {
        for auth in [
            RegisterAuth::None,
            RegisterAuth::Digest,
            RegisterAuth::Bearer,
        ] {
            let case = format!("{auth:?} {file}");
            let config = sbc_config::load_from_str(file).expect(&case);
            let mut stack = Box::pin(guard_stack(auth)).await;
            Server::guard_trunk_calls(&mut stack, &config);
            let refused = *no_trunks && !allowed && matches!(auth, RegisterAuth::None);
            Box::pin(assert_guard(&stack, refused, &case)).await;
        }
    }
}

/// `[digest_auth]` of the file reaches the decision.
#[test]
fn digest_authentication_in_the_file_lifts_the_guard() {
    let digest = "[digest_auth]\nrequire_auth = true\nrealm = \"example.com\"\n\
         credentials_file = \"/etc/usg-sbc/digest.ha1\"\n";
    let (stack, audited) = start(digest);
    assert!(!stack.refuses_unauthenticated_trunk_calls());
    assert_eq!(audited, Vec::<bool>::new());
}
