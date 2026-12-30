//! The user part an INVITE carries on its B-leg.
//!
//! Toward a trunk it is always written from the canonical number that was
//! screened, never copied from the request: visual separators, escapes and
//! user parameters (`;ext`, `;phone-context`, ...) do not cross. A name of
//! only the letters A to D is no telephone number and is sent as received.
//! Toward a registered phone it is the user it registered with, so an
//! address-of-record with separators or a `;` still matches at the phone.
//!
//! ## NIST 800-53 Rev5: AC-4 (Information Flow Enforcement), SI-10
//! ## RFC 3261 §19.1.2, §25.1 (`user`, escaping); RFC 3966 §5.1

// POAM: POA&M-100 `;phone-context` is dropped, not applied: a local number
// goes to the trunk without the context it was dialled in.

use uc_types::DialedNumber;
use uc_types::dialed_number::NumberKind;

/// Longest user part put on a B-leg Request-URI, in bytes.
const MAX_B_LEG_USER_LEN: usize = 64;

/// Whether an opaque user or a transform result is safe as a B-leg
/// Request-URI / To user.
///
/// Accepts the RFC 3261 §25.1 `unreserved` set plus the `user-unreserved`
/// characters that cannot end the user part; `;`, `?` and `/`
/// (parameter/header delimiters downstream), `%` escapes, `#`, `@`, `<`,
/// `>`, whitespace and CR/LF are rejected.
///
/// ## NIST 800-53 Rev5: SI-10 (Information Input Validation)
pub(super) fn is_safe_b_leg_user(user: &str) -> bool {
    !user.is_empty()
        && user.len() <= MAX_B_LEG_USER_LEN
        && user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.!~*'()&=+$,".contains(&b))
}

/// Whether `number` is meant as a telephone number but is none: it has a
/// digit and no letter, and did not canonicalise (`$1900...`). Blocked
/// patterns could not be compared with it, so it is not sent to a trunk. A
/// name with a letter in it (`alice2`) stays a name.
///
/// ## NIST 800-53 Rev5: AC-3, SI-10
pub(super) fn is_malformed_number(number: &DialedNumber) -> bool {
    let user = number.as_str();
    number.kind() == NumberKind::Opaque
        && user.bytes().any(|b| b.is_ascii_digit())
        && !user.bytes().any(|b| b.is_ascii_alphabetic())
}

/// The user part sent to a trunk for `number`, which was dialled as `raw`.
/// Parsing it again gives `number`, so what is sent is what was screened.
/// `None` when the number may not be sent to a trunk at all.
///
/// RFC 3261 §19.1.4: the user part is case-sensitive, so a name made only of
/// dial letters (`abba`) keeps its spelling.
pub(super) fn trunk_user(number: &DialedNumber, raw: &str) -> Option<String> {
    if !number.is_routable() {
        return None;
    }
    let user = number.as_str();
    match number.kind() {
        NumberKind::Digits if user.bytes().all(|b| b.is_ascii_alphabetic()) => {
            let name = without_parameters(raw);
            let kept = is_safe_b_leg_user(name) && DialedNumber::parse(name) == *number;
            Some(if kept { name } else { user }.to_string())
        }
        // `#` is a dial digit but no `user` character (RFC 3261 §25.1).
        NumberKind::Digits => Some(user.replace('#', "%23")),
        NumberKind::Opaque => is_safe_b_leg_user(user).then(|| user.to_string()),
    }
}

/// The result of a number transform as the number to screen and the user
/// part to send. `None` when it is not safe to send.
pub(super) fn transformed_user(raw: &str) -> Option<(DialedNumber, String)> {
    // A transform keeps the `#` of a dialled number; it is escaped below.
    if !is_safe_b_leg_user(&raw.replace('#', "*")) {
        return None;
    }
    let number = DialedNumber::parse(raw);
    if is_malformed_number(&number) {
        return None;
    }
    let user = trunk_user(&number, raw)?;
    Some((number, user))
}

/// A user part without its parameters (`5550100;ext=1`).
pub(super) fn without_parameters(raw: &str) -> &str {
    raw.split_once(';').map_or(raw, |(user, _)| user)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn a_trunk_gets_the_canonical_number_only() {
        for (raw, sent) in [
            ("+15551234567", Some("+15551234567")),
            ("+1-555-123-4567", Some("+15551234567")),
            ("+1%28555%29123.4567", Some("+15551234567")),
            ("15551234567;ext=99", Some("15551234567")),
            ("5550100;phone-context=+1555", Some("5550100")),
            ("*67%235550100", Some("*67%235550100")),
            ("alice", Some("alice")),
            ("alice;x=y", Some("alice")),
            ("a%40b", None),
            ("x y", None),
            ("+15551234567x", None),
            ("", None),
        ] {
            let got = trunk_user(&DialedNumber::parse(raw), raw);
            assert_eq!(got.as_deref(), sent, "{raw}");
        }
        for long in ["9".repeat(257), "a".repeat(65)] {
            assert_eq!(trunk_user(&DialedNumber::parse(&long), &long), None);
        }
    }

    #[test]
    fn a_name_of_dial_letters_keeps_its_spelling() {
        for (raw, sent) in [
            ("abba", "abba"),
            ("Dad", "Dad"),
            ("a-b", "a-b"),
            ("abba;x=1", "abba"),
            ("%61b", "AB"),
            ("a1", "A1"),
            ("a*", "A*"),
        ] {
            let got = trunk_user(&DialedNumber::parse(raw), raw);
            assert_eq!(got.as_deref(), Some(sent), "{raw}");
        }
    }

    #[test]
    fn digits_without_a_letter_are_a_number_or_nothing() {
        for bad in ["$15550100", "!15550100", "_1", "%2415550100", "'(1", "1_2"] {
            assert!(is_malformed_number(&DialedNumber::parse(bad)), "{bad}");
            assert!(transformed_user(bad).is_none(), "{bad}");
        }
        for good in [
            "15550100",
            "+1-555-0100",
            "*67",
            "alice",
            "alice2",
            "_a1",
            "$",
            "",
        ] {
            assert!(!is_malformed_number(&DialedNumber::parse(good)), "{good}");
        }
    }

    #[test]
    fn a_transform_result_is_checked_and_canonicalised() {
        for (raw, sent) in [
            ("+1555#", Some("+1555%23")),
            ("+1-555-0100", Some("+15550100")),
            ("operator", Some("operator")),
            ("12;x=1", None),
            ("1%32", None),
            ("12\r\n", None),
            ("1 2", None),
            ("12x", None),
            ("", None),
        ] {
            let got = transformed_user(raw).map(|(_, user)| user);
            assert_eq!(got.as_deref(), sent, "{raw:?}");
        }
    }

    #[test]
    fn parameters_are_cut_from_a_user() {
        assert_eq!(without_parameters("5-55;ext=1"), "5-55");
        assert_eq!(without_parameters("a%20b"), "a%20b");
        assert_eq!(without_parameters(""), "");
    }

    #[test]
    fn safe_b_leg_user_charset() {
        for ok in [
            "5551234567",
            "+15551234567",
            "*67",
            "user.name",
            "a-b_c!~'()&=+$,",
        ] {
            assert!(is_safe_b_leg_user(ok), "{ok}");
        }
        for bad in [
            "",
            "a@b",
            "a;b",
            "a?b",
            "a/b",
            "a>b",
            "a<b",
            "a b",
            "a\r\nb",
            "a%40b",
            "#123",
            &"9".repeat(65),
        ] {
            assert!(!is_safe_b_leg_user(bad), "{bad:?}");
        }
    }

    proptest! {
        /// Whatever is dialled, the user sent to a trunk parses back to the
        /// number that was screened and has no delimiter in it.
        #[test]
        fn the_sent_user_is_the_screened_number(raw in "[ -~]{0,80}") {
            let number = DialedNumber::parse(&raw);
            if let Some(user) = trunk_user(&number, &raw) {
                let sent = DialedNumber::parse(&user);
                prop_assert_eq!(sent.as_str(), number.as_str());
                prop_assert!(!user.contains([';', '?', '@', ' ', '<', '>', '/', '#']));
            }
        }

        #[test]
        fn a_sent_transform_result_is_the_screened_number(raw in "[ -~]{0,80}") {
            if let Some((number, user)) = transformed_user(&raw) {
                let sent = DialedNumber::parse(&user);
                prop_assert_eq!(sent.as_str(), number.as_str());
            }
        }
    }
}
