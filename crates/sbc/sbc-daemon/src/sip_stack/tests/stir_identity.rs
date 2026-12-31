//! `verstat` follows the number the PASSporT covers.
//!
//! The caller a trunk asserts is one number: the first P-Asserted-Identity
//! value with a leading `+`, else the first labelled as a telephone number,
//! else the first that is all digits, else the From. Only that number is compared with the PASSporT's `orig`,
//! only a header that carries it is marked passed, and the CDR and the audit
//! trail say the same.
//!
//! RFC 8224 §6.2 steps 2 and 5, §8.1; RFC 3325 §9.1; ATIS-1000074 §5.3.1.
//! NIST 800-53 Rev5: IA-9, SC-23, AU-2.

use super::*;
use sbc_config::StirFailurePolicy::{Mark, PassThrough, Reject};

const PASSED: &str = "verstat=TN-Validation-Passed";
const FAILED: &str = "verstat=TN-Validation-Failed";
/// A number the test PASSporT does not cover.
const OTHER: &str = "+12025550111";

/// alice's INVITE with a valid Identity for [`QA_ORIG`], the given From
/// user and P-Asserted-Identity header values.
fn invite(q: &QaStir, call_id: &str, from: &str, pai: &[String]) -> Bytes {
    let raw = invite_with_identity(call_id, Some(&qa_identity(&q.files, 0)));
    let mut headers = String::new();
    for value in pai {
        let _ = write!(headers, "P-Asserted-Identity: {value}\r\n");
    }
    let text = String::from_utf8_lossy(&raw)
        .replacen("From: <sip:alice@", &format!("From: <sip:{from}@"), 1)
        .replacen("Contact:", &format!("{headers}Contact:"), 1);
    Bytes::from(text)
}

fn pai(tn: &str) -> String {
    format!("<sip:{tn}@example.com;user=phone>")
}

async fn place(q: &QaStir, msg: &Bytes) -> Vec<ProcessResult> {
    flatten(q.stack.process_message(msg, alice(), None).await)
}

/// The caller headers of the B-leg INVITE.
fn caller_headers(inv: &SipRequest) -> Vec<String> {
    [HeaderName::From, HeaderName::PAssertedIdentity]
        .iter()
        .flat_map(|n| inv.headers.get_all(n).map(|h| h.value.clone()))
        .collect()
}

fn verify_failures(events: &[uc_audit::AuditEvent]) -> Vec<(String, String)> {
    events
        .iter()
        .filter_map(|e| match e {
            uc_audit::AuditEvent::StirVerifyFailure(f) => {
                Some((f.reason.clone(), f.action.clone()))
            }
            _ => None,
        })
        .collect()
}

/// The PASSporT covers a number the request carries, but not as the
/// asserted caller: the trunk's failure policy applies.
#[tokio::test]
async fn number_that_is_not_the_asserted_caller_fails_verification() {
    let cases: [(&str, Vec<String>); 7] = [
        // Only the From matches.
        (QA_ORIG, vec![pai(OTHER)]),
        // Only the second P-Asserted-Identity matches.
        ("alice", vec![pai(OTHER), pai(QA_ORIG)]),
        ("alice", vec![format!("{}, {}", pai(OTHER), pai(QA_ORIG))]),
        // A value that cannot be read may be the asserted one, wherever it
        // stands in the set.
        (QA_ORIG, vec!["<sip:unterminated@example.com".to_string()]),
        (
            "alice",
            vec!["<sip:unterminated@example.com".to_string(), pai(QA_ORIG)],
        ),
        (
            "alice",
            vec![pai(QA_ORIG), "<sip:unterminated@example.com".to_string()],
        ),
        // Only an unlabelled value matches.
        (
            "alice",
            vec![format!("<sip:{}@example.com>", &QA_ORIG[1..]), pai(OTHER)],
        ),
    ];
    for (i, (from, asserted)) in cases.iter().enumerate() {
        for policy in [Mark, Reject, PassThrough] {
            let q = qa_stir_stack(policy, 0, 1000, false, false).await;
            let call_id = format!("stir-id-{i}@test");
            let capture = uc_audit::capture::start();
            let results = place(&q, &invite(&q, &call_id, from, asserted)).await;
            let audited = verify_failures(&capture.events());
            assert_eq!(audited.len(), 1, "case {i} {policy:?}: {audited:?}");
            let stir = q.stack.stir().unwrap();
            assert_eq!(stir.metrics.verify_passed.load(Ordering::Relaxed), 0);

            if policy == Reject {
                assert!(forwarded(&results, &Method::Invite).is_none());
                let (code, _) = response_status(&results).expect("rejected");
                assert_eq!(code, 438, "case {i}");
                assert_eq!(audited[0].1, "reject");
                assert_all_released(&q.stack).await;
            } else {
                let (inv, _) = forwarded(&results, &Method::Invite).expect("forwarded");
                let headers = caller_headers(inv).join("\n");
                assert!(!headers.contains(PASSED), "case {i}: {headers}");
                assert_eq!(headers.contains(FAILED), policy == Mark, "{headers}");
                let action = if policy == Mark { "mark" } else { "pass" };
                assert_eq!(audited[0].1, action);
                let cancel = caller_request("CANCEL", DIALED, &call_id, 1, None, None);
                place(&q, &cancel).await;
            }
            let cdr = one_cdr(&q.cdr);
            if policy == Reject {
                // The CDR of a refused INVITE has the response code only.
                assert_eq!(cdr.final_sip_status, 438);
                assert_eq!(cdr.stir_verstat, None);
            } else {
                assert_eq!(
                    cdr.stir_verstat,
                    Some(uc_cdr::record::Verstat::TnValidationFailed),
                    "case {i} {policy:?}"
                );
            }
        }
    }
}

/// The asserted caller is the covered number: passed, and the B-leg asserts
/// that number and no other, on a signing and on a non-signing trunk.
#[tokio::test]
async fn passed_verstat_is_only_on_the_covered_number() {
    let cases: [(&str, Vec<String>); 4] = [
        ("alice", vec![pai(QA_ORIG), pai(OTHER)]),
        ("alice", vec![format!("{}, {}", pai(QA_ORIG), pai(OTHER))]),
        // A value that is no telephone number does not count as asserted.
        (
            OTHER,
            vec!["<sip:sales@example.com>".to_string(), pai(QA_ORIG)],
        ),
        (QA_ORIG, vec![]),
    ];
    for sign in [true, false] {
        for (i, (from, asserted)) in cases.iter().enumerate() {
            let q = qa_stir_stack_with(Reject, 0, 1000, false, false, |c| {
                c.trunk_groups[0].trunks[0].stir_shaken.sign = sign;
            })
            .await;
            let capture = uc_audit::capture::start();
            let call_id = format!("stir-ok-{i}@test");
            let results = place(&q, &invite(&q, &call_id, from, asserted)).await;
            let (inv, _) = forwarded(&results, &Method::Invite).expect("forwarded");
            let headers = caller_headers(inv);
            for h in &headers {
                assert!(
                    !h.contains("verstat") || h.contains(&QA_ORIG[1..]),
                    "case {i} sign={sign}: {h}"
                );
                assert!(!h.contains(&OTHER[1..]), "case {i} sign={sign}: {h}");
            }
            // The SBC's own From is not the caller's number.
            let own_from = inv.headers.get_value(&HeaderName::From).unwrap();
            assert!(!own_from.contains("verstat"), "{own_from}");
            if sign {
                let marked = headers.iter().filter(|h| h.contains(PASSED)).count();
                assert_eq!(marked, 1, "case {i}: {headers:?}");
            }
            assert_eq!(verify_failures(&capture.events()), vec![]);
            let cancel = caller_request("CANCEL", DIALED, &call_id, 1, None, None);
            place(&q, &cancel).await;
            assert_eq!(
                one_cdr(&q.cdr).stir_verstat,
                Some(uc_cdr::record::Verstat::TnValidationPassed)
            );
        }
    }
}

/// RFC 3325 §9.1: a set of two values has a SIP and a tel URI. RFC 8224 §8.1:
/// the one with a global number is the caller's number, wherever it stands
/// and whatever digits the other one has. A number without a leading `+` may
/// be a local one, also when it is labelled (RFC 3966 §5.1.5).
#[tokio::test]
async fn global_number_of_a_two_value_set_is_verified() {
    let tel = format!("<tel:{QA_ORIG}>");
    let global = [tel, pai(QA_ORIG), format!("<sip:{QA_ORIG}@example.com>")];
    let other = [
        "<sip:1001@pbx.example.com>",
        "<sip:2025550100@example.com>",
        "<sip:2025550100@example.com;user=phone>",
        "<tel:1001;phone-context=pbx.example.com>",
    ];
    let mut sets: Vec<Vec<String>> = Vec::new();
    for l in &global {
        for u in other {
            sets.push(vec![l.clone(), u.to_string()]);
            sets.push(vec![u.to_string(), l.clone()]);
            sets.push(vec![format!("{l}, {u}")]);
            sets.push(vec![format!("{u}, {l}")]);
        }
    }
    for (i, asserted) in sets.iter().enumerate() {
        let q = qa_stir_stack(Reject, 0, 1000, false, false).await;
        let capture = uc_audit::capture::start();
        let call_id = format!("stir-set-{i}@test");
        let results = place(&q, &invite(&q, &call_id, "alice", asserted)).await;
        let (inv, _) = forwarded(&results, &Method::Invite).expect("forwarded");
        let marked: Vec<String> = caller_headers(inv)
            .into_iter()
            .filter(|h| h.contains("verstat"))
            .collect();
        assert_eq!(marked.len(), 1, "{asserted:?}: {marked:?}");
        assert!(
            marked[0].contains(PASSED) && marked[0].contains(QA_ORIG),
            "{asserted:?}: {marked:?}"
        );
        assert_eq!(verify_failures(&capture.events()), vec![], "{asserted:?}");
    }
}

/// The verdict travels with the call to the next trunk, and still marks the
/// covered number only.
#[tokio::test]
async fn failover_keeps_the_verdict_on_the_covered_number() {
    for (verified, second_signs) in [(true, true), (true, false), (false, true), (false, false)] {
        let q = qa_stir_stack(Mark, 0, 1000, second_signs, false).await;
        let asserted = if verified { QA_ORIG } else { OTHER };
        let call_id = "stir-failover@test";
        let msg = invite(&q, call_id, QA_ORIG, &[pai(asserted)]);
        let results = place(&q, &msg).await;
        let (first, dest) = forwarded(&results, &Method::Invite).expect("first trunk");
        assert_eq!(dest, t1());
        let busy = response_to(first, 503, Some("t1tag"), None);
        let results = flatten(q.stack.process_message(&busy, t1(), None).await);
        let (retry, dest) = forwarded(&results, &Method::Invite).expect("second trunk");
        assert_eq!(dest, t2());
        let what = format!("verified={verified} sign={second_signs}");
        for h in caller_headers(retry) {
            if verified {
                let covered = h.contains(&QA_ORIG[1..]);
                assert_eq!(h.contains(PASSED), covered, "{what}: {h}");
                assert!(!h.contains(FAILED), "{what}: {h}");
            } else {
                assert!(!h.contains(PASSED), "{what}: {h}");
            }
        }
        let own_from = retry.headers.get_value(&HeaderName::From).unwrap();
        assert!(!own_from.contains(PASSED), "{what}: {own_from}");
        let failed = caller_headers(retry).iter().any(|h| h.contains(FAILED));
        assert_eq!(failed, !verified, "{what}");
    }
}

/// Toward a registered phone the B-leg has no header with the caller's
/// number: a passed verification is in the CDR and in no header, a failed
/// one is marked as the policy says.
#[tokio::test]
async fn registered_phone_sees_no_passed_verstat_on_the_sbc_from() {
    for (asserted, policy, marked) in [
        (QA_ORIG, Mark, false),
        (OTHER, Mark, true),
        (OTHER, PassThrough, false),
    ] {
        let q = qa_stir_stack(policy, 0, 1000, false, false).await;
        let register = format!(
            "REGISTER sip:sbc.local SIP/2.0\r\n\
             Via: SIP/2.0/UDP 127.0.0.1:5060;branch=z9hG4bK-phone\r\n\
             From: <sip:{DIALED}@sbc.local>;tag=r1\r\nTo: <sip:{DIALED}@sbc.local>\r\n\
             Call-ID: phone@test\r\nCSeq: 1 REGISTER\r\n\
             Contact: <sip:{DIALED}@127.0.0.1:5060>\r\nExpires: 3600\r\n\
             Content-Length: 0\r\n\r\n"
        );
        let register = Bytes::from(register);
        let results = flatten(q.stack.process_message(&register, bob(), None).await);
        assert!(responded(&results, 200).is_some(), "{results:?}");

        let msg = invite(&q, "stir-phone@test", "alice", &[pai(asserted)]);
        let results = place(&q, &msg).await;
        let (inv, dest) = forwarded(&results, &Method::Invite).expect("INVITE to the phone");
        assert_eq!(dest, bob(), "routed to the registration");
        let headers = caller_headers(inv).join("\n");
        assert!(!headers.contains(PASSED), "{headers}");
        assert_eq!(headers.contains(FAILED), marked, "{policy:?}: {headers}");
    }
}
