//! An SDP body crosses the SBC re-anchored on the SBC's media address, or
//! not at all.
//!
//! RFC 8866 §5 and §9 define one form of a line; bodies also arrive with
//! tabs, repeated blanks, bare LF endings and upper-case letters. Every path
//! that relays SDP must leave none of the sender's addresses and ports in
//! the body on the other leg, whatever the form, and refuse a body it cannot
//! re-anchor without changing the call.
//!
//! NIST 800-53 Rev5: SC-7, SC-24, SI-10, AU-2.

use super::super::media_security::{Refusal, reanchored};
use super::dialog_binding::TeardownMedia;
use super::*;
use proto_b2bua::media_policy::MediaPolicyViolation;
use proto_b2bua::{MediaAddress, SdpRewriteError};

/// Media address and ports of the caller; not used by its signalling.
const CALLER: Peer = Peer {
    ip: "10.20.30.41",
    port: 4007,
};
/// Media address and ports of the callee.
const CALLEE: Peer = Peer {
    ip: "10.20.30.42",
    port: 5007,
};
const DTLS: &str = "UDP/TLS/RTP/SAVP";
const FINGERPRINT: &str = "sha-384 11:12:13:14:15:16:17:18:19:1A:1B:1C:1D:1E:1F:20:21:22:23:24:25:26:27:28:29:2A:2B:2C:2D:2E:2F:30:31:32:33:34:35:36:37:38:39:3A:3B:3C:3D:3E:3F:40";

struct Peer {
    ip: &'static str,
    port: u16,
}

impl Peer {
    /// A body in none of the forms RFC 8866 §9 writes, but readable: LF
    /// endings, tabs, repeated and trailing blanks, blanks after `=`,
    /// upper-case `C=` and `A=`.
    fn sloppy(&self, proto: &str, setup: &str) -> String {
        let (ip, port, rtcp) = (self.ip, self.port, self.port + 1);
        let keying = if proto == DTLS {
            format!("a=setup:{setup}\na=fingerprint:{FINGERPRINT}\n")
        } else {
            String::new()
        };
        format!(
            "v=0\no=- 1 1 IN IP4 192.0.2.250\ns=-\nC= IN  IP4\t{ip} \nt=0 0\n\
             m=audio\t{port}  {proto}\t0 \nc=IN\tIP4  {ip}\n{keying}\
             A=candidate:1 1 UDP 1 {ip} {port} typ host\n\
             a= rtcp:{rtcp} IN IP4 {ip}\na=sendrecv\n"
        )
    }

    /// `sloppy` with its media-level `c=` line indented: not an SDP line.
    fn indented(&self, proto: &str, setup: &str) -> String {
        self.sloppy(proto, setup).replace("\nc=IN", "\n c=IN")
    }

    /// `sloppy` with an m-line that lists no format.
    fn formatless(&self, proto: &str, setup: &str) -> String {
        self.sloppy(proto, setup).replace("\t0 \n", "\n")
    }

    /// `body` (as relayed) is anchored on local port `port` and holds
    /// nothing of this peer. The `o=` line is not the rewriter's.
    #[track_caller]
    fn assert_absent_from(&self, body: Option<&Bytes>, port: u16) {
        let body = String::from_utf8_lossy(body.expect("relayed SDP")).to_string();
        for line in body.lines().filter(|l| !l.starts_with("o=")) {
            let lower = line.to_ascii_lowercase();
            for mark in [
                self.ip.to_string(),
                self.port.to_string(),
                (self.port + 1).to_string(),
                "candidate".to_string(),
                "rtcp:".to_string(),
            ] {
                assert!(!lower.contains(&mark), "{mark} in {line:?} of {body:?}");
            }
        }
        assert!(
            body.lines()
                .any(|l| l.starts_with(&format!("m=audio {port} "))
                    || l.starts_with(&format!("m=image {port} "))),
            "anchored on port {port}: {body:?}"
        );
    }
}

/// UDP trunk stack with a media controller that logs what reaches the relay.
async fn anchoring_stack() -> (SipStack, Arc<RecordingMedia>) {
    let media = Arc::new(RecordingMedia::default());
    let mut stack = trunk_stack_protos(["udp", "udp"]).await;
    stack.set_media_pipeline(Arc::clone(&media) as _);
    (stack, media)
}

async fn send(stack: &SipStack, msg: &Bytes, source: SbcSocketAddr) -> Vec<ProcessResult> {
    flatten(stack.process_message(msg, source, None).await)
}

async fn invite(stack: &SipStack, user: &str, call_id: &str, sdp: &str) -> Vec<ProcessResult> {
    let msg = caller_request("INVITE", user, call_id, 1, None, Some(sdp));
    send(stack, &msg, alice()).await
}

/// A call placed with a sloppy offer; returns the B-leg INVITE.
async fn placed(call_id: &str) -> (SipStack, Arc<RecordingMedia>, SipRequest) {
    let (stack, media) = anchoring_stack().await;
    let results = invite(&stack, DIALED, call_id, &CALLER.sloppy(DTLS, "actpass")).await;
    let (inv, dest) = forwarded(&results, &Method::Invite).expect("B-leg INVITE");
    assert_eq!(dest, t1());
    let inv = inv.clone();
    (stack, media, inv)
}

/// [`placed`], answered (tag `bobtag`) and ACKed.
async fn answered_call(call_id: &str) -> (SipStack, Arc<RecordingMedia>, SipRequest) {
    let (stack, media, inv) = Box::pin(placed(call_id)).await;
    let sdp = CALLEE.sloppy(DTLS, "active");
    let results = send(
        &stack,
        &response_to(&inv, 200, Some("bobtag"), Some(&sdp)),
        t1(),
    )
    .await;
    assert!(responded(&results, 200).is_some(), "{results:?}");
    let ack = caller_request("ACK", DIALED, call_id, 1, Some("bobtag"), None);
    let ack = String::from_utf8_lossy(&ack).replace("z9hG4bK-", "z9hG4bK-ack-");
    send(&stack, &Bytes::from(ack), alice()).await;
    assert!(stack.pending_2xx.read().await.is_empty(), "caller ACKed");
    media.take();
    (stack, media, inv)
}

fn in_dialog(method: &str, call_id: &str, cseq: u32, sdp: &str) -> Bytes {
    caller_request(method, DIALED, call_id, cseq, Some("bobtag"), Some(sdp))
}

/// Denied decisions audited under a `media_security:` policy.
fn denials(events: &[uc_audit::AuditEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            uc_audit::AuditEvent::AuthorizationDecision(d)
                if !d.granted && d.policy.starts_with("media_security:") =>
            {
                Some(d.policy.clone())
            }
            _ => None,
        })
        .collect()
}

/// Makes the SBC's own media address of every call unusable.
async fn break_local_media_address(stack: &SipStack) {
    for record in stack.call_correlation.write().await.addresses.values_mut() {
        record.media_a_leg_ip = "not an address".to_string();
        record.media_b_leg_ip = "not an address".to_string();
    }
}

// ── Every relayed body is re-anchored ──

#[tokio::test]
async fn initial_offer_crosses_only_reanchored() {
    let (_stack, _media, inv) = Box::pin(placed("anchor-offer@test")).await;
    CALLER.assert_absent_from(inv.body.as_ref(), 20_002);
}

#[tokio::test]
async fn emergency_offer_crosses_only_reanchored() {
    let (stack, _media) = anchoring_stack().await;
    let offer = CALLER.sloppy("RTP/AVP", "");
    let results = invite(&stack, "911", "anchor-911@test", &offer).await;
    let (inv, _) = forwarded(&results, &Method::Invite).expect("emergency INVITE routed");
    CALLER.assert_absent_from(inv.body.as_ref(), 20_002);
}

#[tokio::test]
async fn early_answer_crosses_only_reanchored() {
    let (stack, _media, inv) = Box::pin(placed("anchor-183@test")).await;
    let sdp = CALLEE.sloppy(DTLS, "active");
    let msg = response_to(&inv, 183, Some("bobtag"), Some(&sdp));
    let results = send(&stack, &msg, t1()).await;
    let (resp, dest) = responded(&results, 183).expect("183 to the caller");
    assert_eq!(dest, alice());
    CALLEE.assert_absent_from(resp.body.as_ref(), 20_000);
}

#[tokio::test]
async fn answer_crosses_only_reanchored_and_starts_the_relay() {
    let (stack, media, inv) = Box::pin(placed("anchor-200@test")).await;
    let sdp = CALLEE.sloppy(DTLS, "active");
    let msg = response_to(&inv, 200, Some("bobtag"), Some(&sdp));
    let results = send(&stack, &msg, t1()).await;
    let (resp, _) = responded(&results, 200).expect("200 to the caller");
    CALLEE.assert_absent_from(resp.body.as_ref(), 20_000);
    let log = media.take();
    assert!(log.contains(&"start".to_string()), "{log:?}");
    // The relay learned the addresses the bodies really hold.
    assert!(
        log.contains(&format!("remote b {}:{}", CALLEE.ip, CALLEE.port)),
        "{log:?}"
    );
}

#[tokio::test]
async fn reinvite_offer_and_answer_cross_only_reanchored() {
    let (stack, media, _inv) = Box::pin(answered_call("anchor-re@test")).await;
    let msg = in_dialog(
        "INVITE",
        "anchor-re@test",
        2,
        &CALLER.sloppy(DTLS, "actpass"),
    );
    let results = send(&stack, &msg, alice()).await;
    let (reinv, dest) = forwarded(&results, &Method::Invite).expect("re-INVITE relayed");
    CALLER.assert_absent_from(reinv.body.as_ref(), 20_002);
    let reinv = reinv.clone();
    media.take();
    let sdp = CALLEE.sloppy(DTLS, "active");
    let results = send(&stack, &response_to(&reinv, 200, None, Some(&sdp)), dest).await;
    let (ok, _) = responded(&results, 200).expect("200 to the caller");
    CALLEE.assert_absent_from(ok.body.as_ref(), 20_000);
}

/// UPDATE, PRACK and INFO share one relay path, and so do their responses.
#[tokio::test]
async fn relayed_request_and_its_answer_cross_only_reanchored() {
    let (stack, _media, _inv) = Box::pin(answered_call("anchor-upd@test")).await;
    let msg = in_dialog(
        "UPDATE",
        "anchor-upd@test",
        2,
        &CALLER.sloppy(DTLS, "actpass"),
    );
    let results = send(&stack, &msg, alice()).await;
    let (update, dest) = forwarded(&results, &Method::Update).expect("UPDATE relayed");
    CALLER.assert_absent_from(update.body.as_ref(), 20_002);
    let update = update.clone();
    let sdp = CALLEE.sloppy(DTLS, "active");
    let results = send(&stack, &response_to(&update, 200, None, Some(&sdp)), dest).await;
    let (ok, _) = responded(&results, 200).expect("200 to the caller");
    CALLEE.assert_absent_from(ok.body.as_ref(), 20_000);
}

fn sloppy_t38(peer: &Peer) -> String {
    let (ip, port) = (peer.ip, peer.port);
    format!(
        "v=0\no=- 1 2 IN IP4 192.0.2.250\ns=-\nC=IN\tIP4  {ip}\nt=0 0\nm=audio 0 RTP/AVP 0\n\
         m=image\t{port}  udptl t38\na=T38FaxVersion:0\na=T38MaxBitRate:14400\n\
         a=T38FaxUdpEC:t38UDPRedundancy\nA=candidate:1 1 UDP 1 {ip} {port} typ host\n"
    )
}

#[tokio::test]
async fn t38_offer_and_answer_cross_only_reanchored() {
    let (stack, _b_invite, media) = Box::pin(t38_call(t38_enabled())).await;
    let msg = alice_request("INVITE", 2, Some("bobtag"), Some(&sloppy_t38(&CALLER)));
    let results = send(&stack, &msg, alice()).await;
    let (reinv, _) = forwarded(&results, &Method::Invite).expect("T.38 offer relayed");
    CALLER.assert_absent_from(reinv.body.as_ref(), 20_002);
    let msg = response_to(reinv, 200, None, Some(&sloppy_t38(&CALLEE)));
    let results = send(&stack, &msg, bob()).await;
    let (ok, _) = responded(&results, 200).expect("T.38 answer relayed");
    CALLEE.assert_absent_from(ok.body.as_ref(), 20_000);
    let log = media.take();
    assert!(log.contains(&"kind Image".to_string()), "{log:?}");
}

// ── A body that cannot be re-anchored is refused ──

/// Refused before routing, for an emergency call too: no B-leg INVITE,
/// nothing kept, one denied decision against the sender.
#[tokio::test]
async fn unreadable_offer_is_refused_with_488_and_leaves_nothing() {
    for (i, (user, sdp)) in [
        (DIALED, CALLER.indented(DTLS, "actpass")),
        (DIALED, CALLER.formatless(DTLS, "actpass")),
        ("911", CALLER.indented("RTP/AVP", "")),
        ("911", CALLER.formatless("RTP/AVP", "")),
    ]
    .iter()
    .enumerate()
    {
        let (stack, _media) = anchoring_stack().await;
        let capture = uc_audit::capture::start();
        let results = invite(&stack, user, &format!("refuse-{i}@test"), sdp).await;
        assert!(
            forwarded(&results, &Method::Invite).is_none(),
            "{results:?}"
        );
        let (resp, _) = responded(&results, 488).expect("488 to the caller");
        let warning = resp.headers.get_value(&HeaderName::Warning).unwrap();
        assert!(!warning.contains(CALLER.ip), "{warning}");
        assert_eq!(
            denials(&capture.events()),
            vec!["media_security:malformed_sdp".to_string()]
        );
        assert!(stack.in_flight_invites.read().await.is_empty());
        assert_all_released(&stack).await;
    }
}

#[tokio::test]
async fn unreadable_early_answer_ends_the_call_without_relaying_it() {
    let (stack, media, inv) = Box::pin(placed("refuse-183@test")).await;
    media.take();
    let sdp = CALLEE.indented(DTLS, "active");
    let msg = response_to(&inv, 183, Some("bobtag"), Some(&sdp));
    let results = send(&stack, &msg, t1()).await;
    assert!(responded(&results, 183).is_none(), "{results:?}");
    assert!(responded(&results, 488).is_some(), "{results:?}");
    assert!(
        forwarded(&results, &Method::Cancel).is_some(),
        "{results:?}"
    );
    assert_eq!(media.take(), Vec::<String>::new(), "relay untouched");
    assert_all_released(&stack).await;
}

#[tokio::test]
async fn unreadable_answer_ends_the_call_without_starting_a_relay() {
    let (stack, media, inv) = Box::pin(placed("refuse-200@test")).await;
    media.take();
    let sdp = CALLEE.formatless(DTLS, "active");
    let msg = response_to(&inv, 200, Some("bobtag"), Some(&sdp));
    let results = send(&stack, &msg, t1()).await;
    assert!(responded(&results, 200).is_none(), "{results:?}");
    assert!(responded(&results, 488).is_some(), "{results:?}");
    assert!(forwarded(&results, &Method::Bye).is_some(), "{results:?}");
    assert_eq!(media.take(), Vec::<String>::new(), "relay untouched");
    assert_all_released(&stack).await;
}

/// RFC 3261 §14.2: a refused offer changes nothing, the call goes on.
#[tokio::test]
async fn unreadable_in_dialog_offer_is_refused_and_the_call_goes_on() {
    let (stack, media, _inv) = Box::pin(answered_call("refuse-re@test")).await;
    for (cseq, method) in [(2, "INVITE"), (3, "UPDATE")] {
        let msg = in_dialog(
            method,
            "refuse-re@test",
            cseq,
            &CALLER.indented(DTLS, "actpass"),
        );
        let results = send(&stack, &msg, alice()).await;
        assert!(responded(&results, 488).is_some(), "{method}: {results:?}");
        assert!(
            !results
                .iter()
                .any(|r| matches!(r, ProcessResult::Forward { .. })),
            "{method}: {results:?}"
        );
        assert_eq!(media.take(), Vec::<String>::new(), "relay untouched");
    }
    assert_eq!(stack.call_count().await, 1);
}

/// Media types are read with the same field separators as the media policy
/// and the rewriter: an answer cannot switch the stream to another type by
/// the blank it uses.
#[tokio::test]
async fn answer_media_type_is_checked_whatever_blank_separates_it() {
    for blank in [" ", "\t", "\u{a0}"] {
        let (mut stack, media) = anchoring_stack().await;
        stack.set_media_security_policy(&srtp_not_required());
        let results = invite(
            &stack,
            DIALED,
            "media-type@test",
            &CALLER.sloppy("RTP/AVP", ""),
        )
        .await;
        let (inv, dest) = forwarded(&results, &Method::Invite).expect("B-leg INVITE");
        let inv = inv.clone();
        media.take();
        let answer = format!(
            "v=0\r\no=- 2 2 IN IP4 192.0.2.250\r\ns=-\r\nc=IN IP4 {}\r\nt=0 0\r\n\
             m=image{blank}5007{blank}udptl{blank}t38\r\n",
            CALLEE.ip
        );
        let msg = response_to(&inv, 200, Some("bobtag"), Some(&answer));
        let results = send(&stack, &msg, dest).await;
        assert!(responded(&results, 200).is_none(), "{blank:?}: {results:?}");
        assert!(
            !media.take().contains(&"start".to_string()),
            "{blank:?}: no relay"
        );
        assert_all_released(&stack).await;
    }
}

// ── Paths beyond the plain call from the caller's side ──

/// An in-dialog request from the callee behind trunk `t1`.
fn callee_request(inv: &SipRequest, method: &str, cseq: u32, sdp: &str) -> Bytes {
    let msg = bob_request(inv, method, cseq, Some(sdp));
    Bytes::from(String::from_utf8_lossy(&msg).replace("127.0.0.1", "127.0.0.2"))
}

/// Counts what is left of a relay after a refusal.
#[track_caller]
fn assert_session_removed(media: &TeardownMedia, what: &str) {
    let creates = media.creates.load(Ordering::Relaxed);
    let removes = media.removes.load(Ordering::Relaxed);
    assert_eq!(creates, removes, "{what}: relay sessions made and removed");
    assert!(!media.running.load(Ordering::Relaxed), "{what}: relay runs");
}

/// The relay learns address and port of the active section, not of the last
/// `c=` line in the body (RFC 8866 §5.7).
#[tokio::test]
async fn relay_learns_the_address_of_the_active_section() {
    let answer = |setup: &str| {
        format!(
            "v=0\r\no=- 2 2 IN IP4 192.0.2.250\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n\
             m=audio 0 {DTLS} 0\r\nc=IN IP4 192.0.2.11\r\n\
             m=audio {port} {DTLS} 0\r\nc=IN IP4 {ip}\r\na=setup:{setup}\r\n\
             a=fingerprint:{FINGERPRINT}\r\n\
             m=video 0 {DTLS} 96\r\nc=IN IP4 192.0.2.12\r\n",
            ip = CALLEE.ip,
            port = CALLEE.port,
        )
    };
    let (stack, media) = anchoring_stack().await;
    let offer = answer("actpass");
    let results = invite(&stack, DIALED, "sections@test", &offer).await;
    let (inv, _) = forwarded(&results, &Method::Invite).expect("B-leg INVITE");
    let body = String::from_utf8_lossy(inv.body.as_ref().unwrap()).to_string();
    assert!(!body.contains("c=IN IP4 192.0.2.1"), "{body}");
    let remote = format!("{}:{}", CALLEE.ip, CALLEE.port);
    assert_eq!(media.take(), vec![format!("remote a {remote}")]);
    let msg = response_to(inv, 200, Some("bobtag"), Some(&answer("active")));
    let results = send(&stack, &msg, t1()).await;
    assert!(responded(&results, 200).is_some(), "{results:?}");
    let log = media.take();
    assert!(log.contains(&format!("remote b {remote}")), "{log:?}");
}

/// The offer goes to the next trunk re-anchored as well.
#[tokio::test]
async fn failover_offer_crosses_only_reanchored() {
    let (stack, _media, inv) = Box::pin(placed("anchor-failover@test")).await;
    let results = send(&stack, &response_to(&inv, 503, Some("x"), None), t1()).await;
    let (retry, dest) = forwarded(&results, &Method::Invite).expect("failover INVITE");
    assert_eq!(dest, t2());
    CALLER.assert_absent_from(retry.body.as_ref(), 20_002);
    let msg = response_to(
        retry,
        200,
        Some("bobtag"),
        Some(&CALLEE.sloppy(DTLS, "active")),
    );
    let results = send(&stack, &msg, t2()).await;
    let (ok, _) = responded(&results, 200).expect("200 to the caller");
    CALLEE.assert_absent_from(ok.body.as_ref(), 20_000);
}

/// An emergency call's answers follow the same two rules.
#[tokio::test]
async fn emergency_answers_cross_reanchored_or_end_the_call() {
    for status in [183, 200] {
        for readable in [true, false] {
            let (stack, _media) = anchoring_stack().await;
            let offer = CALLER.sloppy("RTP/AVP", "");
            let results = invite(&stack, "911", "answer-911@test", &offer).await;
            let (inv, dest) = forwarded(&results, &Method::Invite).expect("emergency INVITE");
            let answer = if readable {
                CALLEE.sloppy("RTP/AVP", "")
            } else {
                CALLEE.indented("RTP/AVP", "")
            };
            let msg = response_to(inv, status, Some("bobtag"), Some(&answer));
            let results = send(&stack, &msg, dest).await;
            if readable {
                let (resp, _) = responded(&results, status).expect("answer relayed");
                CALLEE.assert_absent_from(resp.body.as_ref(), 20_000);
            } else {
                assert!(responded(&results, status).is_none(), "{results:?}");
                assert!(responded(&results, 488).is_some(), "{results:?}");
                assert_all_released(&stack).await;
            }
        }
    }
}

/// The callee's own re-INVITE and UPDATE, and the caller's answers to them.
#[tokio::test]
async fn callee_offers_and_their_answers_cross_only_reanchored() {
    for method in [Method::Invite, Method::Update] {
        let (stack, _media, inv) = Box::pin(answered_call("anchor-callee@test")).await;
        let msg = callee_request(&inv, method.as_str(), 7, &CALLEE.sloppy(DTLS, "actpass"));
        let results = send(&stack, &msg, t1()).await;
        let (relayed, dest) = forwarded(&results, &method).expect("callee offer relayed");
        assert_eq!(dest, alice());
        CALLEE.assert_absent_from(relayed.body.as_ref(), 20_000);
        let answer = CALLER.sloppy(DTLS, "active");
        let msg = response_to(relayed, 200, None, Some(&answer));
        let results = send(&stack, &msg, alice()).await;
        let (ok, dest) = responded(&results, 200).expect("200 to the callee");
        assert_eq!(dest, t1());
        CALLER.assert_absent_from(ok.body.as_ref(), 20_002);
    }
}

/// Without SDP in the INVITE the 2xx holds the offer (RFC 3261 §13.2.1).
#[tokio::test]
async fn late_offer_crosses_reanchored_or_ends_the_call() {
    for readable in [true, false] {
        let mut stack = trunk_stack_protos(["udp", "udp"]).await;
        // A delayed offer needs `media.srtp.required = false`.
        stack.set_media_security_policy(&srtp_not_required());
        let media = Arc::new(TeardownMedia::default());
        stack.set_media_pipeline(Arc::clone(&media) as _);
        let msg = caller_request("INVITE", DIALED, "late-offer@test", 1, None, None);
        let results = send(&stack, &msg, alice()).await;
        let (inv, dest) = forwarded(&results, &Method::Invite).expect("B-leg INVITE");
        let offer = if readable {
            CALLEE.sloppy("RTP/AVP", "")
        } else {
            CALLEE.formatless("RTP/AVP", "")
        };
        let msg = response_to(inv, 200, Some("bobtag"), Some(&offer));
        let results = send(&stack, &msg, dest).await;
        if readable {
            let (ok, _) = responded(&results, 200).expect("200 to the caller");
            CALLEE.assert_absent_from(ok.body.as_ref(), 20_000);
        } else {
            assert!(responded(&results, 488).is_some(), "{results:?}");
            assert!(forwarded(&results, &Method::Ack).is_some(), "{results:?}");
            assert!(forwarded(&results, &Method::Bye).is_some(), "{results:?}");
            assert_all_released(&stack).await;
            assert_session_removed(&media, "late offer");
        }
    }
}

/// A fax stream offered in the INVITE itself, and its answer.
#[tokio::test]
async fn t38_in_the_initial_invite_crosses_only_reanchored() {
    let (mut stack, media) = anchoring_stack().await;
    stack.set_t38_config(t38_enabled());
    stack.set_media_security_policy(&srtp_not_required());
    let results = invite(&stack, DIALED, "t38-first@test", &sloppy_t38(&CALLER)).await;
    let (inv, dest) = forwarded(&results, &Method::Invite).expect("B-leg INVITE");
    CALLER.assert_absent_from(inv.body.as_ref(), 20_002);
    let msg = response_to(inv, 200, Some("bobtag"), Some(&sloppy_t38(&CALLEE)));
    let results = send(&stack, &msg, dest).await;
    let (ok, _) = responded(&results, 200).expect("200 to the caller");
    CALLEE.assert_absent_from(ok.body.as_ref(), 20_000);
    let log = media.take();
    assert!(log.contains(&"kind Image".to_string()), "{log:?}");
}

/// `sloppy_t38` in the two forms that are refused.
fn unreadable_t38(peer: &Peer) -> [String; 2] {
    let body = sloppy_t38(peer);
    [
        body.replace("\nm=image", "\n m=image"),
        body.replace("udptl t38", "udptl"),
    ]
}

/// RFC 3261 §14.2: the audio call goes on as it was.
#[tokio::test]
async fn unreadable_t38_offer_leaves_the_audio_call_unchanged() {
    let (stack, _b_invite, media) = Box::pin(t38_call(t38_enabled())).await;
    for (cseq, sdp) in (2..).zip(unreadable_t38(&CALLER)) {
        let msg = alice_request("INVITE", cseq, Some("bobtag"), Some(&sdp));
        let results = send(&stack, &msg, alice()).await;
        assert!(responded(&results, 488).is_some(), "{results:?}");
        assert!(
            forwarded(&results, &Method::Invite).is_none(),
            "{results:?}"
        );
        assert_eq!(media.take(), Vec::<String>::new(), "relay untouched");
    }
    assert_eq!(stack.t38_counters().active(), 0);
    assert_eq!(stack.call_count().await, 1);
    // A readable offer is relayed afterwards: no transaction is left over.
    let msg = alice_request("INVITE", 9, Some("bobtag"), Some(&sloppy_t38(&CALLER)));
    let results = send(&stack, &msg, alice()).await;
    assert!(
        forwarded(&results, &Method::Invite).is_some(),
        "{results:?}"
    );
}

#[tokio::test]
async fn unreadable_t38_answer_ends_the_call_without_switching() {
    for answer in unreadable_t38(&CALLEE) {
        let (stack, _b_invite, media) = Box::pin(t38_call(t38_enabled())).await;
        let msg = alice_request("INVITE", 2, Some("bobtag"), Some(&sloppy_t38(&CALLER)));
        let results = send(&stack, &msg, alice()).await;
        let (reinv, dest) = forwarded(&results, &Method::Invite).expect("T.38 offer relayed");
        media.take();
        let msg = response_to(reinv, 200, None, Some(&answer));
        let results = send(&stack, &msg, dest).await;
        assert!(responded(&results, 200).is_none(), "{results:?}");
        assert!(responded(&results, 488).is_some(), "{results:?}");
        assert!(forwarded(&results, &Method::Ack).is_some(), "{results:?}");
        assert!(forwarded(&results, &Method::Bye).is_some(), "{results:?}");
        assert_eq!(media.take(), Vec::<String>::new(), "relay untouched");
        assert_eq!(stack.t38_counters().active(), 0);
        assert_eq!(stack.call_count().await, 0);
    }
}

// ── Nothing is left after a refusal ──

/// The far side has accepted by then, so the call ends (RFC 3261 §15).
#[tokio::test]
async fn unreadable_in_dialog_answer_ends_the_call_and_leaves_nothing() {
    for method in [Method::Invite, Method::Update] {
        for answer in [
            CALLEE.indented(DTLS, "active"),
            CALLEE.formatless(DTLS, "active"),
        ] {
            let mut stack = trunk_stack_protos(["udp", "udp"]).await;
            let media = Arc::new(TeardownMedia::default());
            stack.set_media_pipeline(Arc::clone(&media) as _);
            let call_id = "refuse-answer@test";
            let offer = CALLER.sloppy(DTLS, "actpass");
            let results = invite(&stack, DIALED, call_id, &offer).await;
            let (inv, _) = forwarded(&results, &Method::Invite).expect("B-leg INVITE");
            let good = CALLEE.sloppy(DTLS, "active");
            let msg = response_to(inv, 200, Some("bobtag"), Some(&good));
            assert!(responded(&send(&stack, &msg, t1()).await, 200).is_some());
            let ack = caller_request("ACK", DIALED, call_id, 1, Some("bobtag"), None);
            let ack = String::from_utf8_lossy(&ack).replace("z9hG4bK-", "z9hG4bK-ack-");
            send(&stack, &Bytes::from(ack), alice()).await;

            let msg = in_dialog(method.as_str(), call_id, 2, &offer);
            let results = send(&stack, &msg, alice()).await;
            let (relayed, dest) = forwarded(&results, &method).expect("offer relayed");
            media.inner.take();
            let capture = uc_audit::capture::start();
            let msg = response_to(relayed, 200, None, Some(&answer));
            let results = send(&stack, &msg, dest).await;
            let what = format!("{method}: {results:?}");
            assert!(responded(&results, 200).is_none(), "{what}");
            assert!(responded(&results, 488).is_some(), "{what}");
            assert_eq!(
                forwarded(&results, &Method::Ack).is_some(),
                method == Method::Invite,
                "{what}"
            );
            let byes: Vec<_> = results
                .iter()
                .filter_map(|r| match r {
                    ProcessResult::Forward {
                        message: SipMessage::Request(req),
                        destination,
                        ..
                    } if req.method == Method::Bye => Some(*destination),
                    _ => None,
                })
                .collect();
            assert_eq!(byes.len(), 2, "BYE on both legs, {what}");
            assert!(byes.contains(&alice()) && byes.contains(&t1()), "{what}");
            assert_eq!(
                denials(&capture.events()),
                vec!["media_security:malformed_sdp".to_string()]
            );
            assert_eq!(media.inner.take(), Vec::<String>::new(), "relay unmoved");
            assert_session_removed(&media, &what);
            assert_all_released(&stack).await;
        }
    }
}

/// The trunk has one slot. After each refusal it is free again: the next
/// call goes out on the same trunk, not on the second one.
#[tokio::test]
async fn refusal_frees_the_trunk_the_relay_and_the_invite() {
    let media = Arc::new(TeardownMedia::default());
    let config = SipStackConfig::default();
    let mut stack = trunk_stack_full(config, 1, ("none", ""), None, ["udp", "udp"]).await;
    stack.set_media_pipeline(Arc::clone(&media) as _);
    let good = CALLER.sloppy(DTLS, "actpass");

    for (i, sdp) in [
        CALLER.indented(DTLS, "actpass"),
        CALLER.formatless(DTLS, "actpass"),
    ]
    .iter()
    .enumerate()
    {
        let results = invite(&stack, DIALED, &format!("slot-offer-{i}@test"), sdp).await;
        assert!(responded(&results, 488).is_some(), "{results:?}");
        assert!(stack.in_flight_invites.read().await.is_empty());
        assert_session_removed(&media, "offer");
    }
    let unreadable = [
        CALLEE.indented(DTLS, "active"),
        CALLEE.formatless(DTLS, "active"),
    ];
    for status in [183, 200] {
        for (i, answer) in unreadable.iter().enumerate() {
            let call_id = format!("slot-{status}-{i}@test");
            let results = invite(&stack, DIALED, &call_id, &good).await;
            let (inv, dest) = forwarded(&results, &Method::Invite).expect("B-leg INVITE");
            assert_eq!(dest, t1(), "the slot was free");
            let msg = response_to(inv, status, Some("bobtag"), Some(answer));
            let results = send(&stack, &msg, dest).await;
            assert!(responded(&results, 488).is_some(), "{results:?}");
            assert!(stack.in_flight_invites.read().await.is_empty());
            assert_session_removed(&media, &call_id);
            assert_all_released(&stack).await;
        }
    }
}

/// Without a relay the ports are the stack's own.
#[tokio::test]
async fn refusal_gives_bare_ports_back() {
    let stack = trunk_stack_protos(["udp", "udp"]).await;
    let bad = CALLER.formatless(DTLS, "actpass");
    let results = invite(&stack, DIALED, "bare-offer@test", &bad).await;
    assert!(responded(&results, 488).is_some(), "{results:?}");
    assert!(stack.allocated_ports.lock().unwrap().is_empty());
    for status in [183, 200] {
        let good = CALLER.sloppy(DTLS, "actpass");
        let call_id = format!("bare-{status}@test");
        let results = invite(&stack, DIALED, &call_id, &good).await;
        let (inv, dest) = forwarded(&results, &Method::Invite).expect("B-leg INVITE");
        assert!(!stack.allocated_ports.lock().unwrap().is_empty());
        let bad = CALLEE.indented(DTLS, "active");
        let msg = response_to(inv, status, Some("bobtag"), Some(&bad));
        let results = send(&stack, &msg, dest).await;
        assert!(responded(&results, 488).is_some(), "{results:?}");
        assert!(stack.allocated_ports.lock().unwrap().is_empty(), "{status}");
        assert_all_released(&stack).await;
    }
}

/// The refusal does not depend on `media.srtp.required`.
#[tokio::test]
async fn unreadable_offer_is_refused_when_srtp_is_optional() {
    for sdp in [
        CALLER.indented("RTP/AVP", ""),
        CALLER.formatless("RTP/AVP", ""),
    ] {
        let (mut stack, media) = anchoring_stack().await;
        stack.set_media_security_policy(&srtp_not_required());
        let results = invite(&stack, DIALED, "optional@test", &sdp).await;
        assert!(responded(&results, 488).is_some(), "{results:?}");
        assert!(
            forwarded(&results, &Method::Invite).is_none(),
            "{results:?}"
        );
        assert_eq!(media.take(), Vec::<String>::new());
        assert_all_released(&stack).await;
    }
}

// ── Streams the relay cannot carry (RFC 4975, RFC 8124) ──

/// A body with cleartext audio of `peer` and, before or after it, a stream
/// the relay cannot carry, with one attribute of its own.
fn with_uri_stream(peer: &Peer, uri_first: bool, media: &str, attribute: &str) -> String {
    let (ip, port) = (peer.ip, peer.port);
    let audio = format!("m=audio {port} RTP/AVP 0\r\nc=IN IP4 {ip}\r\na=sendrecv\r\n");
    let other = format!("{media}\r\nc=IN IP4 {ip}\r\na=setup:actpass\r\n{attribute}\r\n");
    let head = "v=0\r\no=- 1 1 IN IP4 192.0.2.250\r\ns=-\r\nt=0 0\r\n";
    if uri_first {
        format!("{head}{other}{audio}")
    } else {
        format!("{head}{audio}{other}")
    }
}

const MSRP: [&str; 2] = [
    "m=message 7394 TCP/MSRP *",
    "a=path:msrp://10.20.30.43:7394/s1;tcp",
];
const BFCP: [&str; 2] = [
    "m=application 7395 TCP/WSS/BFCP *",
    "a=websocket-uri:wss://peer.example.net:7395/bfcp",
];

/// RFC 8124 §4.2: the offer of a client names no URI, only the transport.
const BFCP_CLIENT: [&str; 2] = ["m=application 9 TCP/WSS/BFCP *", "a=connection:new"];
const MSRP_WITHOUT_PATH: [&str; 2] = ["m=message 7394 TCP/TLS/MSRP *", "a=accept-types:*"];
const NOT_RELAYED: [[&str; 2]; 4] = [MSRP, BFCP, BFCP_CLIENT, MSRP_WITHOUT_PATH];

/// The m-lines of a relayed body.
fn media_lines(body: Option<&Bytes>) -> Vec<String> {
    String::from_utf8_lossy(body.expect("relayed SDP"))
        .lines()
        .filter(|l| l.starts_with("m="))
        .map(str::to_string)
        .collect()
}

/// RFC 3264 §5.1, §6, §8.2: such a stream is declined with port 0, the audio
/// beside it goes on, and the relay learns the address of the audio.
#[tokio::test]
async fn stream_with_its_own_uri_is_declined_and_the_call_goes_on() {
    for [media_line, attribute] in NOT_RELAYED {
        for uri_first in [false, true] {
            let (mut stack, media) = anchoring_stack().await;
            stack.set_media_security_policy(&srtp_not_required());
            let offer = with_uri_stream(&CALLER, uri_first, media_line, attribute);
            let results = invite(&stack, DIALED, "uri-stream@test", &offer).await;
            let (inv, _) = forwarded(&results, &Method::Invite).expect("B-leg INVITE");
            CALLER.assert_absent_from(inv.body.as_ref(), 20_002);
            let relayed = String::from_utf8_lossy(inv.body.as_ref().unwrap()).to_string();
            assert!(!relayed.contains("a=path"), "{relayed}");
            assert!(!relayed.contains("a=websocket-uri"), "{relayed}");
            let mut lines = media_lines(inv.body.as_ref());
            if uri_first {
                lines.reverse();
            }
            assert_eq!(lines[0], "m=audio 20002 RTP/AVP 0");
            let fields: Vec<&str> = lines[1].split(' ').collect();
            assert_eq!(fields[1], "0", "{lines:?}");
            assert_eq!(
                media.take(),
                vec![format!("remote a {}:{}", CALLER.ip, CALLER.port)]
            );

            // The callee declines the stream too; the caller sees that.
            let mut answer = with_uri_stream(&CALLEE, uri_first, media_line, "a=inactive");
            answer = answer.replace(media_line, &lines[1]);
            let msg = response_to(inv, 200, Some("bobtag"), Some(&answer));
            let results = send(&stack, &msg, t1()).await;
            let (ok, _) = responded(&results, 200).expect("200 to the caller");
            let mut answered = media_lines(ok.body.as_ref());
            if uri_first {
                answered.reverse();
            }
            assert_eq!(answered, ["m=audio 20000 RTP/AVP 0", lines[1].as_str()]);
            assert!(media.take().contains(&"start".to_string()));
        }
    }
}

/// An offer of nothing but such a stream leaves no stream to relay: 488 for
/// an unsupported protocol, and nothing of the call is left. The trunk has
/// one slot, and the next call gets it.
#[tokio::test]
async fn offer_without_a_stream_to_relay_is_refused_and_leaves_nothing() {
    let media = Arc::new(TeardownMedia::default());
    let config = SipStackConfig::default();
    let mut stack = trunk_stack_full(config, 1, ("none", ""), None, ["udp", "udp"]).await;
    stack.set_media_pipeline(Arc::clone(&media) as _);
    stack.set_media_security_policy(&srtp_not_required());
    for (i, [media_line, attribute]) in NOT_RELAYED.into_iter().enumerate() {
        let audio_off = format!("m=audio 0 RTP/AVP 0\r\n{media_line}");
        for (j, lines) in [media_line, &audio_off].into_iter().enumerate() {
            let offer = format!(
                "v=0\r\no=- 1 1 IN IP4 192.0.2.250\r\ns=-\r\nc=IN IP4 10.20.30.41\r\n\
                 t=0 0\r\n{lines}\r\n{attribute}\r\n"
            );
            let capture = uc_audit::capture::start();
            let call_id = format!("uri-only-{i}-{j}@test");
            let results = invite(&stack, DIALED, &call_id, &offer).await;
            assert!(
                forwarded(&results, &Method::Invite).is_none(),
                "{results:?}"
            );
            let (resp, _) = responded(&results, 488).expect("488 to the caller");
            let warning = resp.headers.get_value(&HeaderName::Warning).unwrap();
            assert!(warning.starts_with("302 "), "{warning}");
            assert_eq!(
                denials(&capture.events()),
                vec!["media_security:unsupported_protocol".to_string()]
            );
            assert!(stack.in_flight_invites.read().await.is_empty());
            assert_session_removed(&media, &call_id);
            assert_all_released(&stack).await;
        }
    }
    let results = invite(&stack, DIALED, "after@test", ALICE_SDP).await;
    let (_, dest) = forwarded(&results, &Method::Invite).expect("B-leg INVITE");
    assert_eq!(dest, t1(), "the slot was free");
}

/// Without a relay the bare port is given back as well.
#[tokio::test]
async fn offer_without_a_stream_to_relay_gives_its_bare_port_back() {
    let mut stack = trunk_stack_protos(["udp", "udp"]).await;
    stack.set_media_security_policy(&srtp_not_required());
    let offer = format!(
        "v=0\r\no=- 1 1 IN IP4 192.0.2.250\r\ns=-\r\nc=IN IP4 10.20.30.41\r\nt=0 0\r\n{}\r\n{}\r\n",
        MSRP[0], MSRP[1]
    );
    let results = invite(&stack, DIALED, "uri-bare@test", &offer).await;
    assert!(responded(&results, 488).is_some(), "{results:?}");
    assert!(stack.allocated_ports.lock().unwrap().is_empty());
    assert_all_released(&stack).await;
}

/// A re-INVITE that would leave no stream to relay gets 488 and the call
/// stays as it was (RFC 3261 §14.2); one that adds such a stream beside the
/// audio is relayed with it declined.
#[tokio::test]
async fn reinvite_with_such_a_stream_follows_the_same_rules() {
    let (mut stack, media, _inv) = Box::pin(answered_call("uri-re@test")).await;
    stack.set_media_security_policy(&srtp_not_required());
    let both = with_uri_stream(&CALLER, false, MSRP[0], MSRP[1]);
    let audio = format!("m=audio {} RTP", CALLER.port);
    let only = both.replace(&audio, "m=audio 0 RTP");
    let msg = in_dialog("INVITE", "uri-re@test", 2, &only);
    let results = send(&stack, &msg, alice()).await;
    assert!(responded(&results, 488).is_some(), "{results:?}");
    assert!(
        forwarded(&results, &Method::Invite).is_none(),
        "{results:?}"
    );
    assert_eq!(media.take(), Vec::<String>::new(), "relay untouched");
    assert_eq!(stack.call_count().await, 1);

    let msg = in_dialog("INVITE", "uri-re@test", 3, &both);
    let results = send(&stack, &msg, alice()).await;
    let (reinv, _) = forwarded(&results, &Method::Invite).expect("re-INVITE relayed");
    assert_eq!(
        media_lines(reinv.body.as_ref()),
        ["m=audio 20002 RTP/AVP 0", "m=message 0 TCP/MSRP *"]
    );
}

/// An answer that keeps only such a stream ends the call before any relay
/// starts, early or final.
#[tokio::test]
async fn answer_without_a_stream_to_relay_ends_the_call() {
    for (status, ends_with) in [(183, Method::Cancel), (200, Method::Bye)] {
        let (mut stack, media) = anchoring_stack().await;
        stack.set_media_security_policy(&srtp_not_required());
        let offer = with_uri_stream(&CALLER, false, MSRP[0], "a=inactive");
        let results = invite(&stack, DIALED, "uri-answer@test", &offer).await;
        let (inv, _) = forwarded(&results, &Method::Invite).expect("B-leg INVITE");
        media.take();
        let audio = format!("m=audio {} RTP", CALLEE.port);
        let answer = with_uri_stream(&CALLEE, false, MSRP[0], MSRP[1]);
        let answer = answer.replace(&audio, "m=audio 0 RTP");
        let msg = response_to(inv, status, Some("bobtag"), Some(&answer));
        let results = send(&stack, &msg, t1()).await;
        assert!(responded(&results, status).is_none(), "{results:?}");
        assert!(responded(&results, 488).is_some(), "{results:?}");
        assert!(forwarded(&results, &ends_with).is_some(), "{results:?}");
        assert!(!media.take().contains(&"start".to_string()));
        assert_all_released(&stack).await;
    }
}

/// The audited `media_security:` decisions, each with whether it is granted.
fn decisions(events: &[uc_audit::AuditEvent]) -> Vec<(bool, String)> {
    events
        .iter()
        .filter_map(|e| match e {
            uc_audit::AuditEvent::AuthorizationDecision(d)
                if d.policy.starts_with("media_security:") =>
            {
                Some((d.granted, d.policy.clone()))
            }
            _ => None,
        })
        .collect()
}

/// An emergency call follows the same rules: its audio goes on, and an offer
/// without a stream to relay is refused. The exemption from
/// `media.srtp.required` is on the audit trail only for the call that goes
/// on.
#[tokio::test]
async fn emergency_offer_with_such_a_stream_follows_the_same_rules() {
    let (stack, _media) = anchoring_stack().await;
    let both = with_uri_stream(&CALLER, true, MSRP[0], MSRP[1]);
    let capture = uc_audit::capture::start();
    let results = invite(&stack, "911", "uri-911@test", &both).await;
    let (inv, _) = forwarded(&results, &Method::Invite).expect("emergency INVITE routed");
    assert_eq!(
        media_lines(inv.body.as_ref()),
        ["m=message 0 TCP/MSRP *", "m=audio 20002 RTP/AVP 0"]
    );
    let granted = (true, "media_security:emergency_cleartext".to_string());
    assert_eq!(decisions(&capture.events()), [granted]);
    drop(capture);
    let audio = format!("m=audio {} RTP", CALLER.port);
    let only = both.replace(&audio, "m=audio 0 RTP");
    let capture = uc_audit::capture::start();
    let results = invite(&stack, "911", "uri-911-only@test", &only).await;
    assert!(responded(&results, 488).is_some(), "{results:?}");
    let denied = (false, "media_security:unsupported_protocol".to_string());
    assert_eq!(decisions(&capture.events()), [denied]);
}

/// Where [`capture_log`] writes.
#[derive(Clone, Default)]
struct LogBuffer(Arc<std::sync::Mutex<Vec<u8>>>);

impl LogBuffer {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
    }
}

impl std::io::Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Collects the warnings and errors this thread logs while the guards live.
///
/// `tracing` caches for each log statement whether any subscriber wants it.
/// While it knows of one subscriber only, it asks the thread that comes to
/// the statement first, which may be another test's. The second subscriber
/// makes it ask all of them.
fn capture_log() -> (LogBuffer, impl Sized) {
    let log = LogBuffer::default();
    let sink = log.clone();
    let second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::new());
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::WARN)
        .with_ansi(false)
        .with_writer(move || sink.clone())
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    (log, (guard, second))
}

/// RFC 5939: SRTP offered only as a capability of a cleartext stream. The
/// capability attributes do not cross, so the actual configuration is the
/// one negotiated (RFC 5939 §3.6.2). One warning says how many were removed,
/// without any SDP content (NIST 800-53 Rev5: SI-11).
#[tokio::test]
async fn srtp_capabilities_do_not_cross() {
    let (mut stack, _media) = anchoring_stack().await;
    stack.set_media_security_policy(&srtp_not_required());
    let offer = format!(
        "v=0\r\no=- 1 1 IN IP4 192.0.2.250\r\ns=-\r\nc=IN IP4 {}\r\nt=0 0\r\n\
         m=audio {} RTP/AVP 0\r\na=tcap:1 {DTLS}\r\na=acap:1 fingerprint:{FINGERPRINT}\r\n\
         a=acap:2 setup:actpass\r\na=pcfg:1 t=1 a=1,2\r\n",
        CALLER.ip, CALLER.port
    );
    let (log, _guards) = capture_log();
    let results = invite(&stack, DIALED, "acap@test", &offer).await;
    let (inv, _) = forwarded(&results, &Method::Invite).expect("B-leg INVITE");
    CALLER.assert_absent_from(inv.body.as_ref(), 20_002);
    let body = String::from_utf8_lossy(inv.body.as_ref().unwrap()).to_string();
    assert!(!body.contains("acap"), "{body}");
    assert!(!body.contains("11:12:13"), "{body}");
    // The answer has no capabilities, so the call logs no second warning.
    let answer = CALLEE.sloppy("RTP/AVP", "");
    let msg = response_to(inv, 200, Some("bobtag"), Some(&answer));
    let results = send(&stack, &msg, t1()).await;
    assert!(responded(&results, 200).is_some(), "{results:?}");

    let log = log.text();
    let warnings: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("SDP capability attributes"))
        .collect();
    assert_eq!(warnings.len(), 1, "{log}");
    assert!(warnings[0].contains("WARN"), "{log}");
    assert!(warnings[0].contains("removed=2"), "{log}");
    assert!(warnings[0].contains("acap@test"), "{log}");
    for content in ["11:12:13", "sha-384", "actpass", "acap:", "a=", CALLER.ip] {
        assert!(!log.contains(content), "{content}: {log}");
    }
}

// ── The SBC's own media address is unusable ──

/// The peer's body is good, the SBC's address is not: 500 without a
/// `Warning`, and no decision audited against the peer.
#[track_caller]
fn assert_local_fault(results: &[ProcessResult], events: &[uc_audit::AuditEvent]) {
    let (resp, dest) = responded(results, 500).expect("500 to the caller");
    assert_eq!(dest, alice());
    assert!(!resp.headers.contains(&HeaderName::Warning));
    assert_eq!(denials(events), Vec::<String>::new());
}

#[tokio::test]
async fn unusable_local_address_fails_answers_without_blaming_the_peer() {
    for status in [183, 200] {
        let (stack, media, inv) = Box::pin(placed("local-answer@test")).await;
        media.take();
        break_local_media_address(&stack).await;
        let capture = uc_audit::capture::start();
        let sdp = CALLEE.sloppy(DTLS, "active");
        let msg = response_to(&inv, status, Some("bobtag"), Some(&sdp));
        let results = send(&stack, &msg, t1()).await;
        assert!(responded(&results, status).is_none(), "{results:?}");
        assert_local_fault(&results, &capture.events());
        assert_eq!(media.take(), Vec::<String>::new(), "relay untouched");
        assert_all_released(&stack).await;
    }
}

/// Without a relay the answer gets a port of its own, which goes back.
#[tokio::test]
async fn failed_answer_gives_its_port_back() {
    for status in [183, 200] {
        let stack = trunk_stack_protos(["udp", "udp"]).await;
        let offer = CALLER.sloppy(DTLS, "actpass");
        let results = invite(&stack, DIALED, "local-port@test", &offer).await;
        let inv = forwarded(&results, &Method::Invite)
            .expect("B-leg INVITE")
            .0
            .clone();
        break_local_media_address(&stack).await;
        let sdp = CALLEE.sloppy(DTLS, "active");
        let msg = response_to(&inv, status, Some("bobtag"), Some(&sdp));
        let results = send(&stack, &msg, t1()).await;
        assert!(responded(&results, 500).is_some(), "{results:?}");
        assert!(stack.allocated_ports.lock().unwrap().is_empty());
        assert_all_released(&stack).await;
    }
}

#[tokio::test]
async fn unusable_local_address_fails_in_dialog_offers_without_a_change() {
    let (stack, media, _inv) = Box::pin(answered_call("local-offer@test")).await;
    break_local_media_address(&stack).await;
    for (cseq, method) in [(2, "INVITE"), (3, "UPDATE")] {
        let capture = uc_audit::capture::start();
        let msg = in_dialog(
            method,
            "local-offer@test",
            cseq,
            &CALLER.sloppy(DTLS, "actpass"),
        );
        let results = send(&stack, &msg, alice()).await;
        assert_local_fault(&results, &capture.events());
        assert_eq!(media.take(), Vec::<String>::new(), "{method}");
    }
    assert_eq!(stack.call_count().await, 1);
}

/// The far side has accepted by then, so the call ends (RFC 3261 §14.1,
/// §15); the relay is not moved first.
#[tokio::test]
async fn unusable_local_address_ends_the_call_on_an_in_dialog_answer() {
    for t38 in [false, true] {
        let (stack, _b_invite, media) = Box::pin(t38_call(t38_enabled())).await;
        let (offer, answer) = if t38 {
            (sloppy_t38(&CALLER), sloppy_t38(&CALLEE))
        } else {
            (CALLER.sloppy("RTP/AVP", ""), CALLEE.sloppy("RTP/AVP", ""))
        };
        let msg = alice_request("INVITE", 2, Some("bobtag"), Some(&offer));
        let results = send(&stack, &msg, alice()).await;
        let reinv = forwarded(&results, &Method::Invite)
            .expect("offer")
            .0
            .clone();
        media.take();
        break_local_media_address(&stack).await;
        let capture = uc_audit::capture::start();
        let msg = response_to(&reinv, 200, None, Some(&answer));
        let results = send(&stack, &msg, bob()).await;
        assert!(responded(&results, 200).is_none(), "{results:?}");
        assert_local_fault(&results, &capture.events());
        assert!(forwarded(&results, &Method::Ack).is_some(), "{results:?}");
        assert!(forwarded(&results, &Method::Bye).is_some(), "{results:?}");
        assert_eq!(media.take(), Vec::<String>::new(), "relay untouched");
        assert_eq!(stack.t38_counters().active(), 0);
        assert_eq!(stack.call_count().await, 0);
    }
}

/// The CDR and the audit trail tell the peer's fault from the SBC's own.
#[tokio::test]
async fn refused_answer_is_recorded_with_its_cause() {
    use uc_audit::event::TerminationReason;
    use uc_cdr::ReleaseCause;
    for status in [183, 200] {
        for local_fault in [false, true] {
            let (stack, cdr) = cdr_stack().await;
            let offer = CALLER.sloppy(DTLS, "actpass");
            let results = invite(&stack, DIALED, "cause@test", &offer).await;
            let (inv, dest) = forwarded(&results, &Method::Invite).expect("B-leg INVITE");
            let (answer, code, cause, ended) = if local_fault {
                break_local_media_address(&stack).await;
                let good = CALLEE.sloppy(DTLS, "active");
                let failed = TerminationReason::Failed;
                (good, 500, ReleaseCause::MediaFailure, failed)
            } else {
                let bad = CALLEE.indented(DTLS, "active");
                let policy = TerminationReason::PolicyTerminated;
                (bad, 488, ReleaseCause::PolicyDenied, policy)
            };
            let capture = uc_audit::capture::start();
            let msg = response_to(inv, status, Some("bobtag"), Some(&answer));
            let results = send(&stack, &msg, dest).await;
            assert!(responded(&results, code).is_some(), "{results:?}");
            let reasons: Vec<_> = capture
                .events()
                .into_iter()
                .filter_map(|e| match e {
                    uc_audit::AuditEvent::CallTerminated(t) => Some(t.reason),
                    _ => None,
                })
                .collect();
            assert_eq!(reasons, vec![ended], "{status}");
            let record = one_cdr(&cdr);
            assert_eq!(record.final_sip_status, code, "{status}");
            assert_eq!(record.release_cause, cause, "{status}");
        }
    }
}

/// One mapping from the rewriter's errors to the refusal.
#[test]
fn rewrite_errors_map_to_one_refusal() {
    assert_eq!(reanchored(Ok("v=0".to_string())), Ok("v=0".to_string()));
    for e in [
        SdpRewriteError::MalformedLine,
        SdpRewriteError::MalformedMediaLine,
        SdpRewriteError::StreamNotFound,
    ] {
        let refusal = reanchored(Err(e)).unwrap_err();
        assert_eq!(
            refusal,
            Refusal::Policy(MediaPolicyViolation::MalformedSdp),
            "{e}"
        );
        assert_eq!(refusal.status(), StatusCode::NOT_ACCEPTABLE_HERE);
        assert_eq!(
            refusal.violation(),
            Some(MediaPolicyViolation::MalformedSdp)
        );
    }
    let unsupported = MediaPolicyViolation::UnsupportedProtocol { index: 0 };
    let refusal = reanchored(Err(SdpRewriteError::NoRelayableStream)).unwrap_err();
    assert_eq!(refusal, Refusal::Policy(unsupported));
    let rewriter = SdpRewriter::new(proto_b2bua::B2buaMode::MediaRelay);
    let e = rewriter
        .rewrite_reinvite(ALICE_SDP, &MediaAddress::new("not an address", 4000))
        .unwrap_err();
    assert_eq!(e, SdpRewriteError::InvalidLocalAddress);
    let refusal = reanchored(Err(e)).unwrap_err();
    assert_eq!(refusal, Refusal::LocalAddress);
    let why = "refused by media security policy";
    assert_eq!(Refusal::Policy(unsupported).why(why), why);
    assert!(refusal.why(why).contains("local media address"));
    assert_eq!(refusal.status(), StatusCode::SERVER_INTERNAL_ERROR);
    assert_eq!(refusal.violation(), None);
}
