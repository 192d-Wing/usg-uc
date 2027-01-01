//! The media policy and the SDP rewriter read a body the same way: a body
//! the policy accepts is anchored completely, any other body is refused by
//! both (RFC 8866 §5, §5.7, §5.14; RFC 3264 §6, §8).
//!
//! The checks on rewritten text use a reader of their own that is more
//! lenient than the crate's tokenizer: it ignores whitespace around the type
//! letter and the letter's case.
// NIST 800-53 Rev5: SC-7, AC-4, SI-10, SC-24.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use proptest::prelude::*;
use proto_b2bua::{
    B2buaMode, KeyingMode, LegContext, MediaAddress, MediaPolicyViolation, MediaSecurityPolicy,
    SdpRewriteError, SdpRewriter, SdpRole, StreamPreference, anchored_dtls, apply_media_security,
    extract_media_address, extract_media_address_for, select_anchored_stream,
};

const LOCAL_V4: &str = "192.0.2.200";
const LOCAL_V6: &str = "2001:db8:5bc::1";
const LOCAL_PORT: u16 = 20000;

/// Addresses and ports only the peer uses.
const PEER_MARKS: [&str; 7] = [
    "203.0.113.99",
    "198.51.100.7",
    "224.2.1.1",
    "2001:db8:bad::9",
    "peer.example.net",
    "40000",
    "40001",
];

/// Attributes that never cross an anchored leg.
const DROPPED: [&str; 15] = [
    "candidate",
    "remote-candidates",
    "end-of-candidates",
    "rtcp",
    "multicast-rtcp",
    "portmapping-req",
    "altc",
    "ccap",
    "visited-realm",
    "secondary-realm",
    "path",
    "websocket-uri",
    "source-filter",
    "acap",
    "alt",
];

const HEAD: &str = "v=0\r\no=- 1 1 IN IP4 198.51.100.7\r\ns=-\r\n";

fn local(address: &str) -> MediaAddress {
    MediaAddress::new(address, LOCAL_PORT)
}

/// Every anchored rewrite of `sdp`, by name.
fn rewrites(
    sdp: &str,
    local: &MediaAddress,
) -> Vec<(&'static str, Result<String, SdpRewriteError>)> {
    let relay = SdpRewriter::new(B2buaMode::MediaRelay);
    let mut out = vec![
        ("offer", relay.rewrite_offer_for_b_leg(sdp, local)),
        ("answer", relay.rewrite_answer_for_a_leg(sdp, local)),
        ("reinvite", relay.rewrite_reinvite(sdp, local)),
        ("hold", relay.rewrite_for_hold(sdp, local)),
        ("resume", relay.rewrite_for_resume(sdp, local)),
    ]
    .into_iter()
    .map(|(name, r)| (name, r.map(|r| r.rewritten)))
    .collect::<Vec<_>>();
    for prefer in [StreamPreference::Audio, StreamPreference::Image] {
        if let Some(stream) = select_anchored_stream(sdp, prefer) {
            let selected = SdpRewriter::rewrite_with_selection(sdp, local, &stream);
            out.push(("selection", selected));
        }
    }
    out
}

fn policy(sdp: &str) -> Result<String, MediaPolicyViolation> {
    let policy = MediaSecurityPolicy {
        mode: KeyingMode::Passthrough,
        require_srtp: false,
    };
    let legs = LegContext {
        from_confidential: true,
        to_confidential: true,
    };
    apply_media_security(sdp, SdpRole::Offer, &policy, &legs).map(|s| s.sdp.into_owned())
}

/// Type letter (lower case) and value of a line, whitespace ignored.
fn lenient(line: &str) -> Option<(char, &str)> {
    let mut chars = line.trim().chars();
    let letter = chars.next()?.to_ascii_lowercase();
    let value = chars.as_str().trim_start().strip_prefix('=')?;
    Some((letter, value.trim()))
}

/// Why `out` is not completely anchored on `local`, if it is not. The `o=`
/// line is not the rewriter's.
fn not_anchored(out: &str, local: &MediaAddress) -> Option<String> {
    let family = if local.address.contains(':') {
        "IP6"
    } else {
        "IP4"
    };
    let connection = format!("IN {family} {}", local.address);
    for line in out.lines() {
        let Some((letter, value)) = lenient(line) else {
            continue;
        };
        let name = value
            .split(|c: char| c == ':' || c.is_whitespace())
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let ok = match letter {
            'o' => continue,
            'c' => value == connection,
            'm' => matches!(value.split_whitespace().nth(1), Some("0" | "20000")),
            'a' => {
                !name.starts_with("ice-")
                    && !DROPPED.contains(&name.as_str())
                    && !value.to_ascii_lowercase().contains("inline:")
            }
            _ => true,
        };
        if !ok || PEER_MARKS.iter().any(|mark| line.contains(mark)) {
            return Some(format!("{line:?} in {out:?}"));
        }
    }
    None
}

/// Ports of the m-lines as "declined or not", in order.
fn declined(sdp: &str) -> Vec<bool> {
    sdp.lines()
        .filter_map(lenient)
        .filter(|(letter, _)| *letter == 'm')
        .map(|(_, v)| {
            let port = v.split_whitespace().nth(1).unwrap_or_default();
            port.split('/').next() == Some("0")
        })
        .collect()
}

/// Whether each media section has an MSRP or WebSocket transport, or an
/// `a=path` or `a=websocket-uri` line.
fn has_own_uri(sdp: &str) -> Vec<bool> {
    let mut sections = Vec::new();
    for (letter, value) in sdp.lines().filter_map(lenient) {
        let name = value.split(|c: char| c == ':' || c.is_whitespace()).next();
        let own_uri = name.is_some_and(|n| {
            n.eq_ignore_ascii_case("path") || n.eq_ignore_ascii_case("websocket-uri")
        });
        if letter == 'm' {
            let proto = value.split_whitespace().nth(2).unwrap_or_default();
            sections.push(["/MSRP", "/WS/", "/WSS/"].iter().any(|t| proto.contains(t)));
        } else if let Some(last) = sections.last_mut() {
            *last |= letter == 'a' && own_uri;
        }
    }
    sections
}

/// RFC 8866 §5, §5.14: whitespace before a type letter or its `=`, and an
/// m-line without a numeric port or a format, are malformed for the policy
/// and for every rewrite.
#[test]
fn malformed_lines_are_refused_by_policy_and_rewriter() {
    let good = "c=IN IP4 203.0.113.99\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n";
    assert!(policy(&format!("{HEAD}{good}")).is_ok());
    for (from, to) in [
        ("c=IN", " c=IN"),
        ("c=IN", "\tc=IN"),
        ("c=IN", "\u{b}c=IN"),
        ("c=IN", "\u{c}c=IN"),
        ("c=IN", "\u{85}c=IN"),
        ("c=IN", "\u{a0}c=IN"),
        ("c=IN", "c =IN"),
        ("c=IN", "c\t=IN"),
        ("m=audio", " m=audio"),
        ("m=audio", "m =audio"),
        (
            "m=audio 40000 RTP/AVP 0\r\n",
            "m=audio 40000 RTP/AVP 0\r\n a=candidate:1 1 UDP 1 203.0.113.99 40000 typ host\r\n",
        ),
        (
            "m=audio 40000 RTP/AVP 0\r\n",
            "m=audio 40000 RTP/AVP 0\r\n\ta=rtcp:40001 IN IP4 203.0.113.99\r\n",
        ),
        ("RTP/AVP 0", "RTP/AVP"),
        ("RTP/AVP 0", "RTP/AVP "),
        ("m=audio 40000 RTP/AVP 0", "m=audio 40000"),
        ("m=audio 40000 RTP/AVP 0", "m="),
        ("m=audio 40000 RTP/AVP 0", "m=audio 0 RTP/AVP"),
        ("40000", "+40000"),
        ("40000", "65536"),
        ("40000", "port"),
        ("IP4 203", "IP4\0 203"),
        ("t=0 0\r\n", "t=0 0\r"),
    ] {
        let sdp = format!("{HEAD}{}", good.replacen(from, to, 1));
        assert_eq!(
            policy(&sdp),
            Err(MediaPolicyViolation::MalformedSdp),
            "{sdp:?}"
        );
        for (path, out) in rewrites(&sdp, &local(LOCAL_V4)) {
            assert!(out.is_err(), "{path}: {sdp:?}");
        }
        assert!(extract_media_address(&sdp).is_none(), "{sdp:?}");
    }
}

/// Harmless variants are accepted, and the rewrite emits `m=` and `c=` in
/// canonical form with the anchored address and port.
#[test]
fn accepted_variants_are_rewritten_in_canonical_form() {
    let v4 = "c=IN IP4 192.0.2.200\r\n";
    for (line, want) in [
        // c= lines, whatever address form they hold.
        ("c=IN IP4 203.0.113.99", v4),
        ("c=IN\tIP4  203.0.113.99  ", v4),
        ("c= IN IP4 203.0.113.99", v4),
        ("C=IN IP4 203.0.113.99", v4),
        ("c=IN IP4 224.2.1.1/127/3", v4),
        ("c=IN IP4 peer.example.net", v4),
        ("c=IN IP6 2001:db8:bad::9", v4),
        ("c=203.0.113.99", v4),
        ("c=", v4),
        // m-lines: blanks, port count, several formats.
        ("m=audio 40000 RTP/AVP 0 8", "m=audio 20000 RTP/AVP 0 8\r\n"),
        ("m=audio\t40000 RTP/AVP 0", "m=audio 20000 RTP/AVP 0\r\n"),
        (
            "m=audio  40000\tRTP/AVP 0  8 ",
            "m=audio 20000 RTP/AVP 0 8\r\n",
        ),
        ("m= audio 40000 RTP/AVP 0", "m=audio 20000 RTP/AVP 0\r\n"),
        (
            "m=audio\u{a0}40000 RTP/AVP 0",
            "m=audio 20000 RTP/AVP 0\r\n",
        ),
        ("m=audio 40000/2 RTP/AVP 0", "m=audio 20000 RTP/AVP 0\r\n"),
        // A declined stream stays declined.
        ("m=video 0\tRTP/AVP 96", "m=video 0 RTP/AVP 96\r\n"),
        ("m=video 0/2 RTP/AVP 96", "m=video 0 RTP/AVP 96\r\n"),
        // Attributes: transport addresses are dropped, others kept.
        ("a= candidate:1 1 UDP 1 203.0.113.99 40000 typ host", ""),
        ("a=candidate\t1 1 UDP 1 203.0.113.99 40000 typ host", ""),
        ("A=Candidate:1 1 UDP 1 203.0.113.99 40000 typ host", ""),
        ("a=rtcp\u{a0}40001 IN IP4 203.0.113.99", ""),
        ("a= rtcp:40001", ""),
        ("a=multicast-rtcp:40001", ""),
        ("a=portmapping-req:40001 IN IP4 203.0.113.99", ""),
        ("a=altc:1 IP6 2001:db8:bad::9 40000", ""),
        ("A=AltC 2 IP4 203.0.113.99 40000", ""),
        ("a=ccap:1 IN IP4 203.0.113.99", ""),
        (
            "a=visited-realm:1 peer.example.net IN IP4 203.0.113.99 40000",
            "",
        ),
        (
            "a=secondary-realm:1 peer.example.net IN IP4 203.0.113.99 40000",
            "",
        ),
        ("a=source-filter: incl IN IP4 * 203.0.113.99", ""),
        // Attributes that wrap another attribute or line.
        (
            "a=acap:1 candidate:1 1 UDP 1 203.0.113.99 40000 typ host",
            "",
        ),
        ("a=acap:1 crypto:1 AES_CM_128_HMAC_SHA1_80 inline:AAAA", ""),
        ("a=alt:1:c=IN IP4 203.0.113.99", ""),
        ("a=cpar: a=altc:1 IP4 203.0.113.99 40000", ""),
        ("a=cpar:a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:AAAA", ""),
        ("a=cparmax: a=cpar: a=rtcp:40001", ""),
        ("a=cpar: c=IN IP4 203.0.113.99", ""),
        ("a=cpar:  a =rtcp:40001", ""),
        ("a=cpar a=rtcp:40001", ""),
        ("a=cpar: a=setup:actpass", ""),
        ("a=cpar: a=T38FaxVersion:0", "a=cpar: a=T38FaxVersion:0\r\n"),
        // RFC 3407 §3: a capability parameter is an `a=` or a `b=` line.
        ("a=cpar: b=AS:64", "a=cpar: b=AS:64\r\n"),
        ("a=cparmax:b=TIAS:64000", "a=cparmax:b=TIAS:64000\r\n"),
        ("a=cdsc: 1 image udptl t38", "a=cdsc: 1 image udptl t38\r\n"),
        // Not a transport address, though the name or value looks alike.
        ("a=pcfg:1 t=1 a=1", "a=pcfg:1 t=1 a=1\r\n"),
        ("a=label:10", "a=label:10\r\n"),
        ("a=rtcp-xr:voip-metrics", "a=rtcp-xr:voip-metrics\r\n"),
        ("a=rtcp-fb:* nack", "a=rtcp-fb:* nack\r\n"),
        ("a=rtcp-mux", "a=rtcp-mux\r\n"),
        ("A=ptime:20", "a=ptime:20\r\n"),
    ] {
        for eol in ["\r\n", "\n"] {
            let sdp = format!(
                "{HEAD}c=IN IP4 203.0.113.99\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n{line}{eol}"
            );
            let accepted = policy(&sdp);
            assert!(accepted.is_ok(), "{sdp:?}: {accepted:?}");
            let expect = format!("{HEAD}{v4}t=0 0\r\nm=audio 20000 RTP/AVP 0\r\n{want}");
            let out = SdpRewriter::new(B2buaMode::MediaRelay)
                .rewrite_offer_for_b_leg(&sdp, &local(LOCAL_V4))
                .ok()
                .map(|r| r.rewritten);
            assert_eq!(out.as_deref(), Some(expect.as_str()), "{line:?}");
        }
    }
}

/// The m-lines of `sdp`.
fn media_lines(sdp: &str) -> Vec<&str> {
    sdp.lines().filter(|l| l.starts_with("m=")).collect()
}

const AUDIO: &str = "m=audio 40000 RTP/AVP 0\r\na=ptime:20\r\n";

/// RFC 3264 §5.1, §6, §8.2: a stream whose peer is reached through a URI of
/// its own is declined in place, whether the attribute (RFC 4975 §8.2,
/// RFC 8124 §4) or only the transport says so. The streams beside it are as
/// without it, in offers and in answers.
#[test]
fn stream_with_its_own_uri_is_declined_in_place() {
    let v4 = "c=IN IP4 192.0.2.200\r\n";
    let audio = "m=audio 20000 RTP/AVP 0\r\na=ptime:20\r\n";
    for (media, attribute, declined) in [
        (
            "m=message 40001 TCP/MSRP *",
            "a=path:msrp://203.0.113.99:40001/s1;tcp\r\n",
            "m=message 0 TCP/MSRP *",
        ),
        (
            "m=message\t40001/2  TCP/TLS/MSRP *",
            "A= Path msrps://203.0.113.99:40001/s1;tcp\r\n",
            "m=message 0 TCP/TLS/MSRP *",
        ),
        (
            "m=application 40001 TCP/WSS/BFCP *",
            "a=websocket-uri:wss://peer.example.net/bfcp\r\n",
            "m=application 0 TCP/WSS/BFCP *",
        ),
        // RFC 8124 §4.2: the client names no URI.
        (
            "m=application 9 TCP/WSS/BFCP *",
            "",
            "m=application 0 TCP/WSS/BFCP *",
        ),
        (
            "m=application 9 tcp/ws/bfcp *",
            "",
            "m=application 0 tcp/ws/bfcp *",
        ),
        ("m=message 40001 TCP/MSRP *", "", "m=message 0 TCP/MSRP *"),
        // The attribute alone is enough.
        (
            "m=application 40001 TCP/BFCP *",
            "a=websocket-uri:wss://peer.example.net/bfcp\r\n",
            "m=application 0 TCP/BFCP *",
        ),
        // Already declined by its sender.
        (
            "m=message 0 TCP/MSRP *",
            "a=path:msrp://203.0.113.99:40001/s1;tcp\r\n",
            "m=message 0 TCP/MSRP *",
        ),
    ] {
        let section = format!("{media}\r\na=accept-types:*\r\n{attribute}a=sendrecv\r\n");
        let want = format!("{declined}\r\na=accept-types:*\r\na=sendrecv\r\n");
        for order in 0..3 {
            let arrange = |audio: &str, other: &str| match order {
                0 => format!("{audio}{other}"),
                1 => format!("{other}{audio}"),
                _ => format!("{other}{audio}{other}"),
            };
            let sdp = format!(
                "{HEAD}c=IN IP4 203.0.113.99\r\nt=0 0\r\n{}",
                arrange(AUDIO, &section)
            );
            assert!(policy(&sdp).is_ok(), "{sdp:?}");
            let expect = format!("{HEAD}{v4}t=0 0\r\n{}", arrange(audio, &want));
            for (path, out) in rewrites(&sdp, &local(LOCAL_V4)) {
                let out = out.unwrap_or_else(|e| panic!("{path}: {e}: {sdp:?}"));
                assert_eq!(not_anchored(&out, &local(LOCAL_V4)), None, "{path}");
                assert_eq!(media_lines(&out), media_lines(&expect), "{path}");
                if matches!(path, "offer" | "answer" | "reinvite" | "selection") {
                    assert_eq!(out, expect, "{path}");
                }
            }
        }
    }
}

/// The peer address the relay uses is one of a stream it carries.
#[test]
fn media_address_is_not_of_a_declined_uri_stream() {
    let fingerprint = ["AB"; 48].join(":");
    let audio = format!(
        "m=audio 4002 UDP/TLS/RTP/SAVP 0\r\nc=IN IP4 192.0.2.2\r\na=fingerprint:sha-384 {fingerprint}\r\n"
    );
    let other =
        "m=message 4000 TCP/MSRP *\r\nc=IN IP4 192.0.2.1\r\na=path:msrp://192.0.2.1:4000/s;tcp\r\n";
    let client = "m=application 9 TCP/WSS/BFCP *\r\nc=IN IP4 192.0.2.1\r\na=setup:active\r\n";
    for sdp in [
        format!("{HEAD}t=0 0\r\n{other}{audio}"),
        format!("{HEAD}t=0 0\r\n{audio}{other}"),
        format!("{HEAD}t=0 0\r\n{client}{audio}"),
        format!("{HEAD}t=0 0\r\n{audio}{client}"),
    ] {
        let relayed = extract_media_address(&sdp).unwrap();
        assert_eq!(
            (relayed.address.as_str(), relayed.port),
            ("192.0.2.2", 4002)
        );
        let index = anchored_dtls(&sdp).expect("the audio is read").index;
        let of_index = extract_media_address_for(&sdp, index).unwrap();
        assert_eq!(of_index.port, 4002);
    }
}

/// A body whose only active streams are such streams has nothing to relay:
/// refused, rather than sent on with every stream declined.
#[test]
fn body_without_a_stream_to_relay_is_refused() {
    let only = "m=message 40001 TCP/MSRP *\r\na=path:msrp://203.0.113.99:40001/s1;tcp\r\n";
    let client = "m=application 9 TCP/WSS/BFCP *\r\na=setup:active\r\n";
    let off = "m=audio 0 RTP/AVP 0\r\n";
    let conn = "c=IN IP4 203.0.113.99\r\nt=0 0\r\n";
    for media in [
        only.to_string(),
        format!("{off}{only}"),
        format!("{only}{off}"),
        format!("{only}{only}"),
        client.to_string(),
        format!("{off}{client}"),
        format!("{client}{only}"),
    ] {
        let sdp = format!("{HEAD}{conn}{media}");
        assert!(policy(&sdp).is_ok(), "{sdp:?}");
        for (path, out) in rewrites(&sdp, &local(LOCAL_V4)) {
            assert_eq!(out, Err(SdpRewriteError::NoRelayableStream), "{path}");
        }
    }
    // Nothing was active in the first place, or the attribute is of no
    // section: not refused.
    let declined = only.replace("40001 TCP", "0 TCP");
    for (media, want) in [
        (format!("{off}{declined}"), "0"),
        (declined, "0"),
        (AUDIO.to_string(), "20000"),
    ] {
        let sdp = format!("{HEAD}a=path:msrp://203.0.113.99:40001/s1;tcp\r\n{conn}{media}");
        for (path, out) in rewrites(&sdp, &local(LOCAL_V4)) {
            let out = out.unwrap_or_else(|e| panic!("{path}: {e}"));
            assert_eq!(not_anchored(&out, &local(LOCAL_V4)), None, "{path}");
            let port = media_lines(&out)[0].split(' ').nth(1);
            assert_eq!(port, Some(want), "{path}: {out:?}");
        }
    }
}

/// RFC 5939 §3.4.1, RFC 6064, RFC 3407 §3: keying offered in a capability
/// attribute is counted by the policy and removed by every rewrite. Only the
/// attributes that wrap keying are counted.
#[test]
fn wrapped_keying_is_counted_and_does_not_cross() {
    let fingerprint = format!("sha-384 {}", ["AB"; 48].join(":"));
    let audio = |attributes: &str| {
        format!(
            "{HEAD}c=IN IP4 203.0.113.99\r\nt=0 0\r\nm=audio 40000 RTP/AVP 0\r\n\
             a=tcap:1 UDP/TLS/RTP/SAVP\r\n{attributes}a=pcfg:1 t=1 a=1,2\r\n"
        )
    };
    let count = |sdp: &str| {
        let policy = MediaSecurityPolicy {
            mode: KeyingMode::Passthrough,
            require_srtp: false,
        };
        let legs = LegContext {
            from_confidential: false,
            to_confidential: false,
        };
        apply_media_security(sdp, SdpRole::Offer, &policy, &legs)
            .expect("accepted")
            .capability_keying
    };
    for (attributes, counted) in [
        (
            format!("a=acap:1 fingerprint:{fingerprint}\r\na=acap:2 setup:actpass\r\n"),
            2,
        ),
        (
            "A=ACAP:1  Crypto:1 AEAD_AES_256_GCM inline:AAAA\r\n".into(),
            1,
        ),
        ("a=acap:1\tkey-mgmt:mikey AAAA\r\n".into(), 1),
        ("a=alt:1:a=crypto:1 X inline:AAAA\r\n".into(), 1),
        ("a=cpar: a=crypto:1 X inline:AAAA\r\n".into(), 1),
        ("a=cparmin:a=fingerprint:sha-384 AB\r\n".into(), 1),
        ("a=acap:1 ptime:20\r\na=acap:2\r\na=acap:\r\n".into(), 0),
        ("a=alt:1:c=IN IP4 203.0.113.99\r\na=alt:1\r\n".into(), 0),
        ("a=cpar: b=AS:64\r\n".into(), 0),
        (String::new(), 0),
    ] {
        let sdp = audio(&attributes);
        assert_eq!(count(&sdp), counted, "{attributes:?}");
        for (path, out) in rewrites(&sdp, &local(LOCAL_V4)) {
            let out = out.unwrap_or_else(|e| panic!("{path}: {e}"));
            assert_eq!(not_anchored(&out, &local(LOCAL_V4)), None, "{path}");
            assert!(!out.to_ascii_lowercase().contains("acap"), "{path}");
            assert!(!out.contains("AB:AB"), "{path}: {out:?}");
        }
    }
    // Beside keying the policy strips by itself, and at session level.
    let body = audio("a=acap:1 setup:actpass\r\na=crypto:1 X inline:AAAA\r\n");
    let body = body.replace("t=0 0\r\n", "t=0 0\r\na=acap:3 key-mgmt:mikey AAAA\r\n");
    let body = format!("{body}m=video 0 RTP/SAVP 96\r\na=crypto:1 X inline:AAAA\r\n");
    let body = body.replacen("a=crypto:1 X inline:AAAA\r\n", "", 1);
    assert_eq!(count(&body), 2);
}

/// `proto-sdp` ignores upper-case type letters. A body it parses must have
/// the m-lines the tokenizer sees, so `M=` is refused there; `C=` and `A=`
/// do not change the count.
#[test]
fn upper_case_media_line_is_refused_when_proto_sdp_reads_the_body() {
    let sdp = |head: &str, media: &str| {
        format!(
            "{head}C=IN IP4 203.0.113.99\r\nt=0 0\r\n{media}=audio 40000 RTP/AVP 0\r\nA=rtcp:40001\r\n"
        )
    };
    assert_eq!(
        policy(&sdp(HEAD, "M")),
        Err(MediaPolicyViolation::MalformedSdp)
    );
    // Accepted with `m=`, or when `proto-sdp` refuses the body (no `o=`).
    for body in [sdp(HEAD, "m"), sdp("v=0\r\n", "M")] {
        assert!(policy(&body).is_ok(), "{body:?}");
        for (path, out) in rewrites(&body, &local(LOCAL_V4)) {
            let out = out.unwrap_or_else(|e| panic!("{path}: {e}"));
            assert_eq!(not_anchored(&out, &local(LOCAL_V4)), None, "{path}");
            assert!(out.contains("m=audio 20000 RTP/AVP 0\r\n"), "{path}");
        }
    }
}

/// Every `c=` line is replaced: session level, several in one section, and
/// in a declined section.
#[test]
fn every_connection_line_is_anchored() {
    let sdp = format!(
        "{HEAD}c=IN IP6 2001:db8:bad::9\r\nt=0 0\r\n\
         m=audio 40000 RTP/AVP 0\r\nc=IN IP4 224.2.1.1/127\r\nc=IN IP4 203.0.113.99\r\n\
         m=video 0 RTP/AVP 96\r\nc=IN\tIP4 198.51.100.7\r\n"
    );
    for address in [LOCAL_V4, LOCAL_V6] {
        for (path, out) in rewrites(&sdp, &local(address)) {
            let out = out.unwrap_or_else(|e| panic!("{path}: {e}"));
            assert_eq!(not_anchored(&out, &local(address)), None, "{path}");
            assert_eq!(out.matches("c=IN ").count(), 4, "{path}");
        }
    }
}

/// Hold and resume read direction attributes with the same tokenizer.
#[test]
fn hold_and_resume_read_sloppy_direction_attributes() {
    let sdp = format!(
        "{HEAD}t=0 0\r\nm=audio 40000 RTP/AVP 0\r\nc=IN IP4 203.0.113.99\r\nA=SendRecv \r\n"
    );
    let of = |sdp: &str, path: &str| {
        rewrites(sdp, &local(LOCAL_V4))
            .into_iter()
            .find(|(name, _)| *name == path)
            .unwrap()
            .1
            .unwrap()
    };
    let held = of(&sdp, "hold");
    assert!(held.ends_with("192.0.2.200\r\na=sendonly\r\n"), "{held:?}");
    assert!(of(&held, "resume").ends_with("a=sendrecv\r\n"));
    // No direction attribute: one is added after the media-level c= line.
    let bare = sdp.replace("A=SendRecv \r\n", "a=ptime:20\r\n");
    let held = of(&bare, "hold");
    assert!(held.ends_with("a=sendonly\r\na=ptime:20\r\n"), "{held:?}");
}

/// RFC 8866 §5.7: address and port come from the same media section, with
/// the session-level `c=` as the default.
#[test]
fn media_address_and_port_come_from_one_section() {
    let address =
        |media: &str| extract_media_address(&format!("{HEAD}{media}")).map(|m| (m.address, m.port));
    let is = |address: &str, port| Some((address.to_string(), port));
    // Each section has its own c=.
    let two = "t=0 0\r\nm=audio 4000 RTP/AVP 0\r\nc=IN IP4 192.0.2.1\r\n\
               m=video 4002 RTP/AVP 96\r\nc=IN IP4 192.0.2.2\r\n";
    assert_eq!(address(two), is("192.0.2.1", 4000));
    // Session-level default, although a later section has its own c=.
    let fallback = "c=IN IP6 2001:db8::1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\n\
                    m=video 0 RTP/AVP 96\r\nc=IN IP4 0.0.0.0\r\n";
    assert_eq!(address(fallback), is("2001:db8::1", 4000));
    // The media-level c= overrides the session-level one.
    let both = "c=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000/2 RTP/AVP 0\r\nc=IN\tIP4 192.0.2.3\r\n";
    assert_eq!(address(both), is("192.0.2.3", 4000));
    // A declined first stream is not the relayed one.
    let declined_first = "t=0 0\r\nm=video 0 RTP/AVP 96\r\nc=IN IP4 192.0.2.1\r\n\
                          m=audio 4000 RTP/AVP 0\r\nc=IN IP4 192.0.2.2\r\n";
    assert_eq!(address(declined_first), is("192.0.2.2", 4000));
    // Every stream declined: the first one, with port 0.
    let all_declined =
        "c=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 0 RTP/AVP 0\r\nm=video 0 RTP/AVP 96\r\n";
    assert_eq!(address(all_declined), is("192.0.2.1", 0));
}

/// Without a usable address for the relayed stream there is none; an
/// address of another section does not stand in.
#[test]
fn no_media_address_without_a_usable_stream() {
    for media in [
        "t=0 0\r\n",
        "c=IN IP4 192.0.2.1\r\nt=0 0\r\n",
        "t=0 0\r\nm=audio 4000 RTP/AVP 0\r\n",
        "t=0 0\r\nm=audio 4000 RTP/AVP 0\r\nm=video 4002 RTP/AVP 96\r\nc=IN IP4 192.0.2.2\r\n",
        "c=IN IP4 192.0.2.1\r\nt=0 0\r\nm=audio 4000 RTP/AVP 0\r\nc=IN IP4\r\n",
    ] {
        let sdp = format!("{HEAD}{media}");
        assert_eq!(extract_media_address(&sdp).map(|m| m.port), None, "{sdp:?}");
    }
    assert!(extract_media_address_for(HEAD, 0).is_none());
}

/// The relay takes the peer address of the stream whose DTLS attributes it
/// uses.
#[test]
fn media_address_is_of_the_stream_anchored_dtls_reads() {
    let fingerprint = ["AB"; 48].join(":");
    let sdp = format!(
        "{HEAD}c=IN IP4 192.0.2.1\r\nt=0 0\r\nm=image 4000 udptl t38\r\n\
         m=audio 4002 UDP/TLS/RTP/SAVP 0\r\nc=IN IP4 192.0.2.2\r\na=fingerprint:sha-384 {fingerprint}\r\n"
    );
    let index = anchored_dtls(&sdp).unwrap().index;
    let of_index = extract_media_address_for(&sdp, index).unwrap();
    let relayed = extract_media_address(&sdp).unwrap();
    assert_eq!(
        (relayed.address.as_str(), relayed.port),
        ("192.0.2.2", 4002)
    );
    assert_eq!(
        (of_index.address, of_index.port),
        (relayed.address, relayed.port)
    );
}

/// Mostly nothing, sometimes a blank where RFC 8866 §5 allows none.
fn rare_blank() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        60 => Just(""),
        1 => Just(" "),
        1 => Just("\t"),
        1 => Just("\u{b}"),
        1 => Just("\u{a0}"),
    ]
}

fn separator() -> impl Strategy<Value = &'static str> {
    prop_oneof![6 => Just(" "), 1 => Just("\t"), 1 => Just("  "), 1 => Just("\u{a0}")]
}

fn connection() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("c=IN IP4 203.0.113.99"),
        Just("c=IN IP4 224.2.1.1/127/3"),
        Just("c=IN IP6 2001:db8:bad::9"),
        Just("c=IN IP4 peer.example.net"),
        Just("c=IN 198.51.100.7"),
    ]
}

fn media() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        8 => Just("m=audio 40000 RTP/AVP 0 8"),
        4 => Just("m=audio 40000/2 RTP/AVP 0"),
        4 => Just("m=video 40001 RTP/AVP 96"),
        4 => Just("m=video 0 RTP/AVP 96"),
        4 => Just("m=image 40000 udptl t38"),
        1 => Just("m=message 40002 TCP/MSRP *"),
        1 => Just("m=application 9 TCP/WSS/BFCP *"),
        1 => Just("m=audio 40000 RTP/AVP"),
        1 => Just("m=audio 40000x RTP/AVP 0"),
    ]
}

fn attribute() -> impl Strategy<Value = &'static str> {
    prop_oneof![
        Just("a=candidate:1 1 UDP 2130706431 203.0.113.99 40000 typ host"),
        Just("a=candidate 1 1 UDP 2130706431 203.0.113.99 40000 typ host"),
        Just("a=remote-candidates:1 203.0.113.99 40000"),
        Just("a=end-of-candidates"),
        Just("a=ice-ufrag:abcd"),
        Just("a=rtcp:40001 IN IP4 203.0.113.99"),
        Just("a=rtcp 40001"),
        Just("a=multicast-rtcp:40001"),
        Just("a=portmapping-req:40001 IN IP4 203.0.113.99"),
        Just("a=altc:1 IP6 2001:db8:bad::9 40000"),
        Just("a=altc 1 IP4 203.0.113.99 40000"),
        Just("a=ccap:1 IN IP4 203.0.113.99"),
        Just("a=visited-realm:1 peer.example.net IN IP4 203.0.113.99 40000"),
        Just("a=path:msrp://203.0.113.99:40000/s1;tcp"),
        Just("a=websocket-uri:wss://peer.example.net/bfcp"),
        Just("a=source-filter: incl IN IP4 * 203.0.113.99"),
        Just("a=acap:1 crypto:1 AES_CM_128_HMAC_SHA1_80 inline:AAAA"),
        Just("a=alt:1:c=IN IP4 203.0.113.99"),
        Just("a=cpar: a=candidate:1 1 UDP 1 203.0.113.99 40000 typ host"),
        Just("a=cpar: a=T38FaxVersion:0"),
        Just("a=rtcp-mux"),
        Just("a=recvonly"),
        Just("a=sendrecv"),
    ]
}

/// `line` with other blanks, letter case and line ending.
fn sloppy(line: impl Strategy<Value = &'static str>) -> impl Strategy<Value = String> {
    (
        line,
        (rare_blank(), rare_blank()),
        prop_oneof![4 => Just(""), 1 => Just(" "), 1 => Just("\t")],
        separator(),
        prop_oneof![4 => Just(""), 1 => Just("  "), 1 => Just("\t")],
        prop::bool::weighted(0.1),
        prop_oneof![3 => Just("\r\n"), 1 => Just("\n")],
    )
        .prop_map(|(line, (indent, before), after, sep, tail, upper, eol)| {
            let (letter, value) = line.split_once('=').unwrap();
            let letter = if upper {
                letter.to_ascii_uppercase()
            } else {
                letter.to_string()
            };
            let value = value.replace(' ', sep);
            format!("{indent}{letter}{before}={after}{value}{tail}{eol}")
        })
}

fn body() -> impl Strategy<Value = String> {
    let detail =
        || prop::collection::vec(prop_oneof![sloppy(connection()), sloppy(attribute())], 0..4);
    (
        any::<bool>(),
        detail(),
        prop::collection::vec((sloppy(media()), detail()), 1..4),
    )
        .prop_map(|(with_head, session, sections)| {
            // Without the mandatory lines `proto-sdp` does not read the body
            // and only the tokenizer checks it.
            let mut out = String::from(if with_head { HEAD } else { "v=0\r\n" });
            out.push_str(&session.concat());
            out.push_str("t=0 0\r\n");
            for (media, details) in sections {
                out.push_str(&media);
                out.push_str(&details.concat());
            }
            out
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    /// A body the policy accepts is rewritten on every path, and then holds
    /// no peer address or port, no candidate, rtcp or other line of
    /// [`DROPPED`], and no wrapped key. A stream with a URI of its own is
    /// declined, the others are not; without any other the body is refused.
    #[test]
    fn accepted_bodies_are_anchored_completely(body in body(), v6 in any::<bool>()) {
        let local = local(if v6 { LOCAL_V6 } else { LOCAL_V4 });
        if let Ok(accepted) = policy(&body) {
            let own_uri = has_own_uri(&accepted);
            let was_declined = declined(&accepted);
            let expected: Vec<bool> =
                was_declined.iter().zip(&own_uri).map(|(d, u)| *d || *u).collect();
            let nothing_left = expected != was_declined && expected.iter().all(|d| *d);
            for (path, out) in rewrites(&accepted, &local) {
                let out = match out {
                    Ok(out) => out,
                    Err(e) => {
                        prop_assert_eq!(e, SdpRewriteError::NoRelayableStream, "{}", path);
                        // Beside an image stream only the selected one is left.
                        prop_assert!(nothing_left || path == "selection", "{}: {:?}", path, accepted);
                        continue;
                    }
                };
                prop_assert!(!nothing_left, "{}: {:?}", path, accepted);
                prop_assert_eq!(not_anchored(&out, &local), None, "{}", path);
                if path != "selection" {
                    prop_assert_eq!(&declined(&out), &expected, "{}", path);
                }
                // The output is itself acceptable, and stays as it is.
                prop_assert!(policy(&out).is_ok(), "{}: {:?}", path, out);
            }
        }
    }

    /// Whatever the input, a rewrite either refuses it or anchors it.
    #[test]
    fn a_rewrite_anchors_or_refuses(body in body()) {
        let local = local(LOCAL_V4);
        for (path, out) in rewrites(&body, &local) {
            if let Ok(out) = out {
                prop_assert_eq!(not_anchored(&out, &local), None, "{}", path);
            }
        }
    }

    /// Total on arbitrary text.
    #[test]
    fn rewrites_and_extraction_are_total(body in "[\\PC\r\n\0\t]{0,80}") {
        let _ = rewrites(&body, &local(LOCAL_V4));
        let _ = extract_media_address(&body);
    }
}
