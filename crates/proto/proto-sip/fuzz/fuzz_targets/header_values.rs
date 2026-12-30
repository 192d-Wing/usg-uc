//! Fuzz: structured header value parsers never panic on arbitrary UTF-8, and
//! `header_tag` reads header parameters only.
#![no_main]

use libfuzzer_sys::fuzz_target;
use proto_sip::{
    CSeqHeader, DigestChallenge, DigestCredentials, NameAddr, SipUri, ViaHeader, header_tag,
};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let _ = s.parse::<SipUri>();
    let _ = s.parse::<ViaHeader>();
    let _ = s.parse::<NameAddr>();
    if let Some(tag) = header_tag(s) {
        assert!(!tag.is_empty() && tag == tag.trim(), "{s:?}");
    }
    // Whatever the user part and the display name hold, no tag is read from
    // them (RFC 3261 section 20).
    if !s.contains(['"', '\\', '<', '>', '@']) {
        assert_eq!(header_tag(&format!("\"{s}\" <sip:{s}@example.com>")), None);
    }
    let _ = s.parse::<CSeqHeader>();
    let _ = s.parse::<DigestChallenge>();
    let _ = s.parse::<DigestCredentials>();
});
