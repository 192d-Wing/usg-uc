//! The one SDP line tokenizer of this crate.
//!
//! The media security policy ([`crate::media_policy`]) and the rewriter
//! ([`crate::sdp_rewrite`]) both read SDP through this module, so a line the
//! policy accepted is the line the rewriter sees. No other code in the crate
//! tests a line prefix.
//!
//! | Input | Reading |
//! |-------|---------|
//! | LF or CRLF endings, blanks after `=`, trailing blanks | accepted |
//! | Tabs or repeated blanks between `m=` / `c=` fields | accepted |
//! | Upper-case type letter | read as lower case; see below for `M=` |
//! | A blank before the type letter or before the `=` | refused |
//! | A NUL, or a CR that is not part of a CRLF | refused |
//! | An `m=` line without media, numeric port, proto and one format | refused |
//!
//! "Blank" is any Unicode whitespace, as in `proto-sdp`. Text that is not of
//! the form `<letter>=` (a MIME part header, for example) is not an SDP line
//! and is passed on as it is.
//!
//! `proto-sdp` ignores lines with an upper-case type letter. The policy
//! compares its m-line count with this reader's, so a body with an `M=` line
//! that `proto-sdp` can otherwise parse is refused as malformed. `C=` and
//! `A=` lines do not change the count and are accepted.
//!
//! The `Debug` output of the types here names a line and its fields but holds
//! no attribute value or format, which may be a key.
//!
//! ## NIST 800-53 Rev5: SI-10, SI-11
//!
//! ## RFC 8866 §5, §5.7, §5.13, §5.14; RFC 5939 §3.4.1; RFC 6064; RFC 3407 §3

use std::fmt;

/// Attributes that key a stream: SDES, MIKEY, and the two of DTLS-SRTP.
const KEYING_ATTRIBUTES: [&str; 4] = [
    "crypto",      // RFC 4568
    "key-mgmt",    // RFC 4567
    "fingerprint", // RFC 8122
    "setup",       // RFC 4145
];

/// Why a line cannot be read. Carries no SDP content (SI-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineError {
    /// A NUL, a bare CR, or a blank before the type letter or the `=`.
    Structure,
    /// An `m=` line with a missing field or a port that is not a number.
    Media,
}

/// One line of an SDP body, without its line ending.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SdpLine<'a> {
    /// The type letter in lower case; `None` when the text is not of the
    /// form `<letter>=`.
    letter: Option<char>,
    /// What follows the `=`, or the whole line without a type letter.
    text: &'a str,
}

/// Name and value of an `a=` line.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Attribute<'a> {
    /// Up to the first `:` or blank. Compare ignoring ASCII case.
    pub name: &'a str,
    /// What follows the `:`. Empty when a blank or the end of the line ends
    /// the name, so such a line never carries a usable value.
    pub value: &'a str,
}

impl fmt::Debug for SdpLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SdpLine")
            .field("letter", &self.letter)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for Attribute<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Attribute")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl<'a> Attribute<'a> {
    /// Whether the name is in `names`, ignoring ASCII case.
    pub fn is_one_of(&self, names: &[&str]) -> bool {
        names.iter().any(|n| self.name.eq_ignore_ascii_case(n))
    }

    /// `crypto`, `key-mgmt`, `fingerprint` or `setup`.
    pub fn is_keying(&self) -> bool {
        self.is_one_of(&KEYING_ATTRIBUTES)
    }

    /// RFC 3407 §3: an attribute whose value is an `a=` or `b=` line.
    pub fn is_capability_parameter(&self) -> bool {
        self.is_one_of(&["cpar", "cparmin", "cparmax"])
    }

    /// The line a capability attribute wraps: `a=acap:<n> <attribute>`
    /// (RFC 5939 §3.4.1), `a=alt:<id>:<line>` (RFC 6064) or a parameter of
    /// RFC 3407. `None` for any other attribute, or when nothing is wrapped.
    /// One level only: none of them may wrap another one.
    pub fn wrapped_line(&self) -> Option<Result<SdpLine<'a>, LineError>> {
        if self.is_one_of(&["acap"]) {
            let (_, text) = self.value.trim_start().split_once(char::is_whitespace)?;
            return Some(Ok(SdpLine {
                letter: Some('a'),
                text,
            }));
        }
        let line = if self.is_one_of(&["alt"]) {
            self.value.split_once(':')?.1
        } else if self.is_capability_parameter() {
            self.value
        } else {
            return None;
        };
        Some(SdpLine::parse(line.trim_start()))
    }

    /// Whether this is a capability attribute that wraps a keying attribute.
    pub fn wraps_keying(&self) -> bool {
        self.wrapped_line()
            .and_then(|line| line.ok()?.attribute())
            .is_some_and(|a| a.is_keying())
    }

    /// Whether the peer of the stream is reached through a URI in this
    /// attribute, not at the `c=` address and `m=` port: `a=path` (MSRP,
    /// RFC 4975 §8.2) or `a=websocket-uri` (RFC 8124 §4.1). See also
    /// [`MediaLine::is_uri_transport`].
    pub fn is_stream_uri(&self) -> bool {
        self.is_one_of(&["path", "websocket-uri"])
    }
}

impl<'a> SdpLine<'a> {
    /// Reads one raw line (with or without its line ending).
    ///
    /// RFC 8866 §5: `<type>=<value>`, with no whitespace on either side of
    /// the `=`. Whitespace before it is refused, because parsers differ on
    /// whether such a line exists; whitespace after it is harmless.
    pub fn parse(raw: &'a str) -> Result<Self, LineError> {
        let line = raw
            .strip_suffix("\r\n")
            .or_else(|| raw.strip_suffix('\n'))
            .unwrap_or(raw);
        if line.bytes().any(|b| matches!(b, 0 | b'\r' | b'\n')) {
            return Err(LineError::Structure);
        }
        let unindented = line.trim_start();
        let not_sdp = Self {
            letter: None,
            text: line,
        };
        let mut chars = unindented.chars();
        let Some(letter) = chars.next().filter(char::is_ascii_alphabetic) else {
            return Ok(not_sdp);
        };
        let rest = chars.as_str();
        let Some(text) = rest.trim_start().strip_prefix('=') else {
            return Ok(not_sdp);
        };
        if unindented.len() != line.len() || !rest.starts_with('=') {
            return Err(LineError::Structure);
        }
        Ok(Self {
            letter: Some(letter.to_ascii_lowercase()),
            text,
        })
    }

    /// The value of an `m=` line, not yet checked ([`MediaLine::parse`]).
    pub fn media_value(&self) -> Option<&'a str> {
        (self.letter == Some('m')).then_some(self.text)
    }

    /// The address of a `c=<nettype> <addrtype> <connection-address>` line,
    /// empty when the line has none. `None` when this is another line.
    pub fn connection(&self) -> Option<&'a str> {
        (self.letter == Some('c')).then(|| self.text.split_whitespace().nth(2).unwrap_or_default())
    }

    /// Whether this is a `b=` line (RFC 8866 §5.8).
    pub fn is_bandwidth(&self) -> bool {
        self.letter == Some('b')
    }

    /// The name and value of an `a=` line.
    pub fn attribute(&self) -> Option<Attribute<'a>> {
        if self.letter != Some('a') {
            return None;
        }
        let text = self.text.trim_start();
        let (name, rest) = text
            .find(|c: char| c == ':' || c.is_whitespace())
            .and_then(|end| text.split_at_checked(end))
            .unwrap_or((text, ""));
        Some(Attribute {
            name,
            value: rest.strip_prefix(':').unwrap_or_default(),
        })
    }

    /// Appends the line to `out` with a lower-case type letter and CRLF.
    pub fn write_to(&self, out: &mut String) {
        if let Some(letter) = self.letter {
            out.push(letter);
            out.push('=');
        }
        out.push_str(self.text);
        out.push_str("\r\n");
    }
}

/// The lines of `sdp` in order. One pass over a body whose size the SIP
/// parser has already limited.
pub fn sdp_lines(sdp: &str) -> impl Iterator<Item = Result<SdpLine<'_>, LineError>> {
    sdp.split_inclusive('\n').map(SdpLine::parse)
}

/// The media token of an `m=` value, whether or not the rest is well formed.
pub fn media_token(value: &str) -> &str {
    value.split_whitespace().next().unwrap_or_default()
}

/// A checked `m=<media> <port>[/<count>] <proto> <fmt> ...` line.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct MediaLine<'a> {
    pub media: &'a str,
    /// Zero declines the stream (RFC 3264 §6, §8.2).
    pub port: u16,
    pub proto: &'a str,
    /// The first format; there is always one.
    pub format: &'a str,
    /// The whole value, for the remaining formats.
    value: &'a str,
}

impl fmt::Debug for MediaLine<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MediaLine")
            .field("media", &self.media)
            .field("port", &self.port)
            .field("proto", &self.proto)
            .finish_non_exhaustive()
    }
}

impl<'a> MediaLine<'a> {
    /// RFC 8866 §5.14: media, port, proto and at least one format, separated
    /// by any amount of whitespace.
    pub fn parse(value: &'a str) -> Result<Self, LineError> {
        let mut fields = value.split_whitespace();
        let (Some(media), Some(port), Some(proto), Some(format)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            return Err(LineError::Media);
        };
        let port = port.split_once('/').map_or(port, |(p, _)| p);
        // `u16::from_str` takes a leading `+`, RFC 8866 §9 does not.
        if !port.bytes().all(|b| b.is_ascii_digit()) {
            return Err(LineError::Media);
        }
        Ok(Self {
            media,
            port: port.parse().map_err(|_| LineError::Media)?,
            proto,
            format,
            value,
        })
    }

    /// `m=image <port> udptl` (T.38 fax, RFC 3362).
    pub fn is_udptl_image(&self) -> bool {
        self.media.eq_ignore_ascii_case("image") && self.proto.eq_ignore_ascii_case("udptl")
    }

    /// Whether the transport is one whose peer is reached through a URI: a
    /// `MSRP` (RFC 4975 §8.1), `WS` or `WSS` (RFC 8124) component. Only one
    /// side of a WebSocket stream has a URI attribute, so the transport tells
    /// as well as [`Attribute::is_stream_uri`].
    pub fn is_uri_transport(&self) -> bool {
        self.proto.split('/').any(|component| {
            ["MSRP", "WS", "WSS"]
                .iter()
                .any(|t| component.eq_ignore_ascii_case(t))
        })
    }

    /// Appends the line to `out` with `port` in place of its own port and
    /// port count, single blanks between the fields, and CRLF.
    pub fn write_with_port(&self, port: u16, out: &mut String) {
        out.push_str("m=");
        out.push_str(self.media);
        out.push(' ');
        out.push_str(&port.to_string());
        for field in self.value.split_whitespace().skip(2) {
            out.push(' ');
            out.push_str(field);
        }
        out.push_str("\r\n");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn canonical(raw: &str) -> Result<String, LineError> {
        let mut out = String::new();
        SdpLine::parse(raw)?.write_to(&mut out);
        Ok(out)
    }

    #[test]
    fn line_endings_and_letter_case_are_normalised() {
        for (raw, want) in [
            ("a=sendrecv\r\n", "a=sendrecv\r\n"),
            ("a=sendrecv\n", "a=sendrecv\r\n"),
            ("a=sendrecv", "a=sendrecv\r\n"),
            ("O=- 1 1 IN IP6 ::1\r\n", "o=- 1 1 IN IP6 ::1\r\n"),
            ("\r\n", "\r\n"),
            ("", "\r\n"),
            // Not of the form `<letter>=`: passed on as it is.
            (
                "Content-Type: application/sdp\r\n",
                "Content-Type: application/sdp\r\n",
            ),
            (" boundary=\"x\"\r\n", " boundary=\"x\"\r\n"),
            ("\u{e9}=x\n", "\u{e9}=x\r\n"),
        ] {
            assert_eq!(canonical(raw).as_deref(), Ok(want), "{raw:?}");
        }
    }

    #[test]
    fn whitespace_before_the_equals_sign_and_control_bytes_are_refused() {
        for raw in [
            " c=IN IP4 192.0.2.1\r\n",
            "\tm=audio 4000 RTP/AVP 0\r\n",
            "\u{b}a=x\n",
            "\u{c}a=x\n",
            "\u{85}a=x\n",
            "\u{a0}a=x\n",
            "\u{2003}a=x\n",
            "c =IN IP4 192.0.2.1\r\n",
            "c\t=IN IP4 192.0.2.1\r\n",
            "a=x\0\r\n",
            "a=x\ra=y\r\n",
            "a=x\r\r\n",
            "a=x\r",
        ] {
            assert_eq!(SdpLine::parse(raw), Err(LineError::Structure), "{raw:?}");
        }
    }

    #[test]
    fn attribute_name_ends_at_colon_or_blank() {
        for (raw, name, value) in [
            ("a=candidate:1 1", "candidate", "1 1"),
            ("a= candidate:1 1", "candidate", "1 1"),
            ("a=candidate 1:1", "candidate", ""),
            ("a=candidate\t:1", "candidate", ""),
            ("a=candidate\u{a0}1", "candidate", ""),
            ("A=sendrecv", "sendrecv", ""),
            ("a=sendrecv  ", "sendrecv", ""),
            ("a=", "", ""),
            ("a=:x", "", "x"),
        ] {
            let attr = SdpLine::parse(raw).unwrap().attribute();
            assert_eq!(attr, Some(Attribute { name, value }), "{raw:?}");
        }
        assert_eq!(SdpLine::parse("b=AS:64").unwrap().attribute(), None);
    }

    #[test]
    fn media_line_needs_four_fields_and_a_numeric_port() {
        let m = MediaLine::parse(" audio\t4000/2  RTP/AVP 0\u{a0}8 ").unwrap();
        assert_eq!((m.media, m.port, m.proto), ("audio", 4000, "RTP/AVP"));
        assert_eq!(m.format, "0");
        let mut out = String::new();
        m.write_with_port(20000, &mut out);
        assert_eq!(out, "m=audio 20000 RTP/AVP 0 8\r\n");
        for bad in [
            "",
            "audio",
            "audio 4000 RTP/AVP",
            "audio +4000 RTP/AVP 0",
            "audio /2 RTP/AVP 0",
            "audio 65536 RTP/AVP 0",
            "audio x RTP/AVP 0",
        ] {
            assert_eq!(MediaLine::parse(bad), Err(LineError::Media), "{bad:?}");
        }
    }

    /// RFC 5939 §3.4.1, RFC 6064, RFC 3407 §3.
    #[test]
    fn keying_inside_a_capability_attribute_is_recognised() {
        let wraps = |raw: &str| {
            let line = SdpLine::parse(raw).unwrap();
            line.attribute().unwrap().wraps_keying()
        };
        for raw in [
            "a=acap:1 crypto:1 X inline:AAAA",
            "a=acap: 1\t KEY-MGMT:mikey AAAA",
            "a=acap:1 setup:actpass",
            "a=alt:1:a=fingerprint:sha-384 AB",
            "a=alt:1: a= crypto:1 X inline:AAAA",
            "a=cpar: a=crypto:1 X inline:AAAA",
            "a=cparmax:A=setup:active",
        ] {
            assert!(wraps(raw), "{raw}");
        }
        for raw in [
            "a=acap:1 ptime:20",
            "a=acap:1",
            "a=acap",
            "a=alt:1:m=audio 4000 RTP/AVP 0",
            "a=alt:1",
            "a=cpar: b=AS:64",
            "a=cpar: a =crypto:1",
            "a=crypto:1 X inline:AAAA",
            "a=x:1 crypto:1",
        ] {
            assert!(!wraps(raw), "{raw}");
        }
    }

    /// RFC 4975 §8.1, RFC 8124: a whole component of the transport counts.
    #[test]
    fn uri_transport_is_recognised_by_its_components() {
        let is = |proto: &str| {
            let value = format!("application 9 {proto} *");
            MediaLine::parse(&value).unwrap().is_uri_transport()
        };
        for proto in [
            "TCP/MSRP",
            "TCP/TLS/MSRP",
            "tcp/tls/msrp",
            "TCP/WS/BFCP",
            "TCP/WSS/BFCP",
            "tcp/wss/bfcp",
        ] {
            assert!(is(proto), "{proto}");
        }
        for proto in [
            "RTP/AVP",
            "UDP/TLS/RTP/SAVPF",
            "udptl",
            "TCP/BFCP",
            "TCP/TLS/BFCP",
            "UDP/DTLS/SCTP",
            "TCP/WSX/BFCP",
            "TCP/XMSRP",
        ] {
            assert!(!is(proto), "{proto}");
        }
    }

    #[test]
    fn debug_output_has_no_values() {
        let line = SdpLine::parse("a=crypto:1 AEAD_AES_256_GCM inline:SECRET").unwrap();
        let media = MediaLine::parse("audio 4000 RTP/AVP SECRET").unwrap();
        let not_sdp = SdpLine::parse("SECRET").unwrap();
        let text = format!("{line:?} {:?} {media:?} {not_sdp:?}", line.attribute());
        assert!(text.contains("crypto") && text.contains("4000"), "{text}");
        assert!(!text.contains("SECRET"), "{text}");
    }

    #[test]
    fn connection_address_is_the_third_field() {
        let address = |raw| SdpLine::parse(raw).unwrap().connection();
        assert_eq!(address("c=IN IP4 192.0.2.1"), Some("192.0.2.1"));
        assert_eq!(address("C= IN\tIP6  2001:db8::1 "), Some("2001:db8::1"));
        assert_eq!(address("c=IN IP4"), Some(""));
        assert_eq!(address("a=x"), None);
    }
}
