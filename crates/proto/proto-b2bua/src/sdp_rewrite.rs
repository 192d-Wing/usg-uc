//! SDP rewriting for B2BUA media anchoring per RFC 7092.
//!
//! This module handles SDP modification based on B2BUA mode:
//!
//! - **SignalingOnly**: Pass SDP through unchanged
//! - **MediaRelay**: Rewrite c= line and media port with B2BUA address
//! - **MediaAware**: Rewrite connection info, preserve codec order
//! - **MediaTermination**: Full SDP modification, independent codec negotiation
//!
//! ## RFC Compliance
//!
//! - **RFC 8866**: SDP format (§5, §5.7, §5.14)
//! - **RFC 3264**: Offer/Answer model
//! - **RFC 7092**: B2BUA behavior
//! - **RFC 3362 / ITU-T T.38 Annex D**: `m=image` (T.38 fax) stream selection
//!
//! ## Fail closed
//!
//! An anchored rewrite either replaces every `m=` port and `c=` address or
//! returns [`SdpRewriteError`]; it never passes on an `m=` or `c=` line it
//! could not read. Lines are read with the tokenizer of
//! [`crate::media_policy`], so a body that policy accepted can be rewritten.
//!
//! The one exception: a stream whose peer is reached through a URI of its own
//! (MSRP, or a WebSocket transport) cannot be relayed, whether its transport
//! or an attribute (`a=path`, `a=websocket-uri`) says so. It is declined with
//! port 0 (RFC 3264 §5.1, §6, §8.2), and a body with no other active stream
//! is refused.

use std::ops::Range;

use crate::B2buaMode;
use crate::mode::{MediaAddress, ModeCharacteristics, SdpModification};
use crate::sdp_line::{Attribute, LineError, MediaLine, SdpLine, media_token, sdp_lines};
use proto_sdp::{MediaType, SessionDescription, T38Params, TransportProtocol};

/// Why an SDP body cannot be anchored. The body must not be forwarded.
///
/// The texts are fixed and never carry SDP content (SI-11).
// NIST 800-53 Rev5: SI-10, SI-11, SC-24
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum SdpRewriteError {
    /// A line has a NUL, a bare CR, or whitespace before its type letter or
    /// its `=` (RFC 8866 §5).
    #[error("malformed SDP line")]
    MalformedLine,
    /// An `m=` line has a missing field or a port that is not a number
    /// (RFC 8866 §5.14).
    #[error("malformed SDP media line")]
    MalformedMediaLine,
    /// The body has no m-line at the index of the selected stream.
    #[error("selected media stream not in the SDP")]
    StreamNotFound,
    /// Every active stream of the body is one the relay cannot carry: its
    /// peer is reached through a URI of its own (MSRP, RFC 4975 §8;
    /// WebSocket, RFC 8124) and not at the `c=` address.
    #[error("no media stream the relay can carry")]
    NoRelayableStream,
    /// The B2BUA's own media address is empty or has a blank or control
    /// character, so it cannot be written into a `c=` line.
    #[error("local media address not usable in SDP")]
    InvalidLocalAddress,
}

impl From<LineError> for SdpRewriteError {
    fn from(e: LineError) -> Self {
        match e {
            LineError::Structure => Self::MalformedLine,
            LineError::Media => Self::MalformedMediaLine,
        }
    }
}

/// SDP connection rewrite result.
#[derive(Debug, Clone)]
pub struct SdpRewriteResult {
    /// Original SDP (for reference).
    pub original: String,
    /// Rewritten SDP.
    pub rewritten: String,
    /// Whether any changes were made.
    pub modified: bool,
}

impl SdpRewriteResult {
    /// Creates a passthrough result (no changes).
    pub fn passthrough(sdp: String) -> Self {
        Self {
            original: sdp.clone(),
            rewritten: sdp,
            modified: false,
        }
    }

    /// Creates a modified result.
    pub fn modified(original: String, rewritten: String) -> Self {
        Self {
            original,
            rewritten,
            modified: true,
        }
    }
}

/// SDP rewriter for B2BUA media handling.
#[derive(Debug, Clone)]
pub struct SdpRewriter {
    /// B2BUA mode.
    mode: B2buaMode,
    /// Mode characteristics.
    characteristics: ModeCharacteristics,
}

impl SdpRewriter {
    /// Creates a new SDP rewriter for the given mode.
    pub fn new(mode: B2buaMode) -> Self {
        Self {
            mode,
            characteristics: ModeCharacteristics::for_mode(mode),
        }
    }

    /// Returns the B2BUA mode.
    pub fn mode(&self) -> B2buaMode {
        self.mode
    }

    /// Returns true if SDP rewriting is needed.
    pub fn requires_rewrite(&self) -> bool {
        self.characteristics.requires_sdp_rewrite()
    }

    /// Rewrites an SDP offer for the B-leg.
    ///
    /// This modifies the SDP to use the B2BUA's media address instead of
    /// the caller's address, anchoring media through the B2BUA.
    ///
    /// # Arguments
    ///
    /// * `sdp` - The original SDP offer from the A-leg (caller)
    /// * `local_address` - The B2BUA's address for the B-leg side
    ///
    /// # Returns
    ///
    /// The rewritten SDP to send to the B-leg.
    ///
    /// # Errors
    ///
    /// [`SdpRewriteError`] when the SDP cannot be anchored; it must not be
    /// forwarded then.
    pub fn rewrite_offer_for_b_leg(
        &self,
        sdp: &str,
        local_address: &MediaAddress,
    ) -> Result<SdpRewriteResult, SdpRewriteError> {
        match self.characteristics.sdp_modification {
            SdpModification::Passthrough => Ok(SdpRewriteResult::passthrough(sdp.to_string())),
            SdpModification::RewriteConnection | SdpModification::FullModification => {
                let rewritten = Self::rewrite_connection_and_port(sdp, local_address)?;
                Ok(SdpRewriteResult::modified(sdp.to_string(), rewritten))
            }
        }
    }

    /// Rewrites an SDP answer for the A-leg.
    ///
    /// This modifies the SDP answer from the B-leg to use the B2BUA's
    /// media address instead of the callee's address.
    ///
    /// # Arguments
    ///
    /// * `sdp` - The original SDP answer from the B-leg (callee)
    /// * `local_address` - The B2BUA's address for the A-leg side
    ///
    /// # Returns
    ///
    /// The rewritten SDP to send to the A-leg.
    ///
    /// # Errors
    ///
    /// [`SdpRewriteError`] when the SDP cannot be anchored; it must not be
    /// forwarded then.
    pub fn rewrite_answer_for_a_leg(
        &self,
        sdp: &str,
        local_address: &MediaAddress,
    ) -> Result<SdpRewriteResult, SdpRewriteError> {
        match self.characteristics.sdp_modification {
            SdpModification::Passthrough => Ok(SdpRewriteResult::passthrough(sdp.to_string())),
            SdpModification::RewriteConnection | SdpModification::FullModification => {
                let rewritten = Self::rewrite_connection_and_port(sdp, local_address)?;
                Ok(SdpRewriteResult::modified(sdp.to_string(), rewritten))
            }
        }
    }

    /// Rewrites a re-INVITE offer.
    ///
    /// Used for mid-dialog re-INVITEs (hold, resume, codec change).
    ///
    /// # Errors
    ///
    /// As [`Self::rewrite_offer_for_b_leg`].
    pub fn rewrite_reinvite(
        &self,
        sdp: &str,
        local_address: &MediaAddress,
    ) -> Result<SdpRewriteResult, SdpRewriteError> {
        self.rewrite_offer_for_b_leg(sdp, local_address)
    }

    /// Rewrites SDP for hold (sendonly/inactive).
    ///
    /// Per RFC 3264, hold is signaled by setting direction to sendonly
    /// or using 0.0.0.0 as connection address.
    ///
    /// # Errors
    ///
    /// As [`Self::rewrite_offer_for_b_leg`], in every mode.
    pub fn rewrite_for_hold(
        &self,
        sdp: &str,
        local_address: &MediaAddress,
    ) -> Result<SdpRewriteResult, SdpRewriteError> {
        let anchored = Self::rewrite_connection_and_port(sdp, local_address)?;
        let mut rewritten = map_direction(&anchored, |name| {
            if name.eq_ignore_ascii_case("sendrecv") {
                Some("sendonly")
            } else if name.eq_ignore_ascii_case("recvonly") {
                Some("inactive")
            } else {
                None
            }
        })?;
        // If no direction attribute, add sendonly after the c= line of each
        // media section.
        if !is_hold_sdp(&rewritten) {
            rewritten = add_sendonly(&rewritten)?;
        }
        Ok(SdpRewriteResult::modified(sdp.to_string(), rewritten))
    }

    /// Rewrites SDP for resume (sendrecv).
    ///
    /// # Errors
    ///
    /// As [`Self::rewrite_offer_for_b_leg`], in every mode.
    pub fn rewrite_for_resume(
        &self,
        sdp: &str,
        local_address: &MediaAddress,
    ) -> Result<SdpRewriteResult, SdpRewriteError> {
        let anchored = Self::rewrite_connection_and_port(sdp, local_address)?;
        let rewritten = map_direction(&anchored, |name| {
            ["sendonly", "inactive", "recvonly"]
                .iter()
                .any(|d| name.eq_ignore_ascii_case(d))
                .then_some("sendrecv")
        })?;
        Ok(SdpRewriteResult::modified(sdp.to_string(), rewritten))
    }

    /// Internal: Rewrite connection (c=) and media port (m=) lines.
    fn rewrite_connection_and_port(
        sdp: &str,
        local_address: &MediaAddress,
    ) -> Result<String, SdpRewriteError> {
        Self::anchor(sdp, local_address, |_| local_address.port)
    }

    /// The one rewrite pass. Every `c=` line, whatever it holds, becomes the
    /// B2BUA's; every active m-line gets the port `port_of` returns for its
    /// zero-based index; the attributes of [`is_unanchored_transport_attr`]
    /// are dropped, and a stream whose peer is reached through a URI
    /// ([`MediaLine::is_uri_transport`], [`Attribute::is_stream_uri`]) is
    /// declined.
    // NIST 800-53 Rev5: SC-7, AC-4, SI-10, SC-24 (a line that cannot be read
    // refuses the body)
    fn anchor(
        sdp: &str,
        local_address: &MediaAddress,
        mut port_of: impl FnMut(usize) -> u16,
    ) -> Result<String, SdpRewriteError> {
        let connection = connection_line(local_address)?;
        let mut result = String::with_capacity(sdp.len().saturating_add(100));
        let mut m_index = 0usize;
        // The m-line of the current section and where it is in `result`,
        // while that section is active there.
        let mut open: Option<(MediaLine<'_>, Range<usize>)> = None;
        // Active m-lines, and those of them declined for their URI.
        let (mut active, mut declined) = (0usize, 0usize);
        for line in sdp_lines(sdp) {
            let line = line?;
            if let Some(value) = line.media_value() {
                let media = MediaLine::parse(value)?;
                // RFC 3264 §6/§8: a declined stream (port 0) stays declined;
                // giving it the anchored port would re-enable it.
                let wanted = if media.port == 0 { 0 } else { port_of(m_index) };
                let own_uri = wanted != 0 && media.is_uri_transport();
                let port = if own_uri { 0 } else { wanted };
                let start = result.len();
                media.write_with_port(port, &mut result);
                open = (port != 0).then_some((media, start..result.len()));
                active = active.saturating_add(usize::from(wanted != 0));
                declined = declined.saturating_add(usize::from(own_uri));
                m_index = m_index.saturating_add(1);
            } else if line.connection().is_some() {
                result.push_str(&connection);
            } else if !line.attribute().is_some_and(is_unanchored_transport_attr) {
                line.write_to(&mut result);
            } else if line.attribute().is_some_and(|a| a.is_stream_uri())
                && let Some((media, written)) = open.take()
            {
                // At most once per section, so the pass stays linear.
                let mut m_line = String::new();
                media.write_with_port(0, &mut m_line);
                result.replace_range(written, &m_line);
                declined = declined.saturating_add(1);
            }
        }
        if declined > 0 && declined == active {
            return Err(SdpRewriteError::NoRelayableStream);
        }
        Ok(result)
    }

    /// Rewrites `sdp` so that only the selected m-line is anchored.
    ///
    /// - every `c=` line gets the B2BUA address;
    /// - the selected m-line gets `local_address.port`;
    /// - declined m-lines (port 0) stay declined, and one whose peer is
    ///   reached through a URI of its own becomes declined (RFC 3264 §5.1,
    ///   §6, §8.2);
    /// - when the selected stream or any other m-line is `image`, every other
    ///   active m-line is declined in place with port 0, because the relay
    ///   anchors exactly one stream (RFC 3264 §8: m-lines are never removed);
    /// - otherwise other active m-lines keep the legacy behaviour and share
    ///   the anchored port (POA&M-293).
    ///
    /// # Errors
    ///
    /// [`SdpRewriteError`] when the SDP cannot be anchored, has no m-line at
    /// `selected.index`, or keeps no active stream; it must not be forwarded
    /// then.
    // POAM: POA&M-293 - one anchored m-line per call; non-T.38 multi-stream
    // SDP keeps sharing the anchored port.
    pub fn rewrite_with_selection(
        sdp: &str,
        local_address: &MediaAddress,
        selected: &AnchoredStream,
    ) -> Result<String, SdpRewriteError> {
        let any_image = selected.kind == StreamKind::Image || has_image_stream(sdp);
        if media_values(sdp).nth(selected.index).is_none() {
            return Err(SdpRewriteError::StreamNotFound);
        }
        Self::anchor(sdp, local_address, |index| {
            if any_image && index != selected.index {
                0
            } else {
                local_address.port
            }
        })
    }
}

/// The `c=` line that anchors media on `local` (RFC 8866 §5.7), with CRLF.
fn connection_line(local: &MediaAddress) -> Result<String, SdpRewriteError> {
    let address = local.address.as_str();
    if address.is_empty() || address.contains(|c: char| c.is_whitespace() || c.is_control()) {
        return Err(SdpRewriteError::InvalidLocalAddress);
    }
    let addr_type = if address.contains(':') { "IP6" } else { "IP4" };
    Ok(format!("c=IN {addr_type} {address}\r\n"))
}

/// Copies `sdp` with each attribute `replacement` names replaced by the
/// direction attribute it returns (RFC 8866 §6.7).
fn map_direction(
    sdp: &str,
    replacement: impl Fn(&str) -> Option<&'static str>,
) -> Result<String, SdpRewriteError> {
    let mut out = String::with_capacity(sdp.len());
    for line in sdp_lines(sdp) {
        let line = line?;
        if let Some(direction) = line.attribute().and_then(|a| replacement(a.name)) {
            out.push_str("a=");
            out.push_str(direction);
            out.push_str("\r\n");
        } else {
            line.write_to(&mut out);
        }
    }
    Ok(out)
}

/// Copies `sdp` with `a=sendonly` after the first `c=` line of each media
/// section.
fn add_sendonly(sdp: &str) -> Result<String, SdpRewriteError> {
    let mut out = String::with_capacity(sdp.len().saturating_add(32));
    let mut pending = false;
    for line in sdp_lines(sdp) {
        let line = line?;
        line.write_to(&mut out);
        if line.media_value().is_some() {
            pending = true;
        } else if pending && line.connection().is_some() {
            out.push_str("a=sendonly\r\n");
            pending = false;
        }
    }
    Ok(out)
}

/// Attributes dropped from every anchored body, besides `ice-*`
/// ([`is_unanchored_transport_attr`]).
const UNANCHORED_ATTRIBUTES: [&str; 15] = [
    // The sender's transport addresses and ports.
    "candidate",         // RFC 8839 §5.1
    "remote-candidates", // RFC 8839 §5.2
    "end-of-candidates", // RFC 8840
    "rtcp",              // RFC 3605 §2.1
    "multicast-rtcp",    // RFC 6128 §2
    "portmapping-req",   // RFC 6284 §7.1
    "altc",              // RFC 6947 §4.1
    "ccap",              // RFC 7006 §3.1.2
    "visited-realm",     // 3GPP TS 24.229 (optimal media routing)
    "secondary-realm",   // 3GPP TS 24.229
    "path",              // RFC 4975 §8.2 (MSRP URI)
    "websocket-uri",     // RFC 8124 §3.2
    // Names the peer's own media source.
    "source-filter", // RFC 4570 §3
    // Wraps any other attribute or line, which nothing here has checked.
    "acap", // RFC 5939 §3.4.1
    "alt",  // RFC 6064
];

/// Attributes that carry a peer transport address or ICE state and so would
/// bypass, or leak around, an anchored relay (SR-18).
///
/// - `a=candidate`, `a=remote-candidates`, `a=end-of-candidates` and every
///   `a=ice-*` attribute (RFC 8839): the relay is not an ICE agent, so a
///   forwarded candidate lets the far end pick a direct pair past the relay
///   and exposes the other leg's addresses.
/// - `a=rtcp:` (RFC 3605), `a=multicast-rtcp` and `a=portmapping-req`: an
///   explicit port or address of the other leg. Dropped, RTCP defaults to
///   the anchored RTP port + 1 on the rewritten `c=` address. `a=rtcp-mux`,
///   `a=rtcp-fb` and `a=rtcp-rsize` are not transport addresses and are kept.
/// - `a=altc`, `a=ccap`, `a=visited-realm`, `a=secondary-realm`: an address
///   to use in place of the `c=` line.
/// - `a=path` (MSRP) and `a=websocket-uri`: a URI the receiver connects to
///   instead of the `c=` address and `m=` port. The relay carries neither,
///   so the stream is declined as well ([`SdpRewriter`]).
/// - `a=source-filter` (RFC 4570): media arrives from the B2BUA, so a filter
///   on the peer's source address is wrong as well as revealing.
/// - `a=acap` (RFC 5939) and `a=alt` (RFC 6064) wrap any attribute or line,
///   keying included, that the media policy has not checked. A potential
///   configuration that refers to a missing capability is not valid
///   (RFC 5939 §3.6.2), so the checked actual configuration applies.
/// - `a=cpar`, `a=cparmin`, `a=cparmax` (RFC 3407): unless the wrapped line
///   is a `b=` line, or an attribute that is neither dropped nor keying.
///   Gateways declare T.38 parameters this way, and those are kept.
///
/// Attribute names are matched ignoring ASCII case and end at the first `:` or
/// blank.
// NIST 800-53 Rev5: SC-7 (boundary protection), AC-4 (information flow
// enforcement)
// POAM: POA&M-480 - the relay is not an ICE-lite agent; ICE-only peers
// (WebRTC) cannot use anchored media.
fn is_unanchored_transport_attr(attr: Attribute<'_>) -> bool {
    if !attr.is_capability_parameter() {
        return is_unanchored(attr);
    }
    let Some(Ok(wrapped)) = attr.wrapped_line() else {
        return true;
    };
    !wrapped.is_bandwidth()
        && wrapped
            .attribute()
            .is_none_or(|a| is_unanchored(a) || a.is_capability_parameter() || a.is_keying())
}

/// Whether the name is in [`UNANCHORED_ATTRIBUTES`] or starts with `ice-`.
fn is_unanchored(attr: Attribute<'_>) -> bool {
    attr.name
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("ice-"))
        || attr.is_one_of(&UNANCHORED_ATTRIBUTES)
}

/// Kind of an anchored media stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamKind {
    /// `m=audio`.
    Audio,
    /// `m=image` (T.38 fax, RFC 3362).
    Image,
    /// Any other media type.
    Other,
}

/// Which stream kind to prefer when several m-lines are active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamPreference {
    /// Prefer an active audio m-line.
    Audio,
    /// Prefer an active image m-line.
    Image,
}

/// The single m-line the media relay anchors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchoredStream {
    /// Zero-based m-line index.
    pub index: usize,
    /// Stream kind.
    pub kind: StreamKind,
    /// Port in the SDP (0 = declined).
    pub port: u16,
    /// Transport protocol.
    pub proto: TransportProtocol,
}

const fn kind_of(media_type: MediaType) -> StreamKind {
    match media_type {
        MediaType::Audio => StreamKind::Audio,
        MediaType::Image => StreamKind::Image,
        _ => StreamKind::Other,
    }
}

/// Kind of an m-line from its media token.
fn mline_kind(media: &str) -> StreamKind {
    if media.eq_ignore_ascii_case("audio") {
        StreamKind::Audio
    } else if media.eq_ignore_ascii_case("image") {
        StreamKind::Image
    } else {
        StreamKind::Other
    }
}

/// The unchecked values of the `m=` lines of `sdp`, in order. Lines that
/// cannot be read are left out; the rewrite refuses such a body.
fn media_values(sdp: &str) -> impl Iterator<Item = &str> {
    sdp_lines(sdp).filter_map(|line| line.ok()?.media_value())
}

/// Returns true if any m-line in `sdp` is `m=image` (active or declined).
pub fn has_image_stream(sdp: &str) -> bool {
    media_values(sdp).any(|v| mline_kind(media_token(v)) == StreamKind::Image)
}

/// Parses `sdp` (RFC 8866, total parser) for stream classification.
fn parse_sdp(sdp: &str) -> Option<SessionDescription> {
    sdp.parse::<SessionDescription>().ok()
}

/// Selects the one active m-line the relay anchors.
///
/// Returns `None` if the SDP does not parse (the caller rejects with 488) or
/// no m-line is active. With [`StreamPreference::Image`] the first active
/// image m-line wins, else the first active audio one; with
/// [`StreamPreference::Audio`] the order is reversed. Failing both, the first
/// active m-line of any kind is selected. A stream the rewrite declines
/// because its peer is reached through a URI of its own is not selected.
// NIST 800-53 Rev5: SI-10 (SDP is parsed by the total proto-sdp parser)
pub fn select_anchored_stream(sdp: &str, prefer: StreamPreference) -> Option<AnchoredStream> {
    let parsed = parse_sdp(sdp)?;
    // A body with a line that cannot be read is refused by the rewrite; its
    // streams are still classified here.
    let streams = streams(sdp).unwrap_or_default();
    let relayable = || {
        parsed.media.iter().enumerate().filter(|(i, m)| {
            let own_uri = streams.get(*i).is_some_and(|s| s.own_uri);
            m.port != 0 && !own_uri
        })
    };
    let active = |kind: StreamKind| relayable().find(|(_, m)| kind_of(m.media_type) == kind);
    let (first, second) = match prefer {
        StreamPreference::Image => (StreamKind::Image, StreamKind::Audio),
        StreamPreference::Audio => (StreamKind::Audio, StreamKind::Image),
    };
    let (index, media) = active(first)
        .or_else(|| active(second))
        .or_else(|| relayable().next())?;
    Some(AnchoredStream {
        index,
        kind: kind_of(media.media_type),
        port: media.port,
        proto: media.protocol,
    })
}

/// Returns the m-line at `index` (active or declined), or `None` if the SDP
/// does not parse or has fewer m-lines.
pub fn stream_at(sdp: &str, index: usize) -> Option<AnchoredStream> {
    let parsed = parse_sdp(sdp)?;
    let media = parsed.media.get(index)?;
    Some(AnchoredStream {
        index,
        kind: kind_of(media.media_type),
        port: media.port,
        proto: media.protocol,
    })
}

/// Parses the T.38 Annex D attributes of the m-line at `index`.
///
/// Returns `None` if the SDP does not parse, the index is out of range, or
/// the T.38 attributes are malformed (duplicate, out of range, non-ASCII).
pub fn t38_params_at(sdp: &str, index: usize) -> Option<T38Params> {
    let parsed = parse_sdp(sdp)?;
    T38Params::from_media(parsed.media.get(index)?).ok()
}

/// Replaces the `T38*` attribute lines of the m-section at `index`.
///
/// The canonical lines from `params` (ITU-T T.38 Annex D casing) go at the
/// end of the m-section; the text of other lines is kept. A line that cannot
/// be read is kept as it is, so that [`SdpRewriter`] still refuses the body.
pub fn rewrite_t38_attributes(sdp: &str, index: usize, params: &T38Params) -> String {
    let mut out = String::with_capacity(sdp.len().saturating_add(64));
    let mut m_index: Option<usize> = None;
    let mut emitted = false;
    let emit = |out: &mut String| {
        for attr in params.to_attributes() {
            out.push_str(&attr.to_string());
            out.push_str("\r\n");
        }
    };
    for raw in sdp.split_inclusive('\n') {
        let Ok(line) = SdpLine::parse(raw) else {
            out.push_str(raw);
            continue;
        };
        if line.media_value().is_some() {
            if m_index == Some(index) && !emitted {
                emit(&mut out);
                emitted = true;
            }
            m_index = Some(m_index.map_or(0, |i| i.saturating_add(1)));
        }
        let is_t38 = line
            .attribute()
            .is_some_and(|a| proto_sdp::t38::is_t38_attribute_name(a.name));
        if m_index == Some(index) && is_t38 {
            continue;
        }
        line.write_to(&mut out);
    }
    if m_index == Some(index) && !emitted {
        emit(&mut out);
    }
    out
}

/// What the choice of a stream needs to know about one media section.
#[derive(Debug, Clone, Copy)]
struct Stream {
    active: bool,
    /// `m=image <port> udptl`.
    udptl_image: bool,
    /// Its peer is reached through a URI ([`MediaLine::is_uri_transport`],
    /// [`Attribute::is_stream_uri`]).
    own_uri: bool,
}

impl Stream {
    /// Active, and still active after the rewrite.
    const fn relayable(self) -> bool {
        self.active && !self.own_uri
    }
}

/// The media sections of `sdp` in order. `None` when a line cannot be read.
fn streams(sdp: &str) -> Option<Vec<Stream>> {
    let mut out: Vec<Stream> = Vec::new();
    for line in sdp_lines(sdp) {
        let line = line.ok()?;
        if let Some(value) = line.media_value() {
            let media = MediaLine::parse(value).ok()?;
            out.push(Stream {
                active: media.port != 0,
                udptl_image: media.is_udptl_image(),
                own_uri: media.is_uri_transport(),
            });
        } else if let Some(current) = out.last_mut()
            && line.attribute().is_some_and(|a| a.is_stream_uri())
        {
            current.own_uri = true;
        }
    }
    Some(out)
}

/// Zero-based index of the m-line whose peer address the relay uses: the
/// first relayable one other than `m=image ... udptl` (the stream
/// [`crate::anchored_dtls`] reads), else the first relayable one, else the
/// first one. `None` without an m-line, or when the body cannot be read.
fn relayed_stream(sdp: &str) -> Option<usize> {
    let streams = streams(sdp)?;
    streams
        .iter()
        .position(|s| s.relayable() && !s.udptl_image)
        .or_else(|| streams.iter().position(|s| s.relayable()))
        .or_else(|| (!streams.is_empty()).then_some(0))
}

/// Extracts the peer's media address from an SDP.
///
/// Address and port belong to one m-line: the first active one that is not
/// `m=image ... udptl`, else the first active one, else the first one. A
/// stream the rewrite declines does not count as active. See
/// [`extract_media_address_for`] for the address.
// POAM: POA&M-293 - one anchored m-line per call.
pub fn extract_media_address(sdp: &str) -> Option<MediaAddress> {
    extract_media_address_for(sdp, relayed_stream(sdp)?)
}

/// Extracts the media address of the m-line at `index`.
///
/// The address is the m-section `c=` if present, else the session-level
/// `c=` (RFC 8866 §5.7); the port is that m-line's port (0 if declined).
/// `None` when there is no such m-line, no `c=` line applies to it, the one
/// that applies has no address, or a line of the body cannot be read.
// NIST 800-53 Rev5: SI-10
pub fn extract_media_address_for(sdp: &str, index: usize) -> Option<MediaAddress> {
    // Empty when the `c=` line is there but has no address.
    let mut session_addr: Option<&str> = None;
    let mut media_addr: Option<&str> = None;
    let mut port: Option<u16> = None;
    let mut m_index: Option<usize> = None;
    for line in sdp_lines(sdp) {
        let line = line.ok()?;
        if let Some(value) = line.media_value() {
            let current = m_index.map_or(0, |i| i.saturating_add(1));
            m_index = Some(current);
            if current == index {
                port = Some(MediaLine::parse(value).ok()?.port);
            }
        } else if let Some(addr) = line.connection() {
            match m_index {
                None => session_addr = Some(addr),
                Some(i) if i == index => media_addr = Some(addr),
                Some(_) => {}
            }
        }
    }
    let addr = media_addr.or(session_addr).filter(|a| !a.is_empty())?;
    Some(MediaAddress::new(addr, port?))
}

/// Checks if SDP indicates hold (sendonly or inactive).
pub fn is_hold_sdp(sdp: &str) -> bool {
    sdp_lines(sdp)
        .filter_map(|line| line.ok()?.attribute())
        .any(|a| a.name.eq_ignore_ascii_case("sendonly") || a.name.eq_ignore_ascii_case("inactive"))
}

/// Checks if SDP uses the "hold" connection address (0.0.0.0).
pub fn is_connection_hold(sdp: &str) -> bool {
    sdp_lines(sdp)
        .filter_map(|line| line.ok()?.connection())
        .any(|address| address == "0.0.0.0")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SdpRewriteContext;

    const SAMPLE_SDP: &str = "v=0\r\n\
                              o=- 123456 1 IN IP4 192.168.1.100\r\n\
                              s=-\r\n\
                              c=IN IP4 192.168.1.100\r\n\
                              t=0 0\r\n\
                              m=audio 49170 RTP/SAVP 0 8\r\n\
                              a=rtpmap:0 PCMU/8000\r\n\
                              a=rtpmap:8 PCMA/8000\r\n\
                              a=sendrecv\r\n";

    #[test]
    fn test_signaling_only_passthrough() {
        let rewriter = SdpRewriter::new(B2buaMode::SignalingOnly);
        assert!(!rewriter.requires_rewrite());

        let local = MediaAddress::new("10.0.0.1", 20000);
        let result = rewriter
            .rewrite_offer_for_b_leg(SAMPLE_SDP, &local)
            .unwrap();

        assert!(!result.modified);
        assert_eq!(result.rewritten, SAMPLE_SDP);
    }

    #[test]
    fn test_media_relay_rewrites_connection() {
        let rewriter = SdpRewriter::new(B2buaMode::MediaRelay);
        assert!(rewriter.requires_rewrite());

        let local = MediaAddress::new("10.0.0.1", 20000);
        let result = rewriter
            .rewrite_offer_for_b_leg(SAMPLE_SDP, &local)
            .unwrap();

        assert!(result.modified);
        assert!(result.rewritten.contains("c=IN IP4 10.0.0.1"));
        assert!(result.rewritten.contains("m=audio 20000"));
        // Verify original IP is not in connection or media lines (o= line is session metadata)
        assert!(!result.rewritten.contains("c=IN IP4 192.168.1.100"));
        assert!(!result.rewritten.contains("m=audio 49170"));
    }

    #[test]
    fn test_media_termination_rewrites() {
        let rewriter = SdpRewriter::new(B2buaMode::MediaTermination);
        assert!(rewriter.requires_rewrite());

        let local = MediaAddress::new("10.0.0.1", 30000);
        let result = rewriter
            .rewrite_answer_for_a_leg(SAMPLE_SDP, &local)
            .unwrap();

        assert!(result.modified);
        assert!(result.rewritten.contains("c=IN IP4 10.0.0.1"));
        assert!(result.rewritten.contains("m=audio 30000"));
    }

    #[test]
    fn test_ipv6_address_rewrite() {
        let rewriter = SdpRewriter::new(B2buaMode::MediaRelay);

        let local = MediaAddress::new("2001:db8::1", 20000);
        let result = rewriter
            .rewrite_offer_for_b_leg(SAMPLE_SDP, &local)
            .unwrap();

        assert!(result.rewritten.contains("c=IN IP6 2001:db8::1"));
    }

    #[test]
    fn test_rewrite_for_hold() {
        let rewriter = SdpRewriter::new(B2buaMode::MediaRelay);

        let local = MediaAddress::new("10.0.0.1", 20000);
        let result = rewriter.rewrite_for_hold(SAMPLE_SDP, &local).unwrap();

        assert!(result.rewritten.contains("a=sendonly"));
        assert!(!result.rewritten.contains("a=sendrecv"));
    }

    #[test]
    fn test_rewrite_for_resume() {
        let hold_sdp = SAMPLE_SDP.replace("a=sendrecv", "a=sendonly");
        let rewriter = SdpRewriter::new(B2buaMode::MediaRelay);

        let local = MediaAddress::new("10.0.0.1", 20000);
        let result = rewriter.rewrite_for_resume(&hold_sdp, &local).unwrap();

        assert!(result.rewritten.contains("a=sendrecv"));
        assert!(!result.rewritten.contains("a=sendonly"));
    }

    #[test]
    fn test_extract_media_address() {
        let addr = extract_media_address(SAMPLE_SDP).unwrap();
        assert_eq!(addr.address, "192.168.1.100");
        assert_eq!(addr.port, 49170);
    }

    #[test]
    fn test_extract_media_address_missing() {
        let sdp = "v=0\r\ns=-\r\nt=0 0\r\n";
        assert!(extract_media_address(sdp).is_none());
    }

    #[test]
    fn test_is_hold_sdp() {
        assert!(!is_hold_sdp(SAMPLE_SDP));
        assert!(is_hold_sdp(&SAMPLE_SDP.replace("sendrecv", "sendonly")));
        assert!(is_hold_sdp("a=inactive\r\n"));
    }

    #[test]
    fn test_is_connection_hold() {
        assert!(!is_connection_hold(SAMPLE_SDP));
        assert!(is_connection_hold("c=IN IP4 0.0.0.0\r\n"));
    }

    #[test]
    fn test_preserve_sdp_structure() {
        let rewriter = SdpRewriter::new(B2buaMode::MediaRelay);
        let local = MediaAddress::new("10.0.0.1", 20000);
        let result = rewriter
            .rewrite_offer_for_b_leg(SAMPLE_SDP, &local)
            .unwrap();

        // Verify structure is preserved
        assert!(result.rewritten.starts_with("v=0"));
        assert!(result.rewritten.contains("o="));
        assert!(result.rewritten.contains("s="));
        assert!(result.rewritten.contains("t="));
        assert!(result.rewritten.contains("a=rtpmap:0 PCMU/8000"));
    }

    const T38_REINVITE: &str = "v=0\r\n\
                                o=- 1 2 IN IP4 192.0.2.10\r\n\
                                s=-\r\n\
                                c=IN IP4 192.0.2.10\r\n\
                                t=0 0\r\n\
                                m=audio 0 RTP/AVP 0\r\n\
                                m=image 5000 udptl t38\r\n\
                                c=IN IP4 192.0.2.20\r\n\
                                a=T38FaxVersion:0\r\n\
                                a=t38maxbitrate:33600\r\n\
                                a=T38FaxUdpEC:t38UDPRedundancy\r\n";

    #[test]
    fn test_port_zero_preserved() {
        let rewriter = SdpRewriter::new(B2buaMode::MediaRelay);
        let local = MediaAddress::new("10.0.0.1", 20000);
        let result = rewriter
            .rewrite_offer_for_b_leg(T38_REINVITE, &local)
            .unwrap();
        assert!(result.rewritten.contains("m=audio 0 RTP/AVP 0"));
        assert!(result.rewritten.contains("m=image 20000 udptl t38"));
    }

    fn sdp_with(mlines: &[&str]) -> String {
        let mut s = String::from(
            "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\n",
        );
        for m in mlines {
            s.push_str(m);
            s.push_str("\r\n");
        }
        s
    }

    #[test]
    fn test_selection() {
        let audio_on_image_off = sdp_with(&["m=audio 4000 RTP/AVP 0", "m=image 0 udptl t38"]);
        let sel = select_anchored_stream(&audio_on_image_off, StreamPreference::Image).unwrap();
        assert_eq!((sel.index, sel.kind), (0, StreamKind::Audio));

        let sel = select_anchored_stream(T38_REINVITE, StreamPreference::Audio).unwrap();
        assert_eq!(
            (sel.index, sel.kind, sel.port),
            (1, StreamKind::Image, 5000)
        );
        assert_eq!(sel.proto, TransportProtocol::Udptl);

        let image_only = sdp_with(&["m=image 6000 udptl t38"]);
        let sel = select_anchored_stream(&image_only, StreamPreference::Audio).unwrap();
        assert_eq!(sel.kind, StreamKind::Image);

        let both = sdp_with(&["m=audio 4000 RTP/AVP 0", "m=image 6000 udptl t38"]);
        let sel = select_anchored_stream(&both, StreamPreference::Image).unwrap();
        assert_eq!(sel.index, 1);
        let sel = select_anchored_stream(&both, StreamPreference::Audio).unwrap();
        assert_eq!(sel.index, 0);
        // Image selected: the other active stream is declined in place.
        let sel = select_anchored_stream(&both, StreamPreference::Image).unwrap();
        let out =
            SdpRewriter::rewrite_with_selection(&both, &MediaAddress::new("10.0.0.1", 20000), &sel)
                .unwrap();
        assert!(out.contains("m=audio 0 RTP/AVP 0"));
        assert!(out.contains("m=image 20000 udptl t38"));

        // Non-T.38 multi-stream is untouched (legacy shared port).
        let av = sdp_with(&["m=audio 4000 RTP/AVP 0", "m=video 4002 RTP/AVP 96"]);
        let sel = select_anchored_stream(&av, StreamPreference::Audio).unwrap();
        let out =
            SdpRewriter::rewrite_with_selection(&av, &MediaAddress::new("10.0.0.1", 20000), &sel)
                .unwrap();
        assert!(out.contains("m=audio 20000"));
        assert!(out.contains("m=video 20000"));

        assert!(select_anchored_stream("garbage", StreamPreference::Audio).is_none());
        assert!(
            select_anchored_stream(&sdp_with(&["m=audio 0 RTP/AVP 0"]), StreamPreference::Audio)
                .is_none()
        );
    }

    /// QA: hostile multi-image offers anchor one stream and decline the
    /// rest in place (RFC 3264 §8: m-line count preserved).
    #[test]
    fn test_selection_two_images_and_hostile() {
        let two = sdp_with(&[
            "m=image 6000 udptl t38",
            "m=audio 4000 RTP/AVP 0",
            "m=image 6002 udptl t38",
        ]);
        let sel = select_anchored_stream(&two, StreamPreference::Image).unwrap();
        assert_eq!(sel.index, 0);
        let out =
            SdpRewriter::rewrite_with_selection(&two, &MediaAddress::new("10.0.0.1", 20000), &sel)
                .unwrap();
        assert_eq!(out.matches("m=").count(), 3);
        assert!(out.contains("m=image 20000 udptl t38"));
        assert!(out.contains("m=audio 0 RTP/AVP 0"));
        assert!(out.contains("m=image 0 udptl t38"));
        // Malformed SDP: no selection (caller answers 488), no panic.
        for bad in [
            sdp_with(&["m=image 99999 udptl t38"]),
            sdp_with(&["m=image"]),
            sdp_with(&["m=image 5000 TCPTL t38"]),
            String::from("v=0\r\nm=image 5000 udptl t38\r\n"),
        ] {
            assert!(
                select_anchored_stream(&bad, StreamPreference::Image).is_none(),
                "{bad:?}"
            );
        }
        // Out-of-range index and garbage for the address helper.
        assert!(extract_media_address_for("garbage", 0).is_none());
        assert!(stream_at(&two, 3).is_none());
        assert!(t38_params_at(&two, 9).is_none());
    }

    /// The selected stream must be in the body, and the B2BUA's own address
    /// must fit into a `c=` line. Error texts are fixed (SI-11).
    #[test]
    fn test_rewrite_refuses_unknown_stream_and_unusable_local_address() {
        let local = MediaAddress::new("2001:db8::1", 20000);
        let mut sel = select_anchored_stream(SAMPLE_SDP, StreamPreference::Audio).unwrap();
        assert!(SdpRewriter::rewrite_with_selection(SAMPLE_SDP, &local, &sel).is_ok());
        sel.index = 1;
        assert_eq!(
            SdpRewriter::rewrite_with_selection(SAMPLE_SDP, &local, &sel),
            Err(SdpRewriteError::StreamNotFound)
        );
        let relay = SdpRewriter::new(B2buaMode::MediaRelay);
        for address in ["", "192.0.2.1 x", "192.0.2.1\r\na=x"] {
            let r = relay.rewrite_reinvite(SAMPLE_SDP, &MediaAddress::new(address, 20000));
            assert_eq!(r.unwrap_err(), SdpRewriteError::InvalidLocalAddress);
        }
        let bad = SAMPLE_SDP.replace("49170", "port-text");
        let e = relay.rewrite_offer_for_b_leg(&bad, &local).unwrap_err();
        assert_eq!(e, SdpRewriteError::MalformedMediaLine);
        assert_eq!(e.to_string(), "malformed SDP media line");
    }

    #[test]
    fn test_extract_media_address_for() {
        let a = extract_media_address_for(T38_REINVITE, 1).unwrap();
        assert_eq!((a.address.as_str(), a.port), ("192.0.2.20", 5000));
        let a = extract_media_address_for(T38_REINVITE, 0).unwrap();
        assert_eq!((a.address.as_str(), a.port), ("192.0.2.10", 0));
        assert!(extract_media_address_for(T38_REINVITE, 2).is_none());
        assert!(has_image_stream(T38_REINVITE));
        assert!(!has_image_stream(SAMPLE_SDP));
    }

    #[test]
    fn test_rewrite_t38_attributes() {
        let mut p = t38_params_at(T38_REINVITE, 1).unwrap();
        assert!(p.clamp(14400, 1400, 4096));
        let out = rewrite_t38_attributes(T38_REINVITE, 1, &p);
        assert!(out.contains("a=T38MaxBitRate:14400\r\n"));
        assert!(!out.contains("33600"));
        assert!(out.contains("a=T38FaxUdpEC:t38UDPRedundancy"));
        assert_eq!(t38_params_at(&out, 1).unwrap(), p);
        assert!(t38_params_at(&T38_REINVITE.replace("33600", "x"), 1).is_none());
    }

    #[test]
    fn test_sdp_rewrite_context_integration() {
        let mut ctx = SdpRewriteContext::new(B2buaMode::MediaRelay);

        // Set up B2BUA addresses
        ctx.set_a_leg_address(MediaAddress::new("10.0.0.1", 20000));
        ctx.set_b_leg_address(MediaAddress::new("10.0.0.1", 20002));

        // Store remote addresses from SDP
        ctx.set_a_leg_remote_address(MediaAddress::new("192.168.1.10", 30000));
        ctx.set_b_leg_remote_address(MediaAddress::new("172.16.0.10", 40000));

        // Create rewriter
        let rewriter = SdpRewriter::new(ctx.mode());

        // Rewrite offer for B-leg using B2BUA's B-leg address
        if let Some(addr) = ctx.address_for_b_leg() {
            let result = rewriter.rewrite_offer_for_b_leg(SAMPLE_SDP, addr).unwrap();
            assert!(result.rewritten.contains("c=IN IP4 10.0.0.1"));
            assert!(result.rewritten.contains("m=audio 20002"));
        }
    }

    /// SR-18: no peer transport address or ICE state survives an anchored
    /// rewrite, on any path.
    #[test]
    fn test_anchored_rewrite_strips_ice_and_rtcp_address() {
        const INTERNAL: &str = "v=0\r\n\
o=- 1 1 IN IP4 10.1.2.3\r\n\
s=-\r\n\
c=IN IP4 10.1.2.3\r\n\
t=0 0\r\n\
a=ice-ufrag:abcd\r\n\
a=ICE-PWD:secretsecretsecretsecret\r\n\
a=ice-options:trickle\r\n\
a=ice-lite\r\n\
m=audio 40000 RTP/SAVP 0\r\n\
c=IN IP4 10.1.2.3\r\n\
a=rtcp:40001 IN IP4 10.1.2.3\r\n\
a=RTCP:40001\r\n\
a=rtcp-mux\r\n\
a=rtcp-fb:* nack\r\n\
a=candidate:1 1 UDP 2130706431 10.1.2.3 40000 typ host\r\n\
a=Candidate:2 1 UDP 1694498815 198.51.100.9 40000 typ srflx raddr 10.1.2.3 rport 40000\r\n\
a=remote-candidates:1 10.1.2.3 40000\r\n\
a=end-of-candidates\r\n\
a=sendrecv\r\n";
        let local = MediaAddress::new("203.0.113.1", 20000);
        let relay = SdpRewriter::new(B2buaMode::MediaRelay);
        let selected = select_anchored_stream(INTERNAL, StreamPreference::Audio).unwrap();
        let outputs = [
            relay
                .rewrite_offer_for_b_leg(INTERNAL, &local)
                .unwrap()
                .rewritten,
            relay
                .rewrite_answer_for_a_leg(INTERNAL, &local)
                .unwrap()
                .rewritten,
            relay.rewrite_for_hold(INTERNAL, &local).unwrap().rewritten,
            relay
                .rewrite_for_resume(INTERNAL, &local)
                .unwrap()
                .rewritten,
            SdpRewriter::rewrite_with_selection(INTERNAL, &local, &selected).unwrap(),
        ];
        for out in outputs {
            for line in out.lines().filter(|l| !l.starts_with("o=")) {
                assert!(!line.contains("10.1.2.3"), "internal address kept: {line}");
                assert!(!line.contains("198.51.100.9"), "candidate kept: {line}");
                let lower = line.to_ascii_lowercase();
                assert!(!lower.starts_with("a=ice-"), "ICE kept: {line}");
                assert!(!lower.starts_with("a=candidate"), "candidate kept: {line}");
                assert!(!lower.starts_with("a=rtcp:"), "rtcp address kept: {line}");
                assert!(!lower.contains("candidates"), "candidate list kept: {line}");
            }
            assert!(out.contains("a=rtcp-mux\r\n"));
            assert!(out.contains("a=rtcp-fb:* nack\r\n"));
            assert!(out.contains("m=audio 20000 RTP/SAVP 0\r\n"));
        }
        // Signalling-only mode does not anchor, so it forwards SDP as-is.
        let pass = SdpRewriter::new(B2buaMode::SignalingOnly)
            .rewrite_offer_for_b_leg(INTERNAL, &local)
            .unwrap()
            .rewritten;
        assert_eq!(pass, INTERNAL);
    }
}
