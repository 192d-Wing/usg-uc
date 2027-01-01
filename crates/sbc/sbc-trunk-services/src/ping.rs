//! One SIP OPTIONS exchange with a trunk, over the trunk's own transport.
//!
//! The ping goes the way a call to the trunk goes: UDP, TCP or TLS as
//! configured, to an IPv4 or IPv6 address. A TLS trunk is pinged over TLS
//! only, with the certificate checks of its calls; there is no path from a
//! TLS trunk to a TCP or UDP send.
//!
//! The UDP socket has a port of its own, never the SIP port, so that it
//! receives answers to the ping only.
//!
//! ## NIST 800-53 Rev5 Controls
//!
//! - **SC-8**, **SC-23**: TLS trunks are pinged over verified TLS only
//! - **SC-5**: every wait, and the size of a response, is bounded
//! - **SI-10**: only a response to this request counts
//!
//! ## RFC 3261 §11, §17.1.2.2, §17.1.3, §18.1.1, §18.3; RFC 3581 §3

use crate::monitor::MonitoredTrunk;
use bytes::{Buf, Bytes, BytesMut};
use proto_sip::builder::{RequestBuilder, generate_branch, generate_call_id};
use proto_sip::header_params::ViaHeader;
use proto_sip::uri::SipUri;
use proto_sip::{Framing, Method, SipMessage};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout, timeout_at};
use tracing::debug;
use uc_transport::tcp::TcpTransport;
use uc_transport::tls::TlsTransport;
use uc_transport::{StreamTransport, TransportError};

/// Longest wait for the address of a trunk's host name.
const RESOLVE_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest wait for a TCP connect plus TLS handshake (as for a call).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest wait for the final response once connected.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
/// First wait before the UDP request is sent again; it doubles each time.
const UDP_T1: Duration = Duration::from_millis(500);
/// Longest wait before the UDP request is sent again.
const UDP_T2: Duration = Duration::from_secs(4);
/// Longest wait for a TLS `close_notify` to a peer that stopped reading.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);
/// Most bytes buffered from a stream peer before its response is complete.
///
/// ## NIST 800-53 Rev5: SC-5
const MAX_STREAM_RESPONSE: usize = 16 * 1024;
/// End of a SIP header section.
const HEADERS_END: &[u8] = b"\r\n\r\n";

/// Told about a failed connect or TLS handshake, with the trunk address, so
/// the owner can count and audit it (a revoked trunk certificate).
pub type TlsErrorObserver = fn(&TransportError, IpAddr);

/// How a trunk is pinged.
#[derive(Debug, Clone)]
pub enum PingTransport {
    /// UDP.
    Udp,
    /// TCP.
    Tcp,
    /// TLS.
    Tls(TlsPing),
    /// The trunk cannot be pinged the way its calls go. It is not pinged at
    /// all and its reachability stays unknown.
    Unavailable {
        /// Why, for the log.
        reason: &'static str,
    },
}

/// What a TLS ping needs.
#[derive(Clone)]
pub struct TlsPing {
    /// Name the trunk's certificate is verified against.
    server_name: String,
    /// Client configuration of the trunk's calls.
    client: Arc<rustls::ClientConfig>,
    on_error: Option<TlsErrorObserver>,
    /// `client` is not the one of the trunk's calls, so what it does not
    /// accept says nothing about them.
    own_settings: bool,
}

impl std::fmt::Debug for TlsPing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsPing")
            .field("server_name", &self.server_name)
            .finish_non_exhaustive()
    }
}

impl PingTransport {
    /// TLS with the client configuration of the trunk's calls. Without one
    /// (no trust anchors, or no client certificate for a trunk that needs
    /// one) the trunk cannot be pinged; it is never pinged in cleartext.
    ///
    /// ## NIST 800-53 Rev5: SC-8, SC-23, IA-3
    #[must_use]
    pub fn tls(
        server_name: &str,
        client: Option<Arc<rustls::ClientConfig>>,
        on_error: Option<TlsErrorObserver>,
    ) -> Self {
        let Some(client) = client else {
            return Self::Unavailable {
                reason: "no TLS client configuration for this trunk \
                         (trust anchors or client certificate not loaded)",
            };
        };
        Self::Tls(TlsPing {
            server_name: bare_host(server_name).to_string(),
            client,
            on_error,
            own_settings: false,
        })
    }

    /// For a process that does not place the trunk's calls and has TLS
    /// settings of its own: trust anchors that are out of date here, or
    /// another lowest TLS version, must not take a working trunk down.
    /// Verification stays as strict; only the conclusion changes.
    ///
    /// ## NIST 800-53 Rev5: CP-8, SC-23
    #[must_use]
    pub const fn with_own_tls_settings(mut self) -> Self {
        if let Self::Tls(tls) = &mut self {
            tls.own_settings = true;
        }
        self
    }

    /// Via transport token (RFC 3261 §20.42).
    const fn via_token(&self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Tls(_) => "TLS",
            Self::Udp | Self::Unavailable { .. } => "UDP",
        }
    }

    /// `sips:` for TLS, `sip:` otherwise (RFC 3261 §26.2), as for a call.
    fn uri(&self, host: &str) -> SipUri {
        match self {
            Self::Tls(_) => SipUri::new_sips(host),
            _ => SipUri::new(host),
        }
    }
}

/// Why a ping has no 2xx.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PingFailure {
    /// The trunk cannot be reached, or did not answer 2xx.
    Trunk(String),
    /// This host could not send the ping, so it says nothing about the trunk.
    Local(String),
    /// The trunk answered, but its TLS handshake failed on settings that its
    /// calls may not share ([`PingTransport::with_own_tls_settings`]).
    TlsSettings(String),
}

impl PingFailure {
    /// Whether the fault may be this host's, so that the failure says
    /// nothing about the trunk.
    pub(crate) const fn is_unclear(&self) -> bool {
        matches!(self, Self::Local(_) | Self::TlsSettings(_))
    }

    /// A failed send or connect: this host's fault or the trunk's.
    ///
    /// ## NIST 800-53 Rev5: CP-8, SC-5
    fn from_io(what: &str, error: &std::io::Error) -> Self {
        let reason = format!("{what}: {error}");
        if uc_transport::is_local_fault(error) {
            Self::Local(reason)
        } else {
            Self::Trunk(reason)
        }
    }
}

impl std::fmt::Display for PingFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Trunk(reason) => f.write_str(reason),
            Self::Local(reason) => write!(f, "ping not sent: {reason}"),
            Self::TlsSettings(reason) => write!(
                f,
                "{reason} (are the trust anchors and the lowest TLS version here those of the daemon?)"
            ),
        }
    }
}

/// An OPTIONS request and what identifies its response.
struct Ping {
    bytes: Bytes,
    call_id: String,
    branch: String,
}

/// Pings `trunk` once and returns the response time in milliseconds.
///
/// Takes at most the sum of the timeouts above.
///
/// # Errors
///
/// [`PingFailure::Trunk`] when the trunk cannot be reached or gives no 2xx,
/// [`PingFailure::Local`] when this host could not send the ping,
/// [`PingFailure::TlsSettings`] when the TLS settings here may be at fault.
///
/// ## NIST 800-53 Rev5: SC-5, SC-8
pub async fn ping(trunk: &MonitoredTrunk, domain: &str) -> Result<u64, PingFailure> {
    let host = bare_host(&trunk.host);
    let target = resolve(host, trunk.port).await?;
    match &trunk.transport {
        PingTransport::Udp => ping_udp(trunk, target, domain).await,
        PingTransport::Tcp => {
            let connect = TcpTransport::connect(target.into());
            let conn = connect_within(connect, target, None).await?;
            ping_stream(&conn, trunk, domain).await
        }
        PingTransport::Tls(tls) => {
            let client = Arc::clone(&tls.client);
            let connect = TlsTransport::connect(target.into(), &tls.server_name, client);
            let conn = connect_within(connect, target, Some(tls)).await?;
            ping_stream(&conn, trunk, domain).await
        }
        PingTransport::Unavailable { reason } => Err(PingFailure::Local((*reason).to_string())),
    }
}

/// `host` without the brackets of an IPv6 reference.
pub(crate) fn bare_host(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host)
}

/// The address calls to the trunk use: the literal, or the first one of the
/// name. A name that does not resolve is not a sign that the trunk is down:
/// the resolver of this host may be, and a call resolves the name itself and
/// fails over when it cannot.
async fn resolve(host: &str, port: u16) -> Result<SocketAddr, PingFailure> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip.to_canonical(), port));
    }
    let lookup = timeout(RESOLVE_TIMEOUT, tokio::net::lookup_host((host, port)));
    let mut found = lookup
        .await
        .map_err(|_| PingFailure::Local(format!("timeout resolving {host}")))?
        .map_err(|e| PingFailure::Local(format!("cannot resolve {host}: {e}")))?;
    let first = found.next();
    first.ok_or_else(|| PingFailure::Local(format!("no address for {host}")))
}

async fn connect_within<T>(
    connect: impl Future<Output = Result<T, TransportError>>,
    target: SocketAddr,
    tls: Option<&TlsPing>,
) -> Result<T, PingFailure> {
    let connected = timeout(CONNECT_TIMEOUT, connect)
        .await
        .map_err(|_| PingFailure::Trunk(format!("Timeout connecting to {target}")))?;
    connected.map_err(|e| {
        if let Some(observe) = tls.and_then(|tls| tls.on_error) {
            observe(&e, target.ip());
        }
        match e {
            TransportError::ConnectFailed {
                local_fault: true, ..
            } => PingFailure::Local(e.to_string()),
            TransportError::TlsNotAccepted { .. }
            | TransportError::TlsPeerCertificateRejected { .. }
                if tls.is_some_and(|tls| tls.own_settings) =>
            {
                PingFailure::TlsSettings(e.to_string())
            }
            _ => PingFailure::Trunk(e.to_string()),
        }
    })
}

/// The local address the UDP ping leaves from: the zone's, or the one the
/// system routes from when there is none of the target's address family.
async fn udp_source(bind_ip: Option<IpAddr>, target: SocketAddr) -> Result<IpAddr, PingFailure> {
    if let Some(ip) = bind_ip.filter(|ip| ip.is_ipv4() == target.is_ipv4() && !ip.is_unspecified())
    {
        return Ok(ip);
    }
    let any: IpAddr = if target.is_ipv4() {
        Ipv4Addr::UNSPECIFIED.into()
    } else {
        Ipv6Addr::UNSPECIFIED.into()
    };
    // Connecting a UDP socket sends nothing; it selects the route.
    let probe = UdpSocket::bind((any, 0))
        .await
        .map_err(|e| PingFailure::Local(format!("bind failed: {e}")))?;
    probe
        .connect(target)
        .await
        .map_err(|e| PingFailure::from_io(&format!("no route to {target}"), &e))?;
    probe
        .local_addr()
        .map(|a| a.ip())
        .map_err(|e| PingFailure::Local(format!("no local address: {e}")))
}

async fn ping_udp(
    trunk: &MonitoredTrunk,
    target: SocketAddr,
    domain: &str,
) -> Result<u64, PingFailure> {
    let source = udp_source(trunk.bind_ip, target).await?;
    // Port 0, not the SIP port: see the module documentation.
    // NIST 800-53 Rev5: SC-5, SC-7
    let socket = UdpSocket::bind((source, 0))
        .await
        .map_err(|e| PingFailure::Local(format!("bind to {source} failed: {e}")))?;
    let local = socket
        .local_addr()
        .map_err(|e| PingFailure::Local(format!("no local address: {e}")))?;
    let ping = build_ping(trunk, domain, local)?;

    let start = Instant::now();
    let deadline = start + RESPONSE_TIMEOUT;
    // Timer E (RFC 3261 §17.1.2.2): one lost datagram is not a dead trunk.
    let mut resend_at = start;
    let mut wait = UDP_T1;
    let mut buf = vec![0u8; uc_transport::MAX_UDP_RECV_SIZE];
    // Bounded by the deadline, also while unrelated datagrams keep coming.
    while Instant::now() < deadline {
        if Instant::now() >= resend_at {
            socket
                .send_to(&ping.bytes, target)
                .await
                .map_err(|e| PingFailure::from_io("send failed", &e))?;
            resend_at += wait;
            wait = wait.saturating_mul(2).min(UDP_T2);
        }
        let until = resend_at.min(deadline);
        let Ok(received) = timeout_at(until, socket.recv_from(&mut buf)).await else {
            continue;
        };
        let (n, from) = received.map_err(|e| PingFailure::Trunk(format!("Receive failed: {e}")))?;
        if from.ip() != target.ip() {
            debug!(trunk_id = %trunk.trunk_id, source = %from, "Ignoring datagram from unexpected source");
            continue;
        }
        let datagram = buf.get(..n).unwrap_or_default();
        if let Some(result) = final_result(datagram, Framing::Datagram, &ping) {
            return result.map(|()| elapsed_ms(start));
        }
    }
    Err(no_response())
}

async fn ping_stream(
    conn: &dyn StreamTransport,
    trunk: &MonitoredTrunk,
    domain: &str,
) -> Result<u64, PingFailure> {
    let ping = build_ping(trunk, domain, conn.local_addr().as_std())?;
    let start = Instant::now();
    let exchange = timeout(RESPONSE_TIMEOUT, stream_exchange(conn, &ping)).await;
    let rtt = elapsed_ms(start);
    // The outcome is known; a peer that will not take the close is dropped.
    let _ = timeout(CLOSE_TIMEOUT, conn.close()).await;
    exchange
        .unwrap_or_else(|_| Err(no_response()))
        .map(|()| rtt)
}

/// Sends the request and reads until its final response. The caller bounds
/// the time.
async fn stream_exchange(conn: &dyn StreamTransport, ping: &Ping) -> Result<(), PingFailure> {
    conn.send(&ping.bytes, conn.peer_addr())
        .await
        .map_err(|e| PingFailure::Trunk(format!("Send failed: {e}")))?;
    let mut buf = BytesMut::new();
    loop {
        let read = conn
            .recv()
            .await
            .map_err(|e| PingFailure::Trunk(format!("Receive failed: {e}")))?;
        buf.extend_from_slice(&read.data);
        while let Some(message) = next_message(&mut buf)? {
            if let Some(result) = final_result(&message, Framing::Stream, ping) {
                return result;
            }
        }
        // NIST 800-53 Rev5: SC-5
        if buf.len() > MAX_STREAM_RESPONSE {
            return Err(PingFailure::Trunk("Response too large".to_string()));
        }
    }
}

/// Takes the next complete message off a stream (RFC 3261 §18.3), skipping
/// keep-alive CRLFs before it.
///
/// ## NIST 800-53 Rev5: SI-10
fn next_message(buf: &mut BytesMut) -> Result<Option<Bytes>, PingFailure> {
    while buf.starts_with(b"\r\n") {
        buf.advance(2);
    }
    let end = buf
        .windows(HEADERS_END.len())
        .position(|w| w == HEADERS_END)
        .map(|at| at.saturating_add(HEADERS_END.len()));
    let Some(head) = end.and_then(|end| buf.get(..end)) else {
        return Ok(None);
    };
    let total = SipMessage::stream_message_len(head)
        .map_err(|e| PingFailure::Trunk(format!("Invalid SIP on the connection: {e}")))?;
    Ok((buf.len() >= total).then(|| buf.split_to(total).freeze()))
}

/// The outcome in `raw`, or `None` when it is not the final response to the
/// ping: another message, or a provisional response.
///
/// ## NIST 800-53 Rev5: SI-10; RFC 3261 §17.1.3
fn final_result(raw: &[u8], framing: Framing, ping: &Ping) -> Option<Result<(), PingFailure>> {
    let response = match SipMessage::parse_with(raw, framing) {
        Ok(SipMessage::Response(response)) => response,
        Ok(SipMessage::Request(_)) => return None,
        Err(e) => {
            debug!(error = %e, "Ignoring a message that is not valid SIP");
            return None;
        }
    };
    let cseq = response.headers.cseq_parsed();
    if response.headers.via_branch().as_ref() != Some(&ping.branch)
        || response.headers.call_id() != Some(ping.call_id.as_str())
        || cseq.is_none_or(|c| c.method != Method::Options)
    {
        debug!("Ignoring a SIP response that is not to this ping");
        return None;
    }
    match response.status.code() {
        ..200 => None,
        200..300 => Some(Ok(())),
        code => Some(Err(PingFailure::Trunk(format!(
            "Trunk responded with {code}"
        )))),
    }
}

/// Builds the OPTIONS request sent from `local`.
///
/// ## RFC 3261 §8.1.1, §18.1.1; RFC 3581 §3 (`rport` on UDP)
fn build_ping(
    trunk: &MonitoredTrunk,
    domain: &str,
    local: SocketAddr,
) -> Result<Ping, PingFailure> {
    let host = bare_host(&trunk.host);
    let transport = &trunk.transport;
    let mut uri = transport.uri(host).with_port(trunk.port);
    if matches!(transport, PingTransport::Tcp) {
        uri = uri.with_param("transport", Some("tcp".to_string()));
    }
    let sent_by = match local.ip().to_canonical() {
        IpAddr::V4(ip) => ip.to_string(),
        IpAddr::V6(ip) => format!("[{ip}]"),
    };
    let branch = generate_branch();
    let mut via = ViaHeader::new(transport.via_token(), sent_by)
        .with_port(local.port())
        .with_branch(branch.clone());
    if matches!(transport, PingTransport::Udp) {
        via = via.with_rport();
    }
    let call_id = generate_call_id(domain);
    let request = RequestBuilder::options(uri)
        .via(&via)
        .from_auto(SipUri::new(domain).with_user("sbc-monitor"), None)
        .to_uri(transport.uri(host), None)
        .call_id(&call_id)
        .cseq(1)
        .max_forwards(70)
        .build_with_defaults()
        .map_err(|e| PingFailure::Local(format!("cannot build OPTIONS: {e}")))?;
    Ok(Ping {
        bytes: SipMessage::Request(request).to_bytes(),
        call_id,
        branch,
    })
}

fn no_response() -> PingFailure {
    PingFailure::Trunk("Timeout waiting for a response".to_string())
}

fn elapsed_ms(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
#[path = "ping_tests.rs"]
mod tests;
