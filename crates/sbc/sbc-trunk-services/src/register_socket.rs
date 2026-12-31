//! The UDP socket a carrier REGISTER leaves from, and the way its response
//! comes back.
//!
//! A REGISTER leaves from the port the SBC takes calls on, so that the
//! registration keeps the NAT mapping of that port open. Two sockets on one
//! UDP port do not both receive what arrives there, so there is one only:
//!
//! - In the daemon it is the SIP listener itself. The SIP stack hands the
//!   responses over through [`RegisterResponses`].
//! - In `sbc-trunk-agent`, which has no listener, it is a socket that all
//!   trunks share and that refuses to share its port with another socket.
//!
//! ## NIST 800-53 Rev5 Controls
//!
//! - **SC-5**: no second socket on the port of a listener; every wait and
//!   every table is bounded
//! - **SI-10**: only the response to a request that is waiting is taken
//!
//! ## RFC 3261 §17.1.3, §18.1.1; RFC 3581 §3

use proto_sip::{Method, SipMessage, SipRequest, SipResponse};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::sync::{oneshot, watch};
use tracing::{debug, info, warn};
use uc_transport::listener::ListenerConfig;
use uc_transport::udp::UdpTransport;
use uc_transport::{Transport, TransportType};

/// The SIP port: what a carrier is told to send calls to when the REGISTER
/// does not leave from a listener, and the port of a socket of the registrar.
pub const SIP_PORT: u16 = 5060;
/// Longest wait for the final response to one REGISTER.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);
/// Wait after a failed receive, so that a broken socket does not spin.
const RECEIVE_RETRY: Duration = Duration::from_secs(1);

/// The REGISTER requests that wait for a response, by Via branch.
///
/// At most one entry per registration loop: each has one request in flight,
/// and its entry goes away with the wait ([`Expected`]).
#[derive(Debug)]
pub struct RegisterResponses {
    pending: Mutex<HashMap<String, Pending>>,
    /// Whether the socket is being read. Until then a response would only
    /// be found after the wait for it has ended.
    reading: watch::Sender<bool>,
}

#[derive(Debug)]
struct Pending {
    call_id: String,
    sequence: u32,
    registrar: IpAddr,
    reply: oneshot::Sender<SipResponse>,
}

impl Default for RegisterResponses {
    fn default() -> Self {
        Self {
            pending: Mutex::default(),
            reading: watch::Sender::new(false),
        }
    }
}

impl RegisterResponses {
    /// Says that the socket is read from now on, which lets REGISTER go out.
    pub fn set_reading(&self) {
        self.reading.send_replace(true);
    }

    /// Takes `response` if it answers a REGISTER that waits: same branch,
    /// Call-ID and `CSeq`, from the address the request went to. `false`
    /// means that it is not one of ours.
    ///
    /// ## NIST 800-53 Rev5: SI-10; RFC 3261 §17.1.3
    pub fn deliver(&self, response: &SipResponse, source: IpAddr) -> bool {
        let headers = &response.headers;
        let Some(cseq) = headers
            .cseq_parsed()
            .filter(|c| c.method == Method::Register)
        else {
            return false;
        };
        let Some(branch) = headers.via_branch() else {
            return false;
        };
        let ours = |p: &Pending| {
            p.registrar == source.to_canonical()
                && p.sequence == cseq.sequence
                && headers.call_id() == Some(p.call_id.as_str())
        };
        // A provisional response is ours too, but the wait goes on.
        let is_final = response.status.code() >= 200;
        let mut pending = self.pending.lock().unwrap_or_else(PoisonError::into_inner);
        let known = pending.get(&branch).is_some_and(ours);
        let waiting = (known && is_final)
            .then(|| pending.remove(&branch))
            .flatten();
        drop(pending);
        if let Some(p) = waiting
            && p.reply.send(response.clone()).is_err()
        {
            debug!("REGISTER response after the end of the wait");
        }
        known
    }

    /// Expects the response to `request` from `registrar`.
    fn expect(
        self: &Arc<Self>,
        request: &SipRequest,
        registrar: IpAddr,
    ) -> Result<Expected, String> {
        let headers = &request.headers;
        let (Some(branch), Some(call_id), Some(cseq)) = (
            headers.via_branch(),
            headers.call_id(),
            headers.cseq_parsed(),
        ) else {
            return Err("REGISTER without Via branch, Call-ID or CSeq".to_string());
        };
        let (reply, response) = oneshot::channel();
        let entry = Pending {
            call_id: call_id.to_string(),
            sequence: cseq.sequence,
            registrar: registrar.to_canonical(),
            reply,
        };
        self.pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(branch.clone(), entry);
        Ok(Expected {
            branch,
            response,
            responses: Arc::clone(self),
        })
    }
}

/// One expected response. Dropping it (a timeout, or the loop of a trunk
/// that is removed) ends the wait and frees the entry.
struct Expected {
    branch: String,
    response: oneshot::Receiver<SipResponse>,
    responses: Arc<RegisterResponses>,
}

impl Drop for Expected {
    fn drop(&mut self) {
        self.responses
            .pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.branch);
    }
}

/// Where the REGISTERs of a [`crate::registrar::TrunkRegistrar`] leave from.
#[derive(Debug)]
pub enum RegisterSockets {
    /// The SIP listeners of this process, which their owner reads.
    Listeners {
        sockets: Vec<Arc<UdpTransport>>,
        responses: Arc<RegisterResponses>,
    },
    /// Sockets of the registrar.
    Own(OwnSockets),
}

/// Sockets of a process without a SIP listener.
#[derive(Debug)]
pub struct OwnSockets {
    responses: Arc<RegisterResponses>,
    /// The socket on `port` of each bind address, open from the first use on.
    fixed: tokio::sync::Mutex<HashMap<IpAddr, ReadSocket>>,
    port: u16,
}

/// A socket and the task that reads it, which ends with it.
#[derive(Debug, Clone)]
struct ReadSocket {
    socket: Arc<UdpTransport>,
    reader: Arc<Reader>,
}

#[derive(Debug)]
struct Reader(tokio::task::JoinHandle<()>);

impl Drop for Reader {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The way of one registration: a socket and the registrar's address.
pub struct Route {
    socket: Arc<UdpTransport>,
    responses: Arc<RegisterResponses>,
    /// Keeps the reader of an own socket running.
    _reader: Option<Arc<Reader>>,
    /// The registrar.
    pub target: SocketAddr,
    /// What the Via header names.
    pub local: SocketAddr,
    /// The port on which the SBC takes calls.
    pub contact_port: u16,
}

impl RegisterSockets {
    /// Own sockets: with a bind address on `port` of it, else on any port.
    pub fn own(port: u16) -> Self {
        let responses = RegisterResponses::default();
        responses.set_reading();
        Self::Own(OwnSockets {
            responses: Arc::new(responses),
            fixed: tokio::sync::Mutex::default(),
            port,
        })
    }

    /// The way to the first of `targets` that can be reached, preferring the
    /// address family of `bind_ip`.
    pub async fn route(
        &self,
        targets: &[SocketAddr],
        bind_ip: Option<IpAddr>,
    ) -> Result<Route, String> {
        let mut targets = targets.to_vec();
        targets.sort_by_key(|t| bind_ip.is_some_and(|ip| ip.is_ipv4() != t.is_ipv4()));
        let first = targets.first().ok_or("No address of the registrar")?;
        let (sockets, responses, reader) = match self {
            Self::Listeners { sockets, responses } => {
                wait_until_read(responses).await?;
                (sockets.clone(), responses, None)
            }
            Self::Own(own) => {
                let ReadSocket { socket, reader } = own.socket(bind_ip, *first).await?;
                (vec![socket], &own.responses, Some(reader))
            }
        };
        let (socket, target) = targets
            .iter()
            .find_map(|t| pick(&sockets, bind_ip, *t).map(|s| (s, *t)))
            .ok_or_else(|| format!("No UDP SIP socket can reach {first}"))?;
        let bound = socket.local_addr();
        let contact_port = match self {
            Self::Listeners { .. } => bound.port(),
            Self::Own(_) => SIP_PORT,
        };
        Ok(Route {
            local: SocketAddr::new(source_ip(&socket, bind_ip, target).await?, bound.port()),
            socket: Arc::clone(&socket),
            responses: Arc::clone(responses),
            _reader: reader,
            target,
            contact_port,
        })
    }
}

impl OwnSockets {
    async fn socket(
        &self,
        bind_ip: Option<IpAddr>,
        target: SocketAddr,
    ) -> Result<ReadSocket, String> {
        let Some(ip) = bind_ip else {
            return self.open(SocketAddr::new(any_address(target), 0)).await;
        };
        let mut fixed = self.fixed.lock().await;
        if let Some(open) = fixed.get(&ip) {
            return Ok(open.clone());
        }
        let opened = self.open(SocketAddr::new(ip, self.port)).await?;
        info!(local = %opened.socket.local_addr(), "Trunk registration socket open");
        fixed.insert(ip, opened.clone());
        drop(fixed);
        Ok(opened)
    }

    /// Opens a socket and reads it. Without `SO_REUSEADDR` the bind fails
    /// when another socket has the port, whose datagrams this one would
    /// otherwise take.
    ///
    /// ## NIST 800-53 Rev5: SC-5, SC-7
    async fn open(&self, addr: SocketAddr) -> Result<ReadSocket, String> {
        let config = ListenerConfig::new(addr.into(), TransportType::Udp).with_reuse_address(false);
        let socket = UdpTransport::bind_with_config(config)
            .await
            .map_err(|e| format!("Cannot open {addr} for REGISTER alone: {e}"))?;
        let socket = Arc::new(socket);
        let task = read_responses(Arc::clone(&socket), Arc::clone(&self.responses));
        Ok(ReadSocket {
            socket,
            reader: Arc::new(Reader(tokio::spawn(task))),
        })
    }
}

impl Route {
    /// Sends `request` and waits for its final response.
    ///
    /// ## NIST 800-53 Rev5: SC-5
    // POAM: POA&M-275 — over UDP whatever the trunk's protocol is.
    pub async fn exchange(&self, request: SipRequest) -> Result<SipResponse, String> {
        let mut expected = self.responses.expect(&request, self.target.ip())?;
        let bytes = SipMessage::Request(request).to_bytes();
        self.socket
            .send(&bytes, &self.target.into())
            .await
            .map_err(|e| format!("Send failed: {e}"))?;
        tokio::time::timeout(RESPONSE_TIMEOUT, &mut expected.response)
            .await
            .map_err(|_| "Timeout waiting for response".to_string())?
            .map_err(|_| "Registration was stopped".to_string())
    }
}

/// Waits for the receive loops of the listeners to start.
async fn wait_until_read(responses: &RegisterResponses) -> Result<(), String> {
    let mut reading = responses.reading.subscribe();
    reading
        .wait_for(|reading| *reading)
        .await
        .map(|_| ())
        .map_err(|_| "The SIP listener is gone".to_string())
}

/// Reads an own socket for as long as it is in use. Nothing but responses to
/// REGISTER is expected there, and nothing else is answered.
async fn read_responses(socket: Arc<UdpTransport>, responses: Arc<RegisterResponses>) {
    loop {
        let received = match socket.recv().await {
            Ok(received) => received,
            Err(e) => {
                warn!(error = %e, "Receive on the trunk registration socket failed");
                tokio::time::sleep(RECEIVE_RETRY).await;
                continue;
            }
        };
        let source = received.source;
        let taken = match SipMessage::parse(&received.data) {
            Ok(SipMessage::Response(r)) => responses.deliver(&r, source.ip()),
            _ => false,
        };
        if !taken {
            debug!(%source, "Ignoring a datagram that is no response to a REGISTER");
        }
    }
}

/// The socket to reach `target` from: the one on `bind_ip`, else one on all
/// addresses, else any other.
fn pick(
    sockets: &[Arc<UdpTransport>],
    bind_ip: Option<IpAddr>,
    target: SocketAddr,
) -> Option<Arc<UdpTransport>> {
    let rank = |ip: IpAddr| match ip {
        ip if Some(ip) == bind_ip => 0,
        ip if ip.is_unspecified() => 1,
        _ => 2,
    };
    sockets
        .iter()
        .filter(|s| reaches(s.local_addr().ip(), target.ip()))
        .min_by_key(|s| rank(s.local_addr().ip()))
        .cloned()
}

/// Whether a socket bound to `local` can send to `target`. One on `::` also
/// serves IPv4 (see [`UdpTransport::bind`]).
const fn reaches(local: IpAddr, target: IpAddr) -> bool {
    let family = local.is_ipv4() == target.is_ipv4()
        || (local.is_ipv6() && local.is_unspecified() && target.is_ipv4());
    family && (!local.is_loopback() || target.is_loopback())
}

/// The address the Via header names: the one of the socket, or for a socket
/// on all addresses `bind_ip` or, without one of the right family, the one
/// the system routes from.
async fn source_ip(
    socket: &UdpTransport,
    bind_ip: Option<IpAddr>,
    target: SocketAddr,
) -> Result<IpAddr, String> {
    let bound = socket.local_addr().ip();
    if !bound.is_unspecified() {
        return Ok(bound);
    }
    let usable = |ip: &IpAddr| ip.is_ipv4() == target.is_ipv4() && !ip.is_unspecified();
    if let Some(ip) = bind_ip.filter(usable) {
        return Ok(ip);
    }
    // Connecting a UDP socket sends nothing; it selects the route.
    let probe = UdpSocket::bind((any_address(target), 0))
        .await
        .map_err(|e| format!("Probe bind failed: {e}"))?;
    probe
        .connect(target)
        .await
        .map_err(|e| format!("No route to {target}: {e}"))?;
    let local = probe.local_addr();
    local.map(|a| a.ip()).map_err(|e| e.to_string())
}

const fn any_address(target: SocketAddr) -> IpAddr {
    if target.is_ipv4() {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V6(Ipv6Addr::UNSPECIFIED)
    }
}

#[cfg(test)]
#[path = "register_socket_tests.rs"]
mod tests;
