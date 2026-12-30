//! SIP Transport Layer for the client.
//!
//! Handles TLS connections to SIP registrars and proxies,
//! sending SIP requests and receiving responses.
//!
//! ## CNSA 2.0 Compliance
//!
//! - TLS 1.3 only
//! - AES-256-GCM cipher suite
//! - P-384 ECDHE key exchange
//!
//! ## Certificate Verification Modes
//!
//! The transport supports three verification modes:
//!
//! - **Insecure** (development only): Accepts all certificates without validation.
//!   Use only for local development with self-signed certificates.
//!
//! - **System** (default): Uses the operating system's trusted CA store.
//!   On Windows, this uses the Windows Certificate Store.
//!   On macOS/Linux, uses the platform's trusted CA bundle.
//!
//! - **Custom**: Uses a user-provided set of trusted CA certificates.
//!   For environments with private CAs (e.g., government networks).

use crate::{AppError, AppResult};
use bytes::BytesMut;
use proto_sip::message::{Framing, SipMessage, SipRequest, SipResponse};
// Only the debug-only `InsecureCertVerifier` needs these; gating them keeps
// release builds warning-free.
#[cfg(debug_assertions)]
use rustls::DigitallySignedStruct;
#[cfg(debug_assertions)]
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
#[cfg(debug_assertions)]
use rustls::pki_types::UnixTime;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::sign::CertifiedKey;
use rustls::{ClientConfig, RootCertStore, SignatureScheme};
use std::collections::HashMap;
use std::fmt::Debug;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
#[cfg(feature = "insecure-transports")]
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, RwLock, mpsc};
use tokio_rustls::{TlsConnector, client::TlsStream};
use tracing::{debug, error, info, trace, warn};
use zeroize::Zeroizing;

/// Certificate verification mode for TLS connections.
#[derive(Debug, Clone, Default)]
pub enum CertVerificationMode {
    /// Accept all certificates (DEVELOPMENT ONLY).
    /// Use only for local testing with self-signed certificates.
    /// Only available in debug builds.
    #[cfg(debug_assertions)]
    Insecure,

    /// Use the operating system's trusted CA store (default).
    /// On Windows: Windows Certificate Store (ROOT store).
    /// On macOS/Linux: Platform trust store via rustls-native-certs.
    #[default]
    System,

    /// Use custom trusted CA certificates.
    /// For environments with private CAs.
    Custom {
        /// DER-encoded trusted CA certificates.
        trusted_certs: Vec<Vec<u8>>,
    },
}

/// A certificate verifier that accepts all certificates.
/// Used for development/testing with self-signed certificates.
/// WARNING: Do NOT use in production!
#[cfg(debug_assertions)]
#[derive(Debug)]
struct InsecureCertVerifier;

#[cfg(debug_assertions)]
impl ServerCertVerifier for InsecureCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        warn!("INSECURE: Accepting certificate without validation (development mode)");
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        // CNSA 2.0 preferred schemes first
        vec![
            SignatureScheme::ECDSA_NISTP384_SHA384,
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::RSA_PSS_SHA384,
            SignatureScheme::RSA_PSS_SHA256,
            SignatureScheme::RSA_PKCS1_SHA384,
            SignatureScheme::RSA_PKCS1_SHA256,
        ]
    }
}

/// Client certificate resolver for mTLS.
///
/// Provides client certificates during TLS handshake for mutual authentication.
#[derive(Debug)]
struct ClientCertResolver {
    /// The certified key for client authentication.
    certified_key: Option<Arc<CertifiedKey>>,
}

impl ClientCertResolver {
    /// Creates a resolver with the given certificate chain and PKCS#8 key.
    ///
    /// The key must be ECDSA P-384, the leaf certificate must carry its
    /// public key and be signed with ecdsa-with-SHA384 (CNSA 2.0). Anything
    /// else is an error; there is no fallback to a handshake without a
    /// client certificate (rustls would send an empty `Certificate` if the
    /// key could not sign `ecdsa_secp384r1_sha384`).
    // NIST 800-53 Rev5: IA-2, IA-3, IA-5(2), SC-13
    fn with_cert(cert_chain_der: &[Vec<u8>], key_der: &[u8]) -> AppResult<Self> {
        client_sip_ua::dtls_identity::check_user_identity(cert_chain_der, key_der).map_err(
            |e| {
                error!(error = %e, "Client certificate refused for mTLS");
                AppError::Sip(format!("Unusable client certificate or private key: {e}"))
            },
        )?;

        let key = PrivateKeyDer::try_from(key_der)
            .map_err(|e| AppError::Sip(format!("Invalid private key format: {e}")))?;
        let signing_key =
            rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).map_err(|e| {
                error!(error = %e, "Failed to parse private key for client auth");
                AppError::Sip(format!("Unusable client certificate private key: {e}"))
            })?;
        if signing_key
            .choose_scheme(&[SignatureScheme::ECDSA_NISTP384_SHA384])
            .is_none()
        {
            error!("Client private key cannot sign ecdsa_secp384r1_sha384");
            return Err(AppError::Sip(
                "Client private key must be ECDSA P-384 (CNSA 2.0)".to_string(),
            ));
        }

        let certs: Vec<CertificateDer<'static>> = cert_chain_der
            .iter()
            .map(|c| CertificateDer::from(c.clone()))
            .collect();
        let certified_key = CertifiedKey::new(certs, signing_key);
        certified_key.keys_match().map_err(|e| {
            error!(error = %e, "Client certificate does not match the private key");
            AppError::Sip(format!(
                "Client certificate does not match the private key: {e}"
            ))
        })?;
        Ok(Self {
            certified_key: Some(Arc::new(certified_key)),
        })
    }
}

impl rustls::client::ResolvesClientCert for ClientCertResolver {
    fn resolve(
        &self,
        _root_hint_subjects: &[&[u8]],
        _sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        if self.certified_key.is_some() {
            debug!("Providing client certificate for mTLS");
        }
        self.certified_key.clone()
    }

    fn has_certs(&self) -> bool {
        self.certified_key.is_some()
    }
}

/// Maximum SIP message size (64KB should be plenty for SIP).
const MAX_SIP_MESSAGE_SIZE: usize = 65536;

/// Starts a UDP receive loop in a dedicated thread using blocking I/O.
///
/// This is a workaround for Tauri's async runtime issues with `tokio::spawn`.
/// The thread will run indefinitely, receiving UDP packets and sending them
/// through the provided channel.
///
/// # Arguments
/// * `local_addr` - The local address to bind to (e.g., "0.0.0.0:12345")
/// * `event_tx` - Async channel to send transport events to
///
/// # Returns
/// A `JoinHandle` for the spawned thread (can be ignored if you don't need to join).
// NIST 800-53 Rev5: SC-8, CM-7 (no cleartext SIP listener in TLS-only builds).
#[cfg(feature = "insecure-transports")]
pub fn start_udp_receive_thread(
    local_addr: std::net::SocketAddr,
    event_tx: mpsc::Sender<TransportEvent>,
) -> std::thread::JoinHandle<()> {
    info!(local_addr = %local_addr, "Starting UDP receive thread (blocking I/O)");

    std::thread::spawn(move || {
        // Create a blocking std UDP socket
        let socket = match std::net::UdpSocket::bind(local_addr) {
            Ok(s) => {
                info!(local_addr = %local_addr, "UDP receive thread: socket bound");
                s
            }
            Err(e) => {
                error!(error = %e, "UDP receive thread: failed to bind socket");
                return;
            }
        };

        let mut buf = vec![0u8; MAX_SIP_MESSAGE_SIZE];
        info!("UDP receive thread: entering receive loop");

        loop {
            match socket.recv_from(&mut buf) {
                Ok((n, source)) => {
                    debug!(source = %source, size = n, "UDP receive thread: received packet");

                    match SipMessage::parse(&buf[..n]) {
                        Ok(message) => {
                            debug!(source = %source, "UDP receive thread: parsed SIP message");
                            trace!(source = %source, "\n{message}");
                            let event = match message {
                                SipMessage::Request(request) => TransportEvent::RequestReceived {
                                    request,
                                    source,
                                    transport: SipTransportKind::Udp,
                                },
                                SipMessage::Response(response) => {
                                    debug!(status = %response.status, "UDP receive thread: SIP response");
                                    TransportEvent::ResponseReceived { response, source }
                                }
                            };

                            // Send event to async channel (blocking send from sync context)
                            if event_tx.blocking_send(event).is_err() {
                                error!("UDP receive thread: event channel closed, exiting");
                                return;
                            }
                        }
                        Err(e) => {
                            warn!(error = %e, source = %source, "UDP receive thread: parse error");
                            if let Ok(raw) = std::str::from_utf8(&buf[..n]) {
                                debug!(raw_message = %raw, "UDP receive thread: raw message");
                            }
                        }
                    }
                }
                Err(e) => {
                    error!(error = %e, "UDP receive thread: recv error");
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
    })
}

/// Runs a UDP receive loop that dispatches received SIP messages to the event channel.
///
/// This function spawns a dedicated thread to receive UDP messages using blocking I/O,
/// which works around issues with Tauri's async runtime and tokio's UDP socket.
///
/// NOTE: This function takes ownership of the `Arc<UdpSocket>` and converts it to a
/// `std::net::UdpSocket` for blocking receive. The socket should not be used for
/// send after calling this function - use a separate socket or call this before
/// the socket is stored for sending.
///
/// # Arguments
/// * `socket` - The UDP socket to receive from (will be converted to blocking)
/// * `event_tx` - Channel to send transport events to
// NIST 800-53 Rev5: SC-8, CM-7 (no cleartext SIP listener in TLS-only builds).
#[cfg(feature = "insecure-transports")]
pub async fn run_udp_receive_loop(socket: Arc<UdpSocket>, event_tx: mpsc::Sender<TransportEvent>) {
    // Log socket info for debugging
    let local_addr = socket.local_addr().ok();
    if let Some(ref addr) = local_addr {
        info!(
            local_addr = %addr,
            socket_ptr = ?Arc::as_ptr(&socket),
            "Setting up UDP receive with blocking I/O in dedicated thread"
        );
    }

    // Clone the socket's underlying std socket for blocking receive
    // We use try_clone on the std socket obtained via try_recv_from
    // Actually, we need to work with the Arc<UdpSocket> directly
    // Let's spawn a blocking task instead

    // Use tokio's spawn_blocking for actual blocking receive
    let socket_clone = socket;
    tokio::task::spawn_blocking(move || {
        info!("UDP receive thread started (blocking)");
        let mut buf = vec![0u8; MAX_SIP_MESSAGE_SIZE];

        loop {
            // Use the tokio socket's underlying std socket for blocking receive
            // This is a workaround - we're doing blocking I/O on the tokio socket
            // from a blocking thread context
            match socket_clone.try_recv_from(&mut buf) {
                Ok((n, source)) => {
                    debug!(source = %source, size = n, "Received UDP packet (blocking thread)");

                    match SipMessage::parse(&buf[..n]) {
                        Ok(message) => {
                            debug!(source = %source, "Parsed SIP message via UDP");
                            trace!(source = %source, "\n{message}");
                            let event = match message {
                                SipMessage::Request(request) => {
                                    debug!(method = %request.method, "Received SIP request via UDP");
                                    TransportEvent::RequestReceived {
                                        request,
                                        source,
                                        transport: SipTransportKind::Udp,
                                    }
                                }
                                SipMessage::Response(response) => {
                                    debug!(status = %response.status, "Received SIP response via UDP");
                                    TransportEvent::ResponseReceived { response, source }
                                }
                            };
                            // Use blocking send from sync context
                            if event_tx.blocking_send(event).is_err() {
                                error!("UDP receive thread: event channel closed");
                                return;
                            }
                        }
                        Err(e) => {
                            warn!(error = %e, source = %source, "Failed to parse UDP SIP message");
                            if let Ok(raw) = std::str::from_utf8(&buf[..n]) {
                                debug!(raw_message = %raw, "Raw UDP message");
                            }
                        }
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    // Periodic log
                    static COUNTER: std::sync::atomic::AtomicU64 =
                        std::sync::atomic::AtomicU64::new(0);
                    // No data available, sleep a bit and try again
                    std::thread::sleep(std::time::Duration::from_millis(10));
                    let count = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if count.is_multiple_of(500) {
                        debug!(poll_count = count, "UDP receive (blocking) still polling");
                    }
                }
                Err(e) => {
                    error!(error = %e, "UDP receive error (blocking thread)");
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            }
        }
    });
}

/// Parses a received UDP datagram into a transport event, logging failures.
#[cfg(feature = "insecure-transports")]
fn parse_udp_datagram(buf: &[u8], source: SocketAddr) -> Option<TransportEvent> {
    match SipMessage::parse(buf) {
        Ok(SipMessage::Request(request)) => {
            debug!(method = %request.method, source = %source, "Received SIP request via UDP");
            Some(TransportEvent::RequestReceived {
                request,
                source,
                transport: SipTransportKind::Udp,
            })
        }
        Ok(SipMessage::Response(response)) => {
            debug!(status = %response.status, source = %source, "Received SIP response via UDP");
            Some(TransportEvent::ResponseReceived { response, source })
        }
        Err(e) => {
            warn!(error = %e, source = %source, "Failed to parse UDP SIP message");
            if let Ok(raw) = std::str::from_utf8(buf) {
                debug!(raw_message = %raw, "Raw UDP message");
            }
            None
        }
    }
}

/// Runs an async UDP receive loop dispatching SIP messages to the event channel.
///
/// Unlike [`run_udp_receive_loop`] — a blocking-pool spin loop kept as a
/// workaround for Tauri's async runtime — this awaits the socket directly and
/// is therefore cancellable via `JoinHandle::abort()`. The FFI layer requires
/// that: blocking-pool tasks cannot be aborted, so they wedge the owned
/// runtime's shutdown (`Runtime::drop` waits on the blocking pool).
// NIST 800-53 Rev5: SC-8, CM-7 (no cleartext SIP listener in TLS-only builds).
#[cfg(feature = "insecure-transports")]
pub async fn run_udp_receive_loop_async(
    socket: Arc<UdpSocket>,
    event_tx: mpsc::Sender<TransportEvent>,
) {
    if let Ok(addr) = socket.local_addr() {
        info!(local_addr = %addr, "Starting async UDP receive loop");
    }
    let mut buf = vec![0u8; MAX_SIP_MESSAGE_SIZE];
    loop {
        match socket.recv_from(&mut buf).await {
            Ok((n, source)) => {
                if let Some(event) = parse_udp_datagram(&buf[..n], source)
                    && event_tx.send(event).await.is_err()
                {
                    info!("UDP receive loop: event channel closed, stopping");
                    return;
                }
            }
            Err(e) => {
                error!(error = %e, "UDP receive loop: recv error");
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
    }
}

/// Transport a SIP request was received on.
///
/// Carried on [`TransportEvent::RequestReceived`] so the response goes back
/// on the transport the request arrived on (RFC 3261 §18.2.2) instead of one
/// inferred from peer-controlled Via text. Default (TLS-only) builds have no
/// `Udp` variant, so a cleartext response path cannot be selected at all.
// NIST 800-53 Rev5: SC-8, SC-8(1) (signaling stays on the protected transport).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SipTransportKind {
    /// The TLS connection to the peer.
    Tls,
    /// The connectionless UDP socket (lab / commercial-provider testing).
    #[cfg(feature = "insecure-transports")]
    Udp,
}

/// Events from the transport layer.
#[derive(Debug, Clone)]
pub enum TransportEvent {
    /// Received a SIP response.
    ResponseReceived {
        /// The SIP response.
        response: SipResponse,
        /// Source address.
        source: SocketAddr,
    },
    /// Received an incoming SIP request (e.g., incoming INVITE).
    RequestReceived {
        /// The SIP request.
        request: SipRequest,
        /// Source address.
        source: SocketAddr,
        /// Transport the request arrived on; the response is sent on it.
        transport: SipTransportKind,
    },
    /// Connection established to a peer.
    Connected {
        /// Peer address.
        peer: SocketAddr,
    },
    /// Connection lost to a peer.
    Disconnected {
        /// Peer address.
        peer: SocketAddr,
        /// Reason for disconnection.
        reason: String,
    },
    /// Transport error occurred.
    Error {
        /// Error message.
        message: String,
    },
}

/// Write half of a TLS stream to a SIP peer.
type TlsWriteHalf = tokio::io::WriteHalf<TlsStream<TcpStream>>;

/// Deadline for writing one SIP message (write + flush) on an established
/// stream connection (SR-45 / SEC-1). A peer that stops reading (zero
/// window, black-holed ACKs) fills the send buffer; without a deadline the
/// sender, and the event pump it runs on, would wait forever.
pub(crate) const SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Active TLS connection to a SIP peer (write half only), as stored in the
/// connections map.
///
/// The read half lives in the per-connection receive task: a read must
/// never execute under the shared connections lock, or every sender
/// deadlocks behind a receive that is itself waiting for the response to
/// the message the sender is trying to write. Writes do not run under the
/// map lock either: senders clone the [`TlsWriter`] handle, release the map
/// and then write, so one stalled peer cannot block traffic to any other
/// peer or the receive tasks.
///
/// Dropping the entry (remove, replace, `clear`) drops `_close_tx`, which
/// tells the receive task to stop and release its read half, so an evicted
/// connection's socket is actually closed.
///
/// Generic over the byte sink only so eviction can be exercised without a
/// TLS peer; production code uses the default.
struct TlsConnection<W = TlsWriteHalf> {
    /// Shareable write handle.
    writer: TlsWriter<W>,
    /// Close signal for this connection's receive task (never sent; the
    /// drop is the signal).
    _close_tx: tokio::sync::oneshot::Sender<()>,
}

/// Cloneable write handle to one TLS connection.
struct TlsWriter<W = TlsWriteHalf> {
    /// TLS stream write half; the mutex serialises whole messages so two
    /// senders never interleave bytes on the stream.
    write_half: Arc<Mutex<W>>,
    /// Peer address.
    peer_addr: SocketAddr,
    /// Per-connection id, unique within one [`SipTransport`]. Eviction
    /// removes a map entry only when its generation still matches, so a
    /// stale sender or an orphaned reader cannot evict a newer connection
    /// to the same peer.
    generation: u64,
    /// Set while a message is being written and cleared only when its
    /// write and flush complete. Left set when a send times out or fails,
    /// since part of a TLS record (or SIP message) may then be on the
    /// stream; every later send on this connection, including from a clone
    /// taken before eviction, is refused. Only read or written while
    /// `write_half` is locked, so the mutex orders it (`Relaxed` suffices).
    poisoned: Arc<AtomicBool>,
}

impl<W> Clone for TlsWriter<W> {
    fn clone(&self) -> Self {
        Self {
            write_half: Arc::clone(&self.write_half),
            peer_addr: self.peer_addr,
            generation: self.generation,
            poisoned: Arc::clone(&self.poisoned),
        }
    }
}

impl<W: tokio::io::AsyncWrite + Unpin> TlsConnection<W> {
    /// Creates a map entry from the write half of a split stream; returns
    /// it with the receiver the receive task waits on for closure.
    fn new(
        write_half: W,
        peer_addr: SocketAddr,
        generation: u64,
    ) -> (Self, tokio::sync::oneshot::Receiver<()>) {
        let (close_tx, close_rx) = tokio::sync::oneshot::channel();
        let conn = Self {
            writer: TlsWriter {
                write_half: Arc::new(Mutex::new(write_half)),
                peer_addr,
                generation,
                poisoned: Arc::new(AtomicBool::new(false)),
            },
            _close_tx: close_tx,
        };
        (conn, close_rx)
    }
}

impl<W: tokio::io::AsyncWrite + Unpin> TlsWriter<W> {
    /// Sends one SIP message; write and flush together are bounded by
    /// `deadline`. Refused without writing once an earlier send on this
    /// connection timed out or failed part-way (see `poisoned`).
    // NIST 800-53 Rev5: SC-5, SI-17 (a peer that stops reading cannot hold
    // the sender past `deadline`); SC-8 (integrity of the SIP message
    // stream: nothing is appended after a partially written message).
    async fn send(&self, message: &[u8], deadline: std::time::Duration) -> AppResult<()> {
        let peer = self.peer_addr;
        let write = async {
            let mut write_half = self.write_half.lock().await;
            if self.poisoned.load(Ordering::Relaxed) {
                return Err(AppError::Sip(format!(
                    "connection to {peer} unusable after an earlier failed send"
                )));
            }
            // Stays set if this future is dropped (deadline) or errors
            // part-way through the write.
            self.poisoned.store(true, Ordering::Relaxed);
            write_half
                .write_all(message)
                .await
                .map_err(|e| AppError::Sip(format!("Failed to send to {peer}: {e}")))?;
            write_half
                .flush()
                .await
                .map_err(|e| AppError::Sip(format!("Failed to flush to {peer}: {e}")))?;
            // Cleared before the lock is released, so no waiting sender can
            // observe the in-progress value.
            self.poisoned.store(false, Ordering::Relaxed);
            drop(write_half);
            Ok(())
        };
        tokio::time::timeout(deadline, write)
            .await
            .map_err(|_| AppError::Sip(format!("send to {peer} timed out after {deadline:?}")))?
    }
}

/// Removes `peer`'s entry only if it is still the connection with
/// `generation`. Returns whether an entry was removed.
async fn remove_connection_if_current<W>(
    connections: &Mutex<HashMap<SocketAddr, TlsConnection<W>>>,
    peer: SocketAddr,
    generation: u64,
) -> bool {
    let mut connections = connections.lock().await;
    if connections
        .get(&peer)
        .is_some_and(|conn| conn.writer.generation == generation)
    {
        connections.remove(&peer);
        true
    } else {
        false
    }
}

/// Read half of a TLS connection plus its reassembly buffer, owned
/// exclusively by the connection's receive task.
///
/// Generic over the byte source only so the framing can be exercised
/// without a TLS peer; production code uses the default.
struct TlsReader<R = tokio::io::ReadHalf<TlsStream<TcpStream>>> {
    /// TLS stream read half.
    read_half: R,
    /// Peer address.
    peer_addr: SocketAddr,
    /// Read buffer for partial messages.
    read_buffer: BytesMut,
}

impl<R: AsyncRead + Unpin> TlsReader<R> {
    /// Creates a reader over the read half of a split stream.
    fn new(read_half: R, peer_addr: SocketAddr) -> Self {
        Self {
            read_half,
            peer_addr,
            read_buffer: BytesMut::with_capacity(MAX_SIP_MESSAGE_SIZE),
        }
    }

    /// Returns the next complete SIP message, reading from the connection
    /// only when the reassembly buffer does not already hold one.
    ///
    /// `Ok(None)` means the bytes read so far end in a partial message.
    async fn recv(&mut self) -> AppResult<Option<SipMessage>> {
        // RFC 3261 §18.3: a stream carries back-to-back messages delimited by
        // Content-Length, and one read may return several. Deliver every
        // message already buffered before blocking on the socket again;
        // otherwise a coalesced message (180 + 200, NOTIFY + BYE) waits for
        // unrelated later bytes and the stream stays one message behind.
        if !self.read_buffer.is_empty()
            && let Some(message) = self.try_parse_message()?
        {
            return Ok(Some(message));
        }

        let mut buf = [0u8; 4096];
        let peer = self.peer_addr;
        let n = self
            .read_half
            .read(&mut buf)
            .await
            .map_err(|e| AppError::Sip(format!("Failed to read from {peer}: {e}")))?;

        if n == 0 {
            return Err(AppError::Sip(format!("Connection closed by {peer}")));
        }

        self.read_buffer.extend_from_slice(&buf[..n]);

        // Try to parse a complete SIP message
        // SIP messages end with \r\n\r\n for headers, then Content-Length bytes
        self.try_parse_message()
    }

    /// Tries to parse a complete SIP message from the read buffer.
    fn try_parse_message(&mut self) -> AppResult<Option<SipMessage>> {
        // Look for end of headers (\r\n\r\n)
        let data = &self.read_buffer[..];
        let Some(header_end) = find_header_end(data) else {
            return Ok(None); // Need more data
        };

        // Frame with the same strict rules the parser applies (name case,
        // compact `l`, LWS before the colon, duplicates, 1*DIGIT), so the
        // framer cannot cut at an offset the parser disagrees with. Any
        // framing error is fatal for the connection: the stream cannot be
        // resynchronised.
        // RFC 3261 §18.3. NIST 800-53 Rev5: SI-10 (no stream desync).
        let total_length = SipMessage::stream_message_len(&data[..header_end + 4])
            .map_err(|e| AppError::Sip(format!("SIP stream framing error: {e}")))?;

        // Reject oversized messages to prevent OOM attacks
        if total_length > MAX_SIP_MESSAGE_SIZE {
            return Err(AppError::Sip(format!(
                "SIP message length {total_length} exceeds maximum {MAX_SIP_MESSAGE_SIZE}"
            )));
        }

        if self.read_buffer.len() < total_length {
            return Ok(None); // Need more data for body
        }

        // Extract the complete message
        let message_bytes = self.read_buffer.split_to(total_length);

        // Parse the SIP message.
        // RFC 3261 §18.3: stream transport - Content-Length is mandatory and
        // must match the framed body exactly.
        // NIST 800-53 Rev5: SI-10 (strict framing prevents desync/smuggling).
        match SipMessage::parse_with(&message_bytes, Framing::Stream) {
            Ok(msg) => {
                trace!(peer = %self.peer_addr, "\n{msg}");
                Ok(Some(msg))
            }
            Err(e) => {
                warn!(error = %e, "Failed to parse SIP message");
                Err(AppError::Sip(format!("Failed to parse SIP message: {e}")))
            }
        }
    }
}

/// Configuration for the SIP transport layer.
#[derive(Clone, Default)]
pub struct TransportConfig {
    /// Certificate verification mode.
    pub verification_mode: CertVerificationMode,
    /// Client certificate chain for mTLS (DER-encoded).
    pub client_cert_chain: Option<Vec<Vec<u8>>>,
    /// Client private key for mTLS (PKCS#8 DER), wiped on drop and never
    /// printed. A chain without a key is refused when the TLS configuration
    /// is built (no card-backed signer).
    // NIST 800-53 Rev5: SC-12, SC-28 (key material zeroized, redacted Debug)
    pub client_private_key: Option<Zeroizing<Vec<u8>>>,
    /// DNS name presented as SNI and verified against the server certificate
    /// when connecting over TLS. Connections are made to resolved socket
    /// addresses, so without this the peer IP is used — which fails
    /// verification for certificates that only carry DNS SANs.
    pub tls_server_name: Option<String>,
}

impl std::fmt::Debug for TransportConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TransportConfig")
            .field("verification_mode", &self.verification_mode)
            .field(
                "client_cert_chain",
                &self.client_cert_chain.as_ref().map(Vec::len),
            )
            .field(
                "client_private_key",
                &self.client_private_key.as_ref().map(|_| "<redacted>"),
            )
            .field("tls_server_name", &self.tls_server_name)
            .finish()
    }
}

impl TransportConfig {
    /// Creates a new configuration with system CA validation.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the verification mode.
    #[must_use]
    pub fn with_verification_mode(mut self, mode: CertVerificationMode) -> Self {
        self.verification_mode = mode;
        self
    }

    /// Sets the client certificate for mTLS.
    #[must_use]
    pub fn with_client_certificate(
        mut self,
        cert_chain: Vec<Vec<u8>>,
        private_key: Option<Zeroizing<Vec<u8>>>,
    ) -> Self {
        self.client_cert_chain = Some(cert_chain);
        self.client_private_key = private_key;
        self
    }
}

/// Deadline for the TCP connect to a SIP peer (SR-45).
pub(crate) const TCP_CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Deadline for the TLS handshake with a SIP peer once TCP is up (SR-45).
pub(crate) const TLS_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Per-phase deadlines for establishing a stream connection to a SIP peer.
///
/// Always [`ConnectTimeouts::default`] (the named consts) outside this
/// crate's unit tests; only `#[cfg(test)]` code can shorten them
/// (NIST 800-53 Rev5: CM-7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConnectTimeouts {
    /// TCP connect deadline.
    pub(crate) tcp_connect: std::time::Duration,
    /// TLS handshake deadline.
    pub(crate) tls_handshake: std::time::Duration,
}

impl Default for ConnectTimeouts {
    fn default() -> Self {
        Self {
            tcp_connect: TCP_CONNECT_TIMEOUT,
            tls_handshake: TLS_HANDSHAKE_TIMEOUT,
        }
    }
}

/// SIP Transport manager.
///
/// Manages TLS connections to SIP peers and handles message routing.
/// UDP transport for testing with non-TLS providers exists only in builds
/// with the `insecure-transports` feature; default builds never bind, read
/// or write a UDP SIP socket.
pub struct SipTransport {
    /// TLS client configuration (can be rebuilt when certs change).
    tls_config: Arc<RwLock<Arc<ClientConfig>>>,
    /// Active TLS connections by peer address.
    connections: Arc<Mutex<HashMap<SocketAddr, TlsConnection>>>,
    /// UDP socket for connectionless transport.
    /// Uses `RwLock` so receive task can access socket without blocking sends.
    #[cfg(feature = "insecure-transports")]
    udp_socket: Arc<RwLock<Option<Arc<UdpSocket>>>>,
    /// Event sender.
    event_tx: mpsc::Sender<TransportEvent>,
    /// Transport configuration.
    config: Arc<RwLock<TransportConfig>>,
    /// Connect/handshake deadlines (SR-45).
    connect_timeouts: ConnectTimeouts,
    /// Per-message write deadline on established connections (SR-45).
    /// Always [`SEND_TIMEOUT`] outside this crate's unit tests.
    send_timeout: std::time::Duration,
    /// Source of [`TlsWriter::generation`] ids.
    next_generation: std::sync::atomic::AtomicU64,
}

impl SipTransport {
    /// Creates a new SIP transport with default configuration.
    ///
    /// By default, uses system CA validation without client authentication.
    pub fn new(event_tx: mpsc::Sender<TransportEvent>) -> AppResult<Self> {
        Self::with_config(event_tx, TransportConfig::default())
    }

    /// Creates a new SIP transport with the specified configuration.
    pub fn with_config(
        event_tx: mpsc::Sender<TransportEvent>,
        config: TransportConfig,
    ) -> AppResult<Self> {
        // Create TLS configuration with CNSA 2.0 compliance
        let tls_config = Self::create_tls_config(&config)?;

        Ok(Self {
            tls_config: Arc::new(RwLock::new(Arc::new(tls_config))),
            connections: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(feature = "insecure-transports")]
            udp_socket: Arc::new(RwLock::new(None)),
            event_tx,
            config: Arc::new(RwLock::new(config)),
            connect_timeouts: ConnectTimeouts::default(),
            send_timeout: SEND_TIMEOUT,
            next_generation: std::sync::atomic::AtomicU64::new(0),
        })
    }

    /// Test seam: overrides the connect/handshake deadlines. Unit tests only;
    /// no build outside `cfg(test)` can change them.
    #[cfg(test)]
    pub(crate) const fn with_connect_timeouts(mut self, timeouts: ConnectTimeouts) -> Self {
        self.connect_timeouts = timeouts;
        self
    }

    /// Test seam: overrides the per-message send deadline. Unit tests only.
    #[cfg(test)]
    pub(crate) const fn with_send_timeout(mut self, timeout: std::time::Duration) -> Self {
        self.send_timeout = timeout;
        self
    }

    /// Sets the certificate verification mode.
    ///
    /// This will close all existing connections and rebuild the TLS config.
    pub async fn set_verification_mode(&self, mode: CertVerificationMode) -> AppResult<()> {
        info!(mode = ?mode, "Setting certificate verification mode");

        let mut config = self.config.write().await;
        config.verification_mode = mode;

        // Rebuild TLS config
        let new_tls_config = Self::create_tls_config(&config)?;
        drop(config);

        // Update the TLS config
        *self.tls_config.write().await = Arc::new(new_tls_config);

        // Close existing connections (they'll reconnect with new config)
        self.connections.lock().await.clear();

        Ok(())
    }

    /// Sets the DNS name used for SNI / certificate verification on
    /// outbound TLS connections (typically the registrar host).
    ///
    /// Existing connections are closed so the next send reconnects and
    /// verifies against the new name.
    pub async fn set_tls_server_name(&self, name: Option<String>) {
        info!(name = ?name, "Setting TLS server name for SIP connections");
        self.config.write().await.tls_server_name = name;
        self.connections.lock().await.clear();
    }

    /// Sets the client certificate for mTLS authentication.
    ///
    /// # Arguments
    /// * `cert_chain` - DER-encoded certificate chain (end-entity first)
    /// * `private_key` - DER-encoded private key. `None` is refused: no
    ///   card-backed TLS signer exists, so a key-less certificate cannot
    ///   authenticate.
    ///
    /// On success this closes all existing connections and rebuilds the TLS
    /// config. On error the previous configuration is kept unchanged.
    pub async fn set_client_certificate(
        &self,
        cert_chain: Vec<Vec<u8>>,
        private_key: Option<Zeroizing<Vec<u8>>>,
    ) -> AppResult<()> {
        info!(
            cert_count = cert_chain.len(),
            has_private_key = private_key.is_some(),
            "Setting client certificate for mTLS"
        );

        let mut config = self.config.write().await;
        let mut candidate = config.clone();
        candidate.client_cert_chain = Some(cert_chain);
        candidate.client_private_key = private_key;

        // Rebuild TLS config; only commit the candidate if it is usable.
        let new_tls_config = Self::create_tls_config(&candidate)?;
        *config = candidate;
        drop(config);

        // Update the TLS config
        *self.tls_config.write().await = Arc::new(new_tls_config);

        // Close existing connections (they'll reconnect with new config)
        self.connections.lock().await.clear();

        Ok(())
    }

    /// Returns true when the active TLS configuration presents a client
    /// certificate: its resolver was built from a chain and a key that
    /// passed the P-384 / key-match checks in `ClientCertResolver::with_cert`.
    /// A configuration that failed to build is never installed, so a
    /// refused pair never makes this true.
    // NIST 800-53 Rev5: IA-2, IA-3 (derived from the live TLS config, not
    // from the stored settings)
    pub async fn has_client_auth(&self) -> bool {
        self.tls_config
            .read()
            .await
            .client_auth_cert_resolver
            .has_certs()
    }

    /// Creates CNSA 2.0 compliant TLS configuration.
    fn create_tls_config(config: &TransportConfig) -> AppResult<ClientConfig> {
        // NIST 800-53 Rev5: SC-8(1), SC-13 (CNSA 2.0 suites/groups only:
        // TLS_AES_256_GCM_SHA384, ML-KEM-1024 / P-384) — the shared provider,
        // not aws-lc-rs' default set (which includes AES-128 and X25519).
        // POAM: POA&M-173 - client verifier modes still use their own builder
        // rather than the shared uc_transport::tls client config builders (CM-2).
        let provider = uc_transport::tls::cnsa_provider();

        // Build the config based on verification mode
        let builder = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| AppError::Sip(format!("Failed to configure TLS 1.3: {e}")))?;

        // Configure server certificate verification
        let builder_with_verifier = match &config.verification_mode {
            #[cfg(debug_assertions)]
            CertVerificationMode::Insecure => {
                warn!("INSECURE MODE: Server certificates will not be validated!");
                warn!("This should only be used for development with self-signed certs");
                builder
                    .dangerous()
                    .with_custom_certificate_verifier(Arc::new(InsecureCertVerifier))
            }
            CertVerificationMode::System => {
                // Use platform's trusted CA store
                let root_store = load_system_root_certs();
                info!(
                    cert_count = root_store.len(),
                    "Loaded system trusted CA certificates"
                );
                builder.with_root_certificates(root_store)
            }
            CertVerificationMode::Custom { trusted_certs } => {
                // Use custom CA certificates
                let root_store = load_custom_root_certs(trusted_certs)?;
                info!(
                    cert_count = root_store.len(),
                    "Loaded custom trusted CA certificates"
                );
                builder.with_root_certificates(root_store)
            }
        };

        // Configure client authentication
        let tls_config = Self::configure_client_auth(builder_with_verifier, config)?;

        Ok(tls_config)
    }

    /// Configures client authentication for mTLS.
    fn configure_client_auth(
        builder: rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>,
        config: &TransportConfig,
    ) -> AppResult<ClientConfig> {
        match (&config.client_cert_chain, &config.client_private_key) {
            (Some(cert_chain), Some(private_key)) => {
                // Full mTLS with certificate and software private key.
                // The key is borrowed, not copied (SC-12).
                info!(
                    cert_count = cert_chain.len(),
                    "Configuring mTLS with private key"
                );

                // Use custom resolver for client certificates
                let resolver = ClientCertResolver::with_cert(cert_chain, private_key)?;
                Ok(builder.with_client_cert_resolver(Arc::new(resolver)))
            }
            (Some(cert_chain), None) => {
                // NIST 800-53 Rev5: IA-2(2), IA-2(12) (not met: fails closed;
                // refuse rather than connect without client authentication)
                // POAM: POA&M-371 card-backed TLS signer (PKCS#11 / CNG
                // `ResolvesClientCert`) for smart-card client certificates.
                error!(
                    cert_count = cert_chain.len(),
                    "Client certificate without a private key refused: card signing unavailable"
                );
                Err(AppError::Sip(
                    "Client certificate has no private key; smart card TLS signing is not supported"
                        .to_string(),
                ))
            }
            (None, _) => {
                // No client authentication
                debug!("No client certificate configured");
                Ok(builder.with_no_client_auth())
            }
        }
    }

    /// Sends a SIP request to the specified destination.
    pub async fn send_request(
        &self,
        request: &SipRequest,
        destination: SocketAddr,
    ) -> AppResult<()> {
        info!(
            method = %request.method,
            destination = %destination,
            "Sending SIP request"
        );

        // Get or create connection. The map lock is held only to clone the
        // write handle, never across connect or socket I/O.
        let mut writer = self.writer_for(destination).await;

        if writer.is_none() {
            // Need to establish connection
            // NIST 800-53 Rev5: SC-5, SI-17 — bounded by `connect_timeouts`
            // (TCP 5 s, then TLS 10 s); SC-10 — a TCP connection whose TLS
            // handshake does not complete in 10 s is dropped.
            // POAM: POA&M-374 -- resolve and connect still run inline on
            // the client event pump, which the GUI drives under the client
            // mutex. One outbound request can stall the pump (inbound
            // calls, registration refresh, hang-up) for up to 28 s: RFC 3263
            // chain 8 s (2 s per query, no re-send) + A/AAAA fallback 5 s
            // (make_call) + TCP connect 5 s + TLS handshake 10 s, then up to
            // 5 s per send. Requests sent in one pump pass add, with no
            // negative cache per destination, and the target host may be
            // peer-chosen via Contact / Record-Route. Concurrent connects to
            // one peer are not de-duplicated (the later insert replaces the
            // earlier entry; generation ids keep eviction correct). An ACK
            // for a 2xx to an unresolved, black-holed next hop can take
            // longer than the UAS waits for it (64*T1, RFC 3261 §13.3.1.4),
            // so the UAS may give up on the dialog. A system lookup that hit
            // its deadline keeps its blocking-pool thread (getaddrinfo) until
            // the OS resolver gives up. Moving connect/resolve off the pump
            // is not done here.
            self.connect(destination).await?;
            writer = self.writer_for(destination).await;
        }

        let writer =
            writer.ok_or_else(|| AppError::Sip(format!("No connection to {destination}")))?;

        // Serialize and send
        let message_bytes = request.to_string();
        debug!(
            destination = %destination,
            size = message_bytes.len(),
            "Sending SIP message"
        );
        trace!(destination = %destination, "\n{message_bytes}");

        self.send_on(&writer, message_bytes.as_bytes()).await
    }

    /// Sends a SIP response to the specified destination.
    ///
    /// Used to respond to incoming SIP requests (e.g., INVITE, OPTIONS).
    /// The destination should match the source of the original request.
    pub async fn send_response(
        &self,
        response: &SipResponse,
        destination: SocketAddr,
    ) -> AppResult<()> {
        info!(
            status = response.status.code(),
            destination = %destination,
            "Sending SIP response"
        );

        // Get existing connection - responses are sent on the same connection
        // that received the request
        let writer = self.writer_for(destination).await.ok_or_else(|| {
            AppError::Sip(format!(
                "No connection to {destination} - cannot send response without established connection"
            ))
        })?;

        // Serialize and send
        let message_bytes = response.to_string();
        debug!(
            destination = %destination,
            size = message_bytes.len(),
            status = response.status.code(),
            "Sending SIP response"
        );
        trace!(destination = %destination, "\n{message_bytes}");

        self.send_on(&writer, message_bytes.as_bytes()).await
    }

    /// Clones the write handle for `destination` under the map lock and
    /// releases the lock before returning.
    async fn writer_for(&self, destination: SocketAddr) -> Option<TlsWriter> {
        self.connections
            .lock()
            .await
            .get(&destination)
            .map(|conn| conn.writer.clone())
    }

    /// Writes one message on `writer` under the send deadline. On timeout
    /// or error the connection is evicted (only if the map still holds this
    /// same connection), which also stops its receive task; the next send
    /// reconnects.
    // NIST 800-53 Rev5: SC-5, SI-17 (bounded write on an established
    // connection; no map lock held across socket I/O).
    async fn send_on(&self, writer: &TlsWriter, message: &[u8]) -> AppResult<()> {
        let result = writer.send(message, self.send_timeout).await;
        if let Err(e) = &result {
            let peer = writer.peer_addr;
            let removed =
                remove_connection_if_current(&self.connections, peer, writer.generation).await;
            warn!(peer = %peer, error = %e, evicted = removed, "SIP send failed; connection dropped");
        }
        result
    }

    /// Gets or creates the UDP socket, returning it along with a flag indicating if it's new.
    ///
    /// If the socket is new, the caller should start a receive loop.
    /// In Tauri context, use `tauri::async_runtime::spawn` for the receive loop.
    /// # Arguments
    /// * `use_ipv6` - If true, bind to `[::]:0` for IPv6; otherwise `0.0.0.0:0` for IPv4.
    ///   Determined by resolving the registrar address first (AAAA → true, A → false).
    // NIST 800-53 Rev5: SC-8, CM-7 (no UDP SIP socket in TLS-only builds).
    #[cfg(feature = "insecure-transports")]
    pub async fn get_or_create_udp_socket(
        &self,
        use_ipv6: bool,
    ) -> AppResult<(Arc<UdpSocket>, bool)> {
        let socket_guard = self.udp_socket.read().await;
        if let Some(ref sock) = *socket_guard {
            let result = Ok((sock.clone(), false));
            drop(socket_guard);
            return result;
        }
        drop(socket_guard);

        // Need to create socket - get write lock
        let mut socket_guard = self.udp_socket.write().await;
        // Double-check in case another task created it
        if let Some(ref sock) = *socket_guard {
            let result = Ok((sock.clone(), false));
            drop(socket_guard);
            return result;
        }

        // Bind to the address family that matches the registrar (IPv6 preferred).
        // macOS does not support dual-stack (sending IPv4 on an IPv6 socket
        // fails with EINVAL), so we must match the registrar's address family.
        let (primary, fallback) = if use_ipv6 {
            ("[::]:0", "0.0.0.0:0")
        } else {
            ("0.0.0.0:0", "[::]:0")
        };
        let socket = match UdpSocket::bind(primary).await {
            Ok(s) => {
                info!(addr = primary, "UDP socket bound");
                s
            }
            Err(e) => {
                warn!(error = %e, primary = primary, "Failed to bind, trying fallback");
                UdpSocket::bind(fallback)
                    .await
                    .map_err(|e2| AppError::Sip(format!("Failed to bind UDP socket: {e} / {e2}")))?
            }
        };
        let local_addr = socket
            .local_addr()
            .map_err(|e| AppError::Sip(format!("Failed to get UDP local address: {e}")))?;
        info!(local_addr = %local_addr, "UDP socket bound");
        let socket = Arc::new(socket);
        *socket_guard = Some(socket.clone());
        drop(socket_guard);
        Ok((socket, true))
    }

    /// Returns the event sender for transport events.
    ///
    /// Use this to send events from an external UDP receive loop. Not part
    /// of TLS-only builds: nothing outside the transport feeds its events.
    #[cfg(any(test, feature = "insecure-transports"))]
    pub fn event_sender(&self) -> mpsc::Sender<TransportEvent> {
        self.event_tx.clone()
    }

    /// Sends a SIP request via UDP (connectionless).
    ///
    /// For testing with non-TLS providers like `BulkVS`.
    /// NOTE: The caller is responsible for starting the UDP receive loop.
    /// In Tauri context, use `tauri::async_runtime::spawn` with `run_udp_receive_loop`.
    // NIST 800-53 Rev5: SC-8, CM-7 (no cleartext SIP send in TLS-only builds).
    #[cfg(feature = "insecure-transports")]
    pub async fn send_request_udp(
        &self,
        request: &SipRequest,
        destination: SocketAddr,
    ) -> AppResult<()> {
        info!(
            method = %request.method,
            destination = %destination,
            "Sending SIP request via UDP"
        );

        // Get or create UDP socket (caller is responsible for receive loop)
        let (socket, is_new) = self.get_or_create_udp_socket(destination.is_ipv6()).await?;

        // Log socket info for debugging
        if let Ok(local_addr) = socket.local_addr() {
            info!(
                local_addr = %local_addr,
                is_new_socket = is_new,
                socket_ptr = ?Arc::as_ptr(&socket),
                "Using UDP socket for send"
            );
        }

        // Serialize and send
        let message_bytes = request.to_string();
        debug!(
            destination = %destination,
            size = message_bytes.len(),
            "Sending SIP message via UDP"
        );
        trace!(destination = %destination, "\n{message_bytes}");

        socket
            .send_to(message_bytes.as_bytes(), destination)
            .await
            .map_err(|e| AppError::Sip(format!("Failed to send UDP to {destination}: {e}")))?;

        Ok(())
    }

    /// Sends a SIP response via UDP (connectionless).
    ///
    /// Used for responding to requests received via UDP (e.g., BYE, CANCEL).
    // NIST 800-53 Rev5: SC-8, CM-7 (no cleartext SIP send in TLS-only builds).
    #[cfg(feature = "insecure-transports")]
    pub async fn send_response_udp(
        &self,
        response: &SipResponse,
        destination: SocketAddr,
    ) -> AppResult<()> {
        info!(
            status = response.status.code(),
            destination = %destination,
            "Sending SIP response via UDP"
        );

        // Get or create UDP socket
        let (socket, is_new) = self.get_or_create_udp_socket(destination.is_ipv6()).await?;

        // Log socket info for debugging
        if let Ok(local_addr) = socket.local_addr() {
            info!(
                local_addr = %local_addr,
                is_new_socket = is_new,
                socket_ptr = ?Arc::as_ptr(&socket),
                "Using UDP socket for response send"
            );
        }

        // Serialize and send
        let message_bytes = response.to_string();
        debug!(
            destination = %destination,
            size = message_bytes.len(),
            status = response.status.code(),
            "Sending SIP response via UDP"
        );
        trace!(destination = %destination, "\n{message_bytes}");

        socket
            .send_to(message_bytes.as_bytes(), destination)
            .await
            .map_err(|e| {
                AppError::Sip(format!("Failed to send UDP response to {destination}: {e}"))
            })?;

        Ok(())
    }

    /// Establishes a TLS connection to a peer.
    ///
    /// The TCP connect and the TLS handshake each run under their own
    /// deadline (`connect_timeouts`); on expiry the partial stream is
    /// dropped and nothing is inserted into `connections`.
    // NIST 800-53 Rev5: SC-5, SI-17 (bounded TCP connect / handshake; a
    // silent peer cannot stall the event pump indefinitely); SC-10 (a TCP
    // connection whose TLS handshake does not complete in 10 s is dropped).
    // RFC 3261 §18: the failure is returned to the caller as an error, which
    // only logs it; it is not reported to the TU as a 503 (§8.1.3.1,
    // §17.1.1.2) and no next RFC 3263 target is tried.
    // POAM: POA&M-377 -- transport error -> TU 503 and RFC 3263 §4.3
    // next-target failover not implemented.
    async fn connect(&self, peer: SocketAddr) -> AppResult<()> {
        info!(peer = %peer, "Connecting to SIP peer");
        let ConnectTimeouts {
            tcp_connect,
            tls_handshake,
        } = self.connect_timeouts;
        debug!(
            peer = %peer,
            tcp_connect = ?tcp_connect,
            tls_handshake = ?tls_handshake,
            "SIP peer connect deadlines"
        );

        // Connect TCP
        let tcp_stream = tokio::time::timeout(tcp_connect, TcpStream::connect(peer))
            .await
            .map_err(|_| {
                AppError::Sip(format!(
                    "TCP connect to {peer} timed out after {tcp_connect:?}"
                ))
            })?
            .map_err(|e| AppError::Sip(format!("Failed to connect to {peer}: {e}")))?;

        // Verify against the configured registrar DNS name when set;
        // otherwise fall back to the peer IP (only works for certs with
        // IP SANs).
        let configured_name = self.config.read().await.tls_server_name.clone();
        let server_name: ServerName<'static> = match configured_name {
            Some(host) => ServerName::try_from(host.clone())
                .map_err(|_| AppError::Sip(format!("Invalid TLS server name: {host}")))?,
            None => peer
                .ip()
                .to_string()
                .try_into()
                .map_err(|_| AppError::Sip("Invalid server name".to_string()))?,
        };

        // Get current TLS config
        let tls_config = self.tls_config.read().await.clone();

        // TLS handshake
        let connector = TlsConnector::from(tls_config);
        let tls_stream =
            tokio::time::timeout(tls_handshake, connector.connect(server_name, tcp_stream))
                .await
                .map_err(|_| {
                    AppError::Sip(format!(
                        "TLS handshake with {peer} timed out after {tls_handshake:?}"
                    ))
                })?
                .map_err(|e| AppError::Sip(format!("TLS handshake failed with {peer}: {e}")))?;

        info!(peer = %peer, "TLS connection established");

        // Split the stream: senders share the write half through the
        // connections map; the receive task owns the read half outright so
        // a pending read can never hold the connections lock.
        let (read_half, write_half) = tokio::io::split(tls_stream);
        let generation = self
            .next_generation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (conn, close_rx) = TlsConnection::new(write_half, peer, generation);
        // Replacing an existing entry (two concurrent connects to one peer)
        // drops the old entry's close signal, so its reader exits.
        self.connections.lock().await.insert(peer, conn);

        // Notify connected. `connect()` runs inside the event pump, which
        // is the only reader of this channel: an awaited send on a full
        // channel would wait for capacity only the waiting task can free.
        // The event is informational (logged), so it is dropped when full.
        if self
            .event_tx
            .try_send(TransportEvent::Connected { peer })
            .is_err()
        {
            debug!(peer = %peer, "Transport event queue full; Connected notification dropped");
        }

        // Spawn receive task for this connection
        self.spawn_receive_task(TlsReader::new(read_half, peer), generation, close_rx);

        Ok(())
    }

    /// Spawns a task to receive messages from a connection.
    ///
    /// The task stops when its map entry is dropped (shutdown, replace,
    /// send-failure eviction) via `close_rx`; it never takes the map lock
    /// while reading and never waits on a writer.
    fn spawn_receive_task(
        &self,
        mut reader: TlsReader,
        generation: u64,
        mut close_rx: tokio::sync::oneshot::Receiver<()>,
    ) {
        let connections = self.connections.clone();
        let event_tx = self.event_tx.clone();
        let peer = reader.peer_addr;

        tokio::spawn(async move {
            loop {
                let received = tokio::select! {
                    // Entry dropped: release the read half so the socket closes.
                    _ = &mut close_rx => break,
                    received = reader.recv() => received,
                };

                match received {
                    Ok(Some(message)) => {
                        debug!(peer = %peer, "Received SIP message");
                        match message {
                            SipMessage::Request(request) => {
                                let _ = event_tx
                                    .send(TransportEvent::RequestReceived {
                                        request,
                                        source: peer,
                                        transport: SipTransportKind::Tls,
                                    })
                                    .await;
                            }
                            SipMessage::Response(response) => {
                                let _ = event_tx
                                    .send(TransportEvent::ResponseReceived {
                                        response,
                                        source: peer,
                                    })
                                    .await;
                            }
                        }
                    }
                    Ok(None) => {
                        // Partial message: the next recv() blocks on the
                        // socket for the rest (no timer needed).
                    }
                    Err(e) => {
                        error!(peer = %peer, error = %e, "Connection error");
                        let _ = event_tx
                            .send(TransportEvent::Disconnected {
                                peer,
                                reason: e.to_string(),
                            })
                            .await;

                        // Remove this connection only; a newer connection
                        // to the same peer keeps its entry.
                        remove_connection_if_current(&connections, peer, generation).await;
                        break;
                    }
                }
            }
        });
    }

    /// Closes all connections.
    pub async fn shutdown(&self) {
        info!("Shutting down SIP transport");
        let mut connections = self.connections.lock().await;
        connections.clear();
    }
}

/// Builds a SIP response from an incoming request.
///
/// This copies the required headers from the request per RFC 3261 §8.2.6:
/// - Via (all headers, in order)
/// - From
/// - To (with optional tag for new dialogs)
/// - Call-ID
/// - `CSeq`
///
/// # Arguments
/// * `request` - The original SIP request
/// * `status` - The response status code
/// * `to_tag` - Optional To tag for dialog establishment (required for 200 OK to INVITE)
///
/// # Returns
/// A new SIP response with the required headers copied from the request.
pub fn build_response_from_request(
    request: &SipRequest,
    status: proto_sip::response::StatusCode,
    to_tag: Option<&str>,
) -> SipResponse {
    use proto_sip::header::{Header, HeaderName};

    let mut response = SipResponse::new(status);

    // Copy Via headers (all, in order) - RFC 3261 §8.2.6.1
    for via in request.headers.get_all(&HeaderName::Via) {
        response.add_header(Header::new(HeaderName::Via, &via.value));
    }

    // Copy From header unchanged
    if let Some(from) = request.headers.get_value(&HeaderName::From) {
        response.add_header(Header::new(HeaderName::From, from));
    }

    // Copy To header, adding tag if provided
    if let Some(to) = request.headers.get_value(&HeaderName::To) {
        let to_value = to_tag.map_or_else(
            || to.to_string(),
            |tag| {
                // RFC 3261 §8.2.6.2: a tag is added only when the request had
                // none in the header parameters.
                if proto_sip::header_tag(to).is_some() {
                    to.to_string()
                } else {
                    format!("{to};tag={tag}")
                }
            },
        );
        response.add_header(Header::new(HeaderName::To, to_value));
    }

    // Copy Call-ID header unchanged
    if let Some(call_id) = request.headers.get_value(&HeaderName::CallId) {
        response.add_header(Header::new(HeaderName::CallId, call_id));
    }

    // Copy CSeq header unchanged
    if let Some(cseq) = request.headers.get_value(&HeaderName::CSeq) {
        response.add_header(Header::new(HeaderName::CSeq, cseq));
    }

    // Add Content-Length: 0 if no body
    response.add_header(Header::new(HeaderName::ContentLength, "0"));

    response
}

/// Generates a unique tag for SIP dialogs.
///
/// Returns a random alphanumeric string suitable for use as a To or From tag.
pub fn generate_tag() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};

    // Generate pseudo-random tag based on timestamp
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());

    // Format as base36 for compact representation
    let hash = now.wrapping_mul(31);
    format!("{now:x}-{hash:x}")
}

/// Finds the end of SIP headers (\r\n\r\n).
fn find_header_end(data: &[u8]) -> Option<usize> {
    for i in 0..data.len().saturating_sub(3) {
        if &data[i..i + 4] == b"\r\n\r\n" {
            return Some(i);
        }
    }
    None
}

/// Loads the system's trusted root CA certificates.
///
/// Uses rustls-native-certs to load platform-specific trusted CAs:
/// - Windows: Windows Certificate Store (ROOT store)
/// - macOS: Keychain
/// - Linux: /etc/ssl/certs or distribution-specific locations
fn load_system_root_certs() -> RootCertStore {
    let mut root_store = RootCertStore::empty();

    // Load native certificates - returns CertificateResult in 0.8+
    let cert_result = rustls_native_certs::load_native_certs();

    // Log any errors encountered during loading
    for e in &cert_result.errors {
        warn!(error = %e, "Error loading native certificate");
    }

    // Add successfully loaded certificates
    let mut added = 0;
    let mut failed = 0;

    for cert in cert_result.certs {
        match root_store.add(cert) {
            Ok(()) => added += 1,
            Err(e) => {
                debug!(error = %e, "Failed to add certificate to root store");
                failed += 1;
            }
        }
    }

    info!(
        added = added,
        failed = failed,
        "Loaded system root certificates"
    );

    if added == 0 {
        warn!("No system root certificates loaded - server verification may fail");
    }

    root_store
}

/// Loads custom trusted CA certificates from DER-encoded bytes.
fn load_custom_root_certs(trusted_certs: &[Vec<u8>]) -> AppResult<RootCertStore> {
    let mut root_store = RootCertStore::empty();

    for (i, cert_der) in trusted_certs.iter().enumerate() {
        let cert = CertificateDer::from(cert_der.clone());
        match root_store.add(cert) {
            Ok(()) => {
                debug!(index = i, "Added custom CA certificate");
            }
            Err(e) => {
                warn!(
                    index = i,
                    error = %e,
                    "Failed to add custom CA certificate"
                );
            }
        }
    }

    if root_store.is_empty() {
        return Err(AppError::Sip(
            "No valid CA certificates provided".to_string(),
        ));
    }

    Ok(root_store)
}

/// Loads CA certificates from a PEM file and returns them as DER-encoded bytes.
///
/// This function reads a PEM-encoded certificate file (which may contain
/// multiple certificates) and returns each certificate as DER-encoded bytes,
/// suitable for use with `CertVerificationMode::Custom`.
///
/// Supports both PEM (.pem, .crt) and DER (.der, .cer) formats.
///
/// # Arguments
/// * `path` - Path to the certificate file
///
/// # Returns
/// A vector of DER-encoded certificates on success.
///
/// # Errors
/// Returns an error if the file cannot be read or contains no valid certificates.
pub fn load_certs_from_pem_file(path: &std::path::Path) -> AppResult<Vec<Vec<u8>>> {
    use std::fs;

    let content = fs::read(path).map_err(|e| {
        let display = path.display();
        AppError::Sip(format!("Failed to read CA file '{display}': {e}"))
    })?;

    // Check if it's a DER file (starts with ASN.1 SEQUENCE tag 0x30)
    if content.first() == Some(&0x30) {
        // Assume it's DER-encoded
        info!(
            path = %path.display(),
            "Loaded DER-encoded CA certificate"
        );
        return Ok(vec![content]);
    }

    // Parse as PEM
    let pem_str = String::from_utf8(content).map_err(|e| {
        let display = path.display();
        AppError::Sip(format!("Invalid UTF-8 in CA file '{display}': {e}"))
    })?;

    let certs = parse_pem_certificates(&pem_str);

    if certs.is_empty() {
        let display = path.display();
        return Err(AppError::Sip(format!(
            "No valid certificates found in '{display}'"
        )));
    }

    info!(
        path = %path.display(),
        cert_count = certs.len(),
        "Loaded CA certificates from PEM file"
    );

    Ok(certs)
}

/// Parses PEM-encoded certificates from a string.
///
/// Extracts all CERTIFICATE blocks from the PEM data.
fn parse_pem_certificates(pem_data: &str) -> Vec<Vec<u8>> {
    use base64::prelude::*;

    const BEGIN_CERT: &str = "-----BEGIN CERTIFICATE-----";
    const END_CERT: &str = "-----END CERTIFICATE-----";

    let mut certs = Vec::new();
    let mut remaining = pem_data;

    while let Some(begin_idx) = remaining.find(BEGIN_CERT) {
        remaining = &remaining[begin_idx + BEGIN_CERT.len()..];

        if let Some(end_idx) = remaining.find(END_CERT) {
            let base64_data: String = remaining[..end_idx]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();

            match BASE64_STANDARD.decode(&base64_data) {
                Ok(der_bytes) => {
                    certs.push(der_bytes);
                }
                Err(e) => {
                    warn!(error = %e, "Failed to decode PEM certificate, skipping");
                }
            }

            remaining = &remaining[end_idx + END_CERT.len()..];
        } else {
            break;
        }
    }

    certs
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 3261 §8.2.6.2: only a To header parameter counts as a tag.
    #[test]
    fn a_response_gets_a_to_tag_unless_the_request_has_one() -> AppResult<()> {
        for (to, tagged) in [
            ("<sip:bob@example.com>", false),
            ("<sip:bob;tag=x@example.com>", false),
            ("\"a;tag=x\" <sip:bob@example.com>", false),
            ("<sip:bob@example.com>;tag=there", true),
        ] {
            let msg = format!(
                "BYE sip:bob@example.com SIP/2.0\r\n\
                 Via: SIP/2.0/TLS 192.0.2.1:5061;branch=z9hG4bK-1\r\n\
                 From: <sip:alice@example.com>;tag=a\r\nTo: {to}\r\n\
                 Call-ID: tag@test\r\nCSeq: 1 BYE\r\nContent-Length: 0\r\n\r\n"
            );
            let Ok(SipMessage::Request(request)) =
                SipMessage::parse(&bytes::Bytes::from(msg.into_bytes()))
            else {
                return Err(crate::AppError::Sip(
                    "the test request did not parse".into(),
                ));
            };
            let response =
                build_response_from_request(&request, proto_sip::StatusCode::OK, Some("new"));
            let want = if tagged {
                to.to_string()
            } else {
                format!("{to};tag=new")
            };
            let got = response
                .headers
                .get_value(&proto_sip::header::HeaderName::To);
            assert_eq!(got, Some(want.as_str()));
        }
        Ok(())
    }

    /// NIST 800-53 Rev5: SC-13 — the soft-client TLS config must carry exactly
    /// the shared CNSA 2.0 provider (no AES-128, no X25519).
    #[test]
    fn test_tls_config_uses_cnsa_provider() -> AppResult<()> {
        let tls = SipTransport::create_tls_config(&TransportConfig::new())?;
        let got = tls.crypto_provider();
        let want = uc_transport::tls::cnsa_provider();
        let suites = |p: &rustls::crypto::CryptoProvider| {
            p.cipher_suites
                .iter()
                .map(rustls::SupportedCipherSuite::suite)
                .collect::<Vec<_>>()
        };
        let groups = |p: &rustls::crypto::CryptoProvider| {
            p.kx_groups.iter().map(|g| g.name()).collect::<Vec<_>>()
        };
        assert_eq!(suites(got), suites(&want));
        assert_eq!(groups(got), groups(&want));
        assert!(!suites(got).contains(&rustls::CipherSuite::TLS13_AES_128_GCM_SHA256));
        assert!(!groups(got).contains(&rustls::NamedGroup::X25519));
        Ok(())
    }

    #[test]
    fn test_find_header_end() {
        let data = b"SIP/2.0 200 OK\r\nVia: SIP/2.0/TLS\r\n\r\n";
        assert_eq!(find_header_end(data), Some(32));
    }

    #[test]
    fn test_find_header_end_not_found() {
        let data = b"SIP/2.0 200 OK\r\nVia: SIP/2.0/TLS\r\n";
        assert_eq!(find_header_end(data), None);
    }

    #[test]
    fn test_find_header_end_at_start() {
        let data = b"\r\n\r\n";
        assert_eq!(find_header_end(data), Some(0));
    }

    #[test]
    fn test_find_header_end_with_body() {
        let data = b"SIP/2.0 200 OK\r\nContent-Length: 5\r\n\r\nHello";
        assert_eq!(find_header_end(data), Some(33));
    }

    /// Body length the stream framer would use for `head`, or `None` on a
    /// framing error.
    fn framed_body_len(head: &str) -> Option<usize> {
        SipMessage::stream_message_len(head.as_bytes())
            .ok()
            .map(|total| total - head.len())
    }

    #[test]
    fn test_extract_content_length() {
        let headers = "SIP/2.0 200 OK\r\nContent-Length: 123\r\n\r\n";
        assert_eq!(framed_body_len(headers), Some(123));
    }

    #[test]
    fn test_extract_content_length_compact() {
        let headers = "SIP/2.0 200 OK\r\nl: 456\r\n\r\n";
        assert_eq!(framed_body_len(headers), Some(456));
        let headers = "SIP/2.0 200 OK\r\nL: 7\r\n\r\n";
        assert_eq!(framed_body_len(headers), Some(7));
    }

    #[test]
    fn test_extract_content_length_missing() {
        // RFC 3261 §18.3: mandatory on streams; an error, not 0.
        let headers = "SIP/2.0 200 OK\r\n\r\n";
        assert_eq!(framed_body_len(headers), None);
    }

    #[test]
    fn test_extract_content_length_case_insensitive() {
        let headers = "SIP/2.0 200 OK\r\nCONTENT-LENGTH: 789\r\n\r\n";
        assert_eq!(framed_body_len(headers), Some(789));
    }

    #[test]
    fn test_extract_content_length_with_spaces() {
        let headers = "SIP/2.0 200 OK\r\nContent-Length:   42  \r\n\r\n";
        assert_eq!(framed_body_len(headers), Some(42));
    }

    #[test]
    fn test_extract_content_length_lws_before_colon() {
        let headers = "SIP/2.0 200 OK\r\nContent-Length \t: 9\r\n\r\n";
        assert_eq!(framed_body_len(headers), Some(9));
    }

    #[test]
    fn test_extract_content_length_rejects_duplicates_and_garbage() {
        for head in [
            "SIP/2.0 200 OK\r\nContent-Length: 1\r\nl: 2\r\n\r\n",
            "SIP/2.0 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\n",
            "SIP/2.0 200 OK\r\nContent-Length: abc\r\n\r\n",
            "SIP/2.0 200 OK\r\nContent-Length: -1\r\n\r\n",
            "SIP/2.0 200 OK\r\nContent-Length: 1 2\r\n\r\n",
            "SIP/2.0 200 OK\r\nContent-Length:\r\n\r\n",
        ] {
            assert_eq!(framed_body_len(head), None, "{head:?}");
        }
    }

    /// A response as it appears on a stream, with an optional body.
    fn stream_response(status_line: &str, body: &str) -> String {
        format!(
            "SIP/2.0 {status_line}\r\n\
             Via: SIP/2.0/TLS client.example.com:5061;branch=z9hG4bKframing\r\n\
             From: <sip:alice@example.com>;tag=from-tag\r\n\
             To: <sip:bob@example.com>;tag=to-tag\r\n\
             Call-ID: framing@client.example.com\r\n\
             CSeq: 1 INVITE\r\n\
             Content-Length: {}\r\n\
             \r\n\
             {body}",
            body.len()
        )
    }

    /// An in-dialog BYE as it appears on a stream.
    fn stream_bye() -> String {
        "BYE sip:alice@client.example.com SIP/2.0\r\n\
         Via: SIP/2.0/TLS sbc.example.com:5061;branch=z9hG4bKbye\r\n\
         Max-Forwards: 70\r\n\
         From: <sip:bob@example.com>;tag=to-tag\r\n\
         To: <sip:alice@example.com>;tag=from-tag\r\n\
         Call-ID: framing@client.example.com\r\n\
         CSeq: 2 BYE\r\n\
         Content-Length: 0\r\n\
         \r\n"
            .to_string()
    }

    /// Reader over an in-memory stream plus the peer's write end.
    fn framing_reader() -> (TlsReader<tokio::io::DuplexStream>, tokio::io::DuplexStream) {
        let (peer_end, client_end) = tokio::io::duplex(MAX_SIP_MESSAGE_SIZE);
        let reader = TlsReader::new(client_end, "192.0.2.1:5061".parse().unwrap());
        (reader, peer_end)
    }

    /// The next message from `reader`, failing if it would block on the
    /// stream (which the peer keeps open and idle).
    async fn next_buffered<R: AsyncRead + Unpin>(reader: &mut TlsReader<R>) -> SipMessage {
        tokio::time::timeout(std::time::Duration::from_secs(2), reader.recv())
            .await
            .unwrap_or_else(|_| panic!("reader blocked with a complete message buffered"))
            .unwrap()
            .unwrap_or_else(|| panic!("a complete message was buffered"))
    }

    fn status_of(message: &SipMessage) -> u16 {
        match message {
            SipMessage::Response(response) => response.status.code(),
            SipMessage::Request(request) => panic!("expected a response, got {}", request.method),
        }
    }

    /// RFC 3261 §18.3: `180` and `200` written back to back arrive in one
    /// read; both are delivered without waiting for more bytes.
    #[tokio::test]
    async fn test_tls_reader_delivers_two_messages_from_one_read() {
        let (mut reader, mut peer) = framing_reader();
        let sdp = "v=0\r\no=- 1 1 IN IP4 192.0.2.1\r\ns=-\r\n";
        let wire = stream_response("180 Ringing", "") + &stream_response("200 OK", sdp);
        peer.write_all(wire.as_bytes()).await.unwrap();

        assert_eq!(status_of(&next_buffered(&mut reader).await), 180);
        let ok = next_buffered(&mut reader).await;
        assert_eq!(status_of(&ok), 200);
        match ok {
            SipMessage::Response(response) => {
                assert_eq!(response.body.as_deref(), Some(sdp.as_bytes()));
            }
            SipMessage::Request(_) => panic!("expected a response"),
        }
    }

    /// Three messages in one read, the last one a BYE (never retransmitted
    /// on a reliable transport): all three are delivered, then the reader
    /// waits for the socket.
    #[tokio::test]
    async fn test_tls_reader_delivers_three_messages_from_one_read() {
        let (mut reader, mut peer) = framing_reader();
        let wire =
            stream_response("180 Ringing", "") + &stream_response("200 OK", "") + &stream_bye();
        peer.write_all(wire.as_bytes()).await.unwrap();

        assert_eq!(status_of(&next_buffered(&mut reader).await), 180);
        assert_eq!(status_of(&next_buffered(&mut reader).await), 200);
        match next_buffered(&mut reader).await {
            SipMessage::Request(request) => assert_eq!(request.method.as_str(), "BYE"),
            SipMessage::Response(_) => panic!("expected the BYE"),
        }

        // Nothing left: the reader now blocks on the (idle) stream.
        let idle = tokio::time::timeout(std::time::Duration::from_millis(50), reader.recv()).await;
        assert!(idle.is_err(), "no fourth message exists");
    }

    /// A message split across reads is reassembled, and a message that
    /// arrives in the same read as the tail of the previous one is not held
    /// back.
    #[tokio::test]
    async fn test_tls_reader_reassembles_message_split_across_reads() {
        let (mut reader, mut peer) = framing_reader();
        let first = stream_response("180 Ringing", "");
        let second = stream_response("200 OK", "v=0\r\ns=split\r\n");
        let third = stream_bye();

        // Read 1: half of the first message's headers.
        let (head, tail) = first.split_at(first.len() / 2);
        peer.write_all(head.as_bytes()).await.unwrap();
        let partial = tokio::time::timeout(std::time::Duration::from_secs(2), reader.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(partial.is_none(), "half a message is not a message");

        // Read 2: the rest of the first message and the second one up to
        // the middle of its body.
        let cut = second.len() - 5;
        peer.write_all(tail.as_bytes()).await.unwrap();
        peer.write_all(&second.as_bytes()[..cut]).await.unwrap();
        assert_eq!(status_of(&next_buffered(&mut reader).await), 180);

        // Read 3: the rest of the body together with a whole third message.
        peer.write_all(&second.as_bytes()[cut..]).await.unwrap();
        peer.write_all(third.as_bytes()).await.unwrap();
        assert_eq!(status_of(&next_buffered(&mut reader).await), 200);
        match next_buffered(&mut reader).await {
            SipMessage::Request(request) => assert_eq!(request.method.as_str(), "BYE"),
            SipMessage::Response(_) => panic!("expected the BYE"),
        }
    }

    // ---- QA round 1 (B7): stream framing table ----

    /// A distinguishable message for position `n` in a stream: responses
    /// with and without a body, and a request.
    fn qa_stream_message(n: usize) -> String {
        match n % 3 {
            0 => stream_response(&format!("{} Trying", 100 + n % 90), ""),
            1 => stream_response(
                "200 OK",
                &format!("v=0\r\no=- {n} {n} IN IP4 192.0.2.1\r\ns=qa-{n}\r\n\r\nt=0 0\r\n"),
            ),
            _ => stream_bye().replace("CSeq: 2 BYE", &format!("CSeq: {} BYE", 1000 + n)),
        }
    }

    /// The wire form `message` must have had, for comparing what was
    /// delivered with what was sent.
    fn qa_fingerprint(message: &SipMessage) -> String {
        match message {
            SipMessage::Response(response) => format!(
                "{} body={:?}",
                response.status.code(),
                response
                    .body
                    .as_deref()
                    .map(|body| String::from_utf8_lossy(body).into_owned())
            ),
            SipMessage::Request(request) => format!(
                "{} cseq={:?}",
                request.method,
                request
                    .headers
                    .get_value(&proto_sip::header::HeaderName::CSeq)
            ),
        }
    }

    fn qa_expected_fingerprint(n: usize) -> String {
        qa_fingerprint(&SipMessage::parse(qa_stream_message(n).as_bytes()).unwrap())
    }

    /// The next message, however many reads it takes, failing if the
    /// reader blocks while the bytes for it have already been written.
    async fn qa_next_message<R: AsyncRead + Unpin>(
        reader: &mut TlsReader<R>,
        what: &str,
    ) -> SipMessage {
        let deadline = std::time::Duration::from_secs(2);
        tokio::time::timeout(deadline, async {
            loop {
                if let Some(message) = reader.recv().await.unwrap() {
                    return message;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("{what}: reader blocked with a complete message written"))
    }

    /// Asserts the reader has nothing more to deliver: `recv()` waits on
    /// the (open, idle) stream.
    async fn qa_assert_idle<R: AsyncRead + Unpin>(reader: &mut TlsReader<R>, what: &str) {
        // A buffered message is returned without any I/O, so a few
        // milliseconds are enough to tell "waiting" from "had one ready".
        let idle = tokio::time::timeout(std::time::Duration::from_millis(4), reader.recv()).await;
        assert!(
            idle.is_err(),
            "{what}: reader produced {idle:?} from an idle stream"
        );
    }

    /// B7: 1, 2, 3 and N messages written back to back before the first
    /// read. Every one is delivered, in order and intact, without waiting
    /// for further bytes; then the reader waits. Up to 3 messages fit one
    /// 4096-byte read; the larger counts also cross read boundaries at
    /// arbitrary offsets.
    #[tokio::test]
    async fn test_qa_tls_reader_delivers_n_messages_written_at_once() {
        for count in [1_usize, 2, 3, 4, 7, 16, 40, 120] {
            let (mut reader, mut peer) = framing_reader();
            let wire: String = (0..count).map(qa_stream_message).collect();
            if count <= 3 {
                assert!(wire.len() <= 4096, "{count} messages must fit one read");
            }
            assert!(wire.len() <= MAX_SIP_MESSAGE_SIZE, "fits the duplex buffer");
            peer.write_all(wire.as_bytes()).await.unwrap();

            for n in 0..count {
                let what = format!("message {n} of {count}");
                let message = qa_next_message(&mut reader, &what).await;
                assert_eq!(
                    qa_fingerprint(&message),
                    qa_expected_fingerprint(n),
                    "{what}"
                );
            }
            qa_assert_idle(&mut reader, &format!("after {count} messages")).await;
        }
    }

    /// B7: a message with a body, split across two reads at every byte
    /// boundary (inside the start line, the headers, the blank line and the
    /// body). The first read yields nothing; the second, which also carries
    /// a whole following message, yields both.
    #[tokio::test]
    async fn test_qa_tls_reader_message_split_at_every_byte_boundary() {
        let first = qa_stream_message(1);
        let second = qa_stream_message(2);
        let body_at = first.find("\r\n\r\n").unwrap() + 4;
        assert!(first.len() > body_at + 20, "the message has a body");
        let mut cuts_inside_body = 0_usize;

        for cut in 1..first.len() {
            let what = format!("cut at byte {cut} of {}", first.len());
            let (mut reader, mut peer) = framing_reader();

            peer.write_all(&first.as_bytes()[..cut]).await.unwrap();
            let partial = tokio::time::timeout(std::time::Duration::from_secs(2), reader.recv())
                .await
                .unwrap_or_else(|_| panic!("{what}: first read blocked"))
                .unwrap();
            assert!(partial.is_none(), "{what}: a partial message was delivered");

            let mut rest = first.as_bytes()[cut..].to_vec();
            rest.extend_from_slice(second.as_bytes());
            peer.write_all(&rest).await.unwrap();

            let message = qa_next_message(&mut reader, &what).await;
            assert_eq!(
                qa_fingerprint(&message),
                qa_expected_fingerprint(1),
                "{what}"
            );
            let message = qa_next_message(&mut reader, &what).await;
            assert_eq!(
                qa_fingerprint(&message),
                qa_expected_fingerprint(2),
                "{what}"
            );
            qa_assert_idle(&mut reader, &what).await;

            if cut > body_at {
                cuts_inside_body += 1;
            }
        }
        assert!(
            cuts_inside_body >= 20,
            "the body was split {cuts_inside_body} times"
        );
    }

    /// B7: complete messages followed by the first part of another one, in
    /// a single read. The complete ones are delivered at once; the partial
    /// one is held (the reader waits, it does not error or deliver a
    /// fragment) and is delivered when its remainder arrives, together with
    /// a message that follows it. The partial message is cut in its
    /// headers and inside its body.
    #[tokio::test]
    async fn test_qa_tls_reader_trailing_partial_after_complete_messages() {
        let with_body = qa_stream_message(4);
        let body_at = with_body.find("\r\n\r\n").unwrap() + 4;

        for complete in [1_usize, 2, 3] {
            for cut in [
                1,
                12,
                body_at - 2,
                body_at,
                body_at + 1,
                with_body.len() - 1,
            ] {
                let what = format!("{complete} complete then {cut} bytes of the next");
                let (mut reader, mut peer) = framing_reader();

                let mut wire: String = (0..complete).map(qa_stream_message).collect();
                wire.push_str(&with_body[..cut]);
                assert!(wire.len() <= 4096, "{what}: must arrive in one read");
                peer.write_all(wire.as_bytes()).await.unwrap();

                for n in 0..complete {
                    let message = qa_next_message(&mut reader, &what).await;
                    assert_eq!(
                        qa_fingerprint(&message),
                        qa_expected_fingerprint(n),
                        "{what}"
                    );
                }
                qa_assert_idle(&mut reader, &what).await;

                let mut rest = with_body.as_bytes()[cut..].to_vec();
                rest.extend_from_slice(qa_stream_message(5).as_bytes());
                peer.write_all(&rest).await.unwrap();
                let message = qa_next_message(&mut reader, &what).await;
                assert_eq!(
                    qa_fingerprint(&message),
                    qa_expected_fingerprint(4),
                    "{what}"
                );
                let message = qa_next_message(&mut reader, &what).await;
                assert_eq!(
                    qa_fingerprint(&message),
                    qa_expected_fingerprint(5),
                    "{what}"
                );
                qa_assert_idle(&mut reader, &what).await;
            }
        }
    }

    /// B7: a stream of messages delivered one byte per read. One `recv()`
    /// per byte is enough: nothing is ever left waiting in the buffer
    /// behind a message that was just returned.
    #[tokio::test]
    async fn test_qa_tls_reader_one_byte_per_read() {
        let (mut reader, mut peer) = framing_reader();
        let count = 6_usize;
        let wire: String = (0..count).map(qa_stream_message).collect();
        let mut delivered = Vec::new();

        for byte in wire.as_bytes() {
            peer.write_all(std::slice::from_ref(byte)).await.unwrap();
            let step = tokio::time::timeout(std::time::Duration::from_secs(2), reader.recv())
                .await
                .unwrap_or_else(|_| panic!("reader blocked with a byte available"))
                .unwrap();
            if let Some(message) = step {
                delivered.push(qa_fingerprint(&message));
            }
        }

        let expected: Vec<String> = (0..count).map(qa_expected_fingerprint).collect();
        assert_eq!(delivered, expected);
        qa_assert_idle(&mut reader, "after the last byte").await;
    }

    /// B7: a stream that ends (EOF) while complete messages are still
    /// buffered. They are delivered before the close is reported.
    #[tokio::test]
    async fn test_qa_tls_reader_delivers_buffered_messages_before_eof() {
        let (mut reader, mut peer) = framing_reader();
        let wire: String = (0..3).map(qa_stream_message).collect();
        peer.write_all(wire.as_bytes()).await.unwrap();
        drop(peer);

        for n in 0..3 {
            let message = qa_next_message(&mut reader, "before EOF").await;
            assert_eq!(qa_fingerprint(&message), qa_expected_fingerprint(n));
        }
        assert!(
            reader.recv().await.is_err(),
            "EOF is reported after the last message"
        );
    }

    #[tokio::test]
    async fn test_transport_creation() {
        let (tx, _rx) = mpsc::channel(32);
        let transport = SipTransport::new(tx);
        assert!(
            transport.is_ok(),
            "SipTransport should be created successfully"
        );
    }

    #[tokio::test]
    async fn test_transport_shutdown() {
        let (tx, _rx) = mpsc::channel(32);
        let transport = SipTransport::new(tx).unwrap();
        // Shutdown should not panic even with no connections
        transport.shutdown().await;
    }

    #[test]
    fn test_transport_event_debug() {
        let event = TransportEvent::Connected {
            peer: "127.0.0.1:5060".parse().unwrap(),
        };
        let debug_str = format!("{event:?}");
        assert!(debug_str.contains("Connected"));
        assert!(debug_str.contains("127.0.0.1:5060"));
    }

    #[test]
    fn test_transport_event_error() {
        let event = TransportEvent::Error {
            message: "Test error".to_string(),
        };
        let debug_str = format!("{event:?}");
        assert!(debug_str.contains("Error"));
        assert!(debug_str.contains("Test error"));
    }

    #[test]
    fn test_transport_event_disconnected() {
        let event = TransportEvent::Disconnected {
            peer: "192.168.1.1:5061".parse().unwrap(),
            reason: "Connection reset".to_string(),
        };
        let debug_str = format!("{event:?}");
        assert!(debug_str.contains("Disconnected"));
        assert!(debug_str.contains("192.168.1.1:5061"));
        assert!(debug_str.contains("Connection reset"));
    }

    #[test]
    fn test_cert_verification_mode_default() {
        let mode = CertVerificationMode::default();
        assert!(matches!(mode, CertVerificationMode::System));
    }

    #[test]
    fn test_cert_verification_mode_debug() {
        let insecure = CertVerificationMode::Insecure;
        assert!(format!("{insecure:?}").contains("Insecure"));

        let system = CertVerificationMode::System;
        assert!(format!("{system:?}").contains("System"));

        let custom = CertVerificationMode::Custom {
            trusted_certs: vec![vec![1, 2, 3]],
        };
        assert!(format!("{custom:?}").contains("Custom"));
    }

    #[test]
    fn test_transport_config_default() {
        let config = TransportConfig::default();
        assert!(matches!(
            config.verification_mode,
            CertVerificationMode::System
        ));
        assert!(config.client_cert_chain.is_none());
        assert!(config.client_private_key.is_none());
    }

    #[test]
    fn test_transport_config_builder() {
        let config = TransportConfig::new()
            .with_verification_mode(CertVerificationMode::Insecure)
            .with_client_certificate(vec![vec![1, 2, 3]], Some(Zeroizing::new(vec![4, 5, 6])));

        assert!(matches!(
            config.verification_mode,
            CertVerificationMode::Insecure
        ));
        assert!(config.client_cert_chain.is_some());
        assert!(config.client_private_key.is_some());
    }

    #[tokio::test]
    async fn test_transport_with_insecure_mode() {
        let (tx, _rx) = mpsc::channel(32);
        let config = TransportConfig::new().with_verification_mode(CertVerificationMode::Insecure);

        let transport = SipTransport::with_config(tx, config);
        assert!(
            transport.is_ok(),
            "Transport with insecure mode should be created"
        );
    }

    /// A P-384 self-signed client identity: (DER chain, PKCS#8 key).
    fn sr46_software_identity() -> (Vec<Vec<u8>>, Vec<u8>) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["client.invalid".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        (vec![cert.der().to_vec()], key.serialize_der())
    }

    /// Bytes that sniff as PKCS#8 (SEQUENCE, version 0, SEQUENCE) but are
    /// not a key any signer accepts.
    const SR46_UNUSABLE_PKCS8: [u8; 7] = [0x30, 0x05, 0x02, 0x01, 0x00, 0x30, 0x00];

    /// SR-46: a client certificate without a private key cannot sign the
    /// TLS `CertificateVerify`. The transport refuses it instead of
    /// connecting without client authentication.
    // NIST 800-53 Rev5: IA-2, IA-3, IA-5(2).
    #[tokio::test]
    async fn test_sr46_set_client_certificate_without_key_is_refused() {
        let (tx, _rx) = mpsc::channel(32);
        let transport = SipTransport::new(tx).unwrap();
        let (chain, _key) = sr46_software_identity();

        let result = transport.set_client_certificate(chain, None).await;
        assert!(result.is_err(), "certificate without a key was accepted");
    }

    /// SR-46: same refusal when the key-less certificate comes in through
    /// the constructor.
    #[test]
    fn test_sr46_with_config_certificate_without_key_is_refused() {
        let (tx, _rx) = mpsc::channel(32);
        let (chain, _key) = sr46_software_identity();
        let config = TransportConfig::new().with_client_certificate(chain, None);

        assert!(
            SipTransport::with_config(tx, config).is_err(),
            "transport built with a certificate and no key"
        );
    }

    /// SR-46: a key that parses as PKCS#8 but yields no signer must not
    /// fall back to a handshake without a client certificate either.
    #[tokio::test]
    async fn test_sr46_set_client_certificate_with_unusable_key_is_refused() {
        let (tx, _rx) = mpsc::channel(32);
        let transport = SipTransport::new(tx).unwrap();
        let (chain, _key) = sr46_software_identity();

        let result = transport
            .set_client_certificate(chain, Some(Zeroizing::new(SR46_UNUSABLE_PKCS8.to_vec())))
            .await;
        assert!(
            result.is_err(),
            "certificate with an unusable key was accepted"
        );
    }

    /// SR-46 positive control: certificate plus a usable P-384 key is
    /// accepted.
    #[tokio::test]
    async fn test_sr46_set_client_certificate_with_key_is_accepted() {
        let (tx, _rx) = mpsc::channel(32);
        let transport = SipTransport::new(tx).unwrap();
        let (chain, key) = sr46_software_identity();

        transport
            .set_client_certificate(chain, Some(Zeroizing::new(key)))
            .await
            .unwrap();
        assert!(transport.has_client_auth().await);
    }

    /// Installs `chain` + `key` on a fresh transport and returns whether
    /// it was accepted and whether client auth is then active.
    async fn sr46_install(chain: Vec<Vec<u8>>, key: Vec<u8>) -> (bool, bool) {
        let (tx, _rx) = mpsc::channel(32);
        let transport = SipTransport::new(tx).unwrap();
        let accepted = transport
            .set_client_certificate(chain, Some(Zeroizing::new(key)))
            .await
            .is_ok();
        (accepted, transport.has_client_auth().await)
    }

    /// SEC-002 / NIST-007: a P-256 key (with its own matching P-256
    /// certificate) is not CNSA 2.0 and is refused.
    // NIST 800-53 Rev5: IA-5(2), SC-13.
    #[tokio::test]
    async fn test_sr46_p256_client_key_is_refused() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = rcgen::CertificateParams::new(vec!["client.invalid".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let (accepted, active) = sr46_install(vec![cert.der().to_vec()], key.serialize_der()).await;
        assert!(!accepted, "P-256 client key accepted");
        assert!(!active, "client auth active after a refused key");
    }

    /// SEC-002 / NIST-007: a P-384 key that does not belong to the leaf
    /// certificate is refused (rustls would otherwise present a
    /// certificate the key cannot prove).
    #[tokio::test]
    async fn test_sr46_mismatched_client_key_is_refused() {
        let (chain, _key) = sr46_software_identity();
        let (_other_chain, other_key) = sr46_software_identity();
        let (accepted, active) = sr46_install(chain, other_key).await;
        assert!(!accepted, "mismatched client key accepted");
        assert!(!active, "client auth active after a refused key");
    }

    /// SEC-002 / NIST-007: a P-384 leaf signed with ecdsa-with-SHA256 is
    /// refused.
    #[tokio::test]
    async fn test_sr46_sha256_signed_client_leaf_is_refused() {
        let issuer = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let issuer_cert = rcgen::CertificateParams::new(vec!["ca.invalid".to_string()])
            .unwrap()
            .self_signed(&issuer)
            .unwrap();
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["client.invalid".to_string()])
            .unwrap()
            .signed_by(&key, &issuer_cert, &issuer)
            .unwrap();
        let (accepted, active) = sr46_install(vec![leaf.der().to_vec()], key.serialize_der()).await;
        assert!(!accepted, "ecdsa-with-SHA256 leaf accepted");
        assert!(!active, "client auth active after a refused leaf");
    }

    /// SEC-006: a refused pair leaves a previously installed valid pair
    /// active; `has_client_auth` follows the live TLS configuration.
    #[tokio::test]
    async fn test_sr46_refused_pair_keeps_previous_client_auth() {
        let (tx, _rx) = mpsc::channel(32);
        let transport = SipTransport::new(tx).unwrap();
        assert!(!transport.has_client_auth().await);
        let (chain, key) = sr46_software_identity();
        transport
            .set_client_certificate(chain.clone(), Some(Zeroizing::new(key)))
            .await
            .unwrap();
        assert!(transport.has_client_auth().await);
        assert!(transport.set_client_certificate(chain, None).await.is_err());
        assert!(transport.has_client_auth().await);
    }

    /// NIST-008: the private key never appears in `Debug` output.
    #[test]
    fn test_transport_config_debug_redacts_private_key() {
        let config = TransportConfig::new()
            .with_client_certificate(vec![vec![1]], Some(Zeroizing::new(vec![0xAB; 4])));
        let text = format!("{config:?}");
        assert!(text.contains("<redacted>"), "Debug output is not redacted");
        assert!(!text.contains("171"), "Debug output contains key bytes");
    }

    #[tokio::test]
    async fn test_transport_with_system_mode() {
        let (tx, _rx) = mpsc::channel(32);
        let config = TransportConfig::new().with_verification_mode(CertVerificationMode::System);

        let transport = SipTransport::with_config(tx, config);
        assert!(
            transport.is_ok(),
            "Transport with system mode should be created"
        );
    }

    #[tokio::test]
    async fn test_transport_set_verification_mode() {
        let (tx, _rx) = mpsc::channel(32);
        let transport = SipTransport::new(tx).unwrap();

        // Switch to insecure mode
        let result = transport
            .set_verification_mode(CertVerificationMode::Insecure)
            .await;
        assert!(result.is_ok(), "Setting verification mode should succeed");

        // Switch back to system mode
        let result = transport
            .set_verification_mode(CertVerificationMode::System)
            .await;
        assert!(result.is_ok(), "Setting verification mode should succeed");
    }

    #[test]
    fn test_load_system_root_certs() {
        // This should succeed on all platforms, though may load 0 certs
        let _root_store = load_system_root_certs();
        // Function always succeeds, just verify it returns a store
    }

    #[test]
    fn test_load_custom_root_certs_empty() {
        // Empty custom certs should fail
        let result = load_custom_root_certs(&[]);
        assert!(result.is_err(), "Empty custom certs should fail");
    }

    #[test]
    fn test_load_custom_root_certs_invalid() {
        // Invalid cert data should be skipped but if all fail, should error
        let result = load_custom_root_certs(&[vec![1, 2, 3]]);
        assert!(result.is_err(), "Invalid certs should fail");
    }

    #[test]
    fn test_generate_tag() {
        let tag1 = generate_tag();
        let tag2 = generate_tag();

        // Tags should be non-empty
        assert_ne!(tag1, "");
        assert_ne!(tag2, "");

        // Tags should contain hyphen (from our format)
        assert!(tag1.contains('-'));
    }

    #[test]
    fn test_build_response_from_request() {
        use proto_sip::header::{Header, HeaderName};
        use proto_sip::method::Method;
        use proto_sip::response::StatusCode;
        use proto_sip::uri::SipUri;

        // Create a test INVITE request
        let uri = SipUri::new("example.com").with_user("alice");
        let mut request = SipRequest::new(Method::Invite, uri);
        request.add_header(Header::new(
            HeaderName::Via,
            "SIP/2.0/TLS client.example.com:5061;branch=z9hG4bK776asdhds",
        ));
        request.add_header(Header::new(
            HeaderName::From,
            "<sip:bob@example.com>;tag=123456",
        ));
        request.add_header(Header::new(HeaderName::To, "<sip:alice@example.com>"));
        request.add_header(Header::new(HeaderName::CallId, "abc123@client.example.com"));
        request.add_header(Header::new(HeaderName::CSeq, "1 INVITE"));

        // Build a 180 Ringing response
        let response = build_response_from_request(&request, StatusCode::RINGING, Some("789xyz"));

        // Verify response status
        assert_eq!(response.status, StatusCode::RINGING);

        // Verify Via header is copied
        assert!(response.headers.get_value(&HeaderName::Via).is_some());

        // Verify From header is copied
        let from = response.headers.get_value(&HeaderName::From).unwrap();
        assert!(from.contains("bob@example.com"));

        // Verify To header has tag added
        let to = response.headers.get_value(&HeaderName::To).unwrap();
        assert!(to.contains("alice@example.com"));
        assert!(to.contains(";tag=789xyz"));

        // Verify Call-ID is copied
        let call_id = response.headers.get_value(&HeaderName::CallId).unwrap();
        assert_eq!(call_id, "abc123@client.example.com");

        // Verify CSeq is copied
        let cseq = response.headers.get_value(&HeaderName::CSeq).unwrap();
        assert_eq!(cseq, "1 INVITE");

        // Verify Content-Length is set
        let content_length = response
            .headers
            .get_value(&HeaderName::ContentLength)
            .unwrap();
        assert_eq!(content_length, "0");
    }

    #[test]
    fn test_build_response_without_to_tag() {
        use proto_sip::header::{Header, HeaderName};
        use proto_sip::method::Method;
        use proto_sip::response::StatusCode;
        use proto_sip::uri::SipUri;

        // Create a test request
        let uri = SipUri::new("example.com").with_user("alice");
        let mut request = SipRequest::new(Method::Invite, uri);
        request.add_header(Header::new(
            HeaderName::Via,
            "SIP/2.0/TLS client.example.com:5061;branch=z9hG4bK776asdhds",
        ));
        request.add_header(Header::new(
            HeaderName::From,
            "<sip:bob@example.com>;tag=123456",
        ));
        request.add_header(Header::new(HeaderName::To, "<sip:alice@example.com>"));
        request.add_header(Header::new(HeaderName::CallId, "abc123@client.example.com"));
        request.add_header(Header::new(HeaderName::CSeq, "1 INVITE"));

        // Build a 100 Trying response (no to tag needed)
        let response = build_response_from_request(&request, StatusCode::TRYING, None);

        // Verify To header has no tag
        let to = response.headers.get_value(&HeaderName::To).unwrap();
        assert!(!to.contains(";tag="));
    }

    #[test]
    fn test_build_response_preserves_existing_to_tag() {
        use proto_sip::header::{Header, HeaderName};
        use proto_sip::method::Method;
        use proto_sip::response::StatusCode;
        use proto_sip::uri::SipUri;

        // Create a request with To tag already present (in-dialog request)
        let uri = SipUri::new("example.com").with_user("alice");
        let mut request = SipRequest::new(Method::Invite, uri);
        request.add_header(Header::new(
            HeaderName::Via,
            "SIP/2.0/TLS client.example.com:5061;branch=z9hG4bK776asdhds",
        ));
        request.add_header(Header::new(
            HeaderName::From,
            "<sip:bob@example.com>;tag=123456",
        ));
        request.add_header(Header::new(
            HeaderName::To,
            "<sip:alice@example.com>;tag=existing",
        ));
        request.add_header(Header::new(HeaderName::CallId, "abc123@client.example.com"));
        request.add_header(Header::new(HeaderName::CSeq, "2 INVITE"));

        // Build response - should not add another tag
        let response = build_response_from_request(&request, StatusCode::OK, Some("new-tag"));

        let to = response.headers.get_value(&HeaderName::To).unwrap();
        // Should still have the original tag, not the new one
        assert!(to.contains(";tag=existing"));
        assert!(!to.contains("new-tag"));
    }

    #[test]
    fn test_build_response_multiple_via_headers() {
        use proto_sip::header::{Header, HeaderName};
        use proto_sip::method::Method;
        use proto_sip::response::StatusCode;
        use proto_sip::uri::SipUri;

        // Create request with multiple Via headers (proxied request)
        let uri = SipUri::new("example.com").with_user("alice");
        let mut request = SipRequest::new(Method::Invite, uri);
        request.add_header(Header::new(
            HeaderName::Via,
            "SIP/2.0/TLS proxy.example.com:5061;branch=z9hG4bKproxy1",
        ));
        request.add_header(Header::new(
            HeaderName::Via,
            "SIP/2.0/TLS client.example.com:5061;branch=z9hG4bKclient",
        ));
        request.add_header(Header::new(
            HeaderName::From,
            "<sip:bob@example.com>;tag=123456",
        ));
        request.add_header(Header::new(HeaderName::To, "<sip:alice@example.com>"));
        request.add_header(Header::new(HeaderName::CallId, "abc123@client.example.com"));
        request.add_header(Header::new(HeaderName::CSeq, "1 INVITE"));

        // Build response
        let response = build_response_from_request(&request, StatusCode::RINGING, Some("xyz"));

        // Count Via headers - should have 2
        let via_headers: Vec<_> = response.headers.get_all(&HeaderName::Via).collect();
        assert_eq!(via_headers.len(), 2);

        // Verify order preserved (proxy first, then client)
        assert!(via_headers[0].value.contains("proxy.example.com"));
        assert!(via_headers[1].value.contains("client.example.com"));
    }

    // ---- SR-45: bounded connect / TLS handshake (QA, written before the fix) ----

    /// Short deadlines so the tests finish quickly; the test-side guard
    /// (`SR45_GUARD`) is well above them.
    const SR45_TIMEOUTS: ConnectTimeouts = ConnectTimeouts {
        tcp_connect: std::time::Duration::from_millis(500),
        tls_handshake: std::time::Duration::from_millis(300),
    };

    /// Test-side bound on every await that could hang. A failure is a clean
    /// assertion, never a stuck test.
    const SR45_GUARD: std::time::Duration = std::time::Duration::from_secs(5);

    /// A TCP listener that accepts every connection and never sends a byte
    /// (a middlebox or attacker that stalls the `ClientHello`). The accepted
    /// sockets are held open until the returned task is aborted.
    async fn sr45_silent_listener() -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            // Held only to keep the accepted sockets open.
            #[allow(clippy::collection_is_never_read)]
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });
        (addr, task)
    }

    fn sr45_transport() -> SipTransport {
        let (tx, _rx) = mpsc::channel(16);
        SipTransport::new(tx)
            .unwrap()
            .with_connect_timeouts(SR45_TIMEOUTS)
    }

    fn sr45_options_request() -> SipRequest {
        use proto_sip::header::{Header, HeaderName};
        use proto_sip::method::Method;
        use proto_sip::uri::SipUri;
        let mut request = SipRequest::new(Method::Options, SipUri::new("example.com"));
        request.add_header(Header::new(
            HeaderName::Via,
            "SIP/2.0/TLS client.example.com:5061;branch=z9hG4bKsr45",
        ));
        request.add_header(Header::new(HeaderName::From, "<sip:qa@example.com>;tag=1"));
        request.add_header(Header::new(HeaderName::To, "<sip:example.com>"));
        request.add_header(Header::new(HeaderName::CallId, "sr45@client.example.com"));
        request.add_header(Header::new(HeaderName::CSeq, "1 OPTIONS"));
        request.add_header(Header::new(HeaderName::ContentLength, "0"));
        request
    }

    fn sr45_assert_timeout_error(err: &AppError, peer: SocketAddr, phase: &str) {
        let text = err.to_string().to_ascii_lowercase();
        assert!(
            text.contains(&peer.to_string()),
            "error must name the peer {peer}: {err}"
        );
        assert!(
            text.contains(phase),
            "error must name the phase {phase:?}: {err}"
        );
        assert!(
            text.contains("timed out"),
            "error must say it timed out: {err}"
        );
    }

    /// The named defaults are the deadlines every non-test transport uses.
    #[test]
    fn test_sr45_default_connect_timeouts() {
        assert_eq!(TCP_CONNECT_TIMEOUT, std::time::Duration::from_secs(5));
        assert_eq!(TLS_HANDSHAKE_TIMEOUT, std::time::Duration::from_secs(10));
        let (tx, _rx) = mpsc::channel(1);
        let transport = SipTransport::new(tx).unwrap();
        assert_eq!(transport.connect_timeouts, ConnectTimeouts::default());
        assert_eq!(transport.connect_timeouts.tcp_connect, TCP_CONNECT_TIMEOUT);
        assert_eq!(
            transport.connect_timeouts.tls_handshake,
            TLS_HANDSHAKE_TIMEOUT
        );
    }

    /// SR-45: a peer that accepts TCP and never answers the `ClientHello`
    /// makes `connect` fail at the handshake deadline, leaving no entry in
    /// the connections map.
    #[tokio::test]
    async fn test_sr45_connect_silent_tls_peer_times_out() {
        let (peer, listener) = sr45_silent_listener().await;
        let transport = sr45_transport();

        let started = std::time::Instant::now();
        let outcome = tokio::time::timeout(SR45_GUARD, transport.connect(peer)).await;
        listener.abort();
        let Ok(result) = outcome else {
            panic!(
                "SR-45: connect() to a silent TLS peer did not return within {SR45_GUARD:?} \
                 (handshake deadline {:?})",
                SR45_TIMEOUTS.tls_handshake
            );
        };
        let elapsed = started.elapsed();
        let err = result.unwrap_err();
        sr45_assert_timeout_error(&err, peer, "handshake");
        assert!(
            elapsed >= SR45_TIMEOUTS.tls_handshake,
            "returned before the handshake deadline: {elapsed:?}"
        );
        assert!(
            transport.connections.lock().await.is_empty(),
            "SR-45: a timed-out connect left a connection in the map"
        );
    }

    /// SR-45 at the caller: `send_request` over a silent peer returns an
    /// error within the deadline (the event pump is not held), the map stays
    /// empty, and a retry is bounded the same way.
    #[tokio::test]
    async fn test_sr45_send_request_silent_tls_peer_times_out() {
        let (peer, listener) = sr45_silent_listener().await;
        let transport = sr45_transport();
        let request = sr45_options_request();

        for attempt in 1..=2 {
            let outcome =
                tokio::time::timeout(SR45_GUARD, transport.send_request(&request, peer)).await;
            let Ok(result) = outcome else {
                listener.abort();
                panic!(
                    "SR-45: send_request attempt {attempt} to a silent TLS peer did not return \
                     within {SR45_GUARD:?}"
                );
            };
            let err = result.unwrap_err();
            sr45_assert_timeout_error(&err, peer, "handshake");
            assert!(
                transport.connections.lock().await.is_empty(),
                "SR-45: attempt {attempt} left a connection in the map"
            );
        }
        listener.abort();
    }

    /// SR-45: a TCP connect that never completes (SYN to a black-holed
    /// TEST-NET-1 address, RFC 5737) fails at the connect deadline. On hosts
    /// with no route the connect fails immediately instead; the error and the
    /// empty map are checked either way, the "timed out" wording only when
    /// the deadline was what ended it.
    #[tokio::test]
    async fn test_sr45_connect_blackholed_peer_times_out() {
        let peer: SocketAddr = "192.0.2.1:5061".parse().unwrap();
        let transport = sr45_transport();

        let started = std::time::Instant::now();
        let outcome = tokio::time::timeout(SR45_GUARD, transport.connect(peer)).await;
        let Ok(result) = outcome else {
            panic!(
                "SR-45: TCP connect to a black-holed peer did not return within {SR45_GUARD:?} \
                 (connect deadline {:?})",
                SR45_TIMEOUTS.tcp_connect
            );
        };
        let elapsed = started.elapsed();
        let err = result.unwrap_err();
        let text = err.to_string().to_ascii_lowercase();
        assert!(
            text.contains(&peer.to_string()),
            "error must name the peer: {err}"
        );
        assert!(text.contains("connect"), "error must name the phase: {err}");
        if elapsed >= SR45_TIMEOUTS.tcp_connect {
            sr45_assert_timeout_error(&err, peer, "connect");
        }
        assert!(transport.connections.lock().await.is_empty());
    }

    // ---- SR-45 / SEC-1: bounded writes on established connections ----

    /// Test-shortened send deadline.
    const SEC1_SEND_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(400);

    /// A TLS 1.3 (CNSA provider) server on loopback that completes the
    /// handshake and then never reads. Returns its address, the DER of its
    /// self-signed P-384 certificate (IP SAN 127.0.0.1) and the server task.
    fn sec1_tls_server_never_reads() -> (SocketAddr, Vec<u8>, tokio::task::JoinHandle<()>) {
        use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P384_SHA384};
        let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
        let cert = CertificateParams::new(vec!["127.0.0.1".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let cert_der = cert.der().to_vec();
        let server_config = rustls::ServerConfig::builder_with_provider(Arc::new(
            uc_transport::tls::cnsa_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der.clone())],
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));

        // Small receive buffer so the client's writes back up quickly.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(8).unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            // Held only to keep the accepted streams open, unread.
            #[allow(clippy::collection_is_never_read)]
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                if let Ok(stream) = acceptor.accept(sock).await {
                    held.push(stream);
                }
            }
        });
        (addr, cert_der, task)
    }

    /// The named default is the deadline every non-test transport uses.
    #[test]
    fn test_sec1_default_send_timeout() {
        assert_eq!(SEND_TIMEOUT, std::time::Duration::from_secs(5));
        let (tx, _rx) = mpsc::channel(1);
        let transport = SipTransport::new(tx).unwrap();
        assert_eq!(transport.send_timeout, SEND_TIMEOUT);
    }

    /// SEC-1: a TLS peer that completes the handshake and then stops reading
    /// makes a large write fail at the send deadline; the entry is evicted
    /// and the map lock is free while the write is pending.
    #[tokio::test]
    async fn test_sec1_send_to_peer_that_never_reads_times_out() {
        let (peer, cert_der, server) = sec1_tls_server_never_reads();
        let (tx, _rx) = mpsc::channel(16);
        let config = TransportConfig::new().with_verification_mode(CertVerificationMode::Custom {
            trusted_certs: vec![cert_der],
        });
        let transport = SipTransport::with_config(tx, config)
            .unwrap()
            .with_connect_timeouts(SR45_TIMEOUTS)
            .with_send_timeout(SEC1_SEND_TIMEOUT);

        let Ok(connected) = tokio::time::timeout(SR45_GUARD, transport.connect(peer)).await else {
            panic!("connect to the test server did not return within {SR45_GUARD:?}");
        };
        connected.unwrap();
        let Some(writer) = transport.writer_for(peer).await else {
            panic!("connect did not insert an entry");
        };

        // Far more than loopback send + receive buffers can absorb.
        let payload = vec![b'x'; 64 * 1024 * 1024];
        let started = std::time::Instant::now();
        let send = transport.send_on(&writer, &payload);
        tokio::pin!(send);

        // While the write is stuck, the map lock is not held by the sender.
        let probe = async {
            tokio::time::sleep(SEC1_SEND_TIMEOUT / 4).await;
            tokio::time::timeout(
                std::time::Duration::from_millis(50),
                transport.connections.lock(),
            )
            .await
            .is_ok()
        };
        let (result, lock_free) = tokio::join!(tokio::time::timeout(SR45_GUARD, &mut send), probe);
        server.abort();
        let Ok(result) = result else {
            panic!("SEC-1: send to a non-reading peer did not return within {SR45_GUARD:?}");
        };
        let elapsed = started.elapsed();
        assert!(lock_free, "SEC-1: connections lock held across socket I/O");
        let err = result.unwrap_err();
        let text = err.to_string();
        assert!(
            text.contains(&format!("send to {peer} timed out after")),
            "unexpected error: {text}"
        );
        assert!(elapsed >= SEC1_SEND_TIMEOUT, "returned early: {elapsed:?}");
        assert!(
            transport.connections.lock().await.is_empty(),
            "SEC-1: timed-out connection left in the map"
        );
    }

    /// SEC-1 / SEC-6: eviction by a stale generation (a sender or orphaned
    /// reader of an older connection) leaves a newer connection in place;
    /// the matching generation removes it and signals its reader.
    #[tokio::test]
    async fn test_sec1_stale_generation_cannot_evict_newer_connection() {
        let peer: SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let connections: Mutex<HashMap<SocketAddr, TlsConnection<tokio::io::Sink>>> =
            Mutex::new(HashMap::new());

        let (old, mut old_close) = TlsConnection::new(tokio::io::sink(), peer, 1);
        connections.lock().await.insert(peer, old);
        let (new, mut new_close) = TlsConnection::new(tokio::io::sink(), peer, 2);
        // Replacing the entry closes the old connection's reader.
        connections.lock().await.insert(peer, new);
        assert!(
            old_close
                .try_recv()
                .is_err_and(|e| e == tokio::sync::oneshot::error::TryRecvError::Closed)
        );

        assert!(!remove_connection_if_current(&connections, peer, 1).await);
        assert_eq!(
            connections
                .lock()
                .await
                .get(&peer)
                .map(|c| c.writer.generation),
            Some(2)
        );
        assert_eq!(
            new_close.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Empty),
            "newer connection's reader must keep running"
        );

        assert!(remove_connection_if_current(&connections, peer, 2).await);
        assert!(connections.lock().await.is_empty());
        assert_eq!(
            new_close.try_recv(),
            Err(tokio::sync::oneshot::error::TryRecvError::Closed)
        );
        assert!(!remove_connection_if_current(&connections, peer, 2).await);
    }

    /// SEC-1: the write deadline applies on any sink; a sink with no reader
    /// (full duplex buffer) times out and the error names the peer.
    #[tokio::test]
    async fn test_sec1_writer_send_times_out_on_full_sink() {
        let peer: SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let (client, _server) = tokio::io::duplex(64);
        let (conn, _close) = TlsConnection::new(client, peer, 0);
        let deadline = std::time::Duration::from_millis(100);
        let Ok(result) =
            tokio::time::timeout(SR45_GUARD, conn.writer.send(&[0u8; 1024], deadline)).await
        else {
            panic!("send did not return within {SR45_GUARD:?}");
        };
        let text = result.unwrap_err().to_string();
        assert!(
            text.contains(&format!("send to {peer} timed out after {deadline:?}")),
            "unexpected error: {text}"
        );

        // A message that fits is written and flushed within the deadline.
        let (client, mut server) = tokio::io::duplex(64);
        let (conn, _close) = TlsConnection::new(client, peer, 1);
        conn.writer.send(b"ok", deadline).await.unwrap();
        let mut got = [0u8; 2];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"ok");
    }

    /// SEC-9 / RFC-10: after a send times out part-way, a second sender
    /// holding a clone taken before the failure is refused and writes
    /// nothing, so no bytes are appended after a truncated record.
    #[tokio::test]
    async fn test_sec9_send_after_timed_out_send_is_refused() {
        let peer: SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let (client, mut server) = tokio::io::duplex(64);
        let (conn, _close) = TlsConnection::new(client, peer, 0);
        let first = conn.writer.clone();
        let second = conn.writer.clone();
        let deadline = std::time::Duration::from_millis(100);

        let Ok(result) =
            tokio::time::timeout(SR45_GUARD, first.send(&[b'x'; 1024], deadline)).await
        else {
            panic!("send did not return within {SR45_GUARD:?}");
        };
        assert!(
            result.is_err(),
            "1024 bytes into a 64-byte pipe must time out"
        );

        // Drain the partial write so the pipe has room again.
        let mut partial = [0u8; 64];
        server.read_exact(&mut partial).await.unwrap();
        assert!(partial.iter().all(|&b| b == b'x'));

        let text = second.send(b"ok", deadline).await.unwrap_err().to_string();
        assert!(
            text.contains(&format!("connection to {peer} unusable")),
            "unexpected error: {text}"
        );
        let mut extra = [0u8; 1];
        let read = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            server.read(&mut extra),
        )
        .await;
        assert!(
            read.is_err(),
            "refused sender wrote to the stream: {read:?}"
        );
    }

    /// A completed send leaves the connection usable for the next one.
    #[tokio::test]
    async fn test_sec9_successful_send_does_not_poison() {
        let peer: SocketAddr = "127.0.0.1:5061".parse().unwrap();
        let (client, mut server) = tokio::io::duplex(64);
        let (conn, _close) = TlsConnection::new(client, peer, 0);
        let deadline = std::time::Duration::from_millis(100);
        conn.writer.send(b"one", deadline).await.unwrap();
        conn.writer.clone().send(b"two", deadline).await.unwrap();
        let mut got = [0u8; 6];
        server.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"onetwo");
    }
}
