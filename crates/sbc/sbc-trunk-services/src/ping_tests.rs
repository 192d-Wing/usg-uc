#![allow(clippy::unwrap_used, clippy::panic)]

use super::{
    MAX_STREAM_RESPONSE, PingFailure, PingTransport, connect_within, no_response, ping, resolve,
};
use crate::monitor::MonitoredTrunk;
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;
use uc_transport::listener::ListenerConfig;
use uc_transport::tls::{
    MinTlsVersion, TlsClientOptions, TlsListener, create_client_config_with, create_server_config,
};
use uc_transport::udp::UdpTransport;
use uc_transport::{SbcSocketAddr, Transport as _, TransportError, TransportType};

const LOOPBACKS: [&str; 2] = ["127.0.0.1", "::1"];

fn trunk(host: &str, port: u16, transport: PingTransport) -> MonitoredTrunk {
    MonitoredTrunk {
        trunk_id: "t1".to_string(),
        host: host.to_string(),
        port,
        transport,
        interval_secs: 30,
        bind_ip: None,
    }
}

async fn ping_once(t: &MonitoredTrunk) -> Result<u64, PingFailure> {
    ping(t, "sbc.example.test").await
}

/// A response to `request` with `status`, echoing what RFC 3261 §8.2.6.2
/// asks for.
fn answer(request: &str, status: &str) -> String {
    let echoed: String = request
        .lines()
        .filter(|l| {
            ["Via:", "From:", "To:", "Call-ID:", "CSeq:"]
                .iter()
                .any(|h| l.starts_with(h))
        })
        .fold(String::new(), |all, l| all + l + "\r\n");
    format!("SIP/2.0 {status}\r\n{echoed}Content-Length: 0\r\n\r\n")
}

/// A UDP trunk that sends `replies` to its first request, and returns it
/// with its source address.
async fn udp_trunk(
    ip: &str,
    replies: impl Fn(&str) -> Vec<String> + Send + 'static,
) -> (u16, JoinHandle<(String, SocketAddr)>) {
    let socket = UdpSocket::bind((ip, 0)).await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let seen = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let (n, from) = socket.recv_from(&mut buf).await.unwrap();
        let request = String::from_utf8(buf[..n].to_vec()).unwrap();
        for reply in replies(&request) {
            socket.send_to(reply.as_bytes(), from).await.unwrap();
        }
        (request, from)
    });
    (port, seen)
}

/// A TCP trunk that writes `chunks` separately after its first request.
async fn tcp_trunk(
    ip: &str,
    chunks: impl Fn(&str) -> Vec<String> + Send + 'static,
) -> (u16, JoinHandle<String>) {
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        conn.set_nodelay(true).unwrap();
        let mut buf = [0u8; 4096];
        let n = conn.read(&mut buf).await.unwrap();
        let request = String::from_utf8(buf[..n].to_vec()).unwrap();
        for chunk in chunks(&request) {
            conn.write_all(chunk.as_bytes()).await.unwrap();
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Until the ping closes the connection.
        let _ = conn.read(&mut buf).await;
        request
    });
    (port, seen)
}

struct Pki {
    roots: rustls::RootCertStore,
    chain: Vec<CertificateDer<'static>>,
    key: PrivateKeyDer<'static>,
}

/// A P-384 CA and a certificate for `name` signed by it.
fn pki(name: &str) -> Pki {
    let alg = &rcgen::PKCS_ECDSA_P384_SHA384;
    let ca_key = rcgen::KeyPair::generate_for(alg).unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca = ca.self_signed(&ca_key).unwrap();
    let key = rcgen::KeyPair::generate_for(alg).unwrap();
    let leaf = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
    let leaf = leaf.signed_by(&key, &ca, &ca_key).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca.der().clone()).unwrap();
    Pki {
        roots,
        chain: vec![leaf.der().clone()],
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    }
}

fn tls(name: &str, roots: &rustls::RootCertStore) -> PingTransport {
    let client = create_client_config_with(TlsClientOptions {
        roots: roots.clone(),
        min_version: MinTlsVersion::V1_3,
        client_auth: None,
    });
    PingTransport::tls(name, Some(Arc::new(client.unwrap())), None)
}

/// A TLS trunk that answers 200. The task yields the request, or `None`
/// when the handshake failed.
async fn tls_trunk(ip: &str, pki: &Pki) -> (u16, JoinHandle<Option<String>>) {
    let config = create_server_config(pki.chain.clone(), pki.key.clone_key()).unwrap();
    let addr = SbcSocketAddr::new(ip.parse().unwrap(), 0);
    let listener = TlsListener::bind(
        ListenerConfig::new(addr, TransportType::Tls),
        Arc::new(config),
    );
    let listener = listener.await.unwrap();
    let port = listener.local_addr().port();
    let seen = tokio::spawn(async move {
        let (conn, peer) = listener.accept().await.ok()?;
        let data = conn.recv().await.ok()?.data;
        let request = String::from_utf8(data.to_vec()).unwrap();
        let reply = answer(&request, "200 OK");
        conn.send(reply.as_bytes(), &peer).await.unwrap();
        let _ = conn.recv().await;
        Some(request)
    });
    (port, seen)
}

#[tokio::test]
async fn udp_trunk_is_pinged_over_ipv4_and_ipv6() {
    for ip in LOOPBACKS {
        let (port, seen) = udp_trunk(ip, |r| vec![answer(r, "200 OK")]).await;
        ping_once(&trunk(ip, port, PingTransport::Udp))
            .await
            .unwrap();
        let (request, from) = seen.await.unwrap();
        let host = SocketAddr::new(ip.parse().unwrap(), port);
        assert!(
            request.starts_with(&format!("OPTIONS sip:{host} SIP/2.0\r\n")),
            "{request}"
        );
        // The sent-by is where the ping really came from (RFC 3581).
        assert!(
            request.contains(&format!("Via: SIP/2.0/UDP {from};")),
            "{request}"
        );
        assert!(request.contains(";rport"), "{request}");
    }
}

#[tokio::test]
async fn a_bracketed_ipv6_host_and_a_name_are_pinged() {
    let (port, _seen) = udp_trunk("::1", |r| vec![answer(r, "200 OK")]).await;
    ping_once(&trunk("[::1]", port, PingTransport::Udp))
        .await
        .unwrap();
    // The first address of the name, as for a call.
    let first = resolve("localhost", 0).await.unwrap().ip().to_string();
    let (port, _seen) = udp_trunk(&first, |r| vec![answer(r, "200 OK")]).await;
    ping_once(&trunk("localhost", port, PingTransport::Udp))
        .await
        .unwrap();
}

#[tokio::test]
async fn tcp_trunk_is_pinged_over_ipv4_and_ipv6() {
    for ip in LOOPBACKS {
        let (port, seen) = tcp_trunk(ip, |r| vec![answer(r, "200 OK")]).await;
        ping_once(&trunk(ip, port, PingTransport::Tcp))
            .await
            .unwrap();
        let request = seen.await.unwrap();
        let host = SocketAddr::new(ip.parse().unwrap(), port);
        let line = format!("OPTIONS sip:{host};transport=tcp SIP/2.0\r\n");
        assert!(request.starts_with(&line), "{request}");
        assert!(request.contains("Via: SIP/2.0/TCP "), "{request}");
    }
}

#[tokio::test]
async fn tls_trunk_is_pinged_over_ipv4_and_ipv6() {
    for ip in LOOPBACKS {
        // By the configured name, and by the address itself (IP SAN).
        for name in ["trunk.example.test", ip] {
            let pki = pki(name);
            let (port, seen) = tls_trunk(ip, &pki).await;
            ping_once(&trunk(ip, port, tls(name, &pki.roots)))
                .await
                .unwrap();
            let request = seen.await.unwrap().unwrap();
            let host = SocketAddr::new(ip.parse().unwrap(), port);
            assert!(
                request.starts_with(&format!("OPTIONS sips:{host} SIP/2.0\r\n")),
                "{request}"
            );
            assert!(request.contains("Via: SIP/2.0/TLS "), "{request}");
        }
    }
}

/// NIST 800-53 Rev5: SC-8, SC-23 — an untrusted or misnamed certificate
/// fails the ping, and nothing is sent to the trunk in cleartext.
#[tokio::test]
async fn a_tls_ping_never_falls_back_to_cleartext() {
    let good = pki("trunk.example.test");
    let other = pki("trunk.example.test");
    for transport in [
        tls("trunk.example.test", &other.roots),
        tls("wrong.example.test", &good.roots),
    ] {
        let (port, seen) = tls_trunk("127.0.0.1", &good).await;
        // The same port number on UDP: a fallback would land here.
        let udp = UdpSocket::bind(("127.0.0.1", port)).await.unwrap();
        let failed = ping_once(&trunk("127.0.0.1", port, transport)).await;
        assert!(matches!(failed, Err(PingFailure::Trunk(_))), "{failed:?}");
        assert_eq!(seen.await.unwrap(), None);
        let mut buf = [0u8; 16];
        assert!(udp.try_recv_from(&mut buf).is_err());
    }
}

/// A trunk that answers any TLS `ClientHello` with `reply` and closes.
async fn tls_answer(reply: &'static [u8]) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut hello = [0u8; 4096];
        let _ = conn.read(&mut hello).await.unwrap();
        conn.write_all(reply).await.unwrap();
    });
    port
}

/// A fatal TLS alert record with `code`.
macro_rules! alert {
    ($code:literal) => {
        &[21, 3, 3, 0, 2, 2, $code]
    };
}

/// NIST 800-53 Rev5: CP-8 — with TLS settings that are not those of the
/// calls, what they do not accept is no trunk failure; a trunk that is
/// broken or gone still is one. Nothing gets through unverified.
#[tokio::test]
async fn own_tls_settings_do_not_take_a_trunk_down() {
    let good = pki("trunk.example.test");
    let other = pki("trunk.example.test");
    let (port, seen) = tls_trunk("127.0.0.1", &good).await;
    let mut cases = vec![(port, true)];
    // protocol_version, handshake_failure, unknown_ca; internal_error, no
    // TLS at all, and a closed connection.
    let answers: [(&[u8], bool); 6] = [
        (alert!(70), true),
        (alert!(40), true),
        (alert!(48), true),
        (alert!(80), false),
        (b"SIP/2.0 400 Bad Request\r\n\r\n", false),
        (b"", false),
    ];
    for (reply, settings) in answers {
        cases.push((tls_answer(reply).await, settings));
    }
    for (port, settings) in cases {
        let transport = tls("trunk.example.test", &other.roots).with_own_tls_settings();
        let failed = ping_once(&trunk("127.0.0.1", port, transport)).await;
        let is_settings = matches!(failed, Err(PingFailure::TlsSettings(_)));
        let is_trunk = matches!(failed, Err(PingFailure::Trunk(_)));
        assert_eq!((is_settings, is_trunk), (settings, !settings), "{failed:?}");
    }
    assert_eq!(seen.await.unwrap(), None);
    // With the settings of the calls, the calls fail too.
    let port = tls_answer(alert!(70)).await;
    let transport = tls("trunk.example.test", &good.roots);
    let failed = ping_once(&trunk("127.0.0.1", port, transport)).await;
    assert!(matches!(failed, Err(PingFailure::Trunk(_))), "{failed:?}");
}

#[tokio::test]
async fn a_failed_tls_handshake_reaches_the_observer() {
    static SEEN: std::sync::Mutex<Vec<IpAddr>> = std::sync::Mutex::new(Vec::new());
    let good = pki("trunk.example.test");
    let PingTransport::Tls(mut transport) = tls("wrong.example.test", &good.roots) else {
        panic!("a TLS transport");
    };
    transport.on_error = Some(|_, ip| SEEN.lock().unwrap().push(ip));
    let (port, _seen) = tls_trunk("127.0.0.1", &good).await;
    let trunk = trunk("127.0.0.1", port, PingTransport::Tls(transport));
    ping_once(&trunk).await.unwrap_err();
    let expected: IpAddr = "127.0.0.1".parse().unwrap();
    assert_eq!(*SEEN.lock().unwrap(), [expected]);
}

#[tokio::test]
async fn without_a_tls_client_nothing_is_sent() {
    let (port, seen) = udp_trunk("127.0.0.1", |_| Vec::new()).await;
    let transport = PingTransport::tls("trunk.example.test", None, None);
    let failed = ping_once(&trunk("127.0.0.1", port, transport)).await;
    assert!(matches!(failed, Err(PingFailure::Local(_))), "{failed:?}");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!seen.is_finished());
}

/// The ping uses a port of its own, not the SIP port of the zone address.
///
/// NIST 800-53 Rev5: SC-5
#[tokio::test]
async fn a_ping_from_the_zone_address_leaves_the_listener_port_alone() {
    let zone: IpAddr = "127.0.0.1".parse().unwrap();
    let listener = UdpTransport::bind(SbcSocketAddr::new(zone, 0))
        .await
        .unwrap();
    let sip_port = listener.local_addr().port();
    let (port, seen) = udp_trunk("127.0.0.1", |r| vec![answer(r, "200 OK")]).await;
    let mut t = trunk("127.0.0.1", port, PingTransport::Udp);
    t.bind_ip = Some(zone);
    ping_once(&t).await.unwrap();
    let (_, from) = seen.await.unwrap();
    assert_eq!(from.ip(), zone);
    assert!(
        from.port() != sip_port && from.port() != 5060,
        "ping sent from {from}"
    );
}

/// A zone address of the other family does not stop the ping.
#[tokio::test]
async fn an_ipv4_zone_does_not_stop_the_ping_of_an_ipv6_trunk() {
    let (port, seen) = udp_trunk("::1", |r| vec![answer(r, "200 OK")]).await;
    let mut t = trunk("::1", port, PingTransport::Udp);
    t.bind_ip = Some("127.0.0.1".parse().unwrap());
    ping_once(&t).await.unwrap();
    assert!(seen.await.unwrap().1.is_ipv6());
}

/// An address this host does not have says nothing about the trunk.
#[tokio::test]
async fn a_source_address_that_cannot_be_bound_is_not_a_trunk_failure() {
    let mut t = trunk("127.0.0.1", 9, PingTransport::Udp);
    t.bind_ip = Some("192.0.2.1".parse().unwrap());
    let failed = ping_once(&t).await;
    assert!(matches!(failed, Err(PingFailure::Local(_))), "{failed:?}");
}

#[tokio::test]
async fn only_the_final_response_to_this_ping_counts() {
    let replies = |r: &str| {
        vec![
            "junk".to_string(),
            r.to_string(),
            answer(r, "503 Busy").replace("Call-ID: ", "Call-ID: other-"),
            answer(r, "503 Busy").replace("CSeq: 1 OPTIONS", "CSeq: 1 INVITE"),
            answer(r, "503 Busy").replace("branch=z9hG4bK", "branch=z9hG4bKother"),
            answer(r, "100 Trying"),
            answer(r, "200 OK"),
        ]
    };
    let (port, _seen) = udp_trunk("127.0.0.1", replies).await;
    ping_once(&trunk("127.0.0.1", port, PingTransport::Udp))
        .await
        .unwrap();
    // The same on a stream, in pieces and after keep-alives, less the junk.
    let chunks = move |r: &str| {
        let all = replies(r)[1..].concat();
        let (a, rest) = all.split_at(40);
        let (b, c) = rest.split_at(rest.len() - 3);
        vec!["\r\n\r\n".to_string(), a.into(), b.into(), c.into()]
    };
    let (port, _seen) = tcp_trunk("127.0.0.1", chunks).await;
    ping_once(&trunk("127.0.0.1", port, PingTransport::Tcp))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_refusal_and_bad_streams_are_trunk_failures() {
    let refused = PingFailure::Trunk("Trunk responded with 503".to_string());
    let (port, _seen) = udp_trunk("127.0.0.1", |r| vec![answer(r, "503 Busy")]).await;
    let udp = ping_once(&trunk("127.0.0.1", port, PingTransport::Udp)).await;
    assert_eq!(udp, Err(refused));
    let bad: [fn(&str) -> Vec<String>; 3] = [
        // No Content-Length, an endless header, and a closed connection.
        |r| vec![answer(r, "200 OK").replace("Content-Length: 0\r\n", "")],
        |_| vec!["x".repeat(MAX_STREAM_RESPONSE + 1)],
        |_| Vec::new(),
    ];
    for (i, chunks) in bad.into_iter().enumerate() {
        let (port, seen) = tcp_trunk("127.0.0.1", chunks).await;
        let t = trunk("127.0.0.1", port, PingTransport::Tcp);
        if i == 2 {
            seen.abort();
            let _ = seen.await;
        }
        let failed = ping_once(&t).await;
        assert!(matches!(failed, Err(PingFailure::Trunk(_))), "{failed:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_silent_trunk_times_out() {
    let (port, _seen) = udp_trunk("127.0.0.1", |_| Vec::new()).await;
    let udp = ping_once(&trunk("127.0.0.1", port, PingTransport::Udp)).await;
    assert_eq!(udp, Err(no_response()));
}

/// RFC 3261 §17.1.2.2: the same request is sent again until it is answered.
#[tokio::test]
async fn a_lost_udp_request_is_sent_again() {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    let seen = tokio::spawn(async move {
        let (mut first, mut again) = ([0u8; 4096], [0u8; 4096]);
        let (n, _) = socket.recv_from(&mut first).await.unwrap();
        let (m, from) = socket.recv_from(&mut again).await.unwrap();
        let request = String::from_utf8(again[..m].to_vec()).unwrap();
        let reply = answer(&request, "200 OK");
        socket.send_to(reply.as_bytes(), from).await.unwrap();
        first[..n] == again[..m]
    });
    ping_once(&trunk("127.0.0.1", port, PingTransport::Udp))
        .await
        .unwrap();
    assert!(seen.await.unwrap());
}

/// NIST 800-53 Rev5: CP-8 — what fails on this host is not a trunk failure.
#[tokio::test]
async fn faults_of_this_host_are_not_trunk_failures() {
    let target: SocketAddr = "127.0.0.1:9".parse().unwrap();
    for (local_fault, name) in [(true, "local"), (false, "trunk")] {
        let error = TransportError::ConnectFailed {
            address: target.into(),
            reason: name.to_string(),
            local_fault,
        };
        let failed = connect_within(async { Err::<(), _>(error) }, target, None).await;
        let is_local = matches!(failed, Err(PingFailure::Local(_)));
        assert_eq!(is_local, local_fault, "{failed:?}");
    }
    // RFC 6761 §6.4: never resolves.
    let failed = ping_once(&trunk("trunk.invalid", 5060, PingTransport::Udp)).await;
    assert!(matches!(failed, Err(PingFailure::Local(_))), "{failed:?}");
    // A refused connection is the trunk's.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let failed = ping_once(&trunk("127.0.0.1", port, PingTransport::Tcp)).await;
    assert!(matches!(failed, Err(PingFailure::Trunk(_))), "{failed:?}");
}
