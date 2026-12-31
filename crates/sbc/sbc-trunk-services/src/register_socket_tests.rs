#![allow(clippy::unwrap_used, clippy::panic)]

use super::{RegisterResponses, RegisterSockets, SIP_PORT, pick};
use proto_sip::builder::RequestBuilder;
use proto_sip::uri::SipUri;
use proto_sip::{SipMessage, SipRequest, SipResponse, StatusCode};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use tokio::net::UdpSocket;
use uc_transport::udp::UdpTransport;
use uc_transport::{SbcSocketAddr, Transport as _};

const LOCALHOST: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

fn request(branch_host: &str) -> SipRequest {
    let uri = SipUri::new("192.0.2.1");
    RequestBuilder::register(uri.clone())
        .via_auto("UDP", branch_host, Some(5060))
        .from_auto(uri.clone(), None)
        .to_uri(uri, None)
        .call_id("c1")
        .cseq(1)
        .max_forwards(70)
        .build_with_defaults()
        .unwrap()
}

/// The response to `request` with `code`, after `change` to its text.
fn response(request: &SipRequest, code: u16, change: impl Fn(String) -> String) -> SipResponse {
    let mut response = SipResponse::new(StatusCode::new(code).unwrap());
    for header in request.headers.iter() {
        response.headers.add(header.clone());
    }
    let raw = change(String::from_utf8(response.to_bytes().to_vec()).unwrap());
    match SipMessage::parse(raw.as_bytes()) {
        Ok(SipMessage::Response(r)) => r,
        other => panic!("expected a response, got {other:?}"),
    }
}

fn waiting(responses: &RegisterResponses) -> usize {
    responses.pending.lock().unwrap().len()
}

/// NIST 800-53 Rev5: SI-10; RFC 3261 §17.1.3.
#[test]
fn only_the_response_that_is_waited_for_is_taken() {
    let responses = Arc::new(RegisterResponses::default());
    let registrar: IpAddr = "192.0.2.1".parse().unwrap();
    let sent = request("192.0.2.9");
    let mut expected = responses.expect(&sent, registrar).unwrap();

    let same = |raw: String| raw;
    let ok = response(&sent, 200, same);
    assert!(!responses.deliver(&ok, "192.0.2.2".parse().unwrap()));
    assert!(!responses.deliver(&response(&request("192.0.2.9"), 200, same), registrar));
    for (from, to) in [
        ("Call-ID: c1", "Call-ID: c2"),
        ("1 REGISTER", "2 REGISTER"),
        ("1 REGISTER", "1 INVITE"),
    ] {
        let other = response(&sent, 200, |raw| raw.replace(from, to));
        assert!(!responses.deliver(&other, registrar), "{to}");
    }
    assert!(expected.response.try_recv().is_err());

    // A provisional response is ours, but the wait goes on.
    assert!(responses.deliver(&response(&sent, 100, same), registrar));
    assert!(expected.response.try_recv().is_err());
    // From a dual-stack listener or not, it is the same address.
    let mapped = Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped().into();
    assert!(responses.deliver(&ok, mapped));
    assert_eq!(expected.response.try_recv().unwrap().status.code(), 200);
    // A second copy is not ours any more.
    assert!(!responses.deliver(&ok, registrar));
}

/// NIST 800-53 Rev5: SC-5.
#[test]
fn a_wait_that_ends_leaves_nothing_behind() {
    let responses = Arc::new(RegisterResponses::default());
    let expected = responses.expect(&request("192.0.2.9"), LOCALHOST).unwrap();
    assert_eq!(waiting(&responses), 1);
    drop(expected);
    assert_eq!(waiting(&responses), 0);
}

/// A free UDP port of the loopback address.
async fn free_port() -> u16 {
    let socket = UdpSocket::bind((LOCALHOST, 0)).await.unwrap();
    socket.local_addr().unwrap().port()
}

/// The trunks of `sbc-trunk-agent` share one socket on the SIP port, and
/// each gets its own response.
#[tokio::test]
async fn trunks_share_the_socket_on_the_bind_address() {
    let sockets = RegisterSockets::own(free_port().await);
    let carriers = [
        UdpSocket::bind((LOCALHOST, 0)).await.unwrap(),
        UdpSocket::bind((LOCALHOST, 0)).await.unwrap(),
    ];
    let mut routes = Vec::new();
    for carrier in &carriers {
        let target = [carrier.local_addr().unwrap()];
        routes.push(sockets.route(&target, Some(LOCALHOST)).await.unwrap());
    }
    assert_eq!(routes[0].local, routes[1].local);
    assert_eq!(routes[0].contact_port, SIP_PORT);

    let serve = async |carrier: &UdpSocket, code: u16| {
        let mut buf = [0u8; 4096];
        let (n, from) = carrier.recv_from(&mut buf).await.unwrap();
        let received = SipMessage::parse(&buf[..n]).unwrap();
        let SipMessage::Request(sent) = received else {
            panic!("expected a request")
        };
        let answer = SipMessage::Response(response(&sent, code, |raw| raw));
        carrier.send_to(&answer.to_bytes(), from).await.unwrap();
    };
    let (first, second, (), ()) = tokio::join!(
        routes[0].exchange(request("127.0.0.1")),
        routes[1].exchange(request("127.0.0.1")),
        serve(&carriers[0], 200),
        serve(&carriers[1], 403),
    );
    assert_eq!(first.unwrap().status.code(), 200);
    assert_eq!(second.unwrap().status.code(), 403);
}

/// The agent's socket never shares the port of a SIP listener on the same
/// address, and registers once the port is free.
///
/// NIST 800-53 Rev5: SC-5, SC-7.
#[tokio::test]
async fn the_port_of_a_listener_is_not_shared() {
    let listener = UdpTransport::bind(SbcSocketAddr::new_v4(Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let sockets = RegisterSockets::own(listener.local_addr().port());
    let target = ["127.0.0.1:9".parse().unwrap()];
    let refused = sockets.route(&target, Some(LOCALHOST)).await;
    assert!(refused.is_err());
    drop(listener);
    assert!(sockets.route(&target, Some(LOCALHOST)).await.is_ok());
}

async fn bound(ip: &str) -> Arc<UdpTransport> {
    let addr = SocketAddr::new(ip.parse().unwrap(), 0);
    Arc::new(UdpTransport::bind(addr.into()).await.unwrap())
}

#[tokio::test]
async fn the_listener_that_reaches_the_registrar_is_used() {
    let (v4, v6, any) = (
        bound("127.0.0.1").await,
        bound("::1").await,
        bound("::").await,
    );
    let all = [Arc::clone(&v6), Arc::clone(&any), Arc::clone(&v4)];
    let picked = |sockets: &[Arc<UdpTransport>], bind_ip, target: &str| {
        pick(sockets, bind_ip, target.parse().unwrap()).map(|s| *s.local_addr())
    };
    // The zone's own listener first, then the one on all addresses.
    let zone = Some(LOCALHOST);
    assert_eq!(picked(&all, zone, "127.0.0.1:1"), Some(*v4.local_addr()));
    assert_eq!(picked(&all, None, "127.0.0.1:1"), Some(*any.local_addr()));
    assert_eq!(picked(&all, zone, "192.0.2.1:1"), Some(*any.local_addr()));
    // An address family no listener has.
    assert_eq!(picked(&[Arc::clone(&v4)], zone, "[::1]:1"), None);
    assert_eq!(picked(&[v6], zone, "127.0.0.1:1"), None);

    // The address of the zone's family is preferred, and named in the Via.
    let sockets = RegisterSockets::Listeners {
        sockets: vec![any],
        responses: Arc::default(),
    };
    let RegisterSockets::Listeners { responses, .. } = &sockets else {
        unreachable!()
    };
    responses.set_reading();
    let targets = ["[::1]:1".parse().unwrap(), "127.0.0.1:1".parse().unwrap()];
    let route = sockets.route(&targets, zone).await.unwrap();
    assert_eq!(route.target, targets[1]);
    assert_eq!(route.local.ip(), LOCALHOST);
    assert_eq!(route.contact_port, route.local.port());
    let route = sockets.route(&targets, None).await.unwrap();
    assert_eq!(route.target, targets[0]);
}
