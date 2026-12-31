//! The daemon registers its trunks from the UDP SIP listener: a second
//! socket on that port would take SIP meant for the listener.
//!
//! ## NIST 800-53 Rev5: SC-5

use super::super::Server;
use crate::shutdown::ShutdownSignal;
use crate::trunk_registrar::{TrunkRegConfig, TrunkRegistrar};
use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::net::UdpSocket;
use uc_transport::Transport as _;

const LOCALHOST: &str = "127.0.0.1:0";
const WAIT: Duration = Duration::from_secs(3);

/// A started server on the address `listen`, and its port.
async fn started(listen: &str) -> (Server, u16) {
    let toml = format!("[transport]\nudp_listen = [\"{listen}\"]\ntcp_listen = []\n");
    let config = sbc_config::load_from_str(&toml).unwrap();
    let mut server = Server::new(config, ShutdownSignal::new(), None).unwrap();
    server.start().await.unwrap();
    let port = server.udp_transports.read().await[0].local_addr().port();
    (server, port)
}

fn trunk(carrier: &UdpSocket) -> TrunkRegConfig {
    TrunkRegConfig {
        trunk_id: "t".to_string(),
        host: "127.0.0.1".to_string(),
        port: carrier.local_addr().unwrap().port(),
        username: "u".to_string(),
        password: "p".to_string(),
        domain: "example.invalid".to_string(),
        expires: 60,
        bind_ip: Some(Ipv4Addr::LOCALHOST.into()),
        external_ip: None,
        allow_md5_digest: None,
    }
}

async fn receive(socket: &UdpSocket) -> (String, SocketAddr) {
    let mut buf = [0u8; 4096];
    let (n, from) = tokio::time::timeout(WAIT, socket.recv_from(&mut buf))
        .await
        .expect("a datagram in time")
        .unwrap();
    (String::from_utf8(buf[..n].to_vec()).unwrap(), from)
}

/// The response to `request` with `status` and more `headers`.
fn answer(request: &str, status: &str, headers: &str) -> String {
    let echoed: String = request
        .lines()
        .filter(|l| {
            let name = l.split(':').next().unwrap_or_default();
            ["Via", "From", "To", "Call-ID", "CSeq"].contains(&name)
        })
        .fold(String::new(), |all, l| all + l + "\r\n");
    format!("SIP/2.0 {status}\r\n{echoed}{headers}Content-Length: 0\r\n\r\n")
}

/// How many of ten OPTIONS a phone sends to the listener are answered.
async fn answered_options(port: u16) -> usize {
    let phone = UdpSocket::bind(LOCALHOST).await.unwrap();
    let from = phone.local_addr().unwrap();
    for i in 0..10 {
        let options = format!(
            "OPTIONS sip:127.0.0.1:{port} SIP/2.0\r\nVia: SIP/2.0/UDP {from};branch=z9hG4bKo{i}\r\n\
             From: <sip:a@{from}>;tag=1\r\nTo: <sip:b@127.0.0.1>\r\nCall-ID: o{i}\r\n\
             CSeq: 1 OPTIONS\r\nMax-Forwards: 70\r\nContent-Length: 0\r\n\r\n"
        );
        let to = (Ipv4Addr::LOCALHOST, port);
        phone.send_to(options.as_bytes(), to).await.unwrap();
    }
    let mut answered = 0;
    let mut buf = [0u8; 4096];
    let gap = Duration::from_millis(500);
    while answered < 10
        && tokio::time::timeout(gap, phone.recv_from(&mut buf))
            .await
            .is_ok()
    {
        answered += 1;
    }
    answered
}

async fn until_registered(registrar: &TrunkRegistrar) {
    let registered = async {
        while !registrar
            .get_status("t")
            .await
            .is_some_and(|s| s.registered)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(WAIT, registered)
        .await
        .expect("the trunk is registered");
}

/// Runs `server` for as long as `test` takes.
async fn while_running(server: &mut Server, test: impl Future<Output = ()>) {
    tokio::select! {
        ended = Box::pin(server.run()) => panic!("the server ended: {ended:?}"),
        () = test => {}
    }
}

/// Lets the trunk register with digest while a phone uses the listener on
/// `port`.
async fn register_beside_a_phone(registrar: &TrunkRegistrar, port: u16) {
    let carrier = UdpSocket::bind(LOCALHOST).await.unwrap();
    registrar.register_trunk(trunk(&carrier));
    let (first, from) = receive(&carrier).await;
    assert_eq!(from, SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    let contact = format!("Contact: <sip:127.0.0.1:{port}>");
    assert!(first.contains(&contact), "{first}");
    assert_eq!(answered_options(port).await, 10);

    // A provisional response does not end the wait.
    let trying = answer(&first, "100 Trying", "");
    carrier.send_to(trying.as_bytes(), from).await.unwrap();
    let challenge = "WWW-Authenticate: Digest realm=\"r\", nonce=\"n\", \
                     algorithm=SHA-256, qop=\"auth\"\r\n";
    let refused = answer(&first, "401 Unauthorized", challenge);
    carrier.send_to(refused.as_bytes(), from).await.unwrap();
    let (second, again) = receive(&carrier).await;
    assert_eq!(again, from);
    assert!(second.contains("\r\nAuthorization: Digest "), "{second}");
    let ok = answer(&second, "200 OK", "Expires: 60\r\n");
    carrier.send_to(ok.as_bytes(), from).await.unwrap();
    until_registered(registrar).await;
}

/// REGISTER leaves from the listener's port, the listener goes on answering
/// while the carrier is silent, and the responses reach the registration.
#[tokio::test]
async fn a_trunk_registers_from_the_listener_and_takes_nothing_from_it() {
    for listen in [LOCALHOST, "0.0.0.0:0", "[::]:0"] {
        let (mut server, port) = started(listen).await;
        let registrar = server.trunk_registrar("sbc.test").await;
        while_running(&mut server, register_beside_a_phone(&registrar, port)).await;
        registrar.stop_all();
    }
}

/// Before the listener is read a response would come too late, so REGISTER
/// waits, however long the saved configuration takes to load.
#[tokio::test]
async fn a_trunk_registers_once_the_listener_is_read() {
    let (mut server, _) = started(LOCALHOST).await;
    let registrar = server.trunk_registrar("sbc.test").await;
    let carrier = UdpSocket::bind(LOCALHOST).await.unwrap();
    registrar.register_trunk(trunk(&carrier));
    let mut buf = [0u8; 16];
    let early = tokio::time::timeout(Duration::from_millis(200), carrier.recv_from(&mut buf)).await;
    assert!(early.is_err(), "REGISTER before the listener is read");
    while_running(&mut server, async {
        let (request, _) = receive(&carrier).await;
        assert!(request.starts_with("REGISTER "), "{request}");
    })
    .await;
    registrar.stop_all();
}
