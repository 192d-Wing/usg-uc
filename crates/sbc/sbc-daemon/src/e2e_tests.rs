//! The daemon as `main` starts it (`Runtime::new`, `Runtime::run`), with a
//! SIP listener and the gRPC server on loopback and the routing-policy
//! stores in memory: what an administrator saves is what calls get.
//!
//! ## NIST 800-53 Rev5: AC-3, SC-24; 47 CFR 9.16

use std::net::SocketAddr;
use std::time::Duration;

use sbc_config_store::memory::MemoryTables;
use sbc_grpc_api::sbc::SyncRoutePatternRequest;
use sbc_grpc_api::sbc::sbc_sync_service_client::SbcSyncServiceClient;
use serde_json::json;
use tokio::io::AsyncReadExt;
use tokio::net::UdpSocket;

use crate::args::Args;
use crate::config_stores::{ConfigStores, RoutingStores};
use crate::runtime::Runtime;
use crate::saved_config::RETRY_INTERVAL;
use crate::shutdown::ShutdownSignal;

/// Longest wait for one message.
const WAIT: Duration = Duration::from_secs(10);
/// Messages skipped (100 Trying, retransmissions) while waiting for one.
const MAX_SKIPPED: usize = 50;

const SDP: &str = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\n\
                   t=0 0\r\nm=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";

struct Daemon {
    sip: SocketAddr,
    grpc: SocketAddr,
    stores: RoutingStores,
    signal: ShutdownSignal,
    task: tokio::task::JoinHandle<()>,
    /// The carrier behind the only trunk group.
    trunk: UdpSocket,
    /// A phone; calls come from it.
    phone: UdpSocket,
    calls: u32,
    /// Dropped after the daemon has stopped.
    claims: Option<PortClaims>,
    _dir: tempfile::TempDir,
}

/// Ports for the daemon's SIP listener (UDP) and its gRPC server (TCP).
///
/// Both ranges are below the ports that systems hand out by themselves and
/// below the media ports of the daemon, so only these tests use them.
const SIP_PORTS: std::ops::Range<u16> = 11_000..13_000;
const GRPC_PORTS: std::ops::Range<u16> = 13_000..15_000;

/// A port of `ports` for the daemon, claimed among all tests and test
/// processes for as long as the returned socket lives: the socket holds the
/// same number for the protocol the daemon does not use, and only its
/// holder may use the port.
fn claim_port<T>(
    ports: std::ops::Range<u16>,
    claim: impl Fn(SocketAddr) -> std::io::Result<T>,
    is_free: impl Fn(SocketAddr) -> bool,
) -> (SocketAddr, T) {
    for port in ports {
        let at = SocketAddr::from(([127, 0, 0, 1], port));
        if let Ok(held) = claim(at)
            && is_free(at)
        {
            return (at, held);
        }
    }
    panic!("no free port for the daemon");
}

/// The claims on the daemon's two ports.
type PortClaims = (std::net::TcpListener, std::net::UdpSocket);

fn daemon_ports() -> (SocketAddr, SocketAddr, PortClaims) {
    let tcp = |at| std::net::TcpListener::bind(at);
    let udp = |at| std::net::UdpSocket::bind(at);
    let (sip, sip_claim) = claim_port(SIP_PORTS, tcp, |at| udp(at).is_ok());
    let (grpc, grpc_claim) = claim_port(GRPC_PORTS, udp, |at| tcp(at).is_ok());
    (sip, grpc, (sip_claim, grpc_claim))
}

impl Daemon {
    /// Starts the daemon with `tables` as its database.
    async fn start(tables: &MemoryTables) -> Self {
        Self::start_with(tables, "").await
    }

    /// [`Self::start`] with more lines for the `[routing]` section.
    async fn start_with(tables: &MemoryTables, routing: &str) -> Self {
        let trunk = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = trunk.local_addr().unwrap().port();
        let config = format!(
            r#"
[routing]
use_dial_plan = true
default_trunk_group = "carriers"
{routing}

# The phone and the carrier share the loopback address, so the phone's calls
# count as inbound, which the default trunk group does not serve.
[[dial_plans]]
id = "plan"
name = "Plan"
active = true

[[dial_plans.entries]]
direction = "both"
pattern_type = "any"
trunk_group = "carriers"

[[trunk_groups]]
id = "carriers"
name = "Carriers"
strategy = "priority"

[[trunk_groups.trunks]]
id = "t1"
host = "127.0.0.1"
port = {port}
protocol = "udp"
"#
        );
        Self::start_configured(tables, trunk, &config).await
    }

    /// Starts the daemon with `config` after the listeners.
    async fn start_configured(tables: &MemoryTables, trunk: UdpSocket, config: &str) -> Self {
        let phone = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let (sip, grpc, claims) = daemon_ports();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sbc.toml");
        let toml = format!(
            r#"
[transport]
udp_listen = ["{sip}"]
# A trunk of the file on TCP needs one; nothing connects to it.
tcp_listen = ["127.0.0.1:0"]
tls_listen = []
ws_listen = []
wss_listen = []
api_listen = "127.0.0.1:0"

[cdr]
enabled = false

[media.srtp]
required = false

[grpc]
enabled = true
listen_addr = "{grpc}"
{config}"#
        );
        tokio::fs::write(&path, toml).await.unwrap();
        let stores = ConfigStores::in_memory(tables).unwrap();
        // A `Runtime` is not `Send`: it is made and run on one thread, which
        // drives it with `block_on` as `main` does.
        let (handle, injected) = (tokio::runtime::Handle::current(), stores.clone());
        let (started, signal) = tokio::sync::oneshot::channel();
        let task = tokio::task::spawn_blocking(move || {
            handle.block_on(async move {
                let args = Args {
                    config_path: Some(path),
                    ..Args::default()
                };
                let mut runtime = Runtime::new(args).await.expect("the daemon starts");
                runtime.test_config_stores = Some(injected);
                started.send(runtime.shutdown_signal()).ok().unwrap();
                Box::pin(runtime.run()).await.expect("the daemon runs");
            });
        });
        let signal = signal.await.expect("the daemon starts");
        let mut daemon = Self {
            sip,
            grpc,
            stores: stores.routing,
            signal,
            task,
            trunk,
            phone,
            calls: 0,
            claims: Some(claims),
            _dir: dir,
        };
        daemon.wait_until_registered().await;
        daemon.wait_for_grpc().await;
        daemon
    }

    /// Registers the phone, repeating the request until the listener is up.
    async fn wait_until_registered(&mut self) {
        let at = self.phone.local_addr().unwrap();
        for n in 1..=100 {
            assert!(!self.task.is_finished(), "the daemon stopped");
            let msg = format!(
                "REGISTER sip:{sip} SIP/2.0\r\n\
                 Via: SIP/2.0/UDP {at};branch=z9hG4bK-reg-{n};rport\r\n\
                 From: <sip:1001@{host}>;tag=r{n}\r\nTo: <sip:1001@{host}>\r\n\
                 Call-ID: reg-e2e\r\nCSeq: {n} REGISTER\r\nMax-Forwards: 70\r\n\
                 Contact: <sip:1001@{at}>\r\nExpires: 3600\r\nContent-Length: 0\r\n\r\n",
                sip = self.sip,
                host = self.sip.ip(),
            );
            self.phone.send_to(msg.as_bytes(), self.sip).await.unwrap();
            let answer = receive(&self.phone, Duration::from_millis(200)).await;
            if answer.is_some_and(|a| a.starts_with("SIP/2.0 200")) {
                return;
            }
        }
        panic!("the phone could not register");
    }

    /// The gRPC server may come up after the SIP listener.
    async fn wait_for_grpc(&self) {
        for _ in 0..100 {
            assert!(!self.task.is_finished(), "the daemon stopped");
            if tokio::net::TcpStream::connect(self.grpc).await.is_ok() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("the gRPC server is not up");
    }

    /// Sends an INVITE from the phone and returns its Call-ID.
    async fn call(&mut self, user: &str) -> String {
        self.calls += 1;
        let id = format!("e2e-{}", self.calls);
        let at = self.phone.local_addr().unwrap();
        let msg = format!(
            "INVITE sip:{user}@{host} SIP/2.0\r\n\
             Via: SIP/2.0/UDP {at};branch=z9hG4bK-{id};rport\r\n\
             From: <sip:1001@{host}>;tag={id}\r\nTo: <sip:{user}@{host}>\r\n\
             Call-ID: {id}\r\nCSeq: 1 INVITE\r\nMax-Forwards: 70\r\n\
             Contact: <sip:1001@{at}>\r\nContent-Type: application/sdp\r\n\
             Content-Length: {len}\r\n\r\n{SDP}",
            host = self.sip.ip(),
            len = SDP.len(),
        );
        self.phone.send_to(msg.as_bytes(), self.sip).await.unwrap();
        id
    }

    /// Calls `user` and returns the first final response.
    async fn refused(&mut self, user: &str) -> String {
        let id = self.call(user).await;
        wait_for(&self.phone, |m| {
            m.starts_with("SIP/2.0 ") && !m.starts_with("SIP/2.0 1") && m.contains(&id)
        })
        .await
    }

    /// Calls `user` and asserts that the carrier receives the INVITE.
    async fn assert_reaches_trunk(&mut self, user: &str) {
        self.call(user).await;
        let line = format!("INVITE sip:{user}@");
        wait_for(&self.trunk, |m| m.starts_with(&line)).await;
    }

    /// Saves a block (or lifts it) as sbc-api does: store, then sync.
    async fn save_pattern(&self, blocked: bool) {
        let answer = self.save(json!(blocked)).await.unwrap();
        assert!(answer.synced, "{}", answer.message);
    }

    /// Stores the pattern `rp-1` with this `blocked` and syncs it.
    async fn save(
        &self,
        blocked: serde_json::Value,
    ) -> Result<sbc_grpc_api::sbc::SyncSbcResponse, tonic::Status> {
        let row = json!({
            "id": "rp-1", "partition_id": "pt", "pattern": "1900",
            "pattern_type": "prefix", "blocked": blocked,
        });
        self.stores
            .route_patterns
            .upsert("rp-1", &row, "test")
            .await
            .unwrap();
        let mut client = SbcSyncServiceClient::connect(format!("http://{}", self.grpc))
            .await
            .unwrap();
        let request = SyncRoutePatternRequest {
            pattern_id: "rp-1".into(),
        };
        let answer = client.sync_route_pattern(request).await?;
        Ok(answer.into_inner())
    }

    async fn stop(mut self) {
        self.signal.request_shutdown();
        tokio::time::timeout(Duration::from_secs(60), &mut self.task)
            .await
            .expect("the daemon stops")
            .unwrap();
        drop(self.claims.take());
    }
}

/// A failed test stops its daemon too, or the test runtime waits for it.
impl Drop for Daemon {
    fn drop(&mut self) {
        self.signal.request_shutdown();
    }
}

/// A carrier on TCP: what it receives on its port arrives at the socket.
async fn tcp_carrier() -> (UdpSocket, u16) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let to = socket.local_addr().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // One connection is enough: the daemon keeps it. The test runtime ends
    // the task.
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut buf = vec![0u8; 65_535];
        while let Ok(n @ 1..) = stream.read(&mut buf).await {
            let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            relay.send_to(&buf[..n], to).await.unwrap();
        }
    });
    (socket, port)
}

async fn receive(socket: &UdpSocket, wait: Duration) -> Option<String> {
    let mut buf = vec![0u8; 65_535];
    let (n, _) = tokio::time::timeout(wait, socket.recv_from(&mut buf))
        .await
        .ok()?
        .ok()?;
    Some(String::from_utf8_lossy(&buf[..n]).into_owned())
}

/// The next message that `wanted` accepts.
async fn wait_for(socket: &UdpSocket, wanted: impl Fn(&str) -> bool) -> String {
    let mut seen = Vec::new();
    for _ in 0..MAX_SKIPPED {
        match receive(socket, WAIT).await {
            Some(m) if wanted(&m) => return m,
            Some(m) => seen.push(m),
            None => break,
        }
    }
    panic!("not received; seen: {seen:#?}");
}

/// A block saved over the API refuses the next call to a trunk, and only
/// that: other numbers and emergency calls go out. Lifting it works too.
#[tokio::test(flavor = "multi_thread")]
async fn a_saved_block_refuses_the_next_call() {
    let mut daemon = Daemon::start(&MemoryTables::default()).await;
    daemon.assert_reaches_trunk("19005550100").await;

    daemon.save_pattern(true).await;
    let refusal = daemon.refused("19005550100").await;
    assert!(refusal.starts_with("SIP/2.0 403"), "{refusal}");
    daemon.assert_reaches_trunk("12025550100").await;
    daemon.assert_reaches_trunk("911").await;

    daemon.save_pattern(false).await;
    daemon.assert_reaches_trunk("19005550101").await;
    daemon.stop().await;
}

/// A block saved before the start is in force from the first call.
#[tokio::test(flavor = "multi_thread")]
async fn a_block_saved_earlier_is_in_force_at_start() {
    let tables = MemoryTables::default();
    let row = json!({
        "id": "rp-1", "partition_id": "pt", "pattern": "1900",
        "pattern_type": "prefix", "blocked": true,
    });
    ConfigStores::in_memory(&tables)
        .unwrap()
        .routing
        .route_patterns
        .upsert("rp-1", &row, "test")
        .await
        .unwrap();
    let mut daemon = Daemon::start(&tables).await;
    let refusal = daemon.refused("19005550100").await;
    assert!(refusal.starts_with("SIP/2.0 403"), "{refusal}");
    daemon.assert_reaches_trunk("911").await;
    daemon.stop().await;
}

/// The database is away at start: calls to trunks get 500 with Retry-After,
/// emergency calls and calls to a registered phone go through.
#[tokio::test(flavor = "multi_thread")]
async fn without_the_database_only_calls_to_trunks_are_refused() {
    let tables = MemoryTables::default();
    tables.set_unavailable(true);
    let mut daemon = Daemon::start(&tables).await;
    let refusal = daemon.refused("12025550100").await;
    assert!(refusal.starts_with("SIP/2.0 500"), "{refusal}");
    assert!(refusal.contains("Retry-After: 30\r\n"), "{refusal}");
    daemon.assert_reaches_trunk("911").await;
    daemon.call("1001").await;
    wait_for(&daemon.phone, |m| m.starts_with("INVITE ")).await;
    daemon.stop().await;
}

/// A row whose block flag is malformed is refused over gRPC, and the call is
/// refused all the same, also when an allowing version was in force before.
#[tokio::test(flavor = "multi_thread")]
async fn a_malformed_block_is_refused_and_still_blocks() {
    let mut daemon = Daemon::start(&MemoryTables::default()).await;
    daemon.save_pattern(false).await;
    daemon.assert_reaches_trunk("19005550100").await;
    let refused = daemon.save(json!("true")).await.expect_err("malformed");
    assert_eq!(refused.code(), tonic::Code::InvalidArgument);
    let refusal = daemon.refused("19005550101").await;
    assert!(refusal.starts_with("SIP/2.0 403"), "{refusal}");
    daemon.assert_reaches_trunk("12025550100").await;
    daemon.assert_reaches_trunk("911").await;
    daemon.stop().await;
}

/// `[routing] default_css` in the configuration file narrows the blocks for
/// the calls of a phone; naming a CSS that is not saved keeps them all.
#[tokio::test(flavor = "multi_thread")]
async fn the_default_css_of_the_configuration_file_applies() {
    let tables = MemoryTables::default();
    let stores = ConfigStores::in_memory(&tables).unwrap().routing;
    let block = json!({
        "id": "rp-1", "partition_id": "pt", "pattern": "1900",
        "pattern_type": "prefix", "blocked": true,
    });
    let css = json!({"id": "phones", "name": "Phones", "partitions": ["open"]});
    stores
        .route_patterns
        .upsert("rp-1", &block, "test")
        .await
        .unwrap();
    stores.css.upsert("phones", &css, "test").await.unwrap();

    let mut daemon = Daemon::start_with(&tables, "default_css = \"phones\"").await;
    daemon.assert_reaches_trunk("19005550100").await;
    daemon.stop().await;

    let mut daemon = Daemon::start_with(&tables, "default_css = \"missing\"").await;
    let refusal = daemon.refused("19005550100").await;
    assert!(refusal.starts_with("SIP/2.0 403"), "{refusal}");
    daemon.stop().await;
}

/// Saves a trunk group with a carrier on TCP at `port`.
async fn save_group(stores: &ConfigStores, id: &str, port: u16) {
    let group = json!({
        "id": id, "name": id, "strategy": "priority",
        "trunks": [{
            "id": "t1", "host": "127.0.0.1", "protocol": "tcp",
            "port": port, "max_calls": 10,
        }],
    });
    stores
        .trunk_groups
        .upsert(id, &group, "test")
        .await
        .unwrap();
}

/// Saves the trunk group `carriers`, a dial plan that sends every number to
/// it, a DID of the phone and a block.
async fn save_site(stores: &ConfigStores, port: u16) {
    save_group(stores, "carriers", port).await;
    let plan = json!({"id": "plan", "entries": [
        {"pattern_type": "any", "pattern": "", "trunk_group_id": "carriers"},
    ]});
    let did = json!({"did": "12025550142", "user": "1001"});
    let did = sbc_config_store::DirectoryNumber::from_json(did).unwrap();
    let block = json!({
        "id": "rp-1", "partition_id": "pt", "pattern": "1900",
        "pattern_type": "prefix", "blocked": true,
    });
    stores
        .dial_plans
        .upsert("plan", &plan, "test")
        .await
        .unwrap();
    stores.directory.upsert(&did, "test").await.unwrap();
    stores
        .routing
        .route_patterns
        .upsert("rp-1", &block, "test")
        .await
        .unwrap();
}

/// Everything [`save_site`] saves is what calls get.
async fn assert_site_in_force(daemon: &mut Daemon) {
    daemon.assert_reaches_trunk("12025550100").await;
    daemon.assert_reaches_trunk("911").await;
    let refusal = daemon.refused("19005550100").await;
    assert!(refusal.starts_with("SIP/2.0 403"), "{refusal}");
    // Not to the trunk: the phone gets the call, with the number dialled.
    daemon.call("12025550142").await;
    let did = |m: &str| m.starts_with("INVITE sip:12025550142@");
    wait_for(&daemon.phone, did).await;
}

/// `sbc.toml` of a site whose trunks are only in the database and whose
/// phones may use them without authentication.
const OPEN_SITE: &str = "[routing]\nallow_unauthenticated_trunk_calls = true\n";

/// The chart sets up no routing in the file. The trunks, dial
/// plans and DIDs saved in the database are used all the same. The trunk is
/// on TCP, so the phone's calls over UDP are not taken as calls from it.
#[tokio::test(flavor = "multi_thread")]
async fn saved_trunks_are_used_without_a_routing_section() {
    let tables = MemoryTables::default();
    let (trunk, port) = tcp_carrier().await;
    save_site(&ConfigStores::in_memory(&tables).unwrap(), port).await;
    let mut daemon = Daemon::start_configured(&tables, trunk, OPEN_SITE).await;
    assert_site_in_force(&mut daemon).await;
    daemon.stop().await;
}

/// The same site without that setting, as the chart renders it by default and
/// with a default CSS: calls of the unauthenticated phone to a trunk are
/// refused, emergency calls and calls to phones are not. Saving the site
/// again over the API changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn saved_trunks_need_authenticated_phones() {
    for config in ["", "[routing]\ndefault_css = \"phones\"\n"] {
        let tables = MemoryTables::default();
        let (trunk, port) = tcp_carrier().await;
        save_site(&ConfigStores::in_memory(&tables).unwrap(), port).await;
        let mut daemon = Daemon::start_configured(&tables, trunk, config).await;
        for saved_again in [false, true] {
            if saved_again {
                daemon.save_pattern(false).await;
            }
            let refusal = daemon.refused("12025550100").await;
            assert!(refusal.starts_with("SIP/2.0 403"), "{refusal}");
            daemon.assert_reaches_trunk("911").await;
            daemon.call("12025550142").await;
            let did = |m: &str| m.starts_with("INVITE sip:12025550142@");
            wait_for(&daemon.phone, did).await;
        }
        daemon.stop().await;
    }
}

/// The same site, started while the database is away. An ordinary call is
/// refused; so is an emergency call, for want of any trunk, but not with the
/// answer for an unknown policy. Calls between phones work. When the
/// database is back, the daemon takes over all of it without a restart.
/// (Waits for one real [`RETRY_INTERVAL`].)
#[tokio::test(flavor = "multi_thread")]
async fn a_late_database_brings_the_whole_site() {
    let tables = MemoryTables::default();
    let (trunk, port) = tcp_carrier().await;
    save_site(&ConfigStores::in_memory(&tables).unwrap(), port).await;
    tables.set_unavailable(true);
    let mut daemon = Daemon::start_configured(&tables, trunk, OPEN_SITE).await;
    for user in ["12025550100", "19005550100", "12025550142"] {
        let refusal = daemon.refused(user).await;
        assert!(refusal.starts_with("SIP/2.0 500"), "{user}: {refusal}");
        assert!(refusal.contains("Retry-After: 30\r\n"), "{refusal}");
    }
    let refusal = daemon.refused("911").await;
    assert!(!refusal.starts_with("SIP/2.0 2"), "{refusal}");
    assert!(!refusal.starts_with("SIP/2.0 500"), "{refusal}");
    daemon.call("1001").await;
    wait_for(&daemon.phone, |m| m.starts_with("INVITE ")).await;

    tables.set_unavailable(false);
    let deadline = tokio::time::Instant::now() + RETRY_INTERVAL * 2;
    while daemon
        .refused("19005550100")
        .await
        .starts_with("SIP/2.0 500")
    {
        assert!(tokio::time::Instant::now() < deadline, "never loaded");
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    assert_site_in_force(&mut daemon).await;
    daemon.stop().await;
}

/// D-10, 47 CFR 9.16: a file that has only an emergency trunk. The daemon
/// starts with it while the database is away, and 911 goes to that trunk,
/// then and when the saved trunks are there. It does not open the saved
/// trunks to phones that are not authenticated.
/// (Waits for one real [`RETRY_INTERVAL`].)
#[tokio::test(flavor = "multi_thread")]
async fn an_emergency_trunk_in_the_file_works_without_the_database() {
    let tables = MemoryTables::default();
    let (saved, saved_port) = tcp_carrier().await;
    save_site(&ConfigStores::in_memory(&tables).unwrap(), saved_port).await;
    tables.set_unavailable(true);
    let (emergency, port) = tcp_carrier().await;
    let config = format!(
        "[routing]\nemergency_trunk_group = \"e911\"\n\
         [[trunk_groups]]\nid = \"e911\"\nname = \"E\"\n\
         [[trunk_groups.trunks]]\nid = \"psap\"\nhost = \"127.0.0.1\"\n\
         port = {port}\nprotocol = \"tcp\"\n"
    );
    let mut daemon = Daemon::start_configured(&tables, emergency, &config).await;
    let refusal = daemon.refused("12025550100").await;
    assert!(refusal.starts_with("SIP/2.0 500"), "{refusal}");
    daemon.assert_reaches_trunk("911").await;

    tables.set_unavailable(false);
    let deadline = tokio::time::Instant::now() + RETRY_INTERVAL * 2;
    let mut refusal = daemon.refused("12025550100").await;
    while refusal.starts_with("SIP/2.0 500") {
        assert!(tokio::time::Instant::now() < deadline, "never loaded");
        tokio::time::sleep(Duration::from_secs(1)).await;
        refusal = daemon.refused("12025550100").await;
    }
    assert!(refusal.starts_with("SIP/2.0 403"), "{refusal}");
    daemon.assert_reaches_trunk("911").await;
    let sent = receive(&saved, Duration::from_millis(500)).await;
    assert!(
        !sent.is_some_and(|m| m.contains("INVITE")),
        "a call was sent to a saved trunk"
    );
    daemon.stop().await;
}

/// A file with only an emergency trunk names no default trunk group: a saved
/// group with the default name gets no call that nothing routes to it, and
/// 911 (47 CFR 9.16) goes to the emergency trunk. A section with only an
/// unknown key keeps the default group it had.
#[tokio::test(flavor = "multi_thread")]
async fn a_saved_group_is_no_default_next_to_an_emergency_trunk() {
    let tables = MemoryTables::default();
    let (saved, saved_port) = tcp_carrier().await;
    let name = sbc_config::RoutingConfig::default().default_trunk_group;
    let stores = ConfigStores::in_memory(&tables).unwrap();
    save_group(&stores, &name, saved_port).await;
    let (emergency, port) = tcp_carrier().await;
    let config = format!(
        "{OPEN_SITE}emergency_trunk_group = \"e911\"\n\
         [[trunk_groups]]\nid = \"e911\"\nname = \"E\"\n\
         [[trunk_groups.trunks]]\nid = \"psap\"\nhost = \"127.0.0.1\"\n\
         port = {port}\nprotocol = \"tcp\"\n"
    );
    let mut daemon = Daemon::start_configured(&tables, emergency, &config).await;
    daemon.refused("12025550100").await;
    for trunk in [&saved, &daemon.trunk] {
        let sent = receive(trunk, Duration::from_millis(500)).await;
        assert!(
            !sent.is_some_and(|m| m.contains("INVITE")),
            "a call was sent"
        );
    }
    daemon.assert_reaches_trunk("911").await;
    daemon.stop().await;

    let (trunk, port) = tcp_carrier().await;
    save_group(&stores, &name, port).await;
    let unknown_key = "[routing]\ndefault_ccs = \"x\"\n";
    let mut daemon = Daemon::start_configured(&tables, trunk, unknown_key).await;
    // The phone is not authenticated. 403: the number has a route.
    let refusal = daemon.refused("12025550100").await;
    assert!(refusal.starts_with("SIP/2.0 403"), "{refusal}");
    daemon.stop().await;
}

/// Without a `[routing]` section nobody chose a default trunk group, so a
/// saved group that has the default name is not used as one.
#[tokio::test(flavor = "multi_thread")]
async fn a_saved_group_does_not_become_the_default_by_its_name() {
    let tables = MemoryTables::default();
    let (trunk, port) = tcp_carrier().await;
    let name = sbc_config::RoutingConfig::default().default_trunk_group;
    assert!(!name.is_empty(), "control: there is a default name");
    let stores = ConfigStores::in_memory(&tables).unwrap();
    save_group(&stores, &name, port).await;
    let mut daemon = Daemon::start_configured(&tables, trunk, OPEN_SITE).await;
    // The caller gets an announcement or an error, the carrier nothing.
    daemon.refused("12025550100").await;
    let sent = receive(&daemon.trunk, Duration::from_millis(500)).await;
    assert!(
        !sent.is_some_and(|m| m.contains("INVITE")),
        "a call was sent"
    );
    daemon.stop().await;

    // Control: with the section, the group of that name is the default.
    let (trunk, port) = tcp_carrier().await;
    save_group(&stores, &name, port).await;
    let mut daemon = Daemon::start_configured(&tables, trunk, "[routing]\n").await;
    daemon.assert_reaches_trunk("12025550100").await;
    daemon.stop().await;
}

/// `[routing]` and trunk group `e911` with a trunk per port.
fn emergency_config(protocol: &str, ports: &[u16]) -> String {
    let trunk = |(n, port): (usize, &u16)| {
        format!(
            "[[trunk_groups.trunks]]\nid = \"psap-{n}\"\nhost = \"127.0.0.1\"\n\
             port = {port}\nprotocol = \"{protocol}\"\npriority = {n}\n"
        )
    };
    let trunks: Vec<String> = ports.iter().enumerate().map(trunk).collect();
    format!(
        "[routing]\nemergency_trunk_group = \"e911\"\n\
         [[trunk_groups]]\nid = \"e911\"\nname = \"E\"\n{}",
        trunks.concat()
    )
}

async fn udp_trunk() -> (UdpSocket, u16) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    (socket, port)
}

/// Reads from `stream` until `end` has arrived.
async fn read_until(stream: &mut tokio::net::TcpStream, end: &str) -> String {
    let mut seen = Vec::new();
    let mut buf = vec![0u8; 65_535];
    while !String::from_utf8_lossy(&seen).contains(end) {
        let n = tokio::time::timeout(WAIT, stream.read(&mut buf)).await;
        let n = n.expect("in time").unwrap();
        assert!(n > 0, "closed; seen: {}", String::from_utf8_lossy(&seen));
        seen.extend_from_slice(&buf[..n]);
    }
    String::from_utf8(seen).unwrap()
}

/// A 200 to `invite`.
fn ok_to(invite: &str, contact: SocketAddr) -> String {
    let header = |name: &str| {
        let line = invite.lines().find(|l| l.starts_with(name));
        line.unwrap_or_else(|| panic!("no {name} in {invite}"))
    };
    format!(
        "SIP/2.0 200 OK\r\n{}\r\n{}\r\n{};tag=late\r\n{}\r\n{}\r\n\
         Contact: <sip:psap@{contact};transport=tcp>\r\nContent-Length: 0\r\n\r\n",
        header("Via:"),
        header("From:"),
        header("To:"),
        header("Call-ID:"),
        header("CSeq:"),
    )
}

/// 47 CFR 9.16: the emergency trunk takes the connection and sends nothing.
/// 911 goes on to the saved route after seconds, not after Timer B (32 s).
/// An answer that the emergency trunk sends after that is acknowledged and
/// ended (RFC 3261 §13.2.2.4).
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_emergency_trunk_does_not_stop_a_saved_route() {
    let tables = MemoryTables::default();
    let (saved, saved_port) = tcp_carrier().await;
    save_site(&ConfigStores::in_memory(&tables).unwrap(), saved_port).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let config = emergency_config("tcp", &[at.port()]);
    let mut daemon = Daemon::start_configured(&tables, saved, &config).await;

    let called = tokio::time::Instant::now();
    daemon.call("911").await;
    let accepted = tokio::time::timeout(WAIT, listener.accept()).await;
    let (mut silent, _) = accepted.expect("a connection").unwrap();
    let invite = read_until(&mut silent, "a=rtpmap").await;
    assert!(invite.starts_with("INVITE sip:911@"), "{invite}");
    let is_911 = |m: &str| m.starts_with("INVITE sip:911@");
    wait_for(&daemon.trunk, is_911).await;
    let waited = called.elapsed();
    let expected = Duration::from_secs(3)..Duration::from_secs(9);
    assert!(expected.contains(&waited), "{waited:?}");

    tokio::io::AsyncWriteExt::write_all(&mut silent, ok_to(&invite, at).as_bytes())
        .await
        .unwrap();
    let ended = read_until(&mut silent, "CSeq: 2 BYE").await;
    assert!(ended.contains("ACK sip:"), "{ended}");
    daemon.stop().await;
}

/// Four silent emergency trunks, the most the Helm chart takes: the saved
/// route has its turn after them.
#[tokio::test(flavor = "multi_thread")]
async fn four_silent_emergency_trunks_do_not_stop_a_saved_route() {
    let tables = MemoryTables::default();
    let (saved, saved_port) = tcp_carrier().await;
    save_site(&ConfigStores::in_memory(&tables).unwrap(), saved_port).await;
    let (mut trunks, mut ports) = (Vec::new(), Vec::new());
    for _ in 0..4 {
        let (socket, port) = tcp_carrier().await;
        trunks.push(socket);
        ports.push(port);
    }
    let config = emergency_config("tcp", &ports);
    let mut daemon = Daemon::start_configured(&tables, saved, &config).await;
    daemon.call("911").await;
    let is_911 = |m: &str| m.starts_with("INVITE sip:911@");
    for trunk in trunks.iter().chain([&daemon.trunk]) {
        wait_for(trunk, is_911).await;
    }
    daemon.stop().await;
}

/// A normal call has the wait of RFC 3261 for each trunk: the second one
/// gets nothing while Timer B of the first runs.
#[tokio::test(flavor = "multi_thread")]
async fn a_normal_call_stays_with_a_silent_trunk() {
    let tables = MemoryTables::default();
    let (first, port) = udp_trunk().await;
    let (second, second_port) = udp_trunk().await;
    let config = emergency_config("udp", &[port, second_port]).replace(
        "[routing]\nemergency_trunk_group",
        "[routing]\nallow_unauthenticated_trunk_calls = true\n\
         default_trunk_group = \"e911\"\nemergency_trunk_group",
    ) + "[[dial_plans]]\nid = \"plan\"\nname = \"Plan\"\nactive = true\n\
         [[dial_plans.entries]]\ndirection = \"both\"\npattern_type = \"any\"\n\
         trunk_group = \"e911\"\n";
    let mut daemon = Daemon::start_configured(&tables, first, &config).await;
    daemon.assert_reaches_trunk("12025550100").await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(8);
    while let Some(left) = deadline.checked_duration_since(tokio::time::Instant::now()) {
        let sent = receive(&second, left).await;
        assert!(
            !sent.is_some_and(|m| m.starts_with("INVITE")),
            "failed over"
        );
    }
    daemon.stop().await;
}
