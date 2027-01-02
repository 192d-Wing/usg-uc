//! A trunk group change over gRPC reaches the trunk's OPTIONS monitor,
//! registrar and reachability, not only the router.

use std::time::Duration;

use sbc_grpc_api::sbc::trunk_status_publish_service_server::TrunkStatusPublishService;
use sbc_grpc_api::sbc::{PublishTrunkStatusRequest, TrunkHealthInfo};
use serde_json::{Value, json};
use tokio::net::UdpSocket;
use uc_routing::TrunkState;

use super::{
    Arc, RemoveTrunkGroupRequest, Request, SyncTrunkGroupRequest, TrunkSyncService,
    TrunkSyncServiceImpl,
};
use crate::grpc_server::trunk_status_publish_service::TrunkStatusPublishServiceImpl;
use crate::routing_policy::tests::{Fixture, fixture};
use crate::trunk_monitor::TrunkMonitor;
use crate::trunk_registrar::TrunkRegistrar;

/// Longer than one ping interval and the wait for its answer.
const PING_ROUND: Duration = Duration::from_secs(50);

/// A state with in-process trunk services whose health reaches the router.
fn in_process() -> Fixture {
    let mut f = fixture(true);
    let monitor = Arc::new(TrunkMonitor::new("sbc.test"));
    let state = Arc::get_mut(&mut f.state).unwrap();
    state.trunk_registrar = Some(Arc::new(TrunkRegistrar::new("sbc.test")));
    state.trunk_monitor = Some(monitor);
    crate::runtime::spawn_trunk_health(&f.state, &f.signal);
    f
}

/// A SIP peer that never answers.
async fn silent_peer() -> (UdpSocket, u16) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = socket.local_addr().unwrap().port();
    (socket, port)
}

/// Whether an OPTIONS came in since the last call.
fn was_pinged(peer: &UdpSocket) -> bool {
    let mut buf = [0u8; 2048];
    let mut pinged = false;
    while let Ok(len) = peer.try_recv(&mut buf) {
        pinged |= buf[..len].starts_with(b"OPTIONS ");
    }
    pinged
}

/// A trunk that is pinged and does not register.
fn trunk(id: &str, port: u16) -> Value {
    json!({
        "id": id, "host": "127.0.0.1", "port": port, "protocol": "udp",
        "options_ping_enabled": true, "options_ping_interval": 30,
        "register_enabled": false, "sip_username": "u", "sip_password": "p",
    })
}

/// Saves group `g` with `trunks` and announces the change.
async fn save(f: &Fixture, trunks: &[Value]) {
    let group = json!({ "id": "g", "name": "g", "trunks": trunks });
    let stores = f.state.config_stores().unwrap();
    stores.trunk_groups.upsert("g", &group, "t").await.unwrap();
    let request = SyncTrunkGroupRequest {
        group_id: "g".to_string(),
    };
    let service = TrunkSyncServiceImpl::new(Arc::clone(&f.state));
    let answer = service.sync_trunk_group(Request::new(request)).await;
    assert!(answer.unwrap().into_inner().synced);
}

async fn delete(f: &Fixture) {
    let request = RemoveTrunkGroupRequest {
        group_id: "g".to_string(),
    };
    let service = TrunkSyncServiceImpl::new(Arc::clone(&f.state));
    let answer = service.remove_trunk_group(Request::new(request)).await;
    assert!(answer.unwrap().into_inner().success);
}

async fn state_of(f: &Fixture, trunk: &str) -> TrunkState {
    let router = f.stack().router().unwrap().read().await;
    let group = router.get_trunk_group("g").unwrap();
    group.get_trunk(trunk).unwrap().state()
}

#[tokio::test(start_paused = true)]
async fn a_created_edited_or_deleted_trunk_is_pinged_as_it_is_now() {
    let f = in_process();
    let ((old, old_port), (new, new_port)) = (silent_peer().await, silent_peer().await);
    save(&f, &[trunk("t", old_port)]).await;
    tokio::time::sleep(PING_ROUND).await;
    assert!(was_pinged(&old), "a new trunk is pinged");

    save(&f, &[trunk("t", new_port)]).await;
    was_pinged(&old);
    tokio::time::sleep(PING_ROUND).await;
    assert!(was_pinged(&new), "the new address is pinged");
    assert!(!was_pinged(&old), "the old address is not");

    delete(&f).await;
    was_pinged(&new);
    tokio::time::sleep(PING_ROUND).await;
    assert!(!was_pinged(&new), "a deleted trunk is not pinged");
    let monitor = f.state.trunk_monitor.as_ref().unwrap();
    assert!(monitor.get_all_status().await.is_empty());
}

/// Starts `change` while the stack is busy half-way through it, and gives
/// it up there.
async fn give_up(f: &Fixture, change: impl Future<Output = ()>) {
    let busy = f.state.remote_trunk_status.write().await;
    let given_up = tokio::time::timeout(Duration::from_secs(1), change).await;
    assert!(given_up.is_err());
    drop(busy);
    tokio::time::sleep(Duration::from_secs(1)).await;
}

/// NIST 800-53 Rev5: CM-3, CP-8, SI-17 — a caller that gives up half-way
/// leaves the change whole.
#[tokio::test(start_paused = true)]
async fn a_change_that_is_given_up_is_still_applied_whole() {
    let f = in_process();
    let registrar = f.state.trunk_registrar.clone().unwrap();
    let registered = |port| {
        let mut trunk = trunk("t", port);
        trunk["register_enabled"] = true.into();
        trunk
    };
    let ((_a, old), (_b, new)) = (silent_peer().await, silent_peer().await);
    save(&f, &[registered(old)]).await;
    tokio::time::sleep(Duration::from_secs(1)).await;

    give_up(&f, save(&f, &[registered(new)])).await;
    let status = registrar.get_status("t").await.expect("it registers");
    assert_eq!(status.registrar, format!("127.0.0.1:{new}"));
    let monitor = f.state.trunk_monitor.clone().unwrap();
    assert_eq!(monitor.get_all_status().await.len(), 1);

    let mut second = registered(old);
    second["id"] = "u".into();
    save(&f, &[registered(new), second]).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(registrar.get_all_status().await.len(), 2);
    let audit = uc_audit::capture::start();
    give_up(&f, delete(&f)).await;
    assert!(registrar.get_all_status().await.is_empty());
    assert!(monitor.get_all_status().await.is_empty());
    assert!(!f.stack().has_trunk("t").await);
    let removals = audit.events();
    let removals = removals.iter().filter(|event| {
        matches!(event, uc_audit::AuditEvent::ConfigurationChange(c)
            if c.description.contains("RemoveTrunkGroup") && c.description.ends_with("outcome=ok"))
    });
    assert_eq!(removals.count(), 1);
}

/// A stop that was cut off does not look like a running trunk: saving the
/// same settings starts its services again.
#[tokio::test(start_paused = true)]
async fn services_start_again_after_a_stop_that_was_cut_off() {
    let f = in_process();
    let (_peer, port) = silent_peer().await;
    let monitor = f.state.trunk_monitor.clone().unwrap();
    save(&f, &[trunk("t", port)]).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let stack = f.stack();
    give_up(
        &f,
        crate::trunk_services::remove_group(&f.state, stack, "g"),
    )
    .await;
    assert!(monitor.get_all_status().await.is_empty());
    save(&f, &[trunk("t", port)]).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(monitor.get_all_status().await.len(), 1);
}

/// A save puts a trunk back into use that is no longer known to be down.
#[tokio::test(start_paused = true)]
async fn a_save_corrects_a_trunk_that_was_left_down() {
    let f = external();
    save(&f, &[trunk("t", 5060)]).await;
    f.stack().set_trunk_reachable("t", false).await;
    save(&f, &[trunk("t", 5060)]).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Available);
}

/// NIST 800-53 Rev5: SC-5 — `max_calls` also holds after a save.
#[tokio::test(start_paused = true)]
async fn a_save_keeps_the_count_of_the_calls_in_progress() {
    let f = in_process();
    let (_peer, port) = silent_peer().await;
    save(&f, &[trunk("t", port)]).await;
    let router = f.stack().router().unwrap();
    assert!(router.write().await.acquire_trunk("g", "t").is_some());
    let mut edited = trunk("t", port);
    edited["max_calls"] = 1.into();
    for trunk in [trunk("t", port), edited] {
        save(&f, &[trunk]).await;
        assert_eq!(router.read().await.trunk_active_calls("g", "t"), Some(1));
    }
    assert!(router.write().await.acquire_trunk("g", "t").is_none());
}

/// Also a trunk that the edit takes out of the group, whose id the new
/// document does not name.
#[tokio::test(start_paused = true)]
async fn services_that_an_edit_switches_off_end() {
    let f = in_process();
    let (_peer, port) = silent_peer().await;
    let monitor = f.state.trunk_monitor.clone().unwrap();
    let registrar = f.state.trunk_registrar.clone().unwrap();
    let mut both = trunk("t", port);
    both["register_enabled"] = true.into();
    save(&f, &[both.clone(), trunk("gone", port)]).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(monitor.get_all_status().await.len(), 2);
    let status = registrar.get_status("t").await.expect("it registers");
    assert_eq!(status.registrar, format!("127.0.0.1:{port}"));

    both["options_ping_enabled"] = false.into();
    both["register_enabled"] = false.into();
    save(&f, &[both]).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(monitor.get_all_status().await.is_empty());
    assert!(registrar.get_all_status().await.is_empty());
}

/// An edit elsewhere in the group rebuilds the router's trunk. One that is
/// down stays down; one that was itself edited is unknown, so it is used.
#[tokio::test(start_paused = true)]
async fn a_down_trunk_stays_down_unless_it_was_edited() {
    let f = in_process();
    let ((_a, port), (_b, other)) = (silent_peer().await, silent_peer().await);
    save(&f, &[trunk("t", port)]).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Available);
    tokio::time::sleep(PING_ROUND).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Failed);
    let monitor = f.state.trunk_monitor.as_ref().unwrap();
    let pings = monitor.get_status("t").await.unwrap().total_pings;

    save(&f, &[trunk("t", port), trunk("second", other)]).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Failed);
    assert_eq!(state_of(&f, "second").await, TrunkState::Available);
    let status = monitor.get_status("t").await.unwrap();
    assert_eq!(status.total_pings, pings, "its monitor was not restarted");

    save(&f, &[trunk("t", other)]).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Available);
    tokio::time::sleep(PING_ROUND).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Failed);
}

/// One publish of the external agent: trunk `t` with its last ping result.
async fn publish(f: &Fixture, results: &[(bool, u64)]) {
    publish_every(f, 10, results).await;
}

async fn publish_every(f: &Fixture, publish_interval_secs: u32, results: &[(bool, u64)]) {
    let health = results
        .iter()
        .map(|&(reachable, total_pings)| TrunkHealthInfo {
            trunk_id: "t".to_string(),
            reachable,
            total_pings,
            ..TrunkHealthInfo::default()
        })
        .collect();
    let request = PublishTrunkStatusRequest {
        agent_id: "agent".to_string(),
        health,
        publish_interval_secs,
        ..PublishTrunkStatusRequest::default()
    };
    let service = TrunkStatusPublishServiceImpl::new(Arc::clone(&f.state));
    let answer = service.publish_trunk_status(Request::new(request)).await;
    assert!(answer.unwrap().into_inner().accepted);
}

#[tokio::test]
async fn with_an_external_agent_a_down_trunk_stays_down_unless_it_was_edited() {
    let f = fixture(true);
    save(&f, &[trunk("t", 5060)]).await;
    publish(&f, &[(false, 3)]).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Failed);

    save(&f, &[trunk("t", 5060), trunk("second", 5060)]).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Failed);
    publish(&f, &[(false, 4)]).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Failed);

    save(&f, &[trunk("t", 5070)]).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Available);
    // The agent has not read the change yet, then it has.
    publish(&f, &[(false, 5)]).await;
    publish(&f, &[(false, 0)]).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Available);
    publish(&f, &[(false, 1)]).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Failed);
}

/// A fixture whose external agent's reports expire.
fn external() -> Fixture {
    let f = fixture(true);
    crate::runtime::spawn_trunk_health(&f.state, &f.signal);
    f
}

/// NIST 800-53 Rev5: CP-8 — an agent that is gone, or publishes without the
/// trunk, does not keep it out of use.
#[tokio::test(start_paused = true)]
async fn a_down_report_expires_when_it_is_not_repeated() {
    let f = external();
    save(&f, &[trunk("t", 5060)]).await;
    // Repeated reports keep it down.
    for pings in 1..=10 {
        publish(&f, &[(false, pings)]).await;
        tokio::time::sleep(Duration::from_secs(10)).await;
        assert_eq!(state_of(&f, "t").await, TrunkState::Failed);
    }
    // 10 s have passed since the last one; three intervals are 30 s.
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Failed);
    tokio::time::sleep(Duration::from_secs(15)).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Available);
    // The agent is back.
    publish(&f, &[(false, 11)]).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Failed);
    // It publishes, but no longer this trunk.
    for _ in 0..5 {
        publish(&f, &[]).await;
        tokio::time::sleep(Duration::from_secs(10)).await;
    }
    assert_eq!(state_of(&f, "t").await, TrunkState::Available);
    assert!(f.state.remote_trunk_status.read().await.down.is_empty());
}

/// NIST 800-53 Rev5: CP-8, SI-17 — a publish that the agent gives up on
/// while it waits for the router is still applied whole.
#[tokio::test(start_paused = true)]
async fn a_publish_that_is_given_up_does_not_leave_a_trunk_down() {
    let f = external();
    save(&f, &[trunk("t", 5060)]).await;
    publish(&f, &[(false, 1)]).await;
    {
        let _busy = f.stack().router().unwrap().read().await;
        let up = publish(&f, &[(true, 2)]);
        let given_up = tokio::time::timeout(Duration::from_secs(1), up).await;
        assert!(given_up.is_err());
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Available);
}

#[tokio::test(start_paused = true)]
async fn a_slow_agent_has_longer_to_repeat_a_down_report() {
    let f = external();
    save(&f, &[trunk("t", 5060)]).await;
    publish_every(&f, 60, &[(false, 1)]).await;
    tokio::time::sleep(Duration::from_secs(170)).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Failed);
    tokio::time::sleep(Duration::from_secs(20)).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Available);
}

/// The agent drops a trunk that is no longer pinged from its publishes, so
/// a last "down" from before the change would never be taken back.
#[tokio::test]
async fn a_late_report_does_not_take_down_a_trunk_that_is_not_pinged() {
    let f = fixture(true);
    save(&f, &[trunk("t", 5060)]).await;
    publish(&f, &[(false, 3)]).await;
    let mut unpinged = trunk("t", 5060);
    unpinged["options_ping_enabled"] = false.into();
    save(&f, &[unpinged]).await;
    publish(&f, &[(false, 4)]).await;
    publish(&f, &[]).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Available);
}

/// A group that is deleted and created again starts afresh.
#[tokio::test]
async fn a_deleted_group_leaves_no_down_state_behind() {
    let f = fixture(true);
    save(&f, &[trunk("t", 5060)]).await;
    publish(&f, &[(false, 3)]).await;
    delete(&f).await;
    assert!(f.state.remote_trunk_status.read().await.down.is_empty());
    save(&f, &[trunk("t", 5060)]).await;
    assert_eq!(state_of(&f, "t").await, TrunkState::Available);
}

/// Trunks of the configuration file: one that a synced group of the same id
/// replaces or leaves out is not pinged any more.
#[tokio::test(start_paused = true)]
async fn a_sync_takes_over_the_trunks_of_the_configuration_file() {
    let f = in_process();
    let ((old, old_port), (new, new_port)) = (silent_peer().await, silent_peer().await);
    let monitor = f.state.trunk_monitor.as_ref().unwrap();
    for id in ["t", "gone"] {
        monitor.monitor_trunk(crate::trunk_monitor::MonitoredTrunk {
            trunk_id: id.to_string(),
            host: "127.0.0.1".to_string(),
            port: old_port,
            transport: sbc_trunk_services::ping::PingTransport::Udp,
            interval_secs: 30,
            bind_ip: None,
        });
        f.state.trunk_services.track_config_file_trunk("g", id);
    }
    tokio::time::sleep(PING_ROUND).await;
    assert!(was_pinged(&old), "control");

    save(&f, &[trunk("t", new_port)]).await;
    was_pinged(&old);
    tokio::time::sleep(PING_ROUND).await;
    assert!(was_pinged(&new));
    assert!(!was_pinged(&old));
    assert_eq!(monitor.get_all_status().await.len(), 1);
}

/// A trunk that moves to another group belongs to that one: the removal of
/// the first group does not stop its services.
#[tokio::test(start_paused = true)]
async fn a_moved_trunk_keeps_its_services() {
    let f = in_process();
    let (_peer, port) = silent_peer().await;
    save(&f, &[trunk("t", port)]).await;
    let other = json!({ "id": "other", "name": "other", "trunks": [trunk("t", port)] });
    crate::api_server::sync_trunk_group_to_router(&f.state, &other)
        .await
        .unwrap();
    delete(&f).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let monitor = f.state.trunk_monitor.as_ref().unwrap();
    assert!(monitor.get_status("t").await.is_some());
}
