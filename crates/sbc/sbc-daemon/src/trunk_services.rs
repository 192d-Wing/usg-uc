//! Keeps the OPTIONS monitor, the registrar and the reachability of trunks in
//! step with the trunk groups in the router.
//!
//! Every change of a trunk group, whether synced over gRPC or loaded from the
//! saved configuration, comes through here while the caller holds
//! [`SipStack::trunk_sync_guard`]. So router and services change together, and
//! a health result cannot be applied in between.
//!
//! ## NIST 800-53 Rev5: CM-3, CP-8

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use serde_json::Value;
use tracing::warn;
use uc_audit::event::ReachabilitySource;

use crate::api_server::{self, AppState};
use crate::shutdown::ShutdownSignal;
use crate::sip_stack::SipStack;

/// A trunk whose services follow its configuration.
struct Tracked {
    /// The trunk group that has the trunk.
    group: String,
    /// What its services were started from; `None` for a trunk of the
    /// configuration file, or one being stopped. Holds the trunk's SIP password: never log it.
    config: Option<Value>,
}

/// The trunks in force, by trunk id. A removal names only the group, and an
/// edit no longer names the trunks it takes out. Holds no more than the
/// trunks of the groups in the router. No `Debug`: see [`Tracked::config`].
#[derive(Default)]
pub struct TrunkServices {
    trunks: Mutex<HashMap<String, Tracked>>,
}

impl TrunkServices {
    /// The map is whole after every statement, so a panic elsewhere while it
    /// was locked does not make it unusable.
    fn lock(&self) -> MutexGuard<'_, HashMap<String, Tracked>> {
        self.trunks.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Notes a trunk of the configuration file whose monitor was started.
    pub fn track_config_file_trunk(&self, group: &str, trunk: &str) {
        let tracked = Tracked {
            group: group.to_string(),
            config: None,
        };
        self.lock().insert(trunk.to_string(), tracked);
    }

    /// Whether `trunk` is known to have its OPTIONS pings switched off.
    pub fn is_unpinged(&self, trunk: &str) -> bool {
        let trunks = self.lock();
        let config = trunks.get(trunk).and_then(|t| t.config.as_ref());
        config.is_some_and(|c| c.get("options_ping_enabled") != Some(&Value::Bool(true)))
    }

    /// Trunks of `group` that are not in `kept`.
    fn others_of(&self, group: &str, kept: &HashSet<&str>) -> Vec<String> {
        self.lock()
            .iter()
            .filter(|(id, t)| t.group == group && !kept.contains(id.as_str()))
            .map(|(id, _)| id.clone())
            .collect()
    }

    /// Notes that `group` now has `trunk` with `config`. Returns whether that
    /// is what its services were started from.
    fn is_running(&self, group: &str, trunk: &str, config: &Value) -> bool {
        let mut trunks = self.lock();
        let Some(tracked) = trunks.get_mut(trunk) else {
            return false;
        };
        let same = tracked.config.as_ref() == Some(config);
        if same && tracked.group != group {
            tracked.group = group.to_string();
        }
        same
    }
}

/// Brings the services of a group that was just put into the router in line
/// with `group_json`. The caller holds the trunk-sync guard.
///
/// A trunk that did not change keeps its services, and is down in the rebuilt
/// router group if its last ping results say so. A new or changed one gets new services
/// and is usable until its first ping result.
pub async fn refresh(state: &Arc<AppState>, stack: &SipStack, group: &str, group_json: &Value) {
    let trunks = group_json.get("trunks").and_then(Value::as_array);
    let trunks: Vec<(&str, &Value)> = trunks
        .into_iter()
        .flatten()
        .filter_map(|trunk| Some((trunk.get("id")?.as_str()?, trunk)))
        .filter(|(id, _)| !id.is_empty())
        .collect();
    let kept = trunks.iter().map(|(id, _)| *id).collect();
    for id in state.trunk_services.others_of(group, &kept) {
        stop(state, stack, &id).await;
    }
    for (id, trunk) in trunks {
        if state.trunk_services.is_running(group, id, trunk) {
            let down = is_known_down(state, id).await;
            stack.set_trunk_reachable(id, !down).await;
            continue;
        }
        stop(state, stack, id).await;
        api_server::start_trunk_services(state, trunk);
        let tracked = Tracked {
            group: group.to_string(),
            config: Some(trunk.clone()),
        };
        state.trunk_services.lock().insert(id.to_string(), tracked);
    }
}

/// Removes a trunk group from the router and stops the services of its
/// trunks.
pub async fn remove_group(state: &AppState, stack: &SipStack, group: &str) {
    let _sync = stack.remove_trunk_group_guarded(group).await;
    stop_group(state, stack, group).await;
}

/// [`remove_group`] for a group that a load of the saved configuration did
/// not find. Returns whether it was removed: not if a sync has changed it
/// since the read.
pub async fn forget_group(state: &AppState, stack: &SipStack, group: &str) -> bool {
    let Some(_sync) = stack.forget_trunk_group(group).await else {
        return false;
    };
    stop_group(state, stack, group).await;
    true
}

async fn stop_group(state: &AppState, stack: &SipStack, group: &str) {
    for id in state.trunk_services.others_of(group, &HashSet::new()) {
        stop(state, stack, &id).await;
    }
}

/// Stops the services of a trunk and forgets what they learned about it.
async fn stop(state: &AppState, stack: &SipStack, trunk: &str) {
    // From here on it does not count as running with that configuration, but
    // is still known, so that a later change stops what is left of it.
    if let Some(tracked) = state.trunk_services.lock().get_mut(trunk) {
        tracked.config = None;
    }
    if let Some(ref monitor) = state.trunk_monitor {
        monitor.stop_trunk(trunk).await;
    }
    if let Some(ref registrar) = state.trunk_registrar {
        registrar.stop_trunk(trunk).await;
    }
    state.remote_trunk_status.write().await.down.remove(trunk);
    state.trunk_services.lock().remove(trunk);
    // Another group can have a trunk of this id. Nothing would report it up.
    stack.set_trunk_reachable(trunk, true).await;
}

/// How often agent reports are checked for being overdue.
const REPORT_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// Runs [`expire_agent_reports`] until shutdown.
pub fn spawn_agent_report_expiry(
    state: Arc<AppState>,
    stack: Arc<SipStack>,
    signal: ShutdownSignal,
) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(REPORT_CHECK_INTERVAL);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = signal.wait_for_shutdown() => break,
                _ = ticker.tick() => expire_agent_reports(&state, &stack).await,
            }
        }
    });
}

/// Lets calls use a trunk again that the agent reported down and has not
/// reported since, for longer than
/// [`RemoteTrunkStatus::down_ttl`](api_server::RemoteTrunkStatus): the agent
/// is gone or cut off, or no longer has the trunk. Nothing else would, and
/// the trunk may have recovered long ago. A call to one that has not fails
/// over.
///
/// ## NIST 800-53 Rev5: CP-8, AU-2, SI-17
pub async fn expire_agent_reports(state: &AppState, stack: &SipStack) {
    // No publish or trunk group change between reading and applying.
    let _sync = stack.trunk_sync_guard().await;
    let expired: Vec<String> = {
        let mut remote = state.remote_trunk_status.write().await;
        let ttl = remote.down_ttl;
        let expired = remote.down.extract_if(|_, at| at.elapsed() > ttl);
        expired.map(|(id, _)| id).collect()
    };
    for trunk in expired {
        if !stack.has_trunk(&trunk).await {
            continue;
        }
        warn!(
            trunk_id = %trunk,
            "The trunk agent reported this trunk down and has not reported it since; its health is unknown and calls use it again"
        );
        stack
            .apply_trunk_reachability_change(&trunk, true, ReachabilitySource::AgentSilent)
            .await;
    }
}

/// Whether the last ping results, of this process or of the external agent,
/// show `trunk` to be down.
async fn is_known_down(state: &AppState, trunk: &str) -> bool {
    match state.trunk_monitor {
        Some(ref monitor) => {
            let status = monitor.get_status(trunk).await;
            status.is_some_and(|s| s.known_down())
        }
        None => state
            .remote_trunk_status
            .read()
            .await
            .down
            .contains_key(trunk),
    }
}
