//! TrunkStatusPublishService gRPC implementation.
//!
//! Write-side companion to `TrunkHealthService`: the sbc-trunk-agent
//! pod pushes periodic snapshots of OPTIONS-ping health and carrier-
//! registration status here when trunk services run externally
//! (`SBC_TRUNK_SERVICES=external`). The daemon stores the latest
//! snapshot in `AppState::remote_trunk_status`, where the
//! `TrunkHealthService` read RPCs serve it to sbc-api and the dashboard.
//!
//! Publishes are rejected while the daemon runs its own in-process
//! trunk loops — two concurrent writers would make trunk status flap
//! between sources.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::Instant;

use sbc_grpc_api::sbc::trunk_status_publish_service_server::TrunkStatusPublishService;
use sbc_grpc_api::sbc::{PublishTrunkStatusRequest, PublishTrunkStatusResponse};
use tonic::{Request, Response, Status};
use tracing::{debug, warn};

use crate::api_server::{AppState, RemoteTrunkStatus};
use crate::trunk_monitor::TrunkHealthStatus;
use crate::trunk_registrar::TrunkRegistrationStatus;

pub struct TrunkStatusPublishServiceImpl {
    state: Arc<AppState>,
}

impl std::fmt::Debug for TrunkStatusPublishServiceImpl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrunkStatusPublishServiceImpl")
            .finish_non_exhaustive()
    }
}

impl TrunkStatusPublishServiceImpl {
    pub const fn new(state: Arc<AppState>) -> Self {
        Self { state }
    }
}

/// Upper bound on `health` and `registrations` entries per publish. A
/// deployment has tens of trunks; anything near this is a broken or
/// hostile publisher.
///
/// ## NIST 800-53 Rev5: SC-5 (Denial-of-Service Protection)
const MAX_PUBLISHED_TRUNKS: usize = 4096;

/// Trunks whose OPTIONS reachability differs from what was last reported for
/// them, plus trunks new in this snapshot that a ping has shown to be up.
/// Trunks missing from `next` are left alone (the agent may publish
/// partially, or nothing yet after a restart). `down` holds the trunks last
/// reported down, across such gaps, and is updated.
///
/// A trunk without a ping result (the agent restarted, or cannot ping it) is
/// not known to be down: it does not go down, and one that was down is used
/// again until a ping fails.
///
/// ## NIST 800-53 Rev5: CP-8, SC-5
fn reachability_changes(
    down: &mut HashSet<String>,
    prev: &[TrunkHealthStatus],
    next: &[TrunkHealthStatus],
) -> Vec<(String, bool)> {
    let prev: HashSet<&str> = prev.iter().map(|p| p.trunk_id.as_str()).collect();
    let mut changes = Vec::new();
    for status in next {
        let id = status.trunk_id.as_str();
        let report = if status.known_down() {
            down.insert(id.to_string())
        } else {
            down.remove(id) || (status.reachable && !prev.contains(id))
        };
        if report {
            changes.push((id.to_string(), !status.known_down()));
        }
    }
    // Trunk IDs no longer published must not pile up.
    if down.len() > MAX_PUBLISHED_TRUNKS {
        let published: HashSet<&str> = next.iter().map(|n| n.trunk_id.as_str()).collect();
        down.retain(|id| published.contains(id.as_str()));
    }
    changes
}

/// 0 means "absent" on the wire (proto3 scalar defaults).
const fn opt_nonzero_i64(v: i64) -> Option<i64> {
    if v == 0 { None } else { Some(v) }
}

#[tonic::async_trait]
impl TrunkStatusPublishService for TrunkStatusPublishServiceImpl {
    async fn publish_trunk_status(
        &self,
        request: Request<PublishTrunkStatusRequest>,
    ) -> Result<Response<PublishTrunkStatusResponse>, Status> {
        let req = request.into_inner();

        if self.state.trunk_monitor.is_some() || self.state.trunk_registrar.is_some() {
            warn!(
                agent_id = %req.agent_id,
                "Rejecting trunk status publish: daemon runs local trunk services"
            );
            return Ok(Response::new(PublishTrunkStatusResponse {
                accepted: false,
                message: "daemon runs in-process trunk services; \
                          set SBC_TRUNK_SERVICES=external to delegate them"
                    .to_string(),
            }));
        }

        // NIST 800-53 Rev5: SI-10 (Information Input Validation)
        if req.health.len() > MAX_PUBLISHED_TRUNKS || req.registrations.len() > MAX_PUBLISHED_TRUNKS
        {
            warn!(
                agent_id = %req.agent_id,
                health = req.health.len(),
                registrations = req.registrations.len(),
                "Rejecting oversized trunk status publish"
            );
            return Err(Status::invalid_argument(format!(
                "at most {MAX_PUBLISHED_TRUNKS} health and registration entries per publish"
            )));
        }

        let health: Vec<TrunkHealthStatus> = req
            .health
            .into_iter()
            .map(|h| TrunkHealthStatus {
                trunk_id: h.trunk_id,
                reachable: h.reachable,
                last_response_ms: u64::try_from(h.last_response_ms).ok().filter(|&v| v != 0),
                last_success: opt_nonzero_i64(h.last_success_epoch),
                last_failure: opt_nonzero_i64(h.last_failure_epoch),
                consecutive_success: h.consecutive_success,
                consecutive_failures: h.consecutive_failures,
                total_pings: h.total_pings,
                total_success: h.total_success,
                uptime_pct: h.uptime_pct,
                in_service_since: opt_nonzero_i64(h.in_service_since_epoch),
            })
            .collect();

        let registrations: Vec<TrunkRegistrationStatus> = req
            .registrations
            .into_iter()
            .map(|r| TrunkRegistrationStatus {
                trunk_id: r.trunk_id,
                registered: r.registered,
                state: r.state,
                registrar: r.registrar,
                username: r.username,
                last_registered: opt_nonzero_i64(r.last_registered_epoch),
                last_error: if r.last_error.is_empty() {
                    None
                } else {
                    Some(r.last_error)
                },
                expires: r.expires_secs,
                attempts: r.attempts,
                successes: r.successes,
            })
            .collect();

        // Held until the changes are applied, so that no trunk group changes
        // between the two (NIST 800-53 Rev5: CP-8, CM-3).
        let _sync = match self.state.sip_stack {
            Some(ref stack) => Some(stack.trunk_sync_guard().await),
            None => None,
        };
        let mut snapshot = self.state.remote_trunk_status.write().await;
        if !snapshot.agent_id.is_empty() && snapshot.agent_id != req.agent_id {
            // Pod replacement during a rollout is expected; two agents
            // alternating here is the misconfiguration to watch for.
            warn!(
                previous = %snapshot.agent_id,
                current = %req.agent_id,
                "Trunk status publisher changed"
            );
        }
        debug!(
            agent_id = %req.agent_id,
            health = health.len(),
            registrations = registrations.len(),
            "Stored trunk status snapshot"
        );
        let RemoteTrunkStatus {
            down, health: prev, ..
        } = &mut *snapshot;
        let mut changes = reachability_changes(down, prev, &health);
        // A report from before its pings were switched off: no later one
        // would take it back.
        changes.retain(|(id, reachable)| {
            let late = !reachable && self.state.trunk_services.is_unpinged(id);
            if late {
                down.remove(id);
            }
            !late
        });
        snapshot.agent_id = req.agent_id;
        snapshot.health = health;
        snapshot.registrations = registrations;
        snapshot.received_at = Some(Instant::now());
        drop(snapshot);

        // Feed the agent's OPTIONS health into trunk selection so a down
        // trunk is skipped (the in-process monitor does the same via
        // `TrunkMonitor::subscribe`).
        if let Some(ref stack) = self.state.sip_stack {
            for (trunk_id, reachable) in changes {
                // Only trunks this daemon routes to may change selection;
                // unknown IDs from the agent are ignored.
                if !stack.has_trunk(&trunk_id).await {
                    debug!(%trunk_id, "Ignoring reachability for unknown trunk");
                    continue;
                }
                stack
                    .apply_trunk_reachability_change(
                        &trunk_id,
                        reachable,
                        uc_audit::event::ReachabilitySource::Agent,
                    )
                    .await;
            }
        }

        Ok(Response::new(PublishTrunkStatusResponse {
            accepted: true,
            message: String::new(),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn status(id: &str, reachable: bool, pings: u64) -> TrunkHealthStatus {
        TrunkHealthStatus {
            trunk_id: id.to_string(),
            reachable,
            last_response_ms: None,
            last_success: None,
            last_failure: None,
            consecutive_success: 0,
            consecutive_failures: 0,
            total_pings: pings,
            total_success: 0,
            uptime_pct: 0.0,
            in_service_since: None,
        }
    }

    #[test]
    fn reachability_changes_reports_flips_and_first_results_only() {
        let prev = vec![status("a", true, 3), status("b", false, 3)];
        let next = vec![
            status("a", false, 4), // flipped down
            status("b", false, 4), // steady
            status("c", true, 1),  // new with a result
            status("d", false, 0), // new, never pinged
        ];
        let mut down = HashSet::from(["b".to_string()]);
        assert_eq!(
            reachability_changes(&mut down, &prev, &next),
            vec![("a".to_string(), false), ("c".to_string(), true)]
        );
        assert_eq!(reachability_changes(&mut down, &next, &next), Vec::new());
    }

    /// An agent restart, or a trunk it can no longer ping, takes no trunk
    /// down and leaves none down.
    #[test]
    fn a_trunk_without_a_ping_result_is_not_down() {
        let prev = vec![status("up", true, 3), status("down", false, 3)];
        let next = vec![status("up", false, 0), status("down", false, 0)];
        let mut down = HashSet::from(["down".to_string()]);
        assert_eq!(
            reachability_changes(&mut down, &prev, &next),
            vec![("down".to_string(), true)]
        );
        // The first failed ping after that takes it down again.
        let failed = vec![status("up", true, 1), status("down", false, 1)];
        assert_eq!(
            reachability_changes(&mut down, &next, &failed),
            vec![("down".to_string(), false)]
        );
    }

    /// The first publish of a restarted agent can be empty. A trunk that was
    /// down before it does not stay down in routing.
    #[test]
    fn a_down_trunk_comes_back_after_an_empty_publish() {
        let mut down = HashSet::new();
        let failed = vec![status("t", false, 3)];
        assert_eq!(
            reachability_changes(&mut down, &[], &failed),
            vec![("t".to_string(), false)]
        );
        assert_eq!(reachability_changes(&mut down, &failed, &[]), Vec::new());
        // Still down, then unknown: used again.
        assert_eq!(reachability_changes(&mut down, &[], &failed), Vec::new());
        assert_eq!(
            reachability_changes(&mut down, &[], &[status("t", false, 0)]),
            vec![("t".to_string(), true)]
        );
    }

    #[test]
    fn trunks_no_longer_published_do_not_pile_up() {
        let mut down: HashSet<String> = (0..MAX_PUBLISHED_TRUNKS).map(|i| i.to_string()).collect();
        reachability_changes(&mut down, &[], &[status("new", false, 1)]);
        assert_eq!(down, HashSet::from(["new".to_string()]));
    }
}
