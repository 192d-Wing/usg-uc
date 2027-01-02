//! TrunkSyncService gRPC implementation.
//!
//! Receives "trunk group X changed in Postgres" notifications from
//! sbc-api (or any other writer) and re-runs the same sync helper the
//! REST handlers use, so the SIP router, the OPTIONS monitor and the
//! registrar end up with the current state.
//!
//! The whole point of this service is to keep sbc-api out of the
//! daemon's process — there's nothing here the daemon couldn't do
//! itself. When there are no stores (legacy single-pod /
//! JSON-only deploys), every method returns `FailedPrecondition`: the
//! sync contract doesn't make sense without a shared Postgres.

use std::sync::Arc;

use sbc_grpc_api::sbc::trunk_sync_service_server::TrunkSyncService;
use sbc_grpc_api::sbc::{
    RemoveTrunkGroupRequest, RemoveTrunkGroupResponse, SyncTrunkGroupRequest,
    SyncTrunkGroupResponse,
};
use tonic::{Request, Response, Status};
use tracing::{error, info, warn};

use crate::api_server::{AppState, TrunkGroupError};

/// TrunkSyncService implementation.
pub struct TrunkSyncServiceImpl {
    state: Arc<AppState>,
}

impl std::fmt::Debug for TrunkSyncServiceImpl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrunkSyncServiceImpl")
            .finish_non_exhaustive()
    }
}

impl TrunkSyncServiceImpl {
    /// Create a new TrunkSyncService backed by the daemon's AppState.
    pub const fn new(state: Arc<AppState>) -> Self {
        Self { state }
    }
}

/// The name of the removal in the audit trail.
const REMOVE_RPC: &str = "TrunkSyncService/RemoveTrunkGroup";

/// Takes a trunk group out of both routers, stops its trunks' services and
/// audits the removal.
async fn remove_group(state: &AppState, admin: String, group_id: &str) {
    // Also clear from the SbcRouter for symmetry with the REST
    // delete handler — keeps both internal routers in step even
    // when only the SIP-stack sync was requested.
    let in_sbc_router = if let Some(sbc) = state.sbc_router() {
        sbc.write().await.remove_route_group(group_id);
        true
    } else {
        false
    };
    let in_sip_router = if let Some(ref sip_stack) = state.sip_stack {
        crate::trunk_services::remove_group(state, sip_stack, group_id).await;
        true
    } else {
        false
    };
    let applied = in_sbc_router || in_sip_router;
    super::admin_audit::audit_admin_rpc(
        admin,
        REMOVE_RPC,
        group_id,
        super::admin_audit::AdminOutcome::applied(applied),
    );
}

#[tonic::async_trait]
impl TrunkSyncService for TrunkSyncServiceImpl {
    async fn sync_trunk_group(
        &self,
        request: Request<SyncTrunkGroupRequest>,
    ) -> Result<Response<SyncTrunkGroupResponse>, Status> {
        let req = request.into_inner();
        let group_id = req.group_id;
        info!(group_id, "gRPC SyncTrunkGroup");

        let store = self.state.config_stores().ok_or_else(|| {
            Status::failed_precondition(
                "TrunkSyncService requires Postgres (SBC_POSTGRES_URL unset or not reachable yet)",
            )
        })?;

        match store.trunk_groups.get(&group_id).await {
            Ok(group_json) => {
                let group_json =
                    crate::routing_policy::with_row_id("trunk_group", &group_id, group_json);
                // NIST 800-53 Rev5: SC-5, CM-6 — invalid trunk caps are
                // rejected (gRPC INVALID_ARGUMENT, HTTP 400 equivalent).
                if let Err(e) =
                    crate::api_server::sync_trunk_group_to_router(&self.state, &group_json).await
                {
                    warn!(group_id, error = %e, "trunk group rejected");
                    return Err(match e {
                        TrunkGroupError::Refused(reason) => Status::invalid_argument(reason),
                        TrunkGroupError::Unfinished => Status::internal(e.to_string()),
                    });
                }
                Ok(Response::new(SyncTrunkGroupResponse {
                    synced: true,
                    message: "synced to SIP router".to_string(),
                }))
            }
            Err(sbc_config_store::ConfigStoreError::NotFound) => {
                Ok(Response::new(SyncTrunkGroupResponse {
                    synced: false,
                    message: format!("no such trunk group: {group_id}"),
                }))
            }
            Err(e) => {
                warn!(group_id, error = %e, "trunk_group_store get failed");
                Err(Status::internal(format!("storage error: {e}")))
            }
        }
    }

    async fn remove_trunk_group(
        &self,
        request: Request<RemoveTrunkGroupRequest>,
    ) -> Result<Response<RemoveTrunkGroupResponse>, Status> {
        let admin = super::peer_identity::caller_principal(&request);
        let req = request.into_inner();
        let group_id = req.group_id;
        info!(group_id, "gRPC RemoveTrunkGroup");

        // In a task of its own: a caller that gives up must not leave a group
        // half removed, or its removal unaudited.
        // NIST 800-53 Rev5: AC-3, AU-2, CM-3, SI-17
        let state = Arc::clone(&self.state);
        let (caller, group) = (admin.clone(), group_id.clone());
        let removal = tokio::spawn(async move { remove_group(&state, caller, &group).await });
        if let Err(e) = removal.await {
            error!(group_id, error = %e, "Trunk group removal did not finish");
            let status = Status::internal("the trunk group removal did not finish");
            let outcome = super::admin_audit::AdminOutcome::Failed(&status);
            super::admin_audit::audit_admin_rpc(admin, REMOVE_RPC, &group_id, outcome);
            return Err(status);
        }
        Ok(Response::new(RemoveTrunkGroupResponse {
            success: true,
            message: "removed from SIP router".to_string(),
        }))
    }
}

#[cfg(test)]
#[path = "trunk_sync_service_tests.rs"]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests;
