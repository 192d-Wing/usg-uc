//! SbcSyncService gRPC implementation (PR11).
//!
//! Receives "partition / CSS / route-pattern / route-list X changed in
//! Postgres" notifications from sbc-api and re-applies the row to the
//! live [`uc_routing::SbcRouter`]. Same shape as `TrunkSyncService` and
//! `DialPlanSyncService`: ID-only RPC, daemon re-reads from Postgres,
//! and applies it through [`crate::routing_policy`]. A row the router refuses
//! answers `InvalidArgument`.
//!
//! Returns `FailedPrecondition` when there are no stores
//! (no Postgres DSN — legacy single-pod path — or not reached yet) so callers see a clear
//! reason rather than a silent no-op.

use std::sync::Arc;

use sbc_grpc_api::sbc::sbc_sync_service_server::SbcSyncService;
use sbc_grpc_api::sbc::{
    RemoveCallingSearchSpaceRequest, RemovePartitionRequest, RemoveRouteListRequest,
    RemoveRoutePatternRequest, SyncCallingSearchSpaceRequest, SyncPartitionRequest,
    SyncRouteListRequest, SyncRoutePatternRequest, SyncSbcResponse,
};
use tonic::{Request, Response, Status};
use tracing::{info, warn};

use crate::api_server::AppState;
use crate::config_stores::RoutingStores;
use crate::routing_policy;
use sbc_config_store::RoutePolicyKind;

pub struct SbcSyncServiceImpl {
    state: Arc<AppState>,
}

impl std::fmt::Debug for SbcSyncServiceImpl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SbcSyncServiceImpl").finish_non_exhaustive()
    }
}

impl SbcSyncServiceImpl {
    pub const fn new(state: Arc<AppState>) -> Self {
        Self { state }
    }

    fn stores(&self) -> Result<&RoutingStores, Status> {
        let stores = self.state.config_stores().map(|stores| &stores.routing);
        stores.ok_or_else(|| {
            Status::failed_precondition(
                "SbcSyncService requires Postgres (SBC_POSTGRES_URL unset or not reachable yet)",
            )
        })
    }

    /// Applies the stored row of `kind` and `id`. A row the router refuses
    /// is an `INVALID_ARGUMENT`, never `synced: true`, and is audited as a
    /// failed change (the writer's own record only covers the store).
    ///
    /// ## NIST 800-53 Rev5: SI-10, SI-11, AU-2, CM-3
    // POAM: POA&M-396 the row was read before the router is locked, so two
    // syncs of one entity at the same time can be applied in the wrong
    // order; the older row then stays in force until the next sync.
    async fn apply_row(
        &self,
        admin: String,
        kind: RoutePolicyKind,
        id: &str,
        row: sbc_config_store::ConfigStoreResult<serde_json::Value>,
    ) -> Result<Response<SyncSbcResponse>, Status> {
        let (rpc, what) = names(kind);
        let (synced, message) = match row {
            Ok(body) => match routing_policy::apply(&self.state, kind, id, body).await {
                Ok(()) => (true, format!("{what} applied to SbcRouter")),
                Err(e) => {
                    let status = Status::invalid_argument(format!("{what} refused: {e}"));
                    super::admin_audit::audit_admin_rpc(
                        admin,
                        rpc,
                        id,
                        super::admin_audit::AdminOutcome::Failed(&status),
                    );
                    return Err(status);
                }
            },
            Err(sbc_config_store::ConfigStoreError::NotFound) => {
                (false, format!("no such {what}: {id}"))
            }
            Err(e) => {
                // The detail stays in the log: sbc-api passes status messages
                // on to its client (NIST 800-53 Rev5: SI-11).
                warn!(what, id, error = %e, "Reading the routing policy failed");
                return Err(Status::internal("the saved row could not be read"));
            }
        };
        Ok(Response::new(SyncSbcResponse { synced, message }))
    }
}

/// The `Sync*` RPC and the entity name of `kind`, for audit and answers.
const fn names(kind: RoutePolicyKind) -> (&'static str, &'static str) {
    match kind {
        RoutePolicyKind::Partition => ("SbcSyncService/SyncPartition", "partition"),
        RoutePolicyKind::CallingSearchSpace => ("SbcSyncService/SyncCallingSearchSpace", "CSS"),
        RoutePolicyKind::RoutePattern => ("SbcSyncService/SyncRoutePattern", "route pattern"),
        RoutePolicyKind::RouteList => ("SbcSyncService/SyncRouteList", "route list"),
    }
}

#[tonic::async_trait]
impl SbcSyncService for SbcSyncServiceImpl {
    async fn sync_partition(
        &self,
        request: Request<SyncPartitionRequest>,
    ) -> Result<Response<SyncSbcResponse>, Status> {
        let admin = super::peer_identity::caller_principal(&request);
        let id = request.into_inner().partition_id;
        info!(partition_id = %id, "gRPC SyncPartition");
        let row = self.stores()?.partitions.get(&id).await;
        self.apply_row(admin, RoutePolicyKind::Partition, &id, row)
            .await
    }

    async fn remove_partition(
        &self,
        request: Request<RemovePartitionRequest>,
    ) -> Result<Response<SyncSbcResponse>, Status> {
        let admin = super::peer_identity::caller_principal(&request);
        let id = request.into_inner().partition_id;
        info!(partition_id = %id, "gRPC RemovePartition");
        let applied = routing_policy::remove(&self.state, RoutePolicyKind::Partition, &id).await;
        super::admin_audit::audit_admin_rpc(
            admin,
            "SbcSyncService/RemovePartition",
            &id,
            super::admin_audit::AdminOutcome::applied(applied),
        );
        Ok(Response::new(SyncSbcResponse {
            synced: true,
            message: "partition removed from SbcRouter".to_string(),
        }))
    }

    async fn sync_calling_search_space(
        &self,
        request: Request<SyncCallingSearchSpaceRequest>,
    ) -> Result<Response<SyncSbcResponse>, Status> {
        let admin = super::peer_identity::caller_principal(&request);
        let id = request.into_inner().css_id;
        info!(css_id = %id, "gRPC SyncCallingSearchSpace");
        let row = self.stores()?.css.get(&id).await;
        self.apply_row(admin, RoutePolicyKind::CallingSearchSpace, &id, row)
            .await
    }

    async fn remove_calling_search_space(
        &self,
        request: Request<RemoveCallingSearchSpaceRequest>,
    ) -> Result<Response<SyncSbcResponse>, Status> {
        let admin = super::peer_identity::caller_principal(&request);
        let id = request.into_inner().css_id;
        info!(css_id = %id, "gRPC RemoveCallingSearchSpace");
        let applied =
            routing_policy::remove(&self.state, RoutePolicyKind::CallingSearchSpace, &id).await;
        super::admin_audit::audit_admin_rpc(
            admin,
            "SbcSyncService/RemoveCallingSearchSpace",
            &id,
            super::admin_audit::AdminOutcome::applied(applied),
        );
        Ok(Response::new(SyncSbcResponse {
            synced: true,
            message: "CSS removed from SbcRouter".to_string(),
        }))
    }

    async fn sync_route_pattern(
        &self,
        request: Request<SyncRoutePatternRequest>,
    ) -> Result<Response<SyncSbcResponse>, Status> {
        let admin = super::peer_identity::caller_principal(&request);
        let id = request.into_inner().pattern_id;
        info!(pattern_id = %id, "gRPC SyncRoutePattern");
        let row = self.stores()?.route_patterns.get(&id).await;
        self.apply_row(admin, RoutePolicyKind::RoutePattern, &id, row)
            .await
    }

    async fn remove_route_pattern(
        &self,
        request: Request<RemoveRoutePatternRequest>,
    ) -> Result<Response<SyncSbcResponse>, Status> {
        let admin = super::peer_identity::caller_principal(&request);
        let id = request.into_inner().pattern_id;
        info!(pattern_id = %id, "gRPC RemoveRoutePattern");
        let applied = routing_policy::remove(&self.state, RoutePolicyKind::RoutePattern, &id).await;
        super::admin_audit::audit_admin_rpc(
            admin,
            "SbcSyncService/RemoveRoutePattern",
            &id,
            super::admin_audit::AdminOutcome::applied(applied),
        );
        Ok(Response::new(SyncSbcResponse {
            synced: true,
            message: "route pattern removed from SbcRouter".to_string(),
        }))
    }

    async fn sync_route_list(
        &self,
        request: Request<SyncRouteListRequest>,
    ) -> Result<Response<SyncSbcResponse>, Status> {
        let admin = super::peer_identity::caller_principal(&request);
        let id = request.into_inner().list_id;
        info!(list_id = %id, "gRPC SyncRouteList");
        let row = self.stores()?.route_lists.get(&id).await;
        self.apply_row(admin, RoutePolicyKind::RouteList, &id, row)
            .await
    }

    async fn remove_route_list(
        &self,
        request: Request<RemoveRouteListRequest>,
    ) -> Result<Response<SyncSbcResponse>, Status> {
        let admin = super::peer_identity::caller_principal(&request);
        let id = request.into_inner().list_id;
        info!(list_id = %id, "gRPC RemoveRouteList");
        let applied = routing_policy::remove(&self.state, RoutePolicyKind::RouteList, &id).await;
        super::admin_audit::audit_admin_rpc(
            admin,
            "SbcSyncService/RemoveRouteList",
            &id,
            super::admin_audit::AdminOutcome::applied(applied),
        );
        Ok(Response::new(SyncSbcResponse {
            synced: true,
            message: "route list removed from SbcRouter".to_string(),
        }))
    }
}
