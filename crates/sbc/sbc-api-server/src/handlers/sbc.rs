//! SBC routing CRUD handlers (PR11) — partitions, calling search
//! spaces, route patterns, route lists.
//!
//! Pattern matches the dial-plan handler set: write to Postgres, then
//! notify the daemon via the [`SbcSyncService`] gRPC so the live
//! `SbcRouter` catches up. Response shapes are kept byte-identical to
//! the daemon's old REST handlers so the dashboard doesn't need any
//! changes when nginx flips the upstream.
//!
//! `SbcSyncService` notify failures are logged but never block the
//! write — Postgres is the source of truth and the daemon's startup
//! replay re-applies whatever's there on the next boot.
//!
//! [`SbcSyncService`]: sbc_grpc_api::prelude::SbcSyncService

use std::sync::Arc;

use axum::Json;
use axum::extract::{Extension, Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use sbc_config_store::route_policy::{self, RoutePolicyKind};
use sbc_config_store::{ConfigStoreResult, PostgresRoutePatternStore};
use sbc_grpc_api::prelude::{
    RemoveCallingSearchSpaceRequest, RemovePartitionRequest, RemoveRouteListRequest,
    RemoveRoutePatternRequest, SbcSyncServiceClient, SyncCallingSearchSpaceRequest,
    SyncPartitionRequest, SyncRouteListRequest, SyncRoutePatternRequest,
};
use sbc_http_util::mgmt_audit::Op;
use tonic::transport::Channel;
use tracing::warn;

use super::write_audit::{Applied, audited, mark_absent, mark_rejected, outcome_of, store_actor};
use crate::authmw::Principal;
use crate::state::AppState;

/// What a client is told when rows cannot be read.
const READ_FAILED: &str = "the saved rows could not be read; see the server's log";

/// Runs `write`, which stores `doc`, if the document is valid. Otherwise,
/// and when the database does not take it, the answer for the client; what
/// the database said stays in the log.
///
/// ## NIST 800-53 Rev5: SI-10 (Information Input Validation), SI-11 (Error
/// Handling)
async fn save(
    kind: RoutePolicyKind,
    id: &str,
    doc: &serde_json::Value,
    write: impl Future<Output = ConfigStoreResult<()>>,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if let Some(refused) = refusal(kind, doc) {
        return Err(refused);
    }
    write.await.map_err(|error| {
        warn!(id, ?kind, %error, "Saving a routing document failed");
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({"success": false, "error": "failed to persist changes"})),
        )
    })
}

/// Why `body` is refused, as the 400 answer; `None` when the daemon will
/// accept it (both use [`route_policy`]).
///
/// ## NIST 800-53 Rev5: SI-10 (Information Input Validation), CM-6
fn refusal(
    kind: RoutePolicyKind,
    body: &serde_json::Value,
) -> Option<(StatusCode, Json<serde_json::Value>)> {
    let error = route_policy::validate(kind, body).err()?;
    Some((
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({"success": false, "error": error.to_string()})),
    ))
}

// ---------------- Partitions ----------------

pub async fn list_partitions(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match state.partitions.list().await {
        Ok(rows) => Json(serde_json::json!({"partitions": rows})),
        Err(e) => {
            warn!(error = %e, "list partitions failed");
            Json(serde_json::json!({"partitions": [], "error": READ_FAILED}))
        }
    }
}

async fn create_partition_inner(
    State(state): State<Arc<AppState>>,
    Json(body): Json<serde_json::Value>,
    actor: &str,
) -> impl IntoResponse {
    if !body.is_object() {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                serde_json::json!({"success": false, "error": "request body must be a JSON object"}),
            ),
        );
    }
    let name = body
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let id = body
        .get("id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map_or_else(|| name.clone(), String::from);
    if id.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({"success": false, "error": "id or name required"})),
        );
    }
    let mut doc = body.clone();
    if let serde_json::Value::Object(ref mut obj) = doc {
        obj.insert("id".to_string(), serde_json::Value::String(id.clone()));
        if !obj.contains_key("name") {
            obj.insert("name".to_string(), serde_json::Value::String(id.clone()));
        }
    }
    let write = state.partitions.upsert(&id, &doc, actor);
    if let Err(answer) = save(RoutePolicyKind::Partition, &id, &doc, write).await {
        return answer;
    }
    notify_sync_partition(&state, &id).await;
    (
        StatusCode::CREATED,
        Json(serde_json::json!({"success": true, "id": id})),
    )
}

async fn update_partition_inner(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
    actor: &str,
) -> impl IntoResponse {
    let mut doc = body;
    if let serde_json::Value::Object(ref mut obj) = doc {
        obj.insert("id".to_string(), serde_json::Value::String(id.clone()));
    }
    let write = state.partitions.upsert(&id, &doc, actor);
    if let Err(answer) = save(RoutePolicyKind::Partition, &id, &doc, write).await {
        return answer;
    }
    notify_sync_partition(&state, &id).await;
    (
        StatusCode::OK,
        Json(serde_json::json!({"success": true, "id": id})),
    )
}

async fn delete_partition_inner(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    actor: &str,
) -> impl IntoResponse {
    let absent = match state.partitions.delete(&id, actor).await {
        Ok(()) => false,
        Err(sbc_config_store::ConfigStoreError::NotFound) => true,
        Err(e) => {
            warn!(id, error = %e, "delete partition failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "failed to persist changes"})),
            )
                .into_response();
        }
    };
    let mut client = state.sbc_sync.clone();
    if let Err(e) = client
        .remove_partition(RemovePartitionRequest {
            partition_id: id.clone(),
        })
        .await
    {
        warn!(id, error = %e, "SbcSyncService.RemovePartition failed");
    }
    mark_absent(
        Json(serde_json::json!({"success": true, "id": id})).into_response(),
        absent,
    )
}

async fn notify_sync_partition(state: &Arc<AppState>, id: &str) {
    let mut client = state.sbc_sync.clone();
    if let Err(e) = client
        .sync_partition(SyncPartitionRequest {
            partition_id: id.to_string(),
        })
        .await
    {
        warn!(id, error = %e, "SbcSyncService.SyncPartition failed");
    }
}

// ---------------- Calling Search Spaces ----------------

pub async fn list_css(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match state.css.list().await {
        Ok(rows) => Json(serde_json::json!({"calling_search_spaces": rows})),
        Err(e) => {
            warn!(error = %e, "list css failed");
            Json(serde_json::json!({
                "calling_search_spaces": [],
                "error": READ_FAILED,
            }))
        }
    }
}

async fn create_css_inner(
    State(state): State<Arc<AppState>>,
    Json(body): Json<serde_json::Value>,
    actor: &str,
) -> impl IntoResponse {
    if !body.is_object() {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                serde_json::json!({"success": false, "error": "request body must be a JSON object"}),
            ),
        );
    }
    let id = match body.get("id").and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"success": false, "error": "id is required"})),
            );
        }
    };
    let write = state.css.upsert(&id, &body, actor);
    if let Err(answer) = save(RoutePolicyKind::CallingSearchSpace, &id, &body, write).await {
        return answer;
    }
    notify_sync_css(&state, &id).await;
    (
        StatusCode::CREATED,
        Json(serde_json::json!({"success": true, "id": id})),
    )
}

async fn update_css_inner(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
    actor: &str,
) -> impl IntoResponse {
    let mut doc = body;
    if let serde_json::Value::Object(ref mut obj) = doc {
        obj.insert("id".to_string(), serde_json::Value::String(id.clone()));
    }
    let write = state.css.upsert(&id, &doc, actor);
    if let Err(answer) = save(RoutePolicyKind::CallingSearchSpace, &id, &doc, write).await {
        return answer;
    }
    notify_sync_css(&state, &id).await;
    (
        StatusCode::OK,
        Json(serde_json::json!({"success": true, "id": id})),
    )
}

async fn delete_css_inner(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    actor: &str,
) -> impl IntoResponse {
    let absent = match state.css.delete(&id, actor).await {
        Ok(()) => false,
        Err(sbc_config_store::ConfigStoreError::NotFound) => true,
        Err(e) => {
            warn!(id, error = %e, "delete css failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "failed to persist changes"})),
            )
                .into_response();
        }
    };
    let mut client = state.sbc_sync.clone();
    if let Err(e) = client
        .remove_calling_search_space(RemoveCallingSearchSpaceRequest { css_id: id.clone() })
        .await
    {
        warn!(id, error = %e, "SbcSyncService.RemoveCallingSearchSpace failed");
    }
    mark_absent(
        Json(serde_json::json!({"success": true, "id": id})).into_response(),
        absent,
    )
}

// POAM: POA&M-533 (CM-3, AU-3) a failed sync is only logged; the answer does not report it.
async fn notify_sync_css(state: &Arc<AppState>, id: &str) {
    let mut client = state.sbc_sync.clone();
    if let Err(e) = client
        .sync_calling_search_space(SyncCallingSearchSpaceRequest {
            css_id: id.to_string(),
        })
        .await
    {
        warn!(id, error = %e, "SbcSyncService.SyncCallingSearchSpace failed");
    }
}

// ---------------- Route Patterns ----------------

pub async fn list_route_patterns(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match state.route_patterns.list().await {
        Ok(rows) => Json(serde_json::json!({"route_patterns": rows})),
        Err(e) => {
            warn!(error = %e, "list route_patterns failed");
            Json(serde_json::json!({"route_patterns": [], "error": READ_FAILED}))
        }
    }
}

async fn create_route_pattern_inner(
    State(state): State<Arc<AppState>>,
    Json(body): Json<serde_json::Value>,
    actor: &str,
) -> Response {
    let id = body_id(&body, false);
    let (store, daemon) = (&state.route_patterns, state.sbc_sync.clone());
    store_route_pattern(store, daemon, &id, &body, actor, StatusCode::CREATED).await
}

async fn update_route_pattern_inner(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
    actor: &str,
) -> Response {
    let mut doc = body;
    if let serde_json::Value::Object(ref mut obj) = doc {
        obj.insert("id".to_string(), serde_json::Value::String(id.clone()));
    }
    let (store, daemon) = (&state.route_patterns, state.sbc_sync.clone());
    store_route_pattern(store, daemon, &id, &doc, actor, StatusCode::OK).await
}

/// Checks, stores and announces a route pattern; `stored` is the status of
/// a success.
///
/// A row that is stored but not in force on the daemon answers with
/// `applied: false` and the reason, and unless the daemon was only out of
/// reach the audit record is not `ok` either.
///
/// ## NIST 800-53 Rev5: SI-10, SI-11 (Error Handling), AU-3
async fn store_route_pattern(
    store: &PostgresRoutePatternStore,
    mut daemon: SbcSyncServiceClient<Channel>,
    id: &str,
    doc: &serde_json::Value,
    actor: &str,
    stored: StatusCode,
) -> Response {
    let write = store.upsert(id, doc, actor);
    if let Err(answer) = save(RoutePolicyKind::RoutePattern, id, doc, write).await {
        return answer.into_response();
    }
    let request = SyncRoutePatternRequest {
        pattern_id: id.to_string(),
    };
    let answer = daemon.sync_route_pattern(request).await;
    let answer = answer
        .map(tonic::Response::into_inner)
        .map(|answer| (answer.synced, answer.message));
    if !matches!(answer, Ok((true, _))) {
        warn!(id, ?answer, "The daemon did not apply the route pattern");
    }
    stored_answer(id, stored, Applied::from_sync(answer))
}

/// The answer for a route pattern that was stored. An unreachable daemon
/// loads the row when it starts, so that is not recorded as a failure.
fn stored_answer(id: &str, stored: StatusCode, applied: Applied) -> Response {
    let (message, reason) = match applied {
        Applied::Yes => {
            let body = serde_json::json!({"success": true, "id": id, "applied": true});
            return (stored, Json(body)).into_response();
        }
        Applied::No(reason, message) => (message, Some(reason)),
        Applied::NotConfirmed => (
            "the SBC daemon did not confirm that the pattern is in force".to_string(),
            Some("not_confirmed"),
        ),
        Applied::Unreachable => (
            "the SBC daemon could not be reached; it loads the pattern when it next starts"
                .to_string(),
            None,
        ),
    };
    let body = serde_json::json!({
        "success": true, "id": id, "applied": false, "message": message,
    });
    let resp = (stored, Json(body)).into_response();
    match reason {
        Some(reason) => mark_rejected(resp, reason),
        None => resp,
    }
}

async fn delete_route_pattern_inner(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    actor: &str,
) -> impl IntoResponse {
    let absent = match state.route_patterns.delete(&id, actor).await {
        Ok(()) => false,
        Err(sbc_config_store::ConfigStoreError::NotFound) => true,
        Err(e) => {
            warn!(id, error = %e, "delete route_pattern failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "failed to persist changes"})),
            )
                .into_response();
        }
    };
    let mut client = state.sbc_sync.clone();
    if let Err(e) = client
        .remove_route_pattern(RemoveRoutePatternRequest {
            pattern_id: id.clone(),
        })
        .await
    {
        warn!(id, error = %e, "SbcSyncService.RemoveRoutePattern failed");
    }
    mark_absent(
        Json(serde_json::json!({"success": true, "id": id})).into_response(),
        absent,
    )
}

// ---------------- Route Lists ----------------

pub async fn list_route_lists(State(state): State<Arc<AppState>>) -> impl IntoResponse {
    match state.route_lists.list().await {
        Ok(rows) => Json(serde_json::json!({"route_lists": rows})),
        Err(e) => {
            warn!(error = %e, "list route_lists failed");
            Json(serde_json::json!({"route_lists": [], "error": READ_FAILED}))
        }
    }
}

async fn create_route_list_inner(
    State(state): State<Arc<AppState>>,
    Json(body): Json<serde_json::Value>,
    actor: &str,
) -> impl IntoResponse {
    if !body.is_object() {
        return (
            StatusCode::BAD_REQUEST,
            Json(
                serde_json::json!({"success": false, "error": "request body must be a JSON object"}),
            ),
        );
    }
    let id = match body.get("id").and_then(|v| v.as_str()) {
        Some(s) if !s.is_empty() => s.to_string(),
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({"success": false, "error": "id is required"})),
            );
        }
    };
    let write = state.route_lists.upsert(&id, &body, actor);
    if let Err(answer) = save(RoutePolicyKind::RouteList, &id, &body, write).await {
        return answer;
    }
    notify_sync_route_list(&state, &id).await;
    (
        StatusCode::CREATED,
        Json(serde_json::json!({"success": true, "id": id})),
    )
}

async fn update_route_list_inner(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(body): Json<serde_json::Value>,
    actor: &str,
) -> impl IntoResponse {
    let mut doc = body;
    if let serde_json::Value::Object(ref mut obj) = doc {
        obj.insert("id".to_string(), serde_json::Value::String(id.clone()));
    }
    let write = state.route_lists.upsert(&id, &doc, actor);
    if let Err(answer) = save(RoutePolicyKind::RouteList, &id, &doc, write).await {
        return answer;
    }
    notify_sync_route_list(&state, &id).await;
    (
        StatusCode::OK,
        Json(serde_json::json!({"success": true, "id": id})),
    )
}

async fn delete_route_list_inner(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    actor: &str,
) -> impl IntoResponse {
    let absent = match state.route_lists.delete(&id, actor).await {
        Ok(()) => false,
        Err(sbc_config_store::ConfigStoreError::NotFound) => true,
        Err(e) => {
            warn!(id, error = %e, "delete route_list failed");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({"error": "failed to persist changes"})),
            )
                .into_response();
        }
    };
    let mut client = state.sbc_sync.clone();
    if let Err(e) = client
        .remove_route_list(RemoveRouteListRequest {
            list_id: id.clone(),
        })
        .await
    {
        warn!(id, error = %e, "SbcSyncService.RemoveRouteList failed");
    }
    mark_absent(
        Json(serde_json::json!({"success": true, "id": id})).into_response(),
        absent,
    )
}

async fn notify_sync_route_list(state: &Arc<AppState>, id: &str) {
    let mut client = state.sbc_sync.clone();
    if let Err(e) = client
        .sync_route_list(SyncRouteListRequest {
            list_id: id.to_string(),
        })
        .await
    {
        warn!(id, error = %e, "SbcSyncService.SyncRouteList failed");
    }
}

// ---------------- Audited entry points ----------------
//
// Each write records one `ConfigurationChange` with the caller, entity,
// id, op and the outcome of the response status (the inner handlers keep
// their response shapes). A delete of an absent id answers 200
// (idempotent) and is recorded `failed reason=not_found`.
// NIST 800-53 Rev5: AU-2, AU-3, AU-12, CM-3

/// The id a create will use: `id`, else (partitions) `name`.
fn body_id(body: &serde_json::Value, name_fallback: bool) -> String {
    let get = |k: &str| {
        body.get(k)
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(str::to_string)
    };
    get("id")
        .or_else(|| name_fallback.then(|| get("name")).flatten())
        .unwrap_or_default()
}

pub async fn create_partition(
    State(state): State<Arc<AppState>>,
    principal: Option<Extension<Principal>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let p = principal.as_ref().map(|Extension(p)| p);
    let id = body_id(&body, true);
    let resp = create_partition_inner(State(state), Json(body), &store_actor(p))
        .await
        .into_response();
    let outcome = outcome_of(&resp);
    audited(p, "partition", &id, Op::Create, outcome, resp)
}

pub async fn update_partition(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    principal: Option<Extension<Principal>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let p = principal.as_ref().map(|Extension(p)| p);
    let resp = update_partition_inner(State(state), Path(id.clone()), Json(body), &store_actor(p))
        .await
        .into_response();
    let outcome = outcome_of(&resp);
    audited(p, "partition", &id, Op::Update, outcome, resp)
}

pub async fn delete_partition(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    principal: Option<Extension<Principal>>,
) -> Response {
    let p = principal.as_ref().map(|Extension(p)| p);
    let resp = delete_partition_inner(State(state), Path(id.clone()), &store_actor(p))
        .await
        .into_response();
    let outcome = outcome_of(&resp);
    audited(p, "partition", &id, Op::Delete, outcome, resp)
}

pub async fn create_css(
    State(state): State<Arc<AppState>>,
    principal: Option<Extension<Principal>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let p = principal.as_ref().map(|Extension(p)| p);
    let id = body_id(&body, false);
    let resp = create_css_inner(State(state), Json(body), &store_actor(p))
        .await
        .into_response();
    let outcome = outcome_of(&resp);
    audited(p, "css", &id, Op::Create, outcome, resp)
}

pub async fn update_css(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    principal: Option<Extension<Principal>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let p = principal.as_ref().map(|Extension(p)| p);
    let resp = update_css_inner(State(state), Path(id.clone()), Json(body), &store_actor(p))
        .await
        .into_response();
    let outcome = outcome_of(&resp);
    audited(p, "css", &id, Op::Update, outcome, resp)
}

pub async fn delete_css(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    principal: Option<Extension<Principal>>,
) -> Response {
    let p = principal.as_ref().map(|Extension(p)| p);
    let resp = delete_css_inner(State(state), Path(id.clone()), &store_actor(p))
        .await
        .into_response();
    let outcome = outcome_of(&resp);
    audited(p, "css", &id, Op::Delete, outcome, resp)
}

pub async fn create_route_pattern(
    State(state): State<Arc<AppState>>,
    principal: Option<Extension<Principal>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let p = principal.as_ref().map(|Extension(p)| p);
    let id = body_id(&body, false);
    let resp = create_route_pattern_inner(State(state), Json(body), &store_actor(p))
        .await
        .into_response();
    let outcome = outcome_of(&resp);
    audited(p, "route_pattern", &id, Op::Create, outcome, resp)
}

pub async fn update_route_pattern(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    principal: Option<Extension<Principal>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let p = principal.as_ref().map(|Extension(p)| p);
    let resp =
        update_route_pattern_inner(State(state), Path(id.clone()), Json(body), &store_actor(p))
            .await
            .into_response();
    let outcome = outcome_of(&resp);
    audited(p, "route_pattern", &id, Op::Update, outcome, resp)
}

pub async fn delete_route_pattern(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    principal: Option<Extension<Principal>>,
) -> Response {
    let p = principal.as_ref().map(|Extension(p)| p);
    let resp = delete_route_pattern_inner(State(state), Path(id.clone()), &store_actor(p))
        .await
        .into_response();
    let outcome = outcome_of(&resp);
    audited(p, "route_pattern", &id, Op::Delete, outcome, resp)
}

pub async fn create_route_list(
    State(state): State<Arc<AppState>>,
    principal: Option<Extension<Principal>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let p = principal.as_ref().map(|Extension(p)| p);
    let id = body_id(&body, false);
    let resp = create_route_list_inner(State(state), Json(body), &store_actor(p))
        .await
        .into_response();
    let outcome = outcome_of(&resp);
    audited(p, "route_list", &id, Op::Create, outcome, resp)
}

pub async fn update_route_list(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    principal: Option<Extension<Principal>>,
    Json(body): Json<serde_json::Value>,
) -> Response {
    let p = principal.as_ref().map(|Extension(p)| p);
    let resp = update_route_list_inner(State(state), Path(id.clone()), Json(body), &store_actor(p))
        .await
        .into_response();
    let outcome = outcome_of(&resp);
    audited(p, "route_list", &id, Op::Update, outcome, resp)
}

pub async fn delete_route_list(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    principal: Option<Extension<Principal>>,
) -> Response {
    let p = principal.as_ref().map(|Extension(p)| p);
    let resp = delete_route_list_inner(State(state), Path(id.clone()), &store_actor(p))
        .await
        .into_response();
    let outcome = outcome_of(&resp);
    audited(p, "route_list", &id, Op::Delete, outcome, resp)
}

#[cfg(test)]
#[path = "sbc_tests.rs"]
mod tests;
