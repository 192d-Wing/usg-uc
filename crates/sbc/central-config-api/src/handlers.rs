//! HTTP surface: health probes and the site-scoped sync endpoints.
//!
//! Sync is the fleet-facing read API the per-site `sbc-config-sync` agent
//! pulls. Each handler authorizes the caller against the path's
//! `site_code` (see [`crate::auth`]) before touching the store, so a
//! site can only ever read its own shard.

use std::sync::Arc;

use axum::Json;
use axum::Router;
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use serde::Deserialize;
use serde_json::{Value, json};
use tower_http::trace::TraceLayer;
use tracing::warn;

use central_config_store::{CentralError, ConfigTable, DeltaResult};
use sbc_config_store::redact;

use crate::auth::{authorize_action, authorize_site};
use crate::policy::{Action, Entity, Verb};
use crate::state::AppState;

/// Build the router.
pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        // Sync surface (site-scoped tokens).
        .route("/v1/sync/{site_code}/epoch", get(sync_epoch))
        .route("/v1/sync/{site_code}/delta", get(sync_delta))
        .route("/v1/sync/{site_code}/snapshot", get(sync_snapshot))
        .route("/v1/sync/{site_code}/upload", post(sync_upload))
        // Operator surface (config-admin tokens). GET reads + writes.
        .route("/v1/sites", get(list_sites).post(register_site))
        .route(
            "/v1/sites/{site_code}/phones",
            get(list_phones).post(upsert_phone),
        )
        .route(
            "/v1/sites/{site_code}/phones/{id}",
            get(get_phone).delete(delete_phone),
        )
        .route(
            "/v1/sites/{site_code}/directory",
            get(list_directory).post(upsert_did),
        )
        .route(
            "/v1/sites/{site_code}/directory/{did}",
            get(get_directory).delete(delete_did),
        )
        .route(
            "/v1/sites/{site_code}/trunkgroups",
            get(list_trunk_groups).post(upsert_trunk_group),
        )
        .route(
            "/v1/sites/{site_code}/trunkgroups/{id}",
            get(get_trunk_group).delete(delete_trunk_group),
        )
        .route(
            "/v1/sites/{site_code}/dialplans",
            get(list_dial_plans).post(upsert_dial_plan),
        )
        .route(
            "/v1/sites/{site_code}/dialplans/{id}",
            get(get_dial_plan).delete(delete_dial_plan),
        )
        .route(
            "/v1/sites/{site_code}/config",
            get(get_site_config).put(put_site_config),
        )
        // SBC routing entities (partitions / calling_search_spaces /
        // route_patterns / route_lists), JSON pass-through by id.
        .route(
            "/v1/sites/{site_code}/routing/{kind}",
            get(list_routing).post(upsert_routing),
        )
        .route(
            "/v1/sites/{site_code}/routing/{kind}/{id}",
            get(get_routing).delete(delete_routing),
        )
        // Global templates + materialization (config-admin tokens).
        .route(
            "/v1/templates/{kind}/{id}",
            put(put_template).delete(delete_template),
        )
        .route(
            "/v1/templates/{kind}/{id}/sites/{site_code}",
            put(assign_template),
        )
        .route(
            "/v1/templates/{kind}/{id}/materialize",
            post(materialize_template),
        )
        // SR-40: client IP scope + operator write audit.
        .layer(axum::middleware::from_fn(crate::write_audit::layer))
        .layer(TraceLayer::new_for_http())
        .with_state(state)
}

/// Parse a `{kind}` path segment into a [`TemplateKind`]. The error arm is
/// a ready-to-return 400 `Response` (intentionally large).
#[allow(clippy::result_large_err)]
fn parse_kind(kind: &str) -> Result<central_config_store::TemplateKind, Response> {
    central_config_store::TemplateKind::parse(kind)
        .ok_or_else(|| bad_request("kind must be trunk_group or dial_plan"))
}

/// Liveness: the process is up. No dependencies checked.
async fn healthz() -> impl IntoResponse {
    Json(json!({ "status": "ok" }))
}

/// Readiness: the database is reachable, the JWKS cache is primed and the
/// audit pipeline is persisting records (writer alive, sink not failing).
/// Unready (503) keeps the pod out of rotation until it can serve.
///
/// NIST 800-53 Rev5: AU-5 (config changes must not go unrecorded)
async fn readyz(State(state): State<Arc<AppState>>) -> Response {
    // Readiness gates only on the critical deps: the primary DB and a primed
    // JWKS. The read replica is best-effort (reported, not gating) — a
    // replica/node outage must not pull the API out of rotation, since the
    // primary serves every path and `snapshot` falls back to it.
    let db_ok = state.store.ping().await.is_ok();
    let jwks_ok = state.sync_validator.jwks().ready().await;
    let replica_ok = state.store.replica_ready().await;
    let audit_ok = uc_audit::writer_alive() && !uc_audit::sink_failing();
    if db_ok && jwks_ok && audit_ok {
        Json(json!({ "status": "ready", "replica": replica_ok,
            "uptime_secs": state.start_time.elapsed().as_secs() }))
        .into_response()
    } else {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "status": "unready", "db": db_ok, "jwks": jwks_ok,
                "audit": audit_ok, "replica": replica_ok })),
        )
            .into_response()
    }
}

/// `?since=` query for the delta endpoint; absent means "from the start".
#[derive(Debug, Deserialize)]
struct DeltaQuery {
    #[serde(default)]
    since: i64,
}

/// `GET /v1/sync/{site}/epoch` — the cheap staleness probe.
async fn sync_epoch(
    State(state): State<Arc<AppState>>,
    Path(site_code): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(rej) = authorize_site(&state.sync_validator, &headers, &site_code).await {
        return rej.into_response();
    }
    match state.store.epoch(&site_code).await {
        Ok(epoch) => Json(json!({ "epoch": epoch })).into_response(),
        Err(e) => store_error(&site_code, "epoch", &e),
    }
}

/// `GET /v1/sync/{site}/delta?since=N` — changes since epoch `N`. Returns
/// a tagged body: `{kind: "delta", ...}` to apply, or `{kind:
/// "must_snapshot", current}` when the caller's `since` is ahead of the
/// shard (its local DB regressed) and it must re-snapshot.
async fn sync_delta(
    State(state): State<Arc<AppState>>,
    Path(site_code): Path<String>,
    Query(q): Query<DeltaQuery>,
    headers: HeaderMap,
) -> Response {
    if let Err(rej) = authorize_site(&state.sync_validator, &headers, &site_code).await {
        return rej.into_response();
    }
    match state.store.delta(&site_code, q.since).await {
        Ok(result @ (DeltaResult::Delta { .. } | DeltaResult::MustSnapshot { .. })) => {
            Json(result).into_response()
        }
        Err(e) => store_error(&site_code, "delta", &e),
    }
}

/// `GET /v1/sync/{site}/snapshot` — the full live shard at the current epoch.
async fn sync_snapshot(
    State(state): State<Arc<AppState>>,
    Path(site_code): Path<String>,
    headers: HeaderMap,
) -> Response {
    if let Err(rej) = authorize_site(&state.sync_validator, &headers, &site_code).await {
        return rej.into_response();
    }
    match state.store.snapshot(&site_code).await {
        Ok(snap) => Json(snap).into_response(),
        Err(e) => store_error(&site_code, "snapshot", &e),
    }
}

/// `POST /v1/sync/{site}/upload` — a site uploads the local edits it made
/// while partitioned (DDIL reconcile). Authorized by the **site's own**
/// `config-sync` token (the same site-scoped check as the read surface),
/// so a base can adopt changes only into its own shard. Central applies
/// them in order — local wins — and they become central-origin, flowing
/// back to the site (now converged) and onward to the fleet. Returns the
/// resulting epoch.
///
/// A routing row the SBC would refuse is stored all the same, since it is
/// what the site has, and refusing it would hold up every change after it.
/// It is audited as failed and listed under `invalid` in the answer
/// (NIST 800-53 Rev5: SI-10, SI-11).
// POAM: POA&M-537 (SI-10) routing rows the SBC refuses are stored; accepted risk.
async fn sync_upload(
    State(state): State<Arc<AppState>>,
    Path(site_code): Path<String>,
    headers: HeaderMap,
    Json(batch): Json<central_config_store::UploadBatch>,
) -> Response {
    let claims = match authorize_site(&state.sync_validator, &headers, &site_code).await {
        Ok(c) => c,
        Err(rej) => return rej.into_response(),
    };
    // Attribute the adoption to the uploading site's service account.
    let actor = format!("site:{}", claims.sub);
    let audit_actor = sbc_http_util::mgmt_audit::Actor {
        id: actor.clone(),
        issuer: Some(state.sync_validator.issuer().to_string()),
        display: None,
        source_ip: Some(crate::auth::peer_ip()),
    };
    let mut last_epoch = None;
    let mut invalid = Vec::new();
    for change in &batch.changes {
        let problem = upload_problem(change);
        let result = state
            .store
            .apply_change(
                &site_code,
                change.table,
                change.op,
                &change.id,
                change.payload.as_ref(),
                &actor,
            )
            .await;
        audit_upload_change(&audit_actor, &site_code, change, &result, problem.is_some());
        match result {
            Ok(epoch) => {
                last_epoch = Some(epoch);
                invalid.extend(
                    problem.map(
                        |e| json!({"table": change.table.name(), "id": change.id, "error": e}),
                    ),
                );
            }
            // A delete of an already-absent row is fine during reconcile
            // (idempotent re-upload); keep going.
            Err(CentralError::NotFound) => {}
            Err(e) => return store_error(&site_code, "upload", &e),
        }
    }
    let epoch = match last_epoch {
        Some(e) => e,
        None => match state.store.epoch(&site_code).await {
            Ok(e) => e,
            Err(e) => return store_error(&site_code, "upload", &e),
        },
    };
    Json(json!({ "epoch": epoch, "applied": batch.changes.len(), "invalid": invalid }))
        .into_response()
}

/// What is wrong with the routing row of an uploaded change: why the SBC
/// would refuse it, or `id differs`, when its document names another id. The
/// SBC then uses the id of the row and logs a warning. `None` for a usable row,
/// a delete, or a table without such a check.
///
/// ## NIST 800-53 Rev5: SI-10 (Information Input Validation), CM-6
fn upload_problem(change: &central_config_store::UploadChange) -> Option<String> {
    if change.op == central_config_store::ChangeOp::Delete {
        return None;
    }
    // Without a payload the store itself refuses the change.
    let body = change.payload.as_ref()?;
    let kind = routing_kind(change.table)?;
    if let Err(e) = sbc_config_store::route_policy::validate(kind, body) {
        return Some(e.to_string());
    }
    let same_id = body.get("id").and_then(Value::as_str) == Some(change.id.as_str());
    (!same_id).then(|| "id differs from the id of the row".to_string())
}

/// One `ConfigurationChange` per uploaded change, attributed to the site's
/// service account. A row that was stored although it is `invalid` is
/// recorded as failed.
///
/// ## NIST 800-53 Rev5: AU-2, AU-3, AU-12, CM-3
fn audit_upload_change(
    actor: &sbc_http_util::mgmt_audit::Actor,
    site: &str,
    change: &central_config_store::UploadChange,
    result: &Result<i64, CentralError>,
    invalid: bool,
) {
    use sbc_http_util::mgmt_audit::{Op, Outcome, config_change_detail};
    let op = match change.op {
        central_config_store::ChangeOp::Upsert => Op::Update,
        central_config_store::ChangeOp::Delete => Op::Delete,
    };
    let outcome = match result {
        Ok(_) if invalid => Outcome::Failed("invalid"),
        Ok(_) => Outcome::Ok,
        Err(e) => Outcome::Failed(central_reason(e)),
    };
    // The site-local writer as the site claims it (NIST-007), keyed as a
    // claim and capped like an actor id (SEC-010); the actor is still the
    // uploading site's service account.
    let mut detail = vec![("table", change.table.name())];
    if let Some(origin) = change.origin_actor.as_deref() {
        detail.push(("claimed_origin_actor", origin));
    }
    config_change_detail(
        actor,
        "sync_change",
        &change.id,
        op,
        outcome,
        Some(site),
        &detail,
    );
}

/// Audit reason token for a store error.
const fn central_reason(e: &CentralError) -> &'static str {
    match e {
        CentralError::UnknownSite(_) | CentralError::NotFound => "not_found",
        CentralError::DidConflict { .. } | CentralError::Conflict(_) => "conflict",
        CentralError::InvalidSiteCode(_) | CentralError::Serialization(_) => "invalid",
        CentralError::Storage(_) => "storage",
    }
}

/// Map a store error to an HTTP response. An unknown site is a clean 404;
/// everything else is an internal error (logged with context).
fn store_error(site: &str, op: &str, err: &CentralError) -> Response {
    match err {
        CentralError::UnknownSite(s) => (
            StatusCode::NOT_FOUND,
            Json(json!({ "error": "unknown_site", "site": s })),
        )
            .into_response(),
        CentralError::NotFound => {
            (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found" }))).into_response()
        }
        CentralError::DidConflict { .. } => (
            StatusCode::CONFLICT,
            Json(json!({ "error": "did_conflict", "detail": err.to_string() })),
        )
            .into_response(),
        CentralError::Conflict(_) => (
            StatusCode::CONFLICT,
            Json(json!({ "error": "conflict", "detail": err.to_string() })),
        )
            .into_response(),
        CentralError::Serialization(_) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "bad_payload", "detail": err.to_string() })),
        )
            .into_response(),
        other => {
            warn!(site, op, error = %other, "sync request failed");
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(json!({ "error": "internal", "detail": other.to_string() })),
            )
                .into_response()
        }
    }
}

// ============================================================ write surface
//
// Operator-authorized (config-admin scope). Each write drives one
// transactional store call (epoch bump + revision stamp + journal) and is
// attributed to the token subject.

/// Normalize a MAC the same way the phone store and sync agent do.
fn normalize_mac(mac: &str) -> String {
    mac.replace([':', '-'], "").to_lowercase()
}

/// Map a write-path store error to HTTP.
fn write_error(err: &CentralError) -> Response {
    let (status, code) = match err {
        CentralError::UnknownSite(_) => (StatusCode::NOT_FOUND, "unknown_site"),
        CentralError::NotFound => (StatusCode::NOT_FOUND, "not_found"),
        CentralError::DidConflict { .. } => (StatusCode::CONFLICT, "did_conflict"),
        CentralError::Conflict(_) => (StatusCode::CONFLICT, "conflict"),
        CentralError::InvalidSiteCode(_) => (StatusCode::BAD_REQUEST, "invalid_site_code"),
        CentralError::Serialization(_) => (StatusCode::BAD_REQUEST, "bad_payload"),
        CentralError::Storage(_) => (StatusCode::INTERNAL_SERVER_ERROR, "internal"),
    };
    (
        status,
        Json(json!({ "error": code, "detail": err.to_string() })),
    )
        .into_response()
}

/// 400 with a validation message.
fn bad_request(detail: impl Into<String>) -> Response {
    (
        StatusCode::BAD_REQUEST,
        Json(json!({ "error": "bad_request", "detail": detail.into() })),
    )
        .into_response()
}

/// `{ epoch }` 200 on a successful write.
fn ok_epoch(epoch: i64) -> Response {
    Json(json!({ "epoch": epoch })).into_response()
}

// ----------------------------------------------------------- read surface
//
// Operator-authorized GET reads for the dashboard. Lists return
// `{ "items": [payload…] }`; single-row GETs return the payload or 404.

/// The ABAC [`Entity`] a site-scoped config table belongs to.
const fn entity_for_table(table: ConfigTable) -> Entity {
    match table {
        ConfigTable::Phones => Entity::Phones,
        ConfigTable::DirectoryNumbers => Entity::Directory,
        ConfigTable::TrunkGroups => Entity::TrunkGroups,
        ConfigTable::DialPlans => Entity::DialPlans,
        ConfigTable::SiteTelephonyConfig => Entity::SiteConfig,
        ConfigTable::SbcPartitions
        | ConfigTable::SbcCallingSearchSpaces
        | ConfigTable::SbcRoutePatterns
        | ConfigTable::SbcRouteLists => Entity::Routing,
    }
}

/// Replace stored secrets in an operator read payload with the marker
/// (phone line and LDAP passwords, trunk SIP passwords). Every operator
/// read goes through this, for every role; the sync surface does not.
///
/// ## NIST 800-53 Rev5: IA-5, AC-3, AC-6, SI-12
fn redact_for_read(table: ConfigTable, payload: &mut Value) {
    match table {
        ConfigTable::Phones => redact::phone(payload),
        ConfigTable::TrunkGroups => redact::trunk_group(payload),
        // No secret fields. Exhaustive on purpose: a new table must be
        // classified here (see `secret_redaction::redact_for_read_*`).
        ConfigTable::DirectoryNumbers
        | ConfigTable::DialPlans
        | ConfigTable::SiteTelephonyConfig
        | ConfigTable::SbcPartitions
        | ConfigTable::SbcCallingSearchSpaces
        | ConfigTable::SbcRoutePatterns
        | ConfigTable::SbcRouteLists => {}
    }
}

/// List a table's live rows for a site as `{ "items": [...] }`.
async fn do_list(
    state: &AppState,
    headers: &HeaderMap,
    site: &str,
    table: ConfigTable,
) -> Response {
    let action = Action::new(entity_for_table(table), Verb::Read);
    if let Err(rej) = authorize_action(&state.admin_validator, headers, action, Some(site)).await {
        return rej.into_response();
    }
    match state.store.list_rows(table, site).await {
        Ok(rows) => {
            let items: Vec<Value> = rows
                .into_iter()
                .map(|r| {
                    let mut payload = r.payload;
                    redact_for_read(table, &mut payload);
                    payload
                })
                .collect();
            Json(json!({ "items": items })).into_response()
        }
        Err(e) => write_error(&e),
    }
}

/// Fetch one row's payload, or 404.
async fn do_get(
    state: &AppState,
    headers: &HeaderMap,
    site: &str,
    table: ConfigTable,
    id: &str,
) -> Response {
    let action = Action::new(entity_for_table(table), Verb::Read);
    if let Err(rej) = authorize_action(&state.admin_validator, headers, action, Some(site)).await {
        return rej.into_response();
    }
    // POAM: POA&M-425 — secrets are redacted on read but stored in
    // plaintext in the live rows and the change journal (no sealing at rest).
    match state.store.get_row(table, site, id).await {
        Ok(Some(mut v)) => {
            redact_for_read(table, &mut v);
            Json(v).into_response()
        }
        Ok(None) => (StatusCode::NOT_FOUND, Json(json!({ "error": "not_found" }))).into_response(),
        Err(e) => write_error(&e),
    }
}

/// `GET /v1/sites` — list registered sites (the dashboard's site selector).
async fn list_sites(State(state): State<Arc<AppState>>, headers: HeaderMap) -> Response {
    let action = Action::new(Entity::Sites, Verb::Read);
    if let Err(rej) = authorize_action(&state.admin_validator, &headers, action, None).await {
        return rej.into_response();
    }
    match state.store.list_sites().await {
        Ok(sites) => Json(json!({ "sites": sites })).into_response(),
        Err(e) => write_error(&e),
    }
}

async fn list_phones(
    State(s): State<Arc<AppState>>,
    Path(site): Path<String>,
    h: HeaderMap,
) -> Response {
    do_list(&s, &h, &site, ConfigTable::Phones).await
}
async fn get_phone(
    State(s): State<Arc<AppState>>,
    Path((site, id)): Path<(String, String)>,
    h: HeaderMap,
) -> Response {
    do_get(&s, &h, &site, ConfigTable::Phones, &id).await
}
async fn list_directory(
    State(s): State<Arc<AppState>>,
    Path(site): Path<String>,
    h: HeaderMap,
) -> Response {
    do_list(&s, &h, &site, ConfigTable::DirectoryNumbers).await
}
async fn get_directory(
    State(s): State<Arc<AppState>>,
    Path((site, did)): Path<(String, String)>,
    h: HeaderMap,
) -> Response {
    do_get(&s, &h, &site, ConfigTable::DirectoryNumbers, &did).await
}
async fn list_trunk_groups(
    State(s): State<Arc<AppState>>,
    Path(site): Path<String>,
    h: HeaderMap,
) -> Response {
    do_list(&s, &h, &site, ConfigTable::TrunkGroups).await
}
async fn get_trunk_group(
    State(s): State<Arc<AppState>>,
    Path((site, id)): Path<(String, String)>,
    h: HeaderMap,
) -> Response {
    do_get(&s, &h, &site, ConfigTable::TrunkGroups, &id).await
}
async fn list_dial_plans(
    State(s): State<Arc<AppState>>,
    Path(site): Path<String>,
    h: HeaderMap,
) -> Response {
    do_list(&s, &h, &site, ConfigTable::DialPlans).await
}
async fn get_dial_plan(
    State(s): State<Arc<AppState>>,
    Path((site, id)): Path<(String, String)>,
    h: HeaderMap,
) -> Response {
    do_get(&s, &h, &site, ConfigTable::DialPlans, &id).await
}
async fn list_routing(
    State(s): State<Arc<AppState>>,
    Path((site, kind)): Path<(String, String)>,
    h: HeaderMap,
) -> Response {
    match routing_table(&kind) {
        Some(t) => do_list(&s, &h, &site, t).await,
        None => bad_request("unknown routing kind"),
    }
}
async fn get_routing(
    State(s): State<Arc<AppState>>,
    Path((site, kind, id)): Path<(String, String, String)>,
    h: HeaderMap,
) -> Response {
    match routing_table(&kind) {
        Some(t) => do_get(&s, &h, &site, t, &id).await,
        None => bad_request("unknown routing kind"),
    }
}
/// `GET /v1/sites/{site}/config` — the site telephony settings document.
async fn get_site_config(
    State(s): State<Arc<AppState>>,
    Path(site): Path<String>,
    h: HeaderMap,
) -> Response {
    do_get(&s, &h, &site, ConfigTable::SiteTelephonyConfig, "default").await
}

/// `POST /v1/sites` — register a site (creates its partitions).
async fn register_site(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let action = Action::new(Entity::Sites, Verb::Write);
    if let Err(rej) = authorize_action(&state.admin_validator, &headers, action, None).await {
        return rej.into_response();
    }
    let Some(site) = body.get("site_code").and_then(Value::as_str) else {
        return bad_request("site_code is required");
    };
    crate::write_audit::target(site);
    let display = body
        .get("display_name")
        .and_then(Value::as_str)
        .unwrap_or(site);
    let Some(fqdn) = body.get("fqdn_base").and_then(Value::as_str) else {
        return bad_request("fqdn_base is required");
    };
    let tz = body
        .get("timezone")
        .and_then(Value::as_str)
        .unwrap_or("UTC");
    let status = body
        .get("status")
        .and_then(Value::as_str)
        .unwrap_or("planned");
    match state
        .store
        .register_site(site, display, fqdn, tz, status)
        .await
    {
        Ok(()) => (StatusCode::CREATED, Json(json!({ "site_code": site }))).into_response(),
        Err(e) => write_error(&e),
    }
}

/// `POST /v1/sites/{site}/phones` — upsert a phone (body is the Phone JSON).
async fn upsert_phone(
    State(state): State<Arc<AppState>>,
    Path(site): Path<String>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Response {
    let action = Action::new(Entity::Phones, Verb::Write);
    let actor = match authorize_action(&state.admin_validator, &headers, action, Some(&site)).await
    {
        Ok(c) => c.sub,
        Err(rej) => return rej.into_response(),
    };
    let Some(id) = body.get("id").and_then(Value::as_str) else {
        return bad_request("phone id is required");
    };
    let id = id.to_string();
    crate::write_audit::target(&id);
    let Some(mac) = body
        .get("mac_address")
        .and_then(Value::as_str)
        .map(normalize_mac)
    else {
        return bad_request("mac_address is required");
    };
    // Marker round-trip: restore secrets the client sent back as the marker
    // from this row only (same site, same id; primary read).
    // NIST 800-53 Rev5: IA-5
    let existing = match state.store.get_row(ConfigTable::Phones, &site, &id).await {
        Ok(v) => v,
        Err(e) => return write_error(&e),
    };
    if let Some(field) = redact::phone_reentry_field(&body, existing.as_ref()) {
        return secret_reentry_required(&field);
    }
    redact::restore_phone_secrets(&mut body, existing.as_ref());
    match state
        .store
        .upsert_phone(&site, &id, &mac, &body, &actor)
        .await
    {
        Ok(epoch) => ok_epoch(epoch),
        Err(e) => write_error(&e),
    }
}

/// `DELETE /v1/sites/{site}/phones/{id}` — tombstone a phone.
async fn delete_phone(
    State(state): State<Arc<AppState>>,
    Path((site, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let action = Action::new(Entity::Phones, Verb::Write);
    let actor = match authorize_action(&state.admin_validator, &headers, action, Some(&site)).await
    {
        Ok(c) => c.sub,
        Err(rej) => return rej.into_response(),
    };
    match state
        .store
        .delete(ConfigTable::Phones, &site, &id, &actor)
        .await
    {
        Ok(epoch) => ok_epoch(epoch),
        Err(e) => write_error(&e),
    }
}

/// `POST /v1/sites/{site}/directory` — upsert a DID (body `{did, user?, …}`).
async fn upsert_did(
    State(state): State<Arc<AppState>>,
    Path(site): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let action = Action::new(Entity::Directory, Verb::Write);
    let actor = match authorize_action(&state.admin_validator, &headers, action, Some(&site)).await
    {
        Ok(c) => c.sub,
        Err(rej) => return rej.into_response(),
    };
    let Some(obj) = body.as_object() else {
        return bad_request("directory body must be a JSON object");
    };
    let Some(did) = obj.get("did").and_then(Value::as_str) else {
        return bad_request("did is required");
    };
    crate::write_audit::target(did);
    let str_field = |k: &str| obj.get(k).and_then(Value::as_str).map(str::to_string);
    let (user, partition, description) = (
        str_field("user"),
        str_field("partition"),
        str_field("description"),
    );
    // Everything else becomes `extra`.
    let mut extra = obj.clone();
    for k in ["did", "user", "partition", "description"] {
        extra.remove(k);
    }
    match state
        .store
        .upsert_did(
            &site,
            did,
            user.as_deref(),
            partition.as_deref(),
            description.as_deref(),
            &extra,
            &actor,
        )
        .await
    {
        Ok(epoch) => ok_epoch(epoch),
        Err(e) => write_error(&e),
    }
}

/// `DELETE /v1/sites/{site}/directory/{did}` — tombstone a DID.
async fn delete_did(
    State(state): State<Arc<AppState>>,
    Path((site, did)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let action = Action::new(Entity::Directory, Verb::Write);
    let actor = match authorize_action(&state.admin_validator, &headers, action, Some(&site)).await
    {
        Ok(c) => c.sub,
        Err(rej) => return rej.into_response(),
    };
    match state
        .store
        .delete(ConfigTable::DirectoryNumbers, &site, &did, &actor)
        .await
    {
        Ok(epoch) => ok_epoch(epoch),
        Err(e) => write_error(&e),
    }
}

/// `POST /v1/sites/{site}/trunkgroups` — upsert a trunk group, validated
/// against the typed `TrunkGroupConfig` schema before it's stored.
async fn upsert_trunk_group(
    State(state): State<Arc<AppState>>,
    Path(site): Path<String>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Response {
    let action = Action::new(Entity::TrunkGroups, Verb::Write);
    let actor = match authorize_action(&state.admin_validator, &headers, action, Some(&site)).await
    {
        Ok(c) => c.sub,
        Err(rej) => return rej.into_response(),
    };
    let cfg = match serde_json::from_value::<sbc_config::schema::TrunkGroupConfig>(body.clone()) {
        Ok(c) => c,
        Err(e) => return bad_request(format!("invalid trunk group: {e}")),
    };
    crate::write_audit::target(&cfg.id);
    // Semantic validation: reject values the daemon would silently mishandle.
    if let Err(msg) = validate_trunk_group_fields(&cfg) {
        return bad_request(msg);
    }
    // NIST 800-53 Rev5: SC-8, CM-6 (POA&M-48) — same `require_tls` /
    // `protocol`|`transport` reading as the daemon's TrunkSync path. A
    // central body is a whole group, so a TLS-only group without a TLS trunk
    // is refused outright (422), as in a config file.
    if let Some(resp) = trunk_group_policy_rejection(&body) {
        return resp;
    }
    // Prior version (primary read), for marker restore and the
    // transport-policy audit record. A failed read refuses the write: treating
    // it as absent would clear every round-tripped trunk secret.
    let old = match state
        .store
        .get_row(ConfigTable::TrunkGroups, &site, &cfg.id)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            warn!(site, group_id = %cfg.id, error = %e, "trunk group prior-version read failed");
            return write_error(&e);
        }
    };
    // NIST 800-53 Rev5: IA-5 — marker round-trip, same group and trunk id
    // only; a kept marker with a changed trunk destination must re-enter it.
    if let Some(field) = redact::trunk_group_reentry_field(&body, old.as_ref()) {
        return secret_reentry_required(&field);
    }
    redact::restore_passwords(&mut body, old.as_ref());
    match state
        .store
        .upsert_json(ConfigTable::TrunkGroups, &site, &cfg.id, &body, &actor)
        .await
    {
        Ok(epoch) => {
            audit_trunk_group_change(&actor, &site, &cfg.id, old.as_ref(), Some(&body));
            ok_epoch(epoch)
        }
        Err(e) => write_error(&e),
    }
}

/// `DELETE /v1/sites/{site}/trunkgroups/{id}`.
async fn delete_trunk_group(
    State(state): State<Arc<AppState>>,
    Path((site, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let action = Action::new(Entity::TrunkGroups, Verb::Write);
    let actor = match authorize_action(&state.admin_validator, &headers, action, Some(&site)).await
    {
        Ok(c) => c.sub,
        Err(rej) => return rej.into_response(),
    };
    // Prior version, for the transport-policy audit record (SEC-005). A
    // failed read only drops the record; it never blocks the delete.
    let old = match state
        .store
        .get_row(ConfigTable::TrunkGroups, &site, &id)
        .await
    {
        Ok(v) => v,
        Err(e) => {
            warn!(site, group_id = %id, error = %e, "trunk group prior-version read failed");
            None
        }
    };
    match state
        .store
        .delete(ConfigTable::TrunkGroups, &site, &id, &actor)
        .await
    {
        Ok(epoch) => {
            audit_trunk_group_change(&actor, &site, &id, old.as_ref(), None);
            ok_epoch(epoch)
        }
        Err(e) => write_error(&e),
    }
}

/// `POST /v1/sites/{site}/dialplans` — upsert a dial plan, validated
/// against the typed `DialPlanConfig` schema.
async fn upsert_dial_plan(
    State(state): State<Arc<AppState>>,
    Path(site): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let action = Action::new(Entity::DialPlans, Verb::Write);
    let actor = match authorize_action(&state.admin_validator, &headers, action, Some(&site)).await
    {
        Ok(c) => c.sub,
        Err(rej) => return rej.into_response(),
    };
    let cfg = match serde_json::from_value::<sbc_config::schema::DialPlanConfig>(body.clone()) {
        Ok(c) => c,
        Err(e) => return bad_request(format!("invalid dial plan: {e}")),
    };
    crate::write_audit::target(&cfg.id);
    // Semantic validation: reject values the daemon would silently mishandle.
    if let Err(msg) = validate_dial_plan_fields(&cfg) {
        return bad_request(msg);
    }
    match state
        .store
        .upsert_json(ConfigTable::DialPlans, &site, &cfg.id, &body, &actor)
        .await
    {
        Ok(epoch) => ok_epoch(epoch),
        Err(e) => write_error(&e),
    }
}

/// `DELETE /v1/sites/{site}/dialplans/{id}`.
async fn delete_dial_plan(
    State(state): State<Arc<AppState>>,
    Path((site, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let action = Action::new(Entity::DialPlans, Verb::Write);
    let actor = match authorize_action(&state.admin_validator, &headers, action, Some(&site)).await
    {
        Ok(c) => c.sub,
        Err(rej) => return rej.into_response(),
    };
    match state
        .store
        .delete(ConfigTable::DialPlans, &site, &id, &actor)
        .await
    {
        Ok(epoch) => ok_epoch(epoch),
        Err(e) => write_error(&e),
    }
}

/// Returns `true` if `s` contains any ASCII control character
/// (0x00-0x1F or 0x7F), including CR and LF.
fn has_ascii_control(s: &str) -> bool {
    s.bytes().any(|b| b.is_ascii_control())
}

/// Valid trunk group selection strategies (mirrors sbc-config/src/validate.rs).
const VALID_STRATEGIES: &[&str] = &[
    "priority",
    "round_robin",
    "weighted_random",
    "least_connections",
    "best_success_rate",
];

/// Valid trunk transport protocols.
const VALID_TRUNK_PROTOCOLS: &[&str] = &["udp", "tcp", "tls"];

/// Semantic validation for a trunk group beyond serde schema conformance.
fn validate_trunk_group_fields(cfg: &sbc_config::schema::TrunkGroupConfig) -> Result<(), String> {
    if !VALID_STRATEGIES.contains(&cfg.strategy.as_str()) {
        return Err(format!(
            "strategy '{}' is not recognized (expected one of: {})",
            cfg.strategy,
            VALID_STRATEGIES.join(", ")
        ));
    }
    for trunk in &cfg.trunks {
        if !VALID_TRUNK_PROTOCOLS.contains(&trunk.protocol.as_str()) {
            return Err(format!(
                "trunk '{}': protocol '{}' is not recognized (expected one of: {})",
                trunk.id,
                trunk.protocol,
                VALID_TRUNK_PROTOCOLS.join(", ")
            ));
        }
        if has_ascii_control(&trunk.host) {
            return Err(format!(
                "trunk '{}': host contains control characters",
                trunk.id
            ));
        }
    }
    if has_ascii_control(&cfg.id) || has_ascii_control(&cfg.name) {
        return Err("id or name contains control characters".to_string());
    }
    Ok(())
}

/// `require_tls` transport policy on a trunk-group body: malformed -> 400,
/// a `require_tls` group without a TLS trunk -> 422.
fn trunk_group_policy_rejection(body: &Value) -> Option<Response> {
    use sbc_config_store::TrunkPolicyError;
    match sbc_config_store::validate_trunk_group_json(body) {
        Ok(warnings) if warnings.is_empty() => None,
        Ok(warnings) => Some(unprocessable(warnings.join("; "))),
        Err(TrunkPolicyError::Invalid(m)) => Some(bad_request(m)),
        Err(TrunkPolicyError::Policy(m)) => Some(unprocessable(m)),
    }
}

/// `ConfigurationChange` audit record for a stored trunk-group upsert or
/// delete (`new` is `None`) that changed `require_tls` or a trunk's
/// transport (who, site, group, old/new, outcome). Nothing is written for
/// other edits.
///
/// ## NIST 800-53 Rev5: AU-2, AU-3, CM-3 (Configuration Change Control), SC-8
fn audit_trunk_group_change(
    actor: &str,
    site: &str,
    group_id: &str,
    old: Option<&Value>,
    new: Option<&Value>,
) {
    let Some(diff) = sbc_config_store::trunk_policy::transport_policy_diff(old, new) else {
        return;
    };
    uc_audit::log_event(uc_audit::AuditEvent::ConfigurationChange(
        uc_audit::event::ConfigurationChange {
            admin: actor.to_string(),
            change_type: uc_audit::event::ConfigChangeType::Modified,
            description: format!(
                "site={} trunk_group={} {diff} outcome=success",
                site.escape_default(),
                group_id.escape_default()
            ),
        },
    ));
}

/// 422 for a write that keeps a secret marker while changing where that
/// secret is sent. Names the changed field, never a value.
fn secret_reentry_required(field: &str) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({
            "error": "secret_reentry_required",
            "field": field,
            "detail": format!("re-enter the stored secret when {field} changes"),
        })),
    )
        .into_response()
}

/// 422 for a well-formed body that violates a policy.
fn unprocessable(detail: impl Into<String>) -> Response {
    (
        StatusCode::UNPROCESSABLE_ENTITY,
        Json(json!({ "error": "unprocessable", "detail": detail.into() })),
    )
        .into_response()
}

/// Valid dial plan directions.
const VALID_DIRECTIONS: &[&str] = &["inbound", "outbound", "both"];

/// Semantic validation for a dial plan beyond serde schema conformance.
fn validate_dial_plan_fields(cfg: &sbc_config::schema::DialPlanConfig) -> Result<(), String> {
    if has_ascii_control(&cfg.id) || has_ascii_control(&cfg.name) {
        return Err("id or name contains control characters".to_string());
    }
    for entry in &cfg.entries {
        if !VALID_DIRECTIONS.contains(&entry.direction.as_str()) {
            return Err(format!(
                "entry direction '{}' is not recognized (expected one of: {})",
                entry.direction,
                VALID_DIRECTIONS.join(", ")
            ));
        }
        if has_ascii_control(&entry.pattern_value) {
            return Err("dial plan entry pattern_value contains control characters".to_string());
        }
        if let Some(ref dest) = entry.static_destination
            && has_ascii_control(dest)
        {
            return Err(
                "dial plan entry static_destination contains control characters".to_string(),
            );
        }
    }
    Ok(())
}

/// Map a `{kind}` routing path segment to its config table.
fn routing_table(kind: &str) -> Option<ConfigTable> {
    match kind {
        "partitions" => Some(ConfigTable::SbcPartitions),
        "calling_search_spaces" => Some(ConfigTable::SbcCallingSearchSpaces),
        "route_patterns" => Some(ConfigTable::SbcRoutePatterns),
        "route_lists" => Some(ConfigTable::SbcRouteLists),
        _ => None,
    }
}

/// The kind of routing document a table holds, if any.
const fn routing_kind(
    table: ConfigTable,
) -> Option<sbc_config_store::route_policy::RoutePolicyKind> {
    use sbc_config_store::route_policy::RoutePolicyKind;
    match table {
        ConfigTable::SbcPartitions => Some(RoutePolicyKind::Partition),
        ConfigTable::SbcCallingSearchSpaces => Some(RoutePolicyKind::CallingSearchSpace),
        ConfigTable::SbcRoutePatterns => Some(RoutePolicyKind::RoutePattern),
        ConfigTable::SbcRouteLists => Some(RoutePolicyKind::RouteList),
        ConfigTable::Phones
        | ConfigTable::DirectoryNumbers
        | ConfigTable::TrunkGroups
        | ConfigTable::DialPlans
        | ConfigTable::SiteTelephonyConfig => None,
    }
}

/// 400 for a routing document the SBC daemon would refuse. Same rules as the
/// daemon and the site API ([`sbc_config_store::route_policy`]).
///
/// ## NIST 800-53 Rev5: SI-10 (Information Input Validation), CM-6
fn routing_rejection(table: ConfigTable, body: &Value) -> Option<Response> {
    sbc_config_store::route_policy::validate(routing_kind(table)?, body)
        .err()
        .map(|e| bad_request(e.to_string()))
}

/// `POST /v1/sites/{site}/routing/{kind}` — upsert an SBC routing entity
/// (body is the entity JSON; must carry an `id`).
async fn upsert_routing(
    State(state): State<Arc<AppState>>,
    Path((site, kind)): Path<(String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let action = Action::new(Entity::Routing, Verb::Write);
    let actor = match authorize_action(&state.admin_validator, &headers, action, Some(&site)).await
    {
        Ok(c) => c.sub,
        Err(rej) => return rej.into_response(),
    };
    let Some(table) = routing_table(&kind) else {
        return bad_request(
            "kind must be partitions, calling_search_spaces, route_patterns, or route_lists",
        );
    };
    let Some(id) = body.get("id").and_then(Value::as_str) else {
        return bad_request("routing entity id is required");
    };
    crate::write_audit::target(id);
    if let Some(refused) = routing_rejection(table, &body) {
        return refused;
    }
    match state
        .store
        .upsert_json(table, &site, id, &body, &actor)
        .await
    {
        Ok(epoch) => ok_epoch(epoch),
        Err(e) => write_error(&e),
    }
}

/// `DELETE /v1/sites/{site}/routing/{kind}/{id}` — tombstone a routing entity.
async fn delete_routing(
    State(state): State<Arc<AppState>>,
    Path((site, kind, id)): Path<(String, String, String)>,
    headers: HeaderMap,
) -> Response {
    let action = Action::new(Entity::Routing, Verb::Write);
    let actor = match authorize_action(&state.admin_validator, &headers, action, Some(&site)).await
    {
        Ok(c) => c.sub,
        Err(rej) => return rej.into_response(),
    };
    let Some(table) = routing_table(&kind) else {
        return bad_request("unknown routing kind");
    };
    match state.store.delete(table, &site, &id, &actor).await {
        Ok(epoch) => ok_epoch(epoch),
        Err(e) => write_error(&e),
    }
}

/// `PUT /v1/sites/{site}/config` — replace the site's telephony settings
/// document (a single `default` row).
async fn put_site_config(
    State(state): State<Arc<AppState>>,
    Path(site): Path<String>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let action = Action::new(Entity::SiteConfig, Verb::Write);
    let actor = match authorize_action(&state.admin_validator, &headers, action, Some(&site)).await
    {
        Ok(c) => c.sub,
        Err(rej) => return rej.into_response(),
    };
    if !body.is_object() {
        return bad_request("site config must be a JSON object");
    }
    match state
        .store
        .upsert_json(
            ConfigTable::SiteTelephonyConfig,
            &site,
            "default",
            &body,
            &actor,
        )
        .await
    {
        Ok(epoch) => ok_epoch(epoch),
        Err(e) => write_error(&e),
    }
}

/// `PUT /v1/templates/{kind}/{id}` — author/update a global template.
async fn put_template(
    State(state): State<Arc<AppState>>,
    Path((kind, id)): Path<(String, String)>,
    headers: HeaderMap,
    Json(mut body): Json<Value>,
) -> Response {
    let action = Action::new(Entity::Templates, Verb::Write);
    let actor = match authorize_action(&state.admin_validator, &headers, action, None).await {
        Ok(c) => c.sub,
        Err(rej) => return rej.into_response(),
    };
    let kind = match parse_kind(&kind) {
        Ok(k) => k,
        Err(r) => return r,
    };
    // Templates have no read surface, so a marker has nothing to restore:
    // drop it rather than materialize it into sites as a password.
    if kind == central_config_store::TemplateKind::TrunkGroup {
        redact::restore_passwords(&mut body, None);
    }
    match state.store.upsert_template(kind, &id, &body, &actor).await {
        Ok(()) => (StatusCode::OK, Json(json!({ "id": id }))).into_response(),
        Err(e) => write_error(&e),
    }
}

/// `DELETE /v1/templates/{kind}/{id}` — delete a template (tombstones its
/// materialized rows, leaves site overrides).
async fn delete_template(
    State(state): State<Arc<AppState>>,
    Path((kind, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Response {
    let action = Action::new(Entity::Templates, Verb::Write);
    if let Err(rej) = authorize_action(&state.admin_validator, &headers, action, None).await {
        return rej.into_response();
    }
    let kind = match parse_kind(&kind) {
        Ok(k) => k,
        Err(r) => return r,
    };
    match state.store.delete_template(kind, &id).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(e) => write_error(&e),
    }
}

/// `PUT /v1/templates/{kind}/{id}/sites/{site}` — assign a template to a
/// site in a rollout ring (body `{ "ring": N }`, default 0).
async fn assign_template(
    State(state): State<Arc<AppState>>,
    Path((kind, id, site)): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let action = Action::new(Entity::Templates, Verb::Write);
    if let Err(rej) = authorize_action(&state.admin_validator, &headers, action, None).await {
        return rej.into_response();
    }
    let kind = match parse_kind(&kind) {
        Ok(k) => k,
        Err(r) => return r,
    };
    let ring = body
        .get("ring")
        .and_then(serde_json::Value::as_i64)
        .and_then(|n| i32::try_from(n).ok())
        .unwrap_or(0);
    match state.store.assign_template(kind, &id, &site, ring).await {
        Ok(()) => (
            StatusCode::OK,
            Json(json!({ "site_code": site, "ring": ring })),
        )
            .into_response(),
        Err(e) => write_error(&e),
    }
}

/// `?ring=` ceiling for materialization; absent means ring 0 (canary only).
#[derive(Debug, Deserialize)]
struct MaterializeQuery {
    #[serde(default)]
    ring: i32,
}

/// `POST /v1/templates/{kind}/{id}/materialize?ring=N` — materialize the
/// template into assigned sites up to ring `N`, returning a per-site report.
async fn materialize_template(
    State(state): State<Arc<AppState>>,
    Path((kind, id)): Path<(String, String)>,
    Query(q): Query<MaterializeQuery>,
    headers: HeaderMap,
) -> Response {
    let action = Action::new(Entity::Templates, Verb::Write);
    if let Err(rej) = authorize_action(&state.admin_validator, &headers, action, None).await {
        return rej.into_response();
    }
    let kind = match parse_kind(&kind) {
        Ok(k) => k,
        Err(r) => return r,
    };
    match state.store.materialize_template(kind, &id, q.ring).await {
        Ok(report) => Json(report).into_response(),
        Err(e) => write_error(&e),
    }
}

#[cfg(test)]
#[allow(clippy::expect_used, clippy::unwrap_used, clippy::option_if_let_else)]
mod tests {
    //! End-to-end HTTP tests over the real router, store, and OIDC
    //! validator. The bearer tokens are minted with a fresh ES384 (P-384) key
    //! (no private material in the tree) and a static JWKS. Skipped
    //! unless `CENTRAL_STORE_TEST_DSN` (CREATE DATABASE rights) is set:
    //!
    //! ```sh
    //! CENTRAL_STORE_TEST_DSN=postgres://postgres@127.0.0.1:5432/postgres \
    //!     cargo test -p central-config-api
    //! ```

    use std::str::FromStr;
    use std::sync::Arc;
    use std::time::{Instant, SystemTime, UNIX_EPOCH};

    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use http_body_util::BodyExt;
    use jsonwebtoken::jwk::JwkSet;
    use jsonwebtoken::{EncodingKey, Header, encode};
    use proto_jwt::{JwksCache, Validator, ValidatorConfig};
    use serde_json::Value;
    use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
    use tower::ServiceExt;

    use central_config_store::CentralConfigStore;

    use super::*;
    use crate::state::{AppState, OPERATOR_SCOPE, SYNC_SCOPE};

    /// SR-39: operator reads redact secrets; marker writes keep them.
    mod secret_redaction;

    /// SR-40: every write is audited with the actor.
    mod write_audit;

    const TEST_KID: &str = "test-key-1";
    const TEST_ISSUER: &str = "https://idp.example.mil/realms/config";
    const TEST_AUDIENCE: &str = "usg-uc-config-sync";

    struct TestKey {
        encoding: EncodingKey,
        jwks: JwkSet,
    }

    /// Fresh ES384 (P-384) keypair, once per process.
    fn test_key() -> &'static TestKey {
        use aws_lc_rs::rand::SystemRandom;
        use aws_lc_rs::signature::{ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair as _};
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;

        static KEY: std::sync::OnceLock<TestKey> = std::sync::OnceLock::new();
        KEY.get_or_init(|| {
            let pkcs8 = EcdsaKeyPair::generate_pkcs8(
                &ECDSA_P384_SHA384_FIXED_SIGNING,
                &SystemRandom::new(),
            )
            .expect("generate key");
            let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, pkcs8.as_ref())
                .expect("parse key");
            let point = pair.public_key().as_ref();
            let jwks = serde_json::from_value(serde_json::json!({
                "keys": [{
                    "kty": "EC", "crv": "P-384", "kid": TEST_KID, "alg": "ES384", "use": "sig",
                    "x": URL_SAFE_NO_PAD.encode(&point[1..49]),
                    "y": URL_SAFE_NO_PAD.encode(&point[49..97]),
                }]
            }))
            .expect("jwks");
            TestKey {
                encoding: EncodingKey::from_ec_der(pkcs8.as_ref()),
                jwks,
            }
        })
    }

    fn now() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_secs()
    }

    /// Mint a token. Overridable bits let each test bend exactly one
    /// dimension (scope, site, audience, expiry).
    fn mint(site_code: Option<&str>, scope: &str, aud: &str, exp: u64) -> String {
        mint_full(site_code, scope, aud, exp, &[], &[])
    }

    /// Mint a token, additionally carrying ABAC `roles`/`sites` claims (for
    /// operator-surface tests). Empty slices omit the claims.
    fn mint_full(
        site_code: Option<&str>,
        scope: &str,
        aud: &str,
        exp: u64,
        roles: &[&str],
        sites: &[&str],
    ) -> String {
        let mut claims = serde_json::Map::new();
        claims.insert("sub".into(), "svc-sync".into());
        claims.insert("iss".into(), TEST_ISSUER.into());
        claims.insert("aud".into(), aud.into());
        claims.insert("scope".into(), scope.into());
        claims.insert("exp".into(), exp.into());
        if let Some(s) = site_code {
            claims.insert("site_code".into(), s.into());
        }
        if !roles.is_empty() {
            claims.insert("roles".into(), json!(roles));
        }
        if !sites.is_empty() {
            claims.insert("sites".into(), json!(sites));
        }
        let mut header = Header::new(jsonwebtoken::Algorithm::ES384);
        header.kid = Some(TEST_KID.to_string());
        encode(&header, &Value::Object(claims), &test_key().encoding).expect("encode token")
    }

    /// A valid token for `site` with the right scope/audience, far expiry.
    fn good_token(site: &str) -> String {
        mint(Some(site), SYNC_SCOPE, TEST_AUDIENCE, now() + 3600)
    }

    /// An operator token carrying the base operator scope plus ABAC
    /// `roles`/`sites` claims (the granular IAM-style path).
    fn operator_token(roles: &[&str], sites: &[&str]) -> String {
        mint_full(
            None,
            OPERATOR_SCOPE,
            TEST_AUDIENCE,
            now() + 3600,
            roles,
            sites,
        )
    }

    async fn scratch_store(admin: &str, name: &str) -> CentralConfigStore {
        let opts = PgConnectOptions::from_str(admin).expect("parse dsn");
        let admin_pool = PgPoolOptions::new()
            .max_connections(1)
            .connect_with(opts.clone())
            .await
            .expect("admin connect");
        sqlx::query(&format!("DROP DATABASE IF EXISTS {name} WITH (FORCE)"))
            .execute(&admin_pool)
            .await
            .expect("drop");
        sqlx::query(&format!("CREATE DATABASE {name}"))
            .execute(&admin_pool)
            .await
            .expect("create");
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect_with(opts.database(name))
            .await
            .expect("scratch connect");
        CentralConfigStore::from_pool(pool).await.expect("migrate")
    }

    /// Build the router over a scratch store seeded with one site + phone.
    async fn app(admin: &str, name: &str) -> Router {
        let store = scratch_store(admin, name).await;
        store
            .register_site("MUHJ", "MUHJ", "muhj.x", "UTC", "active")
            .await
            .expect("register");
        store
            .upsert_phone(
                "MUHJ",
                "p1",
                "aabbccddeeff",
                &serde_json::json!({"id": "p1"}),
                "op",
            )
            .await
            .expect("seed phone");
        app_with(store)
    }

    /// The router over `store`.
    fn app_with(store: CentralConfigStore) -> Router {
        let jwks = Arc::new(JwksCache::with_static(test_key().jwks.clone()));
        let validator_for = |scope: &'static str| {
            Arc::new(
                Validator::new(
                    Arc::clone(&jwks),
                    ValidatorConfig {
                        issuer: TEST_ISSUER.to_string(),
                        audiences: vec![TEST_AUDIENCE.to_string()],
                        required_scope: scope,
                        leeway_secs: 30,
                    },
                )
                .expect("validator config"),
            )
        };
        router(Arc::new(AppState {
            store,
            sync_validator: validator_for(SYNC_SCOPE),
            admin_validator: validator_for(OPERATOR_SCOPE),
            start_time: Instant::now(),
        }))
    }

    async fn send(app: &Router, uri: &str, auth: Option<&str>) -> (StatusCode, Value) {
        let mut req = Request::builder().uri(uri).method("GET");
        if let Some(token) = auth {
            req = req.header(header::AUTHORIZATION, format!("Bearer {token}"));
        }
        let resp = app
            .clone()
            .oneshot(req.body(Body::empty()).expect("req"))
            .await
            .expect("response");
        let status = resp.status();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json body")
        };
        (status, body)
    }

    /// Send a request with a method, optional JSON body, and bearer token.
    async fn send_req(
        app: &Router,
        method: &str,
        uri: &str,
        token: Option<&str>,
        body: Option<Value>,
    ) -> (StatusCode, Value) {
        let mut req = Request::builder().uri(uri).method(method);
        if let Some(t) = token {
            req = req.header(header::AUTHORIZATION, format!("Bearer {t}"));
        }
        let body = match body {
            Some(v) => {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(&v).expect("encode body"))
            }
            None => Body::empty(),
        };
        let resp = app
            .clone()
            .oneshot(req.body(body).expect("req"))
            .await
            .expect("response");
        let status = resp.status();
        let bytes = resp.into_body().collect().await.expect("body").to_bytes();
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).expect("json")
        };
        (status, body)
    }

    /// The `config-admin` OAuth scope (requested by the dashboard). It
    /// authorizes nothing by itself.
    const CONFIG_ADMIN_SCOPE: &str = "config-admin";

    /// A full-fleet operator token: role `fleet-admin` on sites `["*"]`,
    /// with the scopes the dashboard requests.
    fn admin_token() -> String {
        let scope = format!("{OPERATOR_SCOPE} {CONFIG_ADMIN_SCOPE}");
        mint_full(
            None,
            &scope,
            TEST_AUDIENCE,
            now() + 3600,
            &["fleet-admin"],
            &["*"],
        )
    }

    /// QA: a token whose only privilege is the `config-admin`
    /// scope (no roles, no sites) is denied on site and fleet resources.
    #[tokio::test]
    async fn scope_only_token_forbidden() {
        let Ok(admin) = std::env::var("CENTRAL_STORE_TEST_DSN") else {
            return;
        };
        let app = app(&admin, "cca_scope_only").await; // seeds MUHJ + phone p1
        let scope = format!("{OPERATOR_SCOPE} {CONFIG_ADMIN_SCOPE}");
        let tok = mint(None, &scope, TEST_AUDIENCE, now() + 3600);
        for (method, uri, body) in [
            ("GET", "/v1/sites/MUHJ/phones", None),
            (
                "POST",
                "/v1/sites/MUHJ/phones",
                Some(json!({"id": "p7", "mac_address": "77:77:77:77:77:77"})),
            ),
            (
                "POST",
                "/v1/sites",
                Some(json!({"site_code": "MSCO", "fqdn_base": "msco.x"})),
            ),
        ] {
            let (s, _) = send_req(&app, method, uri, Some(&tok), body).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{method} {uri} with scope only");
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn write_surface_authz_validation_and_epochs() {
        let Ok(admin) = std::env::var("CENTRAL_STORE_TEST_DSN") else {
            return;
        };
        let app = app(&admin, "cca_writes").await; // seeds site MUHJ + phone p1 (epoch 1)
        let admin_tok = admin_token();

        // A site sync token must NOT be able to write (wrong scope here).
        let (s, _) = send_req(
            &app,
            "POST",
            "/v1/sites/MUHJ/phones",
            Some(&good_token("MUHJ")),
            Some(json!({"id": "p9", "mac_address": "99:99:99:99:99:99"})),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "sync-scoped token cannot write");

        // No token → 401.
        let (s, _) = send_req(&app, "POST", "/v1/sites/MUHJ/phones", None, Some(json!({}))).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);

        // Operator upsert lands and bumps the epoch (seed was 1 → 2).
        let (s, b) = send_req(
            &app,
            "POST",
            "/v1/sites/MUHJ/phones",
            Some(&admin_tok),
            Some(json!({"id": "p2", "mac_address": "22:22:22:22:22:22"})),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b["epoch"], 2);

        // Missing required field → 400.
        let (s, _) = send_req(
            &app,
            "POST",
            "/v1/sites/MUHJ/phones",
            Some(&admin_tok),
            Some(json!({"mac_address": "33:33:33:33:33:33"})),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "phone id required");

        // Typed validation: a trunk group with no id fails the schema → 400.
        let (s, _) = send_req(
            &app,
            "POST",
            "/v1/sites/MUHJ/trunkgroups",
            Some(&admin_tok),
            Some(json!({"name": "no id here"})),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "trunk group must validate");

        // A valid trunk group stores and bumps the epoch (2 → 3).
        let (s, b) = send_req(
            &app,
            "POST",
            "/v1/sites/MUHJ/trunkgroups",
            Some(&admin_tok),
            Some(json!({"id": "us-domestic", "strategy": "priority", "trunks": []})),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b["epoch"], 3);

        // Register a brand-new site, then write into it.
        let (s, _) = send_req(
            &app,
            "POST",
            "/v1/sites",
            Some(&admin_tok),
            Some(json!({"site_code": "MPLS", "fqdn_base": "mpls.x"})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED);
        let (s, b) = send_req(
            &app,
            "POST",
            "/v1/sites/MPLS/dialplans",
            Some(&admin_tok),
            Some(json!({"id": "main", "entries": []})),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b["epoch"], 1, "new site's first write is epoch 1");

        // Writing to an unregistered site → 404.
        let (s, _) = send_req(
            &app,
            "POST",
            "/v1/sites/GHST/dialplans",
            Some(&admin_tok),
            Some(json!({"id": "main", "entries": []})),
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);

        // Delete the seeded phone (tombstone), epoch advances; re-delete 404s.
        let (s, _) = send_req(
            &app,
            "DELETE",
            "/v1/sites/MUHJ/phones/p1",
            Some(&admin_tok),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = send_req(
            &app,
            "DELETE",
            "/v1/sites/MUHJ/phones/p1",
            Some(&admin_tok),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND, "second delete finds no live row");

        // The writes are visible on the sync surface the agent pulls.
        let (s, b) = send(&app, "/v1/sync/MUHJ/snapshot", Some(&good_token("MUHJ"))).await;
        assert_eq!(s, StatusCode::OK);
        let tg = b["tables"]
            .as_array()
            .expect("tables")
            .iter()
            .find(|t| t["table"] == "trunk_groups")
            .expect("trunk_groups");
        assert_eq!(tg["rows"].as_array().expect("rows").len(), 1);

        // Template flow over HTTP: author → assign MPLS at ring 0 →
        // materialize → MPLS's dial_plans shard gets the materialized row.
        let (s, _) = send_req(
            &app,
            "PUT",
            "/v1/templates/dial_plan/baseline",
            Some(&admin_tok),
            Some(json!({"id": "baseline", "entries": []})),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = send_req(
            &app,
            "PUT",
            "/v1/templates/dial_plan/baseline/sites/MPLS",
            Some(&admin_tok),
            Some(json!({"ring": 0})),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, b) = send_req(
            &app,
            "POST",
            "/v1/templates/dial_plan/baseline/materialize?ring=0",
            Some(&admin_tok),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let applied = b["sites"]
            .as_array()
            .expect("sites")
            .iter()
            .any(|x| x["result"] == "applied" && x["site_code"] == "MPLS");
        assert!(applied, "MPLS materialized: {b}");

        // Invalid kind → 400.
        let (s, _) = send_req(
            &app,
            "PUT",
            "/v1/templates/bogus/x",
            Some(&admin_tok),
            Some(json!({"id": "x"})),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);

        // SBC routing entities: upsert a partition (200), unknown kind (400),
        // then delete it (200).
        let (s, _) = send_req(
            &app,
            "POST",
            "/v1/sites/MUHJ/routing/partitions",
            Some(&admin_tok),
            Some(json!({"id": "internal", "description": "on-net"})),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        let (s, _) = send_req(
            &app,
            "POST",
            "/v1/sites/MUHJ/routing/bogus",
            Some(&admin_tok),
            Some(json!({"id": "x"})),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        // A pattern the daemon would refuse is not stored.
        let (s, b) = send_req(
            &app,
            "POST",
            "/v1/sites/MUHJ/routing/route_patterns",
            Some(&admin_tok),
            Some(json!({"id": "p", "partition_id": "internal", "pattern": "9", "blocked": "true"})),
        )
        .await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(b["detail"], "blocked must be true or false");
        let (s, _) = send_req(
            &app,
            "DELETE",
            "/v1/sites/MUHJ/routing/partitions/internal",
            Some(&admin_tok),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);

        // Operator reads (the dashboard's GETs): list sites, list phones,
        // get one phone, and a get-miss → 404.
        let (s, b) = send_req(&app, "GET", "/v1/sites", Some(&admin_tok), None).await;
        assert_eq!(s, StatusCode::OK);
        let sites = b["sites"].as_array().expect("sites");
        assert!(sites.iter().any(|x| x["site_code"] == "MUHJ"));
        assert!(sites.iter().any(|x| x["site_code"] == "MPLS"));

        let (s, b) = send_req(&app, "GET", "/v1/sites/MUHJ/phones", Some(&admin_tok), None).await;
        assert_eq!(s, StatusCode::OK);
        let items = b["items"].as_array().expect("items");
        assert!(
            items.iter().any(|p| p["id"] == "p2"),
            "p1 was deleted, p2 listed: {b}"
        );

        let (s, b) = send_req(
            &app,
            "GET",
            "/v1/sites/MUHJ/phones/p2",
            Some(&admin_tok),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b["id"], "p2");

        let (s, _) = send_req(
            &app,
            "GET",
            "/v1/sites/MUHJ/phones/ghost",
            Some(&admin_tok),
            None,
        )
        .await;
        assert_eq!(s, StatusCode::NOT_FOUND);

        // A GET still requires the admin scope (a sync token is rejected).
        let (s, _) = send_req(
            &app,
            "GET",
            "/v1/sites/MUHJ/phones",
            Some(&good_token("MUHJ")),
            None,
        )
        .await;
        assert_eq!(
            s,
            StatusCode::FORBIDDEN,
            "config-sync token can't use the operator read surface"
        );
    }

    #[tokio::test]
    async fn authz_matrix_and_sync_responses() {
        let Ok(admin) = std::env::var("CENTRAL_STORE_TEST_DSN") else {
            return;
        };
        let app = app(&admin, "cca_authz").await;

        // Health needs no auth.
        let (s, _) = send(&app, "/healthz", None).await;
        assert_eq!(s, StatusCode::OK);

        // No token → 401.
        let (s, _) = send(&app, "/v1/sync/MUHJ/epoch", None).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);

        // Garbage token → 401.
        let (s, _) = send(&app, "/v1/sync/MUHJ/epoch", Some("not-a-jwt")).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);

        // Expired token (well past the validator's leeway) → 401.
        let expired = mint(Some("MUHJ"), SYNC_SCOPE, TEST_AUDIENCE, now() - 3600);
        let (s, _) = send(&app, "/v1/sync/MUHJ/epoch", Some(&expired)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);

        // Wrong scope → 403 insufficient_scope.
        let no_scope = mint(Some("MUHJ"), "openid", TEST_AUDIENCE, now() + 3600);
        let (s, b) = send(&app, "/v1/sync/MUHJ/epoch", Some(&no_scope)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(b["error"], "insufficient_scope");

        // Wrong audience → 401 (invalid token).
        let bad_aud = mint(Some("MUHJ"), SYNC_SCOPE, "some-other-api", now() + 3600);
        let (s, _) = send(&app, "/v1/sync/MUHJ/epoch", Some(&bad_aud)).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED);

        // Token for a different site → 403 wrong_site (the boundary).
        let (s, b) = send(&app, "/v1/sync/MUHJ/epoch", Some(&good_token("MPLS"))).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(b["error"], "wrong_site");

        // Token with no site_code claim → 403 wrong_site.
        let no_site = mint(None, SYNC_SCOPE, TEST_AUDIENCE, now() + 3600);
        let (s, b) = send(&app, "/v1/sync/MUHJ/epoch", Some(&no_site)).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(b["error"], "wrong_site");

        // Happy path: epoch.
        let token = good_token("MUHJ");
        let (s, b) = send(&app, "/v1/sync/MUHJ/epoch", Some(&token)).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b["epoch"], 1);

        // Delta from 0 → one change (the seeded phone).
        let (s, b) = send(&app, "/v1/sync/MUHJ/delta?since=0", Some(&token)).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b["kind"], "delta");
        assert_eq!(b["to"], 1);
        assert_eq!(b["changes"].as_array().expect("changes").len(), 1);

        // Delta with since ahead → must_snapshot directive.
        let (s, b) = send(&app, "/v1/sync/MUHJ/delta?since=999", Some(&token)).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b["kind"], "must_snapshot");
        assert_eq!(b["current"], 1);

        // Snapshot → the live phone.
        let (s, b) = send(&app, "/v1/sync/MUHJ/snapshot", Some(&token)).await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b["epoch"], 1);
        let phones = b["tables"]
            .as_array()
            .expect("tables")
            .iter()
            .find(|t| t["table"] == "phones")
            .expect("phones table");
        let rows = phones["rows"].as_array().expect("rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["id"], "p1");
        assert_eq!(rows[0]["payload"], serde_json::json!({"id": "p1"}));

        // A site that exists in auth but not the registry: token for a
        // never-registered site (auth passes on claim match, store 404s).
        let (s, b) = send(&app, "/v1/sync/GHST/epoch", Some(&good_token("GHST"))).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        assert_eq!(b["error"], "unknown_site");

        // Upload (DDIL reconcile): a site uploads a local edit to its OWN
        // shard with its config-sync token → adopted, epoch bumps.
        let upload = json!({ "changes": [
            { "table": "phones", "id": "p-edge", "op": "upsert",
              "payload": { "id": "p-edge", "mac_address": "ab:cd:ef:00:11:22" } }
        ]});
        let (s, b) = send_req(
            &app,
            "POST",
            "/v1/sync/MUHJ/upload",
            Some(&good_token("MUHJ")),
            Some(upload.clone()),
        )
        .await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(b["applied"], 1);

        // The uploaded row is now served on the snapshot.
        let (_, b) = send(&app, "/v1/sync/MUHJ/snapshot", Some(&good_token("MUHJ"))).await;
        let has_edge = b["tables"].as_array().expect("tables").iter().any(|t| {
            t["table"] == "phones"
                && t["rows"]
                    .as_array()
                    .is_some_and(|r| r.iter().any(|x| x["id"] == "p-edge"))
        });
        assert!(has_edge, "uploaded phone present: {b}");

        // A token for another site cannot upload into MUHJ's shard.
        let (s, _) = send_req(
            &app,
            "POST",
            "/v1/sync/MUHJ/upload",
            Some(&good_token("MPLS")),
            Some(upload),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "cross-site upload rejected");
    }

    /// End-to-end over the real HTTP wire: boot the router on a port and
    /// drive it with the *actual* sync-agent client (`CentralClient` +
    /// `reconcile`), not the in-process router. Exercises reqwest GET/POST,
    /// JSON (de)serialization across the boundary, bearer headers, the
    /// pull (snapshot + delta) and the DDIL upload — the seams the other
    /// tests only reach in-process.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn http_wire_pull_and_ddil_upload() {
        let Ok(admin) = std::env::var("CENTRAL_STORE_TEST_DSN") else {
            return;
        };

        // Central store behind the booted API.
        let central = scratch_store(&admin, "cca_wire_central").await;
        central
            .register_site("MUHJ", "MUHJ", "muhj.x", "UTC", "active")
            .await
            .expect("register");
        central
            .upsert_phone(
                "MUHJ",
                "p1",
                "aaaaaaaaaaaa",
                &json!({"id": "p1", "mac_address": "aa:aa:aa:aa:aa:aa"}),
                "op",
            )
            .await
            .expect("seed p1");

        // Boot the real router on an ephemeral port.
        let jwks = Arc::new(JwksCache::with_static(test_key().jwks.clone()));
        let validator_for = |scope: &'static str| {
            Arc::new(
                Validator::new(
                    Arc::clone(&jwks),
                    ValidatorConfig {
                        issuer: TEST_ISSUER.to_string(),
                        audiences: vec![TEST_AUDIENCE.to_string()],
                        required_scope: scope,
                        leeway_secs: 30,
                    },
                )
                .expect("validator config"),
            )
        };
        let app = router(Arc::new(AppState {
            store: central.clone(),
            sync_validator: validator_for(SYNC_SCOPE),
            admin_validator: validator_for(OPERATOR_SCOPE),
            start_time: Instant::now(),
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base_url = format!("http://{addr}");
        let base_url_ops = base_url.clone();

        // The real sync-agent client over real HTTP, with a static token.
        let client = sbc_config_sync::CentralClient::new(
            sbc_config_sync::build_http_client().expect("http client"),
            base_url,
            sbc_config_sync::Auth::Static(good_token("MUHJ")),
        );

        // A real site-local DB with the SBC schema for the agent to apply into.
        let local = {
            let opts = PgConnectOptions::from_str(&admin).expect("dsn");
            let admin_pool = PgPoolOptions::new()
                .max_connections(1)
                .connect_with(opts.clone())
                .await
                .expect("admin");
            sqlx::query("DROP DATABASE IF EXISTS cca_wire_local WITH (FORCE)")
                .execute(&admin_pool)
                .await
                .expect("drop");
            sqlx::query("CREATE DATABASE cca_wire_local")
                .execute(&admin_pool)
                .await
                .expect("create");
            PgPoolOptions::new()
                .max_connections(5)
                .connect_with(opts.database("cca_wire_local"))
                .await
                .expect("local connect")
        };
        sbc_config_store::ensure_schema(&local)
            .await
            .expect("local schema");

        // First reconcile over HTTP: never-synced → snapshot pull.
        let outcome =
            sbc_config_sync::reconcile(&local, &client, &sbc_config_sync::NoopRefresher, "MUHJ")
                .await
                .expect("reconcile over http");
        assert!(
            matches!(outcome, sbc_config_sync::Outcome::Snapshotted { .. }),
            "got {outcome:?}"
        );
        let n: i64 =
            sqlx::query_scalar("SELECT count(*) FROM phones WHERE id = 'p1' AND NOT deleted")
                .fetch_one(&local)
                .await
                .expect("count");
        assert_eq!(n, 1, "snapshot pulled the phone over HTTP");

        // Central adds a phone → delta pull over HTTP.
        central
            .upsert_phone(
                "MUHJ",
                "p2",
                "bbbbbbbbbbbb",
                &json!({"id": "p2", "mac_address": "bb:bb:bb:bb:bb:bb"}),
                "op",
            )
            .await
            .expect("p2");
        sbc_config_sync::reconcile(&local, &client, &sbc_config_sync::NoopRefresher, "MUHJ")
            .await
            .expect("delta over http");
        let n: i64 = sqlx::query_scalar("SELECT count(*) FROM phones WHERE NOT deleted")
            .fetch_one(&local)
            .await
            .expect("count");
        assert_eq!(n, 2, "delta pulled p2 over HTTP");

        // DDIL: a local edit, then reconcile uploads it over HTTP and
        // central adopts it (local wins).
        sqlx::query(
            "INSERT INTO phones (id, mac_normalized, data, updated_by) VALUES ($1,$2,$3,'local')",
        )
        .bind("p-edge")
        .bind("cccccccccccc")
        .bind(json!({"id":"p-edge","mac_address":"cc:cc:cc:cc:cc:cc"}))
        .execute(&local)
        .await
        .expect("local edit");
        sbc_config_sync::reconcile(&local, &client, &sbc_config_sync::NoopRefresher, "MUHJ")
            .await
            .expect("upload over http");
        // The edit reached central through POST /upload.
        let snap = central.snapshot("MUHJ").await.expect("central snapshot");
        let has_edge = snap
            .tables
            .iter()
            .find(|t| t.table == ConfigTable::Phones)
            .is_some_and(|t| t.rows.iter().any(|r| r.id == "p-edge"));
        assert!(has_edge, "local edit uploaded to central over HTTP");

        // SR-39: an operator GET-then-POST round trip over HTTP (redacted
        // read, marker write-back) leaves the real line secret in central
        // and in the site table the agent pulls into.
        // Test fixture, built at run time so it is not a credential literal.
        let line_secret = ["wire", "line", "secret"].join("-");
        central
            .upsert_phone(
                "MUHJ",
                "p-sec",
                "dddddddddddd",
                &json!({"id": "p-sec", "mac_address": "dd:dd:dd:dd:dd:dd",
                        "lines": [{"index": 1, "sip_password": line_secret}]}),
                "op",
            )
            .await
            .expect("p-sec");
        let http = crate::state::build_jwks_http_client(None).expect("http client");
        let op = operator_token(&["config-admin"], &["MUHJ"]);
        let got: Value = http
            .get(format!("{base_url_ops}/v1/sites/MUHJ/phones/p-sec"))
            .bearer_auth(&op)
            .send()
            .await
            .expect("operator GET")
            .json()
            .await
            .expect("GET json");
        assert_eq!(got["lines"][0]["sip_password"], "***REDACTED***", "{got}");
        let status = http
            .post(format!("{base_url_ops}/v1/sites/MUHJ/phones"))
            .bearer_auth(&op)
            .json(&got)
            .send()
            .await
            .expect("operator POST")
            .status();
        assert_eq!(status, reqwest::StatusCode::OK);
        sbc_config_sync::reconcile(&local, &client, &sbc_config_sync::NoopRefresher, "MUHJ")
            .await
            .expect("pull after round trip");
        let site_pw: Option<String> = sqlx::query_scalar(
            "SELECT data->'lines'->0->>'sip_password' FROM phones WHERE id = 'p-sec' AND NOT deleted",
        )
        .fetch_one(&local)
        .await
        .expect("site row");
        assert_eq!(site_pw.as_deref(), Some(line_secret.as_str()));
    }

    /// ABAC over the operator surface: roles decide the action, the `sites`
    /// allowlist decides where, and fleet-level entities need the `*` grant.
    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn abac_roles_and_site_scope() {
        let Ok(admin) = std::env::var("CENTRAL_STORE_TEST_DSN") else {
            return;
        };
        let app = app(&admin, "cca_abac").await; // seeds MUHJ + phone p1

        // Unique MAC per id (MACs are unique within a site's shard).
        let phone = |id: &str| {
            let h = id.bytes().fold(0u16, |a, b| a.wrapping_add(u16::from(b)));
            json!({"id": id,
                "mac_address": format!("12:34:56:78:{:02x}:{:02x}", (h >> 8) & 0xff, h & 0xff)})
        };
        let dialplan = |id: &str| json!({"id": id, "entries": []});

        // fleet-admin role: writes anywhere + registers sites.
        let fleet = operator_token(&["fleet-admin"], &["*"]);
        let (s, _) = send_req(
            &app,
            "POST",
            "/v1/sites/MUHJ/phones",
            Some(&fleet),
            Some(phone("p-fleet")),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "fleet-admin writes MUHJ");
        let (s, _) = send_req(
            &app,
            "POST",
            "/v1/sites",
            Some(&fleet),
            Some(json!({"site_code": "MPLS", "fqdn_base": "mpls.x"})),
        )
        .await;
        assert_eq!(s, StatusCode::CREATED, "fleet-admin registers a site");

        // site-admin scoped to MUHJ: writes its own site, denied elsewhere
        // and denied the fleet-level site registry.
        let muhj_admin = operator_token(&["site-admin"], &["MUHJ"]);
        let (s, _) = send_req(
            &app,
            "POST",
            "/v1/sites/MUHJ/phones",
            Some(&muhj_admin),
            Some(phone("p-muhj")),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "site-admin writes its own site");
        let (s, b) = send_req(
            &app,
            "POST",
            "/v1/sites/MPLS/phones",
            Some(&muhj_admin),
            Some(phone("p-x")),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::FORBIDDEN,
            "site-admin can't touch another site"
        );
        assert_eq!(b["error"], "forbidden");
        let (s, _) = send_req(
            &app,
            "POST",
            "/v1/sites",
            Some(&muhj_admin),
            Some(json!({"site_code": "ZZZZ", "fqdn_base": "z.x"})),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "site-admin is not a fleet admin");

        // auditor scoped to MUHJ: reads MUHJ, can't write, can't read another
        // site (not in allowlist).
        let auditor = operator_token(&["auditor"], &["MUHJ"]);
        let (s, _) = send_req(&app, "GET", "/v1/sites/MUHJ/phones", Some(&auditor), None).await;
        assert_eq!(s, StatusCode::OK, "auditor reads its site");
        let (s, _) = send_req(
            &app,
            "POST",
            "/v1/sites/MUHJ/phones",
            Some(&auditor),
            Some(phone("p-nope")),
        )
        .await;
        assert_eq!(s, StatusCode::FORBIDDEN, "auditor cannot write");
        let (s, _) = send_req(&app, "GET", "/v1/sites/MPLS/phones", Some(&auditor), None).await;
        assert_eq!(
            s,
            StatusCode::FORBIDDEN,
            "auditor can't read outside its allowlist"
        );

        // phones-admin: phones yes, dial plans no (entity-scoped role).
        let phones_admin = operator_token(&["phones-admin"], &["MUHJ"]);
        let (s, _) = send_req(
            &app,
            "POST",
            "/v1/sites/MUHJ/phones",
            Some(&phones_admin),
            Some(phone("p-pa")),
        )
        .await;
        assert_eq!(s, StatusCode::OK, "phones-admin writes phones");
        let (s, _) = send_req(
            &app,
            "POST",
            "/v1/sites/MUHJ/dialplans",
            Some(&phones_admin),
            Some(dialplan("dp1")),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::FORBIDDEN,
            "phones-admin can't touch dial plans"
        );

        // Raw IAM-style role pattern emitted by the IdP: `dialplans:write`.
        let dp_writer = operator_token(&["dialplans:write"], &["MUHJ"]);
        let (s, _) = send_req(
            &app,
            "POST",
            "/v1/sites/MUHJ/dialplans",
            Some(&dp_writer),
            Some(dialplan("dp2")),
        )
        .await;
        assert_eq!(
            s,
            StatusCode::OK,
            "raw dialplans:write pattern grants the write"
        );

        // Operator scope but no roles/sites → reaches the API, denied every
        // action.
        let bare = operator_token(&[], &[]);
        let (s, b) = send_req(&app, "GET", "/v1/sites/MUHJ/phones", Some(&bare), None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(b["error"], "forbidden");

        // Roles but missing the base operator scope → rejected at the gate
        // (insufficient_scope), before ABAC even runs.
        let no_scope = mint_full(
            None,
            "openid",
            TEST_AUDIENCE,
            now() + 3600,
            &["fleet-admin"],
            &["*"],
        );
        let (s, b) = send_req(&app, "GET", "/v1/sites/MUHJ/phones", Some(&no_scope), None).await;
        assert_eq!(s, StatusCode::FORBIDDEN);
        assert_eq!(b["error"], "insufficient_scope");
    }
}

#[cfg(test)]
mod trunk_policy_tests {
    use super::{audit_trunk_group_change, trunk_group_policy_rejection};
    use axum::http::StatusCode;
    use serde_json::json;

    // POA&M-48 (SC-8): central bodies get the same require_tls checks.
    #[test]
    fn require_tls_policy_status_codes() {
        let status = |b: serde_json::Value| trunk_group_policy_rejection(&b).map(|r| r.status());
        assert_eq!(status(json!({"id": "g", "trunks": []})), None);
        assert_eq!(
            status(json!({"id": "g", "require_tls": "yes"})),
            Some(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            status(json!({"id": "g", "require_tls": true, "trunks": []})),
            Some(StatusCode::UNPROCESSABLE_ENTITY)
        );
        assert_eq!(
            status(json!({"id": "g", "require_tls": true,
                "trunks": [{"id": "t", "host": "h", "protocol": "udp"}]})),
            Some(StatusCode::UNPROCESSABLE_ENTITY)
        );
        assert_eq!(
            status(json!({"id": "g", "require_tls": true,
                "trunks": [{"id": "t", "host": "h", "protocol": "tls"}]})),
            None
        );
    }

    // SEC-003 / NIST-001: require_tls / protocol changes are audited.
    #[test]
    fn transport_change_is_audited() {
        let capture = uc_audit::capture::start();
        let new = json!({"id": "g", "require_tls": true,
            "trunks": [{"id": "t", "host": "h", "protocol": "tls"}]});
        audit_trunk_group_change("op1", "SITE", "g", None, Some(&new));
        audit_trunk_group_change("op1", "SITE", "g", Some(&new), Some(&new));
        let changes: Vec<_> = capture
            .events()
            .into_iter()
            .filter_map(|e| match e {
                uc_audit::AuditEvent::ConfigurationChange(c) => Some(c),
                _ => None,
            })
            .collect();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].admin, "op1");
        assert_eq!(
            changes[0].description,
            "site=SITE trunk_group=g require_tls=false->true trunk_protocols=[t:-->tls] outcome=success"
        );
    }

    // SEC-005: deleting a group is audited with new = None.
    #[test]
    fn trunk_group_delete_is_audited() {
        let capture = uc_audit::capture::start();
        let old = json!({"id": "g", "require_tls": true,
            "trunks": [{"id": "t", "host": "h", "protocol": "tls"}]});
        audit_trunk_group_change("op2", "SITE", "g", Some(&old), None);
        // Deleting an absent group has nothing to report.
        audit_trunk_group_change("op2", "SITE", "g", None, None);
        let changes: Vec<_> = capture
            .events()
            .into_iter()
            .filter_map(|e| match e {
                uc_audit::AuditEvent::ConfigurationChange(c) => Some(c),
                _ => None,
            })
            .collect();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0].admin, "op2");
        assert_eq!(
            changes[0].description,
            "site=SITE trunk_group=g require_tls=true->false trunk_protocols=[t:tls->-] outcome=success"
        );
    }
}
#[cfg(test)]
mod routing_rejection_tests {
    use super::*;

    /// The rules are tested in `sbc_config_store::route_policy`; this is
    /// the mapping of tables to them, without a database.
    #[test]
    fn routing_documents_are_checked_by_their_table() {
        for (table, bad) in [
            (ConfigTable::SbcPartitions, json!({"id": ""})),
            (
                ConfigTable::SbcCallingSearchSpaces,
                json!({"id": "c", "partitions": "pt"}),
            ),
            (
                ConfigTable::SbcRoutePatterns,
                json!({"id": "p", "partition_id": "pt", "pattern": ""}),
            ),
            (
                ConfigTable::SbcRouteLists,
                json!({"id": "l", "members": {}}),
            ),
        ] {
            let refused = routing_rejection(table, &bad).map(|r| r.status());
            assert_eq!(refused, Some(StatusCode::BAD_REQUEST), "{}", table.name());
            // Other tables have their own checks.
            assert!(routing_rejection(ConfigTable::TrunkGroups, &bad).is_none());
        }
        let good = json!({"id": "p", "partition_id": "pt", "pattern": "9", "blocked": true});
        assert!(routing_rejection(ConfigTable::SbcRoutePatterns, &good).is_none());
    }

    fn upload(
        id: &str,
        op: central_config_store::ChangeOp,
        body: Value,
    ) -> central_config_store::UploadChange {
        central_config_store::UploadChange {
            table: ConfigTable::SbcRoutePatterns,
            id: id.to_string(),
            op,
            payload: Some(body),
            origin_actor: None,
        }
    }

    /// An uploaded row the SBC would refuse, or one stored under another id
    /// than its own, is named and audited as failed although it is stored.
    #[test]
    fn a_bad_uploaded_routing_row_is_found_and_audited_as_failed() {
        use central_config_store::ChangeOp::{Delete, Upsert};
        let row = |id: &str, blocked: Value| json!({"id": id, "partition_id": "pt", "pattern": "1900", "blocked": blocked});
        let actor = sbc_http_util::mgmt_audit::Actor {
            id: "site:test".to_string(),
            issuer: None,
            display: None,
            source_ip: None,
        };
        for (change, bad) in [
            (upload("p", Upsert, row("p", json!(true))), false),
            (upload("p", Upsert, row("p", json!("true"))), true),
            (upload("p", Upsert, row("q", json!(true))), true),
            (upload("p", Delete, row("p", json!("true"))), false),
        ] {
            let problem = upload_problem(&change);
            assert_eq!(problem.is_some(), bad, "{change:?}");
            let capture = uc_audit::capture::start();
            audit_upload_change(&actor, "SITE", &change, &Ok(1), bad);
            let record = format!("{:?}", capture.events());
            assert_eq!(record.contains("outcome=failed"), bad, "{record}");
            assert_eq!(record.contains("reason=invalid"), bad, "{record}");
        }
    }
}
