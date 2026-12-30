//! The routing writes against in-memory stores and a daemon on a loopback
//! socket, so no database is needed.
//!
//! ## NIST 800-53 Rev5: SI-10, SI-11, AU-3

#![allow(clippy::unwrap_used, reason = "tests")]

use std::time::Duration;

use sbc_config_store::memory::MemoryTables;
use sbc_config_store::{
    PostgresCallingSearchSpaceStore, PostgresPartitionStore, PostgresRouteListStore,
};
use sbc_grpc_api::prelude::{SbcSyncService, SbcSyncServiceServer, SyncSbcResponse};
use sbc_http_util::mgmt_audit::Outcome;
use serde_json::{Value, json};
use tonic::{Code, Request, Status};

use super::*;

async fn body_of(resp: Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 4096).await.unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

/// What the stub daemon does with a sync.
#[derive(Debug, Clone)]
enum Daemon {
    Answers(bool, &'static str),
    Fails(Code, &'static str),
    /// Never answers.
    Hangs,
}

impl Daemon {
    async fn answer(&self) -> Result<tonic::Response<SyncSbcResponse>, Status> {
        match self {
            Self::Answers(synced, message) => Ok(tonic::Response::new(SyncSbcResponse {
                synced: *synced,
                message: (*message).to_string(),
            })),
            Self::Fails(code, message) => Err(Status::new(*code, *message)),
            Self::Hangs => std::future::pending().await,
        }
    }

    /// A client of this daemon, with a short deadline.
    fn client(self) -> SbcSyncServiceClient<Channel> {
        let any = (std::net::Ipv4Addr::LOCALHOST, 0).into();
        let incoming = tonic::transport::server::TcpIncoming::bind(any).unwrap();
        let addr = incoming.local_addr().unwrap();
        tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(SbcSyncServiceServer::new(self))
                .serve_with_incoming(incoming),
        );
        client(addr)
    }
}

fn client(addr: std::net::SocketAddr) -> SbcSyncServiceClient<Channel> {
    let endpoint = Channel::from_shared(format!("http://{addr}")).unwrap();
    SbcSyncServiceClient::new(endpoint.timeout(Duration::from_millis(500)).connect_lazy())
}

macro_rules! stub_rpcs {
    ($($name:ident($request:ident);)*) => {
        #[tonic::async_trait]
        impl SbcSyncService for Daemon {
            $(async fn $name(
                &self,
                _request: Request<sbc_grpc_api::prelude::$request>,
            ) -> Result<tonic::Response<SyncSbcResponse>, Status> {
                self.answer().await
            })*
        }
    };
}
stub_rpcs! {
    sync_partition(SyncPartitionRequest);
    remove_partition(RemovePartitionRequest);
    sync_calling_search_space(SyncCallingSearchSpaceRequest);
    remove_calling_search_space(RemoveCallingSearchSpaceRequest);
    sync_route_pattern(SyncRoutePatternRequest);
    remove_route_pattern(RemoveRoutePatternRequest);
    sync_route_list(SyncRouteListRequest);
    remove_route_list(RemoveRouteListRequest);
}

fn block() -> Value {
    json!({"id": "p", "partition_id": "pt", "pattern": "1900", "blocked": true})
}

/// Stores [`block`] with `daemon` behind it: the audit outcome and the body.
async fn store_with(daemon: SbcSyncServiceClient<Channel>) -> (Outcome, Value) {
    let store = PostgresRoutePatternStore::in_memory(&MemoryTables::default()).unwrap();
    let resp =
        store_route_pattern(&store, daemon, "p", &block(), "admin", StatusCode::CREATED).await;
    assert_eq!(resp.status(), StatusCode::CREATED);
    assert_eq!(store.list().await.unwrap().len(), 1);
    (outcome_of(&resp), body_of(resp).await)
}

#[tokio::test]
async fn a_pattern_is_applied_only_when_the_daemon_says_so() {
    let (outcome, body) = store_with(Daemon::Answers(true, "").client()).await;
    assert_eq!(outcome, Outcome::Ok);
    assert_eq!(body, json!({"success": true, "id": "p", "applied": true}));

    for (daemon, reason, message) in [
        (
            Daemon::Answers(false, "not in force"),
            "rejected",
            "not in force",
        ),
        (
            Daemon::Fails(Code::InvalidArgument, "blocked must be true or false"),
            "invalid",
            "blocked must be true or false",
        ),
    ] {
        let (outcome, body) = store_with(daemon.client()).await;
        assert_eq!(outcome, Outcome::Failed(reason));
        assert_eq!(body["applied"], false);
        assert_eq!(body["message"], message);
    }
}

/// The daemon may or may not have applied it, so the answer claims neither.
#[tokio::test]
async fn an_unknown_outcome_is_not_confirmed() {
    for daemon in [
        Daemon::Hangs,
        Daemon::Fails(Code::DeadlineExceeded, "internal detail"),
        Daemon::Fails(Code::Cancelled, "internal detail"),
        Daemon::Fails(Code::Unknown, "internal detail"),
        Daemon::Fails(Code::ResourceExhausted, "internal detail"),
    ] {
        let name = format!("{daemon:?}");
        let (outcome, body) = store_with(daemon.client()).await;
        assert_eq!(outcome, Outcome::Failed("not_confirmed"), "{name}");
        assert_eq!(body["applied"], false, "{name}");
        let message = body["message"].as_str().unwrap();
        assert!(message.contains("did not confirm"), "{name}: {message}");
    }
}

/// Stored, not applied yet, and not a failed change.
#[tokio::test]
async fn an_unreachable_daemon_is_not_a_failed_change() {
    // A port that was just free, with nobody listening on it.
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = free.local_addr().unwrap();
    drop(free);
    let (outcome, body) = store_with(client(addr)).await;
    assert_eq!(outcome, Outcome::Ok);
    assert_eq!(body["applied"], false);
    let message = body["message"].as_str().unwrap();
    assert!(message.contains("could not be reached"), "{message}");
}

/// Only what is said about the row itself reaches the client.
#[tokio::test]
async fn internal_errors_are_not_passed_to_the_client() {
    for code in [Code::Internal, Code::FailedPrecondition] {
        let daemon = Daemon::Fails(code, "internal detail").client();
        let (outcome, body) = store_with(daemon).await;
        assert!(matches!(outcome, Outcome::Failed(_)), "{code:?}");
        assert!(!body.to_string().contains("internal detail"), "{body}");
    }

    let tables = MemoryTables::default();
    let store = PostgresRoutePatternStore::in_memory(&tables).unwrap();
    let daemon = Daemon::Answers(true, "").client();
    tables.set_unavailable(true);
    let resp = store_route_pattern(&store, daemon, "p", &block(), "admin", StatusCode::OK).await;
    assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);
    let body = body_of(resp).await;
    assert_eq!(body["error"], "failed to persist changes");
}

/// The rules are tested in `sbc_config_store::route_policy`; this is their
/// answer on this API, and that such a document is not stored.
#[tokio::test]
async fn a_document_the_daemon_would_refuse_is_a_400_and_not_stored() {
    let tables = MemoryTables::default();
    let partitions = PostgresPartitionStore::in_memory(&tables).unwrap();
    let css = PostgresCallingSearchSpaceStore::in_memory(&tables).unwrap();
    let patterns = PostgresRoutePatternStore::in_memory(&tables).unwrap();
    let lists = PostgresRouteListStore::in_memory(&tables).unwrap();

    let bad = json!({"id": 5});
    let write = partitions.upsert("x", &bad, "admin");
    let partition = save(RoutePolicyKind::Partition, "x", &bad, write).await;
    let bad = json!({"id": "c", "partitions": "pt"});
    let write = css.upsert("c", &bad, "admin");
    let space = save(RoutePolicyKind::CallingSearchSpace, "c", &bad, write).await;
    let bad = json!({"id": "l", "members": [{"priority": 1}]});
    let write = lists.upsert("l", &bad, "admin");
    let list = save(RoutePolicyKind::RouteList, "l", &bad, write).await;
    for answer in [partition, space, list] {
        let (status, Json(body)) = answer.unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["success"], false);
        assert!(body["error"].is_string(), "{body}");
    }

    let mut bad = block();
    bad["blocked"] = "true".into();
    let daemon = Daemon::Answers(true, "").client();
    let resp = store_route_pattern(&patterns, daemon, "p", &bad, "admin", StatusCode::OK).await;
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    assert_eq!(outcome_of(&resp), Outcome::Failed("invalid"));

    assert_eq!(partitions.list().await.unwrap().len(), 0);
    assert_eq!(css.list().await.unwrap().len(), 0);
    assert_eq!(patterns.list().await.unwrap().len(), 0);
    assert_eq!(lists.list().await.unwrap().len(), 0);
}
