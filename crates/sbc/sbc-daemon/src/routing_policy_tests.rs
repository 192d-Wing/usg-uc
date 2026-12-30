//! Load, sync and removal of the routing policy, over in-memory stores. The
//! retry and the other parts of the saved configuration are in
//! `saved_config_tests.rs`.

use super::*;
use std::path::PathBuf;
use std::sync::Arc;

use crate::config_stores::{ConfigStores, Database};
use crate::saved_config::load_at_start;
use crate::server::ServerStats;
use crate::shutdown::ShutdownSignal;
use crate::sip_stack::{SipStack, SipStackConfig};
use sbc_config_store::memory::MemoryTables;
use serde_json::json;
use uc_metrics::SbcMetrics;

pub struct Fixture {
    pub state: Arc<AppState>,
    pub tables: MemoryTables,
    pub signal: ShutdownSignal,
    /// Path of the seed file; there is none unless a test writes it.
    pub seed: PathBuf,
    _dir: tempfile::TempDir,
}

/// A state with a SIP stack as built without a `[routing]` section; its
/// stores are over `tables` when `connected`.
pub fn fixture(connected: bool) -> Fixture {
    let tables = MemoryTables::default();
    let mut stack = SipStack::new(SipStackConfig::default());
    let routing = sbc_config::RoutingConfig {
        default_trunk_group: String::new(),
        ..sbc_config::RoutingConfig::default()
    };
    stack.init_router_from_config(&routing, &[], &[]);
    let mut state = AppState::new(SbcMetrics::standard(), Arc::new(ServerStats::default()));
    state.sip_stack = Some(Arc::new(stack));
    if connected {
        state.set_config_stores(ConfigStores::in_memory(&tables).unwrap());
    }
    let dir = tempfile::tempdir().unwrap();
    Fixture {
        state: Arc::new(state),
        tables,
        signal: ShutdownSignal::new(),
        seed: dir.path().join("seed.json"),
        _dir: dir,
    }
}

impl Fixture {
    pub fn stack(&self) -> &SipStack {
        self.state.sip_stack.as_deref().unwrap()
    }

    pub fn stores(&self) -> &RoutingStores {
        &self.state.config_stores().unwrap().routing
    }

    pub async fn save_block(&self, id: &str, prefix: &str) {
        let row = block(id, prefix);
        self.stores()
            .route_patterns
            .upsert(id, &row, "test")
            .await
            .unwrap();
    }

    pub async fn start(&self) -> Option<tokio::task::JoinHandle<()>> {
        load_at_start(&self.state, Database::None, &self.seed, &self.signal).await
    }

    /// Syncs a document whose row has the id of its body.
    async fn sync(&self, kind: RoutePolicyKind, body: &Value) -> Result<(), RoutePolicyError> {
        apply(&self.state, kind, id_of(body), body.clone()).await
    }

    /// Whether a call without a CSS to `digits` is blocked.
    pub async fn blocks(&self, digits: &str) -> bool {
        let router = self.state.sbc_router().unwrap().read().await;
        router.route(digits, None).is_blocked()
    }
}

pub fn block(id: &str, prefix: &str) -> Value {
    json!({
        "id": id, "partition_id": "pt", "pattern": prefix,
        "pattern_type": "prefix", "blocked": true,
    })
}

/// A block whose pattern cannot be read in any way.
fn broken_block(id: &str) -> Value {
    json!({
        "id": id, "partition_id": "pt", "pattern": 7,
        "pattern_type": "prefix", "blocked": true,
    })
}

/// Policy names and grants of the audited decisions.
pub fn policies(capture: &uc_audit::capture::CaptureGuard) -> Vec<(String, bool)> {
    let decision = |e| match e {
        uc_audit::AuditEvent::AuthorizationDecision(d) => Some((d.policy, d.granted)),
        _ => None,
    };
    capture.events().into_iter().filter_map(decision).collect()
}

#[tokio::test]
async fn saved_blocks_are_in_force_after_start() {
    let f = fixture(true);
    f.save_block("rp-1", "1900").await;
    assert!(f.start().await.is_none());
    assert!(f.stack().route_policy_loaded());
    assert!(f.blocks("19005550100").await);
    assert!(!f.blocks("12025550100").await);
    assert_eq!(metric_values(&f.state), Some([1, 1, 0, 0, 0]));
}

#[tokio::test]
async fn without_a_database_the_seed_is_the_policy() {
    let f = fixture(false);
    let doc = json!({
        "partitions": [{"id": "pt", "name": "Pt"}],
        "calling_search_spaces": [{"id": "css", "name": "Css", "partitions": ["pt"]}],
        "route_lists": [{"id": "rl", "name": "Rl", "members": [], "route_groups": []}],
        // Two of them have no usable id, and both count.
        "route_patterns": [
            block("rp-1", "1900"), broken_block("rp-2"), broken_block(""), broken_block(""),
        ],
    });
    std::fs::write(&f.seed, doc.to_string()).unwrap();
    assert!(f.start().await.is_none());
    assert!(f.stack().route_policy_loaded());
    assert!(f.blocks("19005550100").await);
    let unenforceable = metric_values(&f.state).unwrap()[2];
    assert_eq!(unenforceable, 3);
}

/// A malformed block never means "allowed": it is installed as a block when
/// its pattern is usable, leaves the previous block in force, or is counted
/// and reported. It is refused in every case.
#[tokio::test]
async fn a_malformed_block_is_never_dropped_silently() {
    let f = fixture(true);
    let apply_pattern = async |body: Value| f.sync(RoutePolicyKind::RoutePattern, &body).await;
    let mut usable = block("rp-1", "1900");
    usable["priority"] = json!("high");
    let capture = uc_audit::capture::start();
    assert!(apply_pattern(usable).await.is_err());
    assert!(f.blocks("19005550100").await, "salvaged");

    assert!(apply_pattern(broken_block("rp-1")).await.is_err());
    assert!(f.blocks("19005550100").await, "previous block kept");
    assert_eq!(f.state.routing_policy.unenforceable_blocks(), 0);

    assert!(apply_pattern(broken_block("rp-2")).await.is_err());
    assert_eq!(f.state.routing_policy.unenforceable_blocks(), 1);
    let rejected = policies(&capture)
        .iter()
        .filter(|(p, granted)| p == "route-policy-rejected" && !granted)
        .count();
    assert_eq!(rejected, 3);

    apply_pattern(block("rp-2", "1976")).await.unwrap();
    assert_eq!(f.state.routing_policy.unenforceable_blocks(), 0);
    assert!(f.blocks("19765550100").await);
}

#[tokio::test]
async fn a_malformed_route_keeps_its_previous_version() {
    let f = fixture(true);
    f.sync(RoutePolicyKind::RoutePattern, &block("rp-1", "1900"))
        .await
        .unwrap();
    let mut route = block("rp-1", "1900");
    route["blocked"] = json!(false);
    route["pattern_type"] = json!("unheard-of");
    let result = f.sync(RoutePolicyKind::RoutePattern, &route).await;
    assert!(result.is_err());
    assert!(f.blocks("19005550100").await);
}

#[tokio::test]
async fn a_removed_block_is_lifted() {
    let f = fixture(true);
    f.save_block("rp-1", "1900").await;
    f.start().await;
    assert!(remove(&f.state, RoutePolicyKind::RoutePattern, "rp-1").await);
    assert!(!f.blocks("19005550100").await);
}

#[tokio::test]
async fn an_unknown_default_css_is_reported_and_heals() {
    let f = fixture(true);
    f.state
        .sbc_router()
        .unwrap()
        .write()
        .await
        .set_default_css("css");
    let capture = uc_audit::capture::start();
    f.start().await;
    assert_eq!(metric_values(&f.state).unwrap()[4], 1);
    assert!(policies(&capture).contains(&("default-css-unknown".to_string(), false)));

    let css = json!({"id": "css", "name": "Css", "partitions": []});
    f.sync(RoutePolicyKind::CallingSearchSpace, &css)
        .await
        .unwrap();
    assert_eq!(metric_values(&f.state).unwrap()[4], 0);
}

/// Whether a call with CSS `css` to `digits` is blocked.
async fn blocks_in_css(f: &Fixture, digits: &str) -> bool {
    let router = f.state.sbc_router().unwrap().read().await;
    router.route(digits, Some("css")).is_blocked()
}

fn css(partitions: &Value) -> Value {
    json!({"id": "css", "name": "Css", "partitions": partitions})
}

/// Rows a database can hold from before validation: read at start, a block
/// with a badly written flag is in force, one without a usable pattern is
/// counted, and neither stops the other rows.
#[tokio::test]
async fn malformed_rows_in_the_database_do_not_lift_blocks_at_start() {
    let f = fixture(true);
    let mut text_flag = block("rp-1", "1900");
    text_flag["blocked"] = json!("true");
    for (id, row) in [
        ("rp-1", text_flag),
        ("rp-2", broken_block("rp-2")),
        ("rp-3", block("rp-3", "1976")),
        (
            "rp-4",
            json!({"id": "rp-4", "partition_id": "pt", "pattern": ""}),
        ),
    ] {
        let store = &f.stores().route_patterns;
        store.upsert(id, &row, "test").await.unwrap();
    }
    let capture = uc_audit::capture::start();
    let counted = || ROUTE_PATTERN_REJECTED.load(Ordering::Relaxed);
    let before = counted();
    assert!(f.start().await.is_none());
    // Other tests share the counter.
    assert!(counted().saturating_sub(before) >= 3);
    assert!(f.blocks("19005550100").await, "flag written as text");
    assert!(f.blocks("19765550100").await, "the valid row");
    assert!(
        !f.blocks("12025550100").await,
        "no pattern became catch-all"
    );
    assert_eq!(metric_values(&f.state), Some([2, 2, 1, 0, 0]));
    let rejected = policies(&capture);
    let rejected = rejected.iter().filter(|p| p.0 == "route-policy-rejected");
    assert_eq!(rejected.count(), 3);
}

/// A CSS that cannot be read does not lose its partitions: a sync keeps the
/// previous version, and at start calls that name it get every block.
#[tokio::test]
async fn a_malformed_css_never_loses_its_blocks() {
    let bad = css(&json!("pt"));
    let f = fixture(true);
    let row = block("rp-1", "1900");
    f.sync(RoutePolicyKind::RoutePattern, &row).await.unwrap();
    assert!(blocks_in_css(&f, "19005550100").await, "CSS not there yet");
    let kind = RoutePolicyKind::CallingSearchSpace;
    f.sync(kind, &css(&json!(["pt"]))).await.unwrap();
    assert!(f.sync(kind, &bad).await.is_err());
    assert!(blocks_in_css(&f, "19005550100").await, "previous version");
    f.sync(kind, &css(&json!([]))).await.unwrap();
    assert!(!blocks_in_css(&f, "19005550100").await, "control: narrowed");

    let f = fixture(true);
    f.save_block("rp-1", "1900").await;
    f.stores().css.upsert("css", &bad, "test").await.unwrap();
    f.start().await;
    assert!(blocks_in_css(&f, "19005550100").await, "at start");
}

/// A malformed version of a block must not take the good one out of force
/// for calls with a CSS.
#[tokio::test]
async fn a_malformed_block_keeps_the_partition_of_the_one_in_force() {
    let f = fixture(true);
    let kind = RoutePolicyKind::CallingSearchSpace;
    f.sync(kind, &css(&json!(["pt"]))).await.unwrap();
    let mut row = block("rp-1", "1900");
    let kind = RoutePolicyKind::RoutePattern;
    f.sync(kind, &row).await.unwrap();
    assert!(blocks_in_css(&f, "19005550100").await);
    row["partition_id"] = Value::Null;
    assert!(f.sync(kind, &row).await.is_err());
    assert!(blocks_in_css(&f, "19005550100").await);
}

/// The same for calls that get their CSS from `routing.default_css`, which
/// is every call of a phone.
#[tokio::test]
async fn a_malformed_block_stays_in_force_under_a_default_css() {
    let f = fixture(true);
    let router = f.state.sbc_router().unwrap();
    router.write().await.set_default_css("css");
    let kind = RoutePolicyKind::CallingSearchSpace;
    f.sync(kind, &css(&json!(["pt"]))).await.unwrap();
    let kind = RoutePolicyKind::RoutePattern;
    f.sync(kind, &block("rp-1", "1900")).await.unwrap();
    let mut row = block("rp-1", "1900");
    row["partition_id"] = json!(7);
    assert!(f.sync(kind, &row).await.is_err());
    assert!(f.blocks("19005550100").await);
    assert_eq!(f.state.routing_policy.unenforceable_blocks(), 0);
}

/// Without a partition that is known, a block applies only to calls that
/// have no CSS at all. That is counted, and named in the audit record.
#[tokio::test]
async fn a_block_without_a_known_partition_is_counted() {
    let f = fixture(true);
    let kind = RoutePolicyKind::CallingSearchSpace;
    f.sync(kind, &css(&json!(["pt"]))).await.unwrap();
    let mut row = block("rp-1", "1900");
    row["partition_id"] = Value::Null;
    let capture = uc_audit::capture::start();
    let kind = RoutePolicyKind::RoutePattern;
    assert!(f.sync(kind, &row).await.is_err());
    assert!(f.blocks("19005550100").await, "a call without a CSS");
    assert!(!blocks_in_css(&f, "19005550100").await);
    assert_eq!(f.state.routing_policy.unenforceable_blocks(), 1);
    let effect = "effect=installed-without-partition";
    let events = capture.events();
    assert!(events.iter().any(|e| format!("{e:?}").contains(effect)));

    f.sync(kind, &block("rp-1", "1900")).await.unwrap();
    assert!(blocks_in_css(&f, "19005550100").await);
    assert_eq!(f.state.routing_policy.unenforceable_blocks(), 0);
}

/// Rows whose body has no id are counted one by one, by the id of the row,
/// and a removal takes back the count of its own row only.
#[tokio::test]
async fn unenforceable_rows_without_an_id_are_counted_by_row() {
    let f = fixture(true);
    let kind = RoutePolicyKind::RoutePattern;
    for id in ["row-1", "row-2"] {
        assert!(apply(&f.state, kind, id, broken_block("")).await.is_err());
    }
    assert_eq!(f.state.routing_policy.unenforceable_blocks(), 2);
    assert!(remove(&f.state, kind, "row-1").await);
    assert_eq!(f.state.routing_policy.unenforceable_blocks(), 1);
}

/// Removing the default CSS while the daemon runs is audited, once.
#[tokio::test]
async fn removing_the_default_css_is_audited() {
    let f = fixture(true);
    let router = f.state.sbc_router().unwrap();
    router.write().await.set_default_css("css");
    let kind = RoutePolicyKind::CallingSearchSpace;
    f.sync(kind, &css(&json!(["pt"]))).await.unwrap();
    let capture = uc_audit::capture::start();
    let unknown = || {
        let policies = policies(&capture);
        let unknown = policies.iter().filter(|p| p.0 == "default-css-unknown");
        unknown.count()
    };
    assert!(remove(&f.state, kind, "other").await);
    assert_eq!(unknown(), 0);
    assert!(remove(&f.state, kind, "css").await);
    assert_eq!(unknown(), 1);
    assert!(remove(&f.state, kind, "css").await);
    assert_eq!(unknown(), 1, "no change, no second record");
}

/// A stored CSS without `partitions` is refused, so its calls get every
/// block instead of none; the problems of a CSS in use are found.
#[tokio::test]
async fn a_css_without_partitions_does_not_lose_blocks() {
    let f = fixture(true);
    let kind = RoutePolicyKind::RoutePattern;
    f.sync(kind, &block("rp-1", "1900")).await.unwrap();
    let kind = RoutePolicyKind::CallingSearchSpace;
    let bare = json!({"id": "css", "name": "Css"});
    assert!(f.sync(kind, &bare).await.is_err());
    assert!(blocks_in_css(&f, "19005550100").await);

    let used = BTreeSet::from(["css".to_string()]);
    let problems = async || {
        let router = f.state.sbc_router().unwrap().read().await;
        css_problems(&router, &used, true)
            .into_iter()
            .collect::<Vec<_>>()
    };
    f.sync(kind, &css(&json!([]))).await.unwrap();
    assert_eq!(problems().await, [CssProblem::Empty("css".into())]);
    f.sync(kind, &css(&json!(["pt"]))).await.unwrap();
    let unknown = CssProblem::UnknownPartition("css".into(), "pt".into());
    assert_eq!(problems().await, [unknown]);
    let partition = json!({"id": "pt", "name": "Pt"});
    f.sync(RoutePolicyKind::Partition, &partition)
        .await
        .unwrap();
    assert_eq!(problems().await, []);
}

/// QA-006: the id of the row counts, not the one in the document. The block
/// is in force under it, by a sync and by the load at start, and deleting
/// the row lifts it.
#[tokio::test]
async fn a_block_is_installed_and_removed_under_the_id_of_its_row() {
    let kind = RoutePolicyKind::RoutePattern;
    for at_start in [false, true] {
        let f = fixture(true);
        let mut nameless = block("", "1976");
        nameless.as_object_mut().unwrap().remove("id");
        for (key, row) in [("row-1", block("other", "1900")), ("row-2", nameless)] {
            if at_start {
                let store = &f.stores().route_patterns;
                store.upsert(key, &row, "test").await.unwrap();
            } else {
                apply(&f.state, kind, key, row).await.unwrap();
            }
        }
        if at_start {
            assert!(f.start().await.is_none());
        }
        assert!(f.blocks("19005550100").await, "at start: {at_start}");
        assert!(f.blocks("19765550100").await, "at start: {at_start}");
        assert!(remove(&f.state, kind, "row-1").await);
        assert!(!f.blocks("19005550100").await, "at start: {at_start}");
        assert!(f.blocks("19765550100").await, "at start: {at_start}");
    }
}

/// A document that claims the id of another row does not replace it.
#[tokio::test]
async fn a_document_cannot_take_the_place_of_another_row() {
    let kind = RoutePolicyKind::RoutePattern;
    for at_start in [false, true] {
        let f = fixture(true);
        let mut claims = block("rp-1", "1202");
        claims["blocked"] = json!(false);
        for (key, row) in [("rp-1", block("rp-1", "1900")), ("rp-2", claims)] {
            if at_start {
                let store = &f.stores().route_patterns;
                store.upsert(key, &row, "test").await.unwrap();
            } else {
                apply(&f.state, kind, key, row).await.unwrap();
            }
        }
        if at_start {
            assert!(f.start().await.is_none());
        }
        assert!(f.blocks("19005550100").await, "at start: {at_start}");
        // Nor does deleting that second row lift the block of the first.
        assert!(remove(&f.state, kind, "rp-2").await);
        assert!(f.blocks("19005550100").await, "at start: {at_start}");
    }
}

/// Partitions, calling search spaces and route lists are kept under the id
/// of their row as well, which is what the other rows refer to.
#[tokio::test]
async fn references_between_rows_use_the_ids_of_the_rows() {
    let f = fixture(true);
    let stores = f.stores();
    let mut route = block("x", "1202");
    route["blocked"] = json!(false);
    route["route_list_id"] = json!("rl");
    let list = json!({"id": "x", "name": "L", "members": [{"route_group_id": "carriers"}]});
    let partition = json!({"id": "x", "name": "P"});
    let space = json!({"id": "x", "name": "C", "partitions": ["pt"]});
    stores
        .partitions
        .upsert("pt", &partition, "t")
        .await
        .unwrap();
    stores.css.upsert("css", &space, "t").await.unwrap();
    stores.route_lists.upsert("rl", &list, "t").await.unwrap();
    stores
        .route_patterns
        .upsert("rp", &route, "t")
        .await
        .unwrap();
    f.save_block("rp-1", "1900").await;
    f.start().await;
    let router = f.state.sbc_router().unwrap().read().await;
    assert!(router.get_partition("pt").is_some());
    assert!(router.get_css("css").is_some());
    let result = router.route("12025550100", Some("css")).routed();
    assert_eq!(result.unwrap().route_group_ids, ["carriers"]);
    assert!(router.get_partition("x").is_none());
    assert!(router.route("19005550100", Some("css")).is_blocked());
    drop(router);
    for (kind, id) in [
        (RoutePolicyKind::Partition, "pt"),
        (RoutePolicyKind::CallingSearchSpace, "css"),
        (RoutePolicyKind::RouteList, "rl"),
    ] {
        assert!(remove(&f.state, kind, id).await);
    }
    let router = f.state.sbc_router().unwrap().read().await;
    assert!(router.get_partition("pt").is_none());
    assert!(router.get_css("css").is_none());
    assert!(router.list_route_lists().is_empty());
}
