//! Start, retry and seed file of the saved configuration, over in-memory
//! stores.

use super::*;
use crate::config_stores::Database;
use crate::routing_policy::tests::{Fixture, block, fixture, policies};
use serde_json::json;
use uc_audit::capture::CaptureGuard;

/// Emergency numbers a phone could not call.
async fn unroutable(f: &Fixture) -> usize {
    f.stack().check_emergency_routability().await
}

/// Saves a trunk group, a plan that sends every number to it, and a DID.
async fn save_trunk(f: &Fixture, group: &str) {
    save_trunk_to(f.state.config_stores().unwrap(), group).await;
}

async fn save_trunk_to(stores: &ConfigStores, group: &str) {
    let doc = trunk_group(group, "192.0.2.1");
    stores.trunk_groups.upsert(group, &doc, "t").await.unwrap();
    let plan = json!({"id": "plan", "entries": [
        {"pattern_type": "any", "pattern": "", "trunk_group_id": group},
    ]});
    stores.dial_plans.upsert("plan", &plan, "t").await.unwrap();
    let did = json!({"did": "+12025550142", "user": "alice"});
    let did = DirectoryNumber::from_json(did).unwrap();
    stores.directory.upsert(&did, "t").await.unwrap();
}

fn trunk_group(id: &str, host: &str) -> Value {
    json!({
        "id": id, "name": id, "strategy": "priority",
        "trunks": [{"id": "t1", "host": host, "port": 5060, "protocol": "udp"}],
    })
}

/// The host of the only trunk of `group` in the router.
async fn trunk_host(f: &Fixture, group: &str) -> Option<String> {
    let router = f.stack().router()?.read().await;
    let trunk = router.get_trunk_group(group)?.get_trunk("t1")?;
    Some(trunk.config().host.clone())
}

/// Whether requests from `ip` are taken as from trunk group `group`.
async fn is_source_of(f: &Fixture, ip: &str, group: &str) -> bool {
    let transport = uc_types::address::TransportType::Udp;
    let found = f
        .stack()
        .lookup_inbound_trunk(ip.parse().unwrap(), transport)
        .await;
    found.is_some_and(|(id, _)| id == group)
}

fn has(capture: &CaptureGuard, policy: &str, granted: bool) -> bool {
    policies(capture).contains(&(policy.to_string(), granted))
}

#[tokio::test]
async fn everything_saved_is_in_force_after_start() {
    let f = fixture(true);
    save_trunk(&f, "carriers").await;
    assert_ne!(unroutable(&f).await, 0, "control: no trunk yet");
    assert!(f.start().await.is_none());
    assert_eq!(trunk_host(&f, "carriers").await.unwrap(), "192.0.2.1");
    assert!(is_source_of(&f, "192.0.2.1", "carriers").await);
    let user = f.stack().lookup_did("+12025550142").await;
    assert_eq!(user.as_deref(), Some("alice"));
    assert_eq!(unroutable(&f).await, 0);
}

/// The OPTIONS monitoring of a saved trunk starts with it.
#[tokio::test]
async fn a_saved_trunk_is_monitored_after_start() {
    let mut f = fixture(true);
    let monitor = Arc::new(crate::trunk_monitor::TrunkMonitor::new("sbc.test"));
    Arc::get_mut(&mut f.state).unwrap().trunk_monitor = Some(Arc::clone(&monitor));
    let mut group = trunk_group("carriers", "192.0.2.1");
    group["trunks"][0]["options_ping_enabled"] = true.into();
    let stores = f.state.config_stores().unwrap();
    let saved = stores.trunk_groups.upsert("carriers", &group, "t").await;
    saved.unwrap();
    assert!(f.start().await.is_none());
    // The monitor enters the trunk at once and sends its first probe later.
    let entered = async {
        while monitor.get_status("t1").await.is_none() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let entered = tokio::time::timeout(Duration::from_secs(10), entered).await;
    entered.expect("the trunk is monitored");
    monitor.stop_all();
}

/// A database that is away at start and comes back: the retry brings the
/// policy, the trunk groups with their sources, the dial plans and the DIDs,
/// and only then is the configuration reported as loaded.
#[tokio::test(start_paused = true)]
async fn a_failed_load_is_retried_until_everything_is_there() {
    let f = fixture(true);
    f.save_block("rp-1", "1900").await;
    save_trunk(&f, "carriers").await;
    f.tables.set_unavailable(true);
    let capture = uc_audit::capture::start();
    let retry = f.start().await.expect("a retry task");
    assert!(!f.stack().route_policy_loaded());
    assert!(has(&capture, "route-policy-unavailable", false));
    assert!(has(&capture, "saved-config-unavailable", false));
    // 47 CFR 9.16: the only trunk is in the database, and that is reported.
    assert!(has(&capture, "emergency_unrouted", false));

    tokio::time::sleep(RETRY_INTERVAL * 3).await;
    assert!(!f.stack().route_policy_loaded(), "still away");
    assert!(!retry.is_finished());

    f.tables.set_unavailable(false);
    tokio::time::timeout(RETRY_INTERVAL * 2, retry)
        .await
        .expect("the task ends on success")
        .unwrap();
    assert!(f.stack().route_policy_loaded());
    assert!(f.blocks("19005550100").await);
    assert!(trunk_host(&f, "carriers").await.is_some());
    assert!(is_source_of(&f, "192.0.2.1", "carriers").await);
    assert!(f.stack().lookup_did("+12025550142").await.is_some());
    assert_eq!(unroutable(&f).await, 0);
    assert!(has(&capture, "route-policy-loaded", true));
    assert!(has(&capture, "saved-config-loaded", true));
}

/// 47 CFR 9.16: the emergency check is repeated after a retry, so a saved
/// configuration that has no route for such a call is reported again.
#[tokio::test(start_paused = true)]
async fn the_emergency_check_is_repeated_after_a_retry() {
    let f = fixture(true);
    f.save_block("rp-1", "1900").await;
    f.tables.set_unavailable(true);
    let capture = uc_audit::capture::start();
    let unrouted = || {
        let policies = policies(&capture);
        let unrouted = policies.iter().filter(|p| p.0 == "emergency_unrouted");
        unrouted.count()
    };
    let retry = f.start().await.expect("a retry task");
    let at_start = unrouted();
    assert_ne!(at_start, 0);
    f.tables.set_unavailable(false);
    retry.await.unwrap();
    assert_eq!(unrouted(), at_start * 2);
}

/// An unreadable table does not keep the others out, and calls are refused
/// only for the routing policy.
#[tokio::test(start_paused = true)]
async fn the_parts_are_loaded_independently() {
    let f = fixture(true);
    f.save_block("rp-1", "1900").await;
    save_trunk(&f, "carriers").await;
    f.tables.set_table_unavailable("trunk_groups", true);
    f.tables.set_table_unavailable("dial_plans", true);
    let capture = uc_audit::capture::start();
    let retry = f.start().await.expect("a retry task");
    assert!(f.stack().route_policy_loaded());
    assert!(f.blocks("19005550100").await);
    assert!(!has(&capture, "route-policy-unavailable", false));
    assert!(has(&capture, "saved-config-unavailable", false));
    // One of the two comes back: that is not all of it.
    f.tables.set_table_unavailable("dial_plans", false);
    tokio::time::sleep(RETRY_INTERVAL * 2).await;
    {
        let router = f.stack().router().unwrap().read().await;
        assert!(router.get_dial_plan("plan").is_some());
    }
    assert!(!has(&capture, "saved-config-loaded", true));
    f.tables.set_table_unavailable("trunk_groups", false);
    let ended = tokio::time::timeout(RETRY_INTERVAL * 2, retry).await;
    ended.expect("the task ends on success").unwrap();
    assert!(trunk_host(&f, "carriers").await.is_some());
    assert!(has(&capture, "saved-config-loaded", true));
}

#[tokio::test(start_paused = true)]
async fn the_retry_task_ends_on_shutdown() {
    let f = fixture(true);
    f.tables.set_unavailable(true);
    let retry = f.start().await.expect("a retry task");
    tokio::time::sleep(Duration::from_secs(1)).await;
    f.signal.request_shutdown();
    let ended = tokio::time::timeout(Duration::from_secs(1), retry).await;
    ended.expect("the task ends on shutdown").unwrap();
    assert!(!f.stack().route_policy_loaded());
}

/// A database is configured and was never reached: calls to trunks stay
/// refused, and a sync does not lift that. An unreadable URL is the same,
/// without a retry that could not succeed.
#[tokio::test(start_paused = true)]
async fn a_database_that_was_never_reached_refuses_trunks() {
    for (database, retried) in [
        (Database::Url("not a database URL".to_string()), true),
        (Database::Unusable, false),
    ] {
        let f = fixture(false);
        let retry = load_at_start(&f.state, database, &f.seed, &f.signal).await;
        assert_eq!(retry.is_some(), retried);
        assert!(!f.stack().route_policy_loaded());
        let kind = sbc_config_store::RoutePolicyKind::RoutePattern;
        let row = block("rp-1", "1900");
        routing_policy::apply(&f.state, kind, "rp-1", row)
            .await
            .unwrap();
        assert!(!f.stack().route_policy_loaded(), "one row is not all");
        f.signal.request_shutdown();
        if let Some(retry) = retry {
            retry.await.unwrap();
        }
    }
}

/// What a sync changed or removed after the rows were read is newer, for
/// every table, and the load neither undoes it nor has to start again.
#[tokio::test]
async fn a_load_does_not_undo_a_sync_that_came_in_between() {
    use sbc_config_store::RoutePolicyKind::RoutePattern;
    let f = fixture(true);
    f.save_block("rp-1", "1900").await;
    f.save_block("rp-2", "1976").await;
    save_trunk(&f, "carriers").await;
    save_trunk(&f, "removed").await;
    let mut loader = loader(&f, Database::None);
    let stores = f.state.config_stores().unwrap().clone();
    let window = f.stack().sync_window().open();
    let rows = loader.read(&stores).await;

    let newer = trunk_group("carriers", "192.0.2.9");
    api_server::sync_trunk_group_to_router(&f.state, &newer)
        .await
        .unwrap();
    f.stack().remove_trunk_group_from_router("removed").await;
    f.stack().add_did_mapping("+12025550142", "bob").await;
    f.stack().remove_dial_plan_from_router("plan").await;
    routing_policy::remove(&f.state, RoutePattern, "rp-1").await;

    let complete = loader.install(rows).await;
    assert!(!window.overflowed());
    drop(window);
    assert_eq!(complete.len(), Part::ALL.len());
    assert_eq!(trunk_host(&f, "carriers").await.unwrap(), "192.0.2.9");
    assert!(is_source_of(&f, "192.0.2.9", "carriers").await);
    assert!(!is_source_of(&f, "192.0.2.1", "carriers").await);
    assert_eq!(trunk_host(&f, "removed").await, None);
    let user = f.stack().lookup_did("+12025550142").await;
    assert_eq!(user.as_deref(), Some("bob"));
    let plan = {
        let router = f.stack().router().unwrap().read().await;
        router.active_dial_plan().map(|p| p.id().to_string())
    };
    assert_eq!(plan, None, "the dial plan stays removed");
    assert!(!f.blocks("19005550100").await, "the block stays removed");
    assert!(f.blocks("19765550100").await, "the others are loaded");
}

/// Runs `during` in the middle of [`load_at_start`]: every table is read and
/// the DIDs are installed; the dial plans wait for the router, which is
/// locked until `during` drops the guard.
async fn start_with<'a, Fut: Future<Output = ()>>(
    f: &'a Fixture,
    during: impl FnOnce(tokio::sync::RwLockWriteGuard<'a, uc_routing::Router>) -> Fut,
) -> Option<JoinHandle<()>> {
    let locked = f.stack().router().unwrap().write().await;
    let (retry, ()) = tokio::join!(f.start(), async {
        while f.stack().lookup_did("+12025550142").await.is_none() {
            tokio::task::yield_now().await;
        }
        during(locked).await;
    });
    retry
}

/// The same as above through the start itself: a trunk group deleted and a
/// block removed, lifted or added while the load runs.
#[tokio::test]
async fn changes_during_the_start_are_kept() {
    use sbc_config_store::RoutePolicyKind::RoutePattern;
    let f = fixture(true);
    for (id, prefix) in [("rp-1", "1900"), ("rp-2", "1976"), ("rp-3", "1809")] {
        f.save_block(id, prefix).await;
    }
    save_trunk(&f, "carriers").await;
    save_trunk(&f, "removed").await;
    let retry = start_with(&f, async |locked| {
        routing_policy::remove(&f.state, RoutePattern, "rp-1").await;
        let mut lifted = block("rp-2", "1976");
        lifted["blocked"] = false.into();
        for (id, row) in [("rp-2", lifted), ("rp-4", block("rp-4", "1700"))] {
            routing_policy::apply(&f.state, RoutePattern, id, row)
                .await
                .unwrap();
        }
        tokio::join!(f.stack().remove_trunk_group_from_router("removed"), async {
            tokio::task::yield_now().await;
            drop(locked);
        });
    })
    .await;
    assert!(retry.is_none(), "all of it is loaded");
    assert!(f.stack().route_policy_loaded());
    for (number, blocked) in [
        ("19005550100", false),
        ("19765550100", false),
        ("18095550100", true),
        ("17005550100", true),
    ] {
        assert_eq!(f.blocks(number).await, blocked, "{number}");
    }
    assert_eq!(trunk_host(&f, "removed").await, None);
    assert!(trunk_host(&f, "carriers").await.is_some());
    // The next load is not held back by what was noted during this one.
    let noted = f.stack().sync_window();
    assert!(!noted.is_noted(crate::sip_stack::SavedTable::RoutePatterns, "rp-1"));
}

/// More changes during a load than are kept track of: nothing counts as
/// loaded and calls to trunks are refused until the next attempt. Documents
/// refused by both attempts are counted once.
#[tokio::test(start_paused = true)]
async fn too_many_changes_during_the_start_repeat_the_load() {
    let f = fixture(true);
    f.save_block("rp-1", "1900").await;
    save_trunk(&f, "carriers").await;
    let mut bad = trunk_group("bad", "192.0.2.3");
    bad["trunks"][0]["max_calls"] = json!(u64::MAX);
    let groups = &f.state.config_stores().unwrap().trunk_groups;
    groups.upsert("bad", &bad, "t").await.unwrap();
    let capture = uc_audit::capture::start();
    let retry = start_with(&f, async |locked| {
        for i in 0..=10_000 {
            let table = crate::sip_stack::SavedTable::RoutePatterns;
            f.stack().sync_window().note(table, &i.to_string());
        }
        drop(locked);
    })
    .await
    .expect("a retry task");
    assert!(!f.stack().route_policy_loaded());
    assert!(has(&capture, "route-policy-unavailable", false));
    tokio::time::timeout(RETRY_INTERVAL * 2, retry)
        .await
        .expect("the task ends on success")
        .unwrap();
    assert!(f.stack().route_policy_loaded());
    assert!(f.blocks("19005550100").await);
    assert!(trunk_host(&f, "carriers").await.is_some());
    assert_eq!(unroutable(&f).await, 0);
    let events: Vec<String> = capture.events().iter().map(|e| format!("{e:?}")).collect();
    let loaded: Vec<_> = events
        .iter()
        .filter(|e| e.contains("saved-config-loaded"))
        .collect();
    assert_eq!(loaded.len(), 1);
    assert!(loaded[0].contains("refused=1"), "{}", loaded[0]);
}

/// The seed file wins over the database for the same trunk group, also when
/// the database comes later; its DIDs are written to the database.
#[tokio::test(start_paused = true)]
async fn the_seed_file_wins_over_the_database() {
    let f = fixture(true);
    save_trunk(&f, "carriers").await;
    f.tables.set_unavailable(true);
    let seed = json!({
        "trunk_groups": [trunk_group("carriers", "192.0.2.7")],
        "directory_numbers": [{"did": "+12025550143", "user": "carol"}],
    });
    std::fs::write(&f.seed, seed.to_string()).unwrap();
    let retry = f.start().await.expect("a retry task");
    assert_eq!(trunk_host(&f, "carriers").await.unwrap(), "192.0.2.7");
    f.tables.set_unavailable(false);
    retry.await.unwrap();
    assert_eq!(trunk_host(&f, "carriers").await.unwrap(), "192.0.2.7");
    let user = f.stack().lookup_did("+12025550143").await;
    assert_eq!(user.as_deref(), Some("carol"));
}

/// A seed file that exists and cannot be used may hold blocks: calls to
/// trunks are refused, also when the database loads. A missing one is
/// normal.
#[tokio::test(start_paused = true)]
async fn an_unusable_seed_file_refuses_trunks() {
    for (text, usable) in [
        (None, true),
        (Some("{}"), true),
        (Some("{\"route_patterns\": null}"), true),
        (Some("{\"route_patterns\": ["), false),
        (Some(""), false),
        (Some("[]"), false),
        (Some("{\"route_patterns\": {}}"), false),
        (Some("{\"calling_search_spaces\": \"css\"}"), false),
    ] {
        for connected in [false, true] {
            let f = fixture(connected);
            if let Some(text) = text {
                std::fs::write(&f.seed, text).unwrap();
            }
            let capture = uc_audit::capture::start();
            assert!(f.start().await.is_none(), "nothing to retry");
            assert_eq!(f.stack().route_policy_loaded(), usable, "{text:?}");
            let audited = has(&capture, "route-policy-unavailable", false);
            assert_eq!(audited, !usable, "{text:?}");
        }
    }
    // Present but not readable as a file.
    let f = fixture(false);
    std::fs::create_dir(&f.seed).unwrap();
    f.start().await;
    assert!(!f.stack().route_policy_loaded());
}

/// The retry of the database does not lift the refusal for the seed file.
#[tokio::test(start_paused = true)]
async fn a_late_database_does_not_repair_the_seed_file() {
    let f = fixture(true);
    std::fs::write(&f.seed, "{").unwrap();
    f.tables.set_unavailable(true);
    let retry = f.start().await.expect("a retry task");
    f.tables.set_unavailable(false);
    retry.await.unwrap();
    assert!(!f.stack().route_policy_loaded());
}

/// A stand-in for the database that can hang.
struct FakeSource {
    stores: ConfigStores,
    /// The JSON file the two next numbers are about.
    file: JsonFile,
    /// Imports that never return, before one that does.
    hanging: std::sync::atomic::AtomicUsize,
    /// Imports that fail after those.
    failing: std::sync::atomic::AtomicUsize,
    /// How often it was opened.
    opened: Arc<std::sync::atomic::AtomicUsize>,
}

impl FakeSource {
    /// Nothing hangs and nothing fails.
    fn new(stores: ConfigStores) -> Self {
        Self {
            stores,
            file: JsonFile::DirectoryNumbers,
            hanging: 0.into(),
            failing: 0.into(),
            opened: Arc::default(),
        }
    }
}

impl Source for FakeSource {
    fn is_configured(&self) -> bool {
        true
    }

    fn can_recover(&self) -> bool {
        true
    }

    fn open(&self, _: Duration) -> impl Future<Output = Result<ConfigStores, String>> + Send {
        self.opened
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::future::ready(Ok(self.stores.clone()))
    }

    async fn import(&self, _: &ConfigStores, file: JsonFile) -> Result<(), String> {
        use std::sync::atomic::Ordering::Relaxed;
        if file != self.file {
            return Ok(());
        }
        let hangs = self.hanging.load(Relaxed);
        if hangs > 0 {
            self.hanging.store(hangs - 1, Relaxed);
            std::future::pending::<()>().await;
        }
        let failures = self.failing.load(Relaxed);
        if failures > 0 {
            self.failing.store(failures - 1, Relaxed);
            return Err("the database failed".to_string());
        }
        Ok(())
    }
}

/// SEC-016, P10-009: an import that hangs or fails, at start and in the
/// retry, keeps only its own table out of use. That table is not taken as
/// complete, whatever it holds, until the import has ended well; no restart
/// is needed, and the database is opened once.
#[tokio::test(start_paused = true)]
async fn a_failed_import_keeps_only_its_own_table_out_of_use() {
    use std::sync::atomic::Ordering::Relaxed;
    for (file, hanging, failing) in [
        (JsonFile::DirectoryNumbers, 2, 0),
        (JsonFile::DirectoryNumbers, 0, 2),
        (JsonFile::TrunkGroups, 2, 0),
        (JsonFile::TrunkGroups, 0, 2),
    ] {
        let case = format!("{file:?} {hanging} {failing}");
        let f = fixture(false);
        let rows = ConfigStores::in_memory(&f.tables).unwrap();
        save_trunk_to(&rows, "carriers").await;
        let row = block("rp-1", "1900");
        let patterns = &rows.routing.route_patterns;
        patterns.upsert("rp-1", &row, "t").await.unwrap();
        let source = FakeSource {
            file,
            hanging: hanging.into(),
            failing: failing.into(),
            ..FakeSource::new(rows)
        };
        let opened = Arc::clone(&source.opened);

        let begin = tokio::time::Instant::now();
        let started = load_at_start(&f.state, source, &f.seed, &f.signal);
        let retry = timeout(Duration::from_secs(600), started)
            .await
            .expect("the start is not held up")
            .expect("a retry task");
        assert!(begin.elapsed() <= START_IMPORT_LIMIT, "{case}");
        let trunk_failed = file == JsonFile::TrunkGroups;
        let trunk = async || trunk_host(&f, "carriers").await.is_some();
        let did = async || f.stack().lookup_did("+12025550142").await.is_some();
        for wait in [Duration::ZERO, RETRY_INTERVAL] {
            tokio::time::sleep(wait).await;
            assert!(f.stack().route_policy_loaded(), "{case}");
            assert!(f.blocks("19005550100").await, "{case}");
            assert!(f.stack().saved_config_pending(), "{case}");
            assert_eq!(trunk().await, !trunk_failed, "{case}");
            assert_eq!(did().await, trunk_failed, "{case}");
        }
        // 47 CFR 9.16
        assert_eq!(unroutable(&f).await == 0, !trunk_failed, "{case}");

        let recovery = (RETRY_INTERVAL + IMPORT_LIMIT) * 2;
        timeout(recovery, retry)
            .await
            .expect("the retry is not held up")
            .unwrap();
        assert_eq!(opened.load(Relaxed), 1, "{case}");
        assert!(!f.stack().saved_config_pending(), "{case}");
        assert!(trunk().await && did().await, "{case}");
        assert_eq!(unroutable(&f).await, 0, "{case}");
    }
}

/// An import that hangs gets twice the time at each attempt, up to the
/// limit. The phones, which the daemon does not read, are tried once.
#[tokio::test(start_paused = true)]
async fn a_hanging_import_gets_more_time_at_each_attempt() {
    for (file, seconds) in [
        (JsonFile::TrunkGroups, vec![20, 40, 80, 160, 300, 300]),
        (JsonFile::Phones, vec![20, 0]),
    ] {
        let f = fixture(false);
        let source = FakeSource {
            file,
            hanging: usize::MAX.into(),
            ..FakeSource::new(ConfigStores::in_memory(&f.tables).unwrap())
        };
        let mut loader = loader(&f, source);
        let mut took = Vec::new();
        for _ in 0..seconds.len() {
            let begin = tokio::time::Instant::now();
            loader.connect(ATTEMPT_TIMEOUT).await.unwrap();
            took.push(begin.elapsed().as_secs());
        }
        assert_eq!(took, seconds, "{file:?}");
    }
}

/// While the import of the DIDs fails, the DIDs of the files are in force.
#[tokio::test(start_paused = true)]
async fn the_dids_of_the_files_are_used_while_their_import_fails() {
    let f = fixture(false);
    let seed = json!({"directory_numbers": [{"did": "+12025550143", "user": "carol"}]});
    std::fs::write(&f.seed, seed.to_string()).unwrap();
    let source = FakeSource {
        failing: 1.into(),
        ..FakeSource::new(ConfigStores::in_memory(&f.tables).unwrap())
    };
    let retry = load_at_start(&f.state, source, &f.seed, &f.signal).await;
    for _ in 0..2 {
        let user = f.stack().lookup_did("+12025550143").await;
        assert_eq!(user.as_deref(), Some("carol"));
        tokio::time::sleep(RETRY_INTERVAL * 2).await;
    }
    retry.expect("a retry task").await.unwrap();
    assert!(!f.stack().saved_config_pending());
}

/// QA-006 for the other tables: a trunk group and a dial plan are in force
/// under the id of their row, whatever their document says.
#[tokio::test]
async fn trunk_groups_and_dial_plans_use_the_ids_of_their_rows() {
    let f = fixture(true);
    save_trunk(&f, "carriers").await;
    let stores = f.state.config_stores().unwrap();
    let group = trunk_group("carriers", "192.0.2.9");
    stores
        .trunk_groups
        .upsert("row", &group, "t")
        .await
        .unwrap();
    let plan = json!({"id": "plan", "entries": [
        {"pattern_type": "any", "pattern": "", "trunk_group_id": "row"},
    ]});
    stores.dial_plans.upsert("row", &plan, "t").await.unwrap();
    assert!(f.start().await.is_none());
    assert_eq!(trunk_host(&f, "carriers").await.unwrap(), "192.0.2.1");
    assert_eq!(trunk_host(&f, "row").await.unwrap(), "192.0.2.9");
    let has_plan = async |id| {
        let router = f.stack().router().unwrap().read().await;
        router.get_dial_plan(id).is_some()
    };
    assert!(has_plan("row").await);
    f.stack().remove_dial_plan_from_router("row").await;
    assert!(!has_plan("row").await);
    f.stack().remove_trunk_group_from_router("row").await;
    assert!(!is_source_of(&f, "192.0.2.9", "carriers").await);
    assert!(is_source_of(&f, "192.0.2.1", "carriers").await);
}

/// The whole start fits into the startup probe of the chart.
#[test]
fn the_start_is_shorter_than_the_startup_probe() {
    let longest =
        START_BUDGET + START_IMPORT_LIMIT + READ_TIMEOUT + REREAD_TIMEOUT + RESOLVE_LIMIT * 2;
    assert!(longest < Duration::from_secs(155), "{longest:?}");
}

/// NIST-014: with every trunk in the database, the start says that 911 is
/// affected and what helps; with a trunk from a file it does not.
#[test]
fn the_start_log_says_that_no_emergency_call_goes_out() {
    let all: BTreeSet<Part> = Part::ALL.into_iter().collect();
    let findings = start_findings(&all, true, false);
    let first = &findings[0];
    assert_eq!(first.policy, "no-trunk-in-force");
    for needed in [
        "No call reaches a trunk",
        "911",
        "emergency_trunk_group",
        "next attempt",
    ] {
        assert!(first.text.contains(needed), "{needed}: {}", first.text);
    }
    assert!(findings.iter().all(|f| !f.text.contains("go through")));

    let with_trunk = start_findings(&all, true, true);
    assert!(with_trunk.iter().all(|f| f.policy != "no-trunk-in-force"));
    assert!(start_findings(&BTreeSet::new(), true, false).is_empty());
}

/// An unusable URL is not retried, and the log does not say it is.
#[test]
fn an_unusable_url_promises_no_retry() {
    let all: BTreeSet<Part> = Part::ALL.into_iter().collect();
    let findings = start_findings(&all, false, false);
    assert_eq!(findings.len(), 3);
    for finding in &findings {
        assert!(finding.text.contains("daemon restarted"), "{finding:?}");
        assert!(!finding.text.contains("attempt"), "{finding:?}");
        assert!(!finding.text.contains("have been read"), "{finding:?}");
    }
}

#[tokio::test(start_paused = true)]
async fn a_start_without_any_trunk_is_audited() {
    for from_seed in [false, true] {
        let f = fixture(true);
        save_trunk(&f, "carriers").await;
        f.tables.set_unavailable(true);
        if from_seed {
            let seed = json!({"trunk_groups": [trunk_group("seeded", "192.0.2.7")]});
            std::fs::write(&f.seed, seed.to_string()).unwrap();
        }
        let capture = uc_audit::capture::start();
        let _retry = f.start().await.expect("a retry task");
        assert_eq!(has(&capture, "no-trunk-in-force", false), !from_seed);
        assert!(f.stack().saved_config_pending());
        f.signal.request_shutdown();
    }
}

fn loader<S: Source>(f: &Fixture, source: S) -> Loader<S> {
    Loader::new(&f.state, f.state.sip_stack.as_ref().unwrap(), source)
}

/// A loader whose database is configured and away, with what a seed file
/// put in force.
fn loader_in_an_outage(f: &Fixture, seed_groups: &[&str]) -> Loader<Database> {
    let source = Database::Url("postgres://db.invalid/sbc".to_string());
    let mut loader = loader(f, source);
    loader.seed_groups = seed_groups.iter().map(|id| (*id).to_string()).collect();
    loader
}

/// SEC-011, NIST-015: the JSON files stand in for the database while it is
/// away. When it has been read, what only they hold is gone; what a seed
/// file or the configuration file holds stays.
#[tokio::test]
async fn entries_of_json_files_end_with_the_database_load() {
    let f = fixture(false);
    let own = uc_routing::TrunkGroup::new("own", "Own");
    f.stack().add_trunk_group_to_router(own).await;
    let mut loader = loader_in_an_outage(&f, &["seeded"]);
    let hosts = [
        ("deleted", "192.0.2.1"),
        ("kept", "192.0.2.2"),
        ("synced", "192.0.2.3"),
        ("own", "192.0.2.4"),
        ("seeded", "192.0.2.5"),
    ];
    let groups = hosts.map(|(id, host)| (id.to_string(), trunk_group(id, host)));
    let number = |user: &str| json!({ "user": user });
    let numbers = [
        ("+12025550141".to_string(), number("alice")),
        ("+12025550142".to_string(), number("alice")),
        ("+12025550143".to_string(), number("alice")),
    ];
    loader.add_json_entries(groups.into(), numbers.into()).await;
    let ids: Vec<Value> = {
        let store = f.state.mem_store.read().await;
        store.trunk_groups.values().cloned().collect()
    };
    let installed = install_trunk_groups(&f.state, &ids).await.ids;
    assert_eq!(installed.len(), 3, "neither `own` nor `seeded`");
    assert!(is_source_of(&f, "192.0.2.1", "deleted").await);
    for did in ["+12025550141", "+12025550142", "+12025550143"] {
        f.stack().add_did_mapping(did, "alice").await;
    }

    // The database holds `kept` with another host, and one of the DIDs.
    let window = f.stack().sync_window().open();
    let did = json!({"did": "+12025550142", "user": "bob"});
    let rows = Rows {
        directory: Some(vec![DirectoryNumber::from_json(did).unwrap()]),
        dial_plans: None,
        trunk_groups: Some(vec![("kept".into(), trunk_group("kept", "192.0.2.9"))]),
        policy: None,
    };
    let newer = trunk_group("synced", "192.0.2.8");
    api_server::sync_trunk_group_to_router(&f.state, &newer)
        .await
        .unwrap();
    // Assigned after the rows were read.
    f.stack().add_did_mapping("+12025550143", "carol").await;
    loader.install(rows).await;
    drop(window);

    let user = f.stack().lookup_did("+12025550143").await;
    assert_eq!(user.as_deref(), Some("carol"));
    assert_eq!(trunk_host(&f, "deleted").await, None);
    assert!(!is_source_of(&f, "192.0.2.1", "deleted").await);
    assert_eq!(trunk_host(&f, "kept").await.unwrap(), "192.0.2.9");
    assert_eq!(trunk_host(&f, "synced").await.unwrap(), "192.0.2.8");
    assert!(f.stack().has_trunk_group("own").await);
    assert_eq!(f.stack().lookup_did("+12025550141").await, None);
    let user = f.stack().lookup_did("+12025550142").await;
    assert_eq!(user.as_deref(), Some("bob"));
    assert!(f.state.mem_store.read().await.trunk_groups.is_empty());
}

/// What [`Loader::apply_files`] does with JSON files of this content.
async fn use_json_files<S: Source>(
    loader: &mut Loader<S>,
    groups: &[Value],
    dids: &[(&str, &str)],
) {
    let groups = groups.iter().map(|g| (id_of(g).to_string(), g.clone()));
    let dids = dids
        .iter()
        .map(|(d, u)| ((*d).to_string(), json!({"user": u})));
    loader
        .add_json_entries(groups.collect(), dids.collect())
        .await;
    let store = loader.state.mem_store.read().await;
    let groups: Vec<Value> = store.trunk_groups.values().cloned().collect();
    let numbers = store.directory_numbers.clone();
    drop(store);
    install_trunk_groups(&loader.state, &groups).await;
    for (did, body) in &numbers {
        let user = body["user"].as_str().unwrap();
        loader.stack.add_did_mapping(did, user).await;
    }
}

/// The same through the retry, with the monitoring of the trunks: during the
/// outage the trunks of the files are there, and when the database comes back
/// only its own are, and an address that moved to another group is a source of
/// that one. A DID that lost its user in the database has none.
#[tokio::test(start_paused = true)]
async fn the_retry_ends_the_stand_in_of_the_json_files() {
    let mut f = fixture(false);
    let monitor = Arc::new(crate::trunk_monitor::TrunkMonitor::new("sbc.test"));
    Arc::get_mut(&mut f.state).unwrap().trunk_monitor = Some(Arc::clone(&monitor));
    let group = |id: &str, trunk: &str, host: &str| {
        let mut group = trunk_group(id, host);
        group["trunks"][0]["id"] = trunk.into();
        group["trunks"][0]["options_ping_enabled"] = true.into();
        group
    };
    let stores = ConfigStores::in_memory(&f.tables).unwrap();
    for saved in [
        group("renamed", "t2", "192.0.2.2"),
        group("kept", "t3", "192.0.2.3"),
    ] {
        let id = id_of(&saved).to_string();
        stores.trunk_groups.upsert(&id, &saved, "t").await.unwrap();
    }
    let unassigned = DirectoryNumber::from_json(json!({"did": "+12025550141"})).unwrap();
    stores.directory.upsert(&unassigned, "t").await.unwrap();
    let mut loader = loader(&f, FakeSource::new(stores));
    let files = [
        group("deleted", "t1", "192.0.2.1"),
        group("old-name", "t2", "192.0.2.2"),
        group("kept", "t3", "192.0.2.3"),
    ];
    use_json_files(&mut loader, &files, &[("+12025550141", "alice")]).await;
    loader.report_start().await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    for (id, ip, trunk) in [
        ("deleted", "192.0.2.1", "t1"),
        ("old-name", "192.0.2.2", "t2"),
        ("kept", "192.0.2.3", "t3"),
    ] {
        assert!(is_source_of(&f, ip, id).await, "{id}");
        assert!(monitor.get_status(trunk).await.is_some(), "{id}");
    }
    assert!(f.stack().lookup_did("+12025550141").await.is_some());

    loader.retry_until_loaded().await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!f.stack().saved_config_pending());
    for gone in ["deleted", "old-name"] {
        assert!(!f.stack().has_trunk_group(gone).await, "{gone}");
    }
    assert!(!is_source_of(&f, "192.0.2.1", "deleted").await);
    assert!(is_source_of(&f, "192.0.2.2", "renamed").await);
    assert!(is_source_of(&f, "192.0.2.3", "kept").await);
    assert!(monitor.get_status("t1").await.is_none());
    for trunk in ["t2", "t3"] {
        assert!(monitor.get_status(trunk).await.is_some(), "{trunk}");
    }
    assert_eq!(f.stack().lookup_did("+12025550141").await, None);
    let store = f.state.mem_store.read().await;
    assert!(store.trunk_groups.is_empty() && store.directory_numbers.is_empty());
    drop(store);
    monitor.stop_all();
}

/// PERF-011: a trunk group that a sync changes or removes during the load
/// has the services of its row as it is then: the monitoring that the JSON
/// file had started ends for a group that was removed or no longer wants it,
/// and goes on, once, for the others.
#[tokio::test(start_paused = true)]
async fn a_sync_during_the_load_keeps_the_services_of_a_trunk() {
    let mut f = fixture(false);
    let monitor = Arc::new(crate::trunk_monitor::TrunkMonitor::new("sbc.test"));
    let registrar = Arc::new(crate::trunk_registrar::TrunkRegistrar::new("sbc.test"));
    {
        let state = Arc::get_mut(&mut f.state).unwrap();
        state.trunk_monitor = Some(Arc::clone(&monitor));
        state.trunk_registrar = Some(Arc::clone(&registrar));
    }
    // Registration sends at once: to a loopback port that nobody serves.
    let group = |id: &str, monitored: bool| {
        let mut group = trunk_group(id, "127.0.0.1");
        let trunk = &mut group["trunks"][0];
        trunk["id"] = format!("t-{id}").into();
        trunk["port"] = 9.into();
        trunk["options_ping_enabled"] = monitored.into();
        trunk["register_enabled"] = monitored.into();
        trunk["sip_username"] = id.into();
        trunk["sip_password"] = id.into();
        group
    };
    let ids = ["changed", "off", "removed"];
    let stores = ConfigStores::in_memory(&f.tables).unwrap();
    let save = async |id: &str, monitored: bool| {
        let group = group(id, monitored);
        stores.trunk_groups.upsert(id, &group, "t").await.unwrap();
    };
    for id in ids {
        save(id, true).await;
    }
    let mut loader = loader(&f, FakeSource::new(stores.clone()));
    use_json_files(&mut loader, &ids.map(|id| group(id, true)), &[]).await;
    loader.connect(ATTEMPT_TIMEOUT).await.unwrap();

    for reread_fails in [true, false] {
        for id in ids {
            save(id, true).await;
        }
        let window = f.stack().sync_window().open();
        let rows = loader.read(&stores).await;
        for (id, monitored) in [("changed", true), ("off", false)] {
            save(id, monitored).await;
            api_server::sync_trunk_group_to_router(&f.state, &group(id, monitored))
                .await
                .unwrap();
        }
        // The rows are still there: what counts is what is in force.
        f.stack().remove_trunk_group_from_router("removed").await;
        f.tables.set_table_unavailable("trunk_groups", reread_fails);
        let parts = loader.install(rows).await;
        f.tables.set_table_unavailable("trunk_groups", false);
        drop(window);
        assert_eq!(parts.contains(&Part::TrunkGroups), !reread_fails);
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(monitor.get_status("t-changed").await.is_some());
    assert!(monitor.get_status("t-off").await.is_none());
    assert!(monitor.get_status("t-removed").await.is_none());
    assert!(registrar.get_status("t-changed").await.is_some());
    assert!(registrar.get_status("t-off").await.is_none());
    assert!(registrar.get_status("t-removed").await.is_none());

    // A group that no file has: a sync during the next load switches its
    // services off. The group of the seed file does not follow its row.
    let seeded = uc_routing::TrunkGroup::new("seeded", "Seeded");
    f.stack().add_trunk_group_to_router(seeded).await;
    loader.seed_groups.insert("seeded".to_string());
    save("seeded", true).await;
    for monitored in [true, false] {
        let window = f.stack().sync_window().open();
        save("late", monitored).await;
        let rows = loader.read(&stores).await;
        api_server::sync_trunk_group_to_router(&f.state, &group("late", monitored))
            .await
            .unwrap();
        loader.install(rows).await;
        drop(window);
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(monitor.get_status("t-late").await.is_some(), monitored);
        assert_eq!(registrar.get_status("t-late").await.is_some(), monitored);
        assert!(monitor.get_status("t-seeded").await.is_none());
    }
    registrar.stop_all();
    monitor.stop_all();
}

/// 47 CFR 9.16: what the guide says about a trunk that only the seed file
/// has while the database is away. By itself it gets no emergency call; with
/// a route pattern in the default calling search space it does.
#[tokio::test]
async fn a_seed_trunk_needs_a_seed_pattern_for_emergency_calls() {
    let pattern = json!({
        "id": "rp", "partition_id": "pt", "pattern": "911",
        "pattern_type": "exact", "route_group_id": "seeded",
    });
    let seed = |patterns: Value| {
        json!({
            "trunk_groups": [trunk_group("seeded", "192.0.2.7")],
            "partitions": [{"id": "pt", "name": "Pt"}],
            "calling_search_spaces": [{"id": "css", "name": "Css", "partitions": ["pt"]}],
            "route_patterns": patterns,
        })
    };
    let mut unrouted = Vec::new();
    for (patterns, default_css) in [
        (json!([]), true),
        (json!([&pattern]), false),
        (json!([&pattern]), true),
    ] {
        let f = fixture(true);
        f.tables.set_unavailable(true);
        std::fs::write(&f.seed, seed(patterns).to_string()).unwrap();
        if default_css {
            let router = f.state.sbc_router().unwrap();
            router.write().await.set_default_css("css");
        }
        assert!(f.start().await.is_some(), "a retry task");
        assert!(f.stack().has_trunks().await);
        unrouted.push(unroutable(&f).await);
        f.signal.request_shutdown();
    }
    assert!(unrouted[0] > 0);
    assert_eq!(unrouted[1], unrouted[0]);
    assert_eq!(unrouted[2], unrouted[0] - 1, "911 has a route");
}

/// What the log says about a trunk host whose lookup ended without an
/// answer, and about an unusable database URL, which nothing retries.
///
/// `tracing` decides once per process whether a message is wanted, so the
/// test runs itself again, alone in a process of its own.
#[tokio::test]
async fn the_log_names_unanswered_hosts_and_promises_no_vain_retry() {
    const LOG: &str = "SBC_QA_SAVED_CONFIG_LOG";
    let Some(log) = std::env::var_os(LOG) else {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("log");
        let name = "saved_config::tests::the_log_names_unanswered_hosts_and_promises_no_vain_retry";
        let mut child = std::process::Command::new(std::env::current_exe().unwrap());
        child
            .args([name, "--exact", "--test-threads=1"])
            .env(LOG, &log);
        let ran = tokio::task::spawn_blocking(move || child.output()).await;
        let out = ran.unwrap().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "{stdout}"
        );
        let text = std::fs::read_to_string(&log).unwrap();
        let line = |part: &str| text.lines().find(|l| l.contains(part)).expect(part);
        let hosts = line("could not be looked up");
        assert!(hosts.contains("no-answer.invalid"), "{hosts}");
        assert!(!hosts.contains("no-address.invalid"), "{hosts}");
        let policy = line("Saved route patterns not loaded");
        assert!(policy.contains("daemon restarted"), "{policy}");
        assert!(!policy.contains("next attempt"), "{policy}");
        return;
    };
    let file = Arc::new(std::fs::File::create(log).unwrap());
    let to_file = tracing_subscriber::fmt().with_ansi(false).with_writer(file);
    tracing::subscriber::set_global_default(to_file.finish()).unwrap();

    let groups = ["no-answer.invalid", "no-address.invalid"].map(|host| trunk_group("g", host));
    let resolve = |host: &str| {
        assert_ne!(host, "no-answer.invalid", "this lookup ends early");
        Vec::new()
    };
    let limit = Duration::from_secs(60);
    let _ = api_server::resolve_saved_hosts(&groups, limit, resolve).await;

    let f = fixture(false);
    let retry = load_at_start(&f.state, Database::Unusable, &f.seed, &f.signal).await;
    assert!(retry.is_none());
}

/// The key of a trunk group in a JSON file is its id, as for a row.
#[tokio::test]
async fn trunk_groups_of_json_files_use_their_keys() {
    let f = fixture(false);
    let mut loader = loader_in_an_outage(&f, &[]);
    let groups = [("key".to_string(), trunk_group("other", "192.0.2.1"))];
    loader
        .add_json_entries(groups.into(), JsonEntries::new())
        .await;
    assert_eq!(id_of(&loader.from_files.trunk_groups[0]), "key");
    let store = f.state.mem_store.read().await;
    assert_eq!(id_of(&store.trunk_groups["key"]), "key");
}

/// Without a database the JSON files are the saved configuration: they win
/// over the seed file. As a stand-in they do not.
#[tokio::test]
async fn json_files_win_over_the_seed_only_without_a_database() {
    for stand_in in [false, true] {
        let f = fixture(false);
        let mut loader = loader_in_an_outage(&f, &["both"]);
        if !stand_in {
            loader.source = Database::None;
        }
        {
            let mut store = f.state.mem_store.write().await;
            let seeded = trunk_group("both", "192.0.2.1");
            store.trunk_groups.insert("both".to_string(), seeded);
            let number = json!({"user": "seed"});
            store
                .directory_numbers
                .insert("+12025550141".into(), number);
        }
        let files = [trunk_group("both", "192.0.2.2")];
        use_json_files(&mut loader, &files, &[("+12025550141", "file")]).await;
        let (host, user) = if stand_in {
            ("192.0.2.1", "seed")
        } else {
            ("192.0.2.2", "file")
        };
        assert_eq!(trunk_host(&f, "both").await.unwrap(), host);
        let found = f.stack().lookup_did("+12025550141").await;
        assert_eq!(found.as_deref(), Some(user));
        assert_eq!(loader.from_files.trunk_groups.len(), 0);
        assert!(loader.from_files.dids.is_empty());
    }
}

/// P10-010, NIST-016: saved documents that cannot be used are counted, and
/// the audit record names the number.
#[tokio::test]
async fn unusable_saved_plans_and_groups_are_reported() {
    let f = fixture(true);
    save_trunk(&f, "carriers").await;
    let stores = f.state.config_stores().unwrap();
    for id in ["empty-1", "empty-2"] {
        let plan = json!({"id": id, "entries": []});
        stores.dial_plans.upsert(id, &plan, "t").await.unwrap();
    }
    let mut group = trunk_group("bad", "192.0.2.3");
    group["trunks"][0]["max_calls"] = json!(u64::MAX);
    stores
        .trunk_groups
        .upsert("bad", &group, "t")
        .await
        .unwrap();
    let capture = uc_audit::capture::start();
    assert!(f.start().await.is_none());
    let events: Vec<String> = capture.events().iter().map(|e| format!("{e:?}")).collect();
    for resource in ["DialPlans refused=2", "TrunkGroups refused=1"] {
        let found = |e: &&String| e.contains("saved-config-rejected") && e.contains(resource);
        assert_eq!(events.iter().filter(found).count(), 1, "{resource}");
    }
    assert!(trunk_host(&f, "carriers").await.is_some());
}

/// PERF-008: DIDs of the seed file that were written before an attempt ended
/// are not written again.
#[tokio::test]
async fn the_seed_dids_go_on_where_the_last_attempt_ended() {
    let f = fixture(true);
    let stores = f.state.config_stores().unwrap();
    let number = |did: &str| DirectoryNumber::from_json(json!({"did": did, "user": "u"})).unwrap();
    let dids = ["+12025550141", "+12025550142", "+12025550143"];
    let mut seed: VecDeque<_> = dids.iter().map(|did| number(did)).collect();
    f.tables.fail_after(2);
    assert!(read_directory(stores, &mut seed).await.is_err());
    let left: Vec<_> = seed.iter().map(|n| n.did.as_str()).collect();
    assert_eq!(left, ["+12025550143"]);
    f.tables.set_unavailable(false);
    let all = read_directory(stores, &mut seed).await.unwrap();
    assert_eq!(all.len(), 3);
    assert!(seed.is_empty());
}

/// Several names are looked up at the same time: each lookup here waits for
/// the others.
#[tokio::test]
async fn names_are_looked_up_at_the_same_time() {
    use std::sync::{Condvar, Mutex, PoisonError};
    const NAMES: usize = 8;
    let groups: Vec<Value> = (0..NAMES)
        .map(|n| trunk_group(&format!("g{n}"), &format!("host-{n}.invalid")))
        .collect();
    let started = Arc::new((Mutex::new(0_usize), Condvar::new()));
    let together = Arc::new(Mutex::new(0_usize));
    let resolve = {
        let (started, together) = (Arc::clone(&started), Arc::clone(&together));
        // Runs on a blocking thread, as the system resolver does.
        move |_: &str| {
            let (count, changed) = &*started;
            let mut running = count.lock().unwrap_or_else(PoisonError::into_inner);
            *running += 1;
            changed.notify_all();
            let (running, wait) = changed
                .wait_timeout_while(running, Duration::from_secs(1), |n| *n < NAMES)
                .unwrap_or_else(PoisonError::into_inner);
            drop(running);
            if !wait.timed_out() {
                *together.lock().unwrap_or_else(PoisonError::into_inner) += 1;
            }
            Vec::new()
        }
    };
    let limit = Duration::from_secs(60);
    let _ = api_server::resolve_saved_hosts(&groups, limit, resolve).await;
    assert_eq!(*together.lock().unwrap(), NAMES);
}

/// PERF-010: an IP address is not looked up, so it does not wait for names
/// that are; IPv6 too (NIST 800-53 Rev5: SC-5).
#[tokio::test]
async fn addresses_do_not_wait_for_a_lookup() {
    let groups = [
        trunk_group("v4", "192.0.2.1"),
        trunk_group("v6", "2001:db8::1"),
        trunk_group("name", "host.invalid"),
    ];
    let asked = Arc::new(std::sync::Mutex::new(Vec::new()));
    let resolve = {
        let asked = Arc::clone(&asked);
        move |host: &str| {
            asked.lock().unwrap().push(host.to_string());
            Vec::new()
        }
    };
    let limit = Duration::from_secs(60);
    let hosts = api_server::resolve_saved_hosts(&groups, limit, resolve).await;
    assert_eq!(*asked.lock().unwrap(), ["host.invalid"]);
    let f = fixture(false);
    for (group, ip) in groups.iter().zip(["192.0.2.1", "2001:db8::1"]) {
        let installed = api_server::load_trunk_group_to_router(&f.state, group, &hosts).await;
        assert_eq!(installed, Ok(true));
        assert!(is_source_of(&f, ip, id_of(group)).await, "{ip}");
    }
}

/// PERF-007: dead name servers cost one limit in total, and hosts that did
/// answer are used.
#[tokio::test]
async fn slow_name_lookups_end_together() {
    let groups: Vec<Value> = (0..40)
        .map(|n| trunk_group(&format!("g{n}"), &format!("host-{n}.invalid")))
        .chain([trunk_group("ok", "ok.invalid")])
        .collect();
    let (release, blocked) = std::sync::mpsc::channel::<()>();
    let blocked = Arc::new(std::sync::Mutex::new(blocked));
    let running = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let resolve = {
        let running = Arc::clone(&running);
        move |host: &str| {
            if host == "ok.invalid" {
                return vec!["192.0.2.1".parse().unwrap()];
            }
            running.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            // Until the test ends.
            let ended = blocked.lock().unwrap().recv();
            assert!(ended.is_err());
            Vec::new()
        }
    };
    let begin = std::time::Instant::now();
    let limit = Duration::from_millis(500);
    // Only 16 run at once, so the answer of `ok` may wait behind the others:
    // it is asked alone first.
    let alone = api_server::resolve_saved_hosts(&groups[40..], limit, resolve.clone()).await;
    let _all = api_server::resolve_saved_hosts(&groups, limit, resolve).await;
    assert!(begin.elapsed() < limit * 4, "{:?}", begin.elapsed());
    assert!(running.load(std::sync::atomic::Ordering::Relaxed) <= 16);
    drop(release);

    let f = fixture(false);
    let installed = api_server::load_trunk_group_to_router(&f.state, &groups[40], &alone).await;
    assert_eq!(installed, Ok(true));
    assert!(is_source_of(&f, "192.0.2.1", "ok").await);
}
