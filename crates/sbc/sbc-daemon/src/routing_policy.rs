//! The saved routing policy (partitions, calling search spaces, route
//! lists, route patterns) on its way into the SIP stack's `SbcRouter`.
//!
//! Every path ends here: the seed file, the load from the database
//! ([`crate::saved_config`]) and the gRPC sync after an API write. A document
//! is parsed by [`sbc_config_store::route_policy`]; one that is refused is
//! never reported as applied, and one that was meant as a block is never
//! treated as "allowed" (see [`install_pattern`]).
//!
//! ## NIST 800-53 Rev5: AC-3 (Access Enforcement), CM-6, SI-10

use std::collections::BTreeSet;
use std::sync::PoisonError;
use std::sync::atomic::Ordering;

use sbc_config_store::route_policy::{
    block_intent, parse_css, parse_partition, parse_route_list, parse_route_pattern, salvage_block,
};
use sbc_config_store::{ConfigStoreResult, RoutePolicyError, RoutePolicyKind};
use serde_json::Value;
use tracing::{error, info, warn};
use uc_routing::{
    CallingSearchSpace, DefaultCssState, Partition, PatternUpdate, RouteList, RoutePattern,
    SbcRouter, SbcRouterStats,
};

use crate::api_server::AppState;
use crate::config_stores::RoutingStores;
use crate::signaling_audit::audit_field;
use crate::sip_stack::{ROUTE_PATTERN_REJECTED, SavedTable, SyncWindow};

/// Number of route patterns above which start-up warns. Nothing is cut off:
/// that could drop a block.
const MANY_PATTERNS: usize = 10_000;

/// One stored document with the key of its row.
#[derive(Debug)]
struct PolicyRow {
    kind: RoutePolicyKind,
    /// The row's id, which a malformed body may lack. In a seed file the
    /// document's id, else its position.
    key: String,
    body: Value,
}

impl PolicyRow {
    /// A row of the database.
    fn saved(kind: RoutePolicyKind, key: String, body: Value) -> Self {
        let body = with_row_id(entity_name(kind), &key, body);
        Self { kind, key, body }
    }
}

/// The document of row `key`, with that key as its id.
///
/// The key is what a removal names, what other rows refer to, and unique; the
/// id inside the document is none of these. A document that says otherwise is
/// taken under its key, with a warning, so that it can neither replace
/// another one nor outlive its row.
///
/// ## NIST 800-53 Rev5: AC-3, CM-3, SI-10
pub fn with_row_id(what: &str, key: &str, mut body: Value) -> Value {
    if let Some(fields) = body.as_object_mut()
        && fields.get("id").and_then(Value::as_str) != Some(key)
    {
        warn!(
            what,
            id = key,
            "The document of this row has another id or none; the id of the row is used. Save it again to correct it"
        );
        fields.insert("id".to_string(), Value::String(key.to_string()));
    }
    body
}

/// Routing-policy documents as stored, in dependency order.
#[derive(Debug, Default)]
pub struct PolicyRows(Vec<PolicyRow>);

impl PolicyRows {
    /// The routing-policy sections of a seed file; an absent one is empty.
    ///
    /// # Errors
    /// A section is not a list, so it is not known what it would block.
    pub fn from_seed(seed: &Value) -> Result<Self, String> {
        let mut rows = Vec::new();
        for (kind, section) in [
            (RoutePolicyKind::Partition, "partitions"),
            (RoutePolicyKind::CallingSearchSpace, "calling_search_spaces"),
            (RoutePolicyKind::RouteList, "route_lists"),
            (RoutePolicyKind::RoutePattern, "route_patterns"),
        ] {
            let items = match seed.get(section) {
                None | Some(Value::Null) => continue,
                Some(Value::Array(items)) => items,
                Some(_) => return Err(format!("{section} is not an array")),
            };
            rows.extend(items.iter().enumerate().map(|(position, body)| PolicyRow {
                kind,
                key: match id_of(body) {
                    "" => format!("seed {section}[{position}]"),
                    id => id.to_string(),
                },
                body: body.clone(),
            }));
        }
        Ok(Self(rows))
    }

    /// Reads all four tables, or fails when one cannot be read.
    pub async fn read(stores: &RoutingStores) -> ConfigStoreResult<Self> {
        let (partitions, css, lists, patterns) = tokio::try_join!(
            stores.partitions.list_rows(),
            stores.css.list_rows(),
            stores.route_lists.list_rows(),
            stores.route_patterns.list_rows(),
        )?;
        let mut rows = Vec::new();
        for (kind, table) in [
            (RoutePolicyKind::Partition, partitions),
            (RoutePolicyKind::CallingSearchSpace, css),
            (RoutePolicyKind::RouteList, lists),
            (RoutePolicyKind::RoutePattern, patterns),
        ] {
            rows.extend(
                table
                    .into_iter()
                    .map(|(key, body)| PolicyRow::saved(kind, key, body)),
            );
        }
        Ok(Self(rows))
    }
}

/// A parsed document. Parsing needs no lock and may be slow for a large
/// policy, so it is done before the router is locked.
struct Parsed {
    row: PolicyRow,
    result: Result<Entity, RoutePolicyError>,
}

enum Entity {
    Partition(Partition),
    Css(CallingSearchSpace),
    RouteList(RouteList),
    Pattern(RoutePattern),
}

impl Parsed {
    fn of(row: PolicyRow) -> Self {
        let body = &row.body;
        let result = match row.kind {
            RoutePolicyKind::Partition => parse_partition(body).map(Entity::Partition),
            RoutePolicyKind::CallingSearchSpace => parse_css(body).map(Entity::Css),
            RoutePolicyKind::RouteList => parse_route_list(body).map(Entity::RouteList),
            RoutePolicyKind::RoutePattern => parse_route_pattern(body).map(Entity::Pattern),
        };
        Self { row, result }
    }
}

/// What is in force for a refused document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Effect {
    /// The version installed before, or nothing.
    PreviousKept,
    /// A block made from its usable fields.
    InstalledAsBlock,
    /// The same, but it is not known which partition it belongs to: calls
    /// that use a CSS are not compared with it.
    InstalledWithoutPartition,
    /// Nothing: it was meant as a block and cannot be enforced.
    NotEnforceable,
}

impl Effect {
    const fn name(self) -> &'static str {
        match self {
            Self::PreviousKept => "previous-kept",
            Self::InstalledAsBlock => "installed-as-block",
            Self::InstalledWithoutPartition => "installed-without-partition",
            Self::NotEnforceable => "block-not-enforceable",
        }
    }
}

/// A refused document, reported once the router is unlocked.
struct Rejection {
    kind: RoutePolicyKind,
    key: String,
    error: RoutePolicyError,
    effect: Effect,
}

impl Rejection {
    fn new(row: PolicyRow, error: RoutePolicyError, effect: Effect) -> Self {
        Self {
            kind: row.kind,
            key: row.key,
            error,
            effect,
        }
    }

    /// Logs and audits it.
    fn report(&self) {
        let (what, id, error, effect) = (
            entity_name(self.kind),
            &self.key,
            &self.error,
            self.effect.name(),
        );
        warn!(what, id, %error, effect, "Routing policy document rejected");
        match self.effect {
            Effect::PreviousKept | Effect::InstalledAsBlock => {}
            Effect::InstalledWithoutPartition => {
                error!(
                    id,
                    "A blocked route pattern names no partition; it does not apply to calls with a calling search space (default CSS included). Correct it"
                );
            }
            Effect::NotEnforceable => {
                error!(id, "A blocked route pattern cannot be enforced; correct it");
            }
        }
        if self.kind == RoutePolicyKind::RoutePattern {
            ROUTE_PATTERN_REJECTED.fetch_add(1, Ordering::Relaxed);
        }
        let resource = format!("{what}={id} field={} effect={effect}", error.field());
        audit_policy("route-policy-rejected", &resource, false);
    }
}

/// State of the routing policy next to the router itself.
#[derive(Default)]
pub struct RoutingPolicy {
    /// Row keys of stored blocks that are not, or not fully, in force. As
    /// many as there are bad rows in the operator's database.
    unenforceable: std::sync::Mutex<BTreeSet<String>>,
}

impl RoutingPolicy {
    /// Stored blocks that are not, or not fully, in force.
    pub fn unenforceable_blocks(&self) -> usize {
        self.unenforceable().len()
    }

    fn unenforceable(&self) -> std::sync::MutexGuard<'_, BTreeSet<String>> {
        self.unenforceable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// The id of a document.
fn id_of(body: &Value) -> &str {
    body.get("id").and_then(Value::as_str).unwrap_or_default()
}

const fn entity_name(kind: RoutePolicyKind) -> &'static str {
    match kind {
        RoutePolicyKind::Partition => "partition",
        RoutePolicyKind::CallingSearchSpace => "css",
        RoutePolicyKind::RouteList => "route_list",
        RoutePolicyKind::RoutePattern => "route_pattern",
    }
}

const fn table_of(kind: RoutePolicyKind) -> SavedTable {
    match kind {
        RoutePolicyKind::Partition => SavedTable::Partitions,
        RoutePolicyKind::CallingSearchSpace => SavedTable::CallingSearchSpaces,
        RoutePolicyKind::RouteList => SavedTable::RouteLists,
        RoutePolicyKind::RoutePattern => SavedTable::RoutePatterns,
    }
}

/// Records a finding about the saved configuration. `resource` holds ids and
/// field names only.
///
/// ## NIST 800-53 Rev5: AU-2, AU-3, AU-12, CM-6
pub fn audit_policy(policy: &str, resource: &str, granted: bool) {
    uc_audit::log_event(uc_audit::AuditEvent::AuthorizationDecision(
        uc_audit::event::AuthorizationDecision {
            identity: "sbc".to_string(),
            resource: audit_field(resource),
            action: "ROUTE_POLICY".to_string(),
            granted,
            policy: policy.to_string(),
            source_ip: None,
        },
    ));
}

/// Installs a route pattern. A refused one that was meant as a block
/// ([`block_intent`]):
///
/// 1. is installed as a block when its pattern is usable: in its partition,
///    else in that of the pattern in force under its id. When neither is
///    known it applies only to calls that are compared with every block, so
///    it also counts as not enforceable;
/// 2. else leaves the previous block of that id in force;
/// 3. else is counted as not enforceable.
///
/// Any other refused pattern keeps its previous version. All cases give a
/// [`Rejection`], so none is reported as applied.
///
/// ## NIST 800-53 Rev5: AC-3, SI-10, CM-6
fn install_pattern(
    patterns: &mut PatternUpdate<'_>,
    unenforceable: &mut BTreeSet<String>,
    row: PolicyRow,
    error: RoutePolicyError,
) -> Rejection {
    let in_force = patterns.get(&row.key);
    let was_block = in_force.is_some_and(RoutePattern::is_blocked);
    let effect = if let Some(block) = salvage_block(&row.body, in_force) {
        drop(patterns.upsert(block.pattern));
        if block.partition_known {
            Effect::InstalledAsBlock
        } else {
            Effect::InstalledWithoutPartition
        }
    } else if was_block || !block_intent(&row.body) {
        Effect::PreviousKept
    } else {
        Effect::NotEnforceable
    };
    match effect {
        Effect::InstalledWithoutPartition | Effect::NotEnforceable => {
            unenforceable.insert(row.key.clone());
        }
        Effect::PreviousKept | Effect::InstalledAsBlock => {
            unenforceable.remove(&row.key);
        }
    }
    Rejection::new(row, error, effect)
}

/// Installs parsed documents and returns the refused ones, not reported
/// yet. A refused partition, CSS or route list keeps its previous version;
/// calls whose CSS is missing are screened against every block. The pattern
/// index is rebuilt once.
fn install(
    router: &mut SbcRouter,
    unenforceable: &mut BTreeSet<String>,
    documents: Vec<Parsed>,
) -> Vec<Rejection> {
    let mut rejected = Vec::new();
    let mut patterns = Vec::new();
    for Parsed { row, result } in documents {
        match result {
            Ok(Entity::Partition(partition)) => router.add_partition(partition),
            Ok(Entity::Css(css)) => router.add_css(css),
            Ok(Entity::RouteList(list)) => router.add_route_list(list),
            Ok(Entity::Pattern(pattern)) => patterns.push((row, Ok(pattern))),
            Err(e) if row.kind == RoutePolicyKind::RoutePattern => patterns.push((row, Err(e))),
            Err(e) => rejected.push(Rejection::new(row, e, Effect::PreviousKept)),
        }
    }
    router.update_patterns(|update| {
        for (row, result) in patterns {
            match result {
                Ok(pattern) => {
                    drop(update.upsert(pattern));
                    unenforceable.remove(&row.key);
                }
                Err(e) => rejected.push(install_pattern(update, unenforceable, row, e)),
            }
        }
    });
    rejected
}

/// Applies one document to the live router, for the gRPC sync. `id` is the
/// id of its row. Without a SIP stack there is nothing to apply it to.
///
/// # Errors
/// The document is refused; see [`install_pattern`] for what is in force
/// then.
// POAM: POA&M-534 (AC-3, CM-3) a sync reaches one daemon; others apply it at their next start.
pub async fn apply(
    state: &AppState,
    kind: RoutePolicyKind,
    id: &str,
    body: Value,
) -> Result<(), RoutePolicyError> {
    let document = Parsed::of(PolicyRow::saved(kind, id.to_string(), body));
    let changed = change(state, kind, |router, window| {
        let mut unenforceable = state.routing_policy.unenforceable();
        let rejection = install(router, &mut unenforceable, vec![document]).pop();
        // When nothing was installed, an older version that a load is about
        // to install is as good as the previous one.
        let installed = rejection.as_ref().is_none_or(|r| {
            matches!(
                r.effect,
                Effect::InstalledAsBlock | Effect::InstalledWithoutPartition
            )
        });
        if installed {
            window.note(table_of(kind), id);
        }
        rejection
    });
    match changed.await.flatten() {
        Some(rejection) => {
            rejection.report();
            Err(rejection.error)
        }
        None => Ok(()),
    }
}

/// Removes one entity from the live router. Returns whether there is one.
pub async fn remove(state: &AppState, kind: RoutePolicyKind, id: &str) -> bool {
    let removed = change(state, kind, |router, window| {
        window.note(table_of(kind), id);
        match kind {
            RoutePolicyKind::Partition => drop(router.remove_partition(id)),
            RoutePolicyKind::CallingSearchSpace => drop(router.remove_css(id)),
            RoutePolicyKind::RouteList => drop(router.remove_route_list(id)),
            RoutePolicyKind::RoutePattern => {
                drop(router.remove_route_pattern(id));
                state.routing_policy.unenforceable().remove(id);
            }
        }
    });
    removed.await.is_some()
}

/// Runs one change of a sync under the router's write lock. Afterwards it
/// reports calling search spaces in use that this change left without the
/// blocks they had. `None` without a SIP stack.
///
/// ## NIST 800-53 Rev5: CM-6, SI-4
async fn change<T>(
    state: &AppState,
    kind: RoutePolicyKind,
    update: impl FnOnce(&mut SbcRouter, &SyncWindow) -> T,
) -> Option<T> {
    let stack = state.sip_stack.as_ref()?;
    let scopes = matches!(
        kind,
        RoutePolicyKind::Partition | RoutePolicyKind::CallingSearchSpace
    );
    let used = if scopes {
        stack.inbound_css_ids().await
    } else {
        BTreeSet::new()
    };
    let (result, problems) = {
        let mut router = stack.sbc_router().write().await;
        let before = css_problems(&router, &used, scopes);
        let result = update(&mut router, stack.sync_window());
        let mut after = css_problems(&router, &used, scopes);
        drop(router);
        after.retain(|problem| !before.contains(problem));
        (result, after)
    };
    problems.iter().for_each(CssProblem::report);
    Some(result)
}

/// Why a calling search space in use may not select the blocks it should.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum CssProblem {
    /// `routing.default_css` names one that does not exist.
    DefaultUnknown,
    /// It lists no partition, so no block applies to its calls.
    Empty(String),
    /// It lists a partition that is not saved.
    UnknownPartition(String, String),
}

impl CssProblem {
    /// ## NIST 800-53 Rev5: CM-6, SI-4, AU-2
    fn report(&self) {
        match self {
            Self::DefaultUnknown => {
                error!(
                    "routing.default_css names a calling search space that does not exist; blocked patterns of every partition apply until it does"
                );
                audit_policy("default-css-unknown", "routing.default_css", false);
            }
            Self::Empty(css) => warn!(
                %css,
                "Calling search space in use lists no partition; no blocked pattern applies to its calls"
            ),
            Self::UnknownPartition(css, partition) => warn!(
                %css,
                %partition,
                "Calling search space in use lists a partition that does not exist"
            ),
        }
    }
}

/// The problems of the default CSS and of the `used` ones, the ids trunk
/// groups name; nothing unless `wanted`. A CSS holds at most
/// `MAX_CSS_PARTITIONS` partitions.
fn css_problems(router: &SbcRouter, used: &BTreeSet<String>, wanted: bool) -> BTreeSet<CssProblem> {
    let mut problems = BTreeSet::new();
    if !wanted {
        return problems;
    }
    if router.stats().default_css == DefaultCssState::Unknown {
        problems.insert(CssProblem::DefaultUnknown);
    }
    let used = used.iter().map(String::as_str).chain(router.default_css());
    for css in used.filter_map(|id| router.get_css(id)) {
        let id = || css.id().to_string();
        if css.partitions().is_empty() {
            problems.insert(CssProblem::Empty(id()));
        }
        for partition in css.partitions() {
            if router.get_partition(partition).is_none() {
                problems.insert(CssProblem::UnknownPartition(id(), partition.clone()));
            }
        }
    }
    problems
}

/// Installs the routing policy of a seed file.
pub async fn seed(state: &AppState, rows: PolicyRows) {
    let read = rows.0.len();
    let rejected = load(state, rows).await;
    info!(read, rejected, "Seeded routing policy");
}

/// Installs saved rows, except those a sync has changed since they were
/// read ([`SyncWindow`]). Returns how many were refused.
pub async fn load(state: &AppState, rows: PolicyRows) -> usize {
    let Some(stack) = state.sip_stack.as_ref() else {
        return 0;
    };
    let mut documents: Vec<Parsed> = rows.0.into_iter().map(Parsed::of).collect();
    let rejected = {
        let mut router = stack.sbc_router().write().await;
        let window = stack.sync_window();
        documents.retain(|d| !window.is_noted(table_of(d.row.kind), &d.row.key));
        install(
            &mut router,
            &mut state.routing_policy.unenforceable(),
            documents,
        )
    };
    rejected.iter().for_each(Rejection::report);
    if !rejected.is_empty() {
        warn!(
            rejected = rejected.len(),
            "Saved routing policy documents refused"
        );
    }
    rejected.len()
}

/// Logs what is in force, and reports problems of the calling search spaces
/// in use.
///
/// ## NIST 800-53 Rev5: CM-6, SI-4, AU-2
pub async fn log_summary(state: &AppState) {
    let Some(stack) = state.sip_stack.as_ref() else {
        return;
    };
    let used = stack.inbound_css_ids().await;
    let (in_force, problems) = {
        let router = stack.sbc_router().read().await;
        (router.stats(), css_problems(&router, &used, true))
    };
    let SbcRouterStats {
        patterns,
        blocked,
        css,
        default_css,
    } = in_force;
    info!(
        active = patterns,
        blocked,
        css,
        blocks_not_enforceable = state.routing_policy.unenforceable_blocks(),
        ?default_css,
        "Route patterns in force for calls to trunks"
    );
    if patterns > MANY_PATTERNS {
        warn!(
            patterns,
            "Very many route patterns; every call without a CSS is compared with all blocked ones"
        );
    }
    problems.iter().for_each(CssProblem::report);
}

/// Gauges of the routing policy: name and help.
///
/// ## NIST 800-53 Rev5: SI-4 (System Monitoring), CM-6
pub const POLICY_METRICS: [(&str, &str); 5] = [
    (
        "sbc_route_patterns_active",
        "Route patterns in force, blocked ones included",
    ),
    (
        "sbc_route_patterns_blocked",
        "Blocked route patterns in force",
    ),
    (
        "sbc_route_blocks_unenforceable",
        "Stored blocks that are malformed and not in force, or not for calls with a calling search space",
    ),
    (
        "sbc_route_policy_unavailable",
        "1 while the saved routing policy is not loaded, or the seed file is not usable, and calls to trunks are refused",
    ),
    (
        "sbc_route_default_css_unknown",
        "1 while routing.default_css names a calling search space that does not exist",
    ),
];

/// Values of [`POLICY_METRICS`]. `None` while the router is being written;
/// the gauges then keep their last values.
pub fn metric_values(state: &AppState) -> Option<[u64; POLICY_METRICS.len()]> {
    let stack = state.sip_stack.as_ref()?;
    let in_force = stack.sbc_router().try_read().ok()?.stats();
    let count = |n: usize| u64::try_from(n).unwrap_or(u64::MAX);
    Some([
        count(in_force.patterns),
        count(in_force.blocked),
        count(state.routing_policy.unenforceable_blocks()),
        u64::from(!stack.route_policy_loaded()),
        u64::from(in_force.default_css == DefaultCssState::Unknown),
    ])
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]
#[path = "routing_policy_tests.rs"]
pub mod tests;
