//! Brings the saved configuration into the SIP stack at start: seed file,
//! JSON files of a single-pod installation, and database (DID mappings, dial
//! plans, trunk groups, routing policy).
//!
//! What could not be loaded from the database at start is retried until it
//! is. Until the routing policy is loaded, and as long as the seed file is
//! unusable, non-emergency calls to trunks are refused, because it is not
//! known which are blocked. Emergency calls and calls to registered phones
//! are not refused for that, but they need what they use: when the only
//! trunks are in the database, no call reaches a trunk, an emergency call
//! included. The start log says so, see [`start_findings`].
//!
//! The JSON files stand in for the database while it cannot be read. What
//! they alone hold is taken out again when the database has been read, so an
//! entry deleted there does not live on.
//!
//! ## NIST 800-53 Rev5: AC-3 (Access Enforcement), CM-6, SC-24 (Fail in Known State)

use std::collections::{BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use sbc_config_store::{ConfigStoreResult, DirectoryNumber};
use serde_json::Value;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tracing::{debug, error, info, warn};

use crate::api_server::{self, AppState, MemStore, RESOLVE_LIMIT};
use crate::config_stores::{ATTEMPT_TIMEOUT, ConfigStores, JsonFile, Source};
use crate::routing_policy::{self, PolicyRows, audit_policy, with_row_id};
use crate::shutdown::ShutdownSignal;
use crate::sip_stack::SipStack;

/// Time for the connection at start: Postgres may come up with the daemon.
///
/// With [`START_IMPORT_LIMIT`], [`READ_TIMEOUT`], [`REREAD_TIMEOUT`] and
/// [`RESOLVE_LIMIT`] (once for the trunk groups of the files, once for those
/// of the database) the start waits at most 135 s, less than the chart's
/// startup probe allows (155 s).
const START_BUDGET: Duration = Duration::from_secs(60);
/// Longest read of one part. The parts are read at the same time.
const READ_TIMEOUT: Duration = Duration::from_secs(20);
/// Longest second read of the trunk groups, after a sync during the load.
const REREAD_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest import of JSON files at first. One that takes longer is rolled
/// back and repeated by the retry with twice the time. Short, because the
/// tables that need no import are read after it.
const START_IMPORT_LIMIT: Duration = Duration::from_secs(20);
/// Longest import at all: enough for tens of thousands of entries.
const IMPORT_LIMIT: Duration = Duration::from_secs(300);
/// Pause between two attempts after the start. Equal to the `Retry-After`
/// callers get meanwhile.
pub const RETRY_INTERVAL: Duration = Duration::from_secs(30);

/// A part of the saved configuration that is loaded on its own, so that one
/// unreadable table does not keep the others out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Part {
    DirectoryNumbers,
    DialPlans,
    TrunkGroups,
    RoutingPolicy,
}

impl Part {
    const ALL: [Self; 4] = [
        Self::DirectoryNumbers,
        Self::DialPlans,
        Self::TrunkGroups,
        Self::RoutingPolicy,
    ];
}

/// What one attempt read; `None` for a part that was not wanted or failed.
struct Rows {
    directory: Option<Vec<DirectoryNumber>>,
    /// `(row id, document)`.
    dial_plans: Option<Vec<(String, Value)>>,
    trunk_groups: Option<Vec<(String, Value)>>,
    policy: Option<PolicyRows>,
}

/// The entries of a JSON file by their key.
type JsonEntries = std::collections::HashMap<String, Value>;

/// What the JSON files put in force in place of the database.
#[derive(Default)]
struct FileEntries {
    trunk_groups: Vec<Value>,
    dids: BTreeSet<String>,
}

/// Loads the database part and remembers what is still missing.
struct Loader<S> {
    state: Arc<AppState>,
    stack: Arc<SipStack>,
    source: S,
    pending: BTreeSet<Part>,
    /// DIDs of the seed file, until they are written to the database.
    seed_dids: VecDeque<DirectoryNumber>,
    /// Trunk groups the seed file put in force. They win over the database.
    seed_groups: BTreeSet<String>,
    /// Entries to take out when the database has been read.
    from_files: FileEntries,
    /// Saved trunk groups and dial plans that could not be used.
    refused: usize,
    /// JSON files whose import has not ended well. Until then their tables
    /// are not complete, and the files stand in for them.
    to_import: BTreeSet<JsonFile>,
    /// Time for the next import.
    import_limit: Duration,
}

/// Loads the saved configuration, before any SIP message is handled.
///
/// When a part cannot be loaded, one task retries until it succeeds or the
/// daemon stops; its handle is returned.
///
/// ## NIST 800-53 Rev5: AC-3, SC-24 (Fail in Known State), AU-2, SI-4
pub async fn load_at_start<S: Source>(
    state: &Arc<AppState>,
    source: S,
    seed: &Path,
    signal: &ShutdownSignal,
) -> Option<JoinHandle<()>> {
    let stack = state.sip_stack.clone()?;
    let mut loader = Loader::new(state, &stack, source);
    let connected = if loader.pending.is_empty() {
        Ok(())
    } else {
        loader.connect(START_BUDGET).await
    };
    loader.apply_files(seed).await;
    match connected {
        Ok(()) => loader.load().await,
        Err(reason) => error!(%reason, "Configuration database not available"),
    }
    loader.report_start().await;
    routing_policy::log_summary(state).await;
    stack.check_emergency_routability().await;
    if loader.pending.is_empty() || !loader.can_retry() {
        return None;
    }
    let signal = signal.clone();
    Some(tokio::spawn(async move {
        tokio::select! {
            () = signal.wait_for_shutdown() => {}
            () = loader.retry_until_loaded() => {}
        }
    }))
}

/// The seed file; `Ok(None)` when there is none.
///
/// # Errors
/// It exists and cannot be read, or is not a JSON object.
fn read_seed(path: &Path) -> Result<Option<Value>, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let seed: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    if !seed.is_object() {
        return Err("it is not a JSON object".to_string());
    }
    Ok(Some(seed))
}

/// The items of a section of the seed file that does not hold blocks.
fn seed_section<'a>(seed: &'a Value, name: &str) -> &'a [Value] {
    match seed.get(name) {
        None | Some(Value::Null) => &[],
        Some(Value::Array(items)) => items,
        Some(_) => {
            error!(section = name, "Seed section is not an array; ignored");
            &[]
        }
    }
}

/// What [`install_trunk_groups`] did.
#[derive(Default)]
struct InstalledGroups {
    /// Not those a sync has changed since they were read.
    ids: BTreeSet<String>,
    /// Those a sync has changed or removed since they were read.
    synced: BTreeSet<String>,
    /// Groups that are not valid.
    refused: usize,
}

/// Puts trunk groups into the SIP router, with their sources and peers, and
/// starts their OPTIONS and registration services. The only place that does
/// this for saved groups.
///
/// ## NIST 800-53 Rev5: AC-3, AC-4, CM-6, SC-5
async fn install_trunk_groups(state: &Arc<AppState>, groups: &[Value]) -> InstalledGroups {
    let mut done = InstalledGroups::default();
    let resolve = crate::sip_stack::resolve_trunk_host_ips;
    let hosts = api_server::resolve_saved_hosts(groups, RESOLVE_LIMIT, resolve).await;
    for group in groups {
        let id = id_of(group);
        match api_server::load_trunk_group_to_router(state, group, &hosts).await {
            Ok(true) => {
                done.ids.insert(id.to_string());
            }
            Ok(false) => {
                debug!(trunk_group = id, "Trunk group left as it is");
                done.synced.insert(id.to_string());
                continue;
            }
            Err(e) => {
                warn!(trunk_group = id, error = %e, "Saved trunk group rejected");
                done.refused = done.refused.saturating_add(1);
                continue;
            }
        }
        start_group_services(state, group);
    }
    done
}

/// Starts the services of every trunk of `group`.
fn start_group_services(state: &Arc<AppState>, group: &Value) {
    let trunks = group.get("trunks").and_then(Value::as_array);
    for trunk in trunks.into_iter().flatten() {
        api_server::start_trunk_services(state, trunk);
    }
}

/// The id of a document.
fn id_of(document: &Value) -> &str {
    let id = document.get("id").and_then(Value::as_str);
    id.unwrap_or_default()
}

/// The result of reading `part`, or `None` with a warning.
async fn read_part<T>(part: Part, read: impl Future<Output = ConfigStoreResult<T>>) -> Option<T> {
    read_within(READ_TIMEOUT, part, read).await
}

/// [`read_part`] with another limit.
async fn read_within<T>(
    limit: Duration,
    part: Part,
    read: impl Future<Output = ConfigStoreResult<T>>,
) -> Option<T> {
    match timeout(limit, read).await {
        Ok(Ok(rows)) => Some(rows),
        Ok(Err(e)) => {
            warn!(?part, error = %e, "Saved configuration could not be read");
            None
        }
        Err(_) => {
            warn!(?part, "Reading the saved configuration timed out");
            None
        }
    }
}

impl<S: Source> Loader<S> {
    /// Nothing loaded yet. With stores that are open already, there is
    /// nothing to import.
    fn new(state: &Arc<AppState>, stack: &Arc<SipStack>, source: S) -> Self {
        let opened = state.config_stores().is_some();
        let configured = opened || source.is_configured();
        Self {
            state: Arc::clone(state),
            stack: Arc::clone(stack),
            pending: Part::ALL.into_iter().filter(|_| configured).collect(),
            source,
            seed_dids: VecDeque::new(),
            seed_groups: BTreeSet::new(),
            from_files: FileEntries::default(),
            refused: 0,
            to_import: JsonFile::ALL.into_iter().filter(|_| !opened).collect(),
            import_limit: START_IMPORT_LIMIT,
        }
    }

    /// Whether a later attempt can succeed. An unreadable URL stays so until
    /// a restart.
    fn can_retry(&self) -> bool {
        self.state.config_stores().is_some() || self.source.can_recover()
    }

    /// Opens the database if that has not been done, makes the stores known
    /// to the sync services, and imports the JSON files that are left.
    ///
    /// # Errors
    /// The database could not be opened.
    async fn connect(&mut self, budget: Duration) -> Result<(), String> {
        if self.state.config_stores().is_none() {
            let stores = self.source.open(budget).await?;
            self.state.set_config_stores(stores);
            info!("Configuration database opened");
        }
        self.import_files().await;
        Ok(())
    }

    /// Imports the JSON files in `to_import`, side by side, and takes those
    /// out that need no other attempt. An import that is given up is rolled
    /// back. The daemon does not read the phones, so their import is only
    /// tried once per start.
    ///
    /// ## NIST 800-53 Rev5: CP-10(2) (Transaction Recovery), SC-5
    async fn import_files(&mut self) {
        let Some(stores) = self.state.config_stores() else {
            return;
        };
        let import = async |file: JsonFile| {
            if !self.to_import.contains(&file) {
                return true;
            }
            let reason = match timeout(self.import_limit, self.source.import(stores, file)).await {
                Ok(Ok(())) => return true,
                Ok(Err(reason)) => reason,
                Err(_) => "it took too long".to_string(),
            };
            warn!(?file, %reason, "JSON file not imported");
            false
        };
        let (directory, trunk_groups, _phones) = tokio::join!(
            import(JsonFile::DirectoryNumbers),
            import(JsonFile::TrunkGroups),
            import(JsonFile::Phones),
        );
        let left = [
            (JsonFile::DirectoryNumbers, directory),
            (JsonFile::TrunkGroups, trunk_groups),
        ];
        self.to_import = left
            .into_iter()
            .filter_map(|(file, imported)| (!imported).then_some(file))
            .collect();
        self.import_limit = self.import_limit.saturating_mul(2).min(IMPORT_LIMIT);
    }

    /// Whether the table of `part` can be read: its JSON file, if it has
    /// one, is imported.
    fn is_imported(&self, part: Part) -> bool {
        let file = match part {
            Part::DirectoryNumbers => JsonFile::DirectoryNumbers,
            Part::TrunkGroups => JsonFile::TrunkGroups,
            Part::DialPlans | Part::RoutingPolicy => return true,
        };
        !self.to_import.contains(&file)
    }

    /// Puts what the files hold in force: the seed file and, without a
    /// database or while it cannot be opened, the JSON files; also those the
    /// database did not take. With a database the seed file wins, as it does over the database.
    async fn apply_files(&mut self, seed: &Path) {
        let seeded = match read_seed(seed) {
            Ok(None) => Ok(()),
            Ok(Some(doc)) => {
                info!(path = %seed.display(), "Loading seed configuration");
                self.apply_seed(&doc).await
            }
            Err(e) => Err(e),
        };
        if let Err(reason) = seeded {
            self.stack.set_route_seed_unusable();
            error!(path = %seed.display(), %reason, "Seed file is not usable, so its blocked route patterns are unknown; calls to trunks are refused until it is corrected and the daemon restarted (emergency calls are not refused for this reason)");
            audit_policy("route-policy-unavailable", "seed-file", false);
        }
        self.read_json_files().await;
        let (groups, numbers) = {
            let store = self.state.mem_store.read().await;
            let groups: Vec<Value> = store.trunk_groups.values().cloned().collect();
            (groups, store.directory_numbers.clone())
        };
        let installed = install_trunk_groups(&self.state, &groups).await.ids;
        info!(count = installed.len(), "Trunk groups from files in force");
        if self.to_import.contains(&JsonFile::DirectoryNumbers) {
            for (did, body) in &numbers {
                if let Some(user) = body.get("user").and_then(Value::as_str)
                    && !user.is_empty()
                {
                    self.stack.add_did_mapping(did, user).await;
                }
            }
        }
        self.seed_groups.retain(|id| installed.contains(id));
    }

    /// Adds the JSON files of a single-pod installation to what the seed
    /// file holds, except those that are in the database. With a database
    /// they are only a stand-in: what comes from them is remembered for
    /// [`Self::drop_file_groups`] and [`Self::drop_file_dids`].
    async fn read_json_files(&mut self) {
        let (mut groups, mut numbers) = (JsonEntries::new(), JsonEntries::new());
        if self.to_import.contains(&JsonFile::TrunkGroups) {
            groups = MemStore::load_trunk_groups();
        }
        if self.to_import.contains(&JsonFile::DirectoryNumbers) {
            numbers = MemStore::load_directory_numbers();
        }
        self.add_json_entries(groups, numbers).await;
        if self.to_import.contains(&JsonFile::Phones) {
            let phones = MemStore::load_phones();
            self.state.mem_store.write().await.phones.extend(phones);
        }
    }

    /// [`Self::read_json_files`] with the content of the files. As a stand-in
    /// they replace nothing: a trunk group of the configuration file or of
    /// the seed file, or a DID of the seed file, stays as it is.
    async fn add_json_entries(&mut self, groups: JsonEntries, numbers: JsonEntries) {
        let stand_in = self.source.is_configured();
        let mut added = Vec::new();
        for (id, group) in groups {
            let group = with_row_id("trunk_group", &id, group);
            if stand_in {
                if self.seed_groups.contains(&id) || self.stack.has_trunk_group(&id).await {
                    continue;
                }
                self.from_files.trunk_groups.push(group.clone());
            }
            added.push((id, group));
        }
        let mut store = self.state.mem_store.write().await;
        // Without a database the last file wins over the seed.
        store.trunk_groups.extend(added);
        for (did, number) in numbers {
            if stand_in {
                if store.directory_numbers.contains_key(&did) {
                    continue;
                }
                self.from_files.dids.insert(did.clone());
            }
            store.directory_numbers.insert(did, number);
        }
    }

    /// Takes out the trunk groups that only the JSON files hold, after the
    /// groups of the database have been installed.
    ///
    /// ## NIST 800-53 Rev5: AC-3, CM-3
    async fn drop_file_groups(&self, installed: &BTreeSet<String>) {
        for group in &self.from_files.trunk_groups {
            let id = id_of(group);
            if installed.contains(id) || self.seed_groups.contains(id) {
                continue;
            }
            if self.stack.forget_trunk_group(id).await {
                warn!(
                    trunk_group = id,
                    "Trunk group is in a JSON file but not in the database; taken out"
                );
            }
        }
        let mut store = self.state.mem_store.write().await;
        store
            .trunk_groups
            .retain(|id, _| self.seed_groups.contains(id));
        store.phones.clear();
    }

    /// The same for DIDs, given those the database holds.
    async fn drop_file_dids(&self, saved: &[DirectoryNumber]) {
        let saved: BTreeSet<&str> = saved
            .iter()
            .filter(|number| number.user.is_some())
            .map(|number| number.did.as_str())
            .collect();
        for did in &self.from_files.dids {
            if !saved.contains(did.as_str()) {
                self.stack.forget_did_mapping(did).await;
            }
        }
        let mut store = self.state.mem_store.write().await;
        store
            .directory_numbers
            .retain(|did, _| !self.from_files.dids.contains(did));
    }

    /// Takes over the seed document. DIDs go to the database later, with
    /// the first read of that part.
    ///
    /// # Errors
    /// A section that may hold blocks is not a list.
    async fn apply_seed(&mut self, seed: &Value) -> Result<(), String> {
        let groups = seed_section(seed, "trunk_groups");
        let numbers = seed_section(seed, "directory_numbers");
        {
            let mut store = self.state.mem_store.write().await;
            for group in groups {
                if let Some(id) = group.get("id").and_then(Value::as_str) {
                    store.trunk_groups.insert(id.to_string(), group.clone());
                    self.seed_groups.insert(id.to_string());
                }
            }
            for number in numbers {
                if let Some(did) = number.get("did").and_then(Value::as_str) {
                    store
                        .directory_numbers
                        .insert(did.to_string(), number.clone());
                }
            }
        }
        for number in numbers {
            match DirectoryNumber::from_json(number.clone()) {
                Ok(number) => self.seed_dids.push_back(number),
                Err(e) => warn!(error = %e, "Malformed DID in the seed file"),
            }
        }
        routing_policy::seed(&self.state, PolicyRows::from_seed(seed)?).await;
        Ok(())
    }

    /// Reads the missing parts from the database and installs them. A part
    /// is no longer pending when all of it was read and installed.
    async fn load(&mut self) {
        let Some(stores) = self.state.config_stores().cloned() else {
            return;
        };
        let stack = Arc::clone(&self.stack);
        // Not a lock: syncs go on, and what they change wins over the rows
        // read below.
        let window = stack.sync_window().open();
        let refused_before = self.refused;
        let rows = self.read(&stores).await;
        let loaded = self.install(rows).await;
        if window.overflowed() {
            warn!("Too many changes while the saved configuration was read; it is read again");
            self.refused = refused_before;
            return;
        }
        self.pending.retain(|part| !loaded.contains(part));
    }

    /// Reads every pending part whose table is complete, each within
    /// [`READ_TIMEOUT`].
    async fn read(&mut self, stores: &ConfigStores) -> Rows {
        let parts = self.pending.iter().copied();
        let readable: BTreeSet<Part> = parts.filter(|part| self.is_imported(*part)).collect();
        let wanted = |part: Part| readable.contains(&part);
        let seed_dids = &mut self.seed_dids;
        let (directory, dial_plans, trunk_groups, policy) = tokio::join!(
            async {
                let part = Part::DirectoryNumbers;
                if !wanted(part) {
                    return None;
                }
                read_part(part, read_directory(stores, seed_dids)).await
            },
            async {
                let part = Part::DialPlans;
                if !wanted(part) {
                    return None;
                }
                read_part(part, stores.dial_plans.list_rows()).await
            },
            async {
                let part = Part::TrunkGroups;
                if !wanted(part) {
                    return None;
                }
                read_part(part, stores.trunk_groups.list_rows()).await
            },
            async {
                let part = Part::RoutingPolicy;
                if !wanted(part) {
                    return None;
                }
                read_part(part, PolicyRows::read(&stores.routing)).await
            },
        );
        Rows {
            directory,
            dial_plans,
            trunk_groups,
            policy,
        }
    }

    /// Installs what was read, the routing policy last: once it is there,
    /// calls to trunks are routed. Returns the parts installed.
    async fn install(&mut self, rows: Rows) -> Vec<Part> {
        let mut loaded = Vec::new();
        if let Some(numbers) = rows.directory {
            for number in &numbers {
                if let Some(user) = number.user.as_deref() {
                    self.stack.restore_did_mapping(&number.did, user).await;
                }
            }
            self.drop_file_dids(&numbers).await;
            info!(count = numbers.len(), "DIDs loaded from the database");
            loaded.push(Part::DirectoryNumbers);
        }
        if let Some(plans) = rows.dial_plans {
            self.install_dial_plans(plans).await;
            loaded.push(Part::DialPlans);
        }
        if let Some(groups) = rows.trunk_groups
            && self.install_saved_groups(groups).await
        {
            loaded.push(Part::TrunkGroups);
        }
        if let Some(policy) = rows.policy {
            routing_policy::load(&self.state, policy).await;
            loaded.push(Part::RoutingPolicy);
        }
        loaded
    }

    /// Installs the dial plans of the database. One that cannot be used is
    /// left out with a warning.
    async fn install_dial_plans(&mut self, plans: Vec<(String, Value)>) {
        let (mut count, mut refused) = (0_usize, 0_usize);
        for (id, plan) in plans {
            let plan = with_row_id("dial_plan", &id, plan);
            if let Some(plan) = api_server::dial_plan_from_json(&plan) {
                self.stack.restore_dial_plan(plan).await;
                count = count.saturating_add(1);
            } else {
                warn!(dial_plan = %id, "Saved dial plan has no entries; not used");
                refused = refused.saturating_add(1);
            }
        }
        info!(count, refused, "Dial plans loaded from the database");
        self.note_refused(Part::DialPlans, refused);
    }

    /// Installs the trunk groups of the database, except those of the seed
    /// file, in place of what the JSON files held. Returns whether that is
    /// complete; if not, the part has to be loaded again.
    async fn install_saved_groups(&mut self, groups: Vec<(String, Value)>) -> bool {
        let groups: Vec<Value> = groups
            .into_iter()
            .filter(|(id, _)| !self.seed_groups.contains(id))
            .map(|(id, group)| with_row_id("trunk_group", &id, group))
            .collect();
        for group in &self.from_files.trunk_groups {
            api_server::stop_trunk_services(&self.state, group).await;
        }
        let done = install_trunk_groups(&self.state, &groups).await;
        let InstalledGroups {
            ids,
            synced,
            refused,
        } = done;
        self.drop_file_groups(&ids).await;
        if !self.start_synced_services(&synced).await {
            return false;
        }
        info!(
            count = ids.len(),
            refused, "Trunk groups loaded from the database"
        );
        self.note_refused(Part::TrunkGroups, refused);
        true
    }

    /// Starts the services of trunk groups that a sync changed during the
    /// load, from their rows as they are now: the sync itself starts none,
    /// and those of a JSON file with the same trunks have been stopped. A
    /// group that was removed gets none. Returns whether the rows were read.
    ///
    /// ## NIST 800-53 Rev5: CP-8, CM-3
    async fn start_synced_services(&self, synced: &BTreeSet<String>) -> bool {
        let Some(stores) = self.state.config_stores() else {
            return true;
        };
        if synced.is_empty() {
            return true;
        }
        let read = stores.trunk_groups.list_rows();
        let Some(rows) = read_within(REREAD_TIMEOUT, Part::TrunkGroups, read).await else {
            return false;
        };
        for (id, group) in rows.iter().filter(|(id, _)| synced.contains(id)) {
            // A removal comes before the check or after the start.
            let _sync = self.stack.trunk_sync_guard().await;
            if self.stack.has_trunk_group(id).await {
                api_server::stop_trunk_services(&self.state, group).await;
                start_group_services(&self.state, group);
            }
        }
        true
    }

    /// Audits the number of saved documents of `part` that cannot be used.
    ///
    /// ## NIST 800-53 Rev5: AU-2, AU-3, CM-6
    fn note_refused(&mut self, part: Part, refused: usize) {
        if refused > 0 {
            self.refused = self.refused.saturating_add(refused);
            let resource = format!("{part:?} refused={refused}");
            audit_policy("saved-config-rejected", &resource, false);
        }
    }

    /// Reports what is missing after the start, and refuses calls to trunks
    /// while the routing policy is.
    ///
    /// ## NIST 800-53 Rev5: AC-3, SC-24, AU-2, SI-4
    async fn report_start(&self) {
        self.stack
            .set_saved_config_pending(!self.pending.is_empty());
        if self.pending.contains(&Part::RoutingPolicy) {
            self.stack.set_route_policy_loaded(false);
        }
        let has_trunks = self.stack.has_trunks().await;
        for finding in start_findings(&self.pending, self.can_retry(), has_trunks) {
            error!(missing = %finding.missing, "{}", finding.text);
            audit_policy(finding.policy, &finding.missing, false);
        }
    }

    /// Retries every [`RETRY_INTERVAL`] until nothing is missing, each
    /// attempt bounded as at start. The number of attempts is not bounded:
    /// giving up would leave the trunks refused. The caller ends it on
    /// shutdown.
    async fn retry_until_loaded(mut self) {
        while !self.pending.is_empty() {
            tokio::time::sleep(RETRY_INTERVAL).await;
            if let Err(reason) = self.connect(ATTEMPT_TIMEOUT).await {
                warn!(%reason, "Configuration database still not available");
                continue;
            }
            let before = self.pending.clone();
            let others = other_parts(&self.pending);
            self.load().await;
            if self.pending == before {
                continue;
            }
            if before.contains(&Part::RoutingPolicy) && !self.pending.contains(&Part::RoutingPolicy)
            {
                self.stack.set_route_policy_loaded(true);
                info!("Saved routing policy loaded");
                audit_policy("route-policy-loaded", "routing-policy", true);
            }
            if let (Some(loaded), None) = (others, other_parts(&self.pending)) {
                let resource = format!("{loaded} refused={}", self.refused);
                audit_policy("saved-config-loaded", &resource, true);
            }
            routing_policy::log_summary(&self.state).await;
            self.stack.check_emergency_routability().await;
        }
        self.stack.set_saved_config_pending(false);
        if self.stack.route_policy_loaded() {
            info!("Saved configuration loaded; calls to trunks are routed again");
        } else {
            error!(
                "Saved configuration loaded; calls to trunks stay refused because the seed file is not usable"
            );
        }
    }
}

/// The parts other than the routing policy among `pending`, by name.
fn other_parts(pending: &BTreeSet<Part>) -> Option<String> {
    let names: Vec<String> = pending
        .iter()
        .filter(|part| **part != Part::RoutingPolicy)
        .map(|part| format!("{part:?}"))
        .collect();
    (!names.is_empty()).then(|| names.join(" "))
}

/// Something to log and audit after the start.
#[derive(Debug)]
struct Finding {
    policy: &'static str,
    missing: String,
    text: String,
}

/// What an operator has to know about the parts that are `pending`.
/// `retried`: the daemon goes on trying to load them. `has_trunks`: some
/// trunk is in force all the same, from a file.
///
/// ## NIST 800-53 Rev5: AU-2, SI-4, CP-8; 47 CFR 9.16
// POAM: POA&M-536 (CP-8, SC-24) the Helm chart has no value for a trunk that needs no database.
fn start_findings(pending: &BTreeSet<Part>, retried: bool, has_trunks: bool) -> Vec<Finding> {
    let until = if retried {
        let retry_secs = RETRY_INTERVAL.as_secs();
        format!("until they have been read; the next attempt is in {retry_secs} s")
    } else {
        "until the database URL is corrected and the daemon restarted".to_string()
    };
    let mut findings = Vec::new();
    if pending.contains(&Part::TrunkGroups) && !has_trunks {
        findings.push(Finding {
            policy: "no-trunk-in-force",
            missing: format!("{:?}", Part::TrunkGroups),
            text: format!(
                "No call reaches a trunk, 911 and other emergency calls included: all trunks are saved in the database, and they could not be read. This lasts {until}. A trunk group in the daemon's configuration file, named by routing.emergency_trunk_group, works without the database"
            ),
        });
    }
    if pending.contains(&Part::RoutingPolicy) {
        findings.push(Finding {
            policy: "route-policy-unavailable",
            missing: "routing-policy".to_string(),
            text: format!(
                "Saved route patterns not loaded: calls to trunks are refused with 500 {until}. Emergency calls are not refused for this reason, but they need a trunk that is in force"
            ),
        });
    }
    if let Some(missing) = other_parts(pending) {
        findings.push(Finding {
            policy: "saved-config-unavailable",
            missing,
            text: format!(
                "Saved configuration not loaded: trunks, DIDs and dial plans that are only in the database do not work {until}"
            ),
        });
    }
    findings
}

/// Writes the DIDs of the seed file once, then reads all DIDs. May be
/// dropped at any await: a DID leaves `seed` when it has been written, so
/// the next attempt goes on from there.
async fn read_directory(
    stores: &ConfigStores,
    seed: &mut VecDeque<DirectoryNumber>,
) -> ConfigStoreResult<Vec<DirectoryNumber>> {
    use sbc_config_store::ConfigStoreError::Storage;
    while let Some(number) = seed.front() {
        match stores.directory.upsert(number, "system:seed").await {
            Ok(()) => {}
            Err(e @ Storage(_)) => return Err(e),
            Err(e) => warn!(did = %number.did, error = %e, "DID of the seed file refused"),
        }
        seed.pop_front();
    }
    stores.directory.list().await
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, reason = "tests")]
#[path = "saved_config_tests.rs"]
mod tests;
