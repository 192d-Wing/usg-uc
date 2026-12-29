//! The Postgres stores of the saved configuration, and how they are opened.
//!
//! ## NIST 800-53 Rev5: CM-6

use std::ffi::OsString;
use std::future::Future;
use std::path::Path;
use std::time::Duration;

use sbc_config_store::{
    ConfigStoreError, ConfigStoreResult, PostgresCallingSearchSpaceStore, PostgresDialPlanStore,
    PostgresDirectoryNumberStore, PostgresPartitionStore, PostgresPhoneStore,
    PostgresRouteListStore, PostgresRoutePatternStore, PostgresTrunkGroupStore,
};
use tokio::time::{Instant, timeout};
use tracing::{debug, error, info, warn};

/// The JSON files of a single-pod installation are imported from here.
const JSON_DIR: &str = "/var/lib/sbc";
/// Longest single connection attempt: connect, check the schema, migrate.
pub const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(20);
/// Longest single statement of the daemon, enforced by the server; shorter
/// than any wait for it, so that a statement given up here does not go on
/// there. The daemon reads and writes small tables; the migrations change their
/// definitions and build one index over the phones.
const STATEMENT_TIMEOUT: Duration = Duration::from_secs(15);
/// Pause between two connection attempts.
const BACKOFF: Duration = Duration::from_secs(5);
/// Most attempts in one call; the time budget normally ends it earlier.
const MAX_ATTEMPTS: u32 = 12;

/// A JSON file of a single-pod installation. Each is imported on its own, so
/// that one that fails does not keep the tables of the others out of use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum JsonFile {
    DirectoryNumbers,
    TrunkGroups,
    Phones,
}

impl JsonFile {
    pub const ALL: [Self; 3] = [Self::DirectoryNumbers, Self::TrunkGroups, Self::Phones];
}

/// Where the saved configuration is.
#[derive(Clone, PartialEq, Eq)]
pub enum Database {
    /// No database is configured.
    None,
    /// The URL. It may hold a password: never logged.
    Url(String),
    /// One is configured, but its URL cannot be read. Treated like one that
    /// cannot be reached, never like none.
    Unusable,
}

impl std::fmt::Debug for Database {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::None => "None",
            Self::Url(_) => "Url(<redacted>)",
            Self::Unusable => "Unusable",
        })
    }
}

impl Database {
    /// From the value of `SBC_POSTGRES_URL`, the variable every Postgres
    /// consumer of the chart reads.
    ///
    /// ## NIST 800-53 Rev5: CM-6, SI-10
    pub fn from_env(value: Option<OsString>) -> Self {
        match value.map(OsString::into_string) {
            None => Self::None,
            Some(Ok(url)) => Self::Url(url),
            Some(Err(_)) => {
                error!(
                    "SBC_POSTGRES_URL is not valid Unicode; the saved configuration cannot be loaded. Correct it and restart"
                );
                Self::Unusable
            }
        }
    }
}

/// Database stores of the routing policy.
#[derive(Clone)]
pub struct RoutingStores {
    pub partitions: PostgresPartitionStore,
    pub css: PostgresCallingSearchSpaceStore,
    pub route_lists: PostgresRouteListStore,
    pub route_patterns: PostgresRoutePatternStore,
}

/// The stores the daemon reads, over one connection pool.
#[derive(Clone)]
pub struct ConfigStores {
    pub directory: PostgresDirectoryNumberStore,
    pub trunk_groups: PostgresTrunkGroupStore,
    pub dial_plans: PostgresDialPlanStore,
    pub routing: RoutingStores,
}

impl ConfigStores {
    /// Opens the stores. May be dropped at any await: a migration that was
    /// not finished is rolled back (see `sbc_config_store::schema`).
    ///
    /// # Errors
    /// The database cannot be reached or its schema not set up.
    async fn open(url: &str) -> ConfigStoreResult<Self> {
        let pool = sbc_config_store::open_pool(url, STATEMENT_TIMEOUT).await?;
        let directory = PostgresDirectoryNumberStore::from_pool(pool).await?;
        let pool = || directory.pool().clone();
        Ok(Self {
            trunk_groups: PostgresTrunkGroupStore::from_pool(pool()).await?,
            dial_plans: PostgresDialPlanStore::from_pool(pool()).await?,
            routing: RoutingStores {
                partitions: PostgresPartitionStore::from_pool(pool()).await?,
                css: PostgresCallingSearchSpaceStore::from_pool(pool()).await?,
                route_lists: PostgresRouteListStore::from_pool(pool()).await?,
                route_patterns: PostgresRoutePatternStore::from_pool(pool()).await?,
            },
            directory,
        })
    }

    /// Stores over in-memory rows.
    #[cfg(test)]
    pub fn in_memory(tables: &sbc_config_store::memory::MemoryTables) -> ConfigStoreResult<Self> {
        Ok(Self {
            directory: PostgresDirectoryNumberStore::in_memory(tables)?,
            trunk_groups: PostgresTrunkGroupStore::in_memory(tables)?,
            dial_plans: PostgresDialPlanStore::in_memory(tables)?,
            routing: RoutingStores {
                partitions: PostgresPartitionStore::in_memory(tables)?,
                css: PostgresCallingSearchSpaceStore::in_memory(tables)?,
                route_lists: PostgresRouteListStore::in_memory(tables)?,
                route_patterns: PostgresRoutePatternStore::in_memory(tables)?,
            },
        })
    }

    /// Imports a JSON file of a single-pod installation into its table if
    /// that is still empty. May be dropped at any await: the file is imported
    /// in one transaction, so the table then stays empty.
    ///
    /// # Errors
    /// The database failed. Without the file the table must not be taken as
    /// complete. A file that cannot be used is only logged.
    async fn import_json(&self, file: JsonFile) -> Result<(), String> {
        let path = |name: &str| Path::new(JSON_DIR).join(name);
        match file {
            JsonFile::DirectoryNumbers => {
                let json = path("directory_numbers.json");
                let store = &self.directory;
                let result = sbc_config_store::migrate_directory_json_to_postgres(&json, store);
                report_import("directory", result.await)
            }
            JsonFile::TrunkGroups => {
                let json = path("trunk_groups.json");
                let store = &self.trunk_groups;
                let result = sbc_config_store::migrate_trunk_groups_json_to_postgres(&json, store);
                report_import("trunk_groups", result.await)
            }
            JsonFile::Phones => {
                let json = path("phones.json");
                let result =
                    match PostgresPhoneStore::from_pool(self.directory.pool().clone()).await {
                        Ok(store) => {
                            sbc_config_store::migrate_phones_json_to_postgres(&json, &store).await
                        }
                        Err(e) => Err(e),
                    };
                report_import("phones", result)
            }
        }
    }
}

/// Logs the import of a store's JSON predecessor.
///
/// # Errors
/// The database failed, and nothing was imported.
fn report_import(store: &'static str, result: ConfigStoreResult<usize>) -> Result<(), String> {
    match result {
        Ok(0) => debug!(store, "JSON import: nothing to do"),
        Ok(imported) => info!(store, imported, "Imported JSON file into Postgres"),
        Err(ConfigStoreError::Storage(e)) => {
            return Err(format!("the import of JSON file {store} failed: {e}"));
        }
        Err(e) => warn!(store, error = %e, "JSON file not usable; continuing without it"),
    }
    Ok(())
}

/// Where the saved configuration comes from: [`Database`], or a stand-in of
/// a test. Both futures may be dropped at any await.
pub trait Source: Send + Sync + 'static {
    /// Whether there is anything to load.
    fn is_configured(&self) -> bool;
    /// Whether a later attempt to open it can succeed.
    fn can_recover(&self) -> bool;
    /// Opens the stores within `budget`, or gives the reason of the failure.
    fn open(&self, budget: Duration) -> impl Future<Output = Result<ConfigStores, String>> + Send;
    /// Imports a JSON file into `stores`; see [`ConfigStores::import_json`].
    fn import(
        &self,
        stores: &ConfigStores,
        file: JsonFile,
    ) -> impl Future<Output = Result<(), String>> + Send;
}

impl Source for Database {
    fn is_configured(&self) -> bool {
        *self != Self::None
    }

    fn can_recover(&self) -> bool {
        matches!(self, Self::Url(_))
    }

    async fn open(&self, budget: Duration) -> Result<ConfigStores, String> {
        match self {
            Self::Url(url) => connect(url, budget).await,
            Self::None | Self::Unusable => Err("its URL is not usable".to_string()),
        }
    }

    async fn import(&self, stores: &ConfigStores, file: JsonFile) -> Result<(), String> {
        stores.import_json(file).await
    }
}

/// Opens the stores within `budget`, see [`connect_within`].
///
/// # Errors
/// The reason of the last attempt.
async fn connect(url: &str, budget: Duration) -> Result<ConfigStores, String> {
    connect_within(budget, || ConfigStores::open(url)).await
}

/// Repeats `open` until it succeeds or `budget` is used up. An attempt ends
/// after [`ATTEMPT_TIMEOUT`] or with the budget, whichever comes first, so
/// a database that accepts connections and never answers costs no more than
/// one that refuses them.
///
/// ## NIST 800-53 Rev5: SC-5
async fn connect_within<T, F, Fut>(budget: Duration, mut open: F) -> Result<T, String>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = ConfigStoreResult<T>>,
{
    let started = Instant::now();
    let left = || budget.saturating_sub(started.elapsed());
    let mut reason = "there was no time for an attempt".to_string();
    for attempt in 1..=MAX_ATTEMPTS {
        if left().is_zero() {
            break;
        }
        reason = match timeout(left().min(ATTEMPT_TIMEOUT), open()).await {
            Ok(Ok(opened)) => return Ok(opened),
            Ok(Err(e)) => e.to_string(),
            Err(_) => "the database did not answer in time".to_string(),
        };
        warn!(attempt, %reason, "Configuration database not opened");
        tokio::time::sleep(left().min(BACKOFF)).await;
    }
    Err(reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUDGET: Duration = Duration::from_secs(60);

    /// A database that takes the connection and never answers does not hold
    /// up the start longer than the budget.
    #[tokio::test(start_paused = true)]
    async fn a_connector_that_never_returns_uses_only_the_budget() {
        let begin = Instant::now();
        let mut attempts = 0;
        let result = connect_within(BUDGET, || {
            attempts += 1;
            std::future::pending::<ConfigStoreResult<()>>()
        })
        .await;
        assert!(result.is_err());
        assert_eq!(begin.elapsed(), BUDGET);
        assert_eq!(attempts, 3);
    }

    #[tokio::test(start_paused = true)]
    async fn a_database_that_comes_up_later_is_opened() {
        let begin = Instant::now();
        let result = connect_within(BUDGET, || async move {
            if begin.elapsed() < Duration::from_secs(30) {
                return Err(sbc_config_store::ConfigStoreError::Storage("no".into()));
            }
            Ok(7)
        })
        .await;
        assert_eq!(result, Ok(7));
        assert!(begin.elapsed() <= Duration::from_secs(35));
    }

    #[test]
    fn an_unreadable_url_is_not_the_same_as_none() {
        assert_eq!(Database::from_env(None), Database::None);
        let url = Database::from_env(Some("postgres://u:pw@h/d".into()));
        assert_eq!(url, Database::Url("postgres://u:pw@h/d".into()));
        assert!(!format!("{url:?}").contains("pw"));
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let bad = OsString::from_vec(vec![0x70, 0xff]);
            assert_eq!(Database::from_env(Some(bad)), Database::Unusable);
        }
    }
}
