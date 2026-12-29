//! Embedded sqlx migrations for the site-local config database.
//!
//! Replaces the per-store inline `CREATE TABLE IF NOT EXISTS` bootstrap.
//! Migration files live in this crate's `migrations/` directory and are
//! compiled into the binary, so a pod needs no filesystem access to
//! migrate. `0001_baseline.sql` recreates exactly what the old inline
//! DDL built (everything IF NOT EXISTS, so databases bootstrapped by
//! older builds adopt the migration history cleanly); later migrations
//! evolve the schema from there.
//!
//! Every store constructor calls [`ensure_schema`]. The first call per
//! database runs the migrator (sqlx records history in
//! `_sqlx_migrations` and serializes concurrent runners behind a
//! Postgres advisory lock, so racing pods are safe); subsequent calls
//! from the same process — the daemon and api-server construct 8–9
//! stores at startup — short-circuit on an in-process cache keyed by
//! server identity, costing one round trip instead of a full
//! lock-and-history pass.
//!
//! A caller may bound [`ensure_schema`] with a timeout, over a pool of
//! [`open_pool`]: see the comment at the migrator call.
//!
//! Privileges: unlike the old bootstrap (a no-op on existing tables),
//! the migrator needs `CREATE` on the schema (for `_sqlx_migrations` /
//! `sync_state`) and ownership of the config tables (for `ALTER TABLE`
//! in 0002+). The in-cluster Postgres chart satisfies this (the app
//! role bootstraps the database); external/managed databases must grant
//! the same or pre-apply the migrations out of band.

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex, PoisonError};
use std::time::Duration;

use sqlx::migrate::Migrator;
use sqlx::postgres::PgPoolOptions;
use sqlx::{Connection, PgPool};

use crate::error::ConfigStoreResult;

static MIGRATOR: Migrator = sqlx::migrate!("./migrations");

/// Databases this process has already migrated, keyed by server
/// identity + database name. Lets every store constructor call
/// [`ensure_schema`] unconditionally without re-paying the migrator's
/// advisory-lock and history round trips 8–9× per startup.
static MIGRATED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(|| Mutex::new(HashSet::new()));

/// Longest check of a connection that goes back to the pool of [`open_pool`].
const RELEASE_LIMIT: Duration = Duration::from_secs(5);

/// Limits of one connection of [`open_pool`], in milliseconds.
const LIMITS_SQL: &str = "SELECT set_config('statement_timeout', $1, false),
    set_config('idle_in_transaction_session_timeout', $1, false)";

/// `inet_server_addr()`/`port()` are NULL on unix-socket connections;
/// the database name alone still disambiguates the common multi-DB case
/// (integration tests against one local server).
const IDENTITY_SQL: &str = "SELECT current_database()::text
    || ':' || COALESCE(inet_server_addr()::text, 'local')
    || ':' || COALESCE(inet_server_port()::text, '0')";

/// Opens a pool whose statements end after `limit` at the latest.
///
/// So does a transaction that nobody continues. The server enforces it:
/// a statement whose caller has gone away does not go on for ever holding
/// its locks and its connection.
///
/// A connection that does not answer within 5 seconds when it is
/// given back is closed, so that it does not take a place in the pool until
/// the operating system gives it up. That costs one more round trip per use
/// of a connection (sqlx makes one of its own), after the caller has its
/// result.
///
/// Set by a statement after connecting and not in the start-up message,
/// which connection poolers refuse.
///
/// # Errors
/// Returns `ConfigStoreError::Storage` if the database cannot be reached.
///
/// ## NIST 800-53 Rev5: SC-5
pub async fn open_pool(database_url: &str, limit: Duration) -> ConfigStoreResult<PgPool> {
    let limit_ms = limit.as_millis().to_string();
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .after_connect(move |connection, _| {
            let limit_ms = limit_ms.clone();
            Box::pin(async move {
                sqlx::query(LIMITS_SQL)
                    .bind(limit_ms)
                    .execute(connection)
                    .await
                    .map(drop)
            })
        })
        .after_release(|connection, _| {
            Box::pin(async move {
                // An error closes the connection without a word to the server.
                tokio::time::timeout(RELEASE_LIMIT, connection.ping())
                    .await
                    .map_err(|e| sqlx::Error::Io(e.into()))??;
                Ok(true)
            })
        })
        .connect(database_url)
        .await?;
    Ok(pool)
}

/// Run any pending migrations against the given pool (once per database
/// per process; later calls are a single round-trip no-op).
///
/// # Errors
/// Returns `ConfigStoreError::Storage` if a migration fails to apply or
/// the recorded history conflicts with the embedded files (e.g. an
/// edited past migration — fix the file mismatch, never edit applied
/// migrations).
pub async fn ensure_schema(pool: &PgPool) -> ConfigStoreResult<()> {
    let identity: String = sqlx::query_scalar(IDENTITY_SQL).fetch_one(pool).await?;
    {
        let cache = MIGRATED.lock().unwrap_or_else(PoisonError::into_inner);
        if cache.contains(&identity) {
            return Ok(());
        }
    }
    // The migrator holds a session advisory lock and unlocks only when it
    // succeeds. A caller that drops this future, for a timeout, drops the
    // pool with it. That does not stop a statement that is running: sqlx
    // closes the connection only when the server has answered, and until then
    // the lock is held. A pool of [`open_pool`] bounds that on the server.
    // Every migration runs in one transaction with its history row, so the
    // next run starts from a complete state.
    MIGRATOR.run(pool).await?;
    MIGRATED
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(identity);
    Ok(())
}
