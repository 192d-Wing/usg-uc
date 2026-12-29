//! One-shot JSON → Postgres migration for DIDs, phones and trunk groups.
//!
//! Called by the daemon at startup when Postgres is configured. Backfills
//! the legacy `/var/lib/sbc/*.json` files if (and only if)
//! the destination table is empty — so a daemon that's already been
//! migrated and has live DB writes won't get its newer rows overwritten by
//! a stale JSON file.
//!
//! On success, the JSON file is renamed to `*.migrated.bak` so a future
//! restart skips this branch and so operators have a clear trail of what
//! happened. On failure, the JSON file is left in place and the table empty:
//! each file is imported in one transaction, so an import may be cut off at
//! any point and repeated.

use std::collections::BTreeMap;
use std::path::Path;

use serde_json::Value;
use sqlx::postgres::PgArguments;
use sqlx::query::Query;
use sqlx::{Acquire, PgPool, Postgres, Transaction};
use tracing::{info, warn};
use uc_phone_mgmt::model::Phone;

use crate::directory::PostgresDirectoryNumberStore;
use crate::error::ConfigStoreResult;
use crate::model::DirectoryNumber;
use crate::phones::PostgresPhoneStore;
use crate::trunk_groups::PostgresTrunkGroupStore;

/// Principal recorded in `updated_by` for rows imported from legacy JSON.
const MIGRATION_ACTOR: &str = "system:json-migration";

/// Migrate `directory_numbers.json` into the Postgres store.
///
/// Returns the number of rows imported. `Ok(0)` is the steady-state happy
/// path (no JSON file present, or Postgres already populated).
///
/// # Errors
/// Returns `ConfigStoreError::Storage` when the database fails: nothing was
/// imported then, and the import may be repeated. Any other error means
/// that the file cannot be used or renamed, which a repetition does not
/// change; DIDs can be re-added via the API.
pub async fn migrate_directory_json_to_postgres(
    json_path: &Path,
    store: &PostgresDirectoryNumberStore,
) -> ConfigStoreResult<usize> {
    if !wants_import(json_path, "directory_numbers", store.is_empty()).await? {
        return Ok(0);
    }
    // Legacy on-disk shape: HashMap<did, object>. We tolerate fields the
    // typed model doesn't know about by funneling them into `extra` via
    // `DirectoryNumber::from_json`'s `#[serde(flatten)]`.
    import(
        json_path,
        store.pool(),
        "directory_numbers",
        |did, mut value| {
            // Ensure the value carries its `did` (legacy code persisted it
            // both as the map key and inside the object; tolerate either).
            if value.get("did").is_none()
                && let Some(obj) = value.as_object_mut()
            {
                obj.insert("did".to_string(), Value::String(did.to_string()));
            }
            let dn = DirectoryNumber::from_json(value)?;
            crate::validate::validate_directory_number(&dn)?;
            let extra = serde_json::to_value(&dn.extra)?;
            Ok(sqlx::query(
                "INSERT INTO directory_numbers
                 (did, sip_user, partition, description, extra, updated_by)
             VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(dn.did)
            .bind(dn.user)
            .bind(dn.partition)
            .bind(dn.description)
            .bind(extra)
            .bind(crate::origin::local_updated_by(MIGRATION_ACTOR)))
        },
    )
    .await
}

/// Migrate `phones.json` into the Postgres store, as
/// [`migrate_directory_json_to_postgres`] does. Malformed rows, and a phone
/// whose MAC another one has, are skipped with a warning.
///
/// # Errors
/// See [`migrate_directory_json_to_postgres`].
pub async fn migrate_phones_json_to_postgres(
    json_path: &Path,
    store: &PostgresPhoneStore,
) -> ConfigStoreResult<usize> {
    if !wants_import(json_path, "phones", store.is_empty()).await? {
        return Ok(0);
    }
    // Legacy shape: HashMap<phone_id, Phone-serialized-as-Value>.
    import(json_path, store.pool(), "phones", |_, value| {
        let phone: Phone = serde_json::from_value(value)?;
        crate::validate::validate_phone(&phone)?;
        let mac = PostgresPhoneStore::normalize_mac(&phone.mac_address);
        // POAM: POA&M-426 - see `PostgresPhoneStore::upsert`.
        let data = serde_json::to_value(&phone)?;
        Ok(sqlx::query(
            "INSERT INTO phones (id, mac_normalized, data, updated_by)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(phone.id)
        .bind(mac)
        .bind(data)
        .bind(crate::origin::local_updated_by(MIGRATION_ACTOR)))
    })
    .await
}

/// Migrate `trunk_groups.json` into the Postgres store.
///
/// As [`migrate_directory_json_to_postgres`] does. Per-group entries are
/// stored verbatim as JSONB; no schema validation since the daemon's
/// `sync_trunk_group_to_router` is what actually parses the body — and
/// it already tolerates partial bodies for legacy reasons.
///
/// # Errors
/// See [`migrate_directory_json_to_postgres`].
pub async fn migrate_trunk_groups_json_to_postgres(
    json_path: &Path,
    store: &PostgresTrunkGroupStore,
) -> ConfigStoreResult<usize> {
    if !wants_import(json_path, "trunk_groups", store.is_empty()).await? {
        return Ok(0);
    }
    // Legacy shape: HashMap<group_id, body-JSON>.
    import(json_path, store.pool(), "trunk_groups", |id, value| {
        Ok(
            sqlx::query("INSERT INTO trunk_groups (id, data, updated_by) VALUES ($1, $2, $3)")
                .bind(id.to_string())
                .bind(value)
                .bind(crate::origin::local_updated_by(MIGRATION_ACTOR)),
        )
    })
    .await
}

/// Whether there is a file to import and the table was never written.
async fn wants_import(
    json_path: &Path,
    table: &str,
    is_empty: impl Future<Output = ConfigStoreResult<bool>>,
) -> ConfigStoreResult<bool> {
    if !json_path.exists() {
        return Ok(false);
    }
    let empty = is_empty.await?;
    if !empty {
        info!(
            path = %json_path.display(),
            table,
            "Table not empty; skipping JSON migration"
        );
    }
    Ok(empty)
}

/// Imports the entries of a JSON file into `table` in one transaction, then
/// renames the file. `insert` makes the statement for one entry, or refuses
/// it; a refused entry, and one the table does not accept, is skipped with a
/// warning.
///
/// All or nothing: dropping this future, an error or a lost connection rolls
/// everything back, so the table stays empty and the next attempt imports
/// again. A table with rows always holds the whole file.
///
/// ## NIST 800-53 Rev5: CP-10(2) (Transaction Recovery)
async fn import<F>(
    json_path: &Path,
    pool: &PgPool,
    table: &'static str,
    insert: F,
) -> ConfigStoreResult<usize>
where
    F: Fn(&str, Value) -> ConfigStoreResult<Query<'static, Postgres, PgArguments>>,
{
    let raw = tokio::fs::read_to_string(json_path).await?;
    // Sorted, so that two daemons importing at once wait for each other's
    // rows in the same order.
    let entries: BTreeMap<String, Value> = serde_json::from_str(&raw)?;
    let total = entries.len();
    let mut imported = 0_usize;
    let mut tx = pool.begin().await?;
    for (key, value) in entries {
        let skipped = match insert(&key, value) {
            Err(e) => Some(e.to_string()),
            Ok(statement) => insert_row(&mut tx, statement).await?,
        };
        if let Some(reason) = skipped {
            warn!(table, id = %key, %reason, "Skipping an entry of the JSON file");
        } else {
            imported = imported.saturating_add(1);
        }
    }
    tx.commit().await?;

    let backup_path = json_path.with_extension("json.migrated.bak");
    tokio::fs::rename(json_path, &backup_path).await?;
    info!(
        table,
        imported,
        skipped = total.saturating_sub(imported),
        backup = %backup_path.display(),
        "Migrated JSON file into Postgres"
    );
    Ok(imported)
}

/// Inserts one row under a savepoint. `Some(reason)` when the row itself is
/// not acceptable; the transaction goes on without it.
///
/// # Errors
/// The database fails, or refuses for a reason that is not in the row.
async fn insert_row(
    tx: &mut Transaction<'static, Postgres>,
    statement: Query<'static, Postgres, PgArguments>,
) -> ConfigStoreResult<Option<String>> {
    let mut savepoint = tx.begin().await?;
    match statement.execute(&mut *savepoint).await {
        Ok(_) => {
            savepoint.commit().await?;
            Ok(None)
        }
        Err(e) if is_row_error(sqlstate(&e).as_deref()) => {
            savepoint.rollback().await?;
            Ok(Some(e.to_string()))
        }
        Err(e) => Err(e.into()),
    }
}

/// The SQLSTATE of an error the server sent.
fn sqlstate(error: &sqlx::Error) -> Option<String> {
    let code = error.as_database_error()?.code()?;
    Some(code.into_owned())
}

/// Whether an SQLSTATE blames the row: data exception (22), integrity
/// constraint violation (23), program limit exceeded (54). Everything else,
/// a cancelled statement (57014) for example, is a failure of the import.
fn is_row_error(sqlstate: Option<&str>) -> bool {
    sqlstate.is_some_and(|code| {
        ["22", "23", "54"]
            .iter()
            .any(|class| code.starts_with(class))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_errors_of_the_row_skip_it() {
        for code in ["22P05", "23505", "54000"] {
            assert!(is_row_error(Some(code)), "{code}");
        }
        for code in [Some("57014"), Some("40001"), Some("08006"), None] {
            assert!(!is_row_error(code), "{code:?}");
        }
        assert_eq!(sqlstate(&sqlx::Error::PoolTimedOut), None);
    }
}
