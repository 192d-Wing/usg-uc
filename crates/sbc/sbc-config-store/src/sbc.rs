//! Postgres-backed stores for the four SBC-routing entities the SBC
//! exposes via REST: partitions, calling search spaces, route patterns,
//! and route lists.
//!
//! All four share the same shape — id PK + JSONB body — and pre-PR11
//! lived in-memory only inside [`uc_routing::SbcRouter`], so a daemon
//! restart wiped them. This module is the persistence half of the move;
//! the daemon's startup loop now replays these tables back into the
//! router on boot.
//!
//! The shape mirrors [`super::trunk_groups::PostgresTrunkGroupStore`]:
//! the dashboard sends JSON bodies of varying shape across entity
//! types, so the store stays a pass-through and the daemon's
//! `sync_*_to_router` helpers do the typed conversion when applying.

use sqlx::Row;
use sqlx::postgres::{PgPool, PgPoolOptions, PgRow};

use crate::error::{ConfigStoreError, ConfigStoreResult};
#[cfg(feature = "test-support")]
use crate::memory::{MemoryTable, MemoryTables};
use crate::schema;

/// Generic JSONB-by-id store. One physical table per SBC entity type,
/// one [`SbcJsonStore`] instance per table.
#[derive(Clone)]
pub struct SbcJsonStore {
    pool: PgPool,
    table: &'static str,
    /// Rows of an in-memory store, used instead of `pool`.
    #[cfg(feature = "test-support")]
    memory: Option<MemoryTable>,
}

impl SbcJsonStore {
    /// Connect with a fresh pool and ensure the schema exists.
    ///
    /// `table` must be a static identifier — it's interpolated into SQL
    /// directly (no sqlx bind-params possible for identifiers) and must
    /// name a table the crate's migrations create.
    ///
    /// # Errors
    /// Returns `ConfigStoreError::Storage` on pool/schema failure.
    pub async fn new(database_url: &str, table: &'static str) -> ConfigStoreResult<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(database_url)
            .await?;
        schema::ensure_schema(&pool).await?;
        Ok(Self::over(pool, table))
    }

    /// Construct from an existing pool (no extra connections).
    ///
    /// # Errors
    /// Returns `ConfigStoreError::Storage` on schema bootstrap failure.
    pub async fn from_pool(pool: PgPool, table: &'static str) -> ConfigStoreResult<Self> {
        schema::ensure_schema(&pool).await?;
        Ok(Self::over(pool, table))
    }

    const fn over(pool: PgPool, table: &'static str) -> Self {
        Self {
            pool,
            table,
            #[cfg(feature = "test-support")]
            memory: None,
        }
    }

    /// A store over `tables`. Its pool never connects.
    ///
    /// # Errors
    /// Never in practice: the placeholder URL is constant.
    #[cfg(feature = "test-support")]
    pub fn in_memory(tables: &MemoryTables, table: &'static str) -> ConfigStoreResult<Self> {
        let mut store = Self::over(crate::memory::unused_pool()?, table);
        store.memory = Some(MemoryTable::new(tables, table));
        Ok(store)
    }

    /// Expose the underlying pool for cross-store reuse.
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Upsert a row's JSON body. Updates `updated_at` on conflict.
    ///
    /// # Errors
    /// Returns `ConfigStoreError::Storage` for DB errors.
    /// `actor` is the writer's principal; the row's `updated_by` becomes
    /// `local:<actor>` ([`crate::origin::local_updated_by`]).
    pub async fn upsert(
        &self,
        id: &str,
        data: &serde_json::Value,
        actor: &str,
    ) -> ConfigStoreResult<()> {
        #[cfg(feature = "test-support")]
        if let Some(memory) = &self.memory {
            return memory.upsert(id, data.clone());
        }
        let sql = format!(
            "INSERT INTO {} (id, data, updated_by)
             VALUES ($1, $2, $3)
             ON CONFLICT (id) DO UPDATE SET
                 data       = EXCLUDED.data,
                 deleted    = FALSE,
                 revision   = 0,
                 updated_by = EXCLUDED.updated_by,
                 updated_at = NOW()",
            self.table
        );
        sqlx::query(&sql)
            .bind(id)
            .bind(data)
            .bind(crate::origin::local_updated_by(actor))
            .execute(&self.pool)
            .await?;
        Ok(())
    }

    /// Delete a row by ID. Writes a tombstone (`deleted = TRUE`) rather
    /// than removing the row, so central sync can distinguish "deleted
    /// here" from "never existed" and never resurrects it.
    ///
    /// # Errors
    /// Returns `ConfigStoreError::NotFound` if no live row matched.
    /// `actor` is the writer's principal; the row's `updated_by` becomes
    /// `local:<actor>` ([`crate::origin::local_updated_by`]).
    pub async fn delete(&self, id: &str, actor: &str) -> ConfigStoreResult<()> {
        #[cfg(feature = "test-support")]
        if let Some(memory) = &self.memory {
            return memory.delete(id);
        }
        let sql = format!(
            "UPDATE {}
             SET deleted = TRUE, revision = 0, updated_by = $2, updated_at = NOW()
             WHERE id = $1 AND NOT deleted",
            self.table
        );
        let result = sqlx::query(&sql)
            .bind(id)
            .bind(crate::origin::local_updated_by(actor))
            .execute(&self.pool)
            .await?;
        if result.rows_affected() == 0 {
            return Err(ConfigStoreError::NotFound);
        }
        Ok(())
    }

    /// Fetch a row's JSON body by ID.
    ///
    /// # Errors
    /// Returns `ConfigStoreError::NotFound` if absent.
    pub async fn get(&self, id: &str) -> ConfigStoreResult<serde_json::Value> {
        #[cfg(feature = "test-support")]
        if let Some(memory) = &self.memory {
            return memory.get(id);
        }
        let sql = format!(
            "SELECT data FROM {} WHERE id = $1 AND NOT deleted",
            self.table
        );
        let row = sqlx::query(&sql)
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(ConfigStoreError::NotFound)?;
        Self::row_to_data(&row)
    }

    /// List every row's JSON body, ordered by ID.
    ///
    /// # Errors
    /// Returns `ConfigStoreError::Storage` for DB errors.
    pub async fn list(&self) -> ConfigStoreResult<Vec<serde_json::Value>> {
        let rows = self.list_rows().await?;
        Ok(rows.into_iter().map(|(_, data)| data).collect())
    }

    /// List every row as `(id, body)`, ordered by ID. The id is the row's
    /// key, which a malformed body may lack.
    ///
    /// # Errors
    /// Returns `ConfigStoreError::Storage` for DB errors.
    pub async fn list_rows(&self) -> ConfigStoreResult<Vec<(String, serde_json::Value)>> {
        #[cfg(feature = "test-support")]
        if let Some(memory) = &self.memory {
            return memory.list();
        }
        let sql = format!(
            "SELECT id, data FROM {} WHERE NOT deleted ORDER BY id",
            self.table
        );
        let rows = sqlx::query(&sql).fetch_all(&self.pool).await?;
        let mut out = Vec::with_capacity(rows.len());
        for row in &rows {
            out.push((row.try_get("id")?, Self::row_to_data(row)?));
        }
        Ok(out)
    }

    fn row_to_data(row: &PgRow) -> ConfigStoreResult<serde_json::Value> {
        let data: serde_json::Value = row.try_get("data")?;
        Ok(data)
    }
}

/// Newtype wrappers so handler code can ask for one specific entity's
/// store without accidentally getting another. They're zero-cost and
/// make `AppState` field types descriptive.
macro_rules! sbc_store {
    ($name:ident, $table:literal) => {
        /// Postgres-backed store for the named SBC entity. JSONB
        /// pass-through over [`SbcJsonStore`].
        #[derive(Clone)]
        pub struct $name(SbcJsonStore);

        impl $name {
            /// Open with a fresh pool.
            ///
            /// # Errors
            /// See [`SbcJsonStore::new`].
            pub async fn new(database_url: &str) -> ConfigStoreResult<Self> {
                Ok(Self(SbcJsonStore::new(database_url, $table).await?))
            }

            /// Open from an existing pool.
            ///
            /// # Errors
            /// See [`SbcJsonStore::from_pool`].
            pub async fn from_pool(pool: PgPool) -> ConfigStoreResult<Self> {
                Ok(Self(SbcJsonStore::from_pool(pool, $table).await?))
            }

            /// A store over in-memory rows, for tests.
            ///
            /// # Errors
            /// See [`SbcJsonStore::in_memory`].
            #[cfg(feature = "test-support")]
            pub fn in_memory(tables: &MemoryTables) -> ConfigStoreResult<Self> {
                Ok(Self(SbcJsonStore::in_memory(tables, $table)?))
            }

            /// Expose the underlying pool.
            #[must_use]
            pub const fn pool(&self) -> &PgPool {
                self.0.pool()
            }

            /// Upsert by ID.
            ///
            /// # Errors
            /// See [`SbcJsonStore::upsert`].
            pub async fn upsert(
                &self,
                id: &str,
                data: &serde_json::Value,
                actor: &str,
            ) -> ConfigStoreResult<()> {
                self.0.upsert(id, data, actor).await
            }

            /// Delete by ID.
            ///
            /// # Errors
            /// See [`SbcJsonStore::delete`].
            pub async fn delete(&self, id: &str, actor: &str) -> ConfigStoreResult<()> {
                self.0.delete(id, actor).await
            }

            /// Fetch JSON body by ID.
            ///
            /// # Errors
            /// See [`SbcJsonStore::get`].
            pub async fn get(&self, id: &str) -> ConfigStoreResult<serde_json::Value> {
                self.0.get(id).await
            }

            /// List all rows' bodies, ordered by ID.
            ///
            /// # Errors
            /// See [`SbcJsonStore::list`].
            pub async fn list(&self) -> ConfigStoreResult<Vec<serde_json::Value>> {
                self.0.list().await
            }

            /// List all rows as `(id, body)`, ordered by ID.
            ///
            /// # Errors
            /// See [`SbcJsonStore::list_rows`].
            pub async fn list_rows(&self) -> ConfigStoreResult<Vec<(String, serde_json::Value)>> {
                self.0.list_rows().await
            }
        }
    };
}

sbc_store!(PostgresPartitionStore, "sbc_partitions");
sbc_store!(PostgresCallingSearchSpaceStore, "sbc_calling_search_spaces");
sbc_store!(PostgresRoutePatternStore, "sbc_route_patterns");
sbc_store!(PostgresRouteListStore, "sbc_route_lists");
