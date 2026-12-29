//! Postgres-backed store for dial plans.
//!
//! Dial plans were genuinely ephemeral before this PR: the daemon held
//! them in `SbcRouter` only, and a restart lost every plan unless the
//! operator re-POSTed them or had them in the `ConfigMap` seed. With a
//! Postgres store wired in, dial plans persist across daemon restarts
//! and (once `sbc-api` lands in PR5) become writeable from a separate
//! pod without going through the daemon.
//!
//! Schema is JSONB-pass-through like trunk groups — the dial-plan body
//! is a mix of vendor-shape fields and the daemon's existing
//! `sync_dial_plan_to_router` already understands the JSON shape.
//! Adding columns would just mean another schema migration each time
//! we taught the dashboard a new dial-plan toggle.

use sqlx::Row;
use sqlx::postgres::{PgPool, PgPoolOptions, PgRow};

use crate::error::{ConfigStoreError, ConfigStoreResult};
#[cfg(feature = "test-support")]
use crate::memory::{MemoryTable, MemoryTables};
use crate::schema;

/// Pooled Postgres backend for dial plans.
#[derive(Clone)]
pub struct PostgresDialPlanStore {
    pool: PgPool,
    /// Rows of an in-memory store, used instead of `pool`.
    #[cfg(feature = "test-support")]
    memory: Option<MemoryTable>,
}

impl PostgresDialPlanStore {
    /// Connect with a fresh pool and ensure the table exists.
    ///
    /// # Errors
    /// Returns `ConfigStoreError::Storage` on pool/schema failure.
    pub async fn new(database_url: &str) -> ConfigStoreResult<Self> {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .connect(database_url)
            .await?;
        schema::ensure_schema(&pool).await?;
        Ok(Self::over(pool))
    }

    /// Construct from an existing pool.
    ///
    /// # Errors
    /// Returns `ConfigStoreError::Storage` on schema bootstrap failure.
    pub async fn from_pool(pool: PgPool) -> ConfigStoreResult<Self> {
        schema::ensure_schema(&pool).await?;
        Ok(Self::over(pool))
    }

    const fn over(pool: PgPool) -> Self {
        Self {
            pool,
            #[cfg(feature = "test-support")]
            memory: None,
        }
    }

    /// A store over `tables`, for tests. Its pool never connects.
    ///
    /// # Errors
    /// Never in practice: the placeholder URL is constant.
    #[cfg(feature = "test-support")]
    pub fn in_memory(tables: &MemoryTables) -> ConfigStoreResult<Self> {
        let mut store = Self::over(crate::memory::unused_pool()?);
        store.memory = Some(MemoryTable::new(tables, "dial_plans"));
        Ok(store)
    }

    /// Expose the underlying pool for cross-store reuse.
    #[must_use]
    pub const fn pool(&self) -> &PgPool {
        &self.pool
    }

    /// Upsert a dial plan's full JSON body.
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
        sqlx::query(
            "INSERT INTO dial_plans (id, data, updated_by)
             VALUES ($1, $2, $3)
             ON CONFLICT (id) DO UPDATE SET
                 data       = EXCLUDED.data,
                 deleted    = FALSE,
                 revision   = 0,
                 updated_by = EXCLUDED.updated_by,
                 updated_at = NOW()",
        )
        .bind(id)
        .bind(data)
        .bind(crate::origin::local_updated_by(actor))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Delete a dial plan by ID. Writes a tombstone (`deleted = TRUE`)
    /// rather than removing the row, so central sync can distinguish
    /// "deleted here" from "never existed" and never resurrects it.
    ///
    /// # Errors
    /// Returns `ConfigStoreError::NotFound` if no live row matched, or
    /// `ConfigStoreError::Storage` for other DB errors.
    /// `actor` is the writer's principal; the row's `updated_by` becomes
    /// `local:<actor>` ([`crate::origin::local_updated_by`]).
    pub async fn delete(&self, id: &str, actor: &str) -> ConfigStoreResult<()> {
        #[cfg(feature = "test-support")]
        if let Some(memory) = &self.memory {
            return memory.delete(id);
        }
        let result = sqlx::query(
            "UPDATE dial_plans
             SET deleted = TRUE, revision = 0, updated_by = $2, updated_at = NOW()
             WHERE id = $1 AND NOT deleted",
        )
        .bind(id)
        .bind(crate::origin::local_updated_by(actor))
        .execute(&self.pool)
        .await?;
        if result.rows_affected() == 0 {
            return Err(ConfigStoreError::NotFound);
        }
        Ok(())
    }

    /// Fetch a dial plan's JSON body by ID.
    ///
    /// # Errors
    /// Returns `ConfigStoreError::NotFound` if absent.
    pub async fn get(&self, id: &str) -> ConfigStoreResult<serde_json::Value> {
        #[cfg(feature = "test-support")]
        if let Some(memory) = &self.memory {
            return memory.get(id);
        }
        let row = sqlx::query("SELECT data FROM dial_plans WHERE id = $1 AND NOT deleted")
            .bind(id)
            .fetch_optional(&self.pool)
            .await?
            .ok_or(ConfigStoreError::NotFound)?;
        Self::row_to_data(&row)
    }

    /// List every dial plan's JSON body, ordered by ID. Used on startup
    /// to replay plans into the `SbcRouter` (so SIP routing decisions
    /// don't fall back to the empty default after a restart).
    ///
    /// # Errors
    /// Returns `ConfigStoreError::Storage` for DB errors.
    pub async fn list(&self) -> ConfigStoreResult<Vec<serde_json::Value>> {
        let rows = self.list_rows().await?;
        Ok(rows.into_iter().map(|(_, data)| data).collect())
    }

    /// List every dial plan as `(id, body)`, ordered by ID. The id is the
    /// row's key, which a malformed body may lack.
    ///
    /// # Errors
    /// Returns `ConfigStoreError::Storage` for DB errors.
    pub async fn list_rows(&self) -> ConfigStoreResult<Vec<(String, serde_json::Value)>> {
        #[cfg(feature = "test-support")]
        if let Some(memory) = &self.memory {
            return memory.list();
        }
        let rows = sqlx::query("SELECT id, data FROM dial_plans WHERE NOT deleted ORDER BY id")
            .fetch_all(&self.pool)
            .await?;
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
