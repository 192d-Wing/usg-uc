//! In-memory tables behind the config stores, for tests of the daemon and
//! the API servers without a database (`test-support` only).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde_json::Value;
use sqlx::PgPool;

use crate::error::{ConfigStoreError, ConfigStoreResult};

/// Rows of every table by `(table, id)`. Clones share them.
#[derive(Clone, Default)]
pub struct MemoryTables(Arc<Mutex<State>>);

#[derive(Default)]
struct State {
    rows: BTreeMap<(&'static str, String), Value>,
    unavailable: bool,
    /// Operations that still succeed before the rows become unavailable.
    remaining: Option<usize>,
    failing: BTreeSet<&'static str>,
}

impl MemoryTables {
    /// Makes every operation fail (`true`) as a lost database does.
    pub fn set_unavailable(&self, unavailable: bool) {
        self.lock().unavailable = unavailable;
    }

    /// Lets `operations` more succeed, then makes every one fail, as
    /// [`Self::set_unavailable`] does.
    pub fn fail_after(&self, operations: usize) {
        self.lock().remaining = Some(operations);
    }

    /// Makes operations on one table fail.
    pub fn set_table_unavailable(&self, table: &'static str, unavailable: bool) {
        let mut state = self.lock();
        if unavailable {
            state.failing.insert(table);
        } else {
            state.failing.remove(table);
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// One table of [`MemoryTables`].
#[derive(Clone)]
pub(crate) struct MemoryTable {
    tables: MemoryTables,
    name: &'static str,
}

impl MemoryTable {
    pub(crate) fn new(tables: &MemoryTables, name: &'static str) -> Self {
        Self {
            tables: tables.clone(),
            name,
        }
    }

    /// Runs `op` on the rows, or fails when set unavailable.
    fn with<T>(
        &self,
        op: impl FnOnce(&mut BTreeMap<(&'static str, String), Value>) -> T,
    ) -> ConfigStoreResult<T> {
        let mut state = self.tables.lock();
        match state.remaining {
            Some(0) => {
                state.unavailable = true;
                state.remaining = None;
            }
            Some(left) => state.remaining = Some(left.saturating_sub(1)),
            None => {}
        }
        let up = !state.unavailable && !state.failing.contains(self.name);
        let result = up.then(|| op(&mut state.rows));
        drop(state);
        result.ok_or_else(|| ConfigStoreError::Storage("unavailable".to_string()))
    }

    pub(crate) fn upsert(&self, id: &str, data: Value) -> ConfigStoreResult<()> {
        let key = (self.name, id.to_string());
        self.with(|rows| drop(rows.insert(key, data)))
    }

    pub(crate) fn delete(&self, id: &str) -> ConfigStoreResult<()> {
        let key = (self.name, id.to_string());
        self.with(|rows| rows.remove(&key))?
            .map(drop)
            .ok_or(ConfigStoreError::NotFound)
    }

    pub(crate) fn get(&self, id: &str) -> ConfigStoreResult<Value> {
        let key = (self.name, id.to_string());
        self.with(|rows| rows.get(&key).cloned())?
            .ok_or(ConfigStoreError::NotFound)
    }

    /// `(id, row)`, ordered by id.
    pub(crate) fn list(&self) -> ConfigStoreResult<Vec<(String, Value)>> {
        self.with(|rows| {
            rows.iter()
                .filter(|((table, _), _)| *table == self.name)
                .map(|((_, id), data)| (id.clone(), data.clone()))
                .collect()
        })
    }
}

/// A pool that never connects, for the `pool` field of such a store.
pub(crate) fn unused_pool() -> ConfigStoreResult<PgPool> {
    Ok(PgPool::connect_lazy("postgres://localhost/unused")?)
}
