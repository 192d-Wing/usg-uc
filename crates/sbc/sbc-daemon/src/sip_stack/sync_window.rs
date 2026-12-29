//! Keeps a load of the saved configuration from undoing a newer change.
//!
//! The load reads the database, then installs what it read. A sync or a
//! removal that arrives in between is newer than those rows, so it notes the
//! entry here and the load leaves that entry alone. Both sides call this
//! while they hold the lock of the table they change, so an entry is noted
//! either before the load looks, or after the load has installed it.
//!
//! ## NIST 800-53 Rev5: CM-3 (Configuration Change Control)

use std::collections::BTreeSet;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Most entries noted during one load. Beyond it the load is not trusted
/// and has to be repeated.
///
/// NIST 800-53 Rev5: SC-5
const MAX_NOTED: usize = 10_000;

/// The tables that a load and a sync both write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SavedTable {
    DirectoryNumbers,
    TrunkGroups,
    DialPlans,
    Partitions,
    CallingSearchSpaces,
    RouteLists,
    RoutePatterns,
}

#[derive(Debug, Default)]
struct Noted {
    entries: BTreeSet<(SavedTable, String)>,
    overflow: bool,
}

/// Entries changed by a sync while a load runs; empty between loads.
#[derive(Debug, Default)]
pub struct SyncWindow(Mutex<Option<Noted>>);

/// The window of one load. Dropping it closes the window.
#[derive(Debug)]
pub struct OpenWindow<'a>(&'a SyncWindow);

impl SyncWindow {
    fn lock(&self) -> MutexGuard<'_, Option<Noted>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts a window, before the first read. There is one load at a time.
    pub fn open(&self) -> OpenWindow<'_> {
        *self.lock() = Some(Noted::default());
        OpenWindow(self)
    }

    /// Notes that a sync changed or removed this entry.
    pub fn note(&self, table: SavedTable, id: &str) {
        if let Some(noted) = self.lock().as_mut() {
            if noted.entries.len() < MAX_NOTED {
                noted.entries.insert((table, id.to_string()));
            } else {
                noted.overflow = true;
            }
        }
    }

    /// Whether the load must leave this entry alone.
    pub fn is_noted(&self, table: SavedTable, id: &str) -> bool {
        self.lock()
            .as_ref()
            .is_some_and(|n| n.overflow || n.entries.contains(&(table, id.to_string())))
    }
}

impl OpenWindow<'_> {
    /// Whether more entries changed than can be noted: entries may have been
    /// left out, so the load has to be repeated.
    pub fn overflowed(&self) -> bool {
        self.0.lock().as_ref().is_none_or(|n| n.overflow)
    }
}

impl Drop for OpenWindow<'_> {
    fn drop(&mut self) {
        *self.0.lock() = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_are_noted_only_while_a_load_runs() {
        let window = SyncWindow::default();
        window.note(SavedTable::TrunkGroups, "a");
        let open = window.open();
        assert!(!window.is_noted(SavedTable::TrunkGroups, "a"));
        window.note(SavedTable::TrunkGroups, "a");
        assert!(window.is_noted(SavedTable::TrunkGroups, "a"));
        assert!(!window.is_noted(SavedTable::DialPlans, "a"));
        drop(open);
        assert!(!window.is_noted(SavedTable::TrunkGroups, "a"));
    }

    #[test]
    fn more_changes_than_can_be_noted_are_reported() {
        let window = SyncWindow::default();
        let open = window.open();
        for i in 0..MAX_NOTED {
            window.note(SavedTable::RoutePatterns, &i.to_string());
        }
        assert!(!open.overflowed());
        window.note(SavedTable::RoutePatterns, "one more");
        assert!(open.overflowed());
        assert!(window.is_noted(SavedTable::RoutePatterns, "another"));
    }
}
