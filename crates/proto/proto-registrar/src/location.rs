//! Location service for endpoint discovery.
//!
//! The location service maintains a database of registered endpoints
//! and provides lookup functionality for call routing.
//!
//! An index ordered by expiry lets expired bindings be evicted without a scan
//! of the table: see [`LocationService::evict_expired`].

use crate::MAX_CONTACTS_PER_AOR;
use crate::binding::{Binding, BindingState};
use crate::error::{RegistrarError, RegistrarResult};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Instant;

/// Position of an AOR in the expiry index: its earliest binding expiry.
type ExpiryKey = (Instant, Arc<str>);

/// Bindings of one AOR. Never empty while it is in the table.
#[derive(Debug)]
struct AorEntry {
    /// Bindings in the order they were added, at most `max_contacts_per_aor`.
    bindings: Vec<Binding>,
    /// Key under which the AOR is in `LocationService::expiry_index`.
    index_key: ExpiryKey,
}

/// Location service.
///
/// Manages bindings for all registered AORs.
#[derive(Debug, Default)]
pub struct LocationService {
    /// Bindings organized by AOR.
    bindings: HashMap<Arc<str>, AorEntry>,
    /// One entry per AOR, ordered by its earliest binding expiry.
    ///
    /// ## NIST 800-53 Rev5: SC-5 (Denial-of-Service Protection)
    expiry_index: BTreeSet<ExpiryKey>,
    /// AOR handed out through a mutable reference since it was last indexed.
    /// Its expiry may have changed, so it is indexed again before the index
    /// is used and before another AOR takes this place.
    recheck: Option<Arc<str>>,
    /// Maximum contacts per AOR.
    max_contacts_per_aor: usize,
    /// Running total of bindings across all AORs, kept exact by every
    /// mutating method so capacity checks read it in O(1).
    ///
    /// ## NIST 800-53 Rev5: SC-5 (Denial-of-Service Protection)
    total: usize,
    /// AORs looked at by `evict_expired`, for tests of its cost.
    #[cfg(test)]
    pub(crate) aors_examined: usize,
}

impl LocationService {
    /// Creates a new location service.
    pub fn new() -> Self {
        Self::with_max_contacts(MAX_CONTACTS_PER_AOR)
    }

    /// Creates a location service with custom limits.
    pub fn with_max_contacts(max_contacts: usize) -> Self {
        Self {
            max_contacts_per_aor: max_contacts,
            ..Self::default()
        }
    }

    /// Adds or updates a binding.
    ///
    /// Expired bindings of the AOR do not count against its contact limit:
    /// they are removed when the limit is reached.
    ///
    /// # Errors
    /// Returns [`RegistrarError::TooManyContacts`] when the AOR already has
    /// the maximum number of live bindings; the new one is not stored then.
    pub fn add_binding(&mut self, binding: Binding) -> RegistrarResult<()> {
        let aor: Arc<str> = Arc::from(binding.aor());

        // Look for existing binding with same key
        let binding_key = binding.binding_key();
        let existing = self.bindings.get_mut(&aor).and_then(|entry| {
            let mut stored = entry.bindings.iter_mut();
            stored.find(|b| b.binding_key() == binding_key)
        });
        if let Some(existing) = existing {
            *existing = binding;
            self.reindex(&aor);
            return Ok(());
        }

        // NIST 800-53 Rev5: SC-5 -- only live bindings use up the limit.
        if self.binding_count(&aor) >= self.max_contacts_per_aor {
            // The count is not needed: the limit is checked again below.
            let _ = self.prune_aor(&aor, Instant::now());
        }
        if self.binding_count(&aor) >= self.max_contacts_per_aor {
            return Err(RegistrarError::TooManyContacts {
                max: self.max_contacts_per_aor,
            });
        }

        let index_key = (binding.expires_at(), Arc::clone(&aor));
        let entry = self.bindings.entry(Arc::clone(&aor));
        let entry = entry.or_insert_with(|| AorEntry {
            bindings: Vec::new(),
            index_key,
        });
        entry.bindings.push(binding);
        self.total = self.total.saturating_add(1);
        self.reindex(&aor);

        Ok(())
    }

    /// Changes a binding in place and returns what `change` returned, or
    /// `None` when the AOR has no binding with this key.
    pub(crate) fn update_binding_by_key<R>(
        &mut self,
        aor: &str,
        binding_key: &str,
        change: impl FnOnce(&mut Binding) -> R,
    ) -> Option<R> {
        let entry = self.bindings.get_mut(aor)?;
        let mut stored = entry.bindings.iter_mut();
        let binding = stored.find(|b| b.binding_key() == binding_key)?;
        let result = change(binding);
        self.reindex(aor);
        Some(result)
    }

    /// Removes a binding.
    ///
    /// # Errors
    /// Returns an error if the operation fails.
    pub fn remove_binding(&mut self, aor: &str, contact_uri: &str) -> RegistrarResult<()> {
        let entry = self
            .bindings
            .get_mut(aor)
            .ok_or_else(|| RegistrarError::AorNotFound {
                aor: aor.to_string(),
            })?;

        let pos = entry
            .bindings
            .iter()
            .position(|b| b.contact_uri() == contact_uri)
            .ok_or_else(|| RegistrarError::BindingNotFound {
                contact: contact_uri.to_string(),
            })?;

        entry.bindings.remove(pos);
        self.total = self.total.saturating_sub(1);
        self.reindex(aor);

        Ok(())
    }

    /// Removes all bindings for an AOR.
    ///
    /// # Errors
    /// Returns an error if the operation fails.
    pub fn remove_all_bindings(&mut self, aor: &str) -> RegistrarResult<usize> {
        let entry = self
            .bindings
            .remove(aor)
            .ok_or_else(|| RegistrarError::AorNotFound {
                aor: aor.to_string(),
            })?;
        self.expiry_index.remove(&entry.index_key);
        self.total = self.total.saturating_sub(entry.bindings.len());

        Ok(entry.bindings.len())
    }

    /// Looks up bindings for an AOR.
    ///
    /// Returns bindings sorted by q-value (highest first).
    pub fn lookup(&self, aor: &str) -> Vec<&Binding> {
        let mut result: Vec<&Binding> = self.bindings.get(aor).map_or_else(Vec::new, |entry| {
            entry
                .bindings
                .iter()
                .filter(|b| b.state() == BindingState::Active && !b.is_expired())
                .collect()
        });

        // Sort by q-value (highest first)
        result.sort_by(|a, b| {
            b.q_value()
                .partial_cmp(&a.q_value())
                .unwrap_or(std::cmp::Ordering::Equal)
        });

        result
    }

    /// Gets all bindings for an AOR (including expired).
    pub fn get_bindings(&self, aor: &str) -> Option<&[Binding]> {
        self.bindings
            .get(aor)
            .map(|entry| entry.bindings.as_slice())
    }

    /// Gets a specific binding.
    pub fn get_binding(&self, aor: &str, contact_uri: &str) -> Option<&Binding> {
        self.bindings.get(aor).and_then(|entry| {
            entry
                .bindings
                .iter()
                .find(|b| b.contact_uri() == contact_uri)
        })
    }

    /// Gets a mutable reference to a binding.
    ///
    /// The AOR's place in the expiry index is checked again before the next
    /// eviction, so a changed expiry takes effect there.
    pub fn get_binding_mut(&mut self, aor: &str, contact_uri: &str) -> Option<&mut Binding> {
        self.find_binding_mut(aor, |b| b.contact_uri() == contact_uri)
    }

    /// Gets a mutable reference to a binding by its binding key
    /// (see [`Binding::binding_key`]).
    ///
    /// The expiry index is updated as for [`Self::get_binding_mut`].
    pub fn get_binding_by_key_mut(&mut self, aor: &str, binding_key: &str) -> Option<&mut Binding> {
        self.find_binding_mut(aor, |b| b.binding_key() == binding_key)
    }

    /// Finds a binding to hand out for a change, and marks its AOR to be
    /// indexed again.
    fn find_binding_mut(
        &mut self,
        aor: &str,
        matches: impl Fn(&Binding) -> bool,
    ) -> Option<&mut Binding> {
        self.settle_recheck();
        let entry = self.bindings.get_mut(aor)?;
        let binding = entry.bindings.iter_mut().find(|b| matches(b))?;
        self.recheck = Some(Arc::clone(&entry.index_key.1));
        Some(binding)
    }

    /// Gets all bindings for a specific instance-id (RFC 5626).
    ///
    /// This is useful for finding all flows from a single UA instance.
    /// Returns bindings sorted by reg-id.
    pub fn get_bindings_by_instance(&self, aor: &str, instance_id: &str) -> Vec<&Binding> {
        let mut result: Vec<&Binding> = self.bindings.get(aor).map_or_else(Vec::new, |entry| {
            entry
                .bindings
                .iter()
                .filter(|b| b.instance_id() == Some(instance_id))
                .collect()
        });

        // Sort by reg-id
        result.sort_by_key(|b| b.reg_id());
        result
    }

    /// Removes a binding by its binding key (instance-id + reg-id for outbound).
    ///
    /// # Errors
    /// Returns an error if the operation fails.
    pub fn remove_binding_by_key(&mut self, aor: &str, binding_key: &str) -> RegistrarResult<()> {
        let entry = self
            .bindings
            .get_mut(aor)
            .ok_or_else(|| RegistrarError::AorNotFound {
                aor: aor.to_string(),
            })?;

        let pos = entry
            .bindings
            .iter()
            .position(|b| b.binding_key() == binding_key)
            .ok_or_else(|| RegistrarError::BindingNotFound {
                contact: binding_key.to_string(),
            })?;

        entry.bindings.remove(pos);
        self.total = self.total.saturating_sub(1);
        self.reindex(aor);

        Ok(())
    }

    /// Checks if an AOR has any bindings.
    pub fn has_bindings(&self, aor: &str) -> bool {
        self.bindings
            .get(aor)
            .is_some_and(|entry| !entry.bindings.is_empty())
    }

    /// Returns the number of bindings for an AOR.
    pub fn binding_count(&self, aor: &str) -> usize {
        self.bindings
            .get(aor)
            .map_or(0, |entry| entry.bindings.len())
    }

    /// Returns the total number of bindings.
    pub fn total_bindings(&self) -> usize {
        self.total
    }

    /// Returns the number of registered AORs.
    pub fn aor_count(&self) -> usize {
        self.bindings.len()
    }

    /// Returns all registered AORs.
    pub fn aors(&self) -> impl Iterator<Item = &str> {
        self.bindings.keys().map(AsRef::as_ref)
    }

    /// Removes all expired bindings.
    ///
    /// Returns the number of removed bindings. The work is not limited; use
    /// [`Self::evict_expired`] where a caller waits for the result.
    pub fn cleanup_expired(&mut self) -> usize {
        self.evict_expired(Instant::now(), self.bindings.len())
    }

    /// Removes the bindings that have expired at `now`, for at most
    /// `max_aors` AORs, those that expired first before the others.
    ///
    /// Returns the number of removed bindings. Stops at the first AOR
    /// without an expired binding, so the cost depends on what is evicted
    /// and not on the size of the table. Fewer than `max_aors` removed
    /// bindings mean that none is left that has expired at `now`.
    ///
    /// ## NIST 800-53 Rev5: SC-5 (Denial-of-Service Protection)
    pub fn evict_expired(&mut self, now: Instant, max_aors: usize) -> usize {
        self.settle_recheck();
        let mut removed: usize = 0;
        for _ in 0..max_aors {
            let Some((earliest, aor)) = self.expiry_index.first() else {
                break;
            };
            #[cfg(test)]
            {
                self.aors_examined += 1;
            }
            if *earliest > now {
                break;
            }
            let aor = Arc::clone(aor);
            removed = removed.saturating_add(self.prune_aor(&aor, now));
        }
        removed
    }

    /// Removes the bindings of one AOR that have expired at `now`.
    ///
    /// Returns the number of removed bindings.
    pub(crate) fn prune_aor(&mut self, aor: &str, now: Instant) -> usize {
        let Some(entry) = self.bindings.get_mut(aor) else {
            return 0;
        };
        let before = entry.bindings.len();
        entry.bindings.retain(|b| !b.is_expired_at(now));
        let removed = before.saturating_sub(entry.bindings.len());
        self.total = self.total.saturating_sub(removed);
        self.reindex(aor);
        removed
    }

    /// Indexes the AOR handed out for a change, if there is one.
    fn settle_recheck(&mut self) {
        if let Some(aor) = self.recheck.take() {
            self.reindex(&aor);
        }
    }

    /// Puts an AOR at its place in the expiry index after its bindings
    /// changed, or removes the AOR when it has none left.
    fn reindex(&mut self, aor: &str) {
        let Some(entry) = self.bindings.get_mut(aor) else {
            return;
        };
        self.expiry_index.remove(&entry.index_key);
        if let Some(earliest) = entry.bindings.iter().map(Binding::expires_at).min() {
            entry.index_key.0 = earliest;
            self.expiry_index.insert(entry.index_key.clone());
        } else {
            self.bindings.remove(aor);
        }
        debug_assert_eq!(self.expiry_index.len(), self.bindings.len());
    }

    /// Recounts the table and compares it with the index and the total.
    #[cfg(test)]
    pub(crate) fn assert_index_is_exact(&mut self) {
        self.settle_recheck();
        let mut total = 0;
        let mut recount = BTreeSet::new();
        for (aor, entry) in &self.bindings {
            total += entry.bindings.len();
            let earliest = entry.bindings.iter().map(Binding::expires_at).min();
            recount.insert((earliest.unwrap(), Arc::clone(aor)));
        }
        assert_eq!(self.expiry_index, recount);
        assert_eq!(self.total, total);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_binding(aor: &str, contact: &str) -> Binding {
        Binding::new(aor, contact, "call-123@client", 1)
    }

    #[test]
    fn test_location_service_creation() {
        let service = LocationService::new();
        assert_eq!(service.total_bindings(), 0);
        assert_eq!(service.aor_count(), 0);
    }

    #[test]
    fn test_add_binding() {
        let mut service = LocationService::new();
        let binding = test_binding("sip:alice@example.com", "sip:alice@192.168.1.100:5060");

        service.add_binding(binding).unwrap();

        assert_eq!(service.total_bindings(), 1);
        assert_eq!(service.aor_count(), 1);
        assert!(service.has_bindings("sip:alice@example.com"));
    }

    #[test]
    fn test_multiple_bindings_per_aor() {
        let mut service = LocationService::new();

        let binding1 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.100:5060");
        let binding2 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.200:5060");

        service.add_binding(binding1).unwrap();
        service.add_binding(binding2).unwrap();

        assert_eq!(service.binding_count("sip:alice@example.com"), 2);
    }

    #[test]
    fn test_update_binding() {
        let mut service = LocationService::new();

        let binding1 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.100:5060");
        service.add_binding(binding1).unwrap();

        // Add same contact again - should update, not add
        let mut binding2 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.100:5060");
        binding2.set_q_value(0.5);
        service.add_binding(binding2).unwrap();

        assert_eq!(service.binding_count("sip:alice@example.com"), 1);

        let binding = service
            .get_binding("sip:alice@example.com", "sip:alice@192.168.1.100:5060")
            .unwrap();
        assert!((binding.q_value() - 0.5).abs() < f32::EPSILON);
    }

    #[test]
    fn test_max_contacts_limit() {
        let mut service = LocationService::with_max_contacts(2);

        let binding1 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.1:5060");
        let binding2 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.2:5060");
        let binding3 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.3:5060");

        service.add_binding(binding1).unwrap();
        service.add_binding(binding2).unwrap();

        // Third binding should fail
        assert!(matches!(
            service.add_binding(binding3),
            Err(RegistrarError::TooManyContacts { max: 2 })
        ));
    }

    #[test]
    fn test_lookup() {
        let mut service = LocationService::new();

        let mut binding1 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.100:5060");
        binding1.set_q_value(0.5);

        let mut binding2 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.200:5060");
        binding2.set_q_value(1.0);

        service.add_binding(binding1).unwrap();
        service.add_binding(binding2).unwrap();

        let results = service.lookup("sip:alice@example.com");
        assert_eq!(results.len(), 2);

        // Higher q-value should be first
        assert!((results[0].q_value() - 1.0).abs() < f32::EPSILON);
        assert!((results[1].q_value() - 0.5).abs() < f32::EPSILON);
    }

    #[test]
    fn test_remove_binding() {
        let mut service = LocationService::new();

        let binding = test_binding("sip:alice@example.com", "sip:alice@192.168.1.100:5060");
        service.add_binding(binding).unwrap();

        service
            .remove_binding("sip:alice@example.com", "sip:alice@192.168.1.100:5060")
            .unwrap();

        assert_eq!(service.total_bindings(), 0);
        assert!(!service.has_bindings("sip:alice@example.com"));
    }

    #[test]
    fn test_remove_all_bindings() {
        let mut service = LocationService::new();

        let binding1 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.100:5060");
        let binding2 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.200:5060");

        service.add_binding(binding1).unwrap();
        service.add_binding(binding2).unwrap();

        let removed = service
            .remove_all_bindings("sip:alice@example.com")
            .unwrap();
        assert_eq!(removed, 2);
        assert!(!service.has_bindings("sip:alice@example.com"));
    }

    #[test]
    fn test_cleanup_expired() {
        let mut service = LocationService::new();

        let mut binding1 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.100:5060");
        let binding2 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.200:5060");

        // Mark first binding as removed (expires = 0)
        binding1.remove();

        service.add_binding(binding1).unwrap();
        service.add_binding(binding2).unwrap();

        let removed = service.cleanup_expired();
        assert_eq!(removed, 1);
        assert_eq!(service.binding_count("sip:alice@example.com"), 1);
    }

    #[test]
    fn test_aors_iterator() {
        let mut service = LocationService::new();

        service
            .add_binding(test_binding(
                "sip:alice@example.com",
                "sip:alice@192.168.1.100:5060",
            ))
            .unwrap();
        service
            .add_binding(test_binding(
                "sip:bob@example.com",
                "sip:bob@192.168.1.200:5060",
            ))
            .unwrap();

        let aors: Vec<&str> = service.aors().collect();
        assert_eq!(aors.len(), 2);
        assert!(aors.contains(&"sip:alice@example.com"));
        assert!(aors.contains(&"sip:bob@example.com"));
    }

    #[test]
    fn test_get_binding_mut() {
        let mut service = LocationService::new();

        let binding = test_binding("sip:alice@example.com", "sip:alice@192.168.1.100:5060");
        service.add_binding(binding).unwrap();

        // Modify binding through mutable reference
        let binding = service
            .get_binding_mut("sip:alice@example.com", "sip:alice@192.168.1.100:5060")
            .unwrap();
        binding.set_q_value(0.5);

        // Verify modification
        let binding = service
            .get_binding("sip:alice@example.com", "sip:alice@192.168.1.100:5060")
            .unwrap();
        assert!((binding.q_value() - 0.5).abs() < f32::EPSILON);
    }

    #[test]
    fn test_outbound_binding_key() {
        let mut service = LocationService::new();

        // Create two outbound bindings with same instance-id but different reg-ids
        let mut binding1 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.100:5060");
        binding1.set_instance_id("<urn:uuid:test-instance>");
        binding1.set_reg_id(1);

        let mut binding2 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.200:5060");
        binding2.set_instance_id("<urn:uuid:test-instance>");
        binding2.set_reg_id(2);

        service.add_binding(binding1).unwrap();
        service.add_binding(binding2).unwrap();

        // Should have 2 separate bindings
        assert_eq!(service.binding_count("sip:alice@example.com"), 2);

        // Update binding with same instance-id and reg-id
        let mut binding3 = test_binding("sip:alice@example.com", "sip:alice@10.0.0.50:5060");
        binding3.set_instance_id("<urn:uuid:test-instance>");
        binding3.set_reg_id(1);
        binding3.set_q_value(0.5);

        service.add_binding(binding3).unwrap();

        // Should still have 2 bindings (binding1 was updated, not added)
        assert_eq!(service.binding_count("sip:alice@example.com"), 2);
    }

    #[test]
    fn test_get_bindings_by_instance() {
        let mut service = LocationService::new();

        // Create bindings with different instance-ids
        let mut binding1 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.100:5060");
        binding1.set_instance_id("<urn:uuid:instance-1>");
        binding1.set_reg_id(1);

        let mut binding2 = test_binding("sip:alice@example.com", "sip:alice@192.168.1.200:5060");
        binding2.set_instance_id("<urn:uuid:instance-1>");
        binding2.set_reg_id(2);

        let mut binding3 = test_binding("sip:alice@example.com", "sip:alice@192.168.2.100:5060");
        binding3.set_instance_id("<urn:uuid:instance-2>");
        binding3.set_reg_id(1);

        service.add_binding(binding1).unwrap();
        service.add_binding(binding2).unwrap();
        service.add_binding(binding3).unwrap();

        // Get bindings for instance-1
        let instance1_bindings =
            service.get_bindings_by_instance("sip:alice@example.com", "<urn:uuid:instance-1>");
        assert_eq!(instance1_bindings.len(), 2);

        // Should be sorted by reg-id
        assert_eq!(instance1_bindings[0].reg_id(), Some(1));
        assert_eq!(instance1_bindings[1].reg_id(), Some(2));

        // Get bindings for instance-2
        let instance2_bindings =
            service.get_bindings_by_instance("sip:alice@example.com", "<urn:uuid:instance-2>");
        assert_eq!(instance2_bindings.len(), 1);
    }

    #[test]
    fn test_remove_binding_by_key() {
        let mut service = LocationService::new();

        let mut binding = test_binding("sip:alice@example.com", "sip:alice@192.168.1.100:5060");
        binding.set_instance_id("<urn:uuid:test>");
        binding.set_reg_id(1);

        service.add_binding(binding).unwrap();
        assert_eq!(service.binding_count("sip:alice@example.com"), 1);

        // Remove by binding key
        service
            .remove_binding_by_key("sip:alice@example.com", "<urn:uuid:test>:1")
            .unwrap();
        assert_eq!(service.binding_count("sip:alice@example.com"), 0);
    }

    #[test]
    fn test_total_counter_tracks_every_mutation() {
        let mut service = LocationService::new();
        let a = "sip:alice@example.com";
        service
            .add_binding(test_binding(a, "sip:a@10.0.0.1"))
            .unwrap();
        service
            .add_binding(test_binding(a, "sip:a@10.0.0.2"))
            .unwrap();
        // Same key replaces, count unchanged.
        service
            .add_binding(test_binding(a, "sip:a@10.0.0.2"))
            .unwrap();
        service
            .add_binding(test_binding("sip:bob@example.com", "sip:b@10.0.0.3"))
            .unwrap();
        assert_eq!(service.total_bindings(), 3);
        service.remove_binding(a, "sip:a@10.0.0.1").unwrap();
        assert_eq!(service.total_bindings(), 2);
        assert_eq!(service.remove_all_bindings(a).unwrap(), 1);
        assert_eq!(service.total_bindings(), 1);
        service
            .remove_binding_by_key("sip:bob@example.com", "sip:b@10.0.0.3")
            .unwrap();
        assert_eq!(service.total_bindings(), 0);

        let mut expired = test_binding(a, "sip:a@10.0.0.9");
        expired.remove();
        service.add_binding(expired).unwrap();
        assert_eq!(service.total_bindings(), 1);
        assert_eq!(service.cleanup_expired(), 1);
        assert_eq!(service.total_bindings(), 0);
    }
}
