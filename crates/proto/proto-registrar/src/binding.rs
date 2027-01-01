//! Contact binding management.
//!
//! A binding associates a contact URI with an address of record (AOR).

use crate::error::{RegistrarError, RegistrarResult};
use crate::{DEFAULT_EXPIRES, MAX_EXPIRES, MIN_EXPIRES};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// Binding state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingState {
    /// Binding is active.
    Active,
    /// Binding is refreshing.
    Refreshing,
    /// Binding has expired.
    Expired,
    /// Binding was removed.
    Removed,
}

impl std::fmt::Display for BindingState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Active => write!(f, "active"),
            Self::Refreshing => write!(f, "refreshing"),
            Self::Expired => write!(f, "expired"),
            Self::Removed => write!(f, "removed"),
        }
    }
}

/// Contact binding.
///
/// Represents a registration binding between a contact URI and an AOR.
#[derive(Debug, Clone)]
pub struct Binding {
    /// Address of record (canonical URI).
    aor: String,
    /// Contact URI.
    contact_uri: String,
    /// Call-ID from REGISTER request.
    call_id: String,
    /// CSeq from REGISTER request.
    cseq: u32,
    /// Expiration time in seconds.
    expires: u32,
    /// When the binding was created.
    created_at: Instant,
    /// When the binding was last updated.
    updated_at: Instant,
    /// Current state.
    state: BindingState,
    /// Q-value (priority) 0-1.
    q_value: f32,
    /// Source address of the registration.
    source_addr: Option<SocketAddr>,
    /// Transport the registration arrived on (`udp`, `tcp`, `tls`, `ws`,
    /// `wss`), as observed by the receiver, never taken from a header.
    /// Requests toward the binding go back on that transport only.
    // NIST 800-53 Rev5: SC-8 (no downgrade of a binding learned over TLS)
    source_transport: Option<String>,
    /// Instance ID (RFC 5626).
    instance_id: Option<String>,
    /// Reg-ID (RFC 5626).
    reg_id: Option<u32>,
    /// User-Agent header.
    user_agent: Option<String>,
    /// Path header (RFC 3327).
    path: Vec<String>,
}

impl Binding {
    /// Creates a new binding.
    pub fn new(
        aor: impl Into<String>,
        contact_uri: impl Into<String>,
        call_id: impl Into<String>,
        cseq: u32,
    ) -> Self {
        let now = Instant::now();
        Self {
            aor: aor.into(),
            contact_uri: contact_uri.into(),
            call_id: call_id.into(),
            cseq,
            expires: DEFAULT_EXPIRES,
            created_at: now,
            updated_at: now,
            state: BindingState::Active,
            q_value: 1.0,
            source_addr: None,
            source_transport: None,
            instance_id: None,
            reg_id: None,
            user_agent: None,
            path: Vec::new(),
        }
    }

    /// Returns the AOR.
    pub fn aor(&self) -> &str {
        &self.aor
    }

    /// Returns the contact URI.
    pub fn contact_uri(&self) -> &str {
        &self.contact_uri
    }

    /// Returns the Call-ID.
    pub fn call_id(&self) -> &str {
        &self.call_id
    }

    /// Returns the CSeq.
    pub fn cseq(&self) -> u32 {
        self.cseq
    }

    /// Returns the expiration time in seconds.
    pub fn expires(&self) -> u32 {
        self.expires
    }

    /// Returns when the binding was created.
    pub fn created_at(&self) -> Instant {
        self.created_at
    }

    /// Returns when the binding was last updated.
    pub fn updated_at(&self) -> Instant {
        self.updated_at
    }

    /// Returns the current state.
    pub fn state(&self) -> BindingState {
        self.state
    }

    /// Returns the Q-value.
    pub fn q_value(&self) -> f32 {
        self.q_value
    }

    /// Returns the source address.
    pub fn source_addr(&self) -> Option<SocketAddr> {
        self.source_addr
    }

    /// Returns the transport the registration arrived on, if recorded.
    pub fn source_transport(&self) -> Option<&str> {
        self.source_transport.as_deref()
    }

    /// Returns the instance ID.
    pub fn instance_id(&self) -> Option<&str> {
        self.instance_id.as_deref()
    }

    /// Returns the reg-ID.
    pub fn reg_id(&self) -> Option<u32> {
        self.reg_id
    }

    /// Returns the User-Agent.
    pub fn user_agent(&self) -> Option<&str> {
        self.user_agent.as_deref()
    }

    /// Returns the path.
    pub fn path(&self) -> &[String] {
        &self.path
    }

    /// Sets the expiration time.
    ///
    /// # Errors
    /// Returns an error if the operation fails.
    pub fn set_expires(&mut self, expires: u32) -> RegistrarResult<()> {
        if expires > 0 && expires < MIN_EXPIRES {
            return Err(RegistrarError::InvalidExpires {
                requested: expires,
                min: MIN_EXPIRES,
            });
        }
        self.expires = expires.min(MAX_EXPIRES);
        Ok(())
    }

    /// Gives this binding the lifetime and the state of `other`: both expire
    /// at the same instant, or already have. For a copy of a stored binding. Unlike [`Self::set_expires`]
    /// this is no request for a new lifetime, so [`MIN_EXPIRES`] does not
    /// apply: less than that may be left.
    pub fn set_lifetime_from(&mut self, other: &Self) {
        self.expires = other.expires;
        self.updated_at = other.updated_at;
        self.state = other.state;
    }

    /// Sets the Q-value.
    pub fn set_q_value(&mut self, q: f32) {
        self.q_value = q.clamp(0.0, 1.0);
    }

    /// Sets the source address.
    pub fn set_source_addr(&mut self, addr: SocketAddr) {
        self.source_addr = Some(addr);
    }

    /// Records the transport the registration arrived on (lowercase token).
    pub fn set_source_transport(&mut self, transport: impl Into<String>) {
        self.source_transport = Some(transport.into().to_ascii_lowercase());
    }

    /// Sets the instance ID.
    pub fn set_instance_id(&mut self, id: impl Into<String>) {
        self.instance_id = Some(id.into());
    }

    /// Sets the reg-ID.
    pub fn set_reg_id(&mut self, reg_id: u32) {
        self.reg_id = Some(reg_id);
    }

    /// Sets the User-Agent.
    pub fn set_user_agent(&mut self, ua: impl Into<String>) {
        self.user_agent = Some(ua.into());
    }

    /// Sets the path.
    pub fn set_path(&mut self, path: Vec<String>) {
        self.path = path;
    }

    /// Refreshes the binding.
    ///
    /// Updates the binding if the Call-ID matches and CSeq is higher,
    /// or if the Call-ID is different.
    ///
    /// # Errors
    /// Returns an error if the operation fails.
    pub fn refresh(&mut self, call_id: &str, cseq: u32, expires: u32) -> RegistrarResult<()> {
        // Check if this is a valid refresh
        if call_id == self.call_id && cseq <= self.cseq {
            return Err(RegistrarError::InvalidContact {
                contact: self.contact_uri.clone(),
                reason: format!("CSeq {} not higher than {}", cseq, self.cseq),
            });
        }

        self.call_id = call_id.to_string();
        self.cseq = cseq;
        self.set_expires(expires)?;
        self.updated_at = Instant::now();
        self.state = BindingState::Active;

        Ok(())
    }

    /// Checks if the binding has expired.
    pub fn is_expired(&self) -> bool {
        self.is_expired_at(Instant::now())
    }

    /// Checks if the binding has expired at `now`.
    pub(crate) fn is_expired_at(&self, now: Instant) -> bool {
        self.expires_at() <= now
    }

    /// Returns when the binding expires, or expired.
    ///
    /// A binding that was removed or marked as expired has no lifetime left
    /// after its last update.
    pub fn expires_at(&self) -> Instant {
        if matches!(self.state, BindingState::Removed | BindingState::Expired) {
            return self.updated_at;
        }
        // `expires` is at most MAX_EXPIRES, so this does not overflow. If the
        // clock could not represent the sum, the binding counts as expired.
        self.updated_at
            .checked_add(Duration::from_secs(u64::from(self.expires)))
            .unwrap_or(self.updated_at)
    }

    /// Moves the last update `by` into the past, so that tests of expiry
    /// need not wait.
    #[cfg(test)]
    pub(crate) fn backdate(&mut self, by: Duration) {
        self.updated_at = self.updated_at.checked_sub(by).unwrap();
    }

    /// Returns time until expiry.
    pub fn time_until_expiry(&self) -> Duration {
        let expires = Duration::from_secs(self.expires as u64);
        let elapsed = self.updated_at.elapsed();

        if elapsed >= expires {
            Duration::ZERO
        } else {
            // Safe because we checked elapsed < expires above
            expires.saturating_sub(elapsed)
        }
    }

    /// Returns remaining seconds until expiry (for RFC 3261 §10.3 response).
    pub fn remaining_seconds(&self) -> u32 {
        self.time_until_expiry().as_secs() as u32
    }

    /// Returns time since last update.
    pub fn time_since_update(&self) -> Duration {
        self.updated_at.elapsed()
    }

    /// Marks the binding as expired.
    pub fn expire(&mut self) {
        self.state = BindingState::Expired;
    }

    /// Removes the binding (sets expires to 0).
    pub fn remove(&mut self) {
        self.expires = 0;
        self.state = BindingState::Removed;
    }

    /// Returns whether this is an outbound binding (RFC 5626).
    pub fn is_outbound(&self) -> bool {
        self.instance_id.is_some() && self.reg_id.is_some()
    }

    /// Returns a unique key for this binding.
    ///
    /// For outbound bindings, uses instance-id + reg-id.
    /// Otherwise, uses the contact URI.
    pub fn binding_key(&self) -> String {
        if let (Some(instance_id), Some(reg_id)) = (&self.instance_id, self.reg_id) {
            format!("{instance_id}:{reg_id}")
        } else {
            self.contact_uri.clone()
        }
    }
}

// ============================================================================
// Storage feature: Serializable binding types
// ============================================================================

#[cfg(feature = "storage")]
mod storable {
    use super::{Binding, BindingState};
    use serde::{Deserialize, Serialize};
    use std::time::{SystemTime, UNIX_EPOCH};

    /// Serializable version of `BindingState` for storage backends.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    pub enum StorableBindingState {
        /// Binding is active.
        Active,
        /// Binding is refreshing.
        Refreshing,
        /// Binding has expired.
        Expired,
        /// Binding was removed.
        Removed,
    }

    impl From<BindingState> for StorableBindingState {
        fn from(state: BindingState) -> Self {
            match state {
                BindingState::Active => Self::Active,
                BindingState::Refreshing => Self::Refreshing,
                BindingState::Expired => Self::Expired,
                BindingState::Removed => Self::Removed,
            }
        }
    }

    impl From<StorableBindingState> for BindingState {
        fn from(state: StorableBindingState) -> Self {
            match state {
                StorableBindingState::Active => Self::Active,
                StorableBindingState::Refreshing => Self::Refreshing,
                StorableBindingState::Expired => Self::Expired,
                StorableBindingState::Removed => Self::Removed,
            }
        }
    }

    /// Serializable version of `Binding` for storage backends.
    ///
    /// This struct mirrors `Binding` but uses Unix timestamps instead of `Instant`,
    /// making it suitable for serialization to Redis, PostgreSQL, or other backends.
    #[derive(Debug, Clone, Serialize, Deserialize)]
    pub struct StorableBinding {
        /// Address of record (canonical URI).
        pub aor: String,
        /// Contact URI.
        pub contact_uri: String,
        /// Call-ID from REGISTER request.
        pub call_id: String,
        /// CSeq from REGISTER request.
        pub cseq: u32,
        /// Expiration time in seconds.
        pub expires: u32,
        /// Unix timestamp (seconds since epoch) when created.
        pub created_at_unix: u64,
        /// Unix timestamp when last updated.
        pub updated_at_unix: u64,
        /// Current state.
        pub state: StorableBindingState,
        /// Q-value (priority) 0-1.
        pub q_value: f32,
        /// Source address of the registration (serialized as string).
        pub source_addr: Option<String>,
        /// Transport the registration arrived on.
        #[serde(default)]
        pub source_transport: Option<String>,
        /// Instance ID (RFC 5626).
        pub instance_id: Option<String>,
        /// Reg-ID (RFC 5626).
        pub reg_id: Option<u32>,
        /// User-Agent header.
        pub user_agent: Option<String>,
        /// Path header (RFC 3327).
        pub path: Vec<String>,
    }

    impl StorableBinding {
        /// Creates a `StorableBinding` from a `Binding`.
        ///
        /// Converts `Instant` timestamps to Unix timestamps by calculating
        /// the elapsed time from now.
        #[must_use]
        pub fn from_binding(binding: &Binding) -> Self {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());

            // Calculate Unix timestamps from Instant elapsed times
            let created_at_unix = now_unix.saturating_sub(binding.created_at.elapsed().as_secs());
            let updated_at_unix = now_unix.saturating_sub(binding.updated_at.elapsed().as_secs());

            Self {
                aor: binding.aor.clone(),
                contact_uri: binding.contact_uri.clone(),
                call_id: binding.call_id.clone(),
                cseq: binding.cseq,
                expires: binding.expires,
                created_at_unix,
                updated_at_unix,
                state: binding.state.into(),
                q_value: binding.q_value,
                source_addr: binding.source_addr.map(|a| a.to_string()),
                source_transport: binding.source_transport.clone(),
                instance_id: binding.instance_id.clone(),
                reg_id: binding.reg_id,
                user_agent: binding.user_agent.clone(),
                path: binding.path.clone(),
            }
        }

        /// Converts this `StorableBinding` back to a `Binding`.
        ///
        /// Note: The `created_at` and `updated_at` `Instant` values are approximated
        /// based on the difference between the stored Unix timestamp and the current time.
        /// This means the exact original `Instant` values cannot be recovered, but the
        /// relative timing for expiration calculations will be preserved.
        #[must_use]
        pub fn to_binding(&self) -> Binding {
            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());

            // Create a new binding with basic fields
            let mut binding = Binding::new(&self.aor, &self.contact_uri, &self.call_id, self.cseq);

            // Set expires (ignore error, it will be clamped)
            let _ = binding.set_expires(self.expires);

            // Set q-value
            binding.set_q_value(self.q_value);

            // Set source address if present
            if let Some(ref addr_str) = self.source_addr
                && let Ok(addr) = addr_str.parse()
            {
                binding.set_source_addr(addr);
            }
            if let Some(ref t) = self.source_transport {
                binding.set_source_transport(t);
            }

            // Set RFC 5626 outbound fields
            if let Some(ref instance_id) = self.instance_id {
                binding.set_instance_id(instance_id);
            }
            if let Some(reg_id) = self.reg_id {
                binding.set_reg_id(reg_id);
            }

            // Set user agent
            if let Some(ref ua) = self.user_agent {
                binding.set_user_agent(ua);
            }

            // Set path
            binding.set_path(self.path.clone());

            // Set state (need to handle specially since we can't directly set it)
            match self.state {
                StorableBindingState::Expired => binding.expire(),
                StorableBindingState::Removed => binding.remove(),
                _ => {} // Active and Refreshing are default states
            }

            // Adjust the updated_at to reflect stored time
            // We can approximate by checking if significant time has passed
            // The binding's internal updated_at is set to now, but for expiration
            // calculations we need to account for stored elapsed time
            if self.updated_at_unix < now_unix {
                // The binding was updated in the past; we need to simulate
                // the elapsed time for correct expiration calculation.
                // Since we can't mutate updated_at directly, we adjust expires
                // to account for already-elapsed time.
                let elapsed_since_update = now_unix.saturating_sub(self.updated_at_unix);
                if elapsed_since_update < self.expires as u64 {
                    // Adjust expires to reflect remaining time
                    let remaining = self.expires.saturating_sub(elapsed_since_update as u32);
                    let _ = binding.set_expires(remaining);
                } else {
                    // Already expired
                    binding.expire();
                }
            }

            binding
        }

        /// Returns the binding key for storage lookups.
        ///
        /// For outbound bindings (RFC 5626), uses `{instance_id}:{reg_id}`.
        /// Otherwise, uses the contact URI.
        #[must_use]
        pub fn binding_key(&self) -> String {
            if let (Some(instance_id), Some(reg_id)) = (&self.instance_id, self.reg_id) {
                format!("{instance_id}:{reg_id}")
            } else {
                self.contact_uri.clone()
            }
        }

        /// Checks if the binding has expired based on stored timestamps.
        #[must_use]
        pub fn is_expired(&self) -> bool {
            if matches!(self.state, StorableBindingState::Removed) {
                return true;
            }
            if self.expires == 0 {
                return true;
            }

            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());

            let expiry_time = self.updated_at_unix + self.expires as u64;
            now_unix >= expiry_time
        }

        /// Returns remaining seconds until expiry.
        #[must_use]
        pub fn remaining_seconds(&self) -> u32 {
            if self.is_expired() {
                return 0;
            }

            let now_unix = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs());

            let expiry_time = self.updated_at_unix + self.expires as u64;
            expiry_time.saturating_sub(now_unix) as u32
        }
    }
}

#[cfg(feature = "storage")]
pub use storable::{StorableBinding, StorableBindingState};

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn test_binding() -> Binding {
        Binding::new(
            "sip:alice@example.com",
            "sip:alice@192.168.1.100:5060",
            "call-123@client",
            1,
        )
    }

    #[test]
    fn test_binding_creation() {
        let binding = test_binding();
        assert_eq!(binding.aor(), "sip:alice@example.com");
        assert_eq!(binding.contact_uri(), "sip:alice@192.168.1.100:5060");
        assert_eq!(binding.call_id(), "call-123@client");
        assert_eq!(binding.cseq(), 1);
        assert_eq!(binding.expires(), DEFAULT_EXPIRES);
        assert_eq!(binding.state(), BindingState::Active);
    }

    #[test]
    fn test_binding_state_display() {
        assert_eq!(BindingState::Active.to_string(), "active");
        assert_eq!(BindingState::Expired.to_string(), "expired");
    }

    #[test]
    fn test_set_expires() {
        let mut binding = test_binding();

        // Valid expires
        binding.set_expires(1800).unwrap();
        assert_eq!(binding.expires(), 1800);

        // Capped at max
        binding.set_expires(100000).unwrap();
        assert_eq!(binding.expires(), MAX_EXPIRES);

        // Too low (non-zero)
        assert!(binding.set_expires(30).is_err());

        // Zero is allowed (removal)
        binding.set_expires(0).unwrap();
        assert_eq!(binding.expires(), 0);
    }

    #[test]
    fn test_q_value() {
        let mut binding = test_binding();
        assert!((binding.q_value() - 1.0).abs() < f32::EPSILON);

        binding.set_q_value(0.5);
        assert!((binding.q_value() - 0.5).abs() < f32::EPSILON);

        // Clamped to valid range
        binding.set_q_value(-0.5);
        assert!((binding.q_value() - 0.0).abs() < f32::EPSILON);

        binding.set_q_value(1.5);
        assert!((binding.q_value() - 1.0).abs() < f32::EPSILON);
    }

    #[test]
    fn test_refresh() {
        let mut binding = test_binding();

        // Refresh with higher CSeq, same Call-ID
        binding.refresh("call-123@client", 2, 1800).unwrap();
        assert_eq!(binding.cseq(), 2);
        assert_eq!(binding.expires(), 1800);

        // Refresh with different Call-ID
        binding.refresh("call-456@client", 1, 3600).unwrap();
        assert_eq!(binding.call_id(), "call-456@client");

        // Should fail: same Call-ID, lower CSeq
        assert!(binding.refresh("call-456@client", 1, 3600).is_err());
    }

    #[test]
    fn test_expiration() {
        let mut binding = test_binding();

        // Not expired initially
        assert!(!binding.is_expired());
        assert!(binding.time_until_expiry() > Duration::ZERO);

        // Remove makes it expired
        binding.remove();
        assert!(binding.is_expired());
        assert_eq!(binding.state(), BindingState::Removed);
    }

    #[test]
    fn expires_at_agrees_with_is_expired() {
        let mut binding = test_binding();
        binding.set_expires(MIN_EXPIRES).unwrap();
        let end = binding.updated_at() + Duration::from_secs(u64::from(MIN_EXPIRES));
        assert_eq!(binding.expires_at(), end);
        let just_before = end.checked_sub(Duration::from_nanos(1)).unwrap();
        assert!(!binding.is_expired_at(just_before));
        assert!(binding.is_expired_at(end));

        let mut marked = test_binding();
        marked.expire();
        assert_eq!(marked.expires_at(), marked.updated_at());
        assert!(marked.is_expired());

        let mut zero = test_binding();
        zero.set_expires(0).unwrap();
        assert_eq!(zero.expires_at(), zero.updated_at());
        assert!(zero.is_expired());
    }

    #[test]
    fn test_outbound_binding() {
        let mut binding = test_binding();
        assert!(!binding.is_outbound());

        binding.set_instance_id("<urn:uuid:12345678-1234-1234-1234-123456789abc>");
        assert!(!binding.is_outbound()); // Need both

        binding.set_reg_id(1);
        assert!(binding.is_outbound());
    }

    #[test]
    fn test_binding_key() {
        let mut binding = test_binding();

        // Without outbound params, key is contact URI
        assert_eq!(binding.binding_key(), "sip:alice@192.168.1.100:5060");

        // With outbound params, key is instance-id:reg-id
        binding.set_instance_id("<urn:uuid:test>");
        binding.set_reg_id(1);
        assert_eq!(binding.binding_key(), "<urn:uuid:test>:1");
    }

    #[test]
    fn test_source_addr() {
        let mut binding = test_binding();
        assert!(binding.source_addr().is_none());

        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 5060);
        binding.set_source_addr(addr);
        assert_eq!(binding.source_addr(), Some(addr));
        assert!(binding.source_transport().is_none());
        binding.set_source_transport("TLS");
        assert_eq!(binding.source_transport(), Some("tls"));
    }

    #[test]
    fn test_path() {
        let mut binding = test_binding();
        assert_eq!(binding.path(), &[] as &[String]);

        let path = vec![
            "<sip:edge.example.com;lr>".to_string(),
            "<sip:proxy.example.com;lr>".to_string(),
        ];
        binding.set_path(path.clone());
        assert_eq!(binding.path(), &path);
    }

    #[test]
    fn test_user_agent() {
        let mut binding = test_binding();
        assert!(binding.user_agent().is_none());

        binding.set_user_agent("TestPhone/1.0");
        assert_eq!(binding.user_agent(), Some("TestPhone/1.0"));
    }

    #[cfg(feature = "storage")]
    mod storage_tests {
        use super::*;

        #[test]
        fn test_storable_binding_roundtrip() {
            let mut binding = test_binding();
            binding.set_q_value(0.8);
            binding.set_instance_id("<urn:uuid:test-123>");
            binding.set_reg_id(1);
            binding.set_user_agent("TestUA/1.0");
            binding.set_path(vec!["<sip:proxy@example.com;lr>".to_string()]);

            let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 100)), 5060);
            binding.set_source_addr(addr);
            binding.set_source_transport("tls");

            // Convert to storable
            let storable = StorableBinding::from_binding(&binding);

            // Verify fields
            assert_eq!(storable.aor, "sip:alice@example.com");
            assert_eq!(storable.contact_uri, "sip:alice@192.168.1.100:5060");
            assert_eq!(storable.call_id, "call-123@client");
            assert_eq!(storable.cseq, 1);
            assert!((storable.q_value - 0.8).abs() < f32::EPSILON);
            assert_eq!(
                storable.instance_id,
                Some("<urn:uuid:test-123>".to_string())
            );
            assert_eq!(storable.reg_id, Some(1));
            assert_eq!(storable.user_agent, Some("TestUA/1.0".to_string()));
            assert_eq!(storable.path.len(), 1);
            assert_eq!(storable.source_addr, Some("192.168.1.100:5060".to_string()));
            assert_eq!(storable.source_transport.as_deref(), Some("tls"));
            assert_eq!(
                storable.to_binding().source_transport(),
                Some("tls"),
                "source transport survives storage"
            );

            // Convert back to binding
            let recovered = storable.to_binding();

            assert_eq!(recovered.aor(), binding.aor());
            assert_eq!(recovered.contact_uri(), binding.contact_uri());
            assert_eq!(recovered.call_id(), binding.call_id());
            assert_eq!(recovered.cseq(), binding.cseq());
            assert!((recovered.q_value() - binding.q_value()).abs() < f32::EPSILON);
            assert_eq!(recovered.instance_id(), binding.instance_id());
            assert_eq!(recovered.reg_id(), binding.reg_id());
            assert_eq!(recovered.user_agent(), binding.user_agent());
            assert_eq!(recovered.path(), binding.path());
        }

        #[test]
        fn test_storable_binding_state_conversion() {
            assert_eq!(
                StorableBindingState::from(BindingState::Active),
                StorableBindingState::Active
            );
            assert_eq!(
                StorableBindingState::from(BindingState::Refreshing),
                StorableBindingState::Refreshing
            );
            assert_eq!(
                StorableBindingState::from(BindingState::Expired),
                StorableBindingState::Expired
            );
            assert_eq!(
                StorableBindingState::from(BindingState::Removed),
                StorableBindingState::Removed
            );

            // And back
            assert_eq!(
                BindingState::from(StorableBindingState::Active),
                BindingState::Active
            );
        }

        #[test]
        fn test_storable_binding_key() {
            let binding = test_binding();
            let storable = StorableBinding::from_binding(&binding);

            // Without outbound params, key is contact URI
            assert_eq!(storable.binding_key(), "sip:alice@192.168.1.100:5060");

            // With outbound params
            let mut outbound_binding = test_binding();
            outbound_binding.set_instance_id("<urn:uuid:test>");
            outbound_binding.set_reg_id(1);
            let storable_outbound = StorableBinding::from_binding(&outbound_binding);
            assert_eq!(storable_outbound.binding_key(), "<urn:uuid:test>:1");
        }

        #[test]
        fn test_storable_binding_expiration() {
            let binding = test_binding();
            let storable = StorableBinding::from_binding(&binding);

            // Should not be expired (default expires is 3600)
            assert!(!storable.is_expired());
            assert!(storable.remaining_seconds() > 0);
        }

        #[test]
        fn test_storable_binding_serialization() {
            let binding = test_binding();
            let storable = StorableBinding::from_binding(&binding);

            // Serialize to JSON
            let json = serde_json::to_string(&storable).unwrap();
            assert!(json.contains("sip:alice@example.com"));

            // Deserialize back
            let deserialized: StorableBinding = serde_json::from_str(&json).unwrap();
            assert_eq!(deserialized.aor, storable.aor);
            assert_eq!(deserialized.contact_uri, storable.contact_uri);
        }
    }
}
