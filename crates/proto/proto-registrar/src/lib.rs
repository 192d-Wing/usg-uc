//! SIP registration and location service.
//!
//! This crate handles SIP REGISTER requests and maintains the location
//! database for endpoint discovery and routing.
//!
//! ## NIST 800-53 Rev5 Controls
//!
//! - **IA-2**: Identification and Authentication (Organizational Users)
//! - **IA-4**: Identifier Management
//! - **IA-5**: Authenticator Management
//! - **SC-5**: Denial-of-Service Protection (bounded contacts and bindings,
//!   eviction of expired bindings)
//! - **SI-10**: Information Input Validation (Contact set of a REGISTER)
//!
//! ## RFC Compliance
//!
//! - **RFC 3261**: SIP Core (Section 10 - Registrations)
//! - **RFC 5626**: SIP Outbound
//! - **RFC 5627**: GRUU (Globally Routable UA URI)
//!
//! ## Operation Modes
//!
//! - **B2BUA Registrar**: Terminates registrations, manages bindings locally
//! - **Proxy Mode**: Forwards registrations to upstream registrar
//!
//! ## Features
//!
//! - Contact binding management with expiration
//! - Multiple contact bindings per AOR
//! - Location service for routing
//! - Outbound support (RFC 5626)

#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![deny(clippy::unwrap_used)]
#![deny(clippy::expect_used)]
#![deny(clippy::panic)]
// Clippy style preferences for protocol implementation code
#![allow(clippy::unreadable_literal)]
#![allow(clippy::doc_markdown)]
#![allow(clippy::missing_const_for_fn)]
#![allow(clippy::cast_possible_truncation)]
#![allow(clippy::cast_lossless)]
#![allow(clippy::must_use_candidate)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::too_many_lines)]
#![allow(clippy::match_same_arms)]
#![allow(clippy::use_self)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::panic))]

pub mod authentication;
#[cfg(feature = "bearer")]
pub mod bearer;
pub mod binding;
pub mod error;
pub mod gruu;
pub mod location;
pub mod outbound;
pub mod registrar;

// Storage feature: async location service with external backends
#[cfg(feature = "storage")]
pub mod async_location;

pub use binding::{Binding, BindingState};

// Storage feature exports
#[cfg(feature = "storage")]
pub use async_location::{AsyncLocationService, AsyncLocationStats};
#[cfg(feature = "storage")]
pub use binding::{StorableBinding, StorableBindingState};
pub use error::{RegistrarError, RegistrarResult};
pub use gruu::{
    GruuEntry, GruuGenerator, GruuRouter, GruuRoutingResult, GruuService, extract_gruu_info,
    is_gruu, parse_gr_parameter,
};
pub use location::LocationService;
pub use outbound::{
    CRLF_KEEPALIVE, CRLF_PONG, DEFAULT_FAILURE_THRESHOLD, DEFAULT_KEEPALIVE_INTERVAL,
    DEFAULT_KEEPALIVE_TIMEOUT, Flow, FlowAction, FlowId, FlowState, FlowToken, FlowTransport,
    OutboundFlowManager,
};
pub use registrar::{
    AuthenticatedRegistrar, ContactInfo, RegisterRequest, RegisterResponse, Registrar,
    RegistrarConfig, RegistrarMode,
};

// RFC 8898 Bearer-token REGISTER authorization (feature = "bearer").
#[cfg(feature = "bearer")]
pub use bearer::{BearerAuthenticator, BearerError, BearerResult};

// RFC 3261 §22 Digest Authentication
pub use authentication::{
    AuthAlgorithm, AuthChallenge, AuthCredentials, AuthQop, AuthResult, Authenticator,
    DEFAULT_NONCE_LIFETIME_SECS, MAX_NONCE_COUNT, NonceState, NonceValidation,
};

/// Default registration expiration in seconds (RFC 3261 recommends 3600).
pub const DEFAULT_EXPIRES: u32 = 3600;

/// Minimum registration expiration in seconds.
pub const MIN_EXPIRES: u32 = 60;

/// Maximum registration expiration in seconds.
pub const MAX_EXPIRES: u32 = 86400; // 24 hours

/// Maximum contacts per AOR.
pub const MAX_CONTACTS_PER_AOR: usize = 10;

/// Maximum Contacts in one REGISTER; a request with more is refused with 400.
///
/// Equal to [`proto_sip::MAX_LIST_ELEMENTS`], the number of elements the
/// message layer accepts in one list header.
///
/// ## NIST 800-53 Rev5: SC-5 (Denial-of-Service Protection)
pub const MAX_CONTACTS_PER_REGISTER: usize = 64;

/// Maximum AORs whose expired bindings one REGISTER evicts.
///
/// At least [`MAX_CONTACTS_PER_REGISTER`]: after the eviction either no
/// expired binding is left, or as many slots are free as one REGISTER can
/// use. An expired binding therefore never causes a capacity refusal.
///
/// ## NIST 800-53 Rev5: SC-5 (Denial-of-Service Protection)
pub const EVICT_PER_REGISTER: usize = 64;

const _: () = assert!(EVICT_PER_REGISTER >= MAX_CONTACTS_PER_REGISTER);
const _: () = assert!(MAX_CONTACTS_PER_REGISTER == proto_sip::MAX_LIST_ELEMENTS);

#[cfg(test)]
mod register_limits_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_expires_constants() {
        const {
            assert!(MIN_EXPIRES < DEFAULT_EXPIRES);
        }
        const {
            assert!(DEFAULT_EXPIRES < MAX_EXPIRES);
        }
    }
}
