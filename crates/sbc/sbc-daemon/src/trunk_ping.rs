//! How the OPTIONS health monitor pings a trunk of this daemon: over the
//! transport of the trunk's calls and, for TLS, with the same client
//! configuration (trust anchors, CRLs, client certificate).
//!
//! ## NIST 800-53 Rev5: SC-8, SC-23, IA-3, SI-4

use crate::flows::FlowTable;
use sbc_trunk_services::ping::PingTransport;
use uc_routing::TrunkProtocol;

/// The ping transport of a trunk. A TLS trunk without a loaded TLS client
/// configuration is not pinged: its health stays unknown.
///
/// `server_name` is the name the trunk certificate is verified against and
/// `client_cert` whether the SBC presents its own.
pub fn transport(
    flows: Option<&FlowTable>,
    protocol: TrunkProtocol,
    server_name: &str,
    client_cert: bool,
) -> PingTransport {
    match protocol {
        TrunkProtocol::Udp => PingTransport::Udp,
        TrunkProtocol::Tcp => PingTransport::Tcp,
        TrunkProtocol::Tls => PingTransport::tls(
            server_name,
            flows.and_then(|f| f.trunk_tls_client(client_cert)),
            Some(note_tls_error),
        ),
    }
}

/// Counts and audits a trunk certificate refused by the revocation check,
/// as a failed call dial does: once the trunk is marked down no call dials
/// it, so the ping is what sees it.
///
/// ## NIST 800-53 Rev5: AU-2, IA-5(2)
fn note_tls_error(error: &uc_transport::TransportError, trunk: std::net::IpAddr) {
    use crate::tls_revocation::{Role, note_transport_error};
    note_transport_error(Role::TrunkTls, error, Some(trunk));
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn client() -> Arc<rustls::ClientConfig> {
        let roots = rustls::RootCertStore::empty();
        Arc::new(uc_transport::tls::create_client_config(roots).unwrap())
    }

    fn is_pinged_over_tls(flows: Option<&FlowTable>, client_cert: bool) -> bool {
        match transport(flows, TrunkProtocol::Tls, "sip.example.net", client_cert) {
            PingTransport::Tls(_) => true,
            PingTransport::Unavailable { .. } => false,
            // NIST 800-53 Rev5: SC-8 — never in cleartext.
            other => unreachable!("a TLS trunk pinged over {other:?}"),
        }
    }

    #[test]
    fn a_trunk_is_pinged_over_its_own_protocol() {
        let udp = transport(None, TrunkProtocol::Udp, "h", false);
        assert!(matches!(udp, PingTransport::Udp));
        let tcp = transport(None, TrunkProtocol::Tcp, "h", false);
        assert!(matches!(tcp, PingTransport::Tcp));
    }

    /// A TLS trunk is pinged exactly when the client its calls use is there.
    #[test]
    fn a_tls_trunk_is_pinged_with_the_client_of_its_calls() {
        assert!(!is_pinged_over_tls(None, false));
        let table = FlowTable::new(1);
        assert!(!is_pinged_over_tls(Some(&table), false));
        table.set_tls_clients(client(), None);
        assert!(is_pinged_over_tls(Some(&table), false));
        // The trunk wants a client certificate and none is loaded.
        assert!(!is_pinged_over_tls(Some(&table), true));
        let table = FlowTable::new(1);
        table.set_tls_clients(client(), Some(client()));
        assert!(is_pinged_over_tls(Some(&table), true));
    }
}
