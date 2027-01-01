//! Rules for the configured OIDC issuer URL.
//!
//! The issuer is the trust anchor of every bearer validator: its discovery
//! document and signing keys are fetched from it. It must therefore be an
//! `https` URL, so TLS authenticates the `IdP` (OIDC Discovery 1.0 §3,
//! RFC 8414 §2).

use thiserror::Error;

/// An issuer refused by [`check_issuer`]. The text names the rule and never
/// repeats the configured value, which may hold a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum IssuerError {
    /// The value is empty.
    #[error("OIDC issuer is empty")]
    Empty,
    /// Not an absolute URL, or it holds white space, control characters or
    /// backslashes.
    #[error("OIDC issuer is not a valid absolute URL")]
    Malformed,
    /// The scheme is not `https`.
    #[error("OIDC issuer must be an https:// URL")]
    NotHttps,
    /// The URL names no host.
    #[error("OIDC issuer has no host")]
    NoHost,
    /// The URL holds a user name or password.
    #[error("OIDC issuer must not contain user information")]
    UserInfo,
    /// The URL has a query or a fragment.
    #[error("OIDC issuer must not have a query or fragment")]
    QueryOrFragment,
}

/// Checks that `issuer` can be used as an OIDC issuer: an absolute `https`
/// URL with a host and without user information, query or fragment.
///
/// The scheme is compared without case (RFC 3986 §3.1). The delimiters are
/// checked on the text as configured, because a URL parser accepts and
/// silently repairs forms such as `https:///host`.
///
/// # Errors
/// [`IssuerError`] naming the rule that is broken.
// NIST 800-53 Rev5: SC-8, SC-23, CM-6 (OIDC Discovery 1.0 §3, RFC 8414 §2:
// the issuer is an https URL without query or fragment)
pub fn check_issuer(issuer: &str) -> Result<(), IssuerError> {
    if issuer.is_empty() {
        return Err(IssuerError::Empty);
    }
    if issuer
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
    {
        return Err(IssuerError::Malformed);
    }
    let (scheme, rest) = issuer.split_once("://").ok_or(IssuerError::Malformed)?;
    if !scheme.eq_ignore_ascii_case("https") {
        return Err(IssuerError::NotHttps);
    }
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.contains('@') {
        return Err(IssuerError::UserInfo);
    }
    if rest.contains(['?', '#']) {
        return Err(IssuerError::QueryOrFragment);
    }
    if authority.is_empty() || authority.starts_with(':') {
        return Err(IssuerError::NoHost);
    }
    // Host and port syntax. The parser's own error is not passed on.
    reqwest::Url::parse(issuer)
        .map(|_| ())
        .map_err(|_| IssuerError::Malformed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn https_issuers_are_accepted() {
        for issuer in [
            "https://idp.example",
            "https://idp.example/",
            "https://idp.example/realms/voice",
            "https://idp.example:8443/realms/voice",
            "https://192.0.2.10/realms/voice",
            // CONTRIBUTING.md §12: IPv6 literals work like IPv4.
            "https://[2001:db8::10]/realms/voice",
            "https://[2001:db8::10]:8443/realms/voice",
            // RFC 3986 §3.1: the scheme is case-insensitive.
            "HTTPS://idp.example/realms/voice",
            // `@` is only a delimiter in the authority.
            "https://idp.example/realms/a@b",
        ] {
            assert_eq!(check_issuer(issuer), Ok(()), "{issuer}");
        }
    }

    #[test]
    fn issuers_that_break_a_rule_are_refused() {
        use IssuerError::{Empty, Malformed, NoHost, NotHttps, QueryOrFragment, UserInfo};
        for (issuer, want) in [
            ("", Empty),
            (" ", Malformed),
            ("http://idp.example/realms/voice", NotHttps),
            ("HTTP://idp.example/realms/voice", NotHttps),
            ("http://127.0.0.1:8080", NotHttps),
            ("http://[::1]:8080", NotHttps),
            ("ws://idp.example", NotHttps),
            ("file:///etc/passwd", NotHttps),
            ("idp.example/realms/voice", Malformed),
            ("https:idp.example", Malformed),
            ("https:/idp.example", Malformed),
            ("https:\\\\idp.example", Malformed),
            (" https://idp.example", Malformed),
            ("https://idp.example\n", Malformed),
            ("https://idp.example/a\tb", Malformed),
            ("https://idp.example:port", Malformed),
            ("https://[2001:db8::10", Malformed),
            ("https://", NoHost),
            ("https:///idp.example", NoHost),
            ("https://:8443/realms/voice", NoHost),
            ("https://user@idp.example", UserInfo),
            ("https://user:pw@idp.example", UserInfo),
            ("https://@idp.example", UserInfo),
            ("https://:@idp.example", UserInfo),
            ("https://idp.example?realm=voice", QueryOrFragment),
            ("https://idp.example/realms/voice?", QueryOrFragment),
            ("https://idp.example/realms/voice#top", QueryOrFragment),
        ] {
            assert_eq!(check_issuer(issuer), Err(want), "{issuer:?}");
        }
    }

    #[test]
    fn error_text_does_not_repeat_the_issuer() {
        for issuer in [
            "https://qa-user:qa-word@idp.example",
            "http://qa-user:qa-word@idp.example",
            "https://idp.example/?qa-word",
            "qa-user:qa-word@idp.example",
        ] {
            let text = check_issuer(issuer)
                .err()
                .map_or_else(String::new, |e| format!("{e} {e:?}"));
            assert!(!text.is_empty(), "{issuer} must be refused");
            for part in ["qa-user", "qa-word", "idp.example"] {
                assert!(!text.contains(part), "{text}");
            }
        }
    }
}
