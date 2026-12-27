# Compliance Policy — CNSA 2.0, FIPS 140-3 and NIST

The architect classifies against this file in `plan.md`. The crypto and NIST reviewers
enforce it. The compliance scribe reports against it in `compliance-manifest.md`.

It adds rules for judging a change. It does not repeat the project's own records:

| Question | Statement of record |
|----------|---------------------|
| Which algorithm runs where, in which binary | `docs/CNSA-2-COMPLIANCE.md` |
| Which control is met, by which code, and every open gap | `docs/NIST-800-53-CONTROLS.md`, with the POA&M register at its end |
| What a contributor must do | `CONTRIBUTING.md` §4 (Power of 10), §6 (CNSA), §7 (NIST), §12 (IPv6) |
| Protocol status | `PROTO_RFC_COMPLIANCE.md`, `docs/RFC_COMPLIANCE_GAPS.md` |

Every rule here is judged against **what the diff introduces or changes**.
Pre-existing code the diff does not touch is not a BLOCKER or MAJOR.

## CNSA 2.0 algorithm policy

Applies to every cryptographic **choice** the project makes.

| Purpose | Required | Notes |
|---------|----------|-------|
| TLS | `uc_transport::tls::cnsa_provider()`, TLS 1.3, `TLS13_AES_256_GCM_SHA384` | TLS 1.2 only where a setting already allows it. Any other rustls provider or default config in new code is a finding, `tonic` and `sqlx` defaults included. |
| Key establishment | ML-KEM-1024 (FIPS 203) | ECDH P-384 is the project's transition profile and needs a **transition note in `plan.md` §7**. The ML-KEM-768 hybrids are not CNSA 2.0. |
| Signatures | ML-DSA-87 (FIPS 204); LMS or XMSS for software signing only | ECDSA P-384 with SHA-384 is the transition profile, with the same note. P-521 is allowed by `CONTRIBUTING.md` but is not a CNSA algorithm: not for new uses. |
| Symmetric | AES-256-GCM through `uc_crypto::aead` | `RandomNonceKey` for new uses. A caller-built IV is not an approved service (POA&M-400). |
| MAC, hash, KDF | HMAC-SHA-384/512, SHA-384/512, HKDF-SHA384 through `uc_crypto` | SHA-256 only where the next table names it. |
| SRTP | `AEAD_AES_256_GCM` (RFC 7714) | No other profile, in SDES or DTLS-SRTP. |
| Randomness | `uc_crypto::random` | Tags, branches, nonces, tokens, SSRC, ICE credentials. |
| JWT | ES384 | Nothing else is accepted. |

**Blocked for new choices:** MD5, SHA-1, SHA-256, DES/3DES, AES-128, ChaCha20, P-256,
Ed25519, X25519, RSA below 3072 bits, TLS below 1.2, custom primitives, and any crypto
crate denied in `deny.toml`. A new `wrappers` entry in `deny.toml` needs the user.

**FIPS 140-3 wording.** Binaries link the AWS-LC FIPS module, but the project has not
verified a CMVP certificate for the version it builds, and some services are not
approved ones. Do not write "FIPS validated" or "FIPS certified". Say which operation
runs in which module, as `docs/CNSA-2-COMPLIANCE.md` does.

## Externally fixed algorithms

A protocol or peer fixes these. They are allowed **only on the path listed**, and the
code carries the existing `CNSA-EXCEPTION` tag.

| Construct | Fixed by | Path | Item |
|-----------|----------|------|------|
| HMAC-SHA1 in STUN MESSAGE-INTEGRITY | RFC 8489 §14.5, RFC 8445 §7.2.2 | `uc_crypto::interop::hmac_sha1`, `proto-stun` | POA&M-500 |
| ES256 (P-256, SHA-256) in SHAKEN | RFC 8225 §5.2, ATIS-1000074 | `uc_crypto::interop::ecdsa_p256`, `uc-sti`, `proto-stir-shaken` | POA&M-27 |
| SHA-256 SIP digest and HA1 | RFC 7616, RFC 8760 | `proto-sip`, `proto-registrar`, `uc-user-mgmt` | POA&M-110 |
| MD5 SIP digest, only when configured | RFC 2617 peers | `proto-sip`, `proto-registrar` | POA&M-276 |
| AES-CM key derivation in SRTP | RFC 3711 §4.3 | `proto-srtp` | — |
| DTLS 1.2 with its SHA-384 PRF | RFC 5764 peers | `proto-dtls`, Go sidecar | POA&M-332 |
| SHA-1 in the WebSocket accept key | RFC 6455 | `tungstenite`; not a security function | — |
| SCRAM-SHA-256 or MD5 to PostgreSQL | PostgreSQL | `sqlx` | POA&M-403 |

Rules:

- A construct from this table used outside its path is a **BLOCKER**.
- Every construct a change touches is listed in the manifest as a residual risk, with
  its compensating control and migration path.
- Another legacy algorithm for a carrier or phone: ask the user before planning.

## Known gaps (pre-existing)

The POA&M register is the list. A diff gets a finding for an open item **only if it
introduces it again, widens it or weakens it further**. Quote the item number. Items
that crypto and transport changes meet most often:

| Item | Gap |
|------|-----|
| POA&M-16 | gRPC channels of the daemon, media and trunk agent use rustls defaults, not the CNSA profile |
| POA&M-240 | Database and Redis TLS cannot use the CNSA provider |
| POA&M-400 | SRTP seal is not an approved FIPS service |
| POA&M-401 | Certificate revocation is checked only where a CRL file is configured |
| POA&M-404 | No ML-DSA-87; the SBC's own chain is not checked against the profile |
| POA&M-436 | The Traefik edge can negotiate AES-128 and ChaCha20 |

A new gap that the user accepts gets the next free number in the register, a
`// POAM: POA&M-<n>` comment in the code, and a milestone. When a change closes an item,
the scribe strikes it through with the test that shows it. Numbers are never reused.

## Checks weaker than their name

These promise less than a reader may assume. Verified on 2026-12-27 (`9bd522c7`).

| Where | What it does today | Do not assume |
|-------|--------------------|---------------|
| `uc-acl`, `uc-webrtc`, `uc-t38` | No other crate depends on them | That the SBC has these ACLs, or that a fix there reaches a call |
| `uc-aaa`, `uc-syslog`, `uc-snmp` | Optional features of `sbc-config` that no shipped binary enables | That RADIUS, Diameter, SNMP or this syslog path runs |
| "Library-only" in the NIST matrix | Code and tests exist, no binary calls them | That the control is met in production |
| REGISTER | `[digest_auth] require_auth` is off by default. With neither digest nor bearer the daemon logs a warning and accepts every registration | That a registered endpoint was authenticated |
| REST data endpoints of `sbc-daemon` | Need a bearer token only if `SBC_API_TOKEN` is set; otherwise a warning at start-up (POA&M-213) | That the endpoint refuses anonymous readers |
| `media.srtp.required` | Enforced in signalling; the relay does not refuse cleartext RTP (POA&M-352) | That no plaintext can cross the relay |
| Passthrough media mode, the default | The SBC checks SDP and does not see the DTLS handshake | That it verified the peers' DTLS profile |
| uc-audit and CDR hash chains | Unkeyed: whoever can write the file can recompute them (POA&M-13, POA&M-130) | That `sbc-cli audit verify` proves authorship |
| `logging.audit_enabled` | On by default, but without `logging.audit_path` records go to the tracing output only | That an audit event reaches the chained file |
| Provisioning device token | Static for a MAC address, in the URL, no expiry (POA&M-120) | That the caller is that phone |
| STIR/SHAKEN verification | No replay cache, no revocation check (POA&M-28, POA&M-43) | That a verified Identity is fresh |
| `unwrap_used`, `expect_used`, `panic` lints | `warn`; CI does not fail on warnings | That a green CI means no panic on input |
| `--all-features` test runs | Compile in `insecure-rtp` and `insecure-transports`, and compile out the code without `cluster` | That they tested the shipped build |

Rules:

- A diff that relies on one of these for an access, integrity or audit decision
  is a **BLOCKER** until the check is strong enough for that use.
- A diff that adds a check reporting success without performing it, or a setting that is
  accepted and ignored, is a **BLOCKER**. An unfinished check returns an error.
- When a change strengthens a check, the scribe updates its row.

## Secrets and personal data

- A key, secret or password field that the diff **introduces, or whose storage it
  changes**, has a redacted `Debug` and is zeroized on drop where the type allows
  it. Missing that is MAJOR.
- Comparisons of secrets, tokens and MACs are constant time.
- Passwords, HA1 values, SDES keys (`a=crypto`), tokens, database URLs and private keys
  never reach logs, traces, metrics, audit records, CDRs, SIP responses or API answers.
  A logged SDP or SIP message is redacted first.
- Phone numbers, names, locations and call content are personal data: CDRs follow the
  configured PII policy, and metric labels never hold them. Emergency-call location is
  not logged outside its audit record.
- **The repository is public.** Fixtures use RFC 5737 and RFC 3849 addresses,
  `example` domains and 555-01xx numbers. Details of an unfixed weakness stay out of
  commits, PRs and issues; give them to the user in the conversation.

## NIST control map

`docs/NIST-800-53-CONTROLS.md` maps SP 800-53 Rev. 5, and code carries
`NIST 800-53 Rev5:` annotations. Plans and manifests also name:

| Framework | What applies here |
|-----------|-------------------|
| SP 800-218 SSDF | PW.1 (threat modeling), PW.4 (vetted components), PW.5 / PW.6 (secure coding, lint settings), PW.7 / PW.8 (review and testing), PS.2 / PS.3 (signed releases, SBOM), RV.1 / RV.2 (vulnerability handling) |
| SP 800-207 Zero Trust | Per-request authorization, no trust from network location, short-lived credentials. A trunk known only by its source address does not meet this; say so |
| DISA EVVM SRG (`stigs/`) | The `SRG-NET-…-VVEP`, `-VVSM` and `SRG-VOIP-…` items a change touches |

## STRIDE threat model

`plan.md` §7 uses this table. One row per element the change touches (a process,
data flow, data store or trust boundary). A cell is either a threat with its
mitigation and the code or test that shows it, or `N/A — <reason>`. An empty cell
is not allowed. Usual elements:

- carrier trunk → SIP listener
- phone or soft client → registrar
- media peer → RTP relay, and relay → DTLS sidecar
- daemon → media node, announcement and trunk-agent pods (gRPC)
- operator → dashboard, sbc-api, central-config
- phone or client → provisioning and client-config
- daemon → recorder, STI certificate repository, DNS
- daemon → PostgreSQL, Redis, audit and CDR files, syslog

| Element | Spoofing | Tampering | Repudiation | Information disclosure | Denial of service | Elevation of privilege |
|---------|----------|-----------|-------------|------------------------|-------------------|------------------------|
| e.g. carrier trunk → SIP listener | … | … | … | … | … | … |

In a telephone system, elevation includes **toll fraud**: a call routed to a paid
destination that its sender may not reach.
