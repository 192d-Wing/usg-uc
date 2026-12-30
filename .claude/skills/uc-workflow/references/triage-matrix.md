# Triage Matrix — which roles run

When in doubt, include the reviewer: a skipped reviewer is a silent gap in ATO
evidence, an extra one costs only tokens.

## Always-on for any code change

- `qa-engineer`
- `security-reviewer`
- `nist-800-53-reviewer`
- `compliance-scribe`
- `power-of-ten-reviewer`, for any change to production Rust or the Go sidecar

## Path-triggered roles

| Touched path / topic | Add |
|----------------------|-----|
| `crates/proto/proto-sip`, `proto-transaction`, `proto-dialog`, `proto-b2bua`, `proto-registrar` | `rfc-conformance-reviewer`, `performance-reviewer` |
| `crates/proto/proto-sdp` | `rfc-conformance-reviewer` |
| `crates/proto/proto-rtp`, `proto-srtp`, `proto-dtls`, `proto-ice`, `proto-stun`, `proto-turn` | `rfc-conformance-reviewer`, `performance-reviewer`, `crypto-reviewer` (not for `proto-rtp` alone) |
| `crates/proto/proto-stir-shaken`, `proto-jwt`, `uc-auth`, `uc-aaa`, `uc-crypto` | `rfc-conformance-reviewer`, `crypto-reviewer`; flag IA-*/SC-12 |
| `uc-transport`, `uc-media-engine`, `uc-codecs`, `sbc-media*` | `performance-reviewer` (+ `rfc-conformance-reviewer` for codecs/T.38/WebRTC, `crypto-reviewer` for TLS, DTLS and SRTP code) |
| `uc-acl`, `uc-dos-protection`, `uc-policy`, `uc-routing` | flag SC-5/SC-7/AC-4 focus; `performance-reviewer` |
| `uc-audit`, `uc-syslog`, `uc-cdr`, `uc-siprec` | `performance-reviewer` (back-pressure); flag AU-4/AU-5/AU-9; `crypto-reviewer` for the hash chains and SRTP keying; `release-engineer` on schema change |
| `uc-cluster`, `uc-state-sync`, `uc-storage`, `uc-discovery` | `performance-reviewer`; flag CP-10; `crypto-reviewer` for its TLS and message authentication |
| `sbc-daemon` | `performance-reviewer`; `rfc-conformance-reviewer` for `sip_stack*`, `flows.rs`, `stir.rs`, `sdp_dtls.rs`, `t38.rs`; `crypto-reviewer` for TLS, digest, STIR and media security code |
| `sbc-api-server`, `sbc-grpc-api`, `sbc-dashboard`, `central-config-*`, `sbc-provision-server`, `sbc-client-config-server` | flag AC-3/IA-2/SC-8 focus and a route without its role check; `crypto-reviewer` for tokens, TLS and stored secrets; `release-engineer` on API change |
| `sbc-config`, `sbc-config-store`, `sbc-config-sync` | `release-engineer` (config schema); flag CM-6/CM-7 |
| `crates/client/**` | `rfc-conformance-reviewer` (client-sip-ua); `crypto-reviewer` for media security, certificates, provisioning trust and credentials; `unsafe` focus for client-ffi/client-audio; `release-engineer` for installer/GUI |
| `Cargo.toml`, `Cargo.lock`, `.cargo/audit.toml`, `deny.toml` | `release-engineer`; `crypto-reviewer` if a TLS or crypto crate or its features moved |
| `**/migrations/**` | `release-engineer`; flag edits to a released file and mixed-version operation |
| `sidecar/**` | `crypto-reviewer`, `rfc-conformance-reviewer`, `release-engineer` |
| `Dockerfile`, `deploy/**` | `release-engineer`; `crypto-reviewer` if TLS or secrets handling changed |
| `.github/workflows/**`, `ci/**` | `release-engineer` |
| `tests/**`, `benches/**`, `*-integration-tests` only | `qa-engineer` only (+ `performance-reviewer` for benches) |

A crate that no shipped binary uses (see the policy's **checks weaker than their name**)
is still reviewed. The brief says that the change does not reach production.

## Phase skips

| Situation | Skip |
|-----------|------|
| Docs / comments only | Phases 1–4 and the compliance manifest; run scribe + `markdownlint` only |
| Tests only | Phases 1–2, the reviewers, phase 4 and the manifest; run QA |
| Bug fix with an obvious one-file cause | Phase 1 may be a short inline plan by the orchestrator; it still classifies algorithms and has at least one STRIDE row |
| Internal refactor, no behaviour/API change | Phase 6 (but still run benches if a hot path is touched) |
| `review` mode | Phases 1–2 |

Record every skipped role or phase, with the reason, in `brief.md`.
