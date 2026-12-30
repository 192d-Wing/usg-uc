# CLAUDE.md

Guidance for Claude Code when working in this repository.

## Project

usg-uc is a SIP and unified-communications stack in Rust: protocol crates
(`crates/proto`), reusable infrastructure (`crates/uc`), a Session Border Controller with
its management services and dashboard (`crates/sbc`), and a soft client (`crates/client`,
platform shells in `clients/`). A Go sidecar (`sidecar/dtls-terminator`) performs the
SBC's DTLS handshakes. Deployment is Kubernetes through `deploy/helm`.

`CONTRIBUTING.md` holds the binding rules: changelog, versions and release tags,
Conventional Commits, Power of 10, CNSA 2.0, NIST annotations, IPv6.

## Multi-Agent Workflow

For features, bug fixes, and reviews that need the full team, use the `/uc-workflow`
skill (`.claude/skills/uc-workflow/SKILL.md`). The main conversation orchestrates and
delegates to `.claude/agents/`: `uc-architect`, `uc-coder`, `qa-engineer`,
`security-reviewer`, `crypto-reviewer`, `nist-800-53-reviewer`,
`rfc-conformance-reviewer`, `performance-reviewer`, `power-of-ten-reviewer`,
`compliance-scribe`, `release-engineer`.

- `/uc-workflow <task>` — plan → build → test → parallel review → fix loop → docs → release gate
- `/uc-workflow review [base-ref]` — review the current diff only
- `/uc-workflow plan <task>` — plan only

## Commands

| Purpose | Command |
|---------|---------|
| Format | `cargo fmt --all --check` |
| Lint (as CI runs it) | `cargo clippy --workspace --all-targets --all-features` |
| Tests (as CI runs them) | `cargo nextest run --workspace --all-features` |
| Tests without nextest | `cargo test --workspace --all-features` |
| Dependencies | `cargo audit`, `cargo deny --locked check`, `ci/check-crypto-deps.sh` |

`--all-features` compiles out code that ships. Client and daemon changes need the extra
runs in `.claude/skills/uc-workflow/references/quality-gates.md`.

## Rules of the road

- Everything on the wire is hostile: check bounds, limit state, never panic on input.
- Media and signalling never fall back to cleartext after a failed check.
- TLS is built on `uc_transport::tls::cnsa_provider()`, other cryptography on `uc-crypto`.
- Passwords, HA1 values, SDES keys, tokens and private keys never appear in logs, errors,
  metrics, audit records or CDRs.
- A crate that exists is not a feature that runs: check that a shipped binary uses it.
- `docs/NIST-800-53-CONTROLS.md` (with the POA&M register), `docs/CNSA-2-COMPLIANCE.md`
  and `PROTO_RFC_COMPLIANCE.md` are statements of record. A change that affects a claim
  updates it in the same change.
- The repository is public. Keep details of unfixed weaknesses out of commits, issues and
  PRs.
