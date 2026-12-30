# Quality Gates

Commands mirror `.github/workflows/ci.yml`. Scope to touched crates (`-p <crate>`)
while iterating; run the workspace-wide form once before the final gate. When the
workflow and this file differ, follow the workflow and correct this file. The Tauri
client (`client-gui-tauri`) needs GTK/WebKit on Linux; on macOS it builds natively.
Without `cargo nextest`, use `cargo test` with the same package and feature flags, which
also runs the doc tests, and say so in the report.

| Gate | Iterating | Final | Required |
|------|-----------|-------|----------|
| Format | `cargo fmt --all` | `cargo fmt --all --check` | Yes |
| Lint | `cargo clippy -p <crate> --all-targets --all-features` | `cargo clippy --workspace --all-targets --all-features` | Yes: exit 0, and **no warning on a changed line** |
| Power of Ten lint | `python3 .claude/skills/uc-workflow/scripts/p10_lint.py --base <base>` | same, saved as `<run>/p10-lint.txt` | When production Rust changed; see [power-of-ten.md](power-of-ten.md) |
| Tests | `cargo nextest run -p <crate> --all-features` | `cargo nextest run --workspace --all-features` | Yes |
| Doc tests | `cargo test -p <crate> --all-features --doc` | `cargo test --workspace --all-features --doc` | Yes |
| Client, default features | `cargo clippy` with `-- -D warnings`, then `cargo nextest run`, both with `-p proto-dtls -p client-types -p client-audio -p client-sip-ua -p client-core -p client-ffi -p client-gui-tauri` | same | When `crates/client`, `crates/proto` or `crates/uc` changed: `--all-features` compiles out the shipped TLS-only code |
| Daemon without cluster | `cargo nextest run -p sbc-daemon --features grpc` | same | When `sbc-daemon` or a crate below it changed |
| Integration | `cargo nextest run -p sbc-integration-tests` | same | When `sbc-*`, `proto-*` transaction/dialog/B2BUA, or config changed |
| Docs build | — | `cargo doc --workspace --no-deps --all-features` | When public API changed |
| Benches | `cargo bench -p <crate> -- --save-baseline new` | same, compare to baseline | When a hot path changed (transport, proto-sip parse, rtp/srtp, media engine, codecs, audit) |
| Media end to end | SIPp: `.github/workflows/integration.yml`; DTLS-SRTP: `.github/workflows/srtp-audio.yml` (Docker, Go) | same | When signalling, relay, SRTP or the sidecar changed. **Not part of `CI OK`**: a red run does not block a merge |
| Go sidecar | `go test -race ./...` in `sidecar/dtls-terminator` | same | When `sidecar/**` changed |
| Fuzzing | `cargo +nightly fuzz run <target> -- -max_total_time=60` in `crates/proto/proto-sip` or `crates/uc/uc-t38` | same | When that parser changed. No CI job runs it |
| Helm | `helm lint` as in `ci.yml`, and `cargo test -p sbc-integration-tests --lib helm_render -- --ignored` | same | When `deploy/helm/**` or a setting it renders changed |
| Dashboard | `npm ci && npm run build` in `crates/sbc/sbc-dashboard` | same | When it changed. `ci.yml` does not build it |
| Supply chain | — | `cargo audit`, `cargo deny --locked check`, `ci/check-crypto-deps.sh`, `ci/check-dockerfiles-fips.sh` | When a manifest, lock file or Dockerfile changed |
| Annotations | — | `rg -c "NIST 800-53 Rev5" crates \| awk -F: '{s+=$2} END {print s}'` (count should not drop) | Yes for code changes |
| Markdown | — | `npx markdownlint-cli "docs/**/*.md"` | When docs changed |

## Performance budget

- No heap allocation per RTP packet on the steady-state relay/SRTP path.
- No blocking I/O or `std::sync` lock held across `.await` on signaling or media tasks.
- Audit/CDR/syslog/state-sync hand-off is non-blocking (bounded channel, `try_send`), overflow counted.
- A regression > 10% on an existing bench is a MAJOR finding unless justified.

## State of `main` on 2026-12-27 (`9bd522c7`)

Measured on macOS arm64 with Rust 1.100. QA compares with this and the scribe updates it.

| Gate | Result |
|------|--------|
| Format, clippy as CI runs it, client clippy with default features | PASS, with several hundred warnings in the first clippy run. `-D warnings` for the whole workspace, as `CONTRIBUTING.md` §5 asks, does not pass, and CI does not use it |
| Tests, all features (`cargo test`, no doc tests) | 7005 passed, 0 failed, 84 ignored |
| Helm lint for both charts, `helm_render` tests | PASS (44) |
| `cargo deny` bans, licences, sources; crypto dependency and Dockerfile checks | PASS |
| `cargo audit` | **FAIL**: RUSTSEC-2026-0724 in `zbus` 4.4.0 (fixed in 6.9.0). It is in the lock file through an optional dependency of `keyring` 3 that no feature enables, so nothing compiles it. The audit job is part of `CI OK`, so every pull request is red until this is resolved |
| Doc tests, client tests with default features, daemon without cluster, benches, fuzzing, sidecar, dashboard, SIPp and DTLS-SRTP runs | Not measured |

## Rules

- Record every command with exit status and the last relevant output lines in
  `qa-report.md`. "Tests pass" without the command is not evidence.
- Missing environment (no Linux deps, no network for integration, no cargo-nextest)
  → gate is **NOT RUN**, with the reason, never PASS.
- No new `#[allow(clippy::...)]`, `#[ignore]`, or `unwrap()` on wire data
  without a justification comment and a finding entry.
- A gate that already fails at the base ref is reported as "FAIL (pre-existing, n new)"
  with both lists. Only new failures count against the change.
- Use a separate `CARGO_TARGET_DIR` for a comparison build and remove it afterwards. A
  test build of the workspace takes several GB: check the free disk space first.
- Stop only containers and databases you started. The machine is shared.
