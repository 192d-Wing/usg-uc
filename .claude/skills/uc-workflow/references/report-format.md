# Report Formats

## Findings file (`findings-<role>.md`)

```markdown
# Findings — <role>

Scope: <base>...<head> (<n> files), plan: <run>/plan.md

## <ROLE-PREFIX>-001 [BLOCKER] <one-line title>

- **Location**: `crates/proto/proto-sip/src/file.rs:123`
- **Reference**: NIST 800-53 SC-5 | RFC 3261 §17.1 | CWE-...
- **Problem**: what is wrong, in one or two sentences.
- **Failure scenario**: concrete message/state → concrete bad outcome.
- **Fix**: the smallest change that resolves it.
- **Confidence**: high | medium | low

STATUS: REJECTED — open: <ROLE-PREFIX>-001
```

Role prefixes: `SEC` (security), `CRYPTO` (cryptography), `NIST` (800-53), `RFC`
(protocol), `PERF` (performance), `P10` (Power of Ten), `QA` (testing), `REL` (release).

The last line of every findings file, rewritten in each re-verify round, is exactly
one of:

```text
STATUS: APPROVED
STATUS: REJECTED — open: <IDs>
```

`STATUS: APPROVED` means no BLOCKER or MAJOR from this reviewer is open. Only the
reviewer writes this line; the orchestrator and the coder never edit it. A
`STATUS: REJECTED` is a veto: the gate cannot pass while it stands, except for IDs the
user explicitly accepted as POA&M items.

### Severity

| Severity | Meaning | Gate effect |
|----------|---------|-------------|
| BLOCKER | Remote crash/panic from a message, memory unsafety, ACL/auth bypass, toll fraud, media hijack or misrouted calls, crypto downgrade, audit bypass or lost attribution, broken RFC MUST | Must fix |
| MAJOR | Missing required control/test, DoS amplification or unbounded state, RFC SHOULD violated without reason, fail-open path, >10% hot-path regression, blocking call on signaling/media path | Must fix |
| BLOCKER (compliance) | Blocked algorithm in a new choice; externally fixed construct used outside its path; a new check that reports success without performing it, a setting that is accepted and ignored, or reliance on a check the policy lists as weaker than its name (see [compliance-policy.md](compliance-policy.md)) | Must fix |
| MAJOR (compliance) | Classical-only key exchange or signature with no transition note in `plan.md` §7; a secret the diff introduces or re-stores with a printing `Debug`; an annotation or document that claims more than the code does | Must fix |
| MINOR | Hardening, missing annotation, weak test, unclear error type, small perf win | Advisory |
| NIT | Style, naming, comments | Advisory |

`P10` findings use the severities in [power-of-ten.md](power-of-ten.md#severity), and
their Reference is the rule ("Power of Ten, rule 2").

A finding without a location and a failure scenario is MINOR at most. A compliance
finding needs a location and the policy row it breaks instead of a failure scenario,
and a `P10` finding below BLOCKER the rule it breaks.

`findings-p10.md` also has three tables before its `STATUS:` line:

```markdown
## Rules

| # | Result | Evidence |
|---|--------|----------|
| 1 | COMPLIANT | no call cycle in the changed functions |
| 2 | DEVIATION | receive loop at `flows.rs:210`, see below |
| 4 | VIOLATION | `router.rs:218` has 63 lines, P10-001 |
| 9 | N/A — no unsafe code or indirection changed | `git diff` has no match |

## Lint dispositions

| Hit | Disposition | Reason |
|-----|-------------|--------|
| rule 5, `header.rs:408`, arithmetic_side_effects | false positive | the index is below `MAX_HEADERS`, checked at line 401 |

## Deviations

| Rule | Location | Reason | What makes it safe | Decision |
|------|----------|--------|--------------------|----------|
| 2 | `flows.rs:210` | service loop | waits in `recv`, ends on shutdown, per-source limit | accepted |
```

## Fix response (`fixes-round-<n>.md`)

```markdown
| Finding | Action | Change |
|---------|--------|--------|
| SEC-001 | Fixed | `header.rs:120-131` bound header count before allocating |
| RFC-002 | Rebutted | RFC 3261 §16.3 permits dropping the request |
```

## Gate summary (`gate.md`)

```markdown
# Gate — <task>

Verdict: PASS | PASS WITH POA&M | FAIL

| Gate | Result | Evidence |
|------|--------|----------|
| fmt | PASS | `cargo fmt --all --check` |
| clippy | PASS | `cargo clippy --workspace ...` |
| integration | PASS | `cargo nextest run -p sbc-integration-tests` |
| tests | PASS (212) | `cargo nextest run --workspace` |
| benches | PASS (srtp/protect −2%) | `cargo bench -p proto-srtp` |
| cargo audit | FAIL (pre-existing, 0 new) | same advisory IDs at the base ref |
| security review | STATUS: APPROVED | findings-security.md |
| crypto review | STATUS: APPROVED | findings-crypto.md |
| NIST 800-53 review | STATUS: APPROVED | findings-nist.md (2 MINOR) |
| RFC review | STATUS: APPROVED | findings-rfc.md |
| performance review | STATUS: APPROVED | findings-perf.md |
| Power of Ten | PASS | findings-p10.md: STATUS: APPROVED, 1 deviation accepted by the reviewer; p10-lint.txt: 2 hits, both with a disposition |
| compliance docs | UPDATED | docs-update.md |
| compliance manifest | WRITTEN | compliance-manifest.md (2 residual risks) |
| release | CHANGELOG (SBC) | release-notes.md |

## Open items
## POA&M
- POA&M-<n>: accepted by the user on <date>, `// POAM:` at file:line, in the register
## Withdrawn findings (by the reviewer who wrote them)
```

## Compliance & Crypto Manifest

`compliance-manifest.md`, written by the compliance scribe after every reviewer
reports `STATUS: APPROVED`. Classifications come from
[compliance-policy.md](compliance-policy.md). Report only what the code,
tests and findings show.

```markdown
# Compliance & Crypto Manifest — <task>

Scope: <base>...<head>, gate: <run>/gate.md

## Cryptography

| Algorithm / construct | Where | Class | Library | Evidence |
|-----------------------|-------|-------|---------|----------|
| `TLS13_AES_256_GCM_SHA384` | SIP-TLS listener | CNSA 2.0 | `aws-lc-rs` via rustls | <test name> |
| HMAC-SHA1 | STUN MESSAGE-INTEGRITY | Externally fixed (RFC 8489 §14.5, POA&M-500) | `uc_crypto::interop` | <vector test> |

Key material: <types holding keys, how each is zeroized and compared>.

## Checks weaker than their name

Rows of that policy table this change touched, strengthened or relies on, or
"none".

## NIST controls

| Framework | Control / practice | How this change satisfies or affects it | Evidence |
|-----------|--------------------|-----------------------------------------|----------|
| SP 800-53 | SC-13 | ... | ... |
| SP 800-218 | PW.7 | Independent reviewers approved; findings-*.md | ... |

## Power of Ten

Result of the gate, the rules with a deviation and what makes each one safe, or "not
applicable — no production Rust changed". It is an adaptation of the rules: claim no
NASA or JPL compliance.

## Supply chain

New or changed dependencies and the `cargo audit` result against the base ref, or
"none".

## Residual risks

| Risk | Compensating control | Migration path | Owner / status |
|------|----------------------|----------------|----------------|
| HMAC-SHA1 in ICE checks | Authentication only, 144-bit ICE password, media keyed by DTLS-SRTP | None: the ICE standard fixes it | POA&M-500 |

## POA&M

Items opened, narrowed or closed by this change, with their numbers, or "none".
```

The repository is public. Before any of this goes into a PR body, remove exploit
details of open or pre-existing weaknesses and report those to the user instead.
