# Power of Ten — NASA/JPL rules in usg-uc

Source: G. J. Holzmann, "The Power of 10: Rules for Developing Safety-Critical
Code", IEEE Computer 39(6), 2006 (NASA/JPL Laboratory for Reliable Software). The
rules were written for C. `CONTRIBUTING.md` §4 makes them mandatory here, with Rust
adaptations. This file says how a change is judged against them in an async Rust stack.
The architect plans for them, the coder follows them, and the `power-of-ten-reviewer`
enforces them.

**This does not relax `CONTRIBUTING.md`.** The daemon allocates at run time and runs
tasks without an end, so it cannot meet rules 2 and 3 literally. Where the "must" column
is weaker, that is the most the reviewer can demand today, not a claim of compliance.
Never write "NASA compliant" or "JPL compliant" in code, docs, a PR or a manifest.

## Scope

- Production Rust and `build.rs`. Tests, benches, fuzz targets and the
  `*-integration-tests` crates are exempt. TypeScript, SQL, Go, Swift and Kotlin have
  no lint here; the reviewer reads the Go sidecar by the same rules.
- Judged on **what the diff adds or changes**. Old code has many lint hits. They are
  no finding, and an unrelated change does not fix them.

## The rules

"Must" rows are requirements. The last column lists what the reviewer may accept
as a deviation. Anything else needs the user.

| # | Original | Must, in usg-uc | Acceptable deviation |
|---|----------|---------------|----------------------|
| 1 | Simple control flow: no `goto`, no recursion | No direct or mutual recursion, `async` included. Walk nested data (multipart bodies, SDP, header parameters, routing groups) with a loop and an explicit limit. | Recursion with a depth limit that is checked in the code and tested at and over the limit |
| 2 | Every loop has a fixed upper bound | A loop over packet, option, API, database, peer or configuration data has a bound that is visible at the loop: a finite collection that is itself bounded, or a counter with a constant. Retries have a maximum count, and waits for a peer have a timeout. | A service loop (accept, receive, poll) that ends on shutdown, waits in every turn and cannot spin on an error |
| 3 | No allocation after initialization | Whatever a peer, user or API caller can grow has a limit: collections, channels, caches, buffers and spawned tasks. No unbounded channel. Lengths from the wire are checked before they size an allocation. | An allocation of bounded size per SIP message, none per RTP packet on the steady path; a collection bounded by the configuration or a database page |
| 4 | A function fits on a page, about 60 lines | At most 60 lines of code, comments and blank lines not counted, as clippy counts. CI does not check this. | A flat `match` or table without nesting, with a comment that says why splitting hides more than it shows |
| 5 | At least two assertions per function on average, with an explicit recovery | `CONTRIBUTING.md` asks for `assert!` and `debug_assert!` "liberally". On anything a peer can influence that is an outage, so there: parameters and invariants are checked, about two per function over the changed functions, and a failed check **recovers**: `Result`, `ensure!`, `checked_*`, `get`, `try_from`. A check that can never fail does not count. `assert!` only for a programming error that no packet, request, file or peer can cause, because it ends the task. | `expect` on what the code just above, or startup, established, with a message that says why it holds; a lower density in one-line accessors |
| 6 | Data has the smallest possible scope | No new global mutable state. Locks and guards live as short as possible and not across an `.await`. Items are private unless another module needs them. | Metrics, `LazyLock` constants, and process-wide values set once at startup (`API_TOKEN`) |
| 7 | Check every return value and every parameter | No `Result` is dropped silently: handle it, return it, or log it. Public functions check parameters that a type does not already limit. | `let _ =`, which `CONTRIBUTING.md` allows, with a comment that says why failure cannot matter |
| 8 | Preprocessor only for includes and simple macros | No new macro where a function or generic works. `cfg` only for a feature, platform or test, on whole items. The feature sets that ship are built and tested, not only `--all-features`. | A macro that generates repetitive items, as the metrics do |
| 9 | One level of dereferencing, no function pointers | `unsafe` only where the crate already has it (FFI, audio, certificate store, QoS), one operation per block, each with a `// SAFETY:` comment that says why it holds. No `transmute`. A new crate forbids `unsafe_code`. Dynamic dispatch only at the existing boundaries (`MediaController`, storage backends, sinks, rustls verifiers). | A new trait object or callback that the plan justifies |
| 10 | All warnings on, zero warnings, daily static analysis | The lint gate is green, the diff adds no warning of any level, and a new `#[allow]` has a `reason`. The lint below has no hit on changed lines without a disposition. | None |

Rules 2, 3 and 5 are the ones a hostile packet can reach. Read them first.

## The lint

```bash
python3 <POLICY>/../scripts/p10_lint.py --base <base> | tee <run>/p10-lint.txt
```

Run it in the checkout under review, on macOS or Linux. It covers the packages with
changed files and all their features. The first run builds them into `target/p10`, about
1.5 GB for `--all`. In zsh and bash the exit status of the script is lost behind `tee`: go by the last line.

The lint overrides every `allow` in the source. `sbc-daemon` and `sbc-media-core` switch
`too_many_lines` off for the whole crate, and hundreds of items allow `unwrap_used` or
casts, so plain clippy and CI stay silent there. An existing `allow` is no disposition:
say why this line is safe.

| Last line | Meaning |
|-----------|---------|
| `P10 LINT: PASS` | No hit on a changed line |
| `P10 LINT: HITS <n>` | Each hit needs a disposition from the reviewer, see below |
| `P10 LINT: NOT RUN` | The gate did not run, which is not a pass |

Dispositions:

- **finding**: the rule is broken; name the ID.
- **deviation**: the rule is broken in an acceptable way; it is in the deviation table.
- **false positive**: the lint is wrong, because the operation can't fail or lose
  data. Name the constant, type or line that limits the value.

It also lists changed lines that no lint can judge (`loop` and `while`, spawned tasks,
statics, macros). It leaves out `for` loops: the reviewer looks for those.
Clippy does not find recursion through other functions, missing bounds, missing timeouts or useless checks: a clean lint is evidence for rules 4, 7, 9 and
10, not for 1, 2, 3, 5, 6 and 8.

Whole tree on 2026-12-27 (`9bd522c7`), for comparison: 4094 hits. 2712 are rule 5 (1480
arithmetic, 825 indexing, 331 casts, 51 `unreachable!`, 25 other panics), 760 rule 10, 358
rule 7, 259 rule 4, 3 rule 2 and 2 rule 9. Rules 1 and 3 have none.

## Deviations

A deviation is recorded, not silent. It has:

- a comment in the code that says why it is safe. If only the comment is missing, the
  reviewer accepts the deviation and asks for it in a MINOR;
- a row in the deviation table of `findings-p10.md` with rule, location, reason and
  the limit or test that makes it safe.

The reviewer accepts what the last column of the table allows. Every other deviation
stays an open MAJOR until it is fixed, or the user accepts it as a gap. Neither the
coder nor the orchestrator can accept one.

## Severity

| Severity | When |
|----------|------|
| BLOCKER | A packet or an unauthenticated request can reach a panic, endless loop, unbounded recursion or unbounded allocation |
| MAJOR | Any other "must" broken by the diff without an accepted deviation, also by a little: 63 lines are over 60; a lint hit without a disposition |
| MINOR | The rule holds for every caller and input there is, but the code does not show it: a missing comment, `debug_assert!` or type; a list that only the operator's configuration can grow without a limit |
| NIT | Style |

For BLOCKER and MAJOR the finding names the rule and the location. A failure scenario
is required for a BLOCKER only.

## The gate

The Power of Ten gate **passes** only if all of these hold:

1. `p10-lint.txt` is from the final code, and its last line is `PASS`, or `HITS` with
   every hit in the disposition table of `findings-p10.md`.
2. `findings-p10.md` has a row for each of the ten rules, each `COMPLIANT`,
   `DEVIATION` or `N/A — <reason>`, with evidence. A `VIOLATION` fails the gate.
3. Every deviation is of an acceptable kind and accepted by the reviewer.
4. The file ends with `STATUS: APPROVED`.

A gap that the user accepted makes it PASS WITH POA&M. Everything else, `NOT RUN`
included, is FAIL.
