# Proto-* Crates RFC/Standards Compliance Report

**Generated:** 2026-02-07
**Last Updated:** 2026-11-29 (fix/pion-dtls-3.1.16: the SBC Go sidecar and its test peer moved to pion/dtls v3.1.16; the proto-dtls and soft-client pion interop tests passed again against it in local runs; earlier: 2026-11-17 feat/client-dtls-wiring Stage 2: the soft client runs the proto-dtls DTLS 1.2 association on the media socket and carries SRTP / SRTCP under its keys; SRTP continuity across audio pipeline restarts; the SBC Go sidecar keeps its association for the whole call; 2026-11-16 feat/client-dtls-handshake Stage 1: proto-dtls gained a library DTLS 1.2 association; SBC Go sidecar pinned to the full CNSA profile; 2026-11-15 fix/client-srtp-b2: soft-client DTLS-SRTP fails closed; 2026-10-11 wiring reconciliation, issue #118)
**Crates Audited:** 13
**Unique RFCs Referenced:** 45+

> **Status legend.** *Wired (sbc-daemon | sbc-media-core | soft client)* — a shipped binary has a call site for this (the binary is named). *Library-only* — implemented and tested in a `proto-*`/`uc-*` crate, but no shipped binary calls it. *Planned* — not implemented. A row that says only "Full"/"Complete" describes crate-level capability; the wiring column/annotation says what the running SBC actually does.

**Dependency facts behind the wiring labels** (from `Cargo.toml`): `sbc-daemon` depends on proto-sip, proto-transaction, proto-dialog, proto-b2bua, proto-registrar, proto-jwt, proto-rtp, proto-srtp, proto-dtls, proto-stun, proto-stir-shaken, `uc-sti`, `sbc-media-core` and proto-sdp (used for T.38 and, through proto-b2bua `media_policy`, for the SDES policy; see §2). `sbc-media-core` (linked into `sbc-daemon` and `sbc-media`) depends on proto-dtls, proto-rtp, proto-srtp. `client-sip-ua` lists proto-sdp, proto-registrar, proto-stun and proto-turn but has no source references to them. proto-stir-shaken is used by `sbc-daemon` and `uc-sti`. The SBC does not run ICE (it anchors media and latches symmetrically). SBC DTLS-SRTP termination is a Go sidecar (`sbc-media-core/src/dtls_sidecar.rs`), not proto-dtls.

---

## 1. proto-sip — SIP Message Layer

**Primary Standard:** RFC 3261 (SIP)
**Claimed Compliance:** 100% message layer

### RFCs Referenced

| RFC | Title | Status |
|-----|-------|--------|
| **RFC 3261** | SIP: Session Initiation Protocol — message layer | **Partial** — strict byte-based message parsing (CRLF, token names, CTL rejection, §18.3 Content-Length framing per transport (datagram / stream / message-framed WS-WSS-SCTP), case-sensitive methods (§7.1) and exact CSeq method match, CSeq/duplicate-header checks, Max-Forwards limited to 0-255 (stricter than the §20.22 `1*DIGIT` grammar), parser limits; RFC 4475 vectors in `tests/rfc4475.rs` with known gaps), URI grammar: §25.1 parser, `%HH` validation, strict ports and 416 for non-SIP Request-URIs (POA&M-150, `tests/uri_abnf.rs`); §19.1.4 comparison implemented as `SipUri::equivalent` but **not used** by registrar/dialog/ACL matching (POA&M-154), so §19.1.4 is not met end to end; `tel:`/absoluteURI in name-addr headers not parsed (POA&M-153), no daemon 400 (POA&M-63). Deviation: every CTL except HTAB is rejected, even inside a quoted-pair (§25.1 allows it; RFC 4475 `intmeth`). sbc-daemon still parses TCP/TLS with datagram rules (POA&M-64); message parsing, URI, headers, methods, Via/From/To/CSeq/Max-Forwards, builder, header manipulation, auth (§22). **Wired (sbc-daemon `sip_stack.rs`; soft client `client-sip-ua`)** |
| **RFC 3261** | SIP — proxy forwarding (§16), routing (§16.12.1), redirect (§13.2.2.4), OPTIONS (§11) modules | **Partial** — `proxy.rs` and `routing.rs` reviewed under POA&M-231: §12.1.1 UAS route set in Record-Route order and §12.1.2 UAC route set reversed, including elements inside a comma-joined header (`RouteSet::from_record_route_headers_in_order`; test `route_set_order_uas_in_order_uac_reversed`); §16.4 preprocessing `preprocess_route_information` (strict-route Request-URI restore from the last Route, pop of our own top Route, 64-element cap, request unchanged on error; tests `preprocess_*`, 7 tests) and the §16.4 `maddr` step (own `maddr` stripped with non-default port/transport when received on the indicated port/transport; tests `maddr_*`, `qa_maddr_*`, `maddr_strip_idempotent`; POA&M-235 closed, listener-port residual POA&M-286); §16.3 item 4 / §16.6 step 8 spiral-aware loop detection (`compute_loop_hash`, branch `z9hG4bK{rand}.{loophash}`, every own Via checked; same hash = 482, different hash = spiral, missing hash = 482; `ProxyContext::is_own` matches user, host, effective port and transport); **deviation:** the loop hash does not include the topmost Via (it covers R-URI, To/From tags, Call-ID, CSeq number, Route, Proxy-Require, Proxy-Authorization), because on a real loop the received top Via belongs to the previous hop and hashing it would turn every loop into a spiral; a spiral differing only in its upstream Via is reported as a loop (errs toward 482). Tests `same_request_back_is_loop`, `spiral_with_changed_ruri_allowed`, `spiral_with_changed_cseq_allowed`, `own_via_inside_comma_list_detected`, `foreign_via_with_same_branch_ignored`, `trusted_domain_via_is_not_us`, `loop_hash_deterministic`. §8.2.6.1/§16.2 100 Trying copies every Via, From, To (no tag added), Call-ID, CSeq and Timestamp with Content-Length 0 (tests `trying_copies_all_vias_and_timestamp`, `trying_from_parsed_wire_with_separate_via_lines`). `redirect.rs`, `options.rs` not reviewed (POA&M-65). **Wired (sbc-daemon initial INVITE, POA&M-236):** `preprocess_initial_invite` runs §16.4 preprocessing after source admission and the Max-Forwards check and before ACL, dial plan, VPS, STIR and emergency classification (tests `route_preprocess_strict_route_restores_request_uri`, `route_preprocess_pops_own_loose_route`, `route_preprocess_failures_rejected_and_audited`, `admission_and_max_forwards_precede_route_preprocess`); "own URI" is our host/port with no user part. Daemon loop semantics differ from `detect_loop`: B-leg branches carry `compute_loop_hash` of the B-leg INVITE as sent; 482 only when an own Via carries a matching hash; an own Via **without** a hash is not a loop (in-dialog and CANCEL branches carry none). Loops via `obfuscate_call_id` or an outbound proxy that pops its Route (Route is hashed) look like spirals and are bounded only by Max-Forwards (POA&M-236 residual). Tests `loop_hash_branch_detects_loop_not_spiral`, `loop_hash_branch_kept_on_failover`, `loop_branch_format_round_trips`. No shipped binary uses `RequestForwarder`/`RouteSet`/`detect_loop`/`RedirectHandler`/`OptionsCapabilities`; the daemon answers OPTIONS with its own 200 (`sip_stack.rs`) and the client reads Record-Route manually |
| **RFC 2617** | HTTP Digest Authentication | **Full** — HA1/HA2 computation (§3.2.2), digest response, nonce handling. **Wired (sbc-daemon: registrar challenge via proto-registrar, trunk REGISTER via `sbc-trunk-services`; soft client `registration.rs`)** |
| **RFC 7616** | HTTP Digest Access Authentication (MD5, SHA-256, SHA-512-256) | **Partial** — `auth.rs`: `Sha256DigestHasher`, `Sha512_256DigestHasher`, `AlgorithmHasher::for_algorithm`; `DigestHasher::handles` is required and `compute_ha1` / `compute_digest_response` / `create_credentials` / `verify_credentials` return `Err` when the hasher does not implement the challenged algorithm (previously an MD5 hasher silently answered a SHA-256 challenge); challenges always carry `algorithm=`. §3.9.1 vectors: tests `md5_vector`, `sha256_vector`, `sha512_256_response`, `session_variants`, `sha512_256_is_not_truncated_sha512`, `md5_hasher_with_sha256_challenge_fails_closed`. Server verifier `digest_verifier.rs` (feature `digest-auth`, POA&M-230): HMAC-SHA-384 stateless nonce with TTL and future-skew bound, server-pinned realm/algorithm/qop (empty qop list forced back to `auth`), digest-uri equal to the Request-URI under §19.1.4, opaque echo, per-(username, nonce) nc replay tracking committed only after the response matches, bounded tracker with a per-username cap (`DEFAULT_MAX_TRACKED_NONCES_PER_USER` = 64, `with_max_tracked_nonces_per_user`; at the cap a verified nonce replaces that user's oldest entry and a per-user floor answers older nonces `stale`; tests `per_user_cap_keeps_room_for_other_users`, `per_user_cap_does_not_lock_out_at_a_long_ttl`, `per_user_floor_is_kept_only_while_it_matters`, `floor_only_users_are_bounded`, `per_user_counts_follow_entries`), HA1 temporaries wiped on drop, `stale` only for a valid digest; 33 tests incl. `algorithm_downgrade_rejected`, `uri_mismatch_rejected`, `nc_replay_and_decrease_rejected_gap_accepted`, `stale_only_after_response_verifies`, `opaque_must_echo`. **Wired (sbc-daemon REGISTER, off by default):** `sip_stack.rs` `verify_register_digest` uses `DigestVerifier` when sbc-config `[digest_auth] require_auth = true` (NIST POA&M-270 closed 2026-11-10). Credentials are HA1 values from an operator-managed file only (`sbc-daemon/src/digest_credentials.rs`; the API server's user store is not a source, POA&M-310); the challenge algorithm is `digest_auth.algorithm`, SHA-256 or SHA-512-256 (FIPS 180-4 SHA-512/256), with no server-side MD5 or `-sess`. The registrar's own digest is then disabled; if verifier setup fails it stays on with a lookup that knows no user, so every REGISTER is rejected. Limits: file usernames are ASCII in the RFC 3261 §25.1 `user` production and the digest username must equal the AOR user byte for byte; no `charset` parameter and no `username*` (RFC 7616 §3.3, §3.4, §4); only the first `Authorization` header is examined (RFC 3261 §22.3; POA&M-313); one username holds at most 64 tracked nonces, and at that cap a verified new nonce replaces the user's oldest one, whose earlier nonces are then answered `stale=true`; repeated wrong responses for one username open a failure backoff during which the request gets an ordinary 401 with a fresh challenge, no `stale` and no `Retry-After` (audit `digest:throttled`, `digest:throttle_tripped`; metric `sbc_digest_verify_throttled_total`); digest over a cleartext transport is warned about, not refused (POA&M-314); the credentials file is not sealed at rest (POA&M-312) and a symlinked parent directory is not detected (POA&M-315). Tests `digest_register_end_to_end_from_toml`, `qa_digest_register_from_toml_sha256_unknown_user_and_reload`, `digest_register_with_ha1_file_for_both_algorithms`, `digest_register_challenge_then_success_audited`, `digest_register_rejects_each_audited_with_reason`, `digest_register_stale_nonce_rechallenges_with_stale_true`, `digest_register_failures_rate_limited`, `digest_register_failure_backoff_is_invisible_and_ends`, `usernames_follow_the_rfc3261_user_production`. Every reject gets 401 with a fresh challenge, a valid digest on an expired nonce gets `stale=true`, a valid digest whose user does not own the AOR gets 403 without `WWW-Authenticate` (RFC 3261 §10.3 step 3). **Deliberate deviation:** the daemon sends one challenge for the configured algorithm only (default SHA-256), not one per algorithm (RFC 7616 §3.7, RFC 8760 §2.4 allow several); MD5-only UAs cannot register and are rejected as `algorithm_mismatch`. Open: per-INVITE challenge (POA&M-271), cluster-shared nc (POA&M-272), `userhash` (POA&M-273); the residual recorded under POA&M-236 ("`verify` records nc before the response check") no longer matches the code: `verify` calls `NcTracker::check`, which inserts nothing, before the response comparison and `commit` after it, and one username is limited to 64 tracked nonces; the item is left open for re-triage. UAC §3.7 selection: `select_challenge` / `select_challenge_from_headers` (returns `ChallengeSelection`) choose the strongest offered algorithm, skip unknown ones and split comma-joined challenges (cap 16); callers `sbc-trunk-services` `registrar.rs`, soft client `registration.rs`, `call_agent.rs` use `AlgorithmHasher` (POA&M-234 closed; tests `auth::tests::select::*`). Per-realm selection (RFC 3261 §22.3, RFC 8760 §2.4): `select_challenges_per_realm` / `select_challenges_per_realm_from_headers` (returns `RealmSelection`) pick the strongest permitted algorithm in each realm and fail closed if any realm has none (POA&M-256 closed; tests `per_realm_*` incl. proptest `per_realm_unique_and_strongest`). MD5 policy: `resolve_allow_md5(policy, tls)` (unset allows MD5 only over TLS; POA&M-255 closed; test `resolve_allow_md5_truth_table`). Residual: MD5 after opt-in (POA&M-276), no expected-realm allow-list (POA&M-277). Not implemented: `userhash`, §3.9.2 vector. Deviation: nc must strictly increase per nonce, so out-of-order parallel requests on one nonce are rejected |
| **RFC 3263** | Locating SIP Servers | **Partial** — soft client (`client-sip-ua` `call_agent.rs` `build_resolver`) uses `uc_dns::SipResolver::with_system_dns_query_limits` (2 s per query, no re-send), whose hickory backend reads the host system DNS configuration (`HickoryDnsResolver::from_system_conf_with_query_limits`; same as `from_system_conf` apart from the query limits); with no usable system config it runs with no backend (numeric hosts and cache only, never public resolvers). NAPTR → SRV → A/AAAA; SRV targets ordered by RFC 2782 weighted random selection (`SrvResolver::order_rfc2782`), `.` targets filtered, unresolvable targets skipped, `sips:` never downgraded to non-TLS targets. TLS verify name is the registrar-URI domain, not the SRV target (§4.4 / RFC 5922 §4). No DNSSEC (NIST POA&M-172). Tests: `uc-dns` `test_resolve_preserves_weighted_order`, `test_naptr_srv_filters_null_target`, `test_unresolvable_srv_target_is_skipped`, `test_naptr_any_skips_non_sip_service`, `test_sips_never_downgrades_via_naptr_or_srv`, `test_no_backend_fallback_serves_numeric_and_cached`, `test_weighted_distribution`. The NAPTR/SRV path through the real hickory backend is tested only against a loopback UDP stub server (`test_rfc2_unanswered_naptr_falls_through_to_srv_within_query_limit`: NAPTR unanswered, SRV/A/AAAA answered; needs the uc-dns `resolver` feature), not against a real DNS server. Soft client deadlines: each query 2 s with no re-send (`DNS_QUERY_TIMEOUT`, `DNS_QUERY_RETRIES`), the whole NAPTR/SRV/A chain 8 s (`DNS_RESOLVE_CHAIN_TIMEOUT`, `client-sip-ua/src/net_timeout.rs`), with names sent fully qualified so the system search list is not applied (`test_rfc11_absolute_names_skip_search_expansion`); a timeout takes the system A/AAAA fallback, bounded at 5 s (`DNS_LOOKUP_TIMEOUT`). DNS completes before the client transaction, so Timer B is unaffected. Tests `test_rfc2_chain_budget_covers_three_unanswered_queries`, `test_rfc2_slow_resolve_chain_fits_chain_budget`, `test_with_system_dns_query_limits_mirrors_with_defaults`. No §4.3 failover to the next target after a transport failure (NIST POA&M-377). sbc-daemon/trunk-services use plain `lookup_host` (no SRV/NAPTR) |
| **RFC 3264** | Offer/Answer Model with SDP | Referenced |
| **RFC 3311** | UPDATE Method | Method enum entry. **Wired (sbc-daemon)** — relayed in-dialog via `handle_update` → `handle_in_dialog_request` (`sip_stack.rs`) |
| **RFC 3323** | Privacy Mechanism for SIP | **Partial** — `Privacy` header and privacy service in `privacy.rs` (POA&M-232): `PrivacyHeader` parse/merge (max 16 values, `none` exclusive), `apply_privacy` (`header` strips 7 headers and sets `needs_topology_hiding`, which the caller must act on; `user` anonymizes From keeping the tag; `id` removes PAI toward untrusted egress; `session` unsatisfiable unless the caller supports it; `critical` with anything unsatisfied returns 500 before any mutation). Tests `parse_rejects_bad_input`, `from_headers_merges_instances_and_commas`, `apply_header_user_id_untrusted`, `session_critical_cannot_satisfy_and_leaves_request`. Topology hiding reviewed under POA&M-151. **Wired (sbc-daemon)** — `SipStack::apply_egress_topology` (`sip_stack.rs`) applies `TopologyHider::hide_b2bua_request` / `hide_b2bua_response_for_status` to every request and response toward a hidden leg (POA&M-155); residual headers and SDP `o=` hidden (POA&M-181 closed); in-dialog PRACK/INFO/MESSAGE/NOTIFY relayed with hiding (POA&M-182 closed); `message/sipfrag` reduced to its start line (POA&M-251 closed); other non-SDP bodies opaque (POA&M-274). **Wired (sbc-daemon, POA&M-236):** ingress `sanitize_inbound_identity` for every source except trunks in a `trust_domain = true` group (default `false`, fail-closed; registered endpoints and API-registered trunk groups always untrusted); egress `apply_privacy` after STIR, re-applied per failover; malformed `Privacy` 400; unsatisfiable `critical` 500 with resources released; Identity dropped when From is anonymized toward an untrusted peer. Tests `inbound_identity_sanitized_by_trust_domain`, `egress_privacy_follows_trust_domain`, `egress_privacy_critical_unsatisfied_500_and_malformed_400`. Other proto-sip modules not reviewed (POA&M-65) |
| **RFC 3325** | P-Asserted-Identity | Header support, topology hiding. **Wired (sbc-daemon)**: topology hider, and `sanitize_inbound_identity` (POA&M-232/236) strips PAI/PPI at ingress unless the source is a trunk in a `trust_domain = true` group, arriving on the trunk's configured `protocol` or a stronger transport (SR-04; a UDP datagram from a TLS trunk's address is stripped) (default `false`, so trust must be granted explicitly; API-registered groups always untrusted; §5; tests `sanitize_inbound_identity_untrusted_only`, `inbound_identity_sanitized_by_trust_domain`, `udp_from_tls_trunk_ip_is_not_a_trunk`). `trust_domain = true` with a non-TLS trunk is a load warning, not an error (NIST POA&M-397; test `trust_domain_on_udp_trunk_warns`). Library-only: `rpid_to_pai` / `ManipulationAction::RpidToPai` convert only RPID elements with `screen=yes` into a re-serialized name-addr (one sip, one tel; `privacy=uri` → `Privacy: id`, `name`/`full` → `id;user`); tests `unscreened_rpid_not_asserted`, `rpid_params_stripped_from_pai`, `rpid_encoded_crlf_cannot_inject`, `rpid_to_pai_preset_on_parsed_message`. `strip_pai_outbound` preset acts on parsed `HeaderName::PAssertedIdentity` (test `trunk_interop_strips_pai_from_parsed_message`) |
| **RFC 3326** | Reason Header | Header name defined in proto-sip. **Wired (sbc-daemon, CDR only)**: `sbc-daemon/src/cdr.rs` reads every `Reason` header field (`sip_stack.rs` `reason_headers()`, `CdrEnd::with_reasons`). Splitting on `,` and `;` respects quoted strings and quoted-pairs (RFC 3261 §25.1, `split_unquoted`). The first `protocol=Q.850` cause in 1..=127 is recorded as `q850_cause`. The daemon does not add or rewrite Reason. Tests `q850_parses_rfc3326_reason`, `q850_from_separate_reason_headers`, `cdr_answered_then_callee_bye_with_q850` |
| **RFC 3327** | Path Header | **Partial** — `path_values()` (splits combined values), `prepend_path()`; only list handling was reviewed. **Library-only** — daemon REGISTER handling never reads or inserts Path |
| **RFC 3428** | MESSAGE Method | Method enum entry. Daemon relays in-dialog MESSAGE (POA&M-182); out of dialog it returns 405 |
| **RFC 3455** | P-Headers | Header names defined. Library-only |
| **RFC 3515** | REFER Method | Method enum entry, header support. **Wired (soft client only)** — `call_agent.rs` sends REFER; daemon returns 405 (not relayed) |
| **RFC 3891** | Replaces Header | Header name defined. Library-only |
| **RFC 3903** | PUBLISH Method | Method enum entry. Library-only — daemon returns 405 |
| **RFC 4028** | Session Timers | Header names (Session-Expires, Min-SE). **Wired (sbc-daemon, relay only)** — `relay_session_timer_request_headers` / `relay_session_timer_response_headers` on INVITE/re-INVITE/UPDATE and their responses (`sip_stack.rs`); no local refresher |
| **RFC 4168** | SCTP Transport for SIP | Transport enum entry. Library-only — `uc-transport` `sctp` feature not enabled by any binary |
| **RFC 4566** | SDP | Referenced |
| **RFC 6086** | INFO Method | Method enum entry. Daemon relays in-dialog INFO (POA&M-182); out of dialog it returns 405 |
| **RFC 6665** | SIP Events (SUBSCRIBE/NOTIFY) | Method enum entries, header support. Library-only — daemon relays in-dialog NOTIFY (POA&M-182) and returns 405 for SUBSCRIBE and out-of-dialog NOTIFY; client only reads Subscription-State on REFER NOTIFY |
| **RFC 7118** | WebSocket Transport for SIP | Transport: WS/WSS. Wired (sbc-daemon `transport.ws_listen`, plain WS); WSS planned — the transport does not terminate TLS. §4: `sip` subprotocol required (HTTP 400 otherwise; `ws_require_sip_subprotocol = false` is a non-conformant opt-out). §5: one SIP message per WS message; incomplete messages discarded. RFC 6455 message/frame caps 65,535 bytes. Behind a reverse proxy in `transport.ws_trusted_proxies` the client address comes from PROXY v2, `X-Forwarded-For` or RFC 7239 `Forwarded` and keys admission, rate limits, CDRs and audit; flows and response routing stay on the socket. WSS clients behind the proxy are handled as WS (POA&M-457). See `docs/RFC_COMPLIANCE_GAPS.md` |
| **RFC 8224** | STIR Identity | Header name defined; reason phrases 428/436/437/438 in `response.rs` (test `stir_reason_phrases`). Wired (sbc-daemon STIR path, off by default) |

### Key Files
- `src/lib.rs` — module exports, max message size
- `src/method.rs` — all SIP methods (core + extensions per §7.1)
- `src/header.rs` — header names per §20, compact forms per §7.3.3
- `src/header_params.rs` — Via (§20.42), From/To (§20.20/20.39), CSeq (§20.16), Max-Forwards (§20.22)
- `src/uri.rs` — SIP URI per §19
- `src/transport.rs` — UDP/TCP/TLS/SCTP/WS/WSS/DTLS
- `src/proxy.rs` — §16.6 request forwarding, §16.7 response processing (library-only)
- `src/routing.rs` — loose routing per §16.12.1, route set per §12.1.1/§12.1.2, §16.4 preprocessing including `maddr` (called by sbc-daemon `preprocess_initial_invite`)
- `src/digest_verifier.rs` — RFC 7616 server-side digest verifier, feature `digest-auth` (called by sbc-daemon REGISTER when sbc-config `[digest_auth] require_auth = true`; off by default)
- `src/privacy.rs` — RFC 3323 privacy service, RFC 3325 inbound identity sanitizing, RPID→PAI (sanitizing and `apply_privacy` called by sbc-daemon; RPID→PAI library-only)
- `src/redirect.rs` — §13.2.2.4 redirect handling, Contact q-values per §20.10 (library-only)
- `src/options.rs` — §11 OPTIONS capability querying (library-only)
- `src/auth.rs` — digest auth per RFC 2617 / RFC 7616 / §22 (MD5, SHA-256, SHA-512-256 hashers)
- `src/topology.rs` — topology hiding per RFC 3323/3325
- `src/builder.rs` — request builder with auto-header generation
- `src/manipulation.rs` — header manipulation engine (SBC use; wired in sbc-daemon)

### Gaps
- No `TODO`/`FIXME` related to standards gaps found
- RFC 3261 §16.4 `maddr`: daemon passes the configured listener port as the received port, not the actual local socket port (`// POAM:` in sbc-daemon `sip_stack.rs`, NIST POA&M-286)
- sbc-daemon calls `DigestVerifier` (REGISTER only, enabled by `[digest_auth]`, off by default; POA&M-270 closed; no INVITE challenge, POA&M-271), `preprocess_route_information`, `compute_loop_hash` (own semantics, not `detect_loop`), `apply_privacy` and `sanitize_inbound_identity` (POA&M-236 partial); `DigestVerifier` nc state is node-local (`// POAM:` in `digest_verifier.rs`, POA&M-272)
- Compact header forms (§7.3.3) supported for core headers (parse-only; the daemon/client framers special-case only `l:`)
- sbc-daemon handles REGISTER/INVITE/ACK/BYE/CANCEL/OPTIONS/UPDATE, and relays PRACK/INFO/MESSAGE/NOTIFY in dialog only (tagged To, NIST POA&M-182); out of dialog those four and all other methods receive 405, and a tagged-To request of another method for an unknown dialog receives 481. In-dialog requests are matched on Call-ID, both tags and the leg's peer (481 / 403; see `docs/RFC_COMPLIANCE_GAPS.md` §12.2.2)
- sbc-daemon trunk failover (RFC 3263 §4.3): 408/Timer B/503 plus local-policy 500/502/504; a transport error on the first send of a B-leg INVITE also fails over immediately; a trunk's 503 `Retry-After` (§21.5.4, §20.33) sets the trunk cooldown, clamped to `general.trunk_retry_after_max_secs` (RFC-001 resolved). See `docs/RFC_COMPLIANCE_GAPS.md`
- sbc-daemon transaction timers follow the receive transport (reliable on TCP/TLS/WS/WSS/SCTP, so no Timer A/E/G there; RFC 3261 §17.1.1.2/§17.1.2.2/§17.2.1/§17.2.2). Timer-loop sends (failover INVITEs, BYEs) still go out on UDP (POA&M-5); the stream-loop wiring has no end-to-end test. See `docs/RFC_COMPLIANCE_GAPS.md`
- sbc-daemon stream framing (RFC 3261 §18.3/§20.14): on TCP/TLS a missing, duplicate, conflicting or malformed Content-Length gets a 400 and the connection closes; the framer shares `SipMessage::stream_message_len` with the parser. Post-framing parse still uses datagram rules (POA&M-64)
- sbc-daemon RFC 5626 §4.4.1: CRLFCRLF pings on TCP/TLS are answered with a CRLF pong, one per batch of pings read together; the first ping run per connection in each max(15 s, idle/4) window is free, a faster run over the source's rate gets no pong, and a blocked source is closed (RFC 5626 §5.4 deviation, POA&M-447)
- The `general.max_calls` admission-ceiling 503 carries no `Retry-After`
- sbc-daemon call-path responses: a blocked route pattern refuses a call to a trunk with 403 and no fallback (RFC 3261 §21.4.4), on live calls since the call routing policy change (2026-12); a phone's trunk call gets 403 at a site that does not authenticate REGISTER and sets up no trunks for normal calls in its configuration file, unless `routing.allow_unauthenticated_trunk_calls` is set; a REGISTER for an emergency number gets 403 (§10.3); while saved configuration is not loaded, calls to trunks, or calls without a route, get 500 with `Retry-After: 30` (§21.5.1); an emergency call with no route gets 503 without `Retry-After` (`emergency_unrouted`); a numeric-looking malformed, empty, >256-byte or otherwise unsendable R-URI user gets the no-route answer (announcement, or 480), not 404
- sbc-daemon per-user limiter: 503 `Retry-After: 1`, keyed on the authenticated AOR or on source /32 or /64 plus canonical From user; trunk sources, ACK and emergency INVITEs are exempt (RFC 6881 §5)
- Open: RFC 3966 `;phone-context` dropped (POA&M-100), all local numbers sent to trunks lose their context and every other user parameter, `urn:service:sos` not classified as emergency (RFC 5031, RFC 6881 §6.2); see `docs/RFC_COMPLIANCE_GAPS.md`
- sbc-daemon trunk TLS policy: a `sips:` Request-URI restricts trunk egress to TLS trunks in every routed group (RFC 3261 §26.2.2); `require_tls` groups / `security.require_tls_trunks` do the same per group (cross-group fallback for `sip:` calls remains, NIST POA&M-57). With no eligible TLS trunk the SBC answers 503 with `Reason: Q.850;cause=79` (RFC 6432) and no `Retry-After`. API trunks without a port default to 5061 for TLS, 5060 otherwise (RFC 3261 §19.1.2 / RFC 3263). Open: the last trunk's 503 is relayed unchanged when failover is exhausted (RFC-004). See `docs/RFC_COMPLIANCE_GAPS.md`

---

## 2. proto-sdp — Session Description Protocol

**Primary Standard:** RFC 8866 (SDP, supersedes RFC 4566)

**Wiring note:** `sbc-daemon` uses proto-sdp for T.38 (since 2026-11-08): `proto-b2bua::sdp_rewrite` stream selection and `sbc-daemon/src/t38.rs` parse SDP with proto-sdp to classify `image` m-lines and read T.38 Annex D attributes. Since fix/sdes-key-policy, `proto-b2bua::media_policy` also parses each crossing SDP body with proto-sdp (`SessionDescription`) to cross-check its m-lines, and validates the inline key of an `a=crypto` line with `CryptoAttribute::parse`. Otherwise `sbc-daemon` does string-based SDP handling via `proto_b2bua::SdpRewriter` / `extract_media_address` and `sdp_dtls.rs`; `client-sip-ua` lists the dependency but has no call sites. All rows below are **Library-only** except RFC 3362 / T.38 Annex D and the `a=crypto` key parse used by the SBC's SDES policy (RFC 4568 row).

### RFCs Referenced

| RFC | Title | Status |
|-----|-------|--------|
| **RFC 8866** | SDP | **Full** — session, media, attributes, connection, bandwidth (§5.8), repeat times (§5.11), multicast (§5.7). **Library-only** |
| **RFC 3264** | Offer/Answer Model | **Full** — answer generation (§6), direction negotiation (§6.1), hold/resume (§8.4.3), stream disable (§8.4), media modification validation (§8.4), multicast (§6.2). **Library-only** — daemon relays re-INVITE SDP (hold/resume) opaquely. SBC call legs (local macOS run, 2026-11-17): with `media.srtp.required` (default) a delayed offer (§5, INVITE without SDP) is refused with 488 (NIST POA&M-351); a body with one non-compliant active m-line is refused whole rather than declining that stream (§6, §8; POA&M-353); `proto-b2bua` `declined_answer` answers a refused late offer (2xx ACK, reliable 183 PRACK) with every stream declined |
| **RFC 2365** | Administratively Scoped Multicast | Multicast scope detection. Library-only |
| **RFC 3551** | RTP/AVP Profile | Transport protocol enum. Library-only |
| **RFC 3711** | SRTP | Transport protocol: RTP/SAVP. Library-only |
| **RFC 3890** | TIAS Bandwidth | Bandwidth modifier. Library-only |
| **RFC 4568** | SDP Security Descriptions (SDES) | **Full** — crypto attribute parsing, cipher suites, key params. Call legs: the SBC generates and consumes no SDES keys, and since fix/sdes-key-policy (local macOS run, 2026-11-17) it **polices** every `a=crypto` line that crosses it (`proto-b2bua/src/media_policy.rs`, see §11): the key crosses only between two SIP-over-TLS hops (§8.3, hop by hop, NIST POA&M-348), only `AEAD_AES_256_GCM` with one 44-octet inline key, session parameters allow-listed (§6.3), session-level lines stripped or refused (§9.1). proto-sdp `CryptoAttribute::parse` checks the inline key. SDES generation is **Wired (sbc-daemon)** for the SIPREC recording session only: `uc-siprec` `build_rs_offer` generates one `a=crypto:1 AEAD_AES_256_GCM` line per RS stream, sent over the recorder TLS connection (RFC 4568 §8.3), and `rs_answer.rs` `parse_rs_answer` requires the answer to echo tag 1 and the suite (§5.1.2, §6.3). The SRS's key is not used (the SBC only sends) |
| **RFC 4572** | Fingerprint Attribute for DTLS | Referenced |
| **RFC 4585** | RTP/AVPF | Transport protocol enum. Library-only |
| **RFC 5245** | ICE Candidates in SDP | Referenced |
| **RFC 6188** | AES-256-CM | Cipher suite enum. Library-only |
| **RFC 7714** | AES-GCM for SRTP | Cipher suite: AEAD_AES_256_GCM. The SIPREC recording fork is wired (`sbc-media-core/src/recording_fork.rs`, `proto-srtp` `protect_rtp_in_place`): SBC-owned SSRC and packet counter per stream so the nonce (§8.1) cannot repeat (§8.4). The RS offer uses only `AEAD_AES_256_GCM` (§14.1); an AES_CM_128-only SRS answers 488. On call legs the SBC relays SDES only for `AEAD_AES_256_GCM` (§14.1; `proto-b2bua/src/media_policy.rs`, local macOS run, 2026-11-17). No packet-level RFC 7714 known-answer test; no SRTCP is sent on the RS |
| **RFC 4567** | Key Management Extensions for SDP (`a=key-mgmt`) | **Not supported.** proto-sdp has no `a=key-mgmt` type. The SBC strips `a=key-mgmt` from offers and refuses it in answers and as the only keying of a section (`proto-b2bua/src/media_policy.rs`, local macOS run, 2026-11-17) |
| **RFC 3830** | MIKEY | **Not implemented.** No MIKEY parser or key exchange; MIKEY offered through RFC 4567 is not relayed (above) |
| **RFC 3362** | image/t38 MIME type | **Partial** — `MediaType::Image`, `TransportProtocol::Udptl` (`media.rs`, test `test_image_udptl`). `TCPTL` rejected (POA&M-291). **Wired (sbc-daemon T.38 switchover)** |
| **ITU-T T.38 Annex D** | T.38 SDP attributes | **Partial** — `t38.rs` `T38Params`: total parsing (duplicates, overflow, non-ASCII rejected), absent `T38FaxUdpEC` = no EC, `clamp` only lowers. Tests `parse_full_annex_d`, `round_trip`, `rejects_bad_values`, `clamp_only_lowers`, `table_round_trip`. Answer is not checked against the offer (version downgrade, EC fallback; POA&M-294). **Wired (sbc-daemon)** |

### Key Files
- `src/lib.rs` — module exports, SDP version constant
- `src/session.rs` — session description, repeat times (§5.11), bandwidth (§5.8)
- `src/media.rs` — media description, transport protocols
- `src/attribute.rs` — SDP attributes per RFC 8866
- `src/session.rs`, `src/media.rs` — `Display` emits CRLF line endings (RFC 8866 §5; test `display_uses_crlf_line_endings`). Before 2026-11-08 it emitted bare LF.
- `src/offer_answer.rs` — RFC 3264 full implementation
- `src/multicast.rs` — RFC 3264 §6.2 multicast negotiation, RFC 2365 scoping
- `src/srtp.rs` — RFC 4568 SDES crypto attributes
- `src/t38.rs` — T.38 Annex D SDP attributes (wired: sbc-daemon)

### Gaps
- No `TODO`/`FIXME` found
- Only the T.38 types are wired into a shipped binary (see wiring note above)
- T.38: no TCPTL / UDPTL-over-DTLS (POA&M-291); answer-vs-offer Annex D negotiation not enforced (POA&M-294). UDPTL payload is relayed opaquely; there is no ASN.1 PER codec on the shipped path (POA&M-290, POA&M-204)

---

## 3. proto-rtp — RTP/RTCP

**Primary Standard:** RFC 3550 (RTP)

### RFCs Referenced

| RFC | Title | Status |
|-----|-------|--------|
| **RFC 3550** | RTP — packet format (§5), sequence/jitter tracking (§6.4.1) | **Full**. **Wired (sbc-media-core `media_pipeline.rs`: `RtpHeader::parse`, `SequenceTracker`; sbc-announcement-server: `RtpPacket`; soft client `client-audio`)** Soft client `parse_rtp_fields` rejects extension and padding lengths that exceed the packet (tests `test_parse_rtp_fields_*`, `test_process_packet_rejects_oversized_extension_length`). |
| **RFC 3550** | RTCP SR/RR (§6.4), SDES, BYE | **Full**. **Wired (soft client only)** — `client-audio/rtcp_session.rs` builds SR/RR; sbc-media-core relays RTCP opaquely (no parsing) |
| **RFC 3550** | Translator/mixer (§7), SSRC collision detection (§8.2), RTCP scheduling (§6.3, A.7), CSRC validation (§5.1), timer reconsideration (§6.3.6) | **Full**. **Library-only** — `RtpTranslator`, `RtpMixer`, `RtcpScheduler`, `SsrcCollisionDetector`, `JitterCalculator` have no call sites in any binary |
| **RFC 3551** | RTP Profile for Audio/Video | **Partial** — standard payload type table (PCMU=0, PCMA=8, G722=9, etc.). **Wired (soft client `payload_types`)**; sbc-media-core uses `uc-codecs` `CodecCapability` instead. Dynamic PTs 64-71/77-95 are adopted under rtcp-mux, against RFC 5761 §4 advice (72-76 rejected; POA&M-143, test `test_is_dynamic_ranges`) Soft client drops received frames longer than one ptime (20 ms), counted in `oversized_frames_dropped`, while offering `a=maxptime:120`; §4.2 SHOULD accept 0-200 ms (POA&M-317). |
| **RFC 5761** | Multiplexing RTP/RTCP | Referenced — `rtcp_mux` is an sbc-media-core pipeline config flag, not proto-rtp code. The SIPREC RS offer carries `a=rtcp-mux` (`uc-siprec` `build_rs_offer`) but no RTCP is sent on the recording session (POA&M-301). Soft client (fix/client-srtp-b2): `client-audio` demultiplexes RTCP from RTP on one socket by packet type (`rtp_handler.rs` `classify`, §4; test `classify_exhaustive_rfc7983`) and requires `a=rtcp-mux` on DTLS-SRTP calls (by design: no separate RTCP association); not proto-rtp code. SRTCP on the RTP socket was exchanged with pion and through the SBC relay and sidecar in local runs (`dtls_interop_pion`, `dtls_sbc_sidecar`). SBC DTLS-SRTP terminate mode (2026-11-17): RTCP is relayed only when multiplexed on the media port; no RTP + 1 socket is bound and separate-port RTCP is not relayed, since it would need its own DTLS association (RFC 5764 §4.1; NIST POA&M-343; tests `terminate_rtp_plus_one_traffic_not_reemitted`, `terminate_binds_no_rtp_plus_one_port`, local macOS run) |

### Key Files
- `src/lib.rs` — RTP version, payload type constants per RFC 3551
- `src/packet.rs` — RTP header per §5
- `src/rtcp.rs` — RTCP packet types per §6
- `src/translator.rs` — RFC 3550 §7 translator/mixer, CSRC handling, SSRC collision (§8.2) (library-only)
- `src/scheduler.rs` — RTCP scheduling per §6.3/A.7, timer reconsideration (§6.3.6) (library-only)
- `src/sequence.rs` — jitter calculator per §6.4.1

### Key Implementations
- `RtpTranslator` — per §7.1, preserves SSRC (or optional mapping) — library-only
- `RtpMixer` — per §7.1, own SSRC + CSRC list, SR generation per §7.3 — library-only
- `RtcpScheduler` — full §6.3/A.7 algorithm with timer reconsideration — library-only
- `JitterCalculator` — per §6.4.1 — library-only
- `SsrcCollisionDetector` — per §8.2 — library-only

### Gaps
- Mixer/translator reception reports have `jitter`, `last_sr`, `delay_since_last_sr` hardcoded to 0
- Would need per-source JitterCalculator and SR timestamp tracking for full compliance

---

## 4. proto-srtp — Secure RTP

**Primary Standard:** RFC 3711 (SRTP), RFC 7714 (AES-GCM for SRTP)
**Design Goal:** CNSA 2.0 compliance

**Wiring:** **Wired (sbc-media-core, i.e. sbc-daemon and sbc-media; soft client)** — `media_pipeline.rs` `create_srtp_contexts` builds `SrtpContext` with `SrtpProfile::AeadAes256Gcm` from sidecar-exported keys; `srtp_relay.rs` uses `protect_rtcp`/`unprotect_rtcp`; `client-audio/rtp_handler.rs` uses `SrtpProtect`/`SrtpUnprotect` and, since fix/client-srtp-b2, `client-audio/rtcp_session.rs` uses `protect_rtcp` / `unprotect_rtcp_sync`. **Soft client (updated 2026-11-17, feat/client-dtls-wiring):** these call sites get their keys from the DTLS-SRTP handshake the client runs on the media socket; a default-feature (TLS) build ends the call instead of sending plaintext RTP when the handshake does not complete. RFC 3711 §3.2.3 / §3.3.1 across audio pipeline restarts (re-INVITE, hold and resume): **met on transmit and receive**: `client_audio::SrtpCallState` keeps one SRTP and one SRTCP context per direction for the call, the transmitter continues the same SSRC at the highest sequence number sent plus one (`SrtpContext::highest_rtp_index`, new read-only getter in `src/context.rs`, test `highest_rtp_index_follows_the_rollover_counter`), and one live transmitter per call is enforced, so no (SSRC, index) pair is sealed twice under a key (RFC 7714 §8.4). Recorded deviations and limits (NIST POA&M-338): `SrtpContext` is one context per association, not per SSRC (RFC 3711 §3.2.3), in the soft client and in the SBC relay leg: a peer that restarts its stream with a new SSRC after a sequence wrap is not followed; after an SSRC collision the client starts a new context at rollover 0, which such a single-context receiver does not follow once it has counted a rollover; RFC 7160 §4.1: a restart that changes the RTP clock rate keeps the SSRC (deliberate; test `clock_rate_change_keeps_the_ssrc`); RFC 3550 §6.4.1 / §6.4.2: sender and receiver report statistics restart per pipeline although the SSRC continues. `proto-srtp` does not itself refuse a repeated outbound index. **SBC terminate mode (2026-11-17):** the relay holds one `SrtpContext` per key and direction, each moved into one relay task, so each key has one replay window (RFC 3711 §3.3.2) and one SRTP and SRTCP index sequence; RTCP arriving on a leg's RTP + 1 port is not relayed, as no socket is bound there (tests `terminate_egress_srtcp_indices_unique_on_media_port`, `terminate_rtp_plus_one_traffic_not_reemitted`, `terminate_binds_no_rtp_plus_one_port`; local macOS run, 2026-11-17). Tests with test-made keys: `srtp_loopback_no_plaintext_on_wire`, `srtcp_round_trip_and_no_plaintext_on_wire`, `srtp_transmit_survives_pipeline_restarts_for_a_single_context_receiver`; with handshake keys, against pion and through the SBC: `client-core/tests/dtls_interop_pion.rs`, `client-integration-tests/tests/dtls_sbc_sidecar.rs` (`#[ignore]`, local runs only).

### RFCs Referenced

| RFC | Title | Status |
|-----|-------|--------|
| **RFC 3711** | SRTP | **Partial** (intentional) — packet indexing (§3.3.1), ROC, replay protection (§3.4.1), SRTCP E-flag (§4), key derivation labels. **Intentionally omits** AES-128-CM, HMAC-SHA1, SHA-1 KDF. **Wired (sbc-media-core; soft client)** |
| **RFC 5764** | DTLS-SRTP | Profile ID 0x0008. **Wired (sbc-media-core `dtls_relay.rs`)**. Soft client (since 2026-11-17): `media_session.rs` maps the keying material exported by its DTLS handshake to SRTP keys by role and checks the profile (test `negotiated_keys_follow_role`) |
| **RFC 7714** | AES-GCM for SRTP | **Full** — AES-256-GCM, 96-bit nonce construction, 128-bit tag, AAD. **Wired (sbc-media-core; soft client)** |

### Key Files
- `src/lib.rs` — SrtpProfile enum, profile IDs
- `src/context.rs` — ROC calculation per §3.3.1, nonce construction per RFC 7714, replay protection
- `src/protect.rs` — RTP/SRTCP encrypt/decrypt per RFC 7714; `SrtpUnprotect::unprotect_rtcp_sync` (allocating; in-place SRTCP unprotect is NIST POA&M-328)
- `src/key.rs` — key derivation labels per §4.3, HKDF-SHA384 KDF

### Intentional Deviations (CNSA 2.0)

| RFC Standard | Deviation | Reason |
|-------------|-----------|--------|
| RFC 3711 KDF (SHA-1 PRF) | HKDF-SHA384 | CNSA 2.0 |
| RFC 3711 cipher (AES-128-CM) | Only AES-256-GCM | CNSA 2.0 |
| RFC 3711 auth (HMAC-SHA1) | GCM AEAD | CNSA 2.0 |

### RFC 7714 Compliance Matrix

| Feature | Requirement | Status |
|---------|-------------|--------|
| Cipher suite | AEAD_AES_256_GCM | **Full** — Wired (sbc-media-core; soft client) |
| Key size | 256 bits | **Full** — Wired (sbc-media-core; soft client) |
| Salt size | 96 bits | **Full** — Wired (sbc-media-core; soft client) |
| Nonce | 2 zero + SSRC(4) + index(6) XOR salt | **Full** — Wired (sbc-media-core; soft client) |
| Tag size | 128 bits | **Full** — Wired (sbc-media-core; soft client) |
| AAD | RTP header / first 8 bytes RTCP | **Full** — Wired (sbc-media-core; soft client) |

### Gaps
- No `TODO`/`FIXME` found — deviations are documented and intentional

---

## 5. proto-stun — STUN

**Primary Standard:** RFC 5389 / RFC 8489

### RFCs Referenced

| RFC | Title | Status |
|-----|-------|--------|
| **RFC 5389** | STUN — message format, magic cookie, Binding request/response, retransmission (§7.2.1), FINGERPRINT (CRC32), error codes | **Full**. **Wired (sbc-daemon `zone.rs`: `StunClient::discover_srflx` for external-IP discovery against an operator-pinned `stun:<ip>:<port>` server, driven by `ExternalIpMonitor`, no default server, later changes not applied by default (SR-33, NIST POA&M-502); soft client via proto-ice connectivity checks)** |
| **RFC 8489** | MESSAGE-INTEGRITY (§14.5): HMAC-SHA1 over the header and attributes before it, length field adjusted to end at it; attributes after it other than FINGERPRINT ignored; FINGERPRINT (§14.7) must be last | **Full** since SR-17 (`message.rs` `encode_with_integrity`, `verify_integrity`, `has_valid_fingerprint`). Tested against the RFC 5769 §2.1-2.3 vectors (`rfc5769_*` tests); §2.4 (long-term, MD5 key) not run because the long-term key derivation deviates (below). HMAC-SHA1 is a CNSA exception (NIST POA&M-500). MESSAGE-INTEGRITY-SHA256 is not implemented |
| **RFC 5389** | STUN long-term credential mechanism (§10.2) | **Partial, not interoperable**: SHA-384 key derivation instead of MD5 (below); MESSAGE-INTEGRITY uses the shared §14.5 code. **Library-only** — only exercised by proto-turn `TurnClient`, which no binary configures |
| **RFC 4013** | SASLprep | Referenced (simplified implementation). Library-only |
| **RFC 5245/8445** | ICE | Attribute types (ICE-CONTROLLING, ICE-CONTROLLED, USE-CANDIDATE, PRIORITY). Wired (soft client only, via proto-ice) |
| **RFC 5766** | TURN | Allocate method. Library-only |

### Key Files
- `src/lib.rs` — STUN magic cookie, message types
- `src/message.rs` — message encoding, MESSAGE-INTEGRITY (HMAC-SHA1, RFC 8489 §14.5), FINGERPRINT (CRC32), RFC 5769 vectors
- `src/attribute.rs` — attribute types per RFC 5389/8489, ICE attributes per RFC 5245/8445
- `src/client.rs` — retransmission per §7.2.1 (500ms initial, 1.6s max, 7 retries)
- `src/credential.rs` — long-term credential (§10.2), nonce lifecycle (library-only)
- `src/error.rs` — error codes per RFC 5389

### Intentional Deviations

| RFC Standard | Deviation | Reason |
|-------------|-----------|--------|
| RFC 5389 (MD5 long-term key derivation) | SHA-384; not interoperable with other stacks | CNSA 2.0 (library-only) |
| RFC 4013 SASLprep | Simplified | Noted in comments |

Until SR-17 the "HMAC-SHA1 → HMAC-SHA256" row here was wrong: the code sent HMAC-SHA-384 truncated to 20 bytes over the wrong length, which no other ICE agent accepts, and never verified received integrity. MESSAGE-INTEGRITY is now standard HMAC-SHA1.

---

## 6. proto-turn — TURN Relay

**Primary Standard:** RFC 5766 / RFC 8656

**Wiring note:** **Library-only.** The only caller is proto-ice's `IceAgent` (relay candidate gathering when `IceConfig.turn_servers` is non-empty). The soft client configures STUN servers from settings but no TURN server (the settings schema carries no TURN password), and the SBC does not run ICE. No `proto_turn` references exist in `crates/sbc` or `crates/client`.

### RFCs Referenced

| RFC | Title | Status |
|-----|-------|--------|
| **RFC 5766** | TURN | **Full** — allocations, permissions (5min lifetime), channel bindings (10min lifetime), Send/Data indications (§9/§12), ChannelData format, attribute types. **Library-only** |
| **RFC 8656** | TURN (updated) | Referenced, ADDITIONAL-ADDRESS-FAMILY attribute. Library-only |
| **RFC 6156** | TURN IPv6 | REQUESTED-ADDRESS-FAMILY attribute. Library-only |

### Key Files
- `src/lib.rs` — module structure
- `src/allocation.rs` — permission lifetime (5min per §8), channel binding lifetime (10min per §11)
- `src/indication.rs` — Send (§9) and Data (§12) indications, max datagram size
- `src/channel.rs` — ChannelData format per §11.4, max 65531 bytes
- `src/attribute.rs` — TURN attributes per RFC 5766/8656
- `src/client.rs` — allocation flow per §6

### Gaps
- No `TODO`/`FIXME` found
- Not wired into any shipped binary (see wiring note above)

---

## 7. proto-ice — ICE NAT Traversal

**Primary Standard:** RFC 8445 (supersedes RFC 5245)

**Wiring note:** **Wired (soft client only)** — `client-sip-ua/ice_handler.rs` constructs `IceAgent`, gathers host (and, when a STUN server is configured in `[network]` settings, server-reflexive) candidates, and runs connectivity checks with nomination on the media socket; `media_session.rs` falls back to the SDP address on ICE mismatch or failure. The SBC does not run ICE by design (media anchoring with symmetric latching).

### RFCs Referenced

| RFC | Title | Status |
|-----|-------|--------|
| **RFC 8445** | ICE | **Partial** — candidate types and priority (§5.1.2), pair priority (§6.1.2.3), checklist initialization (§6.1.2.6) with a 100-pair limit (§6.1.2.5) and 32 remote candidates, connectivity checks (§6-7), retransmission (§14.3). Since SR-17 (NIST POA&M-501): ufrag/pwd (§5.3) and tie-breaker from the aws-lc DRBG; requests and responses carry MESSAGE-INTEGRITY and FINGERPRINT (§7.1, §7.2.2, §7.3); a request is acted on (role, USE-CANDIDATE) only after FINGERPRINT, USERNAME and MESSAGE-INTEGRITY verify, otherwise 400/401 unsigned or dropped (RFC 8489 §9.1.3); a response is acted on only when authenticated, and fails the check if its source is not the check target (§7.2.5.2.1); role conflict follows §7.3.1.1 (487 or switch) and §7.2.5.1. Not implemented: peer-reflexive candidates from triggered checks, triggered-check queue. **Wired (soft client only)**; the SBC does not run ICE |
| **RFC 5245** | ICE (legacy) | Referenced |
| **RFC 7675** | Consent Freshness | **Partial** — 5s interval, 30s timeout, consent revocation (§6), MUST cease sending; `ConsentKeepaliveManager::process_response` does not verify MESSAGE-INTEGRITY, so it must not be wired as is. **Library-only** — `consent.rs` is not driven by `IceAgent` or any binary |
| **RFC 8839** | SDP for ICE | Referenced — soft client parses `a=candidate`/ufrag/pwd itself (`IceHandler::parse_sdp_candidate`, `call_manager.rs`) |

### Key Files
- `src/lib.rs` — type preferences per §5.1.2.2
- `src/agent.rs` — ICE agent, candidate gathering (§5), aggressive nomination (§7.2.2)
- `src/candidate.rs` — candidate priority (§5.1.2.1), foundation (§5.1.1.3)
- `src/checklist.rs` — pair priority (§6.1.2.3), pair state initialization (§6.1.2.6)
- `src/connectivity.rs` — connectivity checks (§6-7), STUN request (§7.1.1), request/response authentication (§7.2.5, §7.3), role conflict (§7.3.1.1)
- `src/consent.rs` — RFC 7675 consent freshness, RFC 8445 §10 keepalives (library-only)

### Key Constants
- `INITIAL_RTO`: 500ms per §14.3
- `MAX_RETRANSMISSIONS`: 7 per §14.3
- `CONSENT_FRESHNESS_INTERVAL`: 5s per RFC 7675
- `CONSENT_TIMEOUT`: 30s per RFC 7675
- `KEEPALIVE_INTERVAL`: 15s per §10

### Gaps
- No `TODO`/`FIXME` found
- The SBC does not run ICE (by design: media anchoring with symmetric latching); ICE is a soft-client feature. The SBC latch is exact-first with a 500 ms grace for NAT, and on DTLS-SRTP-terminated legs moves only on authenticated SRTP/SRTCP (`docs/RFC_COMPLIANCE_GAPS.md`, "sbc-media-core media source latching")

---

## 8. proto-dtls — DTLS 1.2

**Primary Standard:** RFC 6347

**Stage 1 note (2026-11-16, feat/client-dtls-handshake):** the crate now contains a DTLS 1.2 handshake, `src/association.rs` `DtlsAssociation`: sans-I/O, both roles, one CNSA profile (`TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`, secp384r1, `ecdsa_secp384r1_sha384`, `SRTP_AEAD_AES_256_GCM`, extended master secret required), all cryptography from `uc-crypto`. When Stage 1 was written no binary called it. **Since Stage 2 (2026-11-17, feat/client-dtls-wiring) the shipped soft client runs it** (next note); no SBC binary does. Tested by unit, loopback, negative, property and UDP tests (`crates/proto/proto-dtls/tests/`) and against pion/dtls v3.1.5 in both roles (`tests/interop_pion.rs`, `#[ignore]`); all results are local runs, and no other peer was tested. The same 4 interop tests passed again against pion/dtls v3.1.16 on 2026-11-29 (fix/pion-dtls-3.1.16), in local runs on macOS arm64 only. The per-section mapping, the deviations and the Stage 2 obligations (and how Stage 2 met them) are in `docs/RFC_COMPLIANCE_GAPS.md` (proto-dtls section). The older surface (`DtlsSession`, `Handshake`, the `verify` helpers: deprecated; `DtlsConnection`: not yet) performs no handshake, as the next note says.

**Wiring note (2026-11-17, feat/client-dtls-wiring Stage 2):** the soft client runs `DtlsAssociation` for every call on a TLS account. `client-sip-ua/src/dtls_driver.rs` gives the sans-I/O association a socket, a clock and a lifetime (one task per call): during the handshake it is the only reader of the media socket and passes on only DTLS-class datagrams from the one negotiated remote address (RFC 7983, `peer_binding` set); after it, the audio thread forwards DTLS records to it through a bounded ring, so a retransmitted final flight is answered (RFC 6347 §4.2.4) and the peer's `close_notify` or fatal alert is acted on; at call end it sends one `close_notify`. `client-sip-ua/dtls_handler.rs` is deleted and no client crate uses the legacy surface. Evidence is local runs on macOS arm64 only: `client-sip-ua/tests/dtls_driver_loopback.rs`, `dtls_log_records.rs`, `dtls_qa_edge.rs`, `client-core/tests/dtls_srtp_call.rs`, `dtls_call_qa.rs`, `dtls_forward_path.rs`, and two `#[ignore]` interoperability tests (pion/dtls v3.1.5 in both roles; two client media stacks through the SBC relay and Go sidecar); both passed again on 2026-11-29 against pion/dtls v3.1.16 and a sidecar built on it, in local runs on macOS arm64 only. Not shown: a call set up by SIP through `sbc-daemon`, any other peer, Linux (NIST POA&M-339). **Legacy surface:** `session.rs` `DtlsSession::new` still returns `HandshakeFailed` and nothing drives `handshake.rs` over a socket; the former placeholder keying exists only under `cfg(all(test, feature = "test-placeholder-keying"))` (proto-dtls's own unit tests; `compile_error!` without `debug_assertions`); removal is NIST POA&M-337. The SBC terminates DTLS-SRTP through the **Go terminator sidecar** (`sbc-media-core/src/dtls_sidecar.rs`, `media_pipeline.rs` `terminate_leg_dtls` / `start_relay_terminate`), which since 2026-11-17 keeps each association for the whole call; the proto-dtls `start_dtls_handshake`/`complete_dtls_handshake` paths in `media_pipeline.rs` have no callers. sbc-media-core uses proto-dtls only for PEM parsing (`dtls_identity.rs`) and certificate fingerprints.

### RFCs Referenced

| RFC | Title | Status |
|-----|-------|--------|
| **RFC 6347** | DTLS 1.2 | **Implemented for one profile, with documented deviations** (`association.rs`) — record layer and replay window (§4.1), cookie exchange (§4.2.1), fragmentation and reassembly (§4.2.3), timeout and retransmission with the final flight kept 240 s (§4.2.4), CertificateVerify and Finished (§4.2.6), version 0xFEFD. Deviations (deferred handling of plaintext failures during the handshake, 8 s timer cap, no fragmented first ClientHello, early CCS / Finished not buffered, and others) are listed in `docs/RFC_COMPLIANCE_GAPS.md`. An earlier revision of this row cited §4.2.4 for certificate validation; §4.2.4 is timeout and retransmission. **Wired (soft client) since 2026-11-17 (local test runs only)**: driven by `client-sip-ua/src/dtls_driver.rs`; tested over loopback, real UDP sockets, against pion v3.1.5 (again against v3.1.16 on 2026-11-29, local runs) and, through the client, against the SBC sidecar. §4.2.4: the client answers a retransmitted final flight after the handshake (test `lost_final_flight_is_resent_after_the_handoff`) and sends `close_notify` once at call end. SBC: the Go sidecar terminates DTLS and since 2026-11-17 also meets §4.2.4 after key export (`TestRetransmittedFinalClientFlightAnsweredAfterReady`); §4.2.8 (new `ClientHello` on an established 5-tuple) is not supported there |
| **RFC 5763** | DTLS-SRTP Framework | Referenced — `a=setup` handled by sbc-daemon `sdp_dtls.rs`, and in the soft client by `client-sip-ua/src/sdp_dtls.rs` (`Setup`: role from offer/answer, §5; tests `role_table`, `setup_values`). Neither is proto-dtls code. In the soft client the role drives the DTLS handshake since 2026-11-17 (`active` is the DTLS client); the handshake starts at the 200 OK or the ACK, not at a 183 answer (recorded deviation from §5, NIST POA&M-331). In proto-dtls, `DtlsAssociation` implements §5 / §6.7.1 fingerprint verification of the peer's leaf certificate against the set given at construction (tests `client_rejects_server_certificate_with_wrong_fingerprint`, `server_rejects_client_certificate_with_wrong_fingerprint`), used by the soft client since 2026-11-17; the SDP offerer's readiness for an early `ClientHello` (§5) is implemented in the client driver (4-entry stash, test `early_client_hello_is_answered_without_retransmission`). §6.6: a re-INVITE that changes fingerprint, setup or transport address starts no new association (gap, NIST POA&M-327) |
| **RFC 5764** | DTLS-SRTP Key Export | **Full** (crate level) — exporter label, key material layout (§4.2), `use_srtp` extension with `SRTP_AEAD_AES_256_GCM` only, MKI never used (§4.1.3: an offered MKI is ignored by the server role, a non-empty MKI from a server is refused with `illegal_parameter`). The export is the RFC 5705 exporter over the TLS 1.2 PRF with SHA-384, not HKDF. **Wired (soft client) since 2026-11-17 (local test runs only)**: the soft client starts audio with the keys `DtlsAssociation` exports; SBC receives SRTP keys from the sidecar. §5.1.2 demultiplexing is done in the soft client by `client-sip-ua/src/dtls_driver.rs` (handshake) and `client-audio/src/rtp_handler.rs` `classify` (after it), not in this crate. §5.1.2 on the SBC: the association now lives as long as the SRTP session, but when a peer ends it mid-call the SBC keeps relaying SRTP (recorded deviation, NIST POA&M-340) |
| **RFC 5705** | TLS Exporters | Exporter with label `EXTRACTOR-dtls_srtp` and no context, computed by `uc_crypto::tls12::prf_sha384` (the aws-lc module's TLS 1.2 KDF; the module's approved-service indicator does not flag this label, NIST POA&M-332). Wired (soft client) since 2026-11-17 (local test runs only) |
| **RFC 5246** | TLS 1.2 (handshake messages, PRF, alerts) | As used by DTLS 1.2 for the one profile. `unsupported_extension` on an unoffered `ServerHello` extension (§7.4.1.4). Deviation from §7.2.2: failures seen in plaintext during the handshake are deferred by up to one retransmission interval (NIST POA&M-334). Wired (soft client) since 2026-11-17 (local test runs only) |
| **RFC 8422** / **RFC 5289** | ECC for TLS; ECDHE-ECDSA AES-256-GCM-SHA384 | secp384r1 named curve and uncompressed points only; suite 0xC02C only. Library-only |
| **RFC 5746** | Renegotiation Indication | Extension / SCSV exchanged; renegotiation itself is not supported. Library-only |
| **RFC 8844** | Unknown Key-Share Attacks on DTLS-SRTP | **Not implemented** (NIST POA&M-333) |
| **RFC 5288** | AES-GCM for TLS | Nonce construction for record encryption; sealing through `uc_crypto::tls12::Tls12GcmSealer` (the module's TLS 1.2 GCM construction, which refuses a non-increasing explicit nonce). Wired (soft client) since 2026-11-17 (local test runs only) |
| **RFC 4572** / **RFC 8122** | Fingerprint Attribute | Certificate fingerprint module, SHA-384 / SHA-512 only. **Wired (sbc-media-core `dtls_identity.rs`, sbc-daemon `sdp_dtls.rs`; soft client)**. Soft client (fix/client-srtp-b2): generates its `sha-384` fingerprint (`client-sip-ua/src/dtls_identity.rs`) and parses remote ones with `from_sdp_strict` (strict `XX:XX` grammar, exact digest length, at most 256 bytes; tests `strict_parse_round_trip_and_case`, `strict_parse_rejects_bad_input`). `sha-256` is refused, a deliberate CNSA 2.0 deviation from RFC 8122 §5 interoperability. SBC call legs (local macOS run, 2026-11-17): `proto-b2bua/src/media_policy.rs` keeps only `sha-384` / `sha-512` `a=fingerprint` lines of the matching length on every crossing offer and answer and refuses a body whose active DTLS m-line keeps none, whatever `media.srtp.required` says (same deviation; tests `only_unaccepted_hash_is_refused`, `sha512_fingerprint_is_accepted`, `sha256_only_fingerprint_offer_is_refused`). `verify_any` (RFC 8122 §5: match any one of the signalled fingerprints; an empty set never matches; test `verify_any_matches_one_of_set`) is called only by the legacy surface; `DtlsAssociation` verifies the peer's leaf certificate against the fingerprint set itself, and since 2026-11-17 the soft client runs it with the fingerprints of the dialog's SDP (tests `fingerprint_mismatch_fails_closed_in_both_roles`, `fingerprint_mismatch_ends_the_call_and_is_never_connected`) |
| **RFC 7627** | Extended Master Secret | Mandatory in `DtlsAssociation`, both roles; a peer without it fails the handshake (stricter than the RFC, which lets it be negotiated). The `config.rs` option belongs to the legacy surface. Wired (soft client) since 2026-11-17 (local test runs only). The SBC Go sidecar requires it as well since 2026-11-16 |
| **RFC 7714** | AES-GCM Cipher Suite | `SRTP_AEAD_AES_256_GCM` is the only `use_srtp` profile offered or accepted. Wired (soft client) since 2026-11-17 (local test runs only) |

### Key Files
- `src/lib.rs` — cipher suites, SRTP profile negotiation (RFC 5764)
- `src/association.rs` — `DtlsAssociation`: the DTLS 1.2 handshake state machine (sans-I/O, both roles); module doc states the profile, the driver contract and POA&M-332, -333, -334
- `src/record.rs` — record format per §4.1, replay protection, nonce per RFC 5288; `AssociationRecordLayer` for the association, legacy `RecordLayer` unchanged
- `src/reassembly.rs` — handshake fragment reassembly with bounds (§4.2.3)
- `src/flight.rs` — flight fragmentation to the MTU, retransmission timer (§4.2.4)
- `src/key_schedule.rs` — transcript, extended master secret, key block, `verify_data`, exporter, cookie
- `src/spki.rs` — strict DER walk to the P-384 public key of the peer certificate
- `src/wire/` — bounds-checked codecs for handshake messages, extensions and alerts
- `src/handshake.rs` — legacy handshake message code, deprecated, driven by nothing
- `src/srtp_export.rs` — RFC 5764 §4.2 key export, RFC 5705 exporter (TLS 1.2 PRF via `uc-crypto`)
- `src/verify.rs` — legacy certificate, Finished and ServerKeyExchange helpers, deprecated
- `src/fingerprint.rs` — RFC 4572 / RFC 8122 certificate fingerprints (`from_sdp_strict`, `verify_any`)
- `src/session.rs` — DTLS session; `DtlsSession::new` fails closed (no handshake; legacy, removal is NIST POA&M-337); test-only placeholder keying
- `src/connection.rs` — legacy connection wrapper over `DtlsSession` (no handshake; not yet deprecated)
- `src/config.rs` — extended master secret (RFC 7627); PEM loading reused by sbc-media-core

---

## 9. proto-transaction — SIP Transaction Layer

**Primary Standard:** RFC 3261 §17

### RFCs Referenced

| RFC | Title | Status |
|-----|-------|--------|
| **RFC 3261** | SIP Transactions | **Full** — client INVITE (§17.1.1), client non-INVITE (§17.1.2), server INVITE (§17.2.1), server non-INVITE (§17.2.2), transaction matching (§17.1.3), branch magic cookie, Timer T1/T2/T4, 2xx bypass for server INVITE. **Wired (sbc-daemon `sip_stack.rs`: `ServerInviteTransaction`/`ServerNonInviteTransaction`/`ClientInviteTransaction`/`ClientNonInviteTransaction`, `TransactionKey`, timers driven by `poll_timers`; soft client `registration.rs`/`call_agent.rs`)** |
| **RFC 3262** | 100rel / PRACK | **Full** — RSeq/RAck headers, reliable provisional tracking, random initial RSeq (1 to 2^31). **Library-only** — no binary uses the library's PRACK support; sbc-daemon relays in-dialog PRACK with its own RAck mapping (POA&M-182) and returns 405 out of dialog |
| **RFC 3311** | UPDATE | Non-INVITE transaction machine reuse. **Wired (sbc-daemon)** — `handle_update` opens server/client non-INVITE transactions and relays |
| **RFC 4028** | Session Timers | UPDATE for session timer refresh. **Wired (sbc-daemon, header relay only)** — see §1/§10 |

### Key Files
- `src/lib.rs` — T1 (500ms), T2 (4s), T4 (5s), TransactionKey, branch magic cookie
- `src/client.rs` — client INVITE (§17.1.1), client non-INVITE (§17.1.2), Timer E capping at T2
- `src/server.rs` — server INVITE (§17.2.1), server non-INVITE (§17.2.2), 2xx bypass
- `src/prack.rs` — RFC 3262 100rel, RSeq/RAck, reliable provisional tracking (library-only)

---

## 10. proto-dialog — SIP Dialog Layer

**Primary Standard:** RFC 3261 §12

**Wiring note:** proto-dialog is effectively unused by shipped binaries. sbc-daemon imports `Dialog`/`DialogId` and holds a `DialogStore`, but never populates it (call state lives in the daemon's own call-correlation maps); the soft client's `dialog: Option<Dialog>` is always `None`. Only `refer::ReferRequest`/`ReferStatus` are used (soft client).

### RFCs Referenced

| RFC | Title | Status |
|-----|-------|--------|
| **RFC 3261** | SIP Dialogs (§12) | **Full** — dialog ID (Call-ID + local/remote tags), state machine. **Library-only** — daemon `DialogStore` never populated; client dialog field never set |
| **RFC 3515** | REFER | **Full** — transfer status, subscription state. **Wired (soft client only)** — `call_agent.rs` `ReferRequest`/`ReferStatus`/sipfrag parsing; daemon does not relay REFER. sbc-daemon relays in-dialog NOTIFY with `message/sipfrag` and reduces the body to its start line toward hidden legs, failing closed on internal Request-URI host, non-identity CTE, >8 KiB, non-UTF-8 or malformed start line (POA&M-251; tests `sipfrag_notify_reduced_to_status_line`, `sipfrag_notify_fails_closed`, `scrub_sipfrag_cases`) |
| **RFC 3680** | Registration Event Package | Event package entry. Library-only |
| **RFC 3842** | Message Waiting Indication | Event package entry. Library-only |
| **RFC 3856** | Presence Event Package | Event package entry. Library-only |
| **RFC 3857** | Watcher Information | Event package entry. Library-only |
| **RFC 4028** | Session Timers | **Full** — timer tracking, refresh at expires/2 (§5), 422 handling (§8.1.1), Min-SE negotiation. **Library-only** — `session_timer.rs` unused; sbc-daemon only relays Session-Expires/Min-SE/`Require: timer` headers (`sip_stack.rs`) and has no 422 handling |
| **RFC 4235** | Dialog Event Package | Event package entry. Library-only |
| **RFC 4538** | Media Authorization | Event package entry. Library-only |
| **RFC 4575** | Conference Event Package | Event package entry. Library-only |
| **RFC 4730** | KPML | Event package entry. Library-only |
| **RFC 5070** | Consent Event Package | Event package entry. Library-only |
| **RFC 5359** | Line Event Package | Event package entry. Library-only |
| **RFC 5362** | Resource Lists Event Package | Event package entry. Library-only |
| **RFC 5373** | Call Completion | Event package entry. Library-only |
| **RFC 5628** | Media Description Changes | Event package entry. Library-only |
| **RFC 5875** | XCAP Diff Event | Event package entry. Library-only |
| **RFC 6035** | VoIP Metrics (vq-rtcpxr) | Event package entry. Library-only |
| **RFC 6446** | Session Recording | Event package entry. Library-only |
| **RFC 6665** | SIP Events | **Full** — subscription states, termination reasons, IANA event package validation (§7.2). **Library-only** — `subscription.rs` unused; daemon 405s SUBSCRIBE and out-of-dialog NOTIFY (in-dialog NOTIFY is relayed); client reads Subscription-State header as a string on REFER NOTIFY |
| **RFC 6910** | Auto-Configuration | Event package entry. Library-only |
| **RFC 7614** | Location Conveyance | Event package entry. Library-only |
| **RFC 7840** | Multiple Phone Numbers | Event package entry. Library-only |
| **RFC 8068** | Pending Additions | Event package entry. Library-only |

### Key Files
- `src/lib.rs` — session expires defaults per RFC 4028
- `src/dialog.rs` — dialog state, dialog ID per §12 (library-only)
- `src/session_timer.rs` — RFC 4028 full implementation (library-only)
- `src/refer.rs` — RFC 3515 REFER transfer handling (wired: soft client)
- `src/subscription.rs` — RFC 6665 event framework, 30+ IANA event packages (library-only)
- `src/forking.rs` — RFC 3261 §12.2.2 dialog forking (library-only)

---

## 11. proto-b2bua — Back-to-Back User Agent

**Primary Standard:** RFC 7092

### RFCs Referenced

| RFC | Title | Status |
|-----|-------|--------|
| **RFC 7092** | B2BUA Taxonomy | **Full** — mode definitions (§3), SDP rewriting. **Wired (sbc-daemon `sip_stack.rs`: `SdpRewriter::new(B2buaMode::MediaRelay)`, `extract_media_address`, `MediaAddress`, `Call`/`CallConfig`/`CallId`)** |
| **RFC 5853** | SBC Requirements | Referenced |
| **RFC 3960** | Early Media (183) | **Full** — early media handling module. **Library-only** — `early_media.rs` (`EarlyMediaHandler`/`EarlyMediaSession`) has no call sites; sbc-daemon rewrites 183-with-SDP natively in its response path (`sip_stack.rs`) |
| **RFC 3261** | SIP Core | Referenced |
| **RFC 3264** | Offer/Answer | Hold signaling via direction — daemon relays re-INVITE SDP opaquely. §8: `rewrite_connection_and_port` now preserves port 0 on declined m-lines (previously re-enabled them; test `test_port_zero_preserved`). Single anchored stream selection `select_anchored_stream` / `SdpRewriter::rewrite_with_selection` declines extra active streams in place when an image m-line is involved (tests `test_selection`, `test_selection_two_images_and_hostile`); general multi-stream anchoring is POA&M-293. §5.1, §6, §8.2: a stream whose peer is reached through a URI is declined with port 0, because the relay cannot carry it: a transport with an `MSRP` (RFC 4975), `WS` or `WSS` (RFC 8124) component, or `a=path` / `a=websocket-uri`. A body with no other active stream is refused (`SdpRewriteError::NoRelayableStream`; daemon: 488 with `Warning` 302 for an offer, end of the call for an answer). `TCP/BFCP` and `TCP/TLS/BFCP` are not affected. Tests `stream_with_its_own_uri_is_declined_in_place`, `body_without_a_stream_to_relay_is_refused` (`tests/sdp_agreement.rs`). **Wired (sbc-daemon)** |
| **RFC 3362 / T.38 Annex D** | T.38 SDP | `rewrite_t38_attributes` clamps Annex D attributes and keeps the text of other lines; line ends become CRLF and type letters lower case (test `test_rewrite_t38_attributes`). **Wired (sbc-daemon)** |
| **RFC 8866 §5, §5.7, §5.14** (obsoletes RFC 4566) | SDP Format | One line tokenizer (`sdp_line.rs`) for the media policy and the rewriter. Refused: whitespace before a type letter or its `=`, an m-line without media, numeric port, protocol and one format, a NUL, a bare CR. Accepted and written in canonical form: LF line ends, repeated blanks or tabs between fields, upper-case `C=` and `A=`. An anchored rewrite replaces every `c=` line and active m-line port or fails; `extract_media_address` takes address and port from one media section, with the session-level `c=` as fallback. Tests `malformed_lines_are_refused_by_policy_and_rewriter`, `accepted_variants_are_rewritten_in_canonical_form`, `accepted_bodies_are_anchored_completely`, `media_address_and_port_come_from_one_section`. **Wired (sbc-daemon)** |
| **RFC 5939, RFC 6064, RFC 3407** | SDP capability negotiation and declaration | **Not supported by design.** `a=acap` and `a=alt` are dropped from every anchored body, and `a=cpar` / `a=cparmin` / `a=cparmax` unless they hold a `b=` line or a harmless attribute such as a T.38 parameter. `a=tcap` and `a=pcfg` are kept; a potential configuration that names a missing capability is not valid (RFC 5939 §3.6.2), so the actual configuration applies. SRTP offered only this way is therefore not negotiated; sbc-daemon logs a warning. Tests `wrapped_keying_is_counted_and_does_not_cross`, `srtp_capabilities_do_not_cross`. **Wired (sbc-daemon)** |
| **RFC 8839, RFC 3605, RFC 6128, RFC 6284, RFC 6947, RFC 7006, RFC 4570** | Transport address attributes | Dropped from every anchored body: `a=ice-*`, `a=candidate`, `a=remote-candidates`, `a=end-of-candidates`, `a=rtcp`, `a=multicast-rtcp`, `a=portmapping-req`, `a=altc`, `a=ccap`, `a=source-filter`, and `a=visited-realm` / `a=secondary-realm` (3GPP TS 24.229). The relay is not an ICE agent (NIST POA&M-480). Tests `test_anchored_rewrite_strips_ice_and_rtcp_address`, `accepted_bodies_are_anchored_completely`. **Wired (sbc-daemon)** |
| **RFC 4568 §6.3, §7.1.2, §8, §9.1; RFC 4567; RFC 7714 §14.1; RFC 8122 §5; RFC 5764 §8; RFC 8841 §4** | Call-leg media security policy | `media_policy.rs` `apply_media_security` (pure; no I/O, no cryptography): SDES keys cross only between two confidential (TLS) hops; only `AEAD_AES_256_GCM` with one 44-octet inline key; offers stripped, answers checked for exactly one acceptable line; `a=key-mgmt` not supported; terminate mode strips every `a=crypto`. DTLS m-lines keep only `sha-384` / `sha-512` fingerprints and are refused with none left (deviation from RFC 8122 §5, which allows `sha-256`). `require_srtp` (`media.srtp.required`): every active m-line other than `m=image ... udptl` must be DTLS-keyed (`UDP/TLS/RTP/SAVP(F)`, `TCP/DTLS/RTP/SAVP(F)`, `TCP/TLS/RTP/SAVP(F)`, `UDP/DTLS/SCTP`, `TCP/DTLS/SCTP`) or SDES-keyed `RTP/SAVP(F)`; one failing m-line refuses the body (NIST POA&M-353). The DTLS-SRTP `use_srtp` profile is negotiated by the endpoints in passthrough and not checked here. `declined_answer` builds an answer that declines every stream (RFC 3264 §6). Hop by hop only (NIST POA&M-348). Tests `tests/media_policy_tests.rs`, `tests/media_policy_props.rs`, `tests/media_policy_fingerprint.rs`, `tests/media_policy_required.rs`, unit tests in `media_policy.rs`. **Wired (sbc-daemon `sip_stack/media_security.rs`)**, local macOS run, 2026-11-17 |

### Key Files
- `src/lib.rs` — B2BUA types per RFC 7092 §3
- `src/mode.rs` — mode-specific behavior per RFC 7092
- `src/sdp_line.rs` — the one SDP line tokenizer, used by the policy and the rewriter (RFC 8866 §5) (wired: sbc-daemon)
- `src/sdp_rewrite.rs` — SDP rewriting for media anchoring per RFC 7092 (wired: sbc-daemon)
- `src/early_media.rs` — RFC 3960 early media handling (library-only)
- `src/media_policy.rs` — call-leg media security policy: SDES keying (RFC 4568 §8), DTLS fingerprint hash (RFC 8122 §5), required SRTP (wired: sbc-daemon)

---

## 12. proto-registrar — SIP Registrar

**Primary Standard:** RFC 3261 §10

### RFCs Referenced

| RFC | Title | Status |
|-----|-------|--------|
| **RFC 3261** | SIP Registrar (§10) | **Full** — binding management, 200 OK response format (§10.3), authentication (§22), Contact formatting, Date header. `Contact: *` with another contact or without `Expires: 0` gets 400 and changes nothing (§10.2.2, §10.3 step 6; test `invalid_wildcard_is_refused_and_changes_nothing`). Local limit: 64 contacts per REGISTER, 400 above (test `more_contacts_than_the_limit_are_refused_with_400`). Open §10.3 gaps: `docs/RFC_COMPLIANCE_GAPS.md` (NIST POA&M-9). **Wired (sbc-daemon `sip_stack.rs` `handle_register` → `AuthenticatedRegistrar::process_register`, `LocationService`/`AsyncLocationService`, `Binding`)** |
| **RFC 5626** | SIP Outbound — instance-id / reg-id binding parameters, CRLF keepalive absorption (§3.5.1) | **Full**. **Wired (sbc-daemon)** — `+sip.instance`/`reg-id` parsed into `ContactInfo` and echoed in Contact; the stream framer (`stream_framer.rs`) absorbs double-CRLF pings and `server.rs` answers them, subject to the per-source rate limit (§5.4 deviation, POA&M-447)¹. Not supported by the daemon: STUN keep-alive on the SIP UDP listener, and the `outbound` option tag in REGISTER responses. The daemon's own flow index (`stir_binding.rs`, keyed by the received source) gates INVITE source admission (SR-04, NIST POA&M-398), so a UDP UA keeps its flow only by its own NAT keep-alives or re-registration |
| **RFC 5626** | SIP Outbound — flow state machine, §5.2 flow manager, flow maintenance | **Full**. **Library-only** — `outbound.rs` (`OutboundFlowManager`, `Flow`, `FlowState`, `FlowToken`) has no call sites |
| **RFC 5627** | GRUU | **Full** — public/temp GRUU generation, proxy routing (§5.1), multi-flow handling. **Library-only** — `gruu.rs` (`GruuService`) unused; daemon REGISTER 200 carries no pub-gruu/temp-gruu |
| **RFC 3327** | Path Header | **Full** — path storage and routing. **Library-only** — registrar `path` field never populated by the daemon |
| **RFC 3608** | Service-Route | Header in response. Library-only — daemon emits none |
| **RFC 2617** | Digest Auth | Nonce lifecycle management. `AuthenticatedRegistrar` is used by sbc-daemon only as the fail-closed fallback when the daemon digest verifier cannot be set up; its credential lookup then knows no user (there is no password lookup). The live REGISTER digest path is proto-sip `DigestVerifier` with HA1 values from the `[digest_auth]` credentials file |
| **RFC 7616** | Digest Auth (server side) | **Partial** (POA&M-230) — `authentication.rs` `Authenticator::authenticate` enforces realm, the configured algorithm (default SHA-256), offered qop with cnonce and nc, opaque echo, and digest-uri equal to the Request-URI (§19.1.4 `SipUri::equivalent`); nc is committed only after the response matches; `AuthCredentials::parse` rejects unknown or `-sess` algorithms and unknown qop (client re-challenged) instead of mapping them to MD5; the nonce table is bounded (65,536, oldest evicted, O(1)); with qop disabled a nonce is single-use. Tests `algorithm_downgrade_rejected`, `qop_mismatch_rejected`, `uri_mismatch_rejected_equivalent_accepted`, `bad_response_does_not_consume_nc`, `opaque_must_echo`, `unknown_algorithm_or_qop_is_malformed`, `realm_mismatch_rejected_before_response_check`, `full_table_evicts_oldest_in_order_and_stays_bounded`, `nonce_without_qop_is_single_use`, `digest_response_matches_rfc7616_sha256_vector`. **Gap:** sbc-daemon does not pass the Request-URI (`RegisterRequest::with_request_uri`), so the digest-uri check is skipped on the live path (`// POAM:`, NIST POA&M-233); this is no longer the daemon digest path: when `require_auth` is set, sbc-daemon verifies with `proto_sip::DigestVerifier` and runs the registrar with `require_auth = false` (the registrar enforces digest only if verifier setup fails); no configuration path sets `require_auth` today (POA&M-270) |

¹ Status stays Full for binding parameters; the server-side pong is Partial (see RFC_COMPLIANCE_GAPS.md).

### Key Files
- `src/lib.rs` — default expiration (3600s per RFC 3261), auth module
- `src/registrar.rs` — registration processing per §10.3, Contact formatting, Date header
- `src/binding.rs` — binding state, instance-id/reg-id per RFC 5626, Path per RFC 3327
- `src/location.rs` — location service, instance-id lookup, eviction of expired bindings
- `src/async_location.rs` — async location service with RFC 5626 support (wired: sbc-daemon cluster mode)
- `src/outbound.rs` — RFC 5626 §5.2 flow maintenance, keepalive (CRLF per §3.5.1) (library-only)
- `src/gruu.rs` — RFC 5627 GRUU generation and proxy routing (§5.1) (library-only)
- `src/authentication.rs` — RFC 3261 §22 / RFC 2617 / RFC 7616 digest auth
- `src/bearer.rs` — RFC 8898 bearer auth (wired: sbc-daemon `server.rs` with proto-jwt)

---

## 13. proto-stir-shaken — Caller ID Verification

**Primary Standard:** RFC 8224/8225/8226

**Wiring note:** **Wired (sbc-daemon), off by default.** `sbc-daemon` (`src/stir.rs`, `src/sip_stack.rs`) and `uc-sti` use proto-stir-shaken to sign B-leg INVITEs toward `sign = true` trunks and verify Identity on `verify = true` trunks. The crate itself is pure and synchronous; certificate fetch/cache/anchors/signing key live in `uc-sti`, ES256 and X.509 in `uc-crypto` (`interop::ecdsa_p256`, `x509`).

### RFCs Referenced

| RFC | Title | Status |
|-----|-------|--------|
| **RFC 8224** | Authenticated Identity Management | **Partial — Wired (sbc-daemon)**. Identity header parse/generate with `info`, `alg`, `ppt` (`identity.rs`; 4 KiB, 16 params); verification service with 428/436/437/438 and 403 Stale Date (`verification.rs` `FailureReason::sip_code`, tests `codes`, `qa_stir_stale_iat_rejected_403_stale_date`); authentication service sets `Date` to match `iat` (`sbc-daemon/src/stir.rs` `sign_outbound`). TN canonicalisation §8.3 strips separators and `+`, but non-E.164 numbers are not converted by local policy (RFC-004, POA&M-44). The verifier compares `orig` with one number, the one the request asserts: from the P-Asserted-Identity values the first with a leading `+` (tel or SIP), else the first other tel URI or `user=phone`, else the first with only digits; the From only when no P-Asserted-Identity value is a number. One unreadable value means no asserted caller, and verification does not pass (§6.2, §8.1; RFC 3325 §9.1; POA&M-45 closed; tests `only_the_asserted_identity_is_compared`, `global_number_of_a_two_value_set_is_verified`). No replay cache (POA&M-43). Inbound trunk verify/strip settings are looked up by the trunk matched at admission (source IP and configured `protocol`, `stir.rs` `trunk_by_source`, SR-04); two trunks of one group on one key take the most restrictive settings, and on a miss the same group's entries on the same address are used (verify if any verifies, Identity always stripped on a fallback hit), never another group's (tests `inbound_miss_falls_back_within_group_only`, `stir_settings_survive_api_resync_of_protocol`, `inbound_two_groups_on_one_host_keep_their_policy`, `inbound_same_key_in_one_group_takes_most_restrictive`, `stir_settings_follow_resolved_trunk_key_end_to_end`). |
| **RFC 8225** | PASSporT | **Partial — Wired (sbc-daemon)**. Compact form, deterministic §9 JSON, strict decode (duplicate members, `alg=none`, `crit`, `typ` rejected) (`passport.rs`, tests `sign_decode_roundtrip`, `malformed_cases`, proptests). ES256 only for `ppt=shaken` (CNSA exception POA&M-27); ES384 rejected (POA&M-32). |
| **RFC 8226** | Secure Telephone Identity Credentials | **Partial — Wired (sbc-daemon)**. TNAuthList extracted and scope-checked for TN/range (`uc-crypto/src/x509.rs`, test `tn_auth_list_parse_and_scope`); SPC scope not checked against TN ownership (POA&M-30); no CRL/OCSP (POA&M-28). |
| **RFC 8588** | SHAKEN PASSporT extension | **Wired (sbc-daemon)**. `attest` A/B/C and `origid` (required on decode); attestation policy in `uc-sti/src/policy.rs` (test `matrix`). Registered-endpoint A requires the INVITE on the same TCP/TLS connection as the REGISTER, following RFC 5626 §3.1/§5.2 flow semantics (`ConnId`, unbound on close; `sbc-daemon/src/stir_binding.rs`, tests `poam36_*`); the same flow index gates INVITE source admission (SR-04); not bound to the TLS peer certificate (POA&M-70). |
| **RFC 8946** | `div` PASSporT | **Missing.** `ppt=div` is ignored, not verified (test `div_is_ignored`). |
| ATIS-1000074 | SHAKEN | **Partial — Wired (sbc-daemon)**. `info` must equal `x5u`; `verstat` placed on PAI, else From (`apply_verstat`, test `verstat_rewrite`); `TN-Validation-Passed` only on a value that carries the covered number, never on the SBC's own From (tests `passed_verstat_is_only_on_the_covered_number`, `registered_phone_sees_no_passed_verstat_on_the_sbc_from`). |

### Key Files
- `src/canon.rs` — TN canonicalisation (RFC 8224 §8.3)
- `src/jws.rs` — base64url and compact JWS split (4 KiB cap)
- `src/passport.rs` — PASSporT per RFC 8225 / RFC 8588
- `src/identity.rs` — Identity header per RFC 8224
- `src/verification.rs` — verifier, failure reasons and SIP codes, verstat

---

## Cross-Cutting Findings

### Strengths
1. **Excellent RFC citation density** — nearly every public function/struct cites the specific RFC section
2. **CNSA 2.0 consistency** — all crypto crates (SRTP, DTLS, STUN) use AES-256-GCM + SHA-384, documented deviations
3. **Zero `TODO`/`FIXME` for standards gaps** — no deferred compliance work found
4. **Comprehensive test coverage** — all crates have `#[cfg(test)]` modules exercising standards-specific behavior

### Wiring Gaps (crate capability not reached by any shipped binary)
- **proto-sdp**, **proto-turn** — entire crates library-only (proto-stir-shaken is now wired in sbc-daemon)
- **proto-dialog** — only `refer.rs` reaches a binary (soft client); dialog store, session timer, subscriptions, forking unused
- **proto-ice** — soft client only (checks, nomination; STUN via settings); the SBC does not run ICE; RFC 7675 consent and §10 keepalives unused
- **proto-dtls** — `DtlsAssociation` (the handshake added 2026-11-16) is run by the soft client since 2026-11-17 (`client-sip-ua/src/dtls_driver.rs`; local test runs only); no SBC binary uses it: SBC DTLS termination is the Go sidecar. The legacy `DtlsConnection` / `DtlsSession` surface performs no handshake and is used by no client crate (NIST POA&M-337). `fingerprint.rs` and PEM loading are also on shipped paths
- **proto-sip** proxy/routing/redirect/options modules, Path header; **proto-transaction** PRACK; **proto-registrar** GRUU/Path/Service-Route/flow manager; **proto-b2bua** early-media module; **proto-rtp** translator/mixer/scheduler/collision detector
- **sbc-daemon** handles REGISTER/INVITE/ACK/BYE/CANCEL/OPTIONS/UPDATE and relays PRACK, INFO, MESSAGE and NOTIFY in dialog only (with its own code, not the proto-dialog/proto-transaction modules); REFER, SUBSCRIBE and PUBLISH, and out-of-dialog PRACK/INFO/MESSAGE/NOTIFY, receive 405

### Intentional Deviations (All Documented)

| Crate | RFC Standard | Deviation | Reason |
|-------|-------------|-----------|--------|
| proto-srtp | RFC 3711 KDF (SHA-1) | HKDF-SHA384 | CNSA 2.0 |
| proto-srtp | RFC 3711 cipher | Only AES-256-GCM | CNSA 2.0 |
| proto-stun | RFC 5389 (MD5 long-term key derivation) | SHA-384 (library-only, not interoperable) | CNSA 2.0 |
| proto-stun | RFC 4013 SASLprep | Simplified | Noted in comments |
| proto-b2bua | RFC 4568 crypto suites (any registered suite) | Only `AEAD_AES_256_GCM` SDES is relayed; other suites are stripped from offers and refused in answers; answer tags are not cross-checked against the offer | CNSA 2.0 |

### Potential Improvements
1. **proto-rtp**: Mixer/translator reception reports have `jitter`, `last_sr`, `delay_since_last_sr` hardcoded to 0 — would need per-source JitterCalculator and SR timestamp tracking
2. **proto-stun**: SASLprep (RFC 4013) is simplified — full compliance noted as incomplete in comments

### CDR syslog sink (not a proto-* crate)

`uc-cdr` hand-formats the CDR syslog output. It does not use `uc-syslog` (see below). The format is RFC 5424: PRI = facility * 8 + 6 (informational), VERSION `1`, an RFC 3339 UTC timestamp with milliseconds and `Z`, the sanitised hostname (`node_id`), APP-NAME `usg-sbc`, PROCID `-`, MSGID `CDR`, STRUCTURED-DATA as NILVALUE `-`, and MSG as the UTF-8 BOM (§6.4) followed by the record's canonical JSON. Framing is RFC 6587 octet counting; the count includes the 3 BOM octets. The transport is RFC 5425 over TLS 1.3 only (`uc_transport::tls::create_client_config`). Cipher suites and key-exchange groups are not restricted, so the suite is not CNSA 2.0 enforced (NIST POA&M-26). Gap: RFC 5425 §4.2 mutual authentication is absent because no client certificate is sent (NIST POA&M-15). Tests: `syslog_octet_counted_rfc5424`, `syslog_sink_octet_counted_frames_via_fake_connector`. No test performs a TLS handshake.

### uc-syslog (library-only, not a proto-* crate)

`uc-syslog` is not called by any shipped binary (NIST POA&M-245). Since 2026-11-07 it has an RFC 5425 transport (`SyslogTransport::Tls`): CNSA client config (`cnsa_provider()`, TLS 1.3 by default), server authenticated against `ca_file` and `server_name`, optional client certificate (§4.2), RFC 6587 / RFC 5425 §4.3 octet counting, close_notify via `SyslogForwarder::close()`, default port 6514, TLS with BSD (RFC 3164) format refused. Status: **Partial**. Gaps: no §5.2.2 end-entity fingerprint matching (SHA-1 mandatory-to-implement conflicts with CNSA 2.0; workaround: put the self-signed collector certificate in `ca_file`); RFC 5424 §6.2 header fields (HOSTNAME, APP-NAME, PROCID, MSGID) are not checked for PRINTUSASCII, length or NILVALUE; at-least-once delivery on reconnect; no buffering when the collector is down. UDP and plain TCP (LF framing) remain. Tests: `tls_delivers_octet_counted_frames`, `untrusted_server_cert_rejected`, `wrong_server_name_rejected`, `tls_with_bsd_format_rejected`, `drop_without_close_is_truncation`, `tls_octet_counted_framing`.

### uc-siprec (wired via sbc-daemon since SIPREC phase 3; not a proto-* crate)

Since SIPREC phase 3 (2026-11-09) `sbc-daemon` calls `uc-siprec` to record calls as an RFC 7866 session recording client, off by default (`[recording]`). The daemon side is in `sbc-daemon/src/recording.rs` and `sip_stack/recording_session.rs`; the media fork is `sbc-media-core/src/recording_fork.rs`. Conformance is shown by tests against a fake SRS played by the test; no interoperability run against a real SRS has been made. Gap table: `docs/RFC_COMPLIANCE_GAPS.md` "SIPREC session recording client". Open items: POA&M-300, -301, -303, -304, -305, -307, -308 (POA&M-302, -306 and -309 are closed).

- **RFC 7865 (Partial, wired):** `metadata.rs` `to_rfc7865_xml` writes a complete snapshot (`datamode` complete, §5.1.2) in namespace `urn:ietf:params:xml:ns:recording:1` with element groups in the §9 `xs:sequence` order (session, participant, stream, sessionrecordingassoc, participantsessionassoc, participantstreamassoc). IDs are base64 of 128-bit version 4 UUIDs (§6.10). All caller strings are escaped and XML-illegal code points are rejected (`xml.rs`). Tests: `test_rfc7865_golden` (fixture `tests/fixtures/rfc7865_basic.xml`), `test_rfc7865_ids_are_random_base64`, `test_rfc7865_escapes_display_name_and_aor`, `tests/rfc7865_schema.rs`, `tests/hostile_metadata.rs`. Not done: no XSD validation in tests or CI; IDs are not stable across serializations, so partial updates are not possible and no metadata update is sent after the RS INVITE (POA&M-305, RFC-004); `xml:lang` on `name` not emitted (MAY, RFC-005).
- **RFC 7866 (Partial, wired):** `src_request.rs` `build_rs_offer` builds the RS INVITE body: multipart/mixed (RFC 2046 §5.1.1 boundary checked absent from both parts), `application/rs-metadata+xml` part with `Content-Disposition: recording-session` (§9.1), `a=label` per m-line and forced `a=sendonly` (§7.1.1), `a=rtcp-mux` (RFC 5761); `SrcHeaders` supplies `Require: siprec` and `Contact: <uri>;+sip.src` values (§6.1.1). Every RS m-line is forced to `RTP/SAVP` with one SDES `a=crypto:1 AEAD_AES_256_GCM inline:` line per stream from `SdesKey` (uc-crypto CSPRNG, zeroized, redacted `Debug`; RFC 4568 / RFC 7714; §12.2); existing crypto lines are replaced, a key-count mismatch is an error, and `RsInviteParts.body` is zeroized with a redacting `Debug`. `rs_answer.rs` `parse_rs_answer` validates the SRS answer (every stream accepted, `RTP/SAVP`, one `a=crypto` tag 1 `AEAD_AES_256_GCM`, `recvonly` per §7.2, unicast non-loopback address) and `has_recordpref_never` detects the `a=recordpref:off` opt-out (§7.1.3, ABNF §7.3.2; `never` accepted as a non-standard alias; media level overrides session level for the first active audio m-line). Tests: `builds_multipart_with_labels_and_disposition`, `forces_sendonly_direction`, `rejects_stream_count_mismatch`, `multipart_boundary_never_collides_with_hostile_content`, `offer_is_srtp_with_one_sdes_line_per_stream`, `rejects_key_count_mismatch`, `generated_keys_are_distinct_and_carried_inline`, `rs_invite_parts_debug_does_not_leak_key`, `sdes_key_debug_is_redacted_and_split`, `accepts_good_answer`, `recordpref_values`, `recordpref_media_level_overrides_session_level`, `tests/hostile_rs_answer.rs`. Not done: RTCP toward the SRS (§8.1.1, §8.1.5.1; POA&M-301), recording indication `a=record` (§7.1.2; POA&M-303), metadata updates (§9.1; POA&M-305), SRS-initiated requests and snapshot requests (§6.2; refused with 488 / 405; POA&M-308), an SRS answer with `a=inactive` (refused; POA&M-308), RS liveness (POA&M-300), NAPTR / SRV for the SRS (RFC 3263; POA&M-304). Deviation: TLS 1.3 only toward the SRS (§12.1).

### Complete RFC Index

"Shipped in" names the binary with a call site; "library" means no shipped binary calls it. "soft client" = `client-*` crates (Tauri/FFI client).

| RFC | Title | Crate(s) | Shipped in |
|-----|-------|----------|------------|
| RFC 2365 | Administratively Scoped IP Multicast | proto-sdp | library |
| RFC 2617 | HTTP Digest Authentication | proto-sip, proto-registrar | sbc-daemon, soft client |
| RFC 3261 | SIP | proto-sip, proto-transaction, proto-dialog, proto-registrar, proto-b2bua | sbc-daemon, soft client (message layer, transactions, registrar); dialog layer, proxy/routing/redirect/options: library |
| RFC 3262 | 100rel / PRACK | proto-transaction | library |
| RFC 3263 | Locating SIP Servers | proto-sip, uc-dns | soft client (uc-dns system-conf resolver; partial, no DNSSEC) |
| RFC 2782 | DNS SRV | uc-dns | soft client (weighted random order) |
| RFC 3264 | Offer/Answer Model with SDP | proto-sdp, proto-b2bua | library (daemon relays SDP opaquely; its CDR code reads the answer and skips port-0 `m=audio` per §6, see docs/SDP_RFC_Compliance.md) |
| RFC 3311 | UPDATE Method | proto-sip, proto-transaction | sbc-daemon |
| RFC 3323 | Privacy Mechanism for SIP | proto-sip | sbc-daemon (topology hiding, `Privacy` service on initial INVITE) |
| RFC 3325 | P-Asserted-Identity | proto-sip | sbc-daemon (topology hider, inbound sanitizing per `trust_domain`); RPID→PAI: library |
| RFC 3326 | Reason Header | proto-sip; sbc-daemon `cdr.rs` | proto-sip + sbc-daemon (CDR Q.850 extraction) |
| RFC 3327 | Path Header | proto-sip, proto-registrar | library |
| RFC 3428 | MESSAGE Method | proto-sip | library |
| RFC 3455 | P-Headers | proto-sip | library |
| RFC 3515 | REFER Method | proto-sip, proto-dialog | soft client |
| RFC 3550 | RTP | proto-rtp | sbc-media-core, sbc-announcement-server, soft client (packet/RTCP SR-RR); translator/mixer/scheduler: library |
| RFC 3551 | RTP Profile for Audio/Video | proto-rtp, proto-sdp | soft client |
| RFC 3608 | Service-Route | proto-registrar | library |
| RFC 3680 | Registration Event Package | proto-dialog | library |
| RFC 3711 | SRTP | proto-srtp, proto-sdp | sbc-media-core; soft client (keys from DTLS-SRTP since 2026-11-17) |
| RFC 3842 | Message Waiting Indication | proto-dialog | library |
| RFC 3856 | Presence Event Package | proto-dialog | library |
| RFC 3857 | Watcher Information | proto-dialog | library |
| RFC 3890 | TIAS Bandwidth | proto-sdp | library |
| RFC 3891 | Replaces Header | proto-sip | library |
| RFC 3903 | PUBLISH Method | proto-sip | library |
| RFC 3960 | Early Media | proto-b2bua | library (daemon handles 183 natively) |
| RFC 4013 | SASLprep | proto-stun | library |
| RFC 4028 | Session Timers | proto-sip, proto-dialog, proto-transaction | sbc-daemon (header relay); proto-dialog refresher: library |
| RFC 4168 | SCTP Transport for SIP | proto-sip | library |
| RFC 9260 / RFC 6951 | SCTP / SCTP over UDP (decoder hardening; see `docs/RFC_COMPLIANCE_GAPS.md`) | uc-transport (`sctp` feature) | library, dormant |
| RFC 2865 / 2869 / 3579, CVE-2024-3596 | RADIUS with required Message-Authenticator (POA&M-280/281) | uc-aaa (`radius` feature) | library, dormant |
| RFC 4235 | Dialog Event Package | proto-dialog | library |
| RFC 4347 | DTLS over UDP | proto-sip | library (transport enum only) |
| RFC 4538 | Media Authorization | proto-dialog | library |
| RFC 4566 | SDP | proto-sip, proto-b2bua | sbc-daemon (string-based rewrite) |
| RFC 4568 | SDP Security Descriptions | proto-sdp, proto-b2bua (`media_policy.rs`) | sbc-daemon (call-leg SDES policy: TLS hops only, `AEAD_AES_256_GCM` only; local macOS run, 2026-11-17); SIPREC RS offer |
| RFC 4567 / RFC 3830 | SDP Key Management / MIKEY | proto-b2bua (`media_policy.rs`, refusal only) | sbc-daemon (not supported: stripped from offers, refused in answers) |
| RFC 4145 | TCP-Based Media Transport in SDP (`a=setup`) | client-sip-ua `sdp_dtls.rs`; sbc-daemon `sdp_dtls.rs` | soft client (role signalling; drives the DTLS role since 2026-11-17); sbc-daemon |
| RFC 4572 | Fingerprint Attribute | proto-sdp, proto-dtls | sbc-media-core, sbc-daemon, soft client |
| RFC 4575 | Conference Event Package | proto-dialog | library |
| RFC 4585 | RTP/AVPF | proto-sdp | library |
| RFC 4730 | KPML | proto-dialog | library |
| RFC 5070 | Consent Event Package | proto-dialog | library |
| RFC 5245 | ICE (legacy) | proto-stun, proto-ice | soft client |
| RFC 5288 | AES-GCM for TLS | proto-dtls | soft client (since 2026-11-17) |
| RFC 5359 | Line Event Package | proto-dialog | library |
| RFC 5362 | Resource Lists Event Package | proto-dialog | library |
| RFC 5373 | Call Completion | proto-dialog | library |
| RFC 5424 | The Syslog Protocol | uc-cdr (`sink.rs` `SyslogSink`, hand-formatted; not uc-syslog); uc-syslog (formatter, Partial: header fields not sanitised) | sbc-daemon (CDR syslog sink, opt-in); uc-syslog: library |
| RFC 5425 | TLS Transport for Syslog | uc-cdr, sbc-daemon `cdr.rs` `TlsSyslogConnector`; uc-syslog `SyslogTransport::Tls` (Partial: no §5.2.2 fingerprints, POA&M-245) | sbc-daemon (CDR syslog sink, TLS 1.3 only, server-auth only: no client certificate); uc-syslog: library |
| RFC 5389 | STUN | proto-stun | sbc-daemon (zone external-IP discovery), soft client (ICE checks); long-term credentials: library |
| RFC 5626 | SIP Outbound | proto-registrar | sbc-daemon (instance-id/reg-id, CRLF ping); flow manager: library |
| RFC 5627 | GRUU | proto-registrar | library |
| RFC 5628 | Media Description Changes | proto-dialog | library |
| RFC 5705 | TLS Exporters | proto-dtls, uc-crypto (`tls12.rs`, TLS 1.2 PRF) | soft client (since 2026-11-17; NIST POA&M-332) |
| RFC 5761 | Multiplexing RTP/RTCP | proto-rtp; client-audio (`classify`) | sbc-media-core (config flag; DTLS-SRTP terminate mode relays muxed RTCP only, NIST POA&M-343); soft client (demux and required `a=rtcp-mux` on DTLS-SRTP calls, by design) |
| RFC 5763 | DTLS-SRTP Framework | proto-dtls; client-sip-ua `sdp_dtls.rs`, `dtls_driver.rs` | sbc-daemon (`sdp_dtls.rs` a=setup); soft client (a=setup / a=fingerprint signalling and, since 2026-11-17, the handshake on the media socket; no new association on re-INVITE, NIST POA&M-327) |
| RFC 5764 | DTLS-SRTP Key Export | proto-srtp, proto-dtls | sbc-media-core (profile/keys from sidecar); soft client: keys exported by its own handshake since 2026-11-17, §4.1 fail-closed gate and §5.1.2 demux in client-core / client-sip-ua / client-audio |
| RFC 5766 | TURN | proto-turn, proto-stun | library |
| RFC 5853 | SBC Requirements | proto-b2bua | sbc-daemon |
| RFC 5875 | XCAP Diff Event | proto-dialog | library |
| RFC 6035 | VoIP Metrics | proto-dialog | library |
| RFC 6086 | INFO Method | proto-sip | library |
| RFC 6156 | TURN IPv6 | proto-turn | library |
| RFC 6188 | AES-256-CM | proto-sdp | library |
| RFC 6347 | DTLS 1.2 | proto-dtls (`association.rs`) | soft client (since 2026-11-17, through `client-sip-ua` `dtls_driver.rs`); SBC uses Go sidecar |
| RFC 6446 | Session Recording | proto-dialog | library |
| RFC 6587 | Syslog over TCP (octet-counting framing) | uc-cdr; uc-syslog (octet counting on TLS, LF on plain TCP) | sbc-daemon (CDR syslog sink; octet counting only); uc-syslog: library |
| RFC 6665 | SIP Events | proto-sip, proto-dialog | library |
| RFC 6910 | Auto-Configuration | proto-dialog | library |
| RFC 7092 | B2BUA Taxonomy | proto-b2bua | sbc-daemon |
| RFC 7118 | WebSocket Transport for SIP | proto-sip, uc-transport | sbc-daemon (ws); wss flag only, no TLS (POA&M-459) |
| RFC 7239 | Forwarded HTTP Extension (`for=`) | uc-transport (`websocket.rs` `client_from_forwarded`) | sbc-daemon (Partial; WS behind a trusted proxy, `transport.ws_client_address = "forwarded"`) |
| PROXY protocol v2 (haproxy.org, not an RFC) | Client address preamble from L4 proxies | uc-transport (`proxy_protocol.rs`) | sbc-daemon (Partial; WS behind a trusted proxy, `ws_client_address = "proxy_v2"`; v1 unsupported) |
| `X-Forwarded-For` (de facto, no RFC) | Client address header | uc-transport (`websocket.rs` `client_from_x_forwarded_for`) | sbc-daemon (WS behind a trusted proxy, `ws_client_address = "x_forwarded_for"`) |
| RFC 7614 | Location Conveyance | proto-dialog | library |
| RFC 7616 | HTTP Digest (SHA-256, SHA-512-256) | proto-sip, proto-registrar | sbc-daemon REGISTER via proto-sip `DigestVerifier`, enabled by `[digest_auth]` (off by default); one challenge for the configured algorithm, SHA-256 or SHA-512-256; HA1 file credentials; no INVITE challenge (POA&M-271) |
| RFC 7627 | Extended Master Secret | proto-dtls (mandatory in `DtlsAssociation`) | soft client (since 2026-11-17); required by the SBC Go sidecar |
| RFC 7675 | Consent Freshness | proto-ice | library |
| RFC 7714 | AES-GCM for SRTP | proto-srtp, proto-sdp, proto-dtls, proto-b2bua (`media_policy.rs`, suite check) | sbc-media-core; sbc-daemon (only `AEAD_AES_256_GCM` SDES crosses, local macOS run, 2026-11-17); soft client (keys from DTLS-SRTP since 2026-11-17) |
| RFC 7983 | Multiplexing Scheme Updates for DTLS-SRTP | client-sip-ua (`dtls_driver.rs`, handshake phase); client-audio (`rtp_handler.rs` `classify`) | soft client (classification; DTLS routed to the association in both phases since 2026-11-17, from the negotiated address only; STUN dropped, NIST POA&M-325) |
| RFC 8122 | Connection-Oriented Media over TLS in SDP (fingerprint) | proto-dtls `fingerprint.rs`, `association.rs` (verification); client-sip-ua `sdp_dtls.rs` | soft client (generate and strict parse, sha-384/512 only; peer certificate verified against the SDP fingerprint in the DTLS handshake since 2026-11-17); sbc-daemon (call-leg SDP: only sha-384/512 cross, local macOS run, 2026-11-17), sbc-media-core |
| RFC 8844 | Unknown Key-Share Attacks on DTLS-SRTP | none | not implemented (NIST POA&M-333) |
| RFC 7865 | SIPREC Metadata Model | uc-siprec | sbc-daemon (Partial; complete snapshot in the RS INVITE only; off by default) |
| RFC 7866 | SIPREC Protocol | uc-siprec | sbc-daemon, sbc-media-core (Partial; SRC for two-party audio calls; off by default; no RTCP, no `a=record`, no SRS-initiated requests) |
| RFC 7840 | Multiple Phone Numbers | proto-dialog | library |
| RFC 8068 | Pending Additions | proto-dialog | library |
| RFC 8224 | STIR Identity | proto-sip, proto-stir-shaken | sbc-daemon (off by default) |
| RFC 8225 | PASSporT | proto-stir-shaken | sbc-daemon (off by default) |
| RFC 8226 | Secure Telephone Identity Credentials | proto-stir-shaken, uc-crypto | sbc-daemon (off by default) |
| RFC 8588 | SHAKEN PASSporT | proto-stir-shaken, uc-sti | sbc-daemon (off by default) |
| RFC 8445 | ICE | proto-stun, proto-ice | soft client (host candidates); sbc-daemon: library |
| RFC 8489 | STUN (updated) | proto-stun | sbc-daemon, soft client |
| RFC 8656 | TURN (updated) | proto-turn | library |
| RFC 8839 | SDP for ICE | proto-ice | soft client (own parsing) |
| RFC 8866 | SDP | proto-sdp | library |
