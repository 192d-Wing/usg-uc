# Changelog

All notable changes to the USG Unified Communications SBC project will be documented in this file.

The format is based on [Keep a Changelog v1.1.0](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed (BREAKING, SBC, OIDC issuers must be https)

- **Four services refuse to start** unless the OIDC issuer is an `https://`
  URL with a host and without user information, query or fragment. There is
  no override. The error names the variable and does not repeat the value.

  | Service | Setting | Exit code |
  |---------|---------|-----------|
  | sbc-daemon, with `SBC_AUTH_MODE=bearer` | `SBC_OIDC_ISSUER` | 1 |
  | sbc-api-server, when OIDC is set | `SBC_OIDC_ISSUER` | 2 |
  | central-config-api | `CENTRAL_OIDC_ISSUER` | 2 |
  | sbc-client-config-server | `SBC_CLIENT_CONFIG_OIDC_ISSUER` | 2 |

  Check these values before upgrading. If the issuer changes, the `iss` claim
  of the tokens must change with it.
- **The Helm charts do not render** with any other issuer: `sbcApi`,
  `sbcClientConfig`, `sbcDaemon` and `sbcFrontend` `.oidc.issuer` in the
  `sbc` chart, `api.oidc.issuer` in the `central-config` chart. An empty
  value still turns OIDC off where it is optional.
- **The `jwks_uri` of the discovery document must be `https`** as well;
  otherwise no key is loaded and tokens get 401. None of the four services
  follows a redirect when it fetches the document or the keys.
- **Audit:** the daemon records the refused start as a failed key load with
  the reason `invalid issuer`.

### Changed (BREAKING, SBC, SDP on call legs)

These rules apply to every call, **emergency calls included**. A refused offer
gets 488 with a `Warning` header. A refused answer ends the call.

- **Malformed SDP is refused** (`media_security:malformed_sdp`): white space
  before a type letter or between the letter and its `=` (RFC 8866 §5), and an
  `m=` line without a format (§5.14). LF line ends, trailing blanks, blanks
  after the `=`, and tabs or repeated blanks between `m=` and `c=` fields are
  still accepted; `m=` and `c=` lines are sent on in canonical form.
- **An attribute name ends at its `:` or at the first blank.** A blank before
  the `:` leaves the attribute without a value, so such an `a=crypto` or
  `a=fingerprint` line does not key a stream.
- **MSRP and WebSocket streams are declined with port 0**, because the media
  relay cannot carry them. They are recognised by an `MSRP`, `WS` or `WSS`
  transport, or by `a=path` or `a=websocket-uri`. This covers MSRP chat and
  BFCP over WebSocket. The other streams of the call go on.
- **A call with no other active stream is refused** with 488
  (`media_security:unsupported_protocol`), and the called party is not
  contacted. **This includes emergency calls:** one that offers only MSRP text
  is not connected. With `media.srtp.required = true`, a non-emergency offer
  with any active MSRP or WebSocket stream is still refused as a whole.
- **SRTP offered only as an alternative (RFC 5939) is removed.** Some phones
  offer plain RTP and list SRTP in capability attributes (`a=acap`). The SBC
  does not relay those attributes. **With `media.srtp.required = false` such a
  call is completed, and its media stays unencrypted.** To encrypt it,
  configure the phone to offer SRTP in the `m=` line. Each SDP body concerned
  logs a warning with the Call-ID and the number of attributes: `SRTP keying
  offered in SDP capability attributes is not relayed; attributes removed`.
- **More attributes are removed from anchored SDP:** `alt`, `altc`, `ccap`,
  `multicast-rtcp`, `portmapping-req`, `source-filter`, `visited-realm` and
  `secondary-realm`. `cpar`, `cparmin` and `cparmax` are removed only when
  they wrap keying or a removed attribute, so T.38 and bandwidth parameters
  are kept.
- **500 instead of 488** when the SBC's own media address cannot be written
  into SDP. This is a configuration fault: it is logged as an error and not
  audited against the sender.
- **Audit:** `media_security:emergency_cleartext` is recorded only after the
  offer was accepted and rewritten. A refused emergency offer has only the
  denied record.

### Changed (BREAKING, SBC, STIR/SHAKEN caller number)

Applies to trunks with verification on (off by default).

- **One asserted caller number is verified.** It comes from the
  P-Asserted-Identity values, in this order: the first number with a leading
  `+` (tel or SIP), the first other tel URI or `user=phone` number, the first
  number of digits only. The From is used when no value is a number.
- **A PASSporT for anything else is a failed verification** and follows the
  trunk's `failure_policy`. So is one in a request that asserts no number, or
  that has a P-Asserted-Identity value that cannot be read. `mark` writes
  `TN-Validation-Failed`, `reject` answers 438, `pass-through` continues.
  Before upgrading, check trunks set to `reject` whose PASSporT covers the
  From while P-Asserted-Identity holds a different number.
- **`verstat=TN-Validation-Passed` is written only next to the verified
  number.** The SBC's own From toward phones and unsigned trunks no longer
  carries it, so phones that show a "verified" mark from it stop doing so.
- On signed trunks the SBC builds no P-Asserted-Identity from a set with an
  unreadable value.

### Changed (BREAKING, SBC, Contacts in a REGISTER)

- **At most 64 Contacts per REGISTER**, over all `Contact` headers. More, or
  an unclosed quote or angle bracket, gets 400. The limit of 10 bindings per
  AOR is unchanged. A comma inside quotes no longer separates two Contacts.
- **`Contact: *` must stand alone**, with `Expires: 0` present and no other
  expiry (RFC 3261 §10.2.2, §10.3). Otherwise the answer is 400.
- A refused REGISTER stores and removes nothing.

### Added (SBC, audit policy `register-contacts`)

- **A refused Contact set is audited** as a denied `AuthorizationDecision`
  with the policy `register-contacts`. The resource is the AOR. The identity
  is the token subject or the authenticated AOR, else `unauthenticated:<aor>`.
  Repeats from one source address are counted in one record per window
  (`register-contacts;count=N`). SIEM rules that list policy names need the
  new value. The record schema is unchanged.

### Fixed (SBC)

- **Expired registrations no longer use up capacity.** They do not count
  against the 10 bindings per AOR, and a pass once a second frees their slots
  under `general.max_registrations`, also for devices that never return. A
  pass is limited to 512 AORs, so a large backlog takes several. A device
  whose registration has lapsed needs a free slot again when the SBC is full.
- **A registration ends at the same moment** in the registrar and in call
  routing, also with less than 60 s left.
- **The media address and port of a peer are read from the same media
  section**, with the session-level `c=` line as the fallback.

### Changed (BREAKING, Rust crates only)

No operator action.

- **proto-b2bua:** `SdpRewriter::rewrite_offer_for_b_leg`,
  `rewrite_answer_for_a_leg`, `rewrite_reinvite`, `rewrite_for_hold`,
  `rewrite_for_resume` and `rewrite_with_selection` return
  `Result<_, SdpRewriteError>`; on an error the body must not be sent.
  `media_policy::Secured` gains the field `capability_keying`.
- **proto-jwt:** `JwksCache::new` returns `Result<Self, IssuerError>`. New:
  `check_issuer`, `IssuerError`.
- **proto-stir-shaken:** `CallContext::orig` is an `Option<TelephoneNumber>`
  (was a `Vec`). `VerificationResult` gains `orig`, the number a passed result
  covers.
- **proto-registrar:** `process_register` answers 400 under the Contact rules
  above. New: `MAX_CONTACTS_PER_REGISTER`, `EVICT_PER_REGISTER`,
  `evict_expired` on `LocationService` and `AuthenticatedRegistrar`,
  `Binding::expires_at` and `Binding::set_lifetime_from`.

### Upgrade notes: saved call routing goes live (SBC operators)

Read these before upgrading `sbc-daemon`. There is no switch to keep the old
behaviour. `deploy/helm/sbc/DEPLOYING.md` has the Helm steps.

1. **Review saved trunk groups, dial plans, partitions, calling search spaces
   (CSS), route lists and route patterns first.** They route and block live
   calls from the first start. Route patterns had no effect on live calls
   before. Trunk groups and dial plans saved in the database were ignored when
   `sbc.toml` had no `[routing]`, `[[trunk_groups]]` or `[[dial_plans]]`,
   which is every Helm installation; they are used now.
2. **Where a block applies.** A blocked pattern refuses a call to a trunk with
   403. Emergency calls and calls a registered phone answers are exempt. A call
   without a CSS (every call from a registered phone, and from a trunk group
   without `css_id`) is refused by a block in **any** partition, and no route
   pattern routes it, unless `routing.default_css` names a CSS. Calls from a
   trunk group with a CSS now follow that CSS, also to another trunk. Write
   blocks without a leading `+`: `1900` also stops `+1900...`, not the reverse.
   A number dialled after a service code needs its own block (POA&M-535).
3. **Check stored patterns against the new rules** (see "Changed" below).
   Patterns with separators, `[0-9]` ranges or no `partition_id` are refused.
   After the start, `sbc_route_blocks_unenforceable` must be 0 and the log line
   "Route patterns in force for calls to trunks" must show the expected counts.
4. **Phones that need no authentication cannot call out through saved trunks.**
   Where REGISTER needs neither digest nor a bearer token and the configuration
   file sets up no trunks for normal calls (every Helm installation without
   `sbcDaemon.oidc.enabled`), non-emergency calls from phones to a trunk get
   403. Enable OIDC, the only phone authentication the chart offers, or set
   `sbcDaemon.config.allow_unauthenticated_trunk_calls: true`
   (`routing.allow_unauthenticated_trunk_calls` in `sbc.toml`) where only your
   phones can reach the SIP ports. Files with their own trunk groups for normal
   calls, dial plans or other `[routing]` keys are not affected.
5. **911 needs a route.** Give every emergency number an emergency trunk group,
   a route pattern in `default_css`, or a dial plan. A site whose trunks are
   only in the database has no default trunk group unless the file names one.
   The daemon logs and audits each emergency number without a route at start.
6. **911 after a restart.** Where all trunks are in the database, **no call
   reaches a trunk after a start until the database has been read, 911
   included** (emergency calls then get 503). Make sure the database is up
   before you restart or upgrade the daemon, and keep another way to place
   emergency calls. **Helm sites: set `sbcDaemon.emergencyTrunks`**, a trunk
   that works without the database. In a self-maintained `sbc.toml`, add an
   emergency trunk with an IP address as `host`, named by
   `routing.emergency_trunk_group`.
7. **Emergency numbers cannot be extensions.** REGISTER for a number in `[vps]
   emergency_numbers` gets 403; without that key the list is 911, 933 and 112,
   also when the VPS is disabled. Give such a phone another extension before
   upgrading. Changing the list needs a restart, and calls to a number taken
   off it are no longer treated as emergency calls. The chart has no value for
   the list.
8. **Central configuration.** In the Helm chart, a route pattern or block saved
   centrally reaches the site database, but the daemon applies it only after a
   restart (POA&M-382). Patterns saved through the site API apply at once,
   unless the answer says `applied: false`.
9. **Leftover JSON files.** An imported `/var/lib/sbc/trunk_groups.json` or
   `directory_numbers.json` is renamed to `*.json.migrated.bak`. One that still
   has its old name, for example because the table already had rows, stands in
   while the database cannot be read, deleted entries included. Remove such
   files once their content is in the database.
10. **Rollback.** There is no database schema change. 0.11.0 does not load a
    file whose only trunk group is the emergency one, and does not apply saved
    route patterns. Remove `sbcDaemon.emergencyTrunks` from the Helm values
    before a rollback to a 0.11.0 daemon image.

### Security

- serde_json 1.0.152 → 1.0.157 (lock only), fixing RUSTSEC-2026-0649,
  RUSTSEC-2026-0650 and RUSTSEC-2026-0659.
- zbus 4.4.0 leaves the lock file (RUSTSEC-2026-0724). It was an optional
  dependency of `keyring` 3 that no build compiled.
- **SBC: saved route-pattern blocks are enforced on live calls.** In 0.9.0 to
  0.11.0 the daemon accepted and stored blocked patterns but did not apply them
  to calls, so numbers an operator had blocked could still be called. The API,
  the gRPC sync and the call path now use one router (POA&M-192, POA&M-532).
- **SBC: a malformed block is never read as "allowed".** A stored pattern meant
  as a block stays in force where its number pattern is usable; otherwise it is
  counted, logged and audited. No refused row is reported as applied.
- **SBC: trunks receive the number that was screened**, in canonical form,
  without separators and user parameters (`;ext`, `;phone-context` and others).
- **SBC: calls to trunks fail closed** while the saved routing policy is not
  loaded, and for unauthenticated phones (upgrade note 4).
- **SBC: an emergency call always goes to a trunk**, never to a registration or
  a DID mapping. A REGISTER for an emergency number is refused.

### Added

- **SBC:** `routing.default_css` (Helm `sbcDaemon.config.default_css`): the CSS
  of calls that have none. A CSS that does not exist keeps every block in force
  and is logged and audited. Read at start only.
- **SBC:** `routing.allow_unauthenticated_trunk_calls` (Helm
  `sbcDaemon.config.allow_unauthenticated_trunk_calls`), default `false`. Read
  at start only; a warning says when it has no effect.
- **SBC Helm chart:** `sbcDaemon.emergencyTrunks`, a list of trunks for
  emergency calls that work while the database cannot be read (POA&M-536).
  Empty by default; the install notes then warn. `host` must be an IP address,
  `protocol` defaults to `tls`, and the chart does not render with a value the
  daemon would refuse. These trunks come before the saved routes: list two or
  more and test each. Needs a daemon newer than 0.11.0.
- **SBC:** a configuration file whose only trunk group is the one
  `routing.emergency_trunk_group` names is accepted. It did not load before, so
  no existing site is newly refused. Upgrade note 4 applies to such a site, and
  it has no default trunk group.
- **SBC:** metrics `sbc_route_patterns_active`, `sbc_route_patterns_blocked`,
  `sbc_route_blocks_unenforceable`, `sbc_route_policy_unavailable`,
  `sbc_route_default_css_unknown`, `sbc_route_css_unresolved_total` and
  `sbc_register_emergency_refused_total`, served by the site API at
  `/api/v1/system/metrics`. Alert on
  `sbc_route_policy_unavailable` = 1 and `sbc_route_blocks_unenforceable` > 0.
- **SBC dashboard:** a "Block matching calls" checkbox for route patterns. The
  priority hint is corrected: the lower number is used first.

### Changed (BREAKING for SBC operators, API clients and SIEM parsers)

- **500 with `Retry-After: 30`** answers non-emergency calls to trunks while
  the saved routing policy is not loaded, and calls without a route while any
  saved part (DIDs, dial plans, trunk groups, routing policy) is missing. The
  daemon retries every 30 s and recovers without a restart. A seed file
  (`SBC_SEED_CONFIG`) that exists but cannot be read or parsed has the same
  effect on all non-emergency calls to trunks, until it is corrected and the
  daemon restarted.
- **Unknown keys in `[routing]` give a warning** that names them.
- **Routing documents are validated alike** by the site API, the central API and
  the daemon; the APIs answer 400. A route pattern needs `partition_id`;
  `blocked`, if present, must be a boolean; and its pattern may hold only
  `0-9 * # A-D`, one leading `+` and, for `wildcard`, `X` and one trailing `.`. A CSS needs `partitions`
  (`[]` for none). IDs are at most 128 bytes, a CSS has at most 256 partitions
  and a route list at most 256 members.
- **Site API:** saving a route pattern answers with `applied`. `false` comes
  with a `message` and a 2xx status: the row is stored but not known to be in
  force. Partition, CSS and route-list writes and all deletes do not report this
  yet (POA&M-533). Storage errors have a fixed text; the detail is in the log.
- **Central API:** the upload answer has a new field `invalid`, the routing rows
  the SBC refuses. They are stored all the same (POA&M-537).
- **More than one daemon:** a change through the site API reaches one daemon;
  others apply it at their next start (POA&M-534).
- **Audit, existing records:** a route-pattern save can now be `outcome=failed`
  with reason `rejected`, `invalid`, `not_confirmed` or another daemon reason
  although the HTTP status is 2xx. An uploaded row the SBC refuses is
  `outcome=failed reason=invalid`. Routing `Sync*` calls the daemon refuses are
  recorded. `emergency_unrouted` with action `ROUTE_CHECK` is also written after
  a later load, and when the emergency trunk group has no trunk.
- **Audit, new `policy` values:** `trunk-calls-unauthenticated`,
  `no-trunk-in-force`, `route-policy-unavailable`, `route-policy-loaded`,
  `route-policy-rejected`, `saved-config-unavailable`, `saved-config-loaded`,
  `saved-config-rejected`, `default-css-unknown`, `dialled-user-invalid` and
  `emergency-number-registration`; new action `ROUTE_POLICY`.
- **CDR:** the schema is unchanged. Calls refused by a block, by upgrade note 4
  or while the routing policy is not loaded have release cause `policy_denied`.

### Changed

- **SBC:** an emergency call that its first route does not carry goes on to the
  later ones: after the trunks of `routing.emergency_trunk_group` come the
  route patterns, the dial plan and the default trunk group. Before, it failed
  after the last trunk of the first route. While there is another trunk to
  try, an emergency call leaves a trunk that has sent nothing for 4 seconds;
  before, it waited 32 seconds. `routing.max_failover_attempts` counts for
  each of these routes, with at most 8 INVITEs in all. An emergency call never
  goes from a TLS trunk to a later route without TLS. Its recording trigger
  covers the trunk groups of the later routes too. Other calls are unchanged.
- The soft client stores digest passwords and refresh tokens through
  `keyring-core` and one store crate per platform in place of `keyring` 3.
  The entries are the same, so saved secrets stay readable.

### Fixed

- **SBC:** a trunk group created, edited or deleted through the API now also
  changes the OPTIONS pings and carrier registration of its trunks. Before,
  only call routing followed: the pings and registration kept the old settings
  until a restart, also for a deleted trunk. An edit elsewhere in the group no
  longer puts a trunk that is down back into use, with `sbc-trunk-agent` too.
  An edited trunk is used until its first ping has a result.
- **SBC:** saving a trunk group no longer sets the count of its calls in
  progress back to zero, which let a trunk exceed `max_calls`, and no longer
  ends the cooldown of a trunk whose address and cooldown time did not change.
  A trunk now also cools down again after an earlier cooldown has expired.
- **SBC:** a change of a trunk group is completed once the host names of its
  trunks are looked up, also when the caller gives up half-way. So is a
  removal, which is audited too.
- **SBC trunk agent:** a TLS trunk is no longer marked down because the agent
  does not accept its certificate or TLS version. The agent's settings can
  differ from those of the daemon, which places the calls. A trunk that closes
  the connection without a TLS alert is still marked down. Restart the agent
  when `SBC_TRUNK_TLS_CA_FILE` changes: it is read at start only.
- **SBC:** a trunk that `sbc-trunk-agent` reported down is used again when the
  agent has not repeated the report for three publish intervals (30 seconds by
  default). Before, it stayed out of use for as long as the agent was gone. The
  audit record `trunk_reachability_changed` has a new `source` value,
  `agent_silent`, and `PublishTrunkStatusRequest` a new field,
  `publish_interval_secs`. With an older agent the daemon waits 3 minutes.
  `SBC_PUBLISH_INTERVAL_SECS` is limited to 600.
- **SBC:** a daemon built with the `cluster` or `grpc-reflection` feature now
  accepts the trunk status that `sbc-trunk-agent` sends. The container image is
  built without them and was not affected.
- **SBC trunk agent:** a trunk whose SIP user name or password is removed is no
  longer registered, and one without a `host` is no longer pinged or
  registered. Before, both went on with the old settings until a restart.
- **SBC:** the OPTIONS health monitor no longer marks working trunks down.
  - Trunks are pinged over their own `protocol` (UDP, TCP or TLS) and on IPv6.
    Before, every ping was UDP over IPv4, so a `tcp`, `tls` or IPv6 trunk with
    `options_ping_enabled` never answered and calls skipped it. TLS pings use
    the trust anchors, CRLs, server name and client certificate of the trunk's
    calls and never fall back to cleartext. The first ping of such a trunk is
    a new connection the carrier will see.
  - A trunk that cannot be pinged that way keeps an unknown health and stays in
    use, with a warning in the log. `sbc-cli trunk list` shows `unknown`
    instead of `down` for a trunk without a ping result.
  - UDP pings leave from a port of their own, not from the SIP port of the
    zone address. Firewalls that allow only source port 5060 toward a carrier need a rule.
  - A provisional response (1xx) no longer counts as a failed ping, and a UDP
    ping without an answer is sent again within its 5 seconds, so one lost
    datagram does not mark a trunk down.
  - A ping the SBC itself cannot send (no local address, a trunk name that does
    not resolve, a local limit) does not mark a trunk down.
  - A restart of `sbc-trunk-agent` no longer marks trunks down until their
    first ping.
- **SBC:** the REGISTER of a trunk leaves from the UDP SIP listener itself, not
  from a second socket on its port.
  - On Linux the second socket took the SIP datagrams sent to the zone address
    while it waited for the carrier, up to 5 seconds per attempt.
  - The source port, and the port in the Via and Contact, is the listener's
    port. Before, it was always 5060. A registration therefore keeps the NAT
    mapping of the port that takes the calls open. The source address is the
    listener's; with a listener on all addresses the system routes it, as for
    calls.
  - A trunk registers once the listener is read, after the saved configuration
    is loaded.
  - REGISTER works over IPv6 and carries `rport` (RFC 3581). A provisional
    response (1xx) no longer counts as a failed registration.
  - A REGISTER of more than 1300 bytes is not sent, as for other SIP over UDP;
    `sbc-cli trunk registrations` says so.
- **SBC trunk agent:** all trunks register from one socket on UDP port 5060 of
  `SBC_TRUNK_BIND_IP`, so they no longer take each other's responses. The agent
  does not share that port: while another process on the same address has it,
  registration fails with an error and is tried again. An agent in the network
  namespace of the daemon needs an address the daemon does not listen on, or no
  `SBC_TRUNK_BIND_IP`.
- **SBC trunk agent:** new `SBC_TRUNK_TLS_CA_FILE` and
  `SBC_TRUNK_TLS_MIN_VERSION` for pinging `tls` trunks. The Helm chart mounts
  the CA of `sbcDaemon.trunkTls` in the agent. Without a CA the agent does not
  ping `tls` trunks. A trunk without a `port` is pinged on the default port of
  its protocol (5061 for `tls`).
- **SBC:** when a call with `Privacy: user` fails over to another trunk, its
  CANCEL, ACK and BYE carry the anonymous From of the INVITE (RFC 3261 §9.1).
  Before, they carried the From without privacy, which a header rule may have
  set to the caller's number.
- **CDR:** a file name that retention has freed is not used again in the same
  second. The newest file could sort as the oldest, so `sbc-cli cdrs verify`
  failed in name order and retention deleted it first. This needs more file
  rotations in one second than `retention_files`.
- **SBC:** each legacy JSON file is imported into Postgres in one transaction;
  an interrupted import is rolled back and repeated.
- **SBC and soft client:** the To tag is read only from the header parameter
  (RFC 3261 §8.2.6.2, §12.1.2), not from the display name or the URI.

## [0.11.0] — 2026-11-29

SBC release with the BLOCKER and MAJOR fixes of the whole-project security
review (SR-04 to SR-60) and of the 2026-11-06 code audit (POA&M-100 to 532):
CNSA 2.0 TLS and HMAC on the aws-lc FIPS module in every SBC and central
service, ECDSA P-384 peer certificates, ES384-only OIDC tokens, mTLS on the
daemon gRPC and the announcement pod, default-deny NetworkPolicies and edge
TLS in the sbc chart, SRTP required on call legs, INVITE admission by
registered flow, dialog-bound in-dialog and CANCEL matching, rotated audit
files and CDR retention by age. Also new, all off by default: SIPREC live
recording, T.38 fax relay, REGISTER digest authentication from an HA1 file
and CRL checking on TLS paths. The DTLS-SRTP sidecar moves to pion/dtls
v3.1.16. The CDR schema goes from v2 to v4 (v5 for the new attempts stream).
Many defaults now fail closed, and the sbc chart no longer renders with its
default values: work through the checklist below before upgrading. The
client is not released with this version (there is no `client-v*` tag);
client crates share the workspace version number only. The proto-sip
hardening below also affects the soft client.

### Upgrade checklist (operators)

Do these before `helm upgrade`, or before restarting on the new binaries.
Items 1 to 36, and the volume and retention parts of item 58, stop the chart
from rendering, `helm upgrade` from applying or a service from starting; the
rest change behaviour on the wire or in records. The sections below have
the full text; `deploy/helm/sbc/DEPLOYING.md` §8 has the Helm steps.

#### Helm values: the chart does not render

1. **HA1 key.** Set `sbcApi.ha1Key.existingSecret` (Secret key `ha1-key`,
   64 hex chars, `openssl rand -hex 32`). `sbcApi.ha1Key.generate: true` is
   for disposable labs only.
2. **Daemon gRPC mTLS is on by default.** Set
   `sbcDaemon.grpcMtls.clusterIssuer` (a dedicated `issuerKind: Issuer`) or
   `serverSecretName` + `clientSecretName` (+ `trunkAgentClientSecretName`).
3. **`sbcDaemon.grpcMtls.enabled: false`** renders only with
   `sbcApi.enabled` and `sbcTrunkAgent.enabled` false. `grpc_listen` now
   defaults to `""`; a non-loopback value without mTLS fails.
4. **Outside zone address.** Set `sbcDaemon.config.outside_external_ip` to
   the public IP, or to `stun:<ip>:<port>` of a STUN server you run.
5. **Edge TLS.** With `sbcClientConfig.enabled` (default) set
   `sbcClientConfig.ingressTlsSecretName` (kubernetes.io/tls, P-384 leaf).
   With neither it nor `gateway.enabled` there is no edge: rendering fails.
6. **Traefik v3** with the `kubernetescrd` provider is required
   (`traefik.io/v1alpha1` TLSOption and Middlewares). Set
   `edge.traefik.entryPoint` / `httpEntryPoint` if not `websecure` / `web`.
7. **`edge.*` flags must be YAML booleans**: a quoted `"false"` fails
   (check `--set-string`, Argo CD `forceString`, Flux `valuesFrom`);
   `edge.traefik.hsts.maxAgeSeconds` must be at least 31536000.
8. **Client-address trust.** `sbcProvision.allowedSourceCidrs` needs
   `sbcProvision.trustedProxies`; with `networkPolicy.enabled`,
   `sbcFrontend.realIpFrom` needs `networkPolicy.edgeFrom`.
9. **`sbcApi.trustedProxies` / `sbcProvision.trustedProxies`** with
   `networkPolicy.enabled: false` need
   `networkPolicy.trustedProxiesWithoutPolicy: true`.
10. **Announcement pod.** `sbcAnnouncement.enabled` needs
    `sbcDaemon.grpcMtls.enabled` and the issuer or
    `sbcAnnouncement.grpcMtls.serverSecretName` + `daemonClientSecretName`.
11. **Topology hiding.** `sbcDaemon.topologyHiding.enabled: true` needs
    `mode: signaling_only` or `full`.
12. **central-config chart: no default password**; `change-me` (the 0.10.0
    default) is refused. Set `postgres.password` (bundled) or
    `postgres.cnpg.password` / `existingSecret`; rotate a DB still on it.
13. **central-config chart (cnpg): DSNs use `sslmode=verify-full`** with the
    CA from `postgres.cnpg.caSecret` (default `<cluster>-ca`, key `ca.crt`).

#### Images

14. **Pin every image** to `ghcr.io/192d-wing/<image>:0.11.0` or a digest
    (frontend: `sbc-dashboard`) and set `pullPolicy` (default `Never`; only
    `sbcClientConfig` defaults to ghcr `0.11.0`). No `latest` tag is pushed.
15. **Upgrade the chart and the dtls-terminator image together**
    (`sbcDaemon.dtlsTerminate.enabled`): the chart passes `-max-sessions`,
    which older sidecars reject. Image: `ghcr.io/192d-wing/dtls-terminator`.
16. **Rust images run on Debian trixie-slim** with the aws-lc FIPS module
    and trust the OS CA store (`SSL_CERT_FILE` / `SSL_CERT_DIR` honoured) and
    the extra-CA variables, not built-in roots. An empty store fails startup.

#### Config file: the daemon refuses to load it

A rejected SIGHUP reload keeps the running config.

17. **Remove `[monitoring]`** (with `[monitoring.snmp]` and
    `[monitoring.syslog]`) **and `[telemetry.otlp]`**: both are load errors
    now. `[cdr.syslog]` is unaffected.
18. **`[topology_hiding]`** with `enabled = true` needs `mode = "full"` or
    `"signaling_only"`; an invalid `internal_networks` or `internal_domains`
    entry stops startup.
19. **`[[zones]] external_ip`**: bare `"stun"` and host-name STUN servers are
    rejected; use an IP or `"stun:<ip>:<port>"`. A changed STUN answer is not
    applied unless `transport.stun_accept_external_ip_change = true`.
20. **`[[vps.rules]] source_ip`** takes an exact IP, a CIDR or `*`; rewrite
    `a.b.c.*` as `a.b.c.0/24`. Matching is by address now, so CIDR deny
    rules take effect.
21. **`[grpc] listen_addr`** defaults to `127.0.0.1:9091` (was
    `0.0.0.0:9090`). With `enabled = true`, `require_mtls` needs all three TLS
    paths; off loopback it needs `require_mtls = true` and
    `allowed_client_names`.
22. **`[cluster] enabled = true`** (`cluster` builds only) needs
    `[cluster.auth] key_file` (at least 48 bytes, mode 0600 or 0400) and
    `key_id` on every node.
23. **`[storage]`** (`cluster` builds only): Postgres `ssl_mode` defaults to
    `verify_full`;
    `disable`, `prefer`, `require` and `redis://` need
    `allow_insecure_transport = true`. `redis.cluster_mode = true` is rejected.
24. **CDR retention**: `cdr.retention_files` x `rotate_interval` (and the
    `attempts_*` pair) must cover `retention_days`. An explicit 168 (the
    0.10.0 default) at 1 h fails against 90 days; the default is now 2232.
25. **Other new load errors**: `header_manipulation` rules on `Via`,
    `Content-Length`, `CSeq` or `Call-ID`; a `require_tls` group (or any group
    with `security.require_tls_trunks`) that has no `protocol = "tls"` trunk.
26. **More**: `allow_md5_digest` in a `[[trunk_groups.trunks]]` entry;
    `stir_shaken.verification.max_fetches_per_source` (default 4) above
    `max_concurrent_fetches`; `tcp_idle_timeout_secs` outside 30..=3600.

#### Startup refusals outside the config file

27. **File descriptors.** The daemon refuses to start when fewer than 64
    stream connections fit `RLIMIT_NOFILE` (a hard limit below about 18,250
    with in-process media). Set systemd `LimitNOFILE=65536` or higher.
28. **TLS key files** (SIP-TLS, trunk mTLS, REST HTTPS): a regular file, no
    symlink, mode 0600 or 0400, owned by the SBC user, at most 64 KiB, ECDSA
    P-384 or P-521 matching `security.curve`. RSA and P-256 keys stop startup.
29. **Audit sinks fail closed.** sbc-daemon exits 3 when `logging.audit_path`
    cannot be opened or resumed; sbc-api-server exits 5 (`SBC_API_AUDIT_PATH`)
    and central-config-api exits 6 when audit init fails.
30. **sbc-api-server** does not start without `SBC_USER_HA1_KEY_FILE` (64
    hex chars, mode 0400 or 0600, owned by its uid). With OIDC set, it exits
    3 when `SBC_OIDC_EXTRA_CA_CERT_FILE` is unreadable or holds no PEM cert.
31. **API keys.** A non-blank `SBC_API_KEY_SHA256` stops sbc-api-server. Set
    `SBC_API_KEY_SHA384` to the keys' SHA-384 hex digests, comma-separated
    (`printf %s "$KEY" | sha384sum | cut -d' ' -f1`); keys do not change.
32. **Secret formats.** When set, `SBC_AUTH_SIGNING_KEY` (even empty) and
    `SBC_PROVISION_SECRET` must be hex of at least 32 bytes (raw text fails),
    `SBC_AUTH_TOKEN_TTL_SECS` 60..=86400, `SBC_PROVISION_HOST` `host[:port]`.
33. **OIDC settings.** A blank issuer or audience stops central-config-api
    and sbc-api-server (exit 3) and sbc-client-config-server (exit 2). With
    `SBC_AUTH_MODE=bearer` the daemon needs a working authorizer to start.
34. **sbc-media and the announcement pod (non-Helm)**: off loopback they
    need `SBC_MEDIA_GRPC_TLS_*` / `SBC_ANN_GRPC_TLS_*` and a non-empty
    `*_ALLOWED_CLIENT_NAMES`, or exit 2. `SBC_MEDIA_GRPC_LISTEN` is loopback.
35. **Daemon media and announcement clients**: `SBC_MEDIA_CONTROLLER_TLS_*`
    and `SBC_ANNOUNCEMENT_TLS_{CA,CERT,KEY}_FILE` are all or none and need
    `https://` URLs; without them only loopback URLs are accepted.
36. **sbc-trunk-agent (non-Helm)**: `SBC_DAEMON_GRPC_TLS_{CA,CERT,KEY}_FILE`
    are all or none and need an `https://` `SBC_DAEMON_GRPC_URL`, or exit 2.
    The announcement pod exits 2 unless `SBC_ANN_DEFAULT_DELAY_MS` (Helm
    `sbcAnnouncement.defaultDelayMs`) is 0..=2000.

#### Helm defaults that change behaviour

37. **NetworkPolicies are on** (`networkPolicy.enabled: true`): needs an
    enforcing CNI and Kubernetes 1.25 or later; other in-cluster callers are
    blocked. See `networkPolicy.daemonGrpcFrom`, `edgeFrom`, `probeFrom`.
38. **Connection caps are rendered**:
    `sbcDaemon.config.max_connections_per_listener` 6000 and
    `max_connections_total` 8000 (0.10.0: one fixed 10,000 cap); raise with
    memory, and keep the per-listener value at 1024 or more.
39. **Plain-HTTP provisioning gets a 301** to https.
    `edge.traefik.allowHttpProvisioning: true` is a cleartext exception;
    afterwards rotate `SBC_PROVISION_SECRET` and those phones' credentials.
40. **`services.metrics.enabled`** defaults to `false` (nothing listens on
    9090); with `mediaSplit.enabled` sbc-media binds `127.0.0.1:9096` and the
    `media-grpc` container port is gone.
41. **Announcement refusals are final**: 503 or 480, no in-process fallback.
    gRPC Health is gone from the pod (probes are `tcpSocket` 9095). Set
    `sbcAnnouncement.allowedMediaCidrs`; empty admits any unicast address.

#### TLS, certificates and crypto

42. **Peer chains must be ECDSA P-384 / SHA-384 end to end**, no override:
    SIP-TLS clients under `security.require_mtls`, trunks, the SIPREC
    recorder, CDR syslog, STIR `x5u` hosts, the IdP / JWKS, central-config-api.
43. **CNSA suites only**: TLS 1.3 `TLS_AES_256_GCM_SHA384` (TLS 1.2
    `ECDHE-ECDSA-AES256-GCM-SHA384` where allowed), ML-KEM-1024 or P-384.
    Check peers with `openssl s_client -tls1_3 -groups secp384r1
    -ciphersuites TLS_AES_256_GCM_SHA384 -sigalgs ecdsa_secp384r1_sha384`.
44. **The chart no longer ships a default `sbcClientConfig.extraCaCert`.**
    The old default (OOPL Internal CA, RSA-4096) could not anchor a chain
    under item 42; set it to the P-384 CA that issues your IdP chain.
45. **Edge TLS profile**: TLS 1.3, P-384 only, `sniStrict`. Set the cluster
    `default` TLSOption the same way; with `gateway.enabled` the Gateway
    certificate is re-issued as ECDSA P-384.
46. **The SBC's own certificates**: use P-384 (usg-uc clients refuse P-521).
    REST HTTPS stays TLS 1.3 but now takes only the item 43 suites and groups.
    CRL checking (`security.tls_crl_path`, `[security.revocation]`) is new and
    off by default.

#### Management plane, OIDC and API keys

47. **ES384 tokens only**, with `exp`, `iss` and `aud`. Keycloak signs RS256
    by default: add an `ecdsa-generated` P-384 key provider and make `ES384`
    the realm default before upgrading.
48. **JWKS fetch**: the discovery document and `jwks_uri` must answer 2xx
    directly (no redirects) within 10 s, at most 64 KiB / 256 KiB; the
    `jwks_uri` must be `https` or the issuer's own scheme.
49. **Roles**: sbc-api needs realm role `fleet-admin` with `sites` containing
    `*` (it grants `/users` and CDRs; scopes grant nothing); central-config-api
    no longer treats a `config-admin` scope as admin; bind it to `fleet-admin`.
50. **`SBC_TRUSTED_PROXIES` empty now trusts no proxy.** Set
    `sbcApi.trustedProxies` and `sbcProvision.trustedProxies` to the frontend
    pod CIDR, or 5 failed logins from anyone lock the admin login for 15 min.
51. **Sessions and tokens**: admin tokens are `v2.` (log in again);
    provisioning `?token=` URLs get 403 until re-minted (`--mint-token`).
    `SBC_AUTH_MODE` is trimmed: `"bearer "` now enables bearer REGISTER.
52. **Upgrade order**: `sbc-config-sync` at or before `sbc-api`. Scale
    `sbc-<site>-sbc-api` to 0 first (`DEPLOYING.md` §8): during its
    RollingUpdate old replicas write plaintext HA1 rows, which new replicas
    refuse (`/users` fails).
53. **API clients**: sbc-api's catch-all answers 405 to writes; central reads
    return `***REDACTED***` for secrets, and a destination change without the
    secret gets 422 `secret_reentry_required`; `/users` returns 404, 409, pages.
54. **Provisioning data**: phone and DN writes with control characters,
    oversize fields or bad dial strings are rejected; re-check stored data.
    Cisco MPP / 9800 phones stored as `"TLS"`/`"TCP"` change transport;
    Polycom VVX / Edge configs render any transport but udp/tcp/tls as UDP.
55. **`updated_by`** on locally written rows is `local:<actor>`; match
    `LIKE 'local:%'` too. New `apikey:<id>` audit ids are keyed by
    `SBC_AUTH_SIGNING_KEY`: set it, or ids differ per replica and restart.

#### CDR, audit and SIEM

56. **CDR schema v2 -> v4**: `media_kinds`, `recording` and
    `recording_session_id` in JSONL and CSV (48 columns); `recording_failure`
    in `disposition` / `release_cause`. Update parsers before upgrading.
57. **Unanswered attempts go to `cdra-{node}-*`** (v5, `"stream":"attempts"`)
    with `cdr.separate_attempts = true` (default; Helm `separateAttempts`).
    Billing must read both streams; run `sbc-cli cdrs verify` once per
    stream (`cdr-*`, then `cdra-*`): a mixed `*.jsonl` run fails.
58. **Helm CDR volume**: `sbcDaemon.cdr.persistence.size` 1Gi -> 8Gi
    (`helm upgrade` fails without volume expansion), `rotateInterval` 6h,
    `retentionFiles` 372. Without expansion keep the size and set
    `rotateSizeMb` and `attemptsRotateSizeMb` to 1; `retentionFiles` and
    `attemptsRetentionFiles` must stay >= 360 or the daemon refuses the config.
59. **Audit files rotate**: `logging.audit_max_file_mb` (64),
    `audit_max_files` (16), `audit_on_full` (`overwrite_oldest` deletes the
    oldest file: ship them off-box); `SBC_API_AUDIT_*`, `CENTRAL_API_AUDIT_*`.
60. **New audit event types**: `audit_records_dropped`,
    `audit_file_rotated`, `audit_file_deleted`, `cdr_file_deleted`,
    `account_management`, `media_switchover`, four `recording_*` and two
    `tls_*` (CRL) events.
61. **Changed values**: actor ids (`oidc:<sub>@<iss>`) in `identity`;
    `per_ip_block:/<len>:<secs>s`, `per_user_rps:auth:<aor>` /
    `per_user_rps:unauth:<net>` (match prefixes); aggregated `;count=`
    records; new `limit_name`, `AuthMethod`, `in-dialog:*` and
    `media_security:*` values.
62. **Alerts and logs**: `sbc_audit_records_dropped` also counts sink
    failures; sbc-media logs `"gRPC call refused"`; the shipped RTP range
    logs `config.media_capacity_warning` at startup.

#### Media, SRTP and DTLS

63. **`media.srtp.required` (default `true`) is enforced on call legs**:
    `RTP/AVP` and delayed offers get 488, no route gets 480 instead of the
    announcement. `required = false` (Helm `srtp_required`) keeps RTP.
64. **Keying, no setting**: only `sha-384` / `sha-512` fingerprints cross;
    SDES crosses only between two TLS hops and only as `AEAD_AES_256_GCM`;
    MIKEY is stripped from offers (a MIKEY-only stream gets 488) and refused
    in answers. A refused answer ends the call.
65. **Terminate mode**: the sidecar takes only ECDHE P-384, ECDSA
    P-384/SHA-384 and extended master secret (stock pion peers fail); no
    DTLS identity means 488; non-muxed RTCP is no longer relayed.
66. **Sidecar sizing**: `sbcDaemon.dtlsTerminate.resources` limit 1Gi (was
    256Mi), `goMemLimit` 920MiB, `maxSessions`; review overrides and quotas.
    A sidecar restart ends every terminated call's association: drain first.
67. **Anchored SDP drops ICE attributes and `a=rtcp:`**: ICE-only peers
    (WebRTC browsers) cannot use anchored media. A relayed INVITE whose media
    session cannot be created gets 503 with `Retry-After`.
68. **T.38**: `m=image` offers get 488 until `[media.t38] enabled = true`
    (with `allow_cleartext = true` under `media.srtp.required`), and always on
    DTLS-terminated calls. Upgrade
    remote sbc-media nodes before sbc-daemon, or T.38 switches fail closed.

#### SIP behaviour

69. **INVITEs are admitted only from the registered flow** (IP, port,
    transport and connection of the REGISTER; 403 otherwise, NAT rebinding
    included). Register UAs over TCP or TLS.
70. **Trunks match on a transport floor**: set each trunk's `protocol` to
    the weakest transport it sends on (`tls` for `trust_domain` peers). API
    trunks with `"transport": "tls"` use TLS and need `trunk_tls_ca_path`.
71. **`trust_domain` defaults to `false`**: set it `true` on each trusted
    `[[trunk_groups]]` entry, or inbound PAI is stripped (signing falls back
    to From) and `Privacy: id` drops PAI toward it. API groups: untrusted.
72. **In-dialog matching**: requests must match Call-ID and both tags and
    come from the leg's peer (481 / 403); a BYE after the answer needs the To
    tag; a CANCEL must match its INVITE (481).
73. **Trunk REGISTER refuses MD5** unless the stored or API trunk sets
    `"allow_md5_digest": true`.
74. **Routing**: blocked patterns get 403, no fallback. Default trunk group
    and dial-plan entries without `direction` (so all API dial plans) are
    outbound-only; `source_trunk` and `domain_pattern` are enforced.
75. **Translated numbers are screened again**: after a transform,
    route-pattern blocks and VPS deny rules run on the new number (403 or the
    rule's status); emergency calls are not re-screened.
76. **Strict SIP parsing**: bare CR or LF line ends, a duplicate
    Content-Length, Call-ID, To, From, CSeq or Max-Forwards and a CSeq method
    mismatch are rejected; lower-case methods get 405; non-SIP Request-URI 416.
77. **Stream limits** per source (IPv4 address, IPv6 /64): 128 connections
    (`transport.max_connections_per_source`), 20 accepts/s, burst 50
    (`accept_rate_per_source`, `accept_burst_per_source`); 1024 connections
    per IPv6 /48 and IPv4 /24; `max_header_bytes` 16384.
78. **WebSocket**: upgrades must offer the `sip` subprotocol
    (`transport.ws_require_sip_subprotocol`); clients behind a proxy share its
    per-source caps unless it is in `transport.ws_trusted_proxies` and
    `ws_client_address` is not `peer`.
79. **Rate limits**: over-rate UDP sources are rejected, not blocked, unless
    `rate_limit.udp_auto_block = true`; trunks get `rate_limit.trunk_rps`;
    past 65,536 server INVITE or non-INVITE transactions: 503 `Retry-After: 5`.
80. **STIR/SHAKEN**: attestation A is tied to the REGISTER's TCP/TLS
    connection; with `stir_shaken.verification.require_identity = true` an
    INVITE with only non-SHAKEN Identity gets 428.
81. **Mixed-version clusters**: older nodes ignore `require_tls`,
    `allow_md5_digest` and `[digest_auth]` and trust an unset
    `trust_domain`: upgrade every node before relying on them.

#### Further changes found on review

82. **Announcement pod gRPC is CNSA-only** (TLS 1.3, ECDSA P-384 / SHA-384):
    certificates you supply in `sbcAnnouncement.grpcMtls.serverSecretName` /
    `daemonClientSecretName` must be P-384 chains.
83. **Local admin logins**: 10 failures from all sources within 15 min lock
    every local admin login; with 4 password checks in flight, logins get 429
    with `Retry-After`.
84. **Bearer tokens**: the body `typ` must be `Bearer` (ID and refresh tokens
    are refused); a `crit` header or a header `typ` other than `JWT` /
    `at+jwt` is refused; `nbf` is enforced.
85. **Media capacity**: the chart's RTP range 16384-32768 holds about 4,096
    relayed calls, below Helm `max_calls` 5000; past it INVITEs get 503 with
    `Retry-After`.
86. **Terminate mode** strips every `a=crypto` (SDES-only peers get 488), and
    the sidecar needs a `sha-384` fingerprint (a `sha-512`-only peer fails).
87. **`sips:` Request-URIs** route only to TLS trunks; with none the call gets
    503 with `Reason: Q.850;cause=79`.
88. **IPv6 sources are keyed by /64** (`rate_limit.ipv6_prefix_len`): hosts in
    one /64 share `per_ip_rps`, blocks and the 128-connection cap.
89. **Request-URI users** that are empty, over 256 bytes or 32 digits, or
    cannot be canonicalised get the no-route answer; `;phone-context` is
    dropped.

**Soft client.** Not released with 0.11.0. Its BREAKING sections below
(TLS-only builds, DTLS-SRTP on TLS accounts, OS-keystore credentials,
card-backed signer, service-domain-bound provisioning) apply when a
`client-v*` release is cut. Builds from source that stored credentials in
`credentials.enc`: rotate those SIP passwords and revoke those refresh tokens.

### Library API changes (BREAKING, Rust crates only)

No operator action; details are in the sections below.

- **uc-crypto:** `Aes256GcmKey::seal` and `aead::seal_with_random_nonce`
  are removed; seal with `aead::RandomNonceKey`.
- **uc-codecs / uc-media-engine:** `AudioCodec::decode_fec(next_packet,
  output)`, new `CodecError` variants, `StreamStats` loss fields removed.
- **proto-dtls:** `DtlsSession`, `Handshake` and the verifiers are
  deprecated for `DtlsAssociation`; `DtlsSession::new` takes fingerprints;
  `UseSrtpExtension::decode` rejects an MKI; `activate_cipher` changed.
- **Others:** proto-jwt `Validator::new` returns `Result`; proto-ice check
  APIs take the raw datagram; proto-sip `preprocess_route_information` and
  `SipError`; uc-transport `TransportError::AcceptFailed`; uc-routing
  `SbcRouteOutcome`; sbc-media-core `MediaPipelineConfig.recording`; the
  dormant uc-webrtc, uc-aaa, uc-storage and uc-cluster APIs.

### Changed (release)

- Workspace version 0.10.0 → 0.11.0 (70 crates; `uc-dns`, `uc-t38` and
  `client-gui-tauri` keep their own 0.1.0). `Cargo.lock` changes only those
  entries and the rustix bump below.
- Helm `sbc` chart version and appVersion 0.10.0 → 0.11.0.
- Helm `central-config` chart 0.2.0 → 0.3.0, because its template changes
  since 0.10.0 are breaking (no default database password, cnpg DSNs with
  `sslmode=verify-full`); appVersion 0.8.0 → 0.11.0, the version of the
  `central-config-api` image that the `sbc-v0.11.0` tag publishes.
- rustix 1.1.5 → 1.1.6 (lock only), fixing RUSTSEC-2026-0486 (xattr
  functions mark unwritten bytes initialised; unsound, informational). No
  SBC binary links rustix; it reaches client and test crates via tempfile.
- Helm `sbcClientConfig.image.tag` `"0.7.0"` → `"0.11.0"` (it was not bumped
  since 0.7.0). `sbcClientConfig.extraCaCert` defaults to empty: the old
  default, an RSA-4096 CA, could not anchor a chain under the P-384-only
  verifier (checklist item 44).
- `release-sbc.yml` sets `flavor: latest=false`: `docker/metadata-action`
  added `latest` to every `sbc-v*` push, although the release-signing entry
  below says `latest` is no longer updated.
- `deny.toml` ignores RUSTSEC-2026-0459 (justified in `.cargo/audit.toml`)
  and RUSTSEC-2026-0543 (chrono unmaintained, no safe upgrade; migration to
  `jiff` or `time` is a follow-up), so `cargo deny check` passes again.
- `deploy/helm/sbc/DEPLOYING.md`: chart version references 0.8.0 → 0.11.0,
  and a "from 0.10.0 to 0.11.0" step that scales sbc-api to zero first.
- proto-dtls deprecations carry `since = "0.11.0"`, the first release that
  ships them (they said 0.10.0).

### Security (SBC, changes their PRs did not record)

- **Terminate mode: one SRTP context per key and direction, no RTP+1
  relay** (POA&M-343, #215). Non-muxed RTCP is no longer relayed in
  terminate mode and no RTP+1 socket is bound (RFC 5761 / RFC 5764 §4.1
  deviation).
- **Media relay latching** (POA&M-344..346, #217): SRTP and DTLS legs latch
  only on packets that authenticate or come from the signalled address;
  opaque legs latch on the exact source with a bounded grace fallback; RTP
  port pairs come from a randomised free list.
- **BYE is checked against the dialog** (#132): the From tag, the To tag and
  the source IP must be the leg's (481 or 403). Before, the Call-ID alone
  ended a call.
- **IPv4-mapped peers are canonicalised on stream transports** (#213): TCP,
  TLS and WebSocket listeners on `[::]` report IPv4 peers as plain IPv4, as
  UDP does, for the source blocklist, trunk classification, VPS and CDR
  `from_trunk`.
- **Dependencies:** kube 3.1 → 5.2 and k8s-openapi 0.27 → 0.29
  (RUSTSEC-2026-0600, #264; only behind `uc-discovery`'s `kubernetes`
  feature, which no shipped binary enables; rustls on aws-lc-rs, not ring);
  url 2.5.8 → 2.5.9 and cookie 0.18.2 → 0.18.3 (RUSTSEC-2026-0592,
  RUSTSEC-2026-0594, #245).
- uc-cdr: the CDR writer closes its queue and clears `writer_alive` before
  it acknowledges shutdown (#183).

### Added (SBC, not recorded by its PR)

- `[cluster.admission]` `split = "per_node"` (default) or `"divide"` with
  `expected_nodes` (POA&M-1, #168): with `divide` each node enforces
  floor(cap / N) of `general.max_calls`, `max_registrations` and trunk
  `max_calls`. Cluster builds only.

### Security (SBC DTLS sidecar on pion/dtls v3.1.16, POA&M-335, 336, 520; supersedes #223)

Affects only SBCs that terminate DTLS-SRTP (`sbcDaemon.dtlsTerminate.enabled`).
Rebuild the `dtls-terminator` image. Tested in local runs on macOS arm64
(2026-11-29): the sidecar's Go tests under FIPS with the race detector, and
the four DTLS-SRTP interop suites of the `SRTP audio gate` against a sidecar
and test peer built on v3.1.16. In CI on Linux, `Sidecar DTLS (Go/FIPS)`
([run](https://github.com/192d-Wing/usg-uc/actions/runs/46327159877)) and
`SRTP audio gate`
([run](https://github.com/192d-Wing/usg-uc/actions/runs/46327159864)) passed
on the merge commit d876fa93 (#272).

- **pion/dtls v3.1.5 -> v3.1.16** in `sidecar/dtls-terminator` and
  `sidecar/srtp-test-peer` (indirect: `pion/transport` v4 -> v5). The
  profile is unchanged: DTLS 1.2, `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384`,
  P-384 only, ECDSA P-384/SHA-384, extended master secret required.
- **Interop: clients that list secp384r1 after another group now connect
  (POA&M-336 closed).** pion now picks a group from the client's list that
  is in its configuration, so such a client gets P-384 instead of being
  refused.
- **pion now enforces more of the profile itself:** the CertificateVerify
  scheme as client, the server's group as client, and, after the handshake,
  it discards unprotected alerts, ChangeCipherSpec and application data.
  The sidecar's own checks stay as a second line, now also tested end to
  end (`TestGuardTripThroughRun`). POA&M-335 is narrowed: the short window
  before the plaintext gate armed is closed. A forged in-profile
  `ServerKeyExchange` or plaintext alert can still end a handshake.
- **pion now verifies the client's Finished as server** (v3.1.5 did only on
  session resumption, which the sidecar does not use). Client certificates
  are required, so their CertificateVerify already covered the transcript.
- **Still bounded by the sidecar, newly so:** in v3.1.16 a handshake
  fragment pion keeps holds on to pion's copy of its whole record, while
  pion counts only the fragment's bytes. Without the sidecar's budgets one
  peer could pin up to about 8 MiB this way; with them, at most about
  32 KiB per association: 16 KiB before the handshake and 16 KiB after it
  (POA&M-520).
- Tests that pinned v3.1.5 behaviour were rewritten for v3.1.16, and
  `TestPreHandshakeRecordPinningIsBounded` is new. Dependabot PR #223 only
  bumped `go.mod` and failed those tests and the test peer's build.

### BREAKING (SBC, VPS rule matching and translated-number screening, SR-28, SR-31, SR-32, POA&M-530..532 closed)

Tested in local runs on macOS (2026-11-27). Operator details: SBC admin
guide, "VPS Rule Matching".

- **BREAKING:** `[[vps.rules]] source_ip` takes an exact IP address, a CIDR
  network or `*`. Other values, including partial wildcards such as
  `198.51.100.*`, now fail config validation. Matching is by address or
  network, no longer by substring, so CIDR deny rules now take effect and
  an exact-IP allow rule admits only that address (POA&M-530). Exact-IP
  rules keep working. Rewrite `a.b.c.*` as `a.b.c.0/24`.
- The caller number for `blocked_caller_prefixes` and `caller_prefix`
  rules is read from From URIs whatever the case of the scheme
  (POA&M-531).
- When a route-pattern or dial-plan transform changes the called number,
  route-pattern blocks and VPS deny rules run again on the translated
  number. A match refuses the call with 403 (or the rule's status) before
  it reaches the trunk. `default_action` is not applied a second time, and
  emergency calls are not screened again (POA&M-532).

### Security (soft client ICE and SBC zone STUN discovery, SR-17, SR-33, POA&M-500..502)

Tested in local runs on macOS (2026-11-27); no interoperability run against
another ICE agent. Operator details: SBC admin guide, "Zone external IP and
STUN discovery".

- **proto-stun:** MESSAGE-INTEGRITY is now standard HMAC-SHA1 over the
  RFC 8489 §14.5 byte range, verified on receive (`verify_integrity`,
  `has_valid_fingerprint`), and tested against the RFC 5769 vectors. It was
  HMAC-SHA-384 truncated to 20 bytes over the wrong length, which no other
  agent accepts. Attributes after MESSAGE-INTEGRITY (other than FINGERPRINT)
  are ignored. HMAC-SHA1 is a documented CNSA exception (POA&M-500), in
  `uc_crypto::interop` behind the new `stun-hmac-sha1` feature.
- **proto-ice / soft client:** connectivity-check requests and responses are
  acted on only after FINGERPRINT, USERNAME and MESSAGE-INTEGRITY verify;
  other requests get an unsigned 400/401 or are dropped, other responses are
  discarded. A response from an address other than the check target fails
  the check. Role conflicts follow RFC 8445 §7.3.1.1 (both branches were
  inverted). ufrag, password, tie-breaker and transaction IDs come from the
  aws-lc DRBG instead of a clock-seeded generator. Remote candidates are
  capped at 32 and pairs at 100. Residuals: POA&M-501.
- **Breaking (proto-ice API):** `ConnectivityCheck::process_response` takes
  the raw datagram and source; `IceStunServer::process_request` takes the
  raw datagram and returns `RequestOutcome` (encode it with
  `encode_response`); `ConnectivityChecker::perform_check` no longer takes a
  password; new `ConnectivityCheck::encode_request`, `IceError::Unauthenticated`.
- **Breaking (SBC config):** `[[zones]] external_ip = "stun"` (public default
  server) and host-name STUN servers are rejected; use a literal IP or
  `"stun:<ip>:<port>"` for a server you operate. After the first answer a
  different STUN answer is not applied; it is logged and audited. New
  `[transport] stun_accept_external_ip_change` (default `false`) applies a
  change after two agreeing refreshes. Residual: POA&M-502.
- **Breaking (Helm, sbc chart):** new required value
  `sbcDaemon.config.outside_external_ip` (public IP or `stun:<ip>:<port>`);
  the outside zone no longer renders `external_ip = "stun"`. Site values
  must set it before upgrading.

### Security (SBC DTLS sidecar and media relay, bounded pre-handshake DTLS input, SR-13, POA&M-520)

Tested in local runs on macOS (2026-11-27). Applies with
`media.srtp.mode = "Terminate"`.

- **Sidecar:** before a leg's handshake completes it hands at most 32
  datagrams and 16 KiB to the DTLS stack; handshakes in progress share a
  32 MiB pool, returned when each handshake ends (completed, failed or timed
  out). Unprotected handshake fragments with a message sequence number the
  peer's role never sends are dropped for the whole association, and an
  association hands it at most 128 handshake fragments over its life
  (protected handshake records longer than a `Finished` are dropped). Before,
  this input was bounded only by the DTLS stack's own 2 MB per association.
- **Sidecar, after the handshake:** the handshake-class budget (32
  datagrams in 60 s) also has a 16 KiB byte limit and now counts protected
  handshake records, so a retransmitted `Finished` is counted too.
- **SBC relay:** the handshake pump forwards at most 32 datagrams and
  16 KiB per handshake to the sidecar, in addition to its rate limit; drops
  are counted as `dropped_budget` in the existing handshake warn line.
- **Logs:** the sidecar's once-a-minute `sessions:` line adds
  `handshake_pool_bytes` and `handshake_pool_refused`; one line per session
  reports datagrams withheld from the handshake.
- **Sizing:** for hostile peers, size the sidecar with
  `16 MiB + max_calls x 260 KiB` (was `x 278 KiB`, which left out the
  pre-handshake case). Helm defaults are unchanged. POA&M-335 and POA&M-342
  wording is corrected.

### Security (SBC, anchored SDP and media targets; no-route announcement ports, SR-18, SR-19, SR-25, POA&M-480..482)

Tested in local runs on macOS (2026-11-27).

- **SDP rewrite (anchored media):** `a=candidate`, `a=remote-candidates`,
  `a=end-of-candidates`, all `a=ice-*` attributes and `a=rtcp:` are now
  removed from SDP the SBC anchors (offer, answer, re-INVITE, hold, resume).
  RTCP defaults to the anchored RTP port + 1. `a=rtcp-mux`, `a=rtcp-fb` and
  `a=rtcp-rsize` are kept. ICE-only peers (WebRTC browsers) cannot use
  anchored media (POA&M-480).
- **Media relay targets:** an SDP media address is used as the relay remote
  only when admitted for its leg. Every leg: no SBC address (zone signalling,
  media or external IP). A leg that is not a configured trunk: no port below
  1024, no configured trunk host, and no internal address
  (`topology_hiding.internal_networks`, or the built-in private ranges when
  hiding is off) when its signalling peer is external. A refused address is
  logged and not relayed to. Residuals: POA&M-481.
- **Behaviour change:** a relayed INVITE whose media session cannot be
  created (for example the RTP port range is exhausted) is now refused with
  503 and `Retry-After` (CDR release cause `media_failure`) instead of being
  answered with no relay.
- **No-route announcements:** the in-process player returns its RTP pair to
  the relay pool when playback ends; with a remote media plane it binds an
  ephemeral port and no longer allocates on a media node. Audio is sent only
  to the INVITE's source IP unless the INVITE came from a configured trunk.
- **New startup warning** `config.media_capacity_warning`: the RTP port range
  has fewer than 2 pairs per admissible call (`general.max_calls` share plus
  the emergency reserve). The shipped defaults trigger it; it is a warning,
  not an error (POA&M-482).
- **Libraries:** `sbc-media-core` `MediaController` gains
  `allocates_local_ports` and `release_ports` (both defaulted);
  `sbc-config` adds `validate::media_capacity_warnings` and
  `RTP_PAIRS_PER_CALL`.

### Security (SBC, SIP request-path load bounds, SR-20, SR-21, SR-24, POA&M-490, 491)

Tested in local runs on macOS (2026-11-27).

- **Transaction table cap:** each server transaction map (INVITE,
  non-INVITE) holds at most 65,536 entries (fixed). A new request past the
  cap gets 503 with `Retry-After: 5`; a CANCEL or an in-dialog non-INVITE is
  processed statelessly; a re-INVITE gets 503; emergency INVITEs get 1,024
  extra entries. New metric `sbc_transaction_table_full_total`.
- **OPTIONS** no longer opens a server transaction: it is answered locally,
  and a retransmission gets a fresh 200 instead of a stored copy.
- **Transaction sweep:** the backstop age sweep runs at most once per second
  instead of on every new transaction once a map passes 1,024 entries.
- **Source admission and trunk resolution:** regression tests that INVITE
  admission cost does not grow with the number of registrations and that
  trunk host names are resolved before the trunk map lock is taken (both
  fixed by SR-04, #262).

### Security (SBC, STIR/SHAKEN verification, SR-35, SR-36, POA&M-510 to 512)

Tested in local runs on macOS (2026-11-27).

- **Changed:** the STI certificate cache is keyed by the canonical `x5u`
  URL (host case, explicit `:443`, trailing root dot and an empty path no
  longer make separate entries or fetches).
- **Changed:** an `x5u`/`info` URL with a fragment (`#...`) is refused by
  URL policy without a fetch (the existing bad-`info` failure, 436 under
  `reject`).
- **Changed:** one SIP source can run at most 2 concurrent certificate
  fetches to one `x5u` host (the per-host cap stays 4); over the cap the
  call takes the existing `cert-fetch-busy` path.
- **Fixed:** with `stir_shaken.verification.require_identity = true`, an
  INVITE whose Identity headers are all non-SHAKEN (for example
  `ppt=div`) is now rejected with 428, as an INVITE without Identity is.
  Before, it passed with `verstat=No-TN-Validation`.
- POA&M-512 (open, accepted risk): URLs differing only in query string are
  still separate cache entries.

### Security (SBC, TLS certificate revocation with CRL files, SR-29, POA&M-401 phase (a))

Tested in local runs on macOS (2026-11-27). Operator details: SBC admin
guide, "Certificate revocation (CRL files)"; design:
`docs/TLS-REVOCATION-DESIGN.md`.

- **New, off by default:** CRL checking of peer certificates on the
  SIP-TLS mTLS listener (`security.tls_crl_path`), TLS trunks with or
  without `tls_client_cert` (`security.trunk_tls_crl_path`), the SIPREC
  recorder (`recording.srs_tls_crl_file`) and the CDR syslog collector
  (`cdr.syslog.crl_path`). A CRL path is a PEM or DER file or a directory.
  Without a CRL path nothing changes.
- **New `[security.revocation]` table**, one policy for every path:
  `check_depth` (`chain` | `end_entity`), `client_unknown` and
  `server_unknown` (`deny` | `allow`), `expired_crl` (`reject` | `ignore`),
  `require` (every enabled TLS path needs a CRL path). Defaults: `chain`,
  `deny`, `deny`, `reject`, `false`. Unknown keys are rejected.
- **Validation:** CRL paths must be absolute; a CRL path without its TLS path
  (`require_mtls` + `tls_ca_path`, `trunk_tls_ca_path`, recording enabled,
  CDR syslog enabled) is a config error.
- **Startup:** a CRL that cannot be loaded fails that TLS path like a bad CA
  bundle. A CRL past `nextUpdate` does not stop the SBC; it is logged and
  audited, and with `expired_crl = "reject"` the handshakes that need it fail.
  CRLs are read at startup only: restart to apply a new CRL.
- **Audit and metrics:** `TlsRevocationListLoaded` at startup per path;
  `TlsPeerCertificateRejected` per refused peer, aggregated per path and
  reason over 60 s; `tls_revocation_rejections_total{role,reason}`,
  `tls_revocation_enabled{role}`, `tls_crl_next_update_seconds{role}`.
- **Helm (sbc chart):** `sbcDaemon.trunkTls.crlConfigMap` / `crlSecretName`
  (mounted as a directory at `/etc/sbc/trunk-crl`) and
  `sbcDaemon.revocation.*`.
- **Libraries:** `uc-transport` adds the `revocation` module,
  `create_server_config_with_revocation`, `create_client_config_verified`
  and `TransportError::TlsPeerCertificateRejected`; `uc-syslog`
  `SyslogTlsConfig` gains `crl_file` (code that builds the struct field by
  field must add it); `uc-metrics` `Gauge::set_existing_with_labels`.
- Still open (POA&M-401): CRL reload, expiry warnings, OCSP, CRL download,
  gRPC mTLS, management-plane HTTPS.

### BREAKING (SBC, announcement server mTLS, destination policy and caps, SR-41, POA&M-434, 435)

Tested in local runs on macOS (2026-11-23); the rendered-chart tests need
the helm binary and ran locally only. Operator details:
`deploy/helm/sbc/DEPLOYING.md` "Announcement server mTLS" and "Upgrading to
the announcement server hardening release (SR-41)".

- **`sbcAnnouncement.enabled` requires `sbcDaemon.grpcMtls.enabled`**
  (IA-3, SC-8) and either `sbcDaemon.grpcMtls.clusterIssuer` or both
  `sbcAnnouncement.grpcMtls.serverSecretName` and `daemonClientSecretName`.
  Rendering fails otherwise. With an issuer the chart issues ECDSA P-384
  server and daemon client certificates (daemon SAN
  `<fullname>-sbc-daemon`) and sets an `https://` URL.
- **The pod refuses to start off loopback without certificates.** A
  non-loopback `SBC_ANN_GRPC_LISTEN` (the default is `0.0.0.0:9095`) needs
  all of `SBC_ANN_GRPC_TLS_{CERT,KEY,CLIENT_CA}_FILE` and a non-empty
  `SBC_ANN_GRPC_ALLOWED_CLIENT_NAMES`; otherwise it exits 2. Every Play
  needs a client certificate whose SAN DNS or URI is allow-listed (not the
  CN). The listener is TLS 1.3 CNSA only (`TLS_AES_256_GCM_SHA384`,
  ML-KEM-1024 / P-384, ECDSA P-384 signatures). Out-of-range cap, delay,
  CIDR or lab-flag values also exit 2.
- **Daemon TLS variables.** `SBC_ANNOUNCEMENT_TLS_{CA,CERT,KEY}_FILE` are all
  or none. With them `SBC_ANNOUNCEMENT_URL` must be `https://`; without them
  only a loopback `http://` URL is accepted. TLS variables without a URL,
  and a bad `SBC_ANNOUNCEMENT_ALLOWED_DEST_CIDRS`, stop the daemon at
  startup (exit 2).
- **The pod exits on a certificate change.** It checks its certificate, key
  and client CA files every 30 s and, after a change and a random 0-10 s
  delay, exits with code 3 so Kubernetes restarts it with the new files.
- **gRPC Health is removed from the pod.** Liveness and readiness probes are
  now `tcpSocket` on 9095. External gRPC health checks against the pod no
  longer work.
- **Refusals are final: 503 or 480, no in-process fallback.** (SC-5, SC-7) A
  pod refusal gets 503 for a cap (`RESOURCE_EXHAUSTED`) and 480 otherwise. A
  TLS handshake or certificate failure, or a client PEM error, gets 480.
  The daemon plays in-process only on DNS failure, a TCP connect
  refused or reset before TLS, or the 2 s setup timeout (POA&M-435).
- **Caps and destination policy.** The pod allows 128 concurrent plays per
  replica, 32 per destination IP and 30 s per play by default
  (`sbcAnnouncement.maxPlays`, `maxPlaysPerDestination`,
  `maxPlaySeconds`); `initial_delay_ms` is at most 2000. In-process
  playback has fixed limits of 128 / 32 / 30 s and answers 503 when full.
  Unspecified, broadcast, multicast, link-local and loopback destinations
  are refused, including inside NAT64 / 6to4 addresses. Set
  `sbcAnnouncement.allowedMediaCidrs`: empty admits any unicast address.
  Refusals are logged, not audited (POA&M-434).
- **sbc-media log text.** The MediaController refusal line is now
  `"gRPC call refused"` with `service = "MediaControllerService"` (was
  `"MediaController call refused"`). Update log alerts that match the old
  text.

### BREAKING (SBC, OIDC JWKS fetch bounds and sbc-api fail-closed OIDC client, POA&M-423, 424)

Affects every SBC service that validates OIDC bearer tokens: `sbc-daemon`
(REGISTER bearer), `sbc-client-config-server`, `central-config-api` and
`sbc-api-server`. The soft client does not link the JWKS cache. Tested in
local runs on macOS arm64; no CI run yet.

- **sbc-api-server refuses to start when `SBC_OIDC_EXTRA_CA_CERT_FILE` is
  set but unusable.** (SC-8, SC-23, SI-10) With `SBC_OIDC_ISSUER` and
  `SBC_OIDC_AUDIENCE` set, a file that cannot be read, is not PEM, or holds
  no certificate now stops startup with `state init failed` and
  `operator OIDC http client setup failed: SBC_OIDC_EXTRA_CA_CERT_FILE
  <path>: ...` (exit code 3). An HTTP client build error does the same.
  Before, the error was logged, the pod started, every OIDC bearer got 401
  and only the legacy admin login worked. Blank or unset is unchanged (no
  extra CA). All certificates in a PEM bundle are added. Check the file
  before upgrading. The chart default (`sbcClientConfig.extraCaCert`,
  mounted at `/etc/ssl/extra-ca/oopl-ca.pem`) parses.
- **sbc-api-server OIDC client: 5 s connect and 10 s per-request timeouts,
  redirects not followed.** (SC-5, SC-8)
- **JWKS and discovery fetches: redirects refused, bodies capped, whole
  refresh bounded.** (SC-5, SC-8, SI-10) In every service listed above:
  - A redirect on the discovery document or the `jwks_uri` fails the
    refresh. The issuer's `/.well-known/openid-configuration` and its
    `jwks_uri` must answer directly with 2xx. Callers whose client follows
    redirects still send the request to the redirect target before the
    response is refused (POA&M-424).
  - The discovery document is capped at 64 KiB and the JWKS at 256 KiB
    (Content-Length and the body read).
  - A refresh (both GETs and body reads) is bounded to 10 s and fails as
    unavailable (`fetch timed out`).
  - The `jwks_uri` must be `https`, or use the issuer's own scheme. A
    plain-`http` `jwks_uri` under an `https` issuer is refused, and so is
    any other scheme.
  A failed refresh leaves the cached keys in place. A token whose `kid` is
  not cached gets 401 until a refresh succeeds.
- **One JWKS refresh at a time per cache.** (SC-5) Concurrent misses for an
  unknown `kid` wait for the single in-flight refresh and share its result.
  The 30 s refresh window is restarted when the fetch ends. A caller that
  is cancelled mid-fetch no longer abandons the fetch: it completes and the
  keys are stored. Any token, including one with a made-up `kid`, can
  still use the 30 s window and delay a real key rotation by up to 30 s
  (POA&M-423).
- **proto-jwt API (additive, plus one constraint).** New
  `jwks::DEFAULT_FETCH_TIMEOUT` (10 s) and `JwksCache::with_fetch_timeout`.
  `JwksCache::refresh` (and `get_key` on a miss) must now run inside a
  Tokio runtime, because the fetch runs on a spawned task. All in-tree
  callers already do. Other signatures are unchanged.
- **Dependencies.** No new crates; `Cargo.lock` is unchanged. In proto-jwt,
  `serde_json` moves from a dev-dependency to a normal dependency (capped
  bodies are parsed from bytes), and tokio gains the `rt` and `time`
  features. No crypto dependency changes.

### BREAKING (SBC, audit file rotation and capacity; CDR retention and attempts stream, SR-42, SR-43, POA&M-133 closed, POA&M-430..433)

Operator details: `docs/SBC-ADMIN-GUIDE.md` (audit file rotation and
capacity; CDR retention and attempts stream) and `deploy/helm/sbc/DEPLOYING.md`
"Upgrading to the CDR retention release".

- **Audit files rotate and are bounded.** (AU-4, AU-5) With an audit path
  set, the file rotates to `<path>.<20-digit number>` and at most
  `(audit_max_files + 1) x audit_max_file_mb` stays on disk (default
  17 x 64 MiB). New `[logging]` keys: `audit_max_file_mb` (1..=4096,
  default 64), `audit_max_files` (1..=1024, default 16), `audit_on_full`
  (`overwrite_oldest` default, or `stop`). sbc-api-server:
  `SBC_API_AUDIT_MAX_FILE_MB`, `SBC_API_AUDIT_MAX_FILES`,
  `SBC_API_AUDIT_ON_FULL`; central-config-api: `CENTRAL_API_AUDIT_*`, same
  ranges and defaults. An invalid value stops startup. `overwrite_oldest`
  deletes the oldest rotated file: ship rotated files off-box first.
- **New audit events.** `audit_file_rotated` (first record of each new
  file), `audit_file_deleted`, `cdr_file_deleted`, and drop reason
  `capacity_exhausted`. Parsers must accept them.
- **`sbc-cli audit verify <path>*`** checks a rotated set as one chain and
  cross-checks each rotated file's SHA-384.
- **Unauthenticated rejects are aggregated.** (AU-3, SC-5) Source-admission
  403s and bearer REGISTER failures are recorded per source /24 or /64 per
  window, with `;count=<n>;prefix=<prefix>`; `source_ip` is a sample. Each
  signalling class writes at most 256 records per window; the rest become
  one `<class>:over-budget;count=..;keys=..;top=..` summary. Bearer
  failures use `bearer:<RFC 6750 code>` or `bearer:forbidden`.
- **CDR: unanswered attempts move to their own stream.** (AU-11) With
  `separate_attempts = true` (default), only answered calls stay in
  `cdr-{node}-*` (schema v4, unchanged). Every unanswered attempt (rejects,
  failed, busy, no answer, cancelled) goes to `cdra-{node}-*`, schema v5
  with `"stream":"attempts"` and `record_id` `{node}-a{sequence}`. Billing
  and reporting that read unanswered attempts must also read `cdra-*`.
  `sbc-cli cdrs verify` runs per stream (`cdr-*` and `cdra-*` separately).
  `separate_attempts = false` keeps the single v4 stream.
- **CDR retention by age.** `retention_days` is authoritative;
  `retention_files` is a safety cap. Config is rejected when
  `files x rotate_interval` does not cover `days` for a stream. Defaults:
  `retention_files` 2232 (was 168). New keys: `attempts_retention_files`
  (default 2232, at least 1 with `separate_attempts`),
  `attempts_retention_days` (90), `attempts_rotate_size_mb` (1..=4096,
  default 4). Early cap deletions are audited and counted in
  `sbc_cdr_files_deleted_early_total`.
- **Helm.** `sbcDaemon.cdr`: `rotateInterval: 6h` (was unset, 1 h),
  `retentionFiles: 372` (was 48), `attemptsRetentionFiles: 372`,
  `attemptsRetentionDays: 90`, `attemptsRotateSizeMb: 4`,
  `separateAttempts: true`; `persistence.size` grows from 1Gi to 8Gi
  (worst case 7.3 GiB). Without volume expansion, keep the existing size
  and lower `rotateSizeMb`.
- **Restart-only keys.** `logging.audit_path`, `audit_max_file_mb`,
  `audit_max_files`, `audit_on_full`, `cdr.separate_attempts` and
  `cdr.attempts_rotate_size_mb` need a restart; a SIGHUP reports them.
- **Still open:** post-admission INVITE denials are audited per request
  (POA&M-431); capacity is configured, not measured (POA&M-430, POA&M-14).

### BREAKING (SBC, sbc chart: dashboard, login and client-config edge TLS, SR-53, POA&M-436, 437)

Only the sbc Helm chart changes. No crate, image, config file, REST/gRPC API,
audit event or CDR field changes, so SIEM and billing parsers are not affected.
The soft client is not affected. Some installs that rendered before now fail
to render until a value is supplied. Tested with helm v4.3.2 (`helm lint`,
`helm template` and the `helm_render` tests). It was not tested against a
live Traefik. The full upgrade text is in `deploy/helm/sbc/DEPLOYING.md` §3
and §8 ("Upgrading to the edge TLS release (SR-53)").

Before, the default render served the dashboard, `/api/v1/auth/login` and
`/v1/client-config` (bearer token) on every Traefik entrypoint, including
cleartext `web`. With no edge, the frontend was a cleartext port-80
LoadBalancer.

**Upgrade checklist for operators** (do these before `helm upgrade`):

1. **A TLS secret is required.** (SC-8, SC-8(1), IA-5(1)(c), CM-6) With
   `sbcClientConfig.enabled` (the default), rendering fails unless
   `sbcClientConfig.ingressTlsSecretName` names a `kubernetes.io/tls` Secret
   for the ingress host. This also applies with `sbcFrontend.enabled: false`.
   Issue an ECDSA P-384 leaf signed with SHA-384.
2. **There is no cleartext dashboard LoadBalancer any more.** With neither
   `gateway.enabled` nor `sbcClientConfig.enabled` set, rendering fails.
   Enable one of the two edges.
3. **New `edge.*` values.** The defaults are `edge.insecureLabHttp: false`
   and these `edge.traefik.*` keys: `entryPoint: websecure`,
   `httpEntryPoint: web`, `httpRedirect: true`, `createTlsOption: true`,
   `tlsOption: ""`, `allowHttpProvisioning: false`,
   `hsts.maxAgeSeconds: 31536000` and `hsts.includeSubdomains: true`.
   - The four flags must be YAML booleans. A quoted `"false"` fails the
     render, so check `--set-string`, Argo CD `forceString` and Flux
     `valuesFrom`.
   - `hsts.maxAgeSeconds` must be at least 31536000.
   - `entryPoint` and `httpEntryPoint` must differ while the redirect or the
     provisioning router is on.
   - `edge.insecureLabHttp: true` restores the old cleartext behaviour and
     prints a warning. Use it in labs only.
4. **Traefik v3 with the `kubernetescrd` provider is required.** The chart
   now ships `traefik.io/v1alpha1` objects: TLSOption `sbc-<site-id>-cnsa`
   and the Middlewares `-hsts`, `-https-redirect` and, when enabled,
   `-provision-marker`. Without these CRDs, `helm install` fails with `no
   matches for kind "TLSOption"`.
   - The Ingress router is bound only to `edge.traefik.entryPoint`, with
     `router.tls`, the TLSOption and HSTS (one year, `includeSubDomains`, no
     preload).
   - Plain HTTP on `httpEntryPoint` gets a 301 from a redirect-only Ingress,
     `sbc-<site-id>-client-config-redirect`. With `httpRedirect: false` it
     gets a 404 instead.
   - If your entrypoints are not named `websecure` and `web`, set the names.
     A wrong name makes the dashboard unreachable. It does not fall back to
     HTTP.
5. **The edge TLS profile is TLS 1.3 only, with P-384 only and `sniStrict`.**
   (SC-13, SC-23) Clients that offer only TLS 1.2, X25519 or a hybrid ML-KEM
   group fail the handshake. Go cannot restrict TLS 1.3 suites, so
   AES-128-GCM and ChaCha20 can still be negotiated (POA&M-436).
   - If the cluster has its own TLS policy, set `createTlsOption: false`
     and set `tlsOption: "<ns>-<name>@kubernetescrd"`. An empty ref fails,
     and so does a ref to the cluster `default` TLSOption. The profile then
     depends on the operator's object.
6. **Set the cluster `default` TLSOption once per cluster.** Handshakes
   without SNI, or with an unknown SNI, use Traefik's `default` TLSOption
   and not the chart's. Set it to TLS 1.3, `CurveP384` and `sniStrict`.
   DEPLOYING §3 has an example manifest.
7. **The Gateway certificate is re-issued as ECDSA P-384** (only with
   `gateway.enabled`). The cert-manager Certificate now requests
   `privateKey: {algorithm: ECDSA, size: 384, rotationPolicy: Always}`, so
   an existing RSA certificate is re-issued on upgrade. Use an issuer that
   signs with SHA-384, and update any clients that pin the old key. The
   Gateway API has no TLS version or suite control (POA&M-437).
8. **Phones that provision over plain HTTP** now get a 301 to https. Point
   them at `https://`. For phones that cannot use HTTPS, the opt-in legacy
   exception `edge.traefik.allowHttpProvisioning: true` (requires
   `sbcFrontend.enabled`) adds a `/provision/`-only HTTP router,
   `sbc-<site-id>-provision-http`. A marker header makes the frontend nginx
   answer 403 to anything outside `/provision/`.
   - **Credential exposure while it is on:** the static per-device
     `?token=` (POA&M-120) and the provisioning documents, which hold the
     phone's SIP digest password and any LDAP bind password, cross the
     network in cleartext. A captured token can be replayed (POA&M-437).
     Use it only on an isolated phone VLAN, for as short a time as
     possible.
   - **After turning it off,** rotate `SBC_PROVISION_SECRET` (re-mint the
     tokens with `sbc-provision-server --mint-token`), and rotate the SIP
     and LDAP credentials of every phone that provisioned over HTTP.

The bundled Postgres `sslmode: disable` is unchanged (POA&M-384).

### Changed (SBC, CI: Helm chart job)

- **CI:** new `helm` job ("Helm charts"). It runs `helm lint` on both
  charts and `cargo test -p sbc-integration-tests --lib helm_render --
  --ignored`, and it is required by `ci-ok`. It is gated by a new `changes`
  output, `sbc`, which is true on push, on shared changes, or when the
  `sbc` filter fires (that filter already covers `deploy/helm/**`).
- **Supply chain (SI-7, SR-3):** helm v4.3.2 is downloaded from the official
  `get.helm.sh` tarball and checked against a pinned sha256. No third-party
  action is added. The job token is `contents: read`. The existing actions
  are reused at their pinned SHAs, and rust-cache runs with
  `save-if: false`. No Rust dependency changes, and `Cargo.lock` is
  unchanged.

### Security (SBC, stream framing and stream rate limiting, POA&M-445, 446, 447)

- **Stream framing is incremental.** (SC-5, SI-10) Framing work is linear in
  bytes received: the end-of-headers search resumes where it stopped and
  each message head is parsed once.
- **New `transport.max_header_bytes`** (default 16384, validated
  1024..=65535). (SI-10, CM-6) A stream connection, including an
  SBC-dialled trunk connection, that buffers more than this before the
  blank line is closed with no response (POA&M-445). It counts as a framing
  error.
- **Over-rate keep-alive pings get no pong.** (SC-5, POA&M-447) The first
  ping run per connection in each max(15 s, idle/4) window is free. A
  faster run over `rate_limit.per_ip_rps` gets no pong and no activity
  credit; a blocked source is closed. On WS a message holding only CR/LF
  bytes is charged as a ping run. Deviates from RFC 5626 §5.4.
- **Over-rate partial data closes the connection.** (SC-5, POA&M-446) A
  partial message costs one per-source token per 4,096 bytes beyond the
  first 4,096, at most the per-source burst per read, with the remainder
  owed on the next read. A discarded partial WS message costs one token.
  Charged to the per-source limiter only, never `global_rps`, and nothing
  is charged when `rate_limit.enabled = false`. Peers sending large
  messages back-to-back may need a higher `per_ip_rps`.
- **WebSocket: one SIP message per WS message.** (SI-10, RFC 7118 §5,
  RFC 3261 §18.3) Bytes after the first SIP message are discarded and
  counted as a framing error unless they are only CRLFs.
- **An oversized Content-Length gets 513** (RFC 3261 §21.5.14) instead of
  400.
- A stream buffer that exceeds 65,535 bytes without a complete message is
  counted in `framing_errors` and the `framing` audit record when closed.
- **The stream framer buffer is capped and released.** (SC-5, SC-6) A read
  that would take it past 65,535 bytes is refused before the buffer grows
  (the connection closes as above), capacity never exceeds 65,535 bytes
  (no doubling to 128 KiB), and an empty buffer over 8 KiB is released
  after a frame.
- New Debug-only counters `header_too_large` and `stream_rate_closed`
  (POA&M-93).

### BREAKING (SBC, API-key digests are SHA-384 only, POA&M-211)

SBC only (sbc-api-server; the daemon does not read API keys). Affects every
deployment that uses API keys.

- **`SBC_API_KEY_SHA256` is replaced by `SBC_API_KEY_SHA384`.** (IA-5,
  SC-13, CNSA 2.0) API keys are matched by their SHA-384 hex digest. A
  non-blank `SBC_API_KEY_SHA256` now stops startup, and so does any
  `SBC_API_KEY_SHA384` entry that is not 96 hex characters. There is no
  dual-accept period. **Adapt:** for each key, set
  `SBC_API_KEY_SHA384` to the output of
  `printf %s "$KEY" | sha384sum | cut -d' ' -f1` (comma-separated), and
  remove `SBC_API_KEY_SHA256`. The keys themselves do not change.
- `apikey:<id>` audit ids are derived from the digest, so each key gets a
  new id after the upgrade. **Adapt:** re-map API-key ids in the SIEM.

### BREAKING (SBC, management-API audit names the actor; `updated_by = 'local:<actor>'`, POA&M-386, 427, 428, 429)

SBC only; the soft client is not affected. No config key or CDR field
changes; one new optional variable (`CENTRAL_API_TRUSTED_PROXIES`). Affects
site databases, the upgrade order of `sbc-config-sync` and `sbc-api`, API
clients that write through the sbc-api proxy, and SIEM parsers of the audit
log. Tested locally against Postgres 16 (2026-11-23). Operator details:
`docs/API-REFERENCE.md` "Audit of logins and writes".

- **Locally written rows carry `updated_by = 'local:<actor>'`.** (AU-3,
  CM-3, CM-5) Before, every row written through sbc-api carried `'local'`.
  Now the value is `local:` plus the writer's actor id, capped at 250 bytes
  (256 with the prefix): for example `local:admin:admin`,
  `local:oidc:<sub>@<iss>`, `local:apikey:<id>`. The legacy JSON migration
  writes `local:system:json-migration` and the daemon DID seed
  `local:system:seed`. Rows written before this release keep `'local'`; both
  forms are treated as local origin. **Adapt:** a report or script that
  matches `updated_by = 'local'` must also match `LIKE 'local:%'`.
- **Upgrade order: `sbc-config-sync` at or before `sbc-api`.** An older
  `sbc-config-sync` treats a `local:%` row as central, so central would
  overwrite the local edit, and the edit would not be uploaded. The chart
  rolls both in one release; when the images are pinned separately
  (`sbcConfigSync.image.tag`, `sbcApi.image.tag`), upgrade sync first or in
  the same release.
- **Downgrade rule.** Keep `sbc-config-sync` at this version, or, before
  rolling it back, rewrite the local markers on the site database:

  ```sql
  UPDATE directory_numbers         SET updated_by = 'local' WHERE updated_by LIKE 'local:%';
  UPDATE phones                    SET updated_by = 'local' WHERE updated_by LIKE 'local:%';
  UPDATE trunk_groups              SET updated_by = 'local' WHERE updated_by LIKE 'local:%';
  UPDATE dial_plans                SET updated_by = 'local' WHERE updated_by LIKE 'local:%';
  UPDATE sbc_partitions            SET updated_by = 'local' WHERE updated_by LIKE 'local:%';
  UPDATE sbc_calling_search_spaces SET updated_by = 'local' WHERE updated_by LIKE 'local:%';
  UPDATE sbc_route_patterns        SET updated_by = 'local' WHERE updated_by LIKE 'local:%';
  UPDATE sbc_route_lists           SET updated_by = 'local' WHERE updated_by LIKE 'local:%';
  UPDATE site_telephony_config     SET updated_by = 'local' WHERE updated_by LIKE 'local:%';
  ```

  This drops the recorded actor from those rows; the audit log keeps it.
- **The sbc-api proxy catch-all is read-only.** (AC-3, CM-5) Paths under
  `/api/v1` that sbc-api does not own still forward `GET` to the daemon.
  `POST`, `PUT` and `DELETE` now answer `405` with `Allow: GET`
  (`{"error":"method not allowed"}`) and no body is forwarded. The refusal
  is audited (`entity=route ... reason=rejected status=405`). The dashboard
  and `sbc-cli` do not write through the catch-all. **Adapt:** send such
  writes to central-config-api, or to the sbc-api route that owns them.
- **Audit record changes for SIEM parsers.** (AU-2, AU-3, AU-12) The event
  types are unchanged; their values change:
  - `AuthMethod` gains `"Password"` (admin login) and `"Session"` (HMAC
    session token or `sbc_session` cookie). A rejected credential is tagged
    `Session`, `Jwt` (three segments) or `ApiKey`. Parsers with a closed
    list of methods must accept both.
  - `AuditDropReason` gains `"aggregated"`, on the `AuditRecordsDropped`
    record a flush emits for failures not written because a table was full
    or the 256 records/s first-emission budget was spent.
  - Login and token failures are aggregated per client (IPv4 address or
    IPv6 /64) and reason over 60 s: the first is written at once, later ones
    as `"<reason> count=<n>"` by a 5 s flush capped at 256 records. A failed
    login records the username only when it is the configured admin name,
    otherwise `unknown`. A lockout writes `RateLimitTriggered` with
    `limit_name = admin-login-lockout:<ip|ip-overflow|account>`. Logins and
    logout are now audited.
  - Every `POST`, `PUT` and `DELETE` on sbc-api and central-config-api writes
    one `ConfigurationChange` whose `admin` is the actor id:
    `oidc:<sub>@<iss>`, `admin:<subject>`, `apikey:<id>`, `site:<sub>`
    (central sync), `system:<task>`, or `unauthenticated` (central write
    refused at the body extractor, aggregated per client). The
    `description` grammar is `entity=<e> id=<id> op=<op>
    outcome=<ok|failed> [reason=<r>] ... [iss=] [user=] [src=]`. Trunk ids
    are `<group>/<trunk>`. A delete of an absent id still answers `200` but
    is recorded `outcome=failed reason=not_found`. Central `sync_change`
    records add `claimed_origin_actor=<updated_by>`, the site's unverified
    claim.
  - **RBAC and OIDC denials** (`AuthorizationDecision`) on sbc-api and
    central ABAC now set `identity` to the actor id (was the username, for
    example `op1`, now `oidc:<sub>@<iss>`) and carry `source_ip`
    (closes POA&M-386). `AccountManagement.actor` is the actor id too.
    **Adapt:** correlation rules keyed on the bare username must key on the
    actor id.
- **API-key audit ids are derived from the signing key.** (IA-5, AU-3,
  SC-13) The `apikey:<id>` id is the first 16 hex digits of
  HMAC-SHA-384(`SBC_AUTH_SIGNING_KEY`, `"sbc-api-key-id:" || digest`), no
  longer a prefix of the key digest, so it cannot be computed from a leaked
  key list. Ids recorded before this release do not match. The id changes
  when `SBC_AUTH_SIGNING_KEY` rotates, and on every restart when the
  variable is unset (random per-process key). **Adapt:** set
  `SBC_AUTH_SIGNING_KEY` and re-map API-key ids in the SIEM after upgrade
  and after each rotation.
- **Added: `CENTRAL_API_TRUSTED_PROXIES`** (comma-separated CIDRs, default
  empty) on central-config-api: networks whose `X-Real-IP` is trusted for
  the audit `src`. An invalid value stops startup. The `central-config`
  chart does not set it yet, so central records the ingress peer address
  (POA&M-428). sbc-api uses its existing `SBC_TRUSTED_PROXIES` for the same
  purpose.
- A panicking sbc-api write handler now answers `500` and is audited
  (tower-http `catch-panic`). A write body that is not a JSON object
  (including `null`) answers `400` and is audited.
- **Follow-ups:** POA&M-427 (entity, id, op, outcome and issuer are
  `key=value` text in `description`, not structured fields), POA&M-428
  (Helm does not set `CENTRAL_API_TRUSTED_PROXIES`), POA&M-429 (the legacy
  admin credential and API keys are shared identities, so records name
  `admin:<subject>` or `apikey:<id>`, not an operator). The first-emission
  budget lives in `sbc-http-util` until the shared `FailureAggregator`
  budget lands, and budget refusals share the `aggregated` drop reason.
  Bearer and API-key guessing is audited and aggregated but not
  attempt-limited.

### BREAKING (SBC, central config API redacts phone and trunk secrets on read, POA&M-425, 426)

SBC only; the soft client is not affected. No config key, CDR field or audit
event type changes. Affects API clients of `central-config-api` and the site
API trunk-group endpoints. Tested locally against Postgres 16 (2026-11-23).

- **Central reads return the marker, not the secret, for every role.**
  (IA-5, AC-6, SC-28) `GET /v1/sites/{site_code}/phones[/{id}]` returns
  `***REDACTED***` for each non-empty `lines[].sip_password` and
  `directory.ldap_password`. `GET /v1/sites/{site_code}/trunkgroups[/{id}]`
  does the same for `trunks[].sip_password`. Fleet admins see the marker too.
  **Adapt:** a script that read a secret back from central must keep its own
  copy (or a vault reference). The sync surface (`/v1/sync/{site_code}/*`)
  is unchanged and still carries real secrets to site sync tokens only.
- **Writes keep a stored secret when the marker is sent back.** A phone or
  trunk-group upsert (`POST /v1/sites/{site_code}/phones`, `.../trunkgroups`)
  that sends `***REDACTED***` keeps the stored value. A phone
  line keeps it only when `index`, `sip_username` and `directory_number` all
  match the stored line; otherwise the password becomes `""`. A marker with
  no stored value becomes `""` (LDAP: `null`). `PUT /v1/templates/trunk_group/{id}`
  drops markers.
- **New 422 `secret_reentry_required` when a kept secret's destination
  changes.** The body is
  `{"error":"secret_reentry_required","field":"<name>","detail":...}` and
  never contains a value. Triggers, when the marker is kept: phone
  `mac_address`; a line's `sip_username`, `sip_server`, `sip_port` or
  `transport` (`field` is `lines[i].<f>`); `directory.ldap_server`,
  `ldap_port`, `ldap_tls` (either direction) or `ldap_bind_dn`; a trunk's
  `host`, `port`, `protocol`, `transport`, `tls_server_name` or
  `sip_username` (`trunks[i].<f>`). **Adapt:** send the real secret in the
  same request as the destination change.
- **Site API trunk groups get the same check.** `POST`/`PUT
  /api/v1/trunkgroups[/{group_id}]` return 422 `secret_reentry_required`
  (`{"success":false,...,"field":...}`). `PUT
  /api/v1/trunkgroups/{group_id}/trunks/{trunk_id}` does too when the
  update changes a destination field and sends the marker or omits
  `sip_password` (`field` is the bare name, e.g. `host`).
- **Central trunk-group writes fail closed when the prior read fails.**
  A store error reading the existing row now returns 500 instead of writing
  as if the row were absent, which would have cleared every round-tripped
  trunk secret. The site API still treats a read error as absent
  (follow-up).
- **Dashboard:** SIP and LDAP bind password fields that hold the marker show
  hint text saying to re-enter the password when the MAC or a destination
  field changes. Removing a line clears the marker on renumbered lines.
- Secrets remain plaintext at rest in central (POA&M-425). Site-API phone
  writes still lose secrets (POA&M-426).
- **Follow-ups:** the central DSN tests (`CENTRAL_STORE_TEST_DSN`) do not
  run in CI yet; CI needs a Postgres service. The `sbc-config-sync`
  `convergence::ddil_local_edit_survives_and_syncs_up` test fails on
  non-C-collation Postgres (for example `en_US.utf8`) because its
  `ORDER BY id` ignores `-`; it passes with `--locale=C`. That test is not
  touched by this change.

### Changed (SBC, UDP and stream rate limiters, trunk buckets, POA&M-448..451)

- **UDP sources over the per-source rate are rejected, no longer
  auto-blocked, unless `rate_limit.udp_auto_block = true`.** (SC-5) UDP
  source addresses can be spoofed. UDP and stream (TCP, TLS, WebSocket)
  signaling now use separate per-source limiters, so a block earned on one
  does not apply to the other. Stream sources are still blocked.
- New key `rate_limit.udp_auto_block` (default `false`).
- New key `rate_limit.trunk_rps` (default `0` = `max(per_ip_rps × 10,
  1000)` clamped to `global_rps`; otherwise `per_ip_rps..=global_rps`).
  Configured trunk addresses (at most 4096) get their own bucket on both
  limiters, matched on the exact address. They are rejected over it, never
  auto-blocked, and a block on their IPv6 prefix does not apply to them.
  They still count against `global_rps`.
- New `RateLimitTriggered` `limit_name` values `trunk_rps_udp` and
  `trunk_rps_stream`, not limited by `audit_max_records_per_interval`
  (at most one per trusted address per limiter per interval).
  `max_tracked_sources` and `max_blocked_sources` now apply to each
  per-source limiter.

### BREAKING (SBC, management-plane HTTPS is CNSA-only; no ring, SR-16, POA&M-402, 403)

- **IdP / JWKS and central sync HTTPS offer CNSA suites only.** (SC-8,
  SC-13) sbc-daemon, sbc-api-server, sbc-client-config-server,
  central-config-api and sbc-config-sync offer TLS 1.3
  `TLS_AES_256_GCM_SHA384` and TLS 1.2 `ECDHE-ECDSA-AES256-GCM-SHA384`,
  with ML-KEM-1024 or P-384. The sbc-daemon IdP client is not tied to
  `security.min_tls_version`. An IdP or central API without one of these
  fails the handshake.
- **Server certificates must be ECDSA P-384 once SR-14 (#241) lands.**
  These clients verify signatures with `cnsa_provider()`, so the IdP,
  central API and token endpoint leaf and chain must be ECDSA P-384 /
  SHA-384; RSA or P-256 servers are refused (POA&M-404). This applies to
  soft client provisioning too.
- **Trust comes from the OS store** plus the existing extra-CA variables,
  not compiled-in webpki roots. Images need `ca-certificates`;
  `SSL_CERT_FILE` / `SSL_CERT_DIR` are honoured. An empty store fails at
  startup. An unreadable or bad sbc-api-server OIDC extra CA now disables
  operator OIDC instead of being ignored (since SR-37 it stops sbc-api-server
  with exit 3 when OIDC is configured). sbc-config-sync exits 4 if its
  HTTP client cannot be built.
- **HMAC moves into the FIPS module.** uc-auth tokens and provisioning
  device tokens use `uc_crypto::hash`; output is unchanged, existing tokens
  stay valid. Every SBC and central binary links `aws-lc-fips-sys`; the
  sbc-provision-server, sbc-client-config-server and central-config-import
  images build only with the images PR (#247).
- **Supply chain:** `ring` is banned (`deny.toml`); CI runs
  `ci/check-crypto-deps.sh` and `cargo deny check bans`. Still outside the
  module: admin password argon2id (POA&M-402) and sqlx-postgres Postgres
  client authentication (POA&M-403).

### BREAKING (SBC, OIDC access tokens: ES384 only; exp/iss/aud required; SR-30, SR-34)

Affects every service that validates OIDC tokens: sbc-daemon (bearer
REGISTER), sbc-client-config-server, sbc-api-server and central-config-api.

- **The IdP must sign access tokens with ES384 from an EC P-384 key.**
  (SC-13, IA-5(2)) RS256, PS256 and ES256 tokens get 401. Keycloak defaults
  to RS256: add an `ecdsa-generated` P-384 key provider and set the realm
  default signature algorithm to `ES384` before upgrading.
  `Configure-Voice.ps1` does not do this. A JWK that is not EC P-384, or
  whose `alg` differs from the token's, whose `use` is not `sig`, or whose
  `key_ops` lacks `verify`, is refused. Operator steps:
  `docs/CLIENT-PROVISIONING-OIDC.md` "Token signing".
- **Tokens must carry `exp`, `iss` and `aud`; `nbf` is checked when
  present.** (IA-2) Previously `iss` and `aud` were checked only when
  present, and `nbf` was not checked. A token with a `crit` header, a
  header `typ` other than `JWT` / `at+jwt` (also as `application/jwt` / `application/at+jwt`, case-insensitive), or a Keycloak `typ` claim other
  than `Bearer` (ID, refresh, logout tokens) is refused.
- **An empty issuer or audience set is refused.** (IA-2) sbc-api-server and
  central-config-api fail to start; sbc-client-config-server exits with
  code 2. sbc-daemon with `SBC_AUTH_MODE=bearer` no longer starts when the
  bearer authorizer cannot be built (issuer unset, empty audience set,
  unreadable or invalid `SBC_OIDC_EXTRA_CA_CERT_FILE`); it used to log an
  error and run with REGISTER unauthenticated. (IA-2, SC-24)
- **`proto-jwt`: `Validator::new` returns `Result<Validator, ConfigError>`**
  (`EmptyIssuer`, `EmptyAudiences`, `BlankAudience`, `Leeway` above
  `MAX_LEEWAY_SECS` = 300) and is no longer `const`; it trims the issuer
  and audience entries. `ALLOWED_ALGS` is `[ES384]`. proto-jwt enables the
  aws-lc-rs `fips` feature, so sbc-client-config-server now links
  aws-lc-fips-sys. sbc-daemon `Server::new` returns `Result`.

### BREAKING (uc-crypto API, AES-GCM seal services, SR-15, POA&M-400)

- **uc-crypto: `Aes256GcmKey::seal` and `aead::seal_with_random_nonce` are
  removed.** (SC-13, SC-28(1)) Seal with a caller-built IV is not an approved
  FIPS 140-3 service. New `aead::RandomNonceKey` seals with an IV generated
  inside the module; `Aes256GcmKey` is open-only. `CachedAeadKey` is for
  RFC 7714 SRTP only.
- **HA1 at rest is sealed with `RandomNonceKey`.** `EncryptedUserStore::new`,
  `parse_hex_key` and sbc-api-server `load_ha1_key` take or return it. The
  `enc:v1:` format is unchanged: old rows open, and older replicas open new
  rows. No migration.
- **proto-dtls legacy `RecordLayer`** seals with `Tls12GcmSealer`
  (`activate_cipher` signature changed); record bytes are unchanged.
- SRTP/SRTCP seal and the sidecar's pion DTLS record seal have no approved
  service and are tracked as POA&M-400; docs no longer claim every primitive
  is approved or that the Go module is certified.

### BREAKING (SBC, connection memory and file-descriptor budget, POA&M-452, 453)

Affects every SBC at startup and every Helm upgrade. Operator details:
`docs/SBC-ADMIN-GUIDE.md` (file descriptors, after the stream limits) and
`deploy/helm/sbc/DEPLOYING.md` "Sizing the connection caps".

- **The daemon checks its fd budget at startup.** (SC-5, SC-6, CM-6)
  Before opening any listener or RTP socket it raises the soft
  `RLIMIT_NOFILE` to the hard limit. If the kernel refuses the hard limit
  (macOS reports `RLIM_INFINITY`), it uses the highest value between the
  current soft limit and the hard limit that the kernel accepts. It then checks that `transport.max_connections_total` +
  1024 egress connections + the RTP port range
  (`media.rtp_port_max - rtp_port_min + 1`, zero with an out-of-process
  media plane) + the SIP listeners + 256 REST HTTPS connections + 512 fds
  of headroom fit. If they do not, it lowers `max_connections_total` to
  fit, and `max_connections_per_listener` and `max_connections_per_source`
  to at most that. It logs an `error!` and records a `ConfigurationChange`
  (`Modified`, admin `startup`) audit event naming the old and new values.
  The runtime configuration then shows the caps in effect. A reload
  (SIGHUP) keeps them. It reports `transport.max_connections` as
  restart-required only when the caps in the file differ from the file at
  startup, so an unedited file reports no change.
- **The daemon refuses to start when fewer than 64 connections fit**
  (POA&M-453). The refusal is audited as `SystemShutdown` (not graceful).
  With in-process media and the default RTP range (16384..32768) that
  means a hard fd limit below about 18,250. A host that ran with a low
  limit before (for example `ulimit -Hn 4096`) must raise it (systemd
  `LimitNOFILE=65536` or higher), narrow the RTP range, or run media out of
  process.
- **Helm: stream connection caps are now set explicitly and are lower.**
  New values `sbcDaemon.config.max_connections_per_listener` (default
  6000) and `sbcDaemon.config.max_connections_total` (default 8000) are
  rendered into `[transport]` as integers. The chart previously left the
  schema defaults (10,000 / 20,000) in effect. The new defaults fit the
  daemon's 2Gi memory limit at 128 KiB per TLS connection in the worst
  case (the 64 KiB message buffer assumes the SR-54 stream framer bound).
  Sites with more than 8000 concurrent TCP/TLS connections must raise both
  values and `sbcDaemon.resources.limits.memory` together
  (`max_connections_total <= memory limit / 2 / 128 KiB`); size WebSocket
  deployments at 256 KiB (WS) or 300 KiB (WSS) per connection (arithmetic
  in `DEPLOYING.md`). The schema defaults are unchanged.
- **Smaller per-connection buffers.** (SC-5, SC-6) Each TCP and TLS
  connection reads into one reusable 4 KiB buffer instead of 64 KiB, and
  the extra copy per read is gone. Each WebSocket connection uses an 8 KiB
  read and write buffer instead of tungstenite's 128 KiB. Its queued
  outbound bytes are capped at 2 x 65,535, so a peer that stops reading
  cannot grow the queue (the 2 s write deadline still closes it). This
  saves about 60 KiB of resident memory per idle TCP/TLS connection. A
  WebSocket connection can still hold about 256 KiB (WS) or 300 KiB (WSS)
  after maximum-size messages (tungstenite buffers do not shrink).
- There is still no node-wide budget on buffered bytes (POA&M-452), and no
  part of the connection pool is reserved for trunks or authenticated
  flows (POA&M-453).

### BREAKING (SBC and soft client, TLS peer certificates ECDSA P-384 / SHA-384 only, SR-14)

- **TLS peers must use ECDSA P-384 / SHA-384 end to end.** (SC-13, IA-3,
  IA-5(2)) `uc_transport::tls::cnsa_provider()` now verifies the peer's
  handshake signature, every issuing CA key and every certificate signature
  below the trust anchor with ECDSA P-384 / SHA-384 only. RSA, P-256, P-521, Ed25519 and ML-DSA leaves
  are refused, as is a P-384 leaf issued by an RSA or P-256 CA. No override.
- **Affected connections:** SIP-TLS client certificates under
  `security.require_mtls`, trunk TLS and mTLS, the SIPREC recorder, RFC 5425
  CDR syslog, STIR `x5u` fetch, soft-client SIP-TLS and provisioning HTTPS.
  Reissue peer and CA certificates as P-384 before upgrading. Daemon REST
  HTTPS requests no client certificate and is unaffected; gRPC channels do
  not use this provider.
- **STIR `x5u`:** a certificate repository whose HTTPS chain is RSA or P-256
  cannot be fetched from, so calls signed with its certificates fail
  verification (POA&M-404). STI certificates themselves may still be P-256
  (ES256). `uc-sti` reports a repository chain or signature refusal as
  `FetchError::TlsCertPolicy` (label `tls-cert-policy`) and a
  `handshake_failure` from the repository as `Transport("tls-peer-refused")`
  (was `Transport("tls")`), with a warning naming the host at most once a
  minute.
- **SBC certificate:** soft clients and other usg-uc SBCs refuse a P-521 SBC
  certificate. Use P-384.

### BREAKING (soft client, smart-card login and provisioning trust, POA&M-370, 371)

Tested locally on macOS arm64; Windows covered by the CI cross-target build only.

- **Soft client: mTLS accounts need a usable client key.** (IA-2, IA-3,
  IA-5(2)) An mTLS account registers only when a P-384 client key that
  matches the certificate's leaf is installed. The check runs on the first
  REGISTER, on refresh and on every outbound REGISTER. A certificate chain
  without a key no longer connects without client authentication.
- **Smart-card login is not available.** (IA-2(2), IA-2(12)) No platform has
  a card-backed TLS signer yet (POA&M-371). The PIN, signature and
  certificate stubs that accepted any PIN off Windows are test-only now;
  off Windows the card operations return "not supported". Shipped
  registration uses OIDC bearer tokens.
- **Soft client provisioning: discovery is bound to the service domain.**
  (SC-23, IA-5, AC-4) The pinned IdP issuer only applies to its own service
  domain. OIDC endpoints, the client-config endpoint and the provisioned
  registrar and SIP URIs must sit in the service domain's trust scope.
  HTTPS only, redirects are not followed, and response bodies are capped.
  The trust scope uses a built-in suffix list, not the full Public Suffix
  List (POA&M-370).

### BREAKING (SBC, `media.srtp.required` enforced on call legs; sha-384/512 DTLS fingerprints only, POA&M-351, 352, 353)

Affects every SBC: `media.srtp.required` defaults to `true`. Tested in local
runs on macOS (2026-11-17). Operator details: `docs/SBC-ADMIN-GUIDE.md`
"Required SRTP on call legs".

- **Cleartext media is refused on call legs.** (SC-8, SC-8(1), CM-6)
  Before, `media.srtp.required` was not read for call-leg SDP. Now every
  active m-line other than `m=image ... udptl` must be DTLS-SRTP or, in
  `Passthrough`, SDES `AEAD_AES_256_GCM`. `RTP/AVP(F)` gets 488
  `Warning: 302 <host> "SRTP is required"`; `UDP`, `TCP`,
  `TCP/TLS/RTP/AVP(F)`, BFCP, MSRP and unknown protocols get 488
  `Warning: 302 <host> "Media transport protocol not supported"`. A
  cleartext answer ends the call. One failing m-line refuses the whole body
  (POA&M-353). Set `required = false` to keep cleartext RTP.
- **Delayed offer is refused under `required`.** An INVITE without an SDP
  offer gets 488 `Warning: 399 <host> "Delayed offer not supported when SRTP
  is required"` before routing (POA&M-351). With `required = false` the
  answer in the caller's ACK is not checked.
- **Only `sha-384` and `sha-512` DTLS fingerprints cross, also with
  `required = false`.** (SC-13, SC-23; deviation from RFC 8122 §5) Other
  `a=fingerprint` lines are stripped; an active DTLS m-line left with none
  gets 488 `Warning: 306` (or `399` when it had none). `sha-256`-only peers
  are refused.
- **No route: 480 instead of the announcement** under `required`, since the
  announcement answers with cleartext RTP.
- **`Terminate` without a DTLS identity refuses new calls** with 488
  `Warning: 399 <host> "DTLS-SRTP termination unavailable"` (SC-24), logged
  at `error` once. Before, such calls were relayed opaquely.
- **Emergency calls** (dialled number in `vps.emergency_numbers`) are
  exempt from `required` and relayed opaquely under `Terminate` without an
  identity; the fingerprint and SDES rules still apply. Each exemption that
  changed the outcome is audited once per call as a granted
  `media_security:emergency_cleartext` decision.
- **Recording**: `recording.enabled = true` with `required = true` and
  `mode = "Passthrough"` no longer loads; use `mode = "Terminate"` or
  `required = false`.
- **`[media.srtp]` is restart-required** on reload.
- Signalling only: the media relay and `sbc-media` (`SBC_MEDIA_SRTP_REQUIRED`)
  do not refuse cleartext packets (POA&M-352).

### BREAKING (SBC, call-leg SDES keys only over TLS and only AEAD_AES_256_GCM, POA&M-347, 348, 349, 350)

Affects every SBC. There is no setting to turn it off. Tested in local runs
on macOS (2026-11-17). Operator details: `docs/SBC-ADMIN-GUIDE.md`
"Call-leg SRTP keying (SDES)".

- **SDES keys cross only between two TLS hops.** (RFC 4568 §8.3; SC-8,
  SC-12) Before, `a=crypto` lines were relayed unread on any transport. Now
  an SDP body whose SDES key would arrive or leave on UDP, TCP or WS is
  refused with 488 `Warning: 399 <host> "SDES keying requires TLS on every
  hop"`. A key that crosses on an initial INVITE keeps failover on TLS
  trunks. The check covers the two hops the SBC terminates (POA&M-348).
- **Only `AEAD_AES_256_GCM` SDES is relayed.** (RFC 7714 §14.1; SC-13)
  `AES_CM_128_HMAC_SHA1_*` and other suites, lines with more than one
  `inline:` key, a wrong key length, or `FEC_KEY`, `UNENCRYPTED_*`,
  `UNAUTHENTICATED_SRTP` or unknown session parameters are stripped from
  offers and refused in answers (488 `Warning: 306`).
- **Refused answers end the call.** A refused 183 gets the callee a CANCEL
  and the caller a 488; a refused 2xx gets the callee an ACK and BYE and the
  caller a 488; a refused in-dialog 2xx ends the call with BYE on both legs.
  The CDR ends `Failed` / `PolicyDenied` / 488. A retransmitted 2xx of a
  refused re-INVITE is not re-ACKed (POA&M-350).
- **MIKEY (`a=key-mgmt`) is no longer relayed**: stripped from offers,
  refused in answers.
- **Relayed in-dialog bodies the SBC cannot read are refused**: a
  non-identity `Content-Encoding`, `multipart/*` containing SDP, or a
  non-SDP body containing `a=crypto` / `a=key-mgmt` gets 488
  `Warning: 399`.
- **Terminate mode** strips every `a=crypto` and refuses a section with no
  DTLS keying.
- **Audit**: each refusal is a denied `AuthorizationDecision` with policy
  `media_security:<label>`; not aggregated and no metrics (POA&M-347).
- Pre-existing, now recorded: a 2xx that carries an offer is ACKed without
  an answer on the normal path (POA&M-349). `media.srtp.required` is now
  enforced; see the entry above.
- Docs: `docs/SBC-ADMIN-GUIDE.md` example used `media.srtp.mode = "Relay"`,
  which does not load; valid values are `"Passthrough"` and `"Terminate"`.

### BREAKING (SBC, INVITE admission by registered flow; trunk identity includes transport, POA&M-271, 397, 398)

The config schema is unchanged; what it means is narrower. Tests:
`sip_stack/tests/source_admission.rs`, unit tests in
`sip_stack/trunk_source.rs`, `stir_binding.rs` and `stir.rs` (local runs).
CI evidence: PR TBD.

- **Endpoint INVITEs are admitted only from the registered flow.** (AC-3,
  IA-3, SC-23) The INVITE must arrive on the source IP, port and transport
  the REGISTER arrived on, and for TCP/TLS/WS/WSS on the same connection.
  Before, any INVITE from an IP with a live registration was admitted.
  These now get 403 (audit policy `source-admission`, unchanged): another
  host behind the same NAT address; another UDP port (NAT rebinding); a UDP
  REGISTER then a TCP INVITE (RFC 3261 §18.1.1); a new TCP/TLS connection
  until the UA registers on it; an expired, de-registered or deleted
  registration. Emergency INVITEs included (POA&M-398). Admission is one
  keyed lookup instead of a scan of all registrations.
- **Trunks match on a transport floor.** (SC-7, AC-21) A trunk's source IP
  matches traffic on its `protocol` or a stronger transport: `udp` also
  TCP and TLS, `tcp` also TLS, `tls` TLS only; WS/WSS/SCTP never. Source
  port is still not checked. A UDP datagram from a `tls` trunk's address is
  not that trunk: no PAI trust, no per-user limiter exemption, no STIR
  `source_trunk` or Identity passthrough, no trunk CSS, and an INVITE gets
  403 unless it is a registered flow. Applies to config-file and REST/gRPC
  synced trunks. Inbound STIR settings follow the matched trunk; two trunks
  of one group on one address and protocol get the stricter settings, and
  on a miss the same group's entries on that address are used (verify if
  any verifies, Identity always stripped; never another group's). A trunk
  call's in-dialog transport floor is the trunk's `protocol`, not the
  INVITE's arrival transport, unless the INVITE arrived over TLS or had a
  `sips:` Request-URI: then in-dialog requests must use TLS (or WSS).
- **REGISTER re-latches only the bindings it carried** (same Call-ID, CSeq
  and Contact URI), so a UA using one Call-ID on two flows keeps both. A
  flow stays indexed while a live binding is latched to it.
- **Flow index limits.** At most 64 AORs per flow (was 8) and
  `general.max_registrations` flows. A REGISTER beyond either still gets
  200 but is not indexed, is counted in `sbc_flow_index_overflow_total`,
  and is logged at `warn` at most once per second with a suppressed count.
  An unindexed flow cannot place calls.
- **New warning.** `trust_domain = true` on a group with a non-`tls` trunk
  is a `config.routing_warning` at load, and is logged on REST/gRPC sync
  of such a group (POA&M-397).
- **Operator action.** Set each trunk's `protocol` to the weakest transport
  the peer sends on. Use `protocol = "tls"` for `trust_domain` peers.
  Register UAs over TCP or TLS (the SBC answers RFC 5626 CRLF keep-alives);
  on UDP use the UA's NAT keep-alives or a short registration interval (no
  STUN keep-alive or `outbound` support on the SBC).
- **Known limits.** A registered UDP flow can be spoofed off-path by a
  sender who knows its NAT port, and with `require_auth = false` (default)
  registration is unauthenticated (POA&M-271). Trunks are not bound to a
  TLS peer certificate (POA&M-397). Registrations are node-local; the
  denial audit record carries the source IP only (POA&M-398).

No config key, CDR field, audit event type or REST/gRPC API is changed.

### BREAKING (SBC, in-dialog request and CANCEL matching, POA&M-390..395)

Affects every SBC call. Peers that follow RFC 3261 see no change on
correct traffic; requests that only matched loosely before are now
refused. Tested by `sip_stack/tests/dialog_binding.rs` and unit tests in
`sip_stack/dialog_match.rs` (local runs). CI evidence: PR TBD.

- **In-dialog requests are bound to the dialog's peer.** (RFC 3261
  §12.2.2; SC-23, AC-3) A re-INVITE, UPDATE, PRACK, INFO, MESSAGE,
  NOTIFY, BYE or 2xx ACK must match the call leg's Call-ID, remote tag and
  local tag (481 otherwise, also for a wrong or empty To tag), and must
  come from that leg's peer (403 otherwise). The peer of a trunk leg is
  any configured host of its trunk group, on any port; of a UDP endpoint,
  its IP and port; of a TCP/TLS/WS endpoint, its connection; of a
  registered callee, its binding. The transport must be the leg's or a
  stronger one. A UA registered over UDP that sends a large request over
  TCP from another port gets 403; register such UAs over TCP or TLS
  (POA&M-394).
- **Endpoints that re-register on a new flow are followed.** (RFC 5626
  §4.4, §5.3) Only with REGISTER authentication on: an endpoint caller or
  registered callee whose in-dialog request arrives on a new flow holding
  the live registration of the leg's AOR is admitted, and the call leg
  moves to that flow once the request is accepted. Without REGISTER
  authentication such a request gets 403.
- **A BYE after the answer must carry the To tag** (481 otherwise). A
  caller's BYE before the answer still ends the call: the SBC sends a
  CANCEL to the callee, a 487 to the caller's INVITE and a 200 to the BYE,
  with one To tag.
- **An ACK for a 2xx must carry the INVITE's CSeq number and method ACK**,
  plus the 2xx's From and To tags, from the peer. Any other ACK is
  ignored, and the 2xx keeps retransmitting until the right ACK arrives
  or the retransmission times out.
- **CANCEL is matched to its INVITE.** (RFC 3261 §9.2) A CANCEL must match
  the pending INVITE's top-Via branch and sent-by, Call-ID, From tag, CSeq
  number and source (RFC 2543 matching for a branch without the magic
  cookie). No match: 481, no effect, no wait (before, the SBC could wait
  up to 2 s and then tear the call down). After the final response: 200
  only, the call is unchanged. A matched pending INVITE: 200, and 487 on
  the INVITE's own transaction, sent to the INVITE's source. A CANCEL of a
  pending re-INVITE gets 200 and the re-INVITE completes (POA&M-395).
- **The B-leg CANCEL waits for a provisional.** (RFC 3261 §9.1) The SBC
  sends the CANCEL toward the callee only after the B-leg INVITE drew a
  1xx, and drops it if a final response arrives first.
- **INVITE reusing a Call-ID being routed.** An INVITE with the Call-ID of
  an INVITE the SBC is still routing gets 482 when it is the same request
  on another path (same From tag and CSeq, another branch or sent-by,
  RFC 3261 §8.2.2.2) and 403 otherwise.
- **Responses without a To tag** (RFC 2543 peers) still make a dialog: an
  absent tag matches only an absent tag.
- **Audit and metrics.** (AU-2, AU-3, SI-4) Four new in-dialog audit
  policies, `in-dialog:to-tag-mismatch`, `in-dialog:foreign-source`,
  `in-dialog:ack-mismatch` and `in-dialog:cancel-no-match`, with gauges
  `sbc_in_dialog_rejects_to_tag_mismatch_total`,
  `sbc_in_dialog_rejects_foreign_source_total`,
  `sbc_in_dialog_rejects_ack_mismatch_total` and
  `sbc_in_dialog_rejects_cancel_no_match_total`. A BYE from a source that
  is not the leg's peer is now audited as `in-dialog:foreign-source`
  (before: `in-dialog:from-tag-mismatch`). The INVITE refusal above is
  audited as `invite:merged-request`. The `resource` of in-dialog
  rejection records is now `<Request-URI> call-id=<Call-ID>
  src-port=<port>`, the Call-ID percent-encoded and capped at 64 bytes;
  SIEM parsers of that field must be updated. The audit schema is
  unchanged.
- **Known limits** (open): a 2xx from a later fork is not adopted as the
  callee dialog (POA&M-390); an INVITE copy from another source is answered
  from the stored transaction (POA&M-391); trunk-group membership is read
  from the live configuration (POA&M-392, accepted risk); UDP source
  spoofing by a party that has seen the dialog (POA&M-393, accepted risk,
  use TLS).

No SBC config key, CDR field, audit event type or REST/gRPC API is
changed.

### BREAKING (SBC, management-plane containment: daemon gRPC mTLS, NetworkPolicies, OIDC roles, central Postgres credentials)

SBC only; the soft client is not affected. No CDR field and no audit event
type changes. Several Helm defaults change and some installs that rendered
before now fail to render until a value is supplied. The full upgrade text is
in `deploy/helm/sbc/DEPLOYING.md` ("Upgrading to the containment hardening
release") and `deploy/keycloak/central-config-clients.md`.

**Upgrade checklist for operators** (do these before `helm upgrade`):

1. **sbc chart: supply a daemon gRPC issuer or Secrets.**
   `sbcDaemon.grpcMtls.enabled` is now `true` by default and rendering fails
   unless one of these is set: `sbcDaemon.grpcMtls.clusterIssuer` (with
   `issuerKind: Issuer` for a dedicated namespaced CA, recommended), or
   `serverSecretName` + `clientSecretName` (+ `trunkAgentClientSecretName`
   when `sbcTrunkAgent.enabled`), each holding `tls.crt`, `tls.key` and
   `ca.crt`. **Site values files must add this, including
   `deploy/helm/sites/sbc/oopl-001/values.yaml`**, which does not set it in
   this change (the issuer on that cluster is site-specific). Certificates
   the chart issues are ECDSA P-384.
2. **sbc chart: `grpcMtls.enabled: false` is accepted only with
   `sbcApi.enabled: false` and `sbcTrunkAgent.enabled: false`.** The daemon
   gRPC then listens on `127.0.0.1:9091` only and no `-grpc` Service is
   created.
3. **sbc chart: `sbcDaemon.config.grpc_listen` defaults to `""`.** Empty
   renders `0.0.0.0:9091` with mTLS and `127.0.0.1:9091` without. A
   non-loopback value without mTLS fails rendering.
4. **sbc chart: NetworkPolicies are on by default**
   (`networkPolicy.enabled: true`, new `templates/28-sbc-networkpolicy.yaml`,
   ingress only). Every pod of the release gets a default-deny ingress
   baseline plus explicit allows: SIP and RTP to the daemon from any source;
   daemon REST from the frontend and sbc-api; daemon gRPC 9091 (with mTLS)
   from sbc-api, the trunk agent and `networkPolicy.daemonGrpcFrom`; sbc-api
   and provisioning from the frontend; the frontend and client-config from
   `networkPolicy.edgeFrom` (any source when empty); Postgres from the release
   pods that use it. Any other in-cluster caller is blocked. Needs a CNI that
   enforces NetworkPolicy and Kubernetes >= 1.25; on a CNI that applies
   policy to host traffic set `networkPolicy.probeFrom` to the node CIDR.
   Set `networkPolicy.enabled: false` to keep the previous behaviour.
5. **sbc chart: client-address trust is explicit.**
   - `sbcProvision.allowedSourceCidrs` now requires
     `sbcProvision.trustedProxies` (the frontend pod CIDR); rendering fails
     otherwise.
   - `sbcProvision.trustedProxies` or `sbcApi.trustedProxies` with
     `networkPolicy.enabled: false` fails rendering unless
     `networkPolicy.trustedProxiesWithoutPolicy: true`.
   - `sbcFrontend.realIpFrom` (new, default `[]`) lists the edge proxies'
     own addresses for nginx `set_real_ip_from`; with NetworkPolicies on it
     requires `networkPolicy.edgeFrom`. Do not list the whole pod CIDR.
6. **sbc chart (`mediaSplit`): sbc-media binds its controller to
   `127.0.0.1:9096`** and the `media-grpc` container port is removed.
7. **central-config chart: no default database password.**
   `postgres.password` (bundled) and `postgres.cnpg.password` (cnpg) default
   to `""`; rendering fails when the value is empty or `change-me`. In cnpg
   mode `postgres.cnpg.existingSecret` (new; keys `username`, `password`,
   `dsn`, `dsnRo`) replaces the password value. **Existing installs:** set
   the value to the password the database already uses, or rotate the role
   password in the database in the same change; changing the Secret alone
   does not change the password of an initialised bundled Postgres.
8. **central-config chart (cnpg): DSNs use `sslmode=verify-full`.** The
   chart-owned DSNs point at `<cluster>-rw|ro.<namespace>.svc` with
   `sslrootcert=/etc/central-config/pg-ca/ca.crt`, mounted from
   `postgres.cnpg.caSecret` (new; default `<cluster>-ca`, key `ca.crt`).
   DSNs in an `existingSecret` or in `external` mode are yours to set. The
   bundled (lab) DSN is now explicitly `sslmode=disable`. Passwords are
   percent-encoded in the DSN.
9. **Keycloak: bind the `config-admin` client scope to realm role
   `fleet-admin`** after every realm import. The partial-import file now
   carries the `scopeMappings` entry, but a partial import may not apply it;
   `deploy/keycloak/central-config-clients.md` gives the console steps, the
   `kcadm.sh` commands and a check that must print `fleet-admin`. The same
   document adds two required user-profile settings (`sites` editable by
   admins only; unmanaged attributes not `ENABLED`).
10. **Daemon config files (non-Helm installs): check `[grpc]`.** See the
    config changes below.

**Config schema (sbc.toml) changes.** These apply at startup and on reload
(a rejected reload keeps the running config).

- `[grpc] listen_addr` default `0.0.0.0:9090` -> `127.0.0.1:9091`.
- With `[grpc] enabled = true`, a non-loopback `listen_addr` (`0.0.0.0`
  and `[::]` included) requires `require_mtls = true`, all three TLS paths
  and a non-empty `allowed_client_names`; otherwise the config is rejected.
  `require_mtls = true` without all three TLS paths is rejected on any
  address. `GrpcServer::run` also refuses a plaintext non-loopback listener.
  (AC-3, IA-3, SC-8, CM-7)

**Environment changes.**

- **sbc-media:** `SBC_MEDIA_GRPC_LISTEN` defaults to `127.0.0.1:9096`. A
  non-loopback value exits with code 2 unless the controller runs with mTLS
  (`SBC_MEDIA_GRPC_TLS_*`) and a non-empty
  `SBC_MEDIA_GRPC_ALLOWED_CLIENT_NAMES`; there is no plaintext option off
  loopback. An allow-list without TLS also exits with code 2. See "Added"
  below. (SC-7, CM-7, IA-3)
- **sbc-api, sbc-provision-server (`SBC_TRUSTED_PROXIES`):** an empty list
  now trusts no proxy and `X-Real-IP` is ignored (before, it was honoured
  from any peer). The provisioning source-network check and the sbc-api
  login rate limiter then key on the TCP peer. Set the variable (chart:
  `sbcProvision.trustedProxies`, `sbcApi.trustedProxies`) to the frontend
  pod CIDR. (SC-7, SI-10)

**Authorization changes (REST API).**

- **sbc-api:** an OIDC bearer token is accepted only with realm role
  `fleet-admin` **and** a `sites` claim containing `*`. Any other valid
  token gets `403 {"error":"insufficient role"}` and an
  `AuthorizationDecision` deny record (policy `sbc-api-oidc`). OIDC users
  that held only auditor or CDR-reader roles lose sbc-api access.
  Permissions now come from roles only; requested `cdr:*` / `users:*` OAuth
  scopes grant nothing. Local (password) logins are unchanged. (AC-3, AC-6)
- **central-config-api:** the `config-admin` scope no longer grants fleet
  access by itself. Fleet access needs a fleet role (`fleet-admin`, or
  `config-admin` / `site-admin` as role names) and `sites` ∋ `*`.

**SIEM and log parsers.**

- Thirteen daemon gRPC admin RPCs now write a `ConfigurationChange` audit
  record (existing event type, action `Modified`) with the caller
  (`cert:<name>@<peer>` or `unauthenticated@<peer>`) and the description
  `grpc <Service>/<Rpc> target=<id> outcome=<ok|noop|<gRPC code>>`:
  `SbcSyncService/Remove{RoutePattern,RouteList,Partition,CallingSearchSpace}`,
  `TrunkSyncService/RemoveTrunkGroup`, `DialPlanSyncService/RemoveDialPlan`,
  `DidMappingSyncService/RemoveDirectoryNumber`,
  `RegistrationService/DeleteRegistration`, `CallService/TerminateCall`,
  `SystemService/{Shutdown,ReloadTls}`, `TrunkHealthService/RegisterTrunk`
  and `ClusterService/DrainNode`. `ReloadTls` keeps its existing
  `CryptoKeyOperation` record and adds this one. (AU-2, AU-3, AU-12)
- The daemon log filter always admits target `audit` at info, so
  `RUST_LOG` can no longer drop audit records. An invalid `RUST_LOG` prints
  one line on stderr and falls back to `sbc=<level>,warn` (before: silent).
- The CDR gRPC caller string uses the same `cert:` / `unauthenticated@`
  form (moved, not changed).

### Added (SBC, management-plane containment)

- **sbc-trunk-agent: mTLS client for the daemon gRPC.** New
  `SBC_DAEMON_GRPC_TLS_{CA,CERT,KEY}_FILE` (all three or none; empty counts
  as unset). With TLS the daemon URL must be `https://`; a bad combination
  exits with code 2. Connect timeout 5 s, request timeout 10 s. The chart
  issues or mounts a trunk-agent client certificate (CN
  `<fullname>-sbc-trunk-agent`, added to the default allow-list), so the
  trunk agent can now be enabled together with `grpcMtls`. (IA-3, SC-8)
- **sbc-media: mTLS for the MediaController gRPC listener.** New
  `SBC_MEDIA_GRPC_TLS_{CERT,KEY,CLIENT_CA}_FILE` (all three or none; empty
  counts as unset; a partial set exits with code 2): the listener requires
  a client certificate chaining to the client CA.
  `SBC_MEDIA_GRPC_ALLOWED_CLIENT_NAMES` (comma-separated, at most 64
  entries) is checked against the client certificate's SAN DNS / SAN URI
  (DNS case-insensitive, URI exact; not subject CN) on every `MediaControllerService` RPC; other names get
  `PERMISSION_DENIED` and a `warn!` log line (not an audit record). The
  gRPC health service on that listener needs a CA-issued client certificate
  but is not name-checked. Certificate files are read at startup. The Helm
  chart is unchanged: the co-located pod keeps the loopback listener.
  (AC-3, IA-3, SC-8)
- **sbc-daemon: TLS client for remote media nodes.** New
  `SBC_MEDIA_CONTROLLER_TLS_{CA,CERT,KEY}_FILE` (all three or none) and the
  optional `SBC_MEDIA_CONTROLLER_TLS_DOMAIN` (server name override; by
  default the URL host, IP SANs included, is verified). With TLS every
  `SBC_MEDIA_CONTROLLER_URL[S]` entry must be `https://`; without TLS every
  entry must be a loopback host (`127.0.0.0/8`, `[::1]`, `localhost`); a partial or
  inconsistent setting stops startup with a configuration error. The PEM
  files are re-read on each connect. TLS suites are tonic's rustls defaults,
  not the CNSA 2.0 profile (POA&M-16). (IA-3, SC-8)
- **Test tooling:** `deploy/test/gen-media-mtls-certs.sh` generates a
  7-day ECDSA P-384 / SHA-384 test CA, two media-node server certificates
  (IP SANs) and a `sbc-daemon` client certificate into
  `deploy/test/certs/media-mtls/` (git-ignored; test only, files 0644).
  `deploy/test/docker-compose.pool.yml` is supported again and runs the
  pool over mTLS; the `sipp-audio-pool` and `sipp-audio-pool-failover`
  integration jobs run the script before `docker compose up`.
- **Helm values (sbc):** `sbcDaemon.grpcMtls.trunkAgentClientSecretName`,
  `sbcFrontend.realIpFrom`, `sbcApi.trustedProxies`,
  `sbcProvision.trustedProxies`,
  `sbcProvision.provisionSecret.{existingSecret,key}` (renders
  `SBC_PROVISION_SECRET` from a Secret you manage), and
  `networkPolicy.{enabled,edgeFrom,trustedProxiesWithoutPolicy,daemonGrpcFrom,probeFrom}`.
- **Helm values (central-config):** `postgres.cnpg.existingSecret`,
  `postgres.cnpg.caSecret`.
- **NOTES.txt** (both charts) reports the gRPC mTLS mode and allow-list,
  warns on a shared `ClusterIssuer`, recommends `sbcApi.trustedProxies`
  when unset, and shows the central Postgres credential and TLS source.

### Changed (SBC, dependencies and CI)

- **SBC images:** the eight Rust service images (sbc-api-server,
  sbc-provision-server, sbc-client-config-server, sbc-announcement-server,
  sbc-trunk-agent, central-config-api, central-config-import,
  sbc-config-sync) now build on `rust:1-bookworm` and run on the pinned
  `debian:trixie-slim`, like sbc-daemon, so they link the aws-lc FIPS
  module. The Alpine builders could not build `aws-lc-fips-sys`.
  `ci/check-dockerfiles-fips.sh` fails CI on an Alpine or musl Rust builder.
- `central-config-store`: sqlx gains feature `tls-rustls-aws-lc-rs` (the
  feature `uc-storage` already enables), so a `verify-full` DSN can
  connect. No new crate enters `Cargo.lock`. sqlx builds its own rustls
  client config with the aws-lc-rs default provider; the suites are not
  pinned to CNSA 2.0, and CNPG issues P-256 server certificates by default
  (POA&M-16 and POA&M-240 scope).
- `sbc-api-server` dev-dependencies: `jsonwebtoken`, `aws-lc-rs`, `base64`
  (router-level OIDC tests mint ES384 tokens); `sbc-integration-tests`
  dev-dependency `serde_json`. All were already in the workspace lockfile.
- CI: new step `cargo nextest run -p sbc-daemon --features grpc` in the
  Test job (the `--all-features` run enables `cluster`, which compiles out
  the non-cluster gRPC server and admin-audit tests). The `sbc` path filter
  now also covers `deploy/helm/**`, `deploy/keycloak/**`, `deploy/config/**`,
  `deploy/test/**` and `deploy/central-db/**`, which sbc tests read or embed.
- `deploy/test/docker-compose.split.yml`: sbc-media shares the daemon
  container's network namespace and serves gRPC on `127.0.0.1:9096`.

### Security (CI, workflow supply chain)

- **CI.** Every third-party action in `.github/workflows/` is pinned to a
  full commit SHA, with the version in a comment. Workflow tokens are
  read-only by default. Writes are granted per job: `packages: write` on the
  SBC image publish and merge jobs, `contents: write` on the client release
  job, and `pages`/`id-token` on the docs deploy job. The Iron Bank user is
  exposed only to the SBC publish build job. `actions/checkout` no longer keeps the
  token in the git config (`persist-credentials: false`). Not a change for
  operators or for image and release contents.
- **SBC: release images are signed and attested.** (SR-4, SI-7, SA-10)
  Every image has BuildKit provenance (`mode=max`) and an SBOM per platform,
  a cosign keyless signature on the index digest, and a GitHub
  build-provenance attestation in GHCR. New image:
  `ghcr.io/192d-wing/dtls-terminator`. Only an `sbc-v<semver>` tag
  publishes, and release images are built cold from the tagged source (no
  registry build cache). A published version is never overwritten. A
  dispatch on a branch builds the images with a read-only token and pushes
  nothing. Publishing jobs run in the `release` environment. The `push`
  dispatch input is removed. The `latest` tag is no longer updated. Deploy
  by digest and verify as described in CONTRIBUTING.md ("Verifying
  releases").
- **Client: release assets are signed and attested.** (SR-4, SI-7) Releases
  attach an SPDX SBOM of the source tree and a `<file>.sigstore.json` cosign
  bundle for every asset, including `SHA256SUMS`. They also carry GitHub
  build-provenance and SBOM attestations. Tag builds are cold (no Rust
  build cache). A release is created only from a `client-v<semver>` tag, in
  the `release` environment.

### Security (SBC, supported base images)

- **SBC images: runtime bases moved off end-of-life releases and pinned
  by digest.** (SI-2, CM-8, SR-3) The eight Rust service images and the
  `dtls-terminator` sidecar move from Alpine 3.21 and 3.20 to Alpine
  3.24.4. The dashboard moves from nginx-unprivileged 1.27 to 1.30.6
  (Alpine 3.24). The `sbc-daemon` image stays on Debian trixie-slim, now
  pinned by digest. Ports, users and nginx paths are unchanged. Builder
  stages still use tags. (Since superseded for the Rust images, which now
  all run on Debian trixie-slim; `dtls-terminator` stays on Alpine 3.24.4.)
- **Dependabot now watches every Dockerfile, the Go modules of both
  sidecars and the dashboard's npm tree.** GitHub Actions updates are
  grouped into one weekly PR.

### Security (SBC, sbc-api admin login lockout, POA&M-420, 421, 422)

Affects `POST /api/v1/auth/login` (local admin password) only. OIDC SSO and
API keys are unchanged. Tested in local runs on macOS. Operator details:
`docs/API-REFERENCE.md` "Admin login" and `deploy/helm/sbc/DEPLOYING.md`.

- **Behaviour change: longer lockout windows and a lock for the account.**
  (AC-7) Before: 5 failures per client IP per 60 s. Now: 5 failures per
  client IP and 10 failures from all sources together, each per 15 min
  window. A window opens at the first failure, and a lock ends when its
  window ends; no admin action is needed. A successful login resets the
  counts for its IP and for the account. One source cannot lock the
  account by itself. Failures count against the account whatever username
  was submitted. Without `sbcApi.trustedProxies`, every client behind nginx
  shares one IP bucket, so 5 failures by anyone lock the admin login for
  up to 15 min (was 60 s).
- **Concurrent guesses are counted exactly.** (AC-7) A failure is reserved
  before the password is hashed. Parallel requests from one IP no longer
  get more than 5 verifications per window.
- **IPv6 clients are counted per /64.** IPv4-mapped IPv6 addresses count as
  the IPv4 address. At most 4096 IPs are tracked; beyond that, new IPs share
  one overflow bucket with the same limits (POA&M-422).
- **Password verification is bounded.** (SC-5) At most 4 argon2 checks run
  at once. The count is lowered at startup when the `SBC_ADMIN_PASSWORD_HASH`
  memory cost (`m=`) times the slots would exceed 96 MiB; sbc-api logs a
  warning when it does. With no free slot the login gets 429
  `{"error":"login busy, retry shortly"}` with `Retry-After: 1`, and is not
  counted.
- **New login responses.** (SI-10, SC-5) `400 {"error":"invalid credentials
  format"}` for a username over 256 bytes or a password over 1024 bytes (an
  admin password longer than 1024 bytes can no longer log in); `413` for a
  request body over 4 KiB (was axum's 2 MB default). Neither is counted.
  The lockout 429 keeps its body and now carries `Retry-After` with the
  seconds left in the window (RFC 6585 §4, RFC 9110 §10.2.3). 200 and 401
  are unchanged.
- **Logs.** sbc-api logs a `warn` with `client_ip` and `scope` (`ip`,
  `ip-overflow` or `account`) when a bucket locks; no username. The failed
  login line keeps the username, truncated to 64 characters. No audit
  event, CDR or config schema change.
- **Known limits.** Limits are kept per sbc-api replica and cleared on
  restart, so N replicas allow N times the guesses (POA&M-420). Two or more
  sources can keep the local admin login locked, one window after another
  (POA&M-421, accepted risk; OIDC and API keys still work). A single stored
  hash with `m=` above 96 MiB still exceeds the budget with 1 slot
  (POA&M-422).
- `sbc-api-server` dev-dependency: `tokio` feature `test-util` (paused clock
  in tests). No new crate; `Cargo.lock` is unchanged.

### Security (SBC, WebSocket client address behind a trusted reverse proxy, SR-59, POA&M-456, 457)

Tested locally on macOS arm64 only; no CI run yet. With no
`ws_trusted_proxies` no client address is taken from a proxy, but the
SR-56 WebSocket accept-bucket exemption is gone (below), so a proxy in
front of `ws_listen` that is not listed now has every client charged to
the proxy address's accept bucket (default 20/s, burst 50).

**Upgrade:** if `ws_listen` sits behind a reverse proxy, list the proxy in
`ws_trusted_proxies` with a `ws_client_address` other than `peer`, or raise
`accept_rate_per_source` / `accept_burst_per_source` to cover the proxy's
connection rate.

- **SBC: WebSocket clients behind a reverse proxy are keyed on their own
  address.** (SC-5, SC-7, AU-3) New `transport.ws_trusted_proxies` (CIDR or
  bare IP list, default empty), `transport.ws_client_address` (`peer`
  default, `proxy_v2`, `x_forwarded_for`, `forwarded`) and
  `transport.ws_max_handshakes_per_proxy` (default 1024). From a listed
  proxy the daemon takes the client address from the PROXY protocol v2
  preamble, the rightmost untrusted `X-Forwarded-For` hop, or the RFC 7239
  `Forwarded` `for=` hop. That address keys the blocked check, the accept
  bucket, the per-source and aggregate connection caps, the per-source
  handshake cap, rate limiting, CDRs and audit records. Before, every
  client behind one proxy shared the proxy's per-source slot and
  rate-limit bucket. Headers from peers not in the list are ignored.
- **SBC: the client is admitted before the upgrade.** Right after the
  PROXY v2 preamble, or while checking the upgrade request (refusal: HTTP
  503 with `Retry-After`). Until then a connection counts against one of
  its proxy's `ws_max_handshakes_per_proxy` slots.
- **SBC: flows stay keyed on the socket.** The flow table, registrations
  and response routing use the real socket address, so two connections
  that claim the same client (for example through two proxies) never
  replace each other. Trunk classification and INVITE source admission
  also stay on the socket.
- **SBC: a trusted proxy must send the client address.** A connection from
  a listed proxy with no header or preamble, or with an unusable, `unknown`
  or obfuscated address, is refused (HTTP 400 for the header modes). So is
  a PROXY v2 source with port 0 or an unspecified, multicast or broadcast
  address. It is never keyed on the proxy address. The
  `ws_proxy_header_missing`, `ws_proxy_header_invalid` and
  `ws_proxy_handshake_busy` statistics count the refusals (not yet
  exported, POA&M-93; the debug log carries each refusal), and new
  `RateLimitTriggered` `limit_name` values `ws_proxy_header` and
  `ws_proxy_handshake_busy` audit them once per flush under the proxy. A
  PROXY v2 `LOCAL` health check is admitted under the proxy address.
- **SBC: direct WebSocket peers now use the accept bucket.** The SR-56
  exemption for WebSocket listeners (POA&M-440) is removed: a direct peer
  is charged on its socket address, like TCP and TLS. An unlisted proxy is
  such a peer: all its clients share its bucket (see **Upgrade** above).
- **Configuration validation.** An invalid `ws_trusted_proxies` entry, or
  one with prefix length 0, fails the load; IPv4-mapped entries are
  treated as IPv4, and entries broader than /16 (IPv4) or /48 (IPv6) log a
  startup warning. A `ws_client_address` other than `peer` with an empty
  list fails, and so does `ws_max_handshakes_per_proxy` outside
  1..=`max_connections_per_listener`. A list with mode `peer` loads with a
  startup warning. The `wss_listen` rejection message now points to these
  keys.
- **Residual risk.** A listed proxy can claim any client address, PROXY
  v2 TLVs are not validated, PROXY v1 is not accepted, and CDRs do not
  record that a proxy was used (POA&M-456). List only proxies you operate.
  WSS is still not terminated in the daemon, so a client using WSS to the
  proxy is recorded as WS (POA&M-457). See `docs/SBC-ADMIN-GUIDE.md`,
  "WebSocket behind a reverse proxy".

### Security (SBC, aggregate stream connection caps per IPv6 prefix and IPv4 /24, SR-58, POA&M-454, 455)

Tested locally on macOS arm64 only (unit tests); no CI run yet.

- **Stream connections are also capped per IPv6 aggregate and per IPv4
  /24.** (SC-5, SC-7) Besides the per-source cap
  (`transport.max_connections_per_source`, one IPv4 address or IPv6 /64),
  every TCP, TLS and WebSocket connection now counts against its source's
  IPv6 `/v6_aggregate_prefix_len` prefix or IPv4 /24. 6to4 (`2002::/16`)
  and NAT64 (`64:ff9b::/96`) sources count in the /24 of their embedded
  IPv4 address. New `[transport]` keys: `v6_aggregate_prefix_len`
  (default 48, valid 32..=64), `max_connections_per_v6_aggregate` and
  `max_connections_per_v4_24` (default 1024 each, 0 = off). Before, one
  delegated /56 could open 128 connections from each of its 256 /64s and
  take whole listener pools. A connection over an aggregate cap is closed
  at accept and audited as `RateLimitTriggered` with
  `limit_name = "per_prefix_conn"`, the aggregate key as source
  (`2001:db8:1::` for a /48, `192.0.2.0` for a /24) and the cap as
  threshold.
- **Accept rate and handshakes are also limited per aggregate.** (SC-5)
  Each aggregate has an accept bucket of 16 times
  `accept_rate_per_source` and `accept_burst_per_source` (320/s, burst 800
  at the defaults) and at most 1/8 of the node-wide handshake pool in
  handshakes at once. Refusals are audited as `per_prefix_accept_rate` and
  `per_prefix_handshake_busy`.
- **Configured trunks skip the aggregate level.** (SC-5) A trunk address
  (the set SR-55 trusts on the rate limiters) is not counted against, or
  refused by, its /24 or /48 aggregate, so a co-tenant filling the
  aggregate cannot lock the trunk out. Its per-source cap and accept rate
  still apply.
- **Behaviour change: large sites behind one prefix.** An enterprise NAT,
  carrier-grade NAT or large site with more than 1024 concurrent stream
  connections, or more than 800 new connections at once, from one /48 or
  one IPv4 /24 is now refused past that count. Raise the caps (or set them
  to 0) for such deployments; see `docs/SBC-ADMIN-GUIDE.md` "Stream
  connection limits".
- **Existing configs keep loading.** Only `v6_aggregate_prefix_len`
  outside 32..=64 is rejected. A prefix longer than
  `rate_limit.ipv6_prefix_len` is clamped to it, and a cap above
  `max_connections_per_listener` is clamped to it; each clamp logs a
  `warn!` and emits a `ConfigurationChange` (`Modified`, admin
  `startup`). A cap below `max_connections_per_source` is applied as
  configured.
- **Reload.** A SIGHUP that changes any `[transport]` connection-limit key
  (the three new keys, `max_connections_*`, `accept_*_per_source`,
  `max_handshakes_*`) now reports it as restart-required.
- **Stats.** New `ServerStats` counters `conn_rejected_per_aggregate` and
  `handshake_busy_per_aggregate` (Debug output only, POA&M-93); aggregate
  accept-rate refusals count in `accept_rate_limited`.
- **POA&M-91 corrected.** Its text implied the rate limiter's shared
  overflow bucket also bounded stream connections; it bounds rate-limited
  messages only. The connection limiter had no aggregation before this
  change. Rate-limiter prefix aggregation stays open under POA&M-91.
- **POA&M-441 corrected.** Accept admission is now keyed per source and
  per aggregate; what stays open is the per-node, static keying.
- **Open items.** Rotation across many /48s or /24s is bounded only by
  the listener and node pools: about `max_connections_per_listener /
  max_connections_per_v6_aggregate` /48s (10 at the defaults) fill one
  listener pool (POA&M-454; the trunk reserve is POA&M-453). The caps are
  static per prefix, with no per-prefix override and no adaptive
  tightening under load (POA&M-455).

### Security (SBC, stream accept admission and accept errors; SR-22, SR-56, POA&M-440..443)

Tested locally on macOS arm64 only; no CI run yet.

- **Accept errors no longer stall a listener.** (SC-5) Only resource
  exhaustion (EMFILE, ENFILE, ENOBUFS, ENOMEM) backs off, 10 ms doubling to
  1 s, with at most one warning per second. Other accept errors are counted
  and the loop accepts again at once; only after 64 in a row with no
  successful accept do they back off too; per-connection errors
  (ECONNABORTED, ECONNRESET, EPROTO, EPERM, ...) never count toward the 64,
  only listener-level or unknown ones (EBADF, EINVAL, ENOTSOCK, EOPNOTSUPP,
  EFAULT, ...). A peer that resets before the accept no longer delays
  other clients by 100 ms. Plain TCP connections
  take the peer address from `accept()` and are built only after admission;
  TLS connections take it from `accept()` too, so a reset right after the
  handshake no longer fails it.
- **Blocked sources are dropped at accept**, before any TLS or WebSocket
  handshake, on every TCP, TLS and WS listener. (SC-5, SC-7) The check uses
  the stream limiter: a block earned over UDP does not refuse a stream
  connection, and a configured trunk is not refused for a block on its
  IPv6 prefix.
- **New per-source accept rate on TCP and TLS listeners.** (SC-5)
  `transport.accept_rate_per_source` (default 20 new connections/s, 0 = off)
  and `accept_burst_per_source` (default 50), keyed like
  `max_connections_per_source`. With the defaults, 1,000 phones behind one
  NAT address reconnecting together all get in after about 48 s; raise both
  for large NATs or PBXs. Configured trunks are not exempt, the check
  applies with `rate_limit.enabled = false`, and limits are per node.
  Sources past the tracking limit share an overflow bucket of 4x the rate.
  WebSocket listeners are exempt until WS admission is keyed on the client
  address (SR-59).
- **TLS handshake limits.** (SC-5) `transport.max_handshakes_per_source`
  (default 16; 0 is rejected; a value above `max_connections_per_source` is
  clamped to it with a startup warning, and the cap is at most 1/32 of the
  node-wide pool) and `transport.max_handshakes_in_flight` (default 0 =
  the larger of 64 per CPU core and `max_connections_total` / 8, at least
  64, at most `max_connections_total`: 2,500 with the defaults up to 39
  cores). A connection takes a node-wide slot only after it sends data,
  waits at most a quarter of `handshake_timeout_secs` (at most 1 s) for
  one, and must finish the handshake within half of
  `handshake_timeout_secs` (at most 2 s) once it has one, so a client that
  sends one byte and stalls frees its slot after 2 s. Both slots are
  released when the handshake ends. The effective pool size and per-source
  cap are logged at startup when they differ from the configured values,
  and the `handshake_busy` audit threshold is the effective cap. Residual:
  with the defaults, 157 or more sources opening about 1,250 one-byte
  connections per second between them still keep the pool full
  (POA&M-440).
- **Audit and stats.** New `RateLimitTriggered` `limit_name` values
  `per_ip_accept_rate`, `accept_blocked` and `handshake_busy`, aggregated
  per source. New `ServerStats` counters `accept_errors`,
  `accept_resource_errors`, `accept_blocked`, `accept_rate_limited`,
  `handshake_busy_per_source`, `handshake_slot_timeouts` and
  `handshake_slot_hold_timeouts` (Debug output only, POA&M-93).
- **`uc-transport` API.** New `TransportError::AcceptFailed { reason,
  resource_exhausted, per_connection }` (the enum is not
  `#[non_exhaustive]`, so exhaustive matches need an arm),
  `TransportError::is_resource_exhausted`,
  `TransportError::is_per_connection_accept_error`,
  `is_accept_resource_exhaustion`, `is_accept_per_connection_error`, `TcpListener::accept_tcp` and
  `TcpTransport::from_accepted`. `TlsListener::complete_handshake` now
  takes the peer address returned by `accept_tcp`. Listener accept errors
  are `AcceptFailed` instead of `ReceiveFailed` (TCP, TLS) or `Io` (WS).
- **Open items:** POA&M-440 (no node-wide accept or handshake rate; with
  the defaults about 333 accepts/s from one IPv6 /48 keep the 20,000-entry
  accept-bucket table full, so new sources share the 80/s overflow bucket,
  see POA&M-91), POA&M-441 (accept admission keyed per address or prefix
  only), POA&M-442 (fixed listen backlog), POA&M-443 (TLS handshake
  failures logged per connection, not counted).
- **Known follow-up:** an opaque `AcceptedTcp { stream, peer }` type
  consumed by `complete_handshake` / `from_accepted`, so the accept peer
  cannot be paired with the wrong stream (not in this change).

### Security (SBC, WebSocket transport send and close; SR-60, POA&M-458, 459)

- **SBC: WebSocket sends no longer wait on a pending receive.** (SC-5,
  SC-10) `uc-transport` `WebSocketTransport` splits the stream into reader
  and writer halves with separate locks. Before, a send, ping or close
  could wait up to the 2 s reader tick, the same as the 2 s stream write
  timeout. `close()` now waits at most 1 s for the Close frame write. A
  flow-table close of a WS flow ends its reader on the next 2 s tick
  (`Transport::is_closed`); before, the reader ran until the idle timeout.
  After `close()`, `send`, `ping` and `recv` return `AlreadyClosed`, as on
  TCP. Pongs are sent by tungstenite; the transport no longer writes its
  own.
- **uc-transport: `Transport::take_control_frames` (additive).** Returns
  and resets the per-connection Ping/Pong count; the default is 0. The
  daemon does not yet charge the count to the per-source limiter
  (POA&M-458).
- **Open items.** The `secure` flag of `WebSocketListener::bind` and
  `WebSocketTransport::new` only labels the transport as WSS and adds no
  TLS; the daemon never sets it (POA&M-459).

### Security (client, SIP connect, DNS and send deadlines; RFC 4733 receive bounds; POA&M-374, 375, 377, 378)

Tested locally on macOS arm64 only; no CI run yet.

- **Client: SIP connect, DNS and send steps have deadlines.** (SC-5,
  SI-17; SC-10 only for the dropped TLS handshake) TCP connect 5 s, TLS
  handshake 10 s, each NAPTR, SRV or
  A/AAAA query 2 s with no re-send (hickory defaults were 5 s with 2
  re-sends, 15 s per unanswered query; names are sent fully qualified, so
  the system search list adds no queries), RFC 3263 resolution chain 8 s,
  single A/AAAA fallback lookup 5 s, write of one message on an
  established SIP-TLS connection 5 s. DNS completes before the client
  transaction starts, so Timer B is unaffected. Before, a peer that accepted TCP and
  never answered the `ClientHello`, a resolver that never answered, or a
  peer that stopped reading could freeze the client (no inbound calls, no
  registration refresh, hang-up blocked). On expiry the request fails with
  an error naming the peer or host and the phase, and a partial or
  stalled connection is dropped. The connection map lock is no longer held across socket I/O.
  A send that times out or fails part-way through a write marks the
  connection unusable: later sends on it are refused with
  `connection to {peer} unusable after an earlier failed send` and write
  nothing, so a message is never appended to a partial one.
- **uc-dns: query-limited constructors (additive).**
  `HickoryDnsResolver::from_system_conf_with_query_limits(cache,
  query_timeout, retries)` and `SipResolver::with_system_dns_query_limits(
  query_timeout, retries)` build from the system DNS configuration and set
  the per-query timeout and re-send count; like `from_system_conf` they
  fail closed (no system configuration means no DNS backend, never public
  resolvers). Existing constructors and their callers are unchanged.
- **Client: received RFC 4733 telephone-events are bounded per call.**
  (SC-5, SI-10) At most 8 scheduled events (oldest dropped); a new event
  more than 32,000 timestamp units from the playout position is rejected;
  received-digit notifications use a bounded channel and are dropped when
  full. New counters `PipelineStats::dtmf_rejected` and
  `PipelineStats::decode_errors`. The DTMF playout position now follows the
  codec's RTP clock (G.722 counts 8 units/ms, not 16), and a comfort-noise
  packet re-anchors it.
- **Client: log changes for log collectors.** (AU-4) The per-event lines
  `DTMF bypass: NEW event ...` and `DTMF bypass: END ...` are now logged at
  `debug`, not `info`, so they are absent at the default level. The
  `Decode error: ...` warning is rate-limited (first one, then at most one
  per second) and now ends with `(N suppressed)`.
- **Open items.** The waits still run inline on the client event pump
  under the GUI client mutex: up to 28 s per outbound request on the
  connect path (DNS 8 s + 5 s, TCP 5 s, TLS 10 s), then up to 5 s per
  send, plus up to 3 s of ICE checks. An ACK for a 2xx to an unresolved,
  unreachable next hop can outlast the UAS's 64*T1 wait, and a system
  lookup that hit its deadline keeps a blocking thread until the OS
  resolver gives up (POA&M-374). The STUN server lookup at start-up has no deadline
  (POA&M-375). A transport failure is logged, not reported to the
  transaction user as a 503, and no next DNS target is tried (POA&M-377).
  RFC 4733 receive deviations: Opus calls offer only `telephone-event/8000`,
  and events over 40,000 units are discarded (POA&M-378).

### Security (soft client, credential storage, POA&M-372, 373)

Tested locally on macOS arm64 only. Android and iOS were not built for
this change; no CI run yet.

- **Soft client: secrets are stored only in the platform keyring.**
  (IA-5(1), IA-5(6), SC-28) Digest passwords go to macOS Keychain, Windows
  Credential Manager or the Linux Secret Service; the OIDC refresh-token API
  is keystore-only too, but the desktop client does not persist refresh
  tokens at all.
  The `credentials.enc` fallback is removed: its AES-256-GCM key was
  derived from the hostname, user name and config path, so anyone who
  could read the file could decrypt it. Every Android and iOS build, and
  any desktop without a usable keyring, used it. Those builds now persist
  nothing: the secret stays in memory and the user signs in again after a
  restart (POA&M-372). A leftover `credentials.enc` or
  `credentials.enc.tmp` is deleted when the credential store starts and is
  never read. The desktop client no longer logs that digest credentials
  were persisted when they were not, and a stale "persisted" flag from an
  older build is cleared on load. If the keyring check failed at start,
  signing out still deletes the refresh-token keyring entry directly on
  desktop (as does the `delete_digest_password` API), and an error is
  logged if that fails.
- **Action required: rotate exposed secrets.** Deleting the file does not
  remove copies in backups or freed storage, and those copies remain
  decryptable. Treat every digest password and OIDC refresh token stored
  by a mobile or keyring-less desktop build before this change as exposed:
  change those SIP passwords and revoke those refresh tokens at the IdP.
- **Correction:** the statements that `uc-crypto::hkdf::hkdf_sha384` is
  library-only with no shipped caller (`docs/CNSA-2-COMPLIANCE.md`, NIST
  SC-12) were wrong for `oidc` and `digest-auth` client builds before this
  change, which used it for the fallback key. They are correct now.
- **Linux keyring transport is not CNSA** (POA&M-373): the Secret Service
  D-Bus transfer uses DH-1024 and AES-128-CBC. It is local IPC; at-rest
  protection is the keyring daemon's.

### BREAKING (SBC, DTLS-SRTP sidecar keeps the association for the whole call, POA&M-335, 340, 341, 342)

Affects only SBCs that terminate DTLS-SRTP (`sbcDaemon.dtlsTerminate.enabled`,
off by default). Relay mode is not affected. Tested on macOS against the
in-tree soft-client stack and pion/dtls v3.1.5, and on Linux (x86_64) by
the PR's `Sidecar DTLS` and `SRTP audio gate` workflows, both green on the
merged head.

- **SBC: the `dtls-terminator` sidecar no longer closes the DTLS
  association after the handshake.** (RFC 5764, RFC 6347 §4.2.4; SC-8,
  SC-23) Before, the sidecar sent `close_notify` to the peer right after it
  exported the SRTP keys, and did not answer a retransmitted final flight.
  A peer that honours `close_notify` (the Stage 2 soft client does) saw its
  call end about 20 ms after it connected. Now a session holds the
  association until the media relay closes its IPC connection (call end),
  the peer ends it, or the sidecar stops. There is no idle or lifetime
  limit after the handshake. A retransmitted final flight is answered.
- **Stopping the sidecar ends the DTLS association of every call in
  progress.** (POA&M-341, open; SC-10) On SIGTERM or SIGINT the sidecar
  closes its listener and sends `close_notify` to the peer of every live
  leg, then waits at most 5 s for sessions to finish. Before, it drained
  sessions, which were short. An image upgrade, a liveness-probe restart
  or a pod eviction therefore ends terminated calls on peers that honour
  `close_notify`: a soft client stops audio at once and ends its call
  within about 1 s. The SBC relay keeps its SRTP keys and keeps relaying
  until signalling ends the call. A crash sends nothing. Drain calls
  before restarting the sidecar.
- **Session limit: new flag `-max-sessions`.** (POA&M-342, open; SC-5,
  SC-6) One session per terminated media leg, two per call. Default 10000,
  or `$DTLS_TERMINATOR_MAX_SESSIONS`. A value below 1, or an environment
  value that is not an integer, stops the sidecar at start. At the limit a
  new leg is refused with `Error{"session-limit: ..."}`, so that call
  fails to set up; calls in progress are not touched and the health probe
  still passes. The count is a log line once a minute
  (`sessions: active=N peak=N max=N refused=N`), not a metric.
- **Plaintext gate after the handshake.** (POA&M-335, open; SC-5, SC-23)
  pion/dtls v3.1.5 accepts unauthenticated epoch-0 records for the life of
  a connection, so one forged plaintext `close_notify` from the peer's
  address would end an established association. New `plaintextgate.go`
  drops, once the handshake is over, every datagram that carries an
  epoch-0 record other than handshake or a well-formed ChangeCipherSpec.
  Epoch-0 handshake and ChangeCipherSpec datagrams (a retransmitted final
  flight) pass up to a budget of 32 per association and only within 60 s
  of the handshake's end. Drops are counted and logged once per session.
  Nothing is dropped during the handshake. Inside the budget pion still
  acts on forged handshake records, and a sender at the peer's address can
  spend the budget; both fail closed.
- **`Error` frame texts changed.** After `Ready` the sidecar now reports
  `peer-close-notify: ...`, `peer-fatal-alert: ...` or
  `sidecar-shutdown: ...`; a refused session gets `session-limit: ...`.
  The text up to the colon is a fixed token. Anything that matched the
  former free text must be changed. `peer-close-notify` versus
  `peer-fatal-alert` is inferred by the sidecar from pion's behaviour, not
  reported by pion (POA&M-340). The `Error` frame of a failed handshake
  now reaches the relay; before, it was written after the connection was
  closed. A handshake that hits its 30 s deadline with a silent peer now
  returns at the deadline.
- **Go API.** `service.HandleSession(ctx, conn, identity)` takes a context
  (was `HandleSession(conn, identity)`); cancelling it ends the session
  with `close_notify`. New `service.Server{Identity, MaxSessions}` with
  `Serve(ctx, listener)` and `Stats()` owns the accept loop that was in
  `main.go`; new `service.RefuseSession`, `service.DefaultMaxSessions` and
  the exported `service.Err*` texts. `dtlssession.Result` gains `Read`,
  `SetReadDeadline`, `DroppedUnprotected` and `DroppedHandshake`.
  `ipc.FrameTransport.SetReadDeadline` now wakes a blocked `RecvFrame`.
  The IPC framing is unchanged. `go.mod` and `go.sum` are unchanged.
- **Helm: sidecar memory limit 256Mi -> 1Gi, request 64Mi -> 128Mi.** The
  sidecar now holds about 150 KiB per terminated call for the whole call
  (measured on macOS arm64, not yet on Linux; POA&M-342). The shipped
  limit is sized for `max_calls: 5000`: 16 MiB + 5000 x 150 KiB = 749 MiB.
  New values under `sbcDaemon.dtlsTerminate`:
  - `maxSessions` (default `0`): rendered as `-max-sessions`; `0` means
    2 x `sbcDaemon.config.max_calls`. A value that is not a number is read
    as `0`.
  - `goMemLimit` (default `"920MiB"`): sets `GOMEMLIMIT` on the sidecar,
    about 90% of the memory limit. An empty value omits the variable.
  If you raise `max_calls`, raise `resources.limits.memory` and
  `goMemLimit` with it (10000 calls: limit 2Gi, `goMemLimit` 1840MiB). If
  the limit is hit the kernel kills the sidecar and every terminated call
  loses its DTLS association at once. Check node capacity and namespace
  quotas for the larger request and limit before upgrading. Overrides of
  `sbcDaemon.dtlsTerminate.resources` in your own values files keep their
  old numbers; review them.
- **Upgrade the chart and the sidecar image together.** The new chart
  passes `-max-sessions`; a sidecar image built before this change does
  not know the flag and exits at start, so the SBC pod does not start. A
  new image under the old chart runs with the 256Mi limit, which holds
  only about 1,600 calls now that sessions last for the call.
  (Since superseded: `release-sbc.yml` now publishes
  `ghcr.io/192d-wing/dtls-terminator` from the `sbc-v*` tag.)
- **Order of upgrade.** The media relay (`sbc-daemon` image) and the
  sidecar of this change work with the other one from before this change,
  in either order: a new relay with an old sidecar logs
  `reason="sidecar-error"` or `sidecar-connection-lost` for each leg, and
  an old relay with a new sidecar logs the new text and may cut off the
  `close_notify` at call end. Both must be upgraded before any Stage 2
  soft client places calls through a terminating SBC: with an old sidecar
  such a call ends about 1 s after it connects (`dtls-closed-by-peer`).

No SBC config key, CDR field, audit event type, metric or gRPC/REST API is
changed. The log records below are new.

### Added (SBC, DTLS association close record and post-handshake rate limit, POA&M-335, 340)

- **SBC log: one `dtls.association.closed` record per terminated leg.**
  (AU-2, AU-3) Fields: `event`, `call_id`, `leg` (`A` or `B`), `remote`
  (bare `address:port`), `reason`, and `detail` for an unknown sidecar
  text. `reason` is one of seven fixed tokens: `call-ended` (info, the
  normal end), and at warn `peer-close-notify`, `peer-fatal-alert`,
  `sidecar-shutdown`, `sidecar-connection-lost`, `sidecar-close-timeout`
  and `sidecar-error`. The two `peer-*` tokens are as inferred by the
  sidecar. A sidecar restart with N terminated calls writes 2N warn
  records. SIEM rules that count SBC warnings should expect this. This is
  a log record, not an audit event type; the audit schema is unchanged.
- **The SBC takes no action on a mid-call close.** (POA&M-340, open;
  SC-10, AC-12) When a peer or the sidecar ends an association the relay
  writes the record and keeps relaying SRTP with the same keys until
  signalling ends the call.
- **SBC relay: post-handshake DTLS from a peer is rate limited.** (SC-5)
  In terminate mode each leg forwards DTLS-class datagrams to the sidecar
  at a burst of 8, then 4 per second. Refusals are counted in
  `dropped_dtls` and `dtls_rate_limited` on the leg's log line. The
  handshake does not pass through this limit. RTP and RTCP are not
  affected. The limit is charged before authentication, so a sender at the
  peer's address can keep the peer's own `close_notify` or retransmitted
  final flight from the sidecar (POA&M-335); the call then ends by
  signalling only.
- **At call end the relay waits up to 500 ms** for the sidecar's
  `close_notify` to reach the peer before it closes the leg's socket
  (normally under a millisecond; the full wait only with a sidecar that
  does not answer).
- **Rust API (sbc-media-core).** `srtp_relay::pump_sidecar_dtls_to_peer`
  takes a fifth argument, the new `srtp_relay::AssociationLabel` (call id
  and leg). Breaking for out-of-tree callers; both in-tree callers are
  updated.
- **proto-srtp: `SrtpContext::highest_rtp_index()`**, a read-only getter
  (`ROC << 16 | SEQ`). Protect and unprotect are unchanged.

### BREAKING (client, DTLS-SRTP on TLS accounts, POA&M-324, 326, 337..339)

**The soft client now performs DTLS-SRTP.** A call on a TLS account runs a
DTLS 1.2 handshake on the media socket, checks the peer certificate against
the fingerprint in this dialog's SDP, and carries SRTP and SRTCP audio under
the exported keys. This replaces the state since #206, in which every call
on a TLS account was ended right after it connected. POA&M-324 and 326
are closed. Their condition, a green run of the `SRTP audio gate` and
`Sidecar DTLS` workflows on the PR head, was met on Linux (x86_64) on
commit `4dfea0d`; the runs are recorded in `docs/NIST-800-53-CONTROLS.md`.

Requires the SBC side of this change (sections above) wherever the SBC
terminates DTLS-SRTP. The profile is the one of the entry below and has no
fallback: ECDHE secp384r1, ECDSA P-384/SHA-384, AES-256-GCM, extended
master secret, SRTP `AEAD_AES_256_GCM`. There is still no plaintext RTP on
a TLS account.

- **Client: `Connected` is reported only after the handshake.** (SC-8,
  SC-23, IA-3) On a TLS account `CallStateChanged{Connecting}` is now
  reported at the 200 OK (outbound) and when the call is accepted
  (inbound; the handshake starts at the ACK). `CallStateChanged{Connected}`
  follows only when the DTLS handshake has completed and audio has started
  with the exported keys. Before, `Connected` followed the 200 OK at once.
  Applications that start timers, ring-back handling or UI on `Connected`
  see it later: a few milliseconds on a LAN, up to the 10 s handshake
  budget (`CallManager::set_dtls_handshake_budget`, 1 to 15 s) on a lossy
  path. A call that fails the handshake never reports `Connected`.
- **Client: new fixed media-security causes.** `CallManagerEvent::Error`
  keeps the form `media-security: <cause>`. New causes: `dtls-timeout`,
  `dtls-fingerprint-mismatch`, `dtls-peer-authentication`,
  `dtls-unsupported-parameters`, `dtls-no-srtp-profile`, `dtls-alert`,
  `dtls-protocol-violation`, `dtls-closed-by-peer`, `dtls-internal`, and
  for a handshake that could not be started `DTLS-SRTP could not be
  started` and `too many DTLS-SRTP handshakes in progress`. The cause
  `DTLS-SRTP handshake failed` is no longer sent. The alert number is
  never in the event. Each failure ends the call (fail closed).
- **Client: a mid-call `close_notify` stops audio at once.** (SC-10,
  SC-23) The client then waits up to 1 s for the BYE. A BYE inside that
  time is a normal remote hang-up; without one the call ends with
  `media-security: dtls-closed-by-peer`. During that second the
  application still shows the call as connected, with no audio. An
  authenticated fatal alert mid-call stops audio and ends the call at once
  (`dtls-alert`). A local hang-up sends one `close_notify`.
- **Client: one outbound SRTP stream per call.** (RFC 3711 §3.2.3,
  RFC 7714 §8.4; SC-13; POA&M-338, open) SSRC, sequence numbers, rollover
  counter and SRTCP index now continue across hold/resume and re-INVITE
  audio restarts, and the receive side keeps its rollover counter and
  replay windows. No RTCP BYE is sent on a restart whose stream
  continues. The SSRC is also kept across a codec change with another
  clock rate, a deliberate deviation from RFC 7160 §4.1. After an SSRC
  collision the old SSRC now gets an RTCP BYE. SRTP transmit SSRCs come
  from the FIPS DRBG.
- **Client: `DtlsIdentity::from_der` is stricter and `key_der()` is
  removed.** (SC-12, IA-5) `from_der` fails unless the key is PKCS#8 P-384
  and matches the leaf certificate; before, any non-empty key was
  accepted. The PKCS#8 bytes are wiped once the key pair is loaded, and
  the public accessor `DtlsIdentity::key_der()` is gone. New
  `DtlsIdentity::credentials()`.
- **Rust API, client-sip-ua.** Removed: `MediaSession::establish`, the
  module `dtls_handler` with `DtlsHandler`, `DtlsEvent` and
  `load_dtls_config_from_pem`. Added: `MediaSession::{begin_secure,
  poll_secure, poll_security_closed, abandon_secure, dtls_forward_tx,
  dtls_remote}`, modules `dtls_driver` and `dtls_forward`, and the
  re-exports `DriverTimings`, `EarlyDtls`, `SecureProgress`,
  `SecurityCause`, `CauseBasis` and `DtlsForwardTx`. Changed:
  `IceHandler::start_checks` takes `&mut EarlyDtls`;
  `MediaSession::set_dtls_role` fails once `begin_secure` ran;
  `MediaSession::close` no longer returns a DTLS error. No client crate
  uses `DtlsConnection` any more.
- **Rust API, client-audio.** Changed: `SrtpContextSet` (`rtp_rx`,
  `rtcp_rx`, `rtp_tx`, `rtcp_tx` are `Arc<SrtpContext>`; new fields
  `local_ssrc`, `tx_resume`, `tx_claim`); `RtpReceiver::set_srtp`,
  `RtpTransmitter::set_srtp` and both arguments of `RtcpSession::set_srtcp`
  take `Arc<SrtpContext>`; `RtcpSession::finish` takes a third argument
  `stream_continues`; new fields `PipelineConfig.dtls_sink`,
  `IoThreadConfig.srtp_call_state` and `IoThreadConfig.restart_pending`
  (struct literals must set them). `RtpStats.dtls_dropped` now means
  "DTLS-class, not forwarded". Added: `SrtpCallState`, `TransmitClaim`,
  `SrtpSessionKeys::{with_call_state, call_state, next_local_ssrc}`,
  `RtpTransmitter::start_srtp`, `RtcpSession::{send_report,
  abandon_local_ssrc}`, `AudioPipeline::stop_for_restart`, `DtlsSink`,
  `DtlsForward`, `RtpReceiver::set_dtls_sink`, `RtpStats.dtls_forwarded`,
  `DTLS_FORWARD_BURST` (8) and `DTLS_FORWARD_PER_SECOND` (4). A second
  live transmitter for one call is refused with `AudioError::SrtpError`.
- **Rust API, client-core.** Added: `CallManager::{poll_media_security,
  set_dtls_handshake_budget}`, `AudioSession::stop_for_restart`, the field
  `AudioSessionConfig.dtls_sink`. `App::poll_events` now handles media
  security first. `client-ffi` and `client-gui-tauri` have no API change;
  they see the later `Connected` and the new causes.
- **client-core: feature `test-util`; do not build releases with
  `--all-features`.** (CM-7) The feature compiles a test seam
  (`CallManager::set_audio_devices_enabled`) that skips opening audio
  devices. It cannot select plaintext. Only client-core's own tests
  enable it, through a dev-dependency of the crate on itself. Default and
  `--release` builds do not contain it (checked with `nm` on both rlibs);
  any `--all-features` build does. `release-client.yml` builds
  `-p client-gui-tauri` and `-p client-ffi` with default features and is
  not affected. Keep it that way.

### Added (client, DTLS log records, POA&M-324)

Target `client_sip_ua::dtls_driver`, field `event`. Exactly one outcome
record per handshake. (AU-2, AU-3) No key, salt or hello random is logged.
New records for any collector that parses client logs:

- **`dtls.handshake.connected`** (info): `call_id`, `role`, `remote`,
  `duration_ms`, `srtp_profile`, `peer_fingerprint`,
  `peer_authenticated=true`, `mutual_authentication`, `retransmits`,
  `records_discarded`, `replays`, `fragments_rejected`, `early_datagrams`.
- **`dtls.handshake.failed`** (warn): `call_id`, `role`, `remote`,
  `duration_ms`, `cause` (the `dtls-*` token), `failure`, `alert`,
  `cause_basis`, `presented_fingerprint_unauthenticated`, `watchdog`, the
  counters above and `dropped_stun`, `dropped_media_early`,
  `dropped_wrong_source`, `dropped_other`. Records written by the call
  manager's deadline or for a driver task that died carry `origin`
  (`call-manager-deadline`, `driver-gone`) and no counters.
- **`dtls.handshake.cancelled`** (info, hang-up during the handshake):
  `call_id`, `role`, `remote`, `duration_ms`.
- **`dtls.association.closed`** (info for `reason="local-close"`, warn
  otherwise): `call_id`, `role`, `remote`, `reason` (`local-close`,
  `peer-close-notify`, `peer-alert`, `local-error`), `alert`,
  `duration_ms`, `transmit_dropped`, `transmit_would_block`; the warn form
  also `cause`, `cause_basis`, `failure` and optionally `origin`.
- **`cause_basis`** says how far a failure cause can be trusted: `local`,
  `peer-authenticated`, `unauthenticated-input` (every failure during the
  handshake except a Finished mismatch, including every alert; do not read
  these as peer misbehaviour), and `signalling` for causes decided from
  the remote SDP. The call-level line "Media security negotiation failed;
  ending call (fail closed)" gains the field `cause_basis`.
  `mutual_authentication` is true only when the server asked for the
  client certificate.

### Changed (client and proto-dtls, dependencies and deprecations)

- **proto-dtls: the five deprecations of the entry below now carry
  `since = "0.11.0"`** (the first release that ships them) and their notes
  name POA&M-337 instead of 324.
  `DtlsConnection` and `DtlsConnectionManager` are still not deprecated:
  the SBC crates use them (POA&M-337).
- **Dependencies.** (SR-3) No new package or version in `Cargo.lock`; 13
  new dependency edges, all to crates already in the workspace. Normal
  dependencies: client-sip-ua gains `ringbuf` and, on unix, `nix`
  (`sendto` with `MSG_DONTWAIT`); client-audio gains `uc-crypto` (DRBG,
  constant-time compare). Dev-dependencies: client-sip-ua
  `tracing-subscriber` and tokio `test-util`; client-core itself (feature
  `test-util`), `tracing-subscriber`, `proto-dtls`, `proto-srtp`,
  `proto-rtp`, `uc-crypto`, `rcgen`; client-integration-tests
  `sbc-media-core`, `proto-dtls`, tokio `process`; proto-dtls `criterion`.
  No new cryptographic dependency.
- **CI.** The `SRTP audio gate` workflow now also runs the soft client's
  media stack against pion in both DTLS roles and one call of two soft
  clients through the SBC relay and the real sidecar. The `Sidecar DTLS`
  workflow runs the Go tests with the race detector.

Not tested by this change: any non-pion third-party peer, a call through
the `AudioPipeline` with real audio devices, Windows (the non-blocking send
after the handoff is unix only).

Compliance items of this change. Closed at merge, the CI run named above
having passed: POA&M-324 (client DTLS-SRTP) and 326. Narrowed: 325 (the
STUN consent part stays open), 330 (the sidecar's `Ready` frame is now
wiped, best effort), 335 (the gate and rate limit above; residuals stay).
Opened: POA&M-337 (retire the legacy proto-dtls surface and
`DtlsConnection`), 338 (SC-13/SC-23: SRTP stream continuity residuals on
the client), 339 (SA-11: no test yet of a soft-client call set up by SIP
through sbc-daemon, nor through the audio pipeline with devices), 340
(SC-10/AC-12/AU-3: the SBC takes no action on a
mid-call DTLS close; close reason inferred), 341 (SC-10: a sidecar restart
ends live associations) and 342 (SC-5/SC-6/SI-4: sidecar session count is
a log line, memory sizing not measured on Linux). The row texts are in
`docs/NIST-800-53-CONTROLS.md`.

### BREAKING (SBC, DTLS-SRTP termination pinned to the CNSA profile, POA&M-335, 336)

Affects only SBCs that terminate DTLS-SRTP (`sbcDaemon.dtlsTerminate.enabled`,
off by default). Relay mode, which passes SRTP through, is not affected.
Operators with third-party DTLS-SRTP peers (WebRTC gateways, browsers, other
vendors' phones) must read this before upgrading the `dtls-terminator`
sidecar. Tested against pion/dtls v3.1.5 and the in-tree Rust stack only; no
third-party peer was tested.

- **SBC: the DTLS endpoint refuses every peer outside one profile.** (SC-8,
  SC-12, SC-13, SC-23, IA-3; CNSA 2.0) The sidecar now completes a
  handshake only with all of: ECDHE on secp384r1, ECDSA P-384/SHA-384
  handshake signatures in both directions, the extended master secret
  (RFC 7627), and a peer certificate whose key is ECDSA P-384. Suite
  `ECDHE-ECDSA-AES256-GCM-SHA384`, SRTP profile `AEAD_AES_256_GCM` and the
  sha-384 SDP fingerprint match were already required. Before this change a
  peer that met those three connected whatever its signature hash, ECDHE
  group, certificate key or extended-master-secret support. There is no
  setting to relax the profile.
- **Peers that are now refused.** A peer that signs with ECDSA/SHA-256 over
  a P-384 key (the pion/dtls default; stock pion peers fail), a peer with a
  P-256 or RSA certificate, a peer that negotiates X25519 or P-256 ECDHE, a
  peer without the extended master secret, and a server that asks for a
  CertificateVerify scheme other than ECDSA P-384/SHA-384 first in its
  CertificateRequest.
- **Peers had to list secp384r1 first in `supported_groups`.** (POA&M-336,
  closed in this release by the pion/dtls v3.1.16 entry above.) On pion
  v3.1.5, when the SBC was the DTLS server, a client that supports P-384
  but lists another group first was refused as well. Since v3.1.16 pion
  picks secp384r1 wherever the client lists it, so such a peer now
  completes.
- **How a refusal looks.** The sidecar returns an error to the media relay
  instead of keys, so the leg has no media. When the SBC is the DTLS
  server, the peer gets a fatal `handshake_failure` (40) alert at once.
  When the SBC is the DTLS client, a server on another ECDHE group is
  refused by dropping its ServerKeyExchange: the handshake ends only at the
  sidecar's 30 s handshake timeout and the server gets no alert
  (POA&M-335). The sidecar's error text names the cause (`key exchange
  group outside the profile`, `CertificateVerify scheme outside the
  profile`, `ServerKeyExchange on a group outside the profile`, `peer
  certificate key is not on P-384`).
- **New code on the media path.** The ECDHE group and the scheme of the
  sidecar's own CertificateVerify are enforced by a wire guard
  (`groupguard.go`) around the socket handed to pion, because pion/dtls
  v3.1.5 cannot enforce either by configuration. It reads plaintext
  epoch-0 handshake records only and is switched off once the handshake
  ends. Its fragment handling relies on pion v3.1.5 reassembly behaviour;
  a test fails if the pion version changes.
- **Go API: `dtlssession.Run` requires a context with a deadline** and
  returns an error without one. Both in-tree callers already pass one.
- **Rebuild and redeploy the sidecar image.** Roll it out with the SBC
  images. (When this entry was written `release-sbc.yml` did not build the
  sidecar; it now publishes `ghcr.io/192d-wing/dtls-terminator` from the
  `sbc-v*` tag, built from `sidecar/dtls-terminator/Dockerfile` with Go 1.26
  and `GOFIPS140=v1.26.0`.) The Helm
  values, `deploy/config/config.toml` and the Ansible roles hold no DTLS
  signature, group or extended-master-secret setting and do not change.
- **Order of upgrade for the soft client.** The Stage 2 soft client will
  accept only this profile. A sidecar built before this change signs with
  ECDSA/SHA-256 and will be refused by it. Upgrade the sidecar before any
  client that performs the handshake is released.

No SBC config key, CDR field, audit event type, metric or gRPC/REST API is
changed. The sidecar's IPC framing is unchanged. `go.mod` and `go.sum` are
unchanged.

Known limits of the SBC DTLS endpoint recorded by this change: during the
handshake, forged plaintext alerts or fragments sent from the peer's
address can make pion abort or stall the handshake, and a server refused in
the client role gets no alert (POA&M-335, SC-5); proper server-side
selection of secp384r1 needs a pion change (POA&M-336, SC-13; closed by the
pion/dtls v3.1.16 entry above).

### Added (proto-dtls and uc-crypto, DTLS 1.2 handshake library, POA&M-324 stage 1)

Library only. No client crate uses it yet. **Client behaviour is unchanged:
a default (TLS) client build still has no audio**, every call on a TLS
account is still ended right after it connects, and POA&M-324 stays open
until the client is wired to the handshake (Stage 2). Do not cut a
`client-v*` tag for this change.

- **proto-dtls: `DtlsAssociation`, a sans-I/O DTLS 1.2 handshake in both
  roles.** (RFC 6347, RFC 5764, RFC 7627, RFC 7714, RFC 8122; SC-8, SC-12,
  SC-13, SC-23, IA-3) The caller owns the socket and the clock and drives
  it with `handle_datagram`, `handle_timeout`, `poll_transmit`,
  `poll_event` and `poll_timeout`. One profile, no fallback: ECDHE
  secp384r1, ECDSA P-384/SHA-384, AES-256-GCM, extended master secret
  required, SRTP profile `AEAD_AES_256_GCM`, no MKI. The peer certificate
  must match an expected SDP fingerprint and carry a P-384 key, and the
  peer must prove possession, before any key is exported. No chain,
  self-signature or expiry check is made. The server role always sends a
  HelloVerifyRequest. Retransmission starts at 1 s and doubles to 8 s
  within a 10 s handshake budget; MTU 576 to 1500, default 1200.
- **New public items in proto-dtls.** `AssociationConfig`,
  `AssociationEvent`, `AssociationStats`, `DtlsCredentials` and
  `FailureCause` (re-exported at the crate root), `AssociationRecordLayer`,
  and the modules `association`, `flight`, `key_schedule`, `reassembly`,
  `spki` and `wire`. `record` gains `DatagramRecords`, `RecordView`,
  `RecordDiscard`, `encode_plaintext_record` and `ContentType::from_u8`.
- **New public items in uc-crypto.** `tls12::prf_sha384` with the closed
  label set `Tls12Label`, `tls12::Tls12GcmSealer` (AES-256-GCM TLS 1.2
  record sealing) and `constant_time::eq`. All run in the aws-lc FIPS
  module. The module's approved-service indicator is set for the TLS 1.2
  KDF only with the `extended master secret` label; evidence for key
  expansion, Finished and the RFC 5705 exporter is still to be collected
  (POA&M-332, SC-13).
- **Interop evidence.** Handshake in both roles against pion/dtls v3.1.5,
  with SRTP and SRTCP opened in both directions under the exported keys.
  This now runs in the `SRTP audio gate` workflow. Not tested: any non-pion
  peer, the SBC relay path with this stack, a full client-to-SBC call.

### Deprecated (proto-dtls)

- `DtlsSession`, `Handshake`, `CertificateValidator`, `FinishedVerifier`
  and `ServerKeyExchangeVerifier` are `#[deprecated]` in favour of
  `association::DtlsAssociation`. They still compile and still perform no
  handshake. `DtlsConnection` and `DtlsConnectionManager` are not
  deprecated yet because client-sip-ua and the SBC crates use them; they
  follow in Stage 2. Builds with `-D warnings` that name the deprecated
  items now fail.

### Changed (proto-dtls)

- **`UseSrtpExtension::decode` rejects a non-empty MKI** instead of
  returning it. (RFC 5764 §4.1.1)
- **`SrtpKeyingMaterial` is wiped with `zeroize` on drop.** (SC-12) No API
  change; the type stays `Clone` with public fields (POA&M-330).
  `derive_keying_material` now uses the uc-crypto PRF and gives the same
  output as before.
- **Dependencies.** (SR-3) `zeroize` (already in the workspace) becomes a
  direct dependency of proto-dtls; `proto-srtp`, `proto-rtp` and `proptest`
  become dev-dependencies. `Cargo.lock` gains no new package.

Open items recorded by this change: POA&M-332 (SC-13: FIPS approved-service
evidence for the TLS 1.2 PRF labels other than the extended master secret),
333 (SC-23: RFC 8844 `external_id_hash` unknown-key-share protection not
implemented), 334 (SC-5: forged plaintext handshake messages from the
peer's address can still end a soft-client handshake in a few residual
cases; always fail closed), 335 (SC-5: the same exposure in pion on the SBC
sidecar, and no alert to a server refused in the client role) and 336
(SC-13: peers of the SBC must list secp384r1 first until pion can select
it). POA&M-324 stays open.

### BREAKING (SBC, `SBC_AUTH_MODE` parsing, POA&M-270)

- **SBC: `SBC_AUTH_MODE` is trimmed before it is compared.** (IA-2, CM-6)
  A value with surrounding whitespace, such as `"bearer "` from an env
  file, now selects bearer REGISTER authorization. Before, such a value
  left REGISTER unauthenticated (with a startup warning). A deployment that
  ran that way starts requiring tokens after the upgrade, and phones without
  one are refused. Check the value before upgrading. The comparison was
  already case-insensitive. The Helm chart sets exactly `bearer` and is not
  affected.

Nothing else in this batch is breaking. `[digest_auth]` is off by default
and a config without the section behaves as before. No config key, CDR
field, audit event type or gRPC/REST API is changed or removed.

### Added (SBC, REGISTER digest credential source, POA&M-270)

- **SBC: REGISTER digest authentication can be enabled from config.**
  (RFC 7616, RFC 8760; IA-2, IA-5, IA-5(1) partial, IA-5(6), AC-7;
  POA&M-270 closed) New `[digest_auth]` section, off by default. With
  `require_auth = true` every REGISTER is challenged (401) and must carry a
  valid digest for a user in `credentials_file`. The digest username must
  equal the user part of the registered AOR, or the answer is 403. This
  makes the `DigestVerifier` path from POA&M-236 reachable from shipped
  config. Initial INVITEs are still not challenged (POA&M-271, open).
- **Config keys:** `require_auth` (bool, default `false`), `realm`
  (required when on; 1 to 255 printable ASCII bytes without `"`, `\`, `:`
  or whitespace), `credentials_file` (required when on; absolute path),
  `algorithm` (`"SHA-256"` default, or `"SHA-512-256"`, which is FIPS 180-4
  SHA-512/256), `nonce_ttl_secs` (30..=3600, default 300). Unknown keys in
  the section fail the load. While `require_auth = false`, setting any
  other key of the section fails the load, so a half-configured section
  cannot be mistaken for an active one. The section holds a path only,
  never a secret. `deploy/config/config.toml` gains the section with
  `require_auth = false` and the other keys commented out.
- **Credentials file.** One `username:realm:algorithm:ha1hex` entry per
  line (`#` comments allowed), `ha1hex` = 64 hex characters of
  `H(username:realm:password)`. The SBC never holds a password. The realm
  of every line must equal `digest_auth.realm`, and a user needs a line for
  the configured algorithm. Usernames are ASCII in the RFC 3261 §25.1
  `user` production (no `@`, space, quote or backslash; `%HH` escapes
  allowed) and are matched byte for byte. The file must be plain UTF-8
  without a byte order mark, at most 64 MiB and 1,000,000 entries. One bad
  line fails the whole load; errors name the line number and the rule,
  never the username or the HA1.
- **File protection.** (IA-5(6), AC-3, AC-6) The file must be a regular
  file, not a symlink, mode 0600 or 0400, owned by the daemon user or
  root. HA1 values are wiped from memory on drop and never appear in logs
  or `Debug` output. The file is not encrypted at rest (POA&M-312); keep
  it on an encrypted volume.
- **No server-side MD5.** (IA-5(1), SC-13) `algorithm = "MD5"`, any `-sess`
  algorithm, and an MD5 or `-sess` line in the file are all refused. There
  is no opt-in; `allow_md5_digest` (POA&M-255) is a client-side setting for
  trunk registration and does not apply. Phones that support only MD5
  digest cannot register once `require_auth` is on. Check the phone fleet
  before enabling.
- **Startup refusals when `require_auth = true`.** The daemon does not
  start when the credentials file is missing, fails the protection checks
  or does not parse, or when `SBC_AUTH_MODE=bearer` is also set. Bearer and
  digest REGISTER authentication cannot be combined; the Helm chart sets
  `SBC_AUTH_MODE=bearer` when `sbcDaemon.oidc.enabled` is true.
- **Cleartext transports are warned about, not refused.** (SC-8;
  POA&M-314) With `require_auth = true` and a `udp`, `tcp` or `ws` SIP
  listener configured, the daemon logs a warning at startup and starts.
  SIP digest runs under the POA&M-110 CNSA exception, whose condition is a
  CNSA TLS transport. Use TLS / WSS listeners only with digest.
- **Reload.** SIGHUP re-reads the contents of `credentials_file` and swaps
  the whole table. A file that fails to load keeps the previous
  credentials; the failure is logged, audited and counted. Changes
  to the `[digest_auth]` keys themselves need a restart and are reported
  as restart-required. Removing a user stops new REGISTERs at once; the
  user's existing bindings stay until they expire (POA&M-311).
- **Per-username failure backoff.** (AC-7, SC-5) After 5 wrong responses
  for one username, each further failure opens a backoff window, 1 s
  doubling to 5 minutes. Inside a window the request is answered like a
  wrong password (401, new challenge). Failures are forgotten after 15
  minutes without one, or on a correct response on a fresh nonce. A
  correct response on a stale nonce (answered `stale=true`), such as a
  copy of an earlier REGISTER, neither resets nor adds to the count. A
  source that already holds a binding for the AOR may still refresh
  during a window (3 failures per window allowed). The values are fixed,
  and the state is per node (POA&M-316). A sustained attack on one
  username can keep that user's unregistered devices from registering
  while it lasts; alert on
  `sbc_digest_verify_throttled_total`.
- **Metrics:** `sbc_digest_credentials_users` (users in the loaded table),
  `sbc_digest_credentials_reload_failures_total` (reloads that kept the
  previous table), `sbc_digest_verify_throttled_total` (requests refused
  inside a backoff window) and `sbc_digest_throttle_overflow_total`. None
  carries a user label.
- **Audit (SIEM parsers):** no new event type. `AuthenticationAttempt`
  gains the failure reasons `digest:throttled` (a request refused inside a
  backoff window, rate-limited and aggregated like the other
  `digest:<reason>` values) and `digest:throttle_tripped` (a window
  opened). Credential loads and reloads emit `ConfigurationChange` (user
  counts only) and `CryptoKeyOperation` with
  `key_id = "digest_auth.credentials"`: `Loaded` at startup, `Rotated` on a
  reload, with outcome success or failure. A startup refusal, including
  the bearer conflict, is a `Loaded` failure. Rules that enumerate
  `digest:` reasons or treat every `CryptoKeyOperation` as a TLS or signing
  key event must be updated before digest is enabled.
- **Rollback and mixed versions.** SBC 0.10.0 and older ignore the
  `[digest_auth]` section. A node rolled back, or not yet upgraded, with
  `require_auth = true` in its config accepts REGISTER without
  authentication. Enable digest only after every node runs this release.
  Before rolling a node back, treat its REGISTER as unauthenticated and
  restrict who can reach it.
- **Kubernetes.** The Helm chart does not render `[digest_auth]` or mount
  a credentials Secret yet. A Secret volume presents its files as symlinks
  and, with the chart's `fsGroup`, as group-readable; the daemon refuses
  both. A hand-written mount needs `subPath` (no symlink) and
  `defaultMode: 0400`, and the file must end up with no group or other
  permission bit and readable by the daemon uid. Under the chart's default
  pod security context (uid 1000, `fsGroup: 1000`) that may not hold; the
  chart copies its STIR signing key through an init container for this
  reason. Not tested on a cluster in this change. A `subPath` mount does
  not receive Secret updates, so a rotated Secret needs a pod restart, not
  SIGHUP.
- **Not included:** users of the API server's user store are not a digest
  credential source (POA&M-310). Only the first `Authorization` header of
  a REGISTER is examined (POA&M-313). A symlinked parent directory of the
  credentials file is not detected (POA&M-315).

### Changed (proto-sip, digest verifier, POA&M-270)

- **proto-sip: `DigestVerifier` limits tracked nonces per username.**
  (SC-5) Every `DigestVerifier` now keeps at most 64 live nonces per
  username (`DEFAULT_MAX_TRACKED_NONCES_PER_USER`; change it with the new
  `with_max_tracked_nonces_per_user`). At the limit, a newly verified nonce
  replaces that user's oldest one. A request that still uses a replaced
  nonce gets `stale=true` and one new challenge. One credential can no
  longer fill the tracker and force re-challenges for other users. The
  Rust API change is additive. In this repository only sbc-daemon uses the
  verifier; the soft client does not.
- **proto-sip: temporary strings that hold an HA1 or a password are wiped
  on drop.** (IA-5(6)) Applies to digest response computation on the
  client and the server. No behaviour change. `zeroize` (already in the
  workspace) becomes a direct dependency of proto-sip.

### BREAKING (client, media security: no plaintext RTP on TLS accounts, POA&M-324..331)

Released separately from the SBC (`release-client.yml`). Closes soft-client
review blocker B2 in its fail-closed form. None of this was verified against
the SBC or a live peer; no successful DTLS-SRTP call is possible yet.

- **Default (TLS) client builds cannot carry audio until POA&M-324.**
  (SC-8, SC-8(1), SC-13; RFC 5764 §4.1) A call on a TLS account starts
  audio only with DTLS-SRTP keys, and the DTLS handshake is not implemented
  (POA&M-324, open). Every such call is therefore ended by the client right
  after it connects: an outbound call gets a BYE after the 200 OK and is
  never reported Connected; an accepted inbound call gets a BYE after the
  ACK, or after 32 s (64*T1) if no ACK arrives. No RTP or RTCP is sent or
  accepted. Before this change the same calls ran with plaintext RTP on a
  stream signalled as `UDP/TLS/RTP/SAVPF`. Do not ship a default-feature
  client build to users who need audio until POA&M-324 is closed. There is
  no SDES fallback.
- **Inbound offers that cannot be secured get 488** with
  `Warning: 399 usg-client "SRTP/DTLS required"`, before 180, so the user
  is not rung. On a TLS account this applies to an INVITE or re-INVITE
  offer that has no SDP body (initial INVITE), has an active `m=` section
  that is not `UDP/TLS/RTP/SAVP(F)`, has no active audio section, lacks
  `a=rtcp-mux`, has no sha-384 or sha-512 `a=fingerprint` (sha-256, sha-1,
  sha-224 and md5 are refused; CNSA 2.0), or has an invalid, conflicting or
  `holdconn` `a=setup`. A rejected re-INVITE leaves the session unchanged.
  An offerless re-INVITE is still answered, with an `actpass` offer. The
  same checks on the answer to an outbound call end the call with BYE.
- **Lab builds (`insecure-transports`) refuse SRTP offers instead of
  answering in plaintext.** On a UDP/TCP account an INVITE or re-INVITE
  whose SDP asks for `SAVP`/`SAVPF` gets 488 with the same Warning.
  Plaintext media is possible only when both sides use `RTP/AVP(F)`.
- **Failure reporting.** A media-security failure surfaces as
  `CallManagerEvent::Error { message: "media-security: <cause>" }` followed
  by `CallManagerEvent::CallEnded { reason: CallEndReason::Failed }`. New
  `AppError::MediaSecurity(String)` (breaks exhaustive matches on
  `AppError`). client-ffi maps it to the existing `ClientError::Sip`; the
  UniFFI surface is unchanged. An accepted inbound call is still reported
  Connected at the 200 OK and then ends (POA&M-331).
- **client-audio: new feature `insecure-rtp`; `MediaSecurity::Plaintext`
  exists only with it.** (CM-7) client-core's `insecure-transports` enables
  it, so `digest-auth` builds of client-core, client-ffi and
  client-gui-tauri get it too. Release builds use default features and do
  not.
- **client-audio API.** `PipelineConfig` no longer implements `Default` or
  `Clone`; build it with `PipelineConfig::new(security)`. New fields
  `security`, `socket` and `rtcp_mux`. New `MediaSecurity`,
  `SrtpSessionKeys` (private fields, no `Clone`, AES-256-GCM only),
  `build_srtp_contexts`, `PacketClass` and `classify`. `RtpStats` gains
  `dtls_dropped`, `non_media_dropped`, `srtcp_errors` and `rtcp_dropped`
  (breaks struct-literal construction). `IoThreadConfig` gains `rtcp_srtp`
  and `rtcp_mux`. On a keyed session a packet that fails SRTP
  authentication is counted in `srtp_errors` and dropped; it is no longer
  returned as an error.
- **client-core API.** `AudioSessionConfig` no longer implements `Default`
  or `Clone`; use `AudioSessionConfig::new(security)`.
  `AudioSessionConfigBuilder::new(security)` replaces the `Default` builder,
  and its `srtp_key`/`srtp_salt` setters are replaced by `rtcp_mux`.
  `start_from_media_session` is removed. `generate_sdp_offer_with_addr`
  returns `AppResult`.
- **client-sip-ua API.** `MediaSession::new` takes the call's
  `std::net::UdpSocket` and a `&DtlsIdentity`; `establish` takes
  `&DtlsSdpParams`. `protect_rtp`, `unprotect_rtp`, `send_rtp`, `recv_rtp`
  and `srtp_contexts` are removed; use `negotiated_srtp_keys()` with the
  client-audio pipeline. `DtlsHandler::set_role`, `set_remote_fingerprint`
  and `parse_remote_setup` return `Result`, and `handshake` takes the
  expected fingerprints and rejects an empty set. New modules
  `dtls_identity` and `sdp_dtls`.
- **proto-dtls: `DtlsSession::new` no longer returns placeholder keys.**
  (SC-12, SC-23) It takes the expected peer fingerprints, rejects an empty
  set, and otherwise returns
  `HandshakeFailed("DTLS handshake not implemented (POA&M-324)")`.
  `DtlsConnection` gains `set_remote_fingerprints`; the handshake checks the
  peer certificate against them (RFC 8122 §5). New
  `CertificateFingerprint::from_sdp_strict` and `verify_any`. New feature
  `test-placeholder-keying`, for proto-dtls's own unit tests only: any
  non-debug build with it is a compile error, so
  `cargo build|test --release --all-features` on proto-dtls, or on a
  workspace selection that includes it, fails by design. The SBC does not
  call the handshake and is not affected; no SBC config, API, audit or CDR
  schema changes.

Effects for SBC operators and SIEM/billing parsers:

- Calls to or from updated default-build clients show up as answered calls
  that end within seconds with a client BYE and no media, or as 488
  responses from the client. CDRs will show short or zero-duration calls
  and 488 final responses where calls used to be set up.
- An SBC that offers these clients `RTP/AVP`, SDES `RTP/SAVP`, a sha-256
  fingerprint, or no `a=rtcp-mux` gets 488. The client's own offers carry
  one sha-384 fingerprint, `a=setup:actpass` and `a=rtcp-mux`.

### Changed (client, media path)

- **One media socket per call.** The call manager binds it once and keeps
  it until the call ends; the configured port falls back to an ephemeral
  port when it is in use (call waiting). The probe-then-rebind step is gone.
- **DTLS identity.** One ephemeral self-signed P-384 / SHA-384 certificate
  per process, made at startup. A user certificate is used instead only
  when its key is P-384 PKCS#8, matches the leaf, and the leaf is signed
  ecdsa-with-SHA384; smart-card keys keep the ephemeral identity
  (POA&M-330).
- **SDP.** `a=fingerprint` is emitted once with its hash name (the doubled
  `sha-384` prefix is fixed). An answer uses `a=setup:active` or `passive`
  and echoes `a=rtcp-mux` only when the offer had it.
- **RTP/RTCP receive.** Datagrams are classified per RFC 7983 before
  parsing; DTLS, STUN and unknown ones are dropped and counted. With
  rtcp-mux, RTCP shares the RTP socket (POA&M-326). On a keyed session RTCP
  is sent as SRTCP and unauthenticated RTCP is never parsed, and the remote
  address latch moves only after a packet authenticates. One receive call
  handles at most 32 dropped datagrams and at most one read timeout.
- **proto-srtp:** new `SrtpUnprotect::unprotect_rtcp_sync`. Additive.
- **Dependencies.** (SR-3, SC-13) `rcgen` 0.13 (`aws_lc_rs` backend, no
  default features) becomes a dependency of client-sip-ua, for the DTLS
  identity, and a dev-dependency of proto-dtls. It is the version and
  feature set the SBC crates already use; `Cargo.lock` gains no new
  package. `zeroize` (already in the workspace) becomes a direct dependency
  of client-audio and client-sip-ua.

Open items recorded by this change: POA&M-324 (DTLS handshake), 325
(DTLS/STUN demux to the handshake while media runs), 326 (rtcp-mux
required; no separate RTCP association), 327 (re-INVITE re-keying), 328
(in-place SRTCP unprotect), 329 (delayed-offer INVITE without SDP gets
488), 330 (user-certificate DTLS identity) and 331 (no 2xx retransmission;
inbound Connected reported at the 200).

### BREAKING (client, soft-client review blockers)

Released separately from the SBC (`release-client.yml`). None of these
changes were verified against the SBC or a live registrar.

- **client-core: UDP SIP items need the `insecure-transports` feature.**
  (SC-8, CM-7) Default builds no longer have `run_udp_receive_loop`,
  `run_udp_receive_loop_async`, `start_udp_receive_thread`,
  `SipTransport::get_or_create_udp_socket`, `SipTransport::send_request_udp`,
  `SipTransport::send_response_udp`, `SipTransport::event_sender` or
  `ClientApp::get_udp_socket_for_receive`.
- **client-core: new `SipTransportKind { Tls, Udp }`**, re-exported at the
  crate root. `Udp` exists only with `insecure-transports`.
- **client-core: new `transport: SipTransportKind` field** on
  `TransportEvent::RequestReceived`, `CallManagerEvent::SendResponse` and
  `IncomingCallInfo`. `CallManager::handle_sip_request_from` and
  `CallManager::handle_incoming_invite_from` take a third argument,
  `transport: SipTransportKind`.
- **client-ffi: new cargo feature `insecure-transports`, and `digest-auth`
  now implies it.** The UDP socket and receive loop exist only with that
  feature. The UniFFI surface is unchanged. `ClientConfig.prefer_ipv6` has no
  effect in default builds.
- **client-gui-tauri: `digest-auth` now implies `insecure-transports`**, so
  `is_insecure_transports_enabled` reports `true` in such a build.
- **client-audio: new public fields** `DecodeMetrics::oversized_frames_dropped`
  and `PipelineStats::oversized_frames_dropped` (this breaks struct-literal
  construction). `parse_rtp_fields` returns `Err` when an extension length or
  padding count is larger than the packet.

### Changed (client, SIP wire behaviour; operators should read this)

- **Default builds open no UDP SIP socket.** They are TLS-only. Responses go
  out on the transport the request came in on, whatever the Via says.
- **REGISTER Via/Contact port** is the configured port (FFI shells pass
  5060), or 5061 if the shell passes 0. It used to be the ephemeral UDP
  socket port.
- **REGISTER Contact gains `;rinstance=<32 hex>`.**
- **Un-REGISTER sends the client's own Contact with `Expires: 0`** instead
  of `Contact: *`. Other bindings for the same AOR are no longer removed.
- **An INVITE whose Contact is not a SIP/SIPS URI, or whose From has no
  SIP/SIPS/`tel:` URI, gets 400** (with a To tag), and no call is created.
- `poll_events` handles at most 64 transport events per call.
- Windows: `sign_data` and `verify_pin` accept only CNG (NCrypt) private
  keys. Legacy CSP keys are refused.

Effects for SBC operators:

- Registrations from updated clients arrive over TLS only. Their Contact
  port is the configured port or 5061, and the Contact carries `rinstance`.
  Location-service, binding-match and any Contact-rewrite rules must accept
  both.
- A logout removes only that device's binding, so other devices on the same
  AOR stay registered.
- 400 responses from clients can show up in call logs and CDRs where calls
  used to be set up. These are INVITEs with a malformed From or Contact.
- Lab clients built with `digest-auth` now also enable UDP/TCP.

### Fixed (client)

- The registration refresh interval comes from the `expires` of this
  client's own Contact (matched by `rinstance`) in the 200 OK, not the
  first Contact listed, which was often another device's binding
  (RFC 3261 §10.2.4, POA&M-320).
- CI now runs clippy and tests for the client crates with default features
  too, so the TLS-only build is tested (POA&M-322).
- `CallManager::hangup_call` releases local call state even when sending
  the signaling fails. Before, a failed BYE could leave a stuck call.
- RTP packets whose extension length or padding is larger than the packet
  are dropped instead of panicking the receive path (SI-10).
- Decoded audio frames longer than one ptime (20 ms) are dropped and counted
  instead of panicking the decode thread.
- Hostile From/Contact values no longer panic the header parser. The
  transport receiver survives handler errors and cancelled passes. The TLS
  reader delivers every SIP message buffered by a single read.

### BREAKING (SBC, SIPREC phase 3 live recording, POA&M-300..309)

- **SBC: `[recording] enabled = true` is now accepted and live.** (RFC 7866,
  RFC 7865; AU-14, AU-5, CM-7, SC-8) The SBC records matched calls as a
  session recording client. Recording stays off by default. The load-time
  refusal from the previous release is removed. Before enabling, read the
  default changes, startup refusals and known limits below.
- **Config default: `recording.on_failure` `continue` -> `reject`** (fail
  closed; AU-5, SC-24). A matched call that cannot be recorded is refused or
  ended. Set `on_failure = "continue"` to keep such calls up unrecorded
  (audited). No deployed config changes behaviour, because `enabled = true`
  was rejected until now.
- **Config default: `recording.recordpref_never` `honour` -> `ignore`.**
  (AU-14) A party's `a=recordpref:off` no longer switches recording off
  unless the operator sets `honour`. `off` is the RFC 7866 §7.1.3 token;
  `never` is accepted as a non-standard alias. A media-level value on the
  recorded audio stream overrides the session-level one.
- **Calls can now be refused or ended for recording.** Under `reject`, a
  matched call that the INVITE already shows to be unrecordable gets 488 with
  `Warning: 399` (or 503 with `Retry-After` when no `max_sessions` slot is
  free) and the B-leg is not dialled. One that the callee's answer shows to
  be unrecordable gets 488 or 503; the callee's 2xx is not relayed and the
  callee gets ACK + BYE. A recording session that fails after the call is
  connected ends the call with a BYE to both legs. Recording starts after
  the call's 200 OK, so media can flow unrecorded for up to
  `rs_invite_timeout_ms` (default 5 s) before a failure ends the call.
- **Emergency calls are exempt.** They are never refused or ended for a
  recording failure. They continue unrecorded and are audited with action
  `emergency_continued`.
- **T.38 on a recorded call.** Under `reject` a T.38 re-INVITE on a recorded
  call gets a local 488 with `Warning: 304`. Under `continue` the switch is
  relayed and the recording session ends (CDR `partial`); a later switch
  back to audio is not recorded.
- **New startup refusals when `enabled = true`.** Config load fails without
  a `transport.tls_listen` address or when `srs_zone` names an unknown zone.
  The daemon refuses to start when `SBC_MEDIA_CONTROLLER_URL(S)` is set
  (remote media nodes cannot record), when `security.tls_cert_path` /
  `tls_key_path` are missing or do not load, when the `srs_uri` host does
  not resolve (resolved once at startup, 5 s bound, then pinned), when
  `srs_tls_ca_file` does not load, or when no local media address toward the
  recorder is found. The Helm chart's `mediaSplit.enabled` sets
  `SBC_MEDIA_CONTROLLER_URL`, so recording cannot be enabled with it.
- **SBC: CDR schema version 3 -> 4.** (AU-3, AU-12, AU-14) Records of calls
  that matched the recording trigger carry `recording` (`recorded`,
  `partial`, `failed`, `not_recordable`, `opt_out`) and, when a recording
  session existed, `recording_session_id` (the RFC 7865 session ID as a
  UUID, not the recording session's SIP Call-ID). Both are omitted from
  JSONL when not applicable and are inside the hash chain. `disposition`
  and `release_cause` gain the value `recording_failure` (release side
  `sbc`). CSV output gains two columns, `recording` and
  `recording_session_id`, after `media_kinds` and before `prev_hash` /
  `hash` (46 -> 48 columns). The gRPC `cdr.proto` `CdrRecord` gains
  `recording = 47` and `recording_session_id = 48` (additive; empty = not
  applicable). Readers still accept v1 and up. Downstream SIEM and billing
  parsers that pin the CSV column count or position, reject unknown JSONL
  keys, or enumerate `disposition` / `release_cause` values must be updated
  before the upgrade. `recorded` means the recording session was up until
  the call ended; it does not cover the setup window after answer.
- **uc-audit: new `SwitchoverReason::RecordingActive`** (`recording_active`),
  used for the T.38 refusal above. SIEM rules that enumerate
  `media_switchover` reasons must add it.
- **sbc-media-core API (library consumers).** `MediaPipelineConfig` gains a
  `recording: RecordingMode` field (breaks struct literals). The
  `MediaController` trait gains `prepare_recording_fork`,
  `activate_recording_fork` and `stop_recording_fork`. Their default
  implementations return `MediaPipelineError::RecordingUnsupported` (a new
  error variant), so existing implementations compile; only the in-process
  `MediaPipeline` overrides them. The media gRPC API is unchanged.

### Added (SBC, SIPREC phase 3 live recording, POA&M-300..309)

- **SBC: live SIPREC recording.** (RFC 7866, RFC 7865, RFC 7714, RFC 4568)
  When an answered two-party audio call matches the trigger (`record_all`,
  or a leg on a listed trunk group or zone; a trunk-group trigger also
  matches the route's failover trunks), the SBC sends a recording INVITE
  with RFC 7865 metadata to `srs_uri` over a certificate-verified TLS 1.3
  connection used only for the recorder. It forks both directions to the
  recorder as send-only SRTP (`AEAD_AES_256_GCM` SDES, SBC-owned SSRC and
  sequence numbers) and sends BYE on the recording session when the call
  ends. `max_sessions` is enforced; a slot is held from the INVITE of a
  matched call. A recorded call uses four RTP port pairs instead of two.
- **Config:** new optional key `recording.srs_zone` (must name a configured
  zone): the zone whose media address the fork sockets bind to and that
  goes in the recording session's SDP and Contact. Unset: the SBC's source
  address toward the recorder. `[recording]` stays restart-required.
  `deploy/config/config.toml` gains a commented `[recording]` example
  (disabled).
- **Config warnings (logged at startup when enabled):**
  `media.srtp.mode = passthrough` (only cleartext-RTP calls can be
  recorded); `on_failure = reject` with `recordpref_never = honour` (any
  party can keep its call unrecorded); `record_all` with `max_sessions`
  below this node's `general.max_calls`. The defaults (`max_sessions = 256`,
  `max_calls = 10000`) raise the third as soon as `record_all = true`.
- **Audit (SIEM parsers):** four new events of type `Call`:
  `recording_started` (`call_id`, `recording_session_id`,
  `start_offset_ms`, `relay`), `recording_stopped` (`reason`,
  `duration_ms`), `recording_failed` (`reason`, `action`, `sip_status`) and
  `recording_skipped` (`reason` `participant_opt_out`). Enum and numeric
  values and internal IDs only. `recording_failed` reasons:
  `no_session_slot`, `media_not_recordable`, `fork_setup`,
  `srs_unreachable`, `srs_tls`, `srs_rejected`, `srs_not_acceptable_488`,
  `srs_timeout`, `srs_bad_answer`, `srs_bye`, `remote_media_unsupported`,
  `call_ended_during_setup`. Actions: `call_rejected`,
  `continued_unrecorded`, `emergency_continued`, `call_already_ended`. A
  call ended by the policy also emits `CallTerminated` with
  `PolicyTerminated`. An active recording that fails emits both
  `recording_stopped` and `recording_failed`.
- **Metrics:** gauges `sbc_recording_sessions_active` (held slots, including
  sessions still being set up), `sbc_recording_started_total`,
  `sbc_recording_stopped_total`, `sbc_recording_skipped_total`,
  `sbc_recording_calls_rejected_total`,
  `sbc_recording_rs_bye_dropped_total`, `sbc_recording_fork_packets_total`,
  `sbc_recording_fork_dropped_total`, and one
  `sbc_recording_failed_<reason>_total` per `recording_failed` reason (12).
  Fixed names, no labels.
- **Crates (API, workspace-internal):** `uc-crypto` adds
  `CachedAeadKey::seal_in_place` (detached tag, no allocation).
  `proto-srtp` adds `SrtpProtect::protect_rtp_in_place` (caller-supplied
  48-bit index). `uc-siprec` adds `parse_rs_answer`, `RsAnswerStream` and
  `has_recordpref_never`; `build_rs_offer` now adds `a=rtcp-mux` to each
  stream, and RFC 7865 IDs are version 4 UUIDs. `uc-audit` adds the four
  events and their enums. `uc-cdr` adds `RecordingTag`. `sbc-media-core`
  adds the `recording_fork` module, `RecordingForkPorts` and
  `recording_fork_packets()` / `recording_fork_dropped()`. No new
  third-party dependencies: `sbc-daemon` now depends directly on
  `uc-siprec` and `zeroize`, `sbc-media-core` on `socket2`, all already in
  the workspace. `Cargo.lock` gains no package.
- **Known limits (tracked under POA&M-300..309).** Only calls whose media
  the in-process pipeline can read are recorded: cleartext RTP on the
  opaque relay, or DTLS-SRTP terminated calls. SDES / DTLS passthrough
  calls, late-offer calls (INVITE without SDP), calls that announce ZRTP
  and calls on remote media nodes are not recordable and follow
  `on_failure` (POA&M-301). Early media is not recorded and no RTCP is sent
  to the recorder (POA&M-301). No metadata update is sent on re-INVITE,
  hold or the T.38 switch (POA&M-305). No in-band recording indication
  (`a=record`) is sent to participants; `notice_acknowledged` is the only
  control (POA&M-303). A recorder that dies silently mid-call is not
  detected (POA&M-300). The recorder is reached by address lookup of the
  `srs_uri` host only, with no NAPTR/SRV and no failover to a second
  recorder (POA&M-304). Recording state is not replicated across the
  cluster (POA&M-307). A re-INVITE from the recorder gets 488 and an UPDATE
  405 (POA&M-308). The recorder must accept TLS 1.3 and SDES
  `AEAD_AES_256_GCM`: one that offers only `AES_CM_128_HMAC_SHA1_80`
  answers 488 and the call follows `on_failure`. Recording has been tested
  against an in-tree fake recorder only; no interop run against a real SRS
  has been done yet.

### BREAKING (SBC, media gRPC UpdateRelay and SIPREC phase 2 subset)
- **Media gRPC: one atomic `UpdateRelay` RPC.** The daemon applies a relay
  update (media kind, leg remotes, optional relay start) on a remote
  `sbc-media` node with one `UpdateRelay` call instead of up to three.
  `SetMediaKind` is deprecated and no longer sent. Upgrade media nodes
  first: a node without `UpdateRelay` declines T.38 (the switch fails
  closed); audio calls keep working through the legacy RPCs.
- **T.38 initial image answer fails closed on every relay error** (kind,
  address or start), not only on a kind error: the call is torn down.
- **uc-siprec API.** `build_rs_offer` takes one `SdesKey` per stream and
  emits an `RTP/SAVP` offer with `a=crypto` `AEAD_AES_256_GCM`. The unwired
  `forking`, `session` and `config` modules and their re-exports are removed
  (POA&M-309).
- **sbc-config: new `[recording]` table** (`deny_unknown_fields`, default
  off, restart-required). `enabled = true` is rejected until SIPREC SRC
  wiring lands (POA&M-300/-301).

### BREAKING (SBC, CDR schema v3 and media gRPC, POA&M-294)

- **SBC: CDR schema version 2 -> 3.** (AU-3, AU-12) Records carry a new
  `media_kinds` set (e.g. `audio`, `image`). It lists the kinds that were
  negotiated or attempted, including a failed T.38 switch. CSV output gains a
  `media_kinds` column, and the gRPC `cdr.proto` gains the field. Readers still
  accept v1 and up. Downstream SIEM and billing parsers that pin the CSV column
  count or reject unknown JSONL keys must be updated before the upgrade.
- **SBC: media-controller gRPC adds a `MediaKind` enum and a `SetMediaKind`
  RPC.** (SC-24) Upgrade order: **upgrade sbc-media before sbc-daemon.** If a
  new sbc-daemon talks to an old sbc-media, `SetMediaKind` returns
  UNIMPLEMENTED. The daemon then fails closed: it audits `RelayUpdateFailed`,
  logs a warning once, and keeps the call on audio, so the T.38 switch fails
  during a rolling upgrade. Audio calls are not affected.
- **uc-siprec API (library consumers).** `to_xml` is renamed
  `to_rfc7865_xml` and returns `Result`. Metadata XML generation can now fail,
  and there are new error variants.
- **uc-audit: new `SwitchoverReason` values `RemoteDialogLost` (408/481) and
  `RemoteRejected` (any other non-2xx).** `Remote488` now means only 488.
  The policy strings are `t38:remote_dialog_lost` and `t38:remote_rejected`.
  SIEM rules keyed on `t38:remote_488` for these failures must add them.

### Added (SBC, SIPREC phase 1, POA&M-300..309)

- **uc-siprec: RFC 7865 metadata now matches the schema.** It follows the
  §9 XSD element order, escapes attacker-supplied display names and AORs in
  XML, and takes metadata IDs from the uc-crypto RNG. Golden-file tests are
  included.
- **uc-siprec: building blocks for the RFC 7866 SRC side.** Recording-session
  offers are forced to `a=sendonly`, and the `Require: siprec` and
  `+sip.src` Contact helpers (`SrcHeaders`) are added.

### Changed (SBC)

- sbc-daemon: the T.38 initial-answer path runs `set_media_kind` first. If it
  fails, the daemon does not set the remote address or start the relay.

### BREAKING (SBC, T.38 fax relay, POA&M-290..294)

- **SBC: T.38 image offers are refused by default.** (CM-6, CM-7, SC-8) A
  re-INVITE or initial INVITE whose anchored stream is `m=image` now gets a
  local 488 and is not forwarded, until `[media.t38] enabled = true`.
  Before this release such offers were forwarded but the relay followed the
  declined audio port, so fax did not work through the SBC. Operators who
  carry fax must opt in; with `media.srtp.required = true` they must also
  set `allow_cleartext = true` (UDPTL has no SRTP), or config load fails.
  `[media.t38]` is restart-required: a reload reports it and does not apply
  it.

### Added (SBC, T.38 fax relay, POA&M-290..294)

- **SBC: T.38 fax switchover.** (RFC 3362, RFC 4612, ITU-T T.38 Annex D,
  RFC 4961; NIST 800-53 Rev5 CM-6, SC-5, SI-10, AU-2, AU-3, SI-4) An
  audio-to-fax re-INVITE (or an image-only initial INVITE) is anchored on
  the call's existing media ports. UDPTL is relayed opaquely, and the relay
  re-latches to the gateway's new port after the 2xx (exact SDP `ip:port`
  first, same-IP NAT fallback after 500 ms). Relay changes are applied only
  on the 2xx; a non-2xx or port-0 answer leaves the call on audio. A 2xx
  with malformed T.38 attributes ends the call (BYE on both legs).
  `T38MaxBitRate`, `T38FaxMaxDatagram` and `T38FaxMaxBuffer` are lowered to
  the configured caps.
- **Config:** new `[media.t38]` table: `enabled` (false), `allow_cleartext`
  (false), `max_bit_rate` (14400, 2400..=33600), `max_datagram` (1400,
  64..=1472), `max_buffer` (4096, 64..=65535), `allowed_ec` (all three
  modes, non-empty, no duplicates). Unknown keys are rejected. Enabling it
  with `media.srtp.mode = "Terminate"` logs a warning; DTLS-terminated calls
  refuse T.38. Additive: existing configs parse unchanged.
- **Audit (SIEM parsers):** new event `media_switchover` (type `Call`) with
  `call_id`, `from_kind`, `to_kind`, `originator`, `outcome`, `reason`,
  `transport`, `max_bit_rate` and `remote_media` (`ip:port`, set on
  `accepted`). Enum and numeric values only. A refused image-only initial
  INVITE is recorded as `AuthorizationDecision` with policy `t38:<reason>`
  (a new policy value) and a rejected CDR. CDR schema is unchanged (a fax
  indicator is deferred to POA&M-294).
- **SIP:** local 488 carries `Warning: 304` (T.38 disabled), `305`
  (unsupported transport, disallowed EC, DTLS-terminated leg) or `399`
  (malformed T.38 SDP).
- **Metrics:** `sbc_t38_switchover_{to_t38,to_audio}_{accepted,rejected_local,rejected_remote,failed}_total`
  (8 gauges mirroring counters), `sbc_t38_active_calls`,
  `sbc_udptl_packets_relayed_total`. With a remote `sbc-media` over gRPC,
  UDPTL datagrams are still counted as RTP (POA&M-294).
- **Crates (API, workspace-internal):** `proto-sdp` adds `MediaType::Image`,
  `TransportProtocol::Udptl` and `t38::T38Params` (breaks exhaustive
  matches; the soft client's proto-sdp now parses `m=image` instead of
  erroring). `proto-b2bua` adds stream selection and now depends on
  `proto-sdp`. `uc-audit` adds `AuditEvent::MediaSwitchover`.
  `sbc-media-core` adds `MediaKind` and `MediaController::{set_media_kind,
  update_relay}` (default impls). No new third-party dependencies.

### Fixed (SBC, RFC 3264 port 0, affects every call)

- **SBC: declined media streams stay declined.** The SDP rewriter gave
  every m-line the anchored port, which re-enabled port-0 (declined)
  streams (RFC 3264 §6, §8). Port 0 is now preserved on all calls. Peers
  that relied on the SBC reviving a declined stream will now see it
  declined; multi-stream non-T.38 SDP is otherwise unchanged (POA&M-293).

### BREAKING (SBC, RFC 3325 trust domain default)

- **SBC: `trust_domain` now defaults to `false` (fail-closed).** (AC-21,
  CM-6 (secure default); RFC 3325 §9.1) A trunk group or peer that does
  not set `trust_domain` is outside the trust domain, so the SBC strips
  P-Asserted-Identity from it. Before, an unset value meant trusted.
  Operators must set `trust_domain = true` on each trunk group or peer
  they trust, or PAI (and any STIR attestation that depends on it) is
  dropped. A signing trunk with `trust_domain` unset or false logs a
  config warning. Check `deploy/config` and Helm/Ansible overrides.
- **SBC: API-created trunk groups are always untrusted.** Trunk groups
  made through `register_inbound_trunk` (REST) have no `trust_domain`
  field. Before, they were always trusted. Re-running config init also
  clears trust that was set at runtime. There is no supported way to
  trust an API-provisioned group yet (follow-up tracked). Do not widen
  `trust_domain` on a shared config group to work around this.
- **SBC: mixed-version rolling upgrades.** Nodes older than this release
  treat an unset `trust_domain` as trusted and keep passing PAI. During
  a rolling upgrade, set `trust_domain` explicitly on every group so
  that all nodes behave the same.
- **proto-sip (Rust API):** `preprocess_route_information` now takes an
  `&OwnAddressing` argument, and `RoutePreprocess::Done` has a new
  `stripped_maddr` field.

### Fixed (SBC, RFC 3261 §16.4 maddr, POA&M-235)

- **proto-sip / SBC: own `maddr` is stripped from the Request-URI.** (SC-7,
  SI-10; POA&M-235) When the Request-URI `maddr` names an address or
  domain the SBC owns, and the request came in on the port and transport
  the URI names (or the default: 5060/udp for sip, 5061/tls for sips),
  the SBC removes `maddr` and any non-default port/transport parameters.
  This stops loops back to the SBC. On secured legs, `transport=tcp`
  matches TLS and `ws` matches WSS. Empty, `[]` or longer-than-255-byte
  values are never treated as own. Known residual: the received port is
  the configured listener port for the transport, not the socket's
  local port, so a separate WSS or extra listener port is not stripped
  (this fails safe).

### Changed (SBC, uc-metrics)

- **uc-metrics: labelled series are capped.** (SC-5, SI-4) Each labelled
  Counter and Gauge holds at most 1024 series (`MAX_LABEL_SERIES`), and
  label values are cut to 128 bytes. Updates past the cap, updates with
  the wrong label count, and a caller-supplied `__overflow__` value all
  go to one `__overflow__` series and increment `overflowed()`. Totals
  are kept. Scrapers and dashboards may see the new `__overflow__` label
  value.

### BREAKING (SBC and client, MD5 digest policy, POA&M-255, 256)

- **SBC: trunk REGISTER refuses MD5 digest by default.** (IA-2, IA-5(1),
  SC-13; POA&M-255) Trunk registration always uses UDP, so an unset
  policy now refuses MD5-only carriers (tracked as POA&M-275). Operators
  must set `"allow_md5_digest": true` on the stored trunk JSON (store or
  API) for each carrier that offers only MD5. Opting in logs a `warn!`
  on every registration. A value that is not a bool (for example `"true"`)
  is rejected by `validate_trunk_group_json` with 400. Already-stored
  invalid values are treated as `false`.
- **SBC: `allow_md5_digest` in a TOML `[[trunks]]` entry is a config
  error.** Config-file trunks never send REGISTER, so the key would do
  nothing. Startup validation fails and tells you to set it on the stored
  or API trunk instead. Check `deploy/config` and Helm/Ansible overrides.
- **SBC (Rust API): `sbc-trunk-services`** `TrunkRegConfig` has a new pub
  field `allow_md5_digest: Option<bool>` (plus `effective_allow_md5()`),
  and `TrunkRegistrar::with_allow_md5_digest` was removed. Struct literals
  must add the field.
- **SBC: mixed-version clusters.** Nodes older than this release ignore
  the `allow_md5_digest` key and keep allowing MD5. Upgrade every node
  that runs trunk registration before you rely on the refusal.
- **Client: UDP/TCP digest accounts refuse MD5 unless explicitly
  enabled.** (POA&M-276) The policy is now tri-state. When unset, MD5 is
  allowed only over TLS. TLS-only accounts are unchanged. Saved accounts
  get a `md5_policy_version` marker. A legacy saved `true` (the old
  default) is migrated to unset, and a legacy `false` is kept. Users on
  MD5-only UDP/TCP servers must re-enable the setting after upgrading.
  `DigestAuthCredentials.allow_md5_digest` is now `Option<bool>`.

### Fixed (SBC and client, POA&M-255, 256)

- **proto-sip / client / SBC trunk: one Authorization or
  Proxy-Authorization per realm.** (IA-2, SC-13; POA&M-256) For both 401
  and 407, the strongest RFC 7616 challenge is answered for each realm.
  If any realm offers no permitted algorithm, the request fails closed.
  Errors name the realms and algorithms, never nonces. Challenges past
  the 16-challenge cap are logged with a count. The client keeps the
  saved MD5 policy when the password or username changes. Known gap:
  POA&M-277 (per-realm answer loops).

### BREAKING (SBC dormant WebRTC/AAA/SCTP batch, POA&M-280..284)

- **SBC: `uc-webrtc` SDP munging is rebuilt on `proto-sdp`.** (SI-10, SC-8,
  SC-5) Breaking for the dormant API. Helpers return `WebRtcResult`, and
  `process_sip_offer` takes `DtlsIceParams`. The new
  `sip_to_webrtc_offer` requires `setup:actpass` and `sip_to_webrtc_answer`
  rejects it. Offers advertise a session-level `a=ice-options:trickle`.
  `SdpConfig` defaults: `rewrite_connection` and `strip_non_webrtc_codecs`
  are now `false`. Non-inert values (`force_dtls_srtp=false`,
  `rewrite_connection=true`, `strip_non_webrtc_codecs=true`, non-empty
  `audio_codecs`/`video_codecs`, zero limits) are rejected with
  `ConfigError` at `try_new` and on every transform (POA&M-284). New
  limits: `max_sdp_bytes` (default 64 KiB), `max_attributes_per_section`
  (default 256), and `max_media_sections`. Operators with these keys set
  must remove them. Remaining gaps are tracked in POA&M-282 and 283.
- **SBC: `uc-aaa` RADIUS requires Message-Authenticator.** (IA-5, SC-23,
  SC-4, AU-2) Access responses without a valid Message-Authenticator, with
  a mismatched Identifier, or that cannot be decoded are silently
  discarded and logged at warn. The client keeps waiting until the
  per-attempt deadline, so a forged reply can no longer pre-empt the
  genuine one. The shared secret is zeroized on drop. RADIUS/UDP still
  relies on MD5/HMAC-MD5, which is not CNSA 2.0 (POA&M-280, 281).

### Fixed (SBC transport)

- **SBC: `uc-transport` SCTP decoding is total.** (SI-10, SC-5) Malformed
  packets, chunks and UDP-encapsulated datagrams return errors and never
  panic. The decoder is covered by proptest.

### Added (SBC, POA&M-236 partial, 250, 251, 252)

- **SBC: REGISTER digest uses the proto-sip `DigestVerifier`.** (IA-2,
  IA-5(1), IA-6; POA&M-236) HMAC-keyed nonces (TTL 300 s, per-process
  random key), nc replay tracking capped at `max_registrations * 2`, and a
  decoy password for unknown users so they get the same timing and reason.
  If verifier setup fails the registrar keeps enforcing auth (fail closed).
  Every reject and stale outcome emits a rate-limited uc-audit event
  (`digest:<reason>`, aggregated per source IP with `;count=n`). Not
  reachable from shipped config: sbc-config has no credential source yet
  (POA&M-270).
- **SBC: RFC 3261 §16.4 route preprocessing on initial INVITE.** (SC-7)
  Our own Request-URI / top Route is popped before ACL, dial plan, VPS,
  STIR and emergency classification run. Malformed or oversized Route sets
  get 400. The request is cloned only when a Route may change.
- **SBC: loop-hash Via branches and 482 Loop Detected.** (SC-5) Residual
  under POA&M-236: the obfuscated B-leg Call-ID and a Route popped by an
  outbound proxy are bounded only by Max-Forwards (483).
- **SBC: RFC 3323/3325 privacy.** (AC-21, SC-7) `Privacy` is applied and
  inbound `P-Asserted-Identity` is sanitized at the trust boundary.
- **SBC config: `trunk_groups[].trust_domain`** (bool, default `true`).
  Defines the RFC 3325 trust domain. A group set to `false` has inbound PAI
  stripped and gets no PAI on egress. `validate` warns when a trunk with
  `stir_shaken.sign = true` is in an untrusted group. Existing configs parse
  unchanged; the default keeps current behaviour (documented AC-21
  deviation).
- **SBC: header manipulation on relayed re-INVITE, UPDATE and BYE.** (AC-4;
  POA&M-250) BYE fails open when manipulation errors (deliberate,
  documented AC-4 exception) so calls can always be torn down.
- **SBC: `message/sipfrag` bodies go through the topology hider.** (SC-7;
  POA&M-251) A malformed status line fails closed. Other non-SDP bodies are
  documented in the compliance docs.
- **SBC: in-dialog relay 481/503 rejections are audited.** (AU-2, AU-12;
  POA&M-252) Rate-limited uc-audit events per (source IP, policy):
  `in-dialog:unknown-dialog`, `from-tag-mismatch`, `rack-mismatch`,
  `prack-from-callee`, `pending-relay-cap`, `pending-relay-cap-race`. The
  window is `rate_limit.audit_interval_secs`; table overflow emits
  `AuditRecordsDropped`.
- **SBC metrics:** `sbc_digest_verify_<outcome>_total` (13 gauges: ok,
  stale, realm/algorithm/qop/uri/opaque mismatch, missing_qop_params,
  unknown_nonce, nonce_replay, bad_response, malformed, aor_mismatch),
  `sbc_in_dialog_rejects_<policy>_total` (6 gauges) and
  `sbc_signaling_audit_dropped_total`.

### Changed (SBC, behaviour)

- **REGISTER challenges are SHA-256 only.** UACs that support only MD5
  digest can no longer register when `require_auth` is on.
- **REGISTER from a user who does not own the AOR gets 403 without
  `WWW-Authenticate`** (RFC 3261 §10.3), audited as `digest:aor_mismatch`.
  It used to be re-challenged.
- **INVITE check order:** source admission (403) and Max-Forwards 0 (483)
  now run before route preprocessing (482/404/400). The admission audit
  `resource` is the Request-URI as received, and the 483 is a stateless
  reply.
- Audit schema unchanged: the new events reuse existing uc-audit event
  types and fields. No CDR, API or config breaking change.

### Security (proto-sdp, POA&M-283)

- **proto-sdp: malformed SDP can no longer crash the parser.** (SI-10,
  SC-5; POA&M-283) A line starting with a multibyte UTF-8 character
  panicked the parser. This was reachable from remote SDP in the soft
  client (`client-sip-ua` `media_session.rs`, `ice_handler.rs`). Line types
  are now checked on bytes: exactly one ASCII letter followed by `=`
  (RFC 8866 §5). Anything else is a parse error. UTF-8 inside values is
  still accepted. The same audit fixed other ways bad input could panic or
  give wrong values:
  - `r=`/typed time values that overflow u64 are rejected (they used to
    panic in debug builds and wrap in release builds).
  - `a=crypto` lifetimes of `2^n` with n ≥ 64 are rejected.
  - A non-ASCII `inline:` key method is rejected instead of being sliced
    mid-character.
  - Time values and crypto lifetimes are digits only, so a leading `+` is
    rejected (RFC 8866 §9, RFC 4568 §9.2).
  - `Origin::increment_version` saturates instead of overflowing.

  New tests in `proto-sdp/tests/parser_totality.rs`: negative cases and
  proptests that feed arbitrary bytes and strings to every public parser.
  Open: the number of SDP lines, media sections and attributes is not
  capped; the parser relies on the SIP body size limit (POA&M-285).

### Fixed (SBC, POA&M-182, 233)

- **SBC: in-dialog PRACK, INFO, MESSAGE and NOTIFY are relayed.** (SC-7,
  SC-5; POA&M-182) They used to be answered 405 locally. They are now
  regenerated in the other leg's dialog with allow-listed, validated
  headers and egress topology hiding, and responses are relayed back.
  Unknown dialog or From-tag mismatch gets 481. At most 8 relayed requests
  are in flight per call (503 with `Retry-After: 1` beyond that).
  Out-of-dialog MESSAGE/NOTIFY still get 405, and `Allow` is unchanged.
- **SBC: 100rel is offered to the callee when the caller offers it.**
  `Supported: 100rel` (or `Require: 100rel` if the caller required it) on
  the B-leg INVITE; reliable 1xx and PRACK are relayed with per-fork RSeq
  tracking and RAck CSeq mapping. Reliable 1xx are stripped of reliability
  for callers without 100rel.
- **SBC: in-dialog CSeq is reserved atomically.** Concurrent relayed
  requests, re-INVITE/UPDATE and BYE on one call no longer reuse a CSeq.
- **SBC: REGISTER digest is bound to the Request-URI.** (IA-2(8), SC-23;
  POA&M-233) The Request-URI is passed to the registrar, so the RFC 7616
  digest-uri check now runs.
- Known gaps: POA&M-250 (no header manipulation on re-INVITE/UPDATE/BYE),
  POA&M-251 (non-SDP bodies unscrubbed), POA&M-252 (relay rejections not
  audited); a far-leg 408 on a relayed request releases the call; no
  Recv-Info negotiation; 2xx from a later fork not mapped. (250-252
  are closed by the Added entry above.)

### BREAKING (SBC storage, dormant data-plane batch POA&M-240..247)

- **SBC: `uc-storage` now fails closed on insecure transport.** (SC-8,
  SC-13, SI-10; POA&M-240) Postgres `ssl_mode` now defaults to
  `verify-full` (it used to be `prefer`). `disable`, `prefer` and `require`
  are rejected at startup unless `allow_insecure_transport = true` is set.
  `require` is included because it does not authenticate the server.
  Redis `redis://` and `unix://` URLs need the same opt-in. These are always
  rejected, opt-in or not: `tls.verify_certificate = false`, an `#insecure`
  URL fragment, a client cert without its key (or a key without its cert),
  and a `tls` block on a non-`rediss://` URL. A URL `sslmode=` can no longer
  downgrade the configured `ssl_mode`. When the opt-in is used, a `warn!` is
  logged. New keys: `postgres.ssl_root_cert`,
  `postgres.allow_insecure_transport`, `redis.allow_insecure_transport`.
  **Upgrade:** use `verify-ca`/`verify-full` and `rediss://` (setting
  `ssl_root_cert` if needed), or set `allow_insecure_transport` on purpose.
  The negotiated suites are the aws-lc-rs defaults and are not yet pinned to
  CNSA (POA&M-240).
- **SBC: Redis `cluster_mode = true` is now rejected.** (CM-6, SI-10) It was
  never implemented and used to be ignored without any warning.
- **Library API:** `StorageError::InsecureTransport`,
  `ClusterError::AuthenticationFailed` and
  `StateSyncError::AuthenticationFailed` are new variants. `ClusterMembership::handle_heartbeat` is now `pub(crate)`; use
  `handle_authenticated_heartbeat` instead.
  `SnapshotReader::add_chunk` now returns `StateSyncResult<()>`.
  `SyslogTransport::Tls` is new.
- **SBC config: storage transport security is validated at config load.**
  (SC-8, CM-6; POA&M-240) A plaintext `redis://` URL or a Postgres
  `sslmode` other than `verify-full` now fails startup unless
  `allow_insecure_transport = true` is set (a warning is logged).
  `storage.postgres.ssl_root_cert` and `storage.redis.tls` are now honored
  by sbc-daemon.
- **SBC config: `cluster.enabled = true` now requires `[cluster.auth]`.**
  (IA-3, SC-8; POA&M-241) `key_file` and `key_id` are mandatory. The key
  file must be at least 48 bytes and must not be group- or other-readable.
  If the key cannot be loaded, startup fails closed; the daemon no longer
  falls back to standalone mode. sbc-daemon builds a `PeerAuthenticator`
  with a per-boot generation. There is still no peer transport
  (POA&M-241). **Upgrade:** provision a key file (mode 0600/0400) and set
  `cluster.auth.key_file` and `cluster.auth.key_id` on every node before
  upgrading.

### Documentation

- **SBC:** TLS certificate revocation is not checked on SIP mTLS, trunk,
  SRS or CDR syslog connections; design for CRL support in
  `docs/TLS-REVOCATION-DESIGN.md` (POA&M-401).
- **SBC:** `uc-api` `Router::authorize` is not yet called by sbc-daemon;
  the default-deny route permissions are not enforced on the SBC HTTP API
  (POA&M-261).

### Fixed (UAC digest, POA&M-234)

- **SBC trunk registration and soft client: RFC 7616 §3.7 digest algorithm
  selection.** (IA-5, SC-13; POA&M-234) The UAC reads every
  WWW-Authenticate / Proxy-Authenticate value, picks the strongest offered
  algorithm (SHA-512-256 > SHA-256 > MD5) and answers with the matching
  hasher. Before this, SHA-256 challenges failed registration. The trunk
  registrar now reads 407 `Proxy-Authenticate` and answers with
  `Proxy-Authorization`; client REGISTER now answers a 407 with
  `Proxy-Authorization` (was `Authorization`).
- **proto-sip public API:** new `select_challenge`,
  `select_challenge_from_headers` (returns `ChallengeSelection`),
  `MAX_DIGEST_CHALLENGES`, `DigestAlgorithm::strength` / `is_md5`.
- **client-types:** new `DigestAuthCredentials.allow_md5_digest` (serde
  default `true`). **sbc-trunk-services:** new
  `TrunkRegistrar::with_allow_md5_digest` (default `true`);
  `Md5DigestHasher` use removed.
- Known gaps: MD5 is still answered by default when it is the only offer,
  and the SBC has no config key to disable it (POA&M-255); multi-realm 407s
  get one answer (POA&M-256).

### Security

- **uc-cluster / uc-state-sync: authenticated peer envelopes.** (IA-3,
  SC-8, SC-23; POA&M-241, -242) Heartbeats and replication messages are
  sealed with HMAC-SHA-384 (key at least 48 bytes, compared in constant
  time). Messages are checked against the configured peer list, a 30 s
  timestamp window, and a generation/sequence replay window. Snapshot
  reassembly is bounded (65,536 chunks, 256 MiB) and rejects duplicate and
  out-of-range chunks. This is library-only for now: there is no transport,
  key distribution or rotation (POA&M-241) and no split-brain fencing
  (POA&M-242). sbc-config and sbc-daemon now wire `cluster.auth` (see
  BREAKING below); peer transport is still missing (POA&M-241).
- **uc-user-mgmt: `PkiValidator` now always rejects.** (IA-2(12), IA-5(2);
  POA&M-243) The old substring CN/EDIPI parser did not validate the
  certificate chain, so it has been removed. Every certificate gets
  `CertificateValidationFailed` until validation with webpki, a client-auth
  EKU check and a CRL check is in place.
- **uc-api: routes are denied by default.** (AC-3, AC-6; POA&M-244) A route
  must have a permission or be marked `public()`. Every SBC route now has a
  `*:read`/`*:admin` permission. `/config` needs `config:read` for GET and
  `config:admin` for PUT. Only the health check is public. Library-only:
  sbc-daemon must call `Router::authorize`.
- **uc-storage:** passwords are redacted in `Debug` output, logs and driver
  errors. This covers URL userinfo, query parameters and quoted libpq DSNs.
  Serialize still emits the password (POA&M-247). Redis `KEYS` is replaced
  by a capped `SCAN` (COUNT 1000, at most 100,000 results), and pooled Redis
  connections are marked broken after fatal I/O errors.
- **uc-syslog: RFC 5425 TLS transport.** (AU-9, SC-8, SC-13; POA&M-245)
  `transport = "tls"` (default port 6514) uses the CNSA 2.0 provider
  (TLS 1.3 only, or 1.2 with CNSA suites if `allow_tls12` is set), supports
  optional mTLS, and uses octet-counted framing. `close()` sends
  close_notify. Startup fails if the `tls` block is missing or incomplete,
  if a `tls` block is set on udp/tcp, or if `use_rfc5424 = false`.
  Delivery is at-least-once and messages are not buffered while the
  collector is down. Certificate-fingerprint pinning is not implemented
  (POA&M-245). Library-only. SNMP is unchanged (POA&M-246).

### Changed

- **Dependencies (SBC):** `bb8-redis` has been removed and replaced by a
  local bb8 manager. New feature flags: `redis/tokio-rustls-comp` and
  `sqlx/tls-rustls-aws-lc-rs` (`tls-rustls-insecure` is not enabled).
  `uc-cluster` now uses `uc-crypto` and `zeroize`. `uc-syslog` now uses
  `uc-transport` and `tokio-rustls`, with dev-dependencies `rcgen`,
  `tempfile` and `serde_json`. No new third-party runtime crates: the lock
  only adds a `webpki-roots` 0.26 compatibility shim, which comes in through
  the sqlx TLS feature and is not in the active build.

### BREAKING (SBC config, live batch POA&M-180, 181, 183, 184, 185)

- **SBC: an enabled `[topology_hiding]` must set `mode = "signaling_only"`
  or `mode = "full"`.** (SC-7, CM-6, SI-10; POA&M-183) If `enabled = true`
  and `mode` is `"basic"`, `"none"`, any other value, or missing (the
  default is `none`), config validation now fails. This applies at startup
  and on live reload. A reload that fails keeps the running config.
  `basic` was accepted before but never enforced, so the SBC looked like it
  was hiding topology when it was not. Mode values are case-sensitive.
  A disabled section is not checked. **Upgrade:** before upgrading, set
  `mode = "full"` (recommended) or `"signaling_only"`, or set
  `enabled = false`. In a mixed-version cluster, update the shared config
  first. Helm (`deploy/helm/sbc`): the default `mode` is already
  `signaling_only`. `helm template` now fails if
  `sbcDaemon.topologyHiding.enabled=true` is used with any other mode.

### Added (SBC, POA&M-180, 184, 185)

- **SBC metrics (additive):** `sbc_topology_hiding_failures_total`,
  `sbc_header_manipulation_failures_total`,
  `sbc_late_invite_2xx_teardown_total` and `sbc_deferred_send_dropped_total`
  (SI-4; POA&M-180, 184, 185). Dashboards and alerts can pick these up.
  Existing series are unchanged.
- **SBC audit schema (additive):** new policy `sip.late_2xx.teardown`. It is
  logged when a late INVITE 2xx arrives after a call is released and the SBC
  ACKs it and sends a BYE (RFC 3261 §13.2.2.4; POA&M-185). The existing
  fail-closed policy family `sip.topology_hiding.failed` gains the reason
  `sdp-o`. SIEM parsers should accept the new values.

### Security (SBC, POA&M-181, 184, 185)

- **SBC topology hiding covers more of the message.** (SC-7, SI-17;
  POA&M-181) On a hidden leg, `Server`, `User-Agent` and `Warning` are
  removed. `Reason` is reduced to `protocol;cause=N`. The SDP `o=` username
  and address are rewritten to the external host, and stay the same across
  re-INVITEs. A malformed `o=` fails closed. A relayed 2xx to the caller now
  carries the SBC's own Contact (RFC 3261 §12.1.1). Known residual: SDP `c=`
  still carries the media relay address.
- **SBC: the post-announcement BYE goes out on the caller's own transport
  and flow** (TLS stays TLS). The ad-hoc UDP :5060 socket is gone, and the
  full message is no longer logged at info (POA&M-184). The deferred-send
  queue holds at most 1024 entries. Anything past that is dropped and
  counted in `sbc_deferred_send_dropped_total`.
- **SBC: a late INVITE 2xx after release, CANCEL or failover is ACKed and
  BYEd** instead of leaving a stray dialog open at the far end. The SBC keeps
  a bounded record of released calls for this: 4096 entries, 32 s TTL
  (POA&M-185).

### BREAKING (SBC config, live batch POA&M-190..192, 166)

- **SBC: `[monitoring]` and `[telemetry.otlp]` are now rejected at config
  load.** (CM-6, CM-7, SI-10; POA&M-191) Before, both tables were parsed and
  silently ignored: no metrics exporter, SNMP, syslog or OTLP exporter
  read them. This covers every `[monitoring]` key, including
  `[monitoring.snmp]` and `[monitoring.syslog]` (`[cdr.syslog]` is a
  different table, still supported, and not affected). **We chose to reject
  rather than warn.** A setting that loads and is then ignored makes
  operators and assessors think monitoring or OTLP export is running when it
  is not. A log warning is easy to miss, and a failed start is not.
  **Upgrade:** remove these tables from `sbc.toml` before upgrading. In a
  mixed-version cluster, old nodes still accept the tables and new nodes
  refuse them, so remove them from the shared config first.
- **SBC: the TLS private key must match `security.curve`.** (SC-12, SC-13;
  POA&M-166) The SIP-TLS listener key and the trunk mTLS client key are
  loaded pinned to the configured curve. A P-521 key with
  `curve = "P-384"` (or the reverse) now stops startup.
- **SBC: new `stir_shaken.verification.max_fetches_per_source` key
  (default 4; must be in `1..=max_concurrent_fetches`).** (SC-5; POA&M-190)
  This caps concurrent x5u certificate fetches per source (IPv4 address or
  IPv6 /64). Sources that can't be identified share one budget. **Upgrade:**
  if you set `max_concurrent_fetches` below 4, also set
  `max_fetches_per_source` to that value or lower, or config load fails.
  When verification is on and `x5u_allow_hosts` is empty, startup logs a
  warning.
- **Helm (`deploy/helm/sbc`): `[monitoring]` is no longer rendered into
  `sbc.toml`.** `sbcDaemon.config.metrics_listen` is kept but reserved.
  `services.metrics.enabled` now defaults to `false`, because the
  `<release>-metrics` Service pointed at port 9090 and nothing listens
  there. Before re-enabling it, check whether anything scrapes it.

### Added

- **SBC audit schema (additive):** `CryptoKeyOperation` events gain
  `outcome` (`failure`) and `reason` (sanitised, at most 256 bytes, file
  names only). Both fields are omitted on success, so success records are
  byte-identical to before. SIEM parsers should treat both as optional. TLS
  key load at startup and gRPC `ReloadTls` now emit these events (AU-2,
  AU-3, SC-12; POA&M-166).

### Changed

- **SBC routing:** partition-scoped route lookups use a per-partition index.
  Results and ordering are unchanged (POA&M-192).

### Security

- **SBC and proto-sip: SIP digest, routing and privacy fail closed
  (peer-visible REGISTER auth change).** (NIST 800-53 Rev5: IA-2(8),
  IA-5(1), SC-13, SC-23, SC-7, AC-21, SI-10, SC-5; POA&M-230..232, follow-ups
  POA&M-233..236)
  - **REGISTER digest (proto-registrar, used by sbc-daemon when digest auth
    is enabled):** credentials whose `algorithm` differs from the configured
    one (default SHA-256), that omit or change `qop`, or that do not echo
    `opaque` are now rejected; the realm is checked. Unknown or `-sess`
    algorithms and unknown qop get a fresh challenge instead of being treated
    as MD5. A wrong response no longer consumes the nonce count, and with qop
    disabled a nonce is single-use. The nonce table is bounded (65,536,
    oldest evicted). Compliant RFC 7616 phones are unaffected. The digest-uri
    = Request-URI check exists but is not yet active because sbc-daemon does
    not pass the Request-URI (POA&M-233).
  - **Digest hashing (proto-sip `auth.rs`):** SHA-256 and SHA-512-256 are now
    real hashes (they used MD5). A hasher given an algorithm it does not
    implement returns an error. `sbc-trunk-services` trunk REGISTER and the
    soft client still use the MD5 hasher, so a SHA-256 challenge now fails
    instead of sending a wrong answer (POA&M-234).
  - **RPID→PAI (`rpid_to_pai`, `ManipulationAction::RpidToPai`):** only
    `Remote-Party-ID` with `screen=yes` is converted to
    `P-Asserted-Identity`; RPID without `screen=yes` is no longer converted.
    The PAI is a re-serialized name-addr without RPID parameters.
    `strip_pai_outbound` / `rpid_to_pai` presets now act on parsed messages.
  - **Library only, not yet wired (POA&M-236):** RFC 7616 `DigestVerifier`
    (`digest-auth` feature), RFC 3261 §12.1 route-set order fix, §16.4 route
    preprocessing (no `maddr` handling, POA&M-235), spiral-aware loop
    detection, full 100 Trying, RFC 3323 `Privacy` service and RFC 3325
    inbound identity sanitizing.
- **SBC: management-API hardening (BREAKING for admin sessions,
  provisioning URLs and REST TLS).** (NIST 800-53 Rev5: IA-2, IA-5, SC-8,
  SC-12, SC-13, SC-5, SC-23; POA&M-210..214) **Upgrade notes:**
  - Admin tokens are now `v2.` HMAC-SHA-384 with `aud=sbc-api`. v1 tokens
    are rejected with no fallback; operators must log in again after
    upgrade.
  - `SBC_AUTH_SIGNING_KEY` (if set) must be hex and decode to at least 32
    bytes (48 recommended; shorter keys log a warning). Empty, non-hex or
    short keys stop startup. `SBC_AUTH_TOKEN_TTL_SECS` must be within 60..=86400.
    New Helm installs generate a 48-byte hex key; existing 32-byte keys are
    kept and still load.
  - Provisioning tokens are now HMAC-SHA-384 (96 hex chars). When
    `SBC_PROVISION_SECRET` is set it must be hex and decode to at least 32
    bytes (`openssl rand -hex 48`). Existing `?token=` URLs return 403 until
    re-minted with `sbc-provision-server --mint-token <MAC>`. Deployments
    that rely only on `allowedSourceCidrs` are unaffected.
  - The REST HTTPS listener uses the CNSA provider, TLS 1.3 only (whatever
    `security.min_tls_version` says) and HTTP/1.1 only. It applies the
    checked key load and curve enforcement, fails closed when no acceptor
    is configured, caps connections at 256, and sets a 10 s handshake
    timeout, a 10 s idle/header timeout and a 300 s maximum connection age.
    The cert and key are reloaded within 30 s of changing on disk.
  - `SBC_API_TOKEN` is compared in constant time.
  - New metrics: `sbc_api_tls_handshake_timeouts_total`,
    `sbc_api_tls_connections_rejected_total`,
    `sbc_api_tls_cert_reloads_total`,
    `sbc_api_tls_cert_reload_failures_total`.

- **SBC: TLS private key files are checked at load and the key curve is
  enforced (BREAKING, SEC-001).** (NIST 800-53 Rev5: SC-12, SC-13, SC-28,
  SC-4) **Upgrade note:** the SIP-TLS listeners, the trunk client key and
  the REST HTTPS listener now refuse to start, or keep the old key on
  reload, when the key file is a symlink, is not a regular file, is group-
  or world-readable (any `0o077` bit), is not owned by the SBC's effective
  user, or exceeds 64 KiB. RSA and P-256 keys are rejected; only ECDSA
  P-384 or P-521 are accepted. Before upgrading, `chmod 0600` (or `0400`)
  the key, `chown` it to the SBC user, and reissue any RSA or P-256
  certificates on P-384. In `uc-crypto`, AES-256-GCM and P-384 PKCS#8 key
  bytes are now wiped on drop, and the `open()` buffer is wiped when the
  tag check fails (POA&M-160..164).

- **SBC: topology hiding covers the whole dialog, both directions
  (peer-visible).** (NIST 800-53 Rev5: SC-7, AC-4, SI-17, SI-11, AU-12, SI-4;
  RFC 3261 §8.2.6.2, §18.2.2; POA&M-155, POA&M-156) With
  `topology_hiding.enabled`, every request and response the SBC sends toward
  a hidden leg is rewritten, not only the B-leg initial INVITE: 1xx/2xx and
  error relays, ACK, re-INVITE, UPDATE, BYE, CANCEL, the local 405 to
  in-dialog PRACK/INFO/MESSAGE/NOTIFY (not relayed yet, POA&M-182),
  out-of-dialog responses (OPTIONS, REGISTER, 405, 481),
  timer 408/BYE, failover INVITEs, media-failure BYEs and the
  post-announcement BYE. Retransmissions resend the hidden bytes.
  - **Upgrade note:** the caller-facing leg is now hidden when the caller is
    an inbound trunk or outside `topology_hiding.internal_networks`, so
    inbound trunk calls see `external_host` in the SBC's Via/Contact/
    Record-Route. `external_host` must route back to the SBC. The callee
    leg is likewise hidden toward a trunk or any destination outside
    `internal_networks` (e.g. a remote registered endpoint).
  - **3xx Contacts:** in redirect responses only Contacts with an internal
    host are rewritten to `external_host`; external redirect targets pass
    unchanged (RFC 3261 §8.1.3.4, §21.3).
  - **rport:** the SBC's own (rewritten) Via keeps a bare `;rport` flag
    (RFC 3581) instead of dropping it; the B-leg initial INVITE on UDP now
    carries `;rport` too, so CANCEL and non-2xx ACK Vias equal the INVITE's
    (RFC 3261 §9.1, §17.1.1.3).
  - Response Via stacks are never rewritten (new
    `TopologyHider::hide_b2bua_response`); the hider no longer clones the
    header map per call.
  - Fail closed: a message that cannot be hidden is never sent raw. A
    relayed request is dropped and its sender gets 500; a final response
    becomes a bare 500 and an unreliable 1xx is dropped; a reliable
    (`Require: 100rel`) 1xx becomes 500 and the unanswered call is
    CANCELed (on a re-INVITE both legs are BYEd, so no late final is
    relayed after the 500); a 2xx to INVITE becomes 500 and the other leg is BYEd
    (peer-induced teardowns audited as `PolicyTerminated`); a failover
    INVITE fails the call with 503. Each failure is audited as
    `sip.topology_hiding.failed:<Header>`, naming the peer whose message
    failed; the warning log is sampled, the counter and audit are not.
  - New counters `topology_hiding_failures` and
    `header_manipulation_failures` (to be exported as
    `sbc_topology_hiding_failures_total` /
    `sbc_header_manipulation_failures_total`; counted, export deferred to
    POA&M-180).

- **proto-sip / SBC: SIP URI parser, topology hiding and header manipulation
  (BREAKING for some configs and malformed peers).** (NIST 800-53 Rev5: SI-10,
  SC-7, SC-8, SC-5, SC-30, AC-4, CM-6, SI-17; POA&M-150..152)
  - URIs are parsed per the RFC 3261 §25 grammar. The userinfo delimiter is
    the last `@`, so `sip:victim;x=@evil.com` now resolves to host
    `evil.com`. Illegal characters, bad `%` escapes, invalid ports (`:0`,
    `:70000`, `:abc`) and duplicate `transport`/`user`/`ttl`/`method`/
    `maddr`/`lr` parameters are rejected instead of being dropped or
    accepted. URI headers in a Request-URI are rejected. New
    `SipUri::equivalent` (§19.1.4) and generic `Uri` (`sip`/`tel`/other).
  - A Request-URI with a non-SIP scheme (`tel:`, `urn:` ...) is answered
    **416 Unsupported URI Scheme** instead of being dropped.
  - Topology hiding matches internal hosts by CIDR / DNS label, not string
    prefix, and covers 100.64/10, 127/8, 169.254/16, IPv6 ULA, link-local
    and IPv4-mapped IPv6. On the B-leg initial INVITE toward an external
    (trunk) zone, every Via/Contact/Record-Route instance and comma-folded
    element is rewritten, and an element that cannot be parsed rejects the
    call (400 plus audit record `sip.topology_hiding.failed:<header>`)
    instead of being forwarded. Responses relayed back to the caller and
    in-dialog requests were not hidden by this change (POA&M-155, since closed; see above). An invalid
    `internal_networks`/`internal_domains` entry now stops the SBC at
    startup instead of being skipped. Contact rewrites keep
    `transport=tls` / `sips:` and use the new
    `topology_hiding.external_tls_port` (default 5061). New keys
    `topology_hiding.internal_networks` and `internal_domains` add to the
    built-in list. `full` mode is the recommended mode: it hides every host
    that is not `external_host`. `signaling_only` (basic) is best effort and
    leaves public hostnames alone. Call-ID obfuscation uses random tokens in
    a bounded map.
  - Replace/regex-replace/prepend/append results longer than the 8 KiB
    header bound are refused before the value is built (SC-5).
  - Header manipulation now acts on every instance of a header, and
    conditions match if any instance matches. `set` still collapses to one
    instance. Output is validated (no CR/LF/CTL, From/To/Contact/Route/CSeq
    grammar, single From/To/Call-ID/CSeq). An invalid result leaves the
    headers untouched and the SBC rejects the INVITE with 500 and an audit
    record (`sip.header_manipulation.failed:<rule>`).
  - **Config break:** `header_manipulation` rules that target `Via`,
    `Content-Length`, `CSeq` or `Call-ID` (including compact forms) are
    refused at load.
  - **SIEM/alerting:** these failures are written as the existing
    `AuthorizationDecision` event (granted=false). The schema is unchanged.
    The new policy values are `sip.header_manipulation.failed:<rule>` and
    `sip.topology_hiding.failed:<header>`. No Prometheus failure metrics yet
    (counters added under POA&M-156; export is POA&M-180), so alert from audit records.
  - **proto-sip API (client/library consumers):** `obfuscate_call_id`
    returns `SipResult<String>`. `with_internal_network` was removed (use
    `try_with_internal_network`). `SipError` gains `UnsupportedUriScheme`,
    `TopologyHiding` and `ManipulationInvalid`, which breaks exhaustive matches.
  - Helm: `sbcDaemon.topologyHiding.externalTlsPort`, `internalNetworks`
    and `internalDomains` are exposed.
- **Client: SIP-TLS and provisioning HTTPS use the CNSA 2.0 provider.** The
  soft client's SIP-TLS transport (client-core) and the provisioning HTTPS client
  (client-provisioning, which gets a preconfigured rustls config passed to
  reqwest) now build rustls from `uc_transport::tls::cnsa_provider()`, which
  allows TLS 1.3 only with the CNSA suites and key-exchange groups. Before this
  they used the default aws-lc provider. Servers that only offer TLS 1.2 or
  non-CNSA suites now fail the handshake. (NIST 800-53 Rev5: SC-8, SC-13;
  POA&M-173 tracks the residual CM-2 item)

- **SBC: audit trail integrity (uc-audit) (BREAKING for SIEM parsers and
  alerting).** (NIST 800-53 Rev5: AU-5, AU-9, AU-10, AU-8, SI-10)
  - Audit sink writes can now fail and are counted. A write error (for
    example ENOSPC) no longer drops records silently. New gauge
    `sbc_audit_write_failures`, and the `audit` health component reports
    Unhealthy while the sink is failing. **Alert change:**
    `sbc_audit_records_dropped` now counts queue drops plus sink write
    failures, so existing thresholds may fire more often.
  - The hash chain resumes from the last complete record on restart instead
    of starting again at sequence 0. An unterminated tail is truncated and a
    marker is chained. A file that holds only a torn fragment, or that has no
    parsable record, is refused and left untouched.
  - Audit files are created with mode 0640 (existing looser files are
    tightened) and missing directories with 0750. Symlinks, non-regular files
    and group- or world-writable parent directories are refused.
  - New event type `audit_records_dropped` (`count`, `total`, `reason`:
    queue full, sink write failed, torn tail). SIEM parsers must accept it.
  - The record timestamp is now taken on the writer thread.
  - New `sbc-cli audit verify <FILE>... [--require-anchor]`. It checks the
    chain against canonical record bytes, so reordered, extra or re-encoded
    fields count as tampering. Unanchored first files give a warning, or exit 1
    with `--require-anchor`.
  - `sbc-api-server` (`SBC_API_AUDIT_PATH`) and `central-config-api`
    (`CENTRAL_API_AUDIT_PATH`) can write a hash-chained audit file (absolute
    path; unset or empty means tracing only). When it is set, startup fails
    closed (exit 5 / exit 6) if the file cannot be opened, and `/readyz`
    reports not-ready while the sink is failing. Helm: optional
    `sbcApi.auditPath` / `api.auditPath`, unset by default, and the path must
    be on a writable volume. **BREAKING for deployments with an unwritable
    `logging.audit_path`:** sbc-daemon now fails closed and exits with code 3
    when `logging.audit_path` is set but the file cannot be opened or resumed
    (including refused files); the tracing fallback is removed. Unset
    `audit_path` is unchanged (tracing only).
  - Dependency: workspace `hex = "0.4"` (already in the lock tree, 0.4.3; not
    a crypto dependency). Replaces hand-written hex decoding that could panic.
  - Open items: POA&M-130 (keyed chain, HMAC-SHA-384 or ML-DSA-87),
    POA&M-131 (residual O_NOFOLLOW open race), POA&M-133 (audit file rotation and retention; capacity is the platform's job).

- **SBC: phone-config output escaping for all vendors.** `uc-phone-mgmt`
  now escapes every operator-supplied string in Polycom VVX, Poly Edge,
  Cisco MPP, Cisco 9800 and Teo configs (XML text, attribute, comment and
  MPP key/value contexts). Benign output is byte-identical. (SI-15, SI-10;
  POA&M-122: Cisco MPP `$VAR` macros are not escaped yet, pending firmware
  confirmation)
- **SBC: provisioning token no longer in request logs.**
  `sbc-provision-server` request spans record only method and path, so the
  `?token=` query string is never logged. The token design itself is still
  open as POA&M-120. (IA-5, AU-9)
- **SBC: user HA1 digests encrypted at rest; key required (BREAKING, fail closed).**
  `sbc-api-server` now refuses to start without `SBC_USER_HA1_KEY_FILE`
  (64 hex chars, mode 0400, owned by uid 1000). On first start it re-encrypts
  existing plaintext `digest_ha1` rows once (Postgres advisory lock, 60 s
  timeout; a lost row race is retried next start). Helm now requires
  `sbcApi.ha1Key.existingSecret`; default values fail to render.
  `sbcApi.ha1Key.generate=true` is for disposable labs only. No mixed-version
  rollout: stop every old sbc-api replica before starting the new one, because
  old binaries cannot read encrypted rows. Recovery for malformed rows is in
  RUNBOOK.md. (NIST 800-53 Rev5: IA-5(1), SC-28, SC-12)
- **SBC: `/users` requires `users:read` / `users:admin` (BREAKING).** New
  Keycloak roles `users-reader` and `users-admin`. Existing API clients need the
  new roles before upgrade (see deploy/keycloak/central-config-clients.md).
  (AC-3, AC-6)
- **SBC: new `AccountManagement` audit event (SIEM schema addition).** It records
  user create/update/delete and rejected request bodies, with `actor_issuer` and
  `changed` (field-group names only). SIEM parsers must accept the new event
  type. (AC-2(4), AU-2, AU-3)

- **SBC: dormant AAA, policy-regex, dial-plan-regex and T.38 paths fail
  closed.** (NIST 800-53 Rev5: AC-3, IA-2, SI-10, CM-6; POA&M-200..206)
  None of these paths is wired by default. The Diameter Cx stubs
  (UAR/MAR/SAR, `authenticate`, `account`) now return `DiameterError`
  instead of accepting (POA&M-200). Policy `StringMatch::Regex` now
  evaluates a compiled, size-bounded regex (1 KiB pattern, 1 MiB compiled
  limit) instead of always matching; an invalid pattern cannot be
  constructed (POA&M-201). Dial-plan `DialPattern::Regex` is compiled once,
  an invalid pattern never matches, and `DialPattern::validate` /
  `DialPlan::try_add_entry` reject it (POA&M-205). **Upgrade note:** a
  policy or dial-plan regex that was silently accepted before may now fail
  to load or stop matching. UDPTL/IFP decoding in `uc-t38` is
  bounds-checked, with new cargo-fuzz targets (POA&M-202/203). `uc-t38` is
  now documented as a non-interoperable T.38-style encoding, not ITU-T T.38
  PER (POA&M-204). `uc-policy` now depends on `regex` (already in the
  workspace; no new crate in `Cargo.lock`).

### Changed

- **SBC + client: uc-dns uses the system DNS configuration and has no public
  fallback (behaviour change).** `SipResolver::new` and the client call agent
  now build a hickory resolver from the host config (`/etc/resolv.conf` or the
  OS equivalent). The resolver no longer falls back to public resolvers. All
  `SipResolver::new` callers are affected; in this tree that is the soft
  client only (SBC services resolve through getaddrinfo, unchanged). Hosts
  with no usable system DNS config get a warning and no DNS backend, so
  only IP literals resolve. `DnsConfig::default()`
  now has an empty `servers` list, which means "use system config". Set
  `servers` explicitly if you relied on the old defaults. (CM-7; POA&M-172 and
  POA&M-174 track the residual items)
- **SBC + client: real RFC 3263 NAPTR/SRV resolution.** NAPTR and SRV are now
  queried. SRV targets are chosen by RFC 2782 weighted-random selection; before
  this the median was always picked. "." targets are filtered out, and
  unresolvable targets are skipped. A `sips` lookup never downgrades to a
  non-TLS target.
- **uc-dns: cache eviction is O(log n).** Eviction no longer does an O(n) scan
  on every insert. Each `put` evicts at most 32 expired entries.
- **Client:** the call agent initializes its resolver lazily (OnceCell built
  on a blocking task).

- **SBC: config-store write validation (operator-visible).** Phone and
  directory-number upserts are validated first and fail with the new
  `ConfigStoreError::Invalid { field, reason }`. Rows that used to be accepted
  are now rejected: control characters, oversize fields, bad charsets. Dial
  strings must be ASCII alphanumerics plus `*#+,.-_`. Re-check existing
  provisioning data before upgrade. Known gaps: sbc-api-server still returns
  500 for `Invalid` instead of 400 and emits no audit event for the reject (POA&M-123), and `sbc-config-sync` apply bypasses
  validation (POA&M-121). (SI-10)
- **SBC: transport is case-insensitive on Cisco MPP/9800 and Teo.** A stored
  `"TLS"`/`"TCP"` used to render `UDP` on MPP/9800. It now renders TLS/TCP,
  so affected phones change transport on their next resync.
- **SBC: `SBC_PROVISION_HOST` must be `host[:port]`.** Any other value makes
  `sbc-provision-server` refuse to start. (CM-6)
- **SBC: `/users` API semantics (BREAKING for API clients).** PUT/DELETE
  return real status codes (404 etc.) instead of blanket success. A duplicate
  POST returns 409. `GET /users` is paged (`limit` default 100, max 1000;
  `offset`), and the response includes `limit` and `offset`. Ansible
  `configure-sbc.yml` treats 409 as already-present.

### Security

- **SBC: transport-level DoS hardening for TCP/TLS/WebSocket (SC-5, SC-7, SC-10).**
  Each stream listener now has its own connection pool. There is also a
  node-wide ceiling and a per-source cap; a source is one IPv4 address or one
  IPv6 prefix (`rate_limit.ipv6_prefix_len`). Admission checks the per-source
  cap first, then the listener pool, then the total. TLS and WebSocket
  handshakes run under `handshake_timeout_secs`. A new connection must send an
  accepted SIP message within `first_message_timeout_secs`; CRLF keep-alives
  and frames the parser rejects do not count. After that, idle time is
  measured by the wall clock, so dripping one byte at a time no longer keeps
  a connection open. Stream framing uses the same Content-Length rules as the
  parser (#167). A bad frame gets a sanitized 400 and the connection closes.
  On TCP/TLS, RFC 5626 CRLFCRLF pings get a single CRLF pong. WebSocket
  messages are capped at 65,535 bytes, and a truncated WS message is
  discarded instead of being joined to the next one.
- **SBC: per-source rate-limiter state is bounded (SC-5).** In global mode the
  limiter never blocks. Per-source buckets are capped at
  `max_tracked_sources`. Once the cap is reached, new sources share an
  overflow bucket. Blocked sources are capped at `max_blocked_sources`.
  Expired state is cleared by a periodic sweep. Known gaps: blocks are not
  replicated across the cluster (POA&M-90), and rotating through /48
  prefixes is bounded only by the overflow bucket (POA&M-91).
- **SBC: API-synced trunks now use their configured transport (behaviour change).**
  Trunk groups created over the REST API, TrunkSync, the config store or
  central config used to be sent over UDP whatever the trunk said. The daemon
  now reads the trunk's `protocol`, or `transport` if `protocol` is absent
  (`udp`/`tcp`/`tls`, case-insensitive; absent = `udp`). A row that already
  says `"transport": "tls"` switches to TLS on upgrade and needs
  `security.trunk_tls_ca_path`; without it the trunk fails closed. An unknown
  value now skips the trunk with a warning instead of falling back to UDP.
  `tls_server_name` and `tls_client_cert` are read for TLS trunks.
  (NIST 800-53 Rev5: SC-8)
- **SBC: API/synced trunk ports follow the transport (behaviour change).** A
  TLS trunk with no `port` now dials 5061 (was 5060). A port of 0, above
  65535 or non-integer is rejected with 400 by sbc-api-server and
  central-config-api, and skipped with a warning by the daemon; it is never
  truncated.

### Added

- **SBC: new `[transport]` keys** (defaults; valid range):
  `max_connections_per_listener` (10000; 1..=1,000,000),
  `max_connections_total` (20000; 1..=4,000,000),
  `max_connections_per_source` (128; 1..=`max_connections_per_listener`;
  raise it for large enterprise NATs with many TLS phones),
  `handshake_timeout_secs` (10; 1..=60),
  `first_message_timeout_secs` (30; 1..=`tcp_idle_timeout_secs`),
  `ws_require_sip_subprotocol` (true).
- **SBC: new `[rate_limit]` keys** (defaults; valid range):
  `ipv6_prefix_len` (64; 32..=128, checked even when rate limiting is
  disabled), `max_tracked_sources` (65536; 1024..=4,194,304),
  `max_blocked_sources` (16384; 1..=`max_tracked_sources`),
  `overflow_rps` (0 = auto, which is 1000 clamped into
  `per_ip_rps..=global_rps`; a non-zero value must be in that range),
  `block_duration_secs` (60; 1..=86400), `sweep_interval_secs` (10; 1..=300),
  `audit_interval_secs` (60; 1..=3600),
  `audit_max_records_per_interval` (1024; 1..=65536).
  Existing configs that omit these keys still load and get the defaults.
- **SBC: `require_tls` trunk-group policy (POA&M-48, SC-8).** `require_tls = true`
  on a `[[trunk_groups]]` entry (or `"require_tls": true` in the API/central
  body) limits primary selection and every failover hop to TLS trunks. If no
  TLS trunk is usable the INVITE gets 503 and is never sent over UDP/TCP (a
  policy refusal carries `Reason: Q.850;cause=79;text="no TLS trunk"` and no
  Retry-After). A `sips:` Request-URI makes the call TLS-only in every group
  on its route, failover included. `security.require_tls_trunks = true` (Helm
  `sbcDaemon.trunkTls.requireTlsTrunks`) applies this to every group, and
  groups cannot opt out. Refusals are audited as `InviteDenied` with reason
  `no-tls-trunk` and counted in `routing_tls_required_skips` and
  `routing_tls_required_rejects`.
  - Validation: a config file with a TLS-only group that has no TLS trunk
    fails to load.
  - REST API: a non-bool `require_tls` or an unknown protocol returns 400. A
    TLS-only group that has trunks but none of them TLS returns 422; nothing
    is stored. An empty TLS-only group is accepted with a `warnings` entry.
  - Central config returns 422 for any TLS-only group without a TLS trunk.
    Trunk-group upserts and deletes that change transport policy write a
    `ConfigurationChange` audit record. `central-config-api` now exits with
    code 6 if audit init fails (server errors keep code 5).
  - The dashboard has a "Require TLS" checkbox and a "TLS only" badge.
  - Policy is per group. A route that lists a TLS-only group and then a plain
    group can still fail over to the plain group: set the flag on every
    group in the route, or use the global key.
  - Covers signaling only; it does not require SRTP.
  - Takes effect on restart only; a reload reports it as `restart_required`.
  - `require_tls` and trunk-protocol changes made through sbc-api-server or
    central config are audited as `ConfigurationChange`.
  - API/synced trunks without a `port` default to 5061 for TLS (was 5060);
    an out-of-range port is rejected (400) or skipped, never truncated.
  - **Upgrade all nodes before enabling it.** Older nodes ignore the flag.

### Changed

- **SBC: `transport.tcp_idle_timeout_secs` is now enforced (behaviour
  change).** The key used to be accepted and ignored. It is now the idle
  timeout for TCP, TLS and WS connections after their first message, and it
  must be 30..=3600. A config outside that range now fails to load. The
  default of 300 is unchanged.
- **SBC: WebSocket upgrades must offer the `sip` subprotocol (behaviour
  change, RFC 7118 §4).** An upgrade that does not offer `sip` is refused
  with 400. Setting `transport.ws_require_sip_subprotocol = false` admits
  upgrades that send no `Sec-WebSocket-Protocol` header, but that is
  non-conformant with RFC 7118. An offer that lists only other subprotocols
  is refused either way.
- **SBC: rate-limit audit records changed (SIEM parsers: action needed).**
  - Rate-limit rejections are no longer logged one record per packet. They
    are summed per source and per `limit_name` every
    `audit_interval_secs`, with at most `audit_max_records_per_interval`
    records per interval. Anything over that cap goes into one
    `per_ip_rps_suppressed` record.
  - New `limit_name` values: `per_ip_rps_suppressed`,
    `per_ip_blocked_drops`, `listener_conn`, `total_conn` and `framing`.
    Global, overflow and pool records use the placeholder source `0.0.0.0`
    (POA&M-92).
  - `per_ip_block` is written once, when the block starts. Its `limit_name`
    is now `per_ip_block:/<prefix>:<secs>s` (for example
    `per_ip_block:/32:60s`). Its source is the blocked address or IPv6
    network, `request_count` is 0, and the threshold is `per_ip_rps`.
  - **SIEM rules that match `limit_name == "per_ip_block"` exactly must
    switch to a prefix match on `per_ip_block:`.**
  - The audit control tag is now `AU-4, AU-12, SC-5`.
  - The new server counters (`framing_errors`, `conn_rejected_per_source`,
    `ws_handshake_failures`, `handshake_timeouts`) are not yet exported by
    the API (POA&M-93).
- **BREAKING (SBC operators): `central-config-api` audit init is fail-closed.**
  It now depends on `sbc-config-store` and `uc-audit` at runtime and exits
  with code 6 if audit logging cannot start (server errors keep code 5).
  Supervisors and alerting that match exit codes must know code 6.
- **SBC: config reload reports `require_tls` changes as `restart_required`.**
  `security.require_tls_trunks`, `trunk_groups.require_tls` and
  `trunk_groups` changes are logged and returned as needing a restart.
- **SBC: new audit records.** Trunk-group transport-policy changes emit the
  existing `ConfigurationChange` event (change type `Modified`, also for a
  central delete). The audit schema is unchanged; SIEM parsers see more
  records of an existing type. The CDR schema is unchanged.
- **SBC: mixed-version cluster rollout.** Nodes older than this release ignore
  `require_tls` and keep sending API trunks over UDP. Upgrade every node
  (and central-config-api) before setting the flag or the global key, or
  calls routed by old nodes still leave in clear text.
- **BREAKING (trunk TLS, CDR syslog, STIR/SHAKEN x5u fetch, SIP-TLS listeners):**
  TLS is now limited to CNSA 2.0 algorithms through the new shared
  `uc_transport::tls::cnsa_provider()` (POA&M-26, POA&M-40). TLS 1.3 offers
  only `TLS_AES_256_GCM_SHA384`; where TLS 1.2 is allowed
  (`security.min_tls_version = "1.2"`, and always for x5u fetches) only
  `ECDHE-ECDSA-AES256-GCM-SHA384`. Key exchange is ML-KEM-1024 (preferred)
  or P-384; X25519, P-256 and the ML-KEM-768 hybrids are gone. Peers that
  will stop connecting:
  - SIP trunks and SIP-TLS clients (phones) that support only AES-128-GCM,
    ChaCha20-Poly1305, X25519 or P-256, or that use TLS 1.2 with an RSA
    certificate.
  - RFC 5425 syslog collectors (`cdr.syslog`) with the same limits.
  - STIR/SHAKEN certificate repositories (`x5u` hosts) with the same limits;
    calls signed with their certificates then fail verification.

  Check a peer with
  `openssl s_client -connect host:port -tls1_3 -ciphersuites TLS_AES_256_GCM_SHA384 -groups secp384r1`.
  The REST HTTPS listener, daemon gRPC and the soft client are unchanged.

- **SBC, STIR/SHAKEN (behaviour change):** attestation A for a registered
  endpoint is now tied to the TCP/TLS connection that carried its REGISTER,
  not to the source `ip:port`. When that connection closes, the binding is
  dropped. A new connection from the same address (CGNAT port reuse) no
  longer gets A (POA&M-36). What operators will see:
  - Phones that reconnect get B until they re-REGISTER on the new connection.
  - A de-REGISTER only removes the binding when it arrives on the connection
    that owns it.
  - UDP is unchanged and stays at B.

  There are no config or schema changes. TLS peer-certificate binding is
  still open as POA&M-70.

### Fixed

- **Route-pattern digit manipulation reaches the daemon** — route patterns created or updated through the REST API accept `transform_type` / `transform_value` (`strip_prefix`, `add_prefix`, `replace_prefix`, `replace`, same spelling as dial-plan entries), the API rejects malformed values with 400, the daemon's sync path sets the transform on the `SbcRouter` pattern, and the dashboard form exposes it. Previously the field was dropped and every API-created pattern routed with no transform (`sbc-daemon`, `sbc-api-server`, `sbc-dashboard`, closes #144)
- **SBC:** at registration capacity, the full STIR flow-table sweep is now
  rate-limited to once per second. Before, it ran under the location write
  lock on every new-flow REGISTER (POA&M-35).

### Security (SBC, call-path routing and number normalisation)

- **SBC: blocked route patterns fail closed (behaviour change).** A call that
  matches a `blocked` route pattern now gets `403 Forbidden` and does not fall
  back to a later partition, the dial plan or `default_trunk_group`. A block is
  also tested against the dialled number with `+` stripped, so a `1900` block
  catches `+1-900-…`. A block written as `+1900` does not catch the national
  form `1900…`, so write blocks without `+`. Audited as `route:blocked`; new
  metric `sbc_route_blocked_total`. (AC-3, AC-4)
- **SBC: `routing.default_trunk_group` is outbound-only (behaviour change).**
  Inbound calls that match nothing get 404 and are no longer sent to the
  default group. Deployments that relied on inbound catch-all through the
  default group need an explicit dial-plan entry with `direction = "inbound"`
  or `"both"`. (AC-4)
- **SBC: dial-plan `direction`, `source_trunk` and `domain_pattern` are
  enforced (behaviour change).** They were parsed but ignored before.
  `domain_pattern` now matches on a label boundary and ignores ASCII case
  (`*.mil` no longer matches `evilmil`). API/JSON dial plans still carry only
  the pattern kind. (AC-4)
- **SBC: unknown `pattern_type` is rejected (behaviour change).** Only
  `exact|prefix|wildcard|any` (case-sensitive) are accepted. Config load fails
  validation. Daemon seed and gRPC sync skip the row with a warning
  (`sbc_route_pattern_rejected_total`). REST POST/PUT `/route-patterns`
  returns 400 for an unknown or non-string value. Seeded `blocked` and
  `priority` are now honoured. (SI-10, CM-6)
- **SBC: canonical dialled-number handling (behaviour change).** R-URI users
  are canonicalised once (`uc_types::DialedNumber`: separators, percent
  decoding, `tel:`/`sip:` forms) before routing, VPS screening, blocklist and
  emergency matching. A numeric-looking user that is not canonical (for
  example `+19005551234x`), an empty user or a user over 256 bytes is never
  routed and gets 404, including against `any` catch-alls and the default
  group. Alias users such as `alice` still route. `;phone-context` is dropped,
  not applied (POA&M-100). (SI-10)
- **SBC: per-user INVITE/REGISTER limiter rekeyed (behaviour change).**
  Buckets are keyed on the authenticated AOR when the request arrives on a
  flow bound by an authenticated REGISTER, and otherwise on
  `(source /32 or /64, From user)`, so a spoofed `From` from another network
  cannot drain a victim's bucket. More than 64 unauthenticated users per
  network share one bucket. Trunk sources are exempt (bounded by trunk
  `max_calls` and VPS caps). Emergency INVITEs bypass the limiter. Overflow of
  the key table is allowed, not rejected. Burst is fixed at `rps x 2` and
  `rate_limit.burst_multiplier` is ignored for this limiter (POA&M-101).
  Audit `limit_name` is now `per_user_rps:auth:…` or
  `per_user_rps:unauth:<net>`, which affects SIEM parsers. New metrics
  `sbc_user_limiter_overflow_total` and
  `sbc_user_limiter_emergency_bypass_total`. (SC-5)
- **SBC: emergency calls (behaviour change).** Emergency numbers are
  canonicalised (`9-1-1` and `%39%311` match `911`). They are force-routed to
  the new optional `routing.emergency_trunk_group` when it is set, and a
  matching block is ignored and audited (`route:blocked-ignored`). An emergency
  call with no route gets 503 without `Retry-After` and is audited as
  `emergency_unrouted`. Routability is checked at startup only. New metrics
  `sbc_emergency_force_routed_emergency_trunk_total`,
  `sbc_emergency_force_routed_blocked_ignored_total` and
  `sbc_emergency_unrouted_total`. Route audit subjects are now
  `trunk_group:<tg>`, the flow-bound AOR, or `unverified:<From URI>`.
  (CP-8, CM-6, AU-3; 47 CFR 9.16)
- POA&M-100 to POA&M-103 record the deferred items from this work, including
  phone-context-aware normalisation (POA&M-100) and `burst_multiplier` for
  the per-user limiter (POA&M-101). See `docs/NIST-800-53-CONTROLS.md`.

### Changed (SBC, call-path routing)

- **Breaking API (library): `uc_routing::SbcRouter::route` now returns
  `SbcRouteOutcome { Routed, Blocked { pattern_id, partition_id }, NoMatch }`**
  instead of an `Option`. Use `routed()` and `is_blocked()` for the old shape.
  `Router::route_call` takes a `CallRouteContext` and uses
  `DialPlan::match_extended`. `route`/`route_for`/`route_for_tls` keep their
  old semantics and are documented as legacy.
- **VPS: canonical comparisons.** Blocklist rule names are canonical
  (`blocklist:1900`, was `blocklist:+1900`) and the reserved callee key is
  canonical (`12135552000`). Update any SIEM rules that match these strings.
  CDR causes are unchanged: a blocked route records `PolicyDenied` and an
  unrouted emergency call records `NoRoute`.
- `uc-vps` now depends on `uc-types` (workspace crate). `uc-types` gains
  `proptest` as a dev-dependency only. No new third-party runtime
  dependencies.

### Changed (SBC and client, proto-sip message-layer hardening, Phase 1)

- **SIP parsing is strict.** Messages with bare CR or LF line ends, header
  names that are not tokens, control characters (other than HTAB) in header
  values, malformed or duplicate Content-Length (`+5`, `-1`, `l:` plus
  `Content-Length:`), duplicate Call-ID/To/From/CSeq/Max-Forwards, CSeq of
  2^31 or more, a CSeq method that differs from the request method, or
  Max-Forwards above 255 are now rejected, as is a header section without
  its terminating empty line (missing final CRLF). Peers that send LF-only
  messages no longer interoperate; there is no compatibility switch.
- Over UDP, bytes after Content-Length are discarded (RFC 3261 §18.3). The
  soft client requires Content-Length on TCP/TLS, and its stream framer now
  applies the parser's Content-Length rules: a missing, duplicate or
  non-numeric Content-Length closes the connection instead of framing as 0.
  WS/WSS/SCTP use a new `Framing::Message` mode: Content-Length optional,
  exact if present (RFC 7118 §5, RFC 4168).
- **SIP methods are case-sensitive** (RFC 3261 §7.1). `invite` is now an
  extension method, not INVITE, and extension methods keep the case they
  were received in. `CSeq: 1 invite` on an INVITE is rejected.
- Binary message bodies are no longer dropped on re-serialization.
- Header names compare case-insensitively everywhere (custom spellings of
  known headers such as `Min-Expires` and `Accept` now match). New compact
  forms: `e`, `x`, `b`, `y`, `a`, `j`, `d`.
- Per-message limits: 256 header fields, 8 KiB per header and start line,
  4 KiB URIs, 64 parameters, 64 list elements.
- Fixed a panic in Route/Contact list splitting with non-ASCII display names.
- Known gap (SBC): sbc-daemon still frames TCP/TLS with datagram rules and
  does not yet use the stream framer (POA&M-64, deferred).
- Dev only: proptest and criterion dev-dependencies and a standalone
  cargo-fuzz crate (`crates/proto/proto-sip/fuzz`, excluded from the
  workspace). No runtime dependency or config/CDR/audit schema change.

### Fixed (client, media audit 2026-11-06)

- **Client: Opus FEC/PLC no longer drifts 60 ms per lost 20 ms frame.**
  A lost frame used to be concealed into a 2880-sample (60 ms) buffer, so
  playout drifted on every loss. Now each lost frame produces exactly one
  ptime: in-band FEC from packet N+1 (when its TOC can carry LBRR), then
  Opus native PLC, then WSOLA. `fec_recovered` / `fec_recovered_frames`
  count FEC-path decodes only. They do not confirm that LBRR was present
  (POA&M-141). The hot path does not allocate on loss.

### Fixed (SBC / uc-codecs, media audit 2026-11-06)

- **G.722 level fix.** Input at -3 dBFS used to clip at -6 dBFS (-1.8 dB
  gain, rail hits). The QMF scaling now follows the ITU-T G.191 STL / spandsp
  16-bit convention, and the -3 and -10 dBFS level tests both show 0.00 dB.
  Transcoded G.722 audio is louder near full scale than before. Only a
  self-generated regression vector is used, not the official ITU vectors
  (POA&M-140).
- **G.722 encode/decode return errors instead of `Ok(0)`.** Odd PCM length
  gives `CodecError::InvalidInput` and a short output buffer gives
  `CodecError::BufferTooSmall`. sbc-media-core transcoder callers map these
  to the existing `DecryptionFailed`/`EncryptionFailed`. (SI-10)
- **Codec negotiation hardened (library only, NOT wired in sbc-daemon).**
  `CodecRegistry::negotiate` now matches channel count. Opus is exempt per
  RFC 7587 §7. It adopts the remote PT for any non-reserved PT and rejects
  reserved PTs (72-76, >127) and conflicting PT bindings. It caps remote
  entries at 64. The answer gives local Opus fmtp (minptime is reconciled)
  and keeps the peer's parsed fmtp in `CodecCapability::remote_fmtp`.
  telephone-event events are intersected (RFC 4733). Remote fmtp that is
  oversize or contains control characters is rejected. telephone-event at
  8 kHz (PT 101) and 48 kHz (PT 110) is in the default registry. The
  transcoder refuses telephone-event/CN legs. `MediaSession::negotiate_codecs`
  now delegates to the registry. **These code paths are reached only from
  tests today. The live sbc-daemon SDP answer path does not use them, so this
  gives no production protection yet (POA&M-142).** PTs 64-95 are still adopted
  under rtcp-mux (POA&M-143).

### Changed (BREAKING, uc-codecs / uc-media-engine library API)

- `AudioCodec::decode_fec` now takes `(next_packet, output)` and sizes the
  output to the lost frame. New trait methods `conceal(output)` and
  `supports_plc()` have defaults. External `AudioCodec` implementors must
  update.
- New `CodecError` variants: `InvalidInput { reason }` and
  `LossRecoveryFailed { reason: &'static str }`. Exhaustive matches must
  handle them. `G722Encoder::encode`/`G722Decoder::decode` return
  `CodecResult<usize>`. `PayloadType::is_dynamic` now uses the RFC 3551
  ranges, so `Dynamic(72)` returns false.
- New public field `CodecCapability::remote_fmtp` and new modules `fmtp` and
  `opus_toc`.
- uc-media-engine: removed `StreamStats::{packets_lost, jitter_ms, rtt_ms}`
  (they were always 0). Crate docs no longer claim RTP/RTCP/SRTP/transcoding.
- Client: `AudioError::LossRecovery` variant and
  `JitterBufferResult::Lost { fec_source }` field added.
- No config, CDR, audit or gRPC schema change. Dev only: `criterion`
  (workspace 0.8) dev-dependency and `benches/codecs.rs` in uc-codecs. No new
  runtime or crypto dependency.

## [0.10.0] — 2026-11-06

SBC release with three operator-breaking changes: call detail records,
STIR/SHAKEN, and SIP transport on every leg (POA&M-5). The client is not
released with this version; client crates share the workspace version
number only.

### Upgrade checklist (operators)

1. **CDRs are on by default.** Make sure the CDR directory is writable (Helm
   gives it its own PVC). The daemon refuses to start if it isn't, or if none
   of the newest CDR files holds a complete record.
2. **CDR access moved.** OIDC `config-admin` alone no longer reads CDRs; grant
   `cdr:read` / `cdr:export`. In Helm, `/api/v1/cdrs` returns 503 until
   `sbcDaemon.grpcMtls` is configured. sbc-api exits with code 5 if audit
   logging can't start.
3. **CDR schema is v2** (STIR fields added). Readers must accept v1 and v2;
   a file mixing both is rejected by `sbc-cli cdrs verify`.
4. **STIR/SHAKEN config is nested.** `[stir_shaken]` now has
   `signing` / `attestation` / `verification` tables and rejects unknown keys;
   the old flat keys still parse for this release with a warning.
   `verification_enabled` now defaults to false and the default attestation
   is C. Helm: `sbcDaemon.stirShaken`.
5. **TLS trunks need trust anchors and a listener.** Set
   `security.trunk_tls_ca_path` (Helm: `sbcDaemon.trunkTls.caConfigMap` or
   `caSecretName`) and `tls_listen`; TCP trunks need `tcp_listen`. Without the
   CA a TLS trunk fails closed.
6. **Trunk Request-URI uses the trunk host:port**, not the dialled host; the
   CDR destination host can change accordingly.
7. **Registered phones are reached only on the connection they registered
   on.** A phone registered over TLS whose connection is gone gets 503, never
   UDP.

### Changed (release)

- Workspace version 0.9.0 → 0.10.0; Helm chart version and appVersion
  0.8.0 → 0.10.0.
- tokio 1.53.2 → 1.54.1, fixing RUSTSEC-2026-0386 (`AsyncFd` I/O-safety
  unsoundness).
- New `deny.toml`: `cargo deny check` (licenses, advisories, bans, sources)
  now passes. Licenses are an explicit permissive allow-list; git sources are
  limited to the first-party RADIUS crate (NIST 800-53 SR-3, SR-4, CM-10).
- `client-gui-tauri` now inherits the workspace license (Apache-2.0).
- `security.trunk_tls_ca_path` is accepted with no TLS trunk in the config
  file, so TLS trunks synced over the API (as in Helm) can connect.

### Added (deploy)

- Helm `sbcDaemon.trunkTls` (trunk CA bundle from a ConfigMap or Secret,
  mounted at `/etc/sbc/trunk-ca`).
- Helm `sbcDaemon.stirShaken`: verification with an STI-CR anchors ConfigMap,
  and signing with a Secret. The init container copies the signing key to a
  memory-backed volume owned by the daemon uid at mode 0400, as the signer
  requires. Per-trunk sign/verify still come only from `[[trunk_groups]]` in
  the config file (POA&M-34).

### Fixed (SBC, Security, POA&M-5 / SC-8)

- **Requests go out on the target leg's transport.** Before this fix, a B-leg INVITE, BYE or CANCEL triggered by a TCP/TLS caller was written back down the *caller's* connection. That was a misroute, and it leaked trunk routing and the STIR Identity to the caller. Timer-driven sends (retransmissions, failover INVITEs, BYEs, 408s) all went out on the UDP socket. Now every message carries an explicit flow: the caller's transport for the A-leg, and the trunk's `protocol` for the B-leg. The daemon opens outbound TCP/TLS connections to trunks, reuses them, and reads trunk responses from them (`sbc-daemon`)
- **Failover follows the next trunk.** The retried INVITE gets that trunk's Request-URI (`sips:` for TLS, `;transport=tcp` for TCP), a Via with the matching transport and listener port, a matching Contact, and a transaction with that transport's timers. STIR re-signing on failover is unchanged (`sbc-daemon`)
- **No plaintext fallback.** Trunk TLS always verifies the server certificate. A connect, handshake or verification failure fails the attempt over to the next trunk, or returns 503 (`sbc-daemon`)
- **CANCEL uses the B-leg INVITE's Request-URI** (RFC 3261 §9.1) and goes out on the B-leg flow, not the dialled R-URI over UDP (`sbc-daemon`)
- **Phones registered over TLS/TCP were reached over UDP.** Requests to a registered contact now go on the flow the REGISTER arrived on (`sbc-daemon`, `proto-registrar`)
- **TCP/TLS transports split read and write halves**, so a send no longer waits behind a pending receive on the same connection (`uc-transport`)

### Added (SBC, config)

- `security.trunk_tls_ca_path` sets the trust anchors for trunk server certificates. It is required when any trunk in the config file uses `protocol = "tls"`, and may also be set with no TLS trunk in the file so that TLS trunks synced over the API can connect. Per-trunk `tls_server_name` and `tls_client_cert` (mTLS to the trunk, default off) are TLS-only (`sbc-config`, `uc-routing`)
- Flow metrics on `/metrics`: `sip_egress_connections`, `sip_egress_connect_failures_total`, `sip_egress_dial_backoff_total`, `sip_send_no_connection_total`, `sip_stream_write_timeouts_total`, `sip_send_lane_dropped_total`, `sip_send_lane_overflow_total` (`sbc-daemon`)
- Via `rport` (RFC 3581) on SBC-originated UDP requests (`sbc-daemon`)
- `uc_transport::tls::create_client_config_with(TlsClientOptions)` takes extra roots, a minimum TLS version and an optional client certificate (`uc-transport`)

### Changed (BREAKING, SBC config)

- A config with a `protocol = "tls"` trunk now fails validation unless `security.trunk_tls_ca_path` is set. Operators must mount the trunk CA bundle before upgrading (Helm: `sbcDaemon.trunkTls`)
- A `protocol = "tcp"` or `"tls"` trunk now requires a matching listener of that transport; configs without one fail validation
- B-leg INVITEs to trunks now use the trunk's host and port in the Request-URI instead of the dialled host. Trunks or downstream parsers matching on the dialled host must be updated
- Registered phones are reached only on their registration flow. A UDP caller calling a TLS-registered phone whose connection has closed gets 503 (no UDP fallback, SC-8)
- B-leg transaction timers follow the trunk transport (Timer A not used on TCP/TLS, RFC 3261 §17.1.2.2), changing retransmission and failover timing on stream trunks
- `proto_registrar::Binding` gains a `source_transport` field; struct-literal constructors must set it (`proto-registrar`, internal API)

### Added (SBC, STIR/SHAKEN)

- **STIR/SHAKEN verification and signing in the call path** — inbound INVITEs are verified (RFC 8224/8225/8588, ATIS-1000074) after Max-Forwards and before VPS. The verstat result is written into From/P-Asserted-Identity and fed to VPS enforcement. Outbound INVITEs to trunks with `sign = true` are signed at egress after manipulation and topology hiding, and any inbound Identity is stripped unless the trunk is trusted. Failures follow `verification.failure_policy` (`pass-through` | `mark` | `reject`). Rejects carry a `Reason: SIP;cause=N` header and produce a PolicyDenied CDR (`sbc-daemon`, `proto-sip`)
- **New crate `uc-sti`** — STI certificate fetch over HTTPS with SSRF protection (all resolved addresses are vetted, no redirects, body cap, timeout), a bounded single-flight certificate cache, trust anchors reloaded on SIGHUP and on a timer, the A/B/C attestation policy, and a file signing key (opened `O_NOFOLLOW`, mode 0600/0400, owned by the daemon user, zeroized) (`uc-sti`)
- **ES256 and STI certificate validation in `uc-crypto`** — behind the new `stir-shaken-es256` feature: `interop::ecdsa_p256` and `x509::verify_sti_chain` (rustls-webpki on aws-lc-rs FIPS, TNAuthList per RFC 8226). This is a documented **CNSA 2.0 exception**: ATIS-1000074 requires ES256 (P-256) (`uc-crypto`)
- **SIP response codes** — 428 Use Identity Header, 436 Bad Identity Info, 437 Unsupported Credential, 438 Invalid Identity Header. A stale or future `iat` gets **403 Stale Date** (RFC 8224 §6.2.2) (`proto-sip`, `proto-stir-shaken`)
- **Per-trunk switches** — `stir_shaken = { sign, verify, strip_inbound_identity }` on a trunk. They need the matching global switch (`sbc-config`)
- **Audit events, for SIEM parsers** — `StirSignFailure`, `StirVerifyFailure` (aggregated per trunk and reason, with `count`, last `source_ip` and Call-ID hash), `StirTrustAnchorsReloaded`, `StirTrustAnchorReloadFailed`, `StirKeyLoaded`, and `StirAuditEventsDropped` (Security, `count`/`total`, AU-5) when the aggregator drops events. Strict-schema parsers must accept them (`uc-audit`, `sbc-daemon`)
- **gRPC** — `CallInfo.verstat` (field 15); `CdrRecord` fields 42-45 for the STIR CDR fields. The CDR attestation mapping uses stable strings instead of debug formatting (`sbc-grpc-api`)
- **Metrics** — STIR gauges and counters on the daemon metrics endpoint (`sbc-daemon`)

### Changed (BREAKING, SBC, STIR/SHAKEN)

- **`stir_shaken.verification_enabled` now defaults to `false`** — before this release it defaulted to `true` but did not verify anything. With verification on, `verification.trust_anchors_path` (STI-CR bundle, file or directory) is required, and the daemon refuses to start without it. The shipped `deploy/config/config.toml` used to set `verification_enabled = true` with no anchors, and would fail validation now. It has been migrated
- **Default attestation is now `C`** (was `B`). Set `stir_shaken.attestation.default` and `owned_numbers` to get A/B
- **`[stir_shaken]` is nested and strict** — new `[stir_shaken.signing]`, `[stir_shaken.attestation]` and `[stir_shaken.verification]` sections with `deny_unknown_fields`, so a misspelled key now stops startup. The old flat keys (`default_attestation`, `certificate_path`, `private_key_path`, `certificate_url`, `max_passport_age_secs`, `ca_bundle_path`) are **deprecated aliases**: still accepted, with a startup warning. Setting an old key and its new key together is an error. `certificate_url` must be `https`, and `pkcs11` keys are rejected
- **Attestation A needs a TCP/TLS REGISTER flow** — an endpoint INVITE gets A only on the connection flow its REGISTER came in on. Bindings created another way (API, replication) are not attested. **For UDP endpoints the most you get is B**
- **CDR schema v2** — `schema_version = 2` adds `stir_verstat`, `stir_verify_reason`, `stir_inbound_attestation` and `stir_x5u_host` (JSONL fields and CSV columns). When these fields are absent, v1 records serialise exactly as before, and existing v1 files still verify. The verifier rejects a file that mixes v1 and v2 records. Billing/SIEM parsers must accept v2 and the wider CSV
- **`proto-stir-shaken` API rewritten** — the structural-only `verify_identity` and the hand-written base64 are gone. They are replaced by `IdentityHeader::parse`, the `Signer`/`VerifyingKey`/`KeyResolver` traits and the two-stage `Verifier::prepare`/`verify`. `KeyResolver::cached` returns `Option<Arc<VerifiedKey>>`. `Attestation` is now an alias for `uc_types::AttestationLevel`. Code that uses the crate must be ported
- **Audit event set grows** — see the new `Stir*` events above

### Added (SBC, CDR)

- **Call Detail Records (schema v1)** — the daemon writes one CDR per INVITE that reaches admission through a bounded queue to a dedicated writer thread (emits never block signalling; overflow is dropped and counted). Records are SHA-384 hash-chained with a per-file `.sha384` sidecar, rotated by size/interval and pruned by `retention_files`/`retention_days`. PII handling is `full`, `mask_caller` or `hash` (HMAC with `pii_hash_key_file`, opened `O_NOFOLLOW`, must be a 0400/0600 regular file >= 48 bytes). CSV output guards against formula injection by prefixing `'`, which also applies to E.164 numbers such as `'+15551234567` (NIST AU-2/AU-3/AU-9/AU-12) (`uc-cdr`, `sbc-daemon`)
- **CDR sinks** — a local file sink (`jsonl` or `csv`, directory 0750, files 0640) and an optional RFC 5425 syslog-over-TLS sink (`[cdr.syslog]`, TLS only), plus an in-memory ring of recent CDRs for the API (`uc-cdr`, `sbc-daemon`)
- **gRPC `CdrService`** — list, get, stats and streaming export of CDRs (`proto/cdr.proto`). The new `grpc.allowed_client_names` restricts daemon gRPC callers by client-certificate name when mTLS is on (`sbc-grpc-api`, `sbc-daemon`, `sbc-config`)
- **REST CDR API** — `GET /api/v1/cdrs`, `/api/v1/cdrs/{record_id}`, `/api/v1/cdrs/stats` and `/api/v1/cdrs/export` (JSONL/CSV) on `sbc-api`, served from the daemon `CdrService` (`sbc-api-server`)
- **CLI** — `sbc-cli cdrs list|get|stats|export|verify`. `verify` checks the hash chain and sidecars of CDR files offline (`sbc-cli`)
- **Dashboard** — the CDRs page reads the real API, with filters and export (`sbc-dashboard`)
- **Config keys** — `[cdr]`: `enabled`, `format`, `directory`, `node_id`, `rotate_size_mb`, `rotate_interval`, `retention_files`, `retention_days`, `fsync_interval_ms`, `queue_capacity`, `ring_capacity`, `hash_chain`, `record_unanswered`, `record_auth_challenges`, `pii`, `pii_hash_key_file`, `on_failure` (`continue` | `reject_new_calls`, emergency calls are always admitted); `[cdr.syslog]`: `enabled`, `target`, `ca_path`, `facility`; `grpc.allowed_client_names`. See `deploy/config/config.toml` and `docs/SBC-ADMIN-GUIDE.md` "Call Detail Records" (`sbc-config`)
- **Metrics** — `sbc_cdr_emitted_total`, `sbc_cdr_dropped_queue_full_total`, `sbc_cdr_dropped_writer_dead_total`, `sbc_cdr_write_errors_total`, `sbc_cdr_rotations_total`, `sbc_cdr_syslog_dropped_total`, `sbc_cdr_queue_depth`, `sbc_cdr_writer_alive`, `sbc_cdr_last_write_timestamp_seconds`. A new `cdr` health component reports degraded on drops and unhealthy when the writer has exited. Operators should alert on the drop counters and `sbc_cdr_writer_alive` (`sbc-daemon`)
- **Audit events, for SIEM parsers** — `CdrSinkFailure` and `CdrFileRotated` (System), and `CdrExport` (Authorization) with fields `user`, `on_behalf_of`, `filter`, `count`, `format`, written for every CDR read or export through `sbc-api`. Strict-schema parsers must accept the new event types (`uc-audit`, `sbc-daemon`, `sbc-api-server`)
- **Deploy assets** — the Dockerfile creates `/var/lib/usg-sbc/cdr` (0750, owned by `sbc`); the Helm chart adds `sbcDaemon.cdr.*` values, a dedicated CDR PVC (`<fullname>-cdr`, kept apart from the data volume, AU-4) and an optional daemon gRPC mTLS template (`26-sbc-grpc-mtls.yaml`); Ansible creates the CDR directory when `sbc_host_install=true`

### Changed (BREAKING, SBC operators and integrators)

- **CDRs are on by default and need a writable directory** — `cdr.enabled` defaults to `true`, and the daemon refuses to start if `cdr.directory` (default `/var/lib/usg-sbc/cdr`) cannot be created or written. The container image, Helm chart and Ansible playbook (with `sbc_host_install=true`) create it. Bare-metal installs must create it for the daemon user, or set `cdr.enabled = false`
- **Daemon refuses to start on unrecoverable CDR files** — if no resume point can be found in the newest CDR files (a broken chain or foreign content), startup fails rather than reusing record IDs. Move the affected files aside and check them with `sbc-cli cdrs verify`
- **`uc-cdr` API replaced** — the old `uc-cdr` types, writer and format API are gone, replaced by the schema v1 record, sink, chain and ring API. The crate now depends on `uc-crypto`, not `uc-types`. Downstream code that uses `uc-cdr` must be ported
- **Daemon `/cdrs` REST stub removed** — the daemon's own placeholder `/cdrs` endpoint no longer exists. Use `sbc-api` `/api/v1/cdrs` or gRPC `CdrService`
- **CDR read access needs a CDR role** — OIDC `config-admin` alone can no longer read CDRs. Grant `cdr-reader`, `auditor`, `cdr-exporter` or `fleet-admin`, or the `cdr:read` / `cdr:export` scopes (export needs `cdr-exporter`/`fleet-admin` or `cdr:export`) (AC-3, AC-6)
- **Helm: `/api/v1/cdrs` returns 503 until daemon gRPC mTLS is set up** — with default values `sbc-api` does not send CDRs over plaintext gRPC. Configure `sbcDaemon.grpcMtls`. `grpcMtls` cannot be combined with `sbcTrunkAgent`, and the chart fails to render if both are set
- **New `sbc-api` environment variables** — `SBC_DAEMON_GRPC_TLS_CA_FILE`, `SBC_DAEMON_GRPC_TLS_CERT_FILE`, `SBC_DAEMON_GRPC_TLS_KEY_FILE` (set all three or none) enable mTLS to the daemon
- **`sbc-api` exits with code 5 if audit init fails** — supervisors and health probes that treat specific exit codes must account for it (AU-5)
- **CDR and audit schemas for billing/SIEM parsers** — CDR schema v1 is new (JSONL/CSV, `schema_version` field). `CdrExport`, `CdrSinkFailure` and `CdrFileRotated` are new audit event types

### Added (SBC)

- **Emergency calls get reserved headroom** — calls to a number in `vps.emergency_numbers` (default `["911", "933", "112"]`, exact match on the dialed user part; at most 32 entries of up to 32 characters each, and an entry like `9-1-1` is rejected) are admitted past `general.max_calls` and trunk `max_calls` up to a bounded reserve: `general.emergency_reserve_calls`, and the per-trunk `emergency_reserve_calls` (each defaults to 10% of the matching `max_calls`, minimum 1; valid range 1–`max_calls`). Once the reserve is used up, emergency calls get 503 too, and normal calls never use it. Emergency calls skip VPS number/caller deny rules, but these still apply: operator source-IP blocklist entries, ACLs, authentication and the source-IP flood limiter. Each bypass is audited as `emergency-bypass` with `source_ip`. STIR/SHAKEN attestation is **not** checked for emergency calls (accepted deviation SEC-003 / NIST-002). New metric `sbc_emergency_calls_admitted` (`sbc-config`, `sbc-daemon`, `uc-vps`, `uc-routing`)
- **Trunk `Retry-After` honoured** — a 503 from a trunk that carries `Retry-After` puts that trunk in cooldown for the given time, capped by `general.trunk_retry_after_max_secs` (default 300, valid 1–3600) (`sbc-daemon`, `uc-routing`, `sbc-config`)
- **Immediate failover on transport errors** — if sending the first B-leg INVITE fails with a transport error, the SBC moves to the next trunk right away instead of waiting for Timer B (`sbc-daemon`)
- **New audit events, for SIEM parsers** — `TrunkFailover` and `TrunkReachabilityChanged`. `AuthorizationDecision` gains a `source_ip` field (additive). It is filled in on the `no-usable-trunk`, `number-translation-invalid`, `max-registrations` and `emergency-bypass` decisions, and anywhere else the source address is known. Strict-schema parsers must accept the new event types and field (`uc-audit`, `sbc-daemon`)

### Changed (SBC)

- **Audit writes no longer block signalling** — records go on a bounded queue to a dedicated writer thread, which hash-chains and writes them in queue order. The hash chain still covers every record that is written. When the queue is full or the writer has died, the record is **dropped and counted** rather than holding up the caller, and the loss is logged at error level, rate limited (AU-5). The queue is flushed with a timeout at shutdown. A new `audit` health component reports degraded when records have been dropped and unhealthy when the writer thread has exited. New metrics: `sbc_audit_records_dropped` and `sbc_audit_writer_alive`. Operators should alert on both. A gap in the written sequence now means records were dropped, not that the chain was tampered with: compare it against `sbc_audit_records_dropped` (`uc-audit`, `sbc-daemon`)

- **Audit health recovers after drops (operator-visible)** — the `audit` health component now reports degraded only for 60 s after the most recent dropped record, then returns to healthy; it is still unhealthy while the writer thread has exited. `sbc_audit_records_dropped` stays cumulative and never resets. Operators who relied on health staying degraded must alert on the **rate** of `sbc_audit_records_dropped` (e.g. `increase(...) > 0`) instead (POA&M-12, AU-5) (`uc-audit`, `sbc-daemon`)

### Fixed (SBC)

- **No SIP retransmissions over reliable transports** — client and server transactions on TCP, TLS, WS, WSS and SCTP are now built as reliable: Timers A, E and G no longer fire, and Timers I, J and K are zero (RFC 3261 §17.1.1.2, §17.1.2.2, §17.2.1, §17.2.2). Timers B, F and H are still armed. UDP is unchanged. Requests and responses sent from the timer loop (failover INVITEs, BYEs, 408s) still go out on the UDP timer socket and are tracked as UDP until POA&M-5 (POA&M-10) (`sbc-daemon`)
- **`max_calls` admission is atomic** — the call-slot check and reservation are a single atomic step, so concurrent INVITEs can no longer push active calls past `general.max_calls`. The slot is released on every reject and teardown path. Emergency reserve behaviour (`emergency_reserve_calls`) is unchanged (POA&M-11, SC-5) (`sbc-daemon`)

### Changed (BREAKING, SBC operators)

- **Configuration keys the SBC accepted but ignored are now rejected by `validate_config`** — the daemon refuses to start (CM-6/CM-7) when: `media.default_mode` is anything other than `Relay` (there is no media bypass); `media.realm_modes` has any entries; `media.codecs` differs from the default set `["Opus", "G722", "G711Ulaw", "G711Alaw"]` (order ignored; there is no SDP codec filtering or transcoding); a trunk has `max_calls = 0` or `max_failures = 0`; or `options_ping_interval_secs` is outside 5–3600 while `options_ping_enabled = true`. `sbc-media` exits at startup if `SBC_MEDIA_DEFAULT_MODE` is not `relay`. The `codecs` line was removed from `deploy/test/sbc-test.toml`. Remove or fix these keys before upgrading (`sbc-config`, `sbc-media`)

### Fixed

- **SBC features that could be configured but had no effect now work** — the SBC-router and dial-plan number translation is written into the B-leg Request-URI/To user part; trunk failover is filled in from the remaining trunks in the selected trunk group/route group, and `TrunkMonitor` OPTIONS health drives trunk selection so a down trunk is skipped (new config-file trunk keys `options_ping_enabled` / `options_ping_interval_secs`); per-trunk `max_calls`, `cooldown_secs` and `max_failures` are enforced; VPS `per_callee_max_concurrent` is enforced; `general.max_registrations` is enforced after authentication; the trunk-status publish service is bounded. Call counts are released on every teardown path (failure, CANCEL, timeout, BYE from either side) (`sbc-daemon`, `sbc-config`, `sbc-trunk-services`, `uc-routing`, `uc-vps`, `proto-registrar`)

### Added

- **Mid-dialog re-INVITE and UPDATE relay** — the daemon now relays re-INVITE (RFC 3261 §14) and UPDATE (RFC 3311) across both legs of a B2BUA call, re-anchoring the new offer and answer through the media relay and following each leg's new RTP address, so hold/resume, codec changes and RFC 4028 session refreshes work end to end. Body-less refreshes are answered locally; a second change while one is in flight gets 491; `Supported: timer`, `Session-Expires` and `Min-SE` are carried through the initial INVITE and the 2xx (`sbc-daemon`, closes #117)

### Added

- **SIP over WebSocket listeners** — `transport.ws_listen` now binds RFC 7118 WebSocket listeners (plain `ws`); `wss_listen` is rejected by `validate_config` because the WebSocket transport does not terminate TLS (`sbc-daemon`, `sbc-config`)
- **Audit trail** — `logging.audit_enabled` starts the `uc-audit` logger (hash-chained JSON lines at `logging.audit_path`, or the tracing output); the daemon records startup/shutdown, REGISTER authentication outcomes, INVITE admission and VPS rejections, call establishment/termination with duration, and rate-limit rejections (NIST AU-2/AU-3/AU-9) (`sbc-daemon`, `uc-audit`)

### Fixed

- **Configuration keys that were parsed but ignored are now enforced** — `security.min_tls_version` and `security.require_mtls` (with the new `security.tls_ca_path`) are applied to SIP-TLS listeners via `uc-transport::tls::create_server_config_with`; `rate_limit.per_user_rps` limits requests per From user after parsing (503 + `Retry-After`); `logging.level`/`format`/`output` configure the tracing subscriber (json/text, stdout/stderr/file). `validate_config` rejects `require_mtls` without certificate and CA paths and malformed `[logging]` values (`sbc-daemon`, `sbc-config`, `uc-transport`, `uc-dos-protection`, closes #145)
- **ICE connectivity checks run in the soft client** — `IceHandler::start_checks` now drives RFC 8445 checks on the media socket: priority-ordered checks paced by Ta, retransmission, role-conflict handling, regular and aggressive nomination, and answering the peer's checks; the media session falls back to the SDP `c=`/`m=` address on ICE mismatch (RFC 8445 §5.1.1, e.g. through a B2BUA) or check failure. STUN servers and the nomination mode come from `[network]` settings (`client-sip-ua`, `client-core`, closes #142)
- **Dead ICE module removed from sbc-daemon** — `ice_agent.rs` was never constructed; the SBC anchors media with symmetric latching and does not run ICE. `proto-ice` and `proto-turn` are no longer daemon dependencies (`sbc-daemon`)
- **Compliance documents reconciled with what ships** — `PROTO_RFC_COMPLIANCE.md`, `docs/RFC_COMPLIANCE_GAPS.md`, `docs/NIST-800-53-CONTROLS.md`, `docs/CNSA-2-COMPLIANCE.md`, `docs/CLUSTERING.md`, `docs/route-patterns.md`, `docs/SBC-ADMIN-GUIDE.md` and `ROADMAP.md` now label every "Full"/"Complete"/"Implemented" entry as *Wired* (naming the binary), *Library-only* or *Planned*, use the real `proto-*`/`uc-*` crate names, and correct config keys and enum spellings that did not match `sbc-config` (closes #118)
- **SIP transaction layer is driven** — the daemon now steps the `proto-transaction` state machines it creates: a timer task retransmits forwarded INVITEs (Timer A), non-2xx finals toward the caller (Timer G) and 2xx responses until ACKed (RFC 3261 §13.3.1.4); an unanswered B-leg INVITE fails the call with 408 (Timer B); retransmitted requests are answered from the stored response instead of being re-processed; every non-2xx final from the far end is ACKed (§17.1.1.3) and retransmitted finals are absorbed, so a lost ACK no longer leaves the far end retransmitting for 32 s or restarts the media relay (`sbc-daemon`)
- **481 for unmatched in-dialog requests** — BYE, re-INVITE, UPDATE and other tagged requests for a dialog the SBC does not have, and CANCEL for an unknown INVITE, now get 481 Call/Transaction Does Not Exist instead of 200 OK or 405 (RFC 3261 §9.2, §12.2.2, §15.1.2) (`sbc-daemon`)

### Security

- **No untrusted-CA override in release builds** — the provisioning HTTP client's accept-any-certificate mode (`CaTrust::Insecure`) and the sign-in "continue anyway" prompt now exist only under `debug_assertions`, matching the SIP TLS transport. Release clients must install a private CA via `[provisioning] extra_ca_cert_file` (`client-provisioning`, `client-gui-tauri`)
- **Security Audit is blocking** — the `cargo audit` job is part of the `CI OK` gate
- **Opus binding → `opusic-c`** — the `opus-ffi` feature now uses the maintained `opusic-c` 1.6 binding (bundled libopus 1.6.1, CMake 4 compatible) instead of the unmaintained `audiopus`/`audiopus_sys` (RUSTSEC-2026-0150). No system libopus needed; the audit ignore is removed (`uc-codecs`)
- **cryptoki 0.7 → 0.12** — fixes RUSTSEC-2026-0286 (out-of-bounds read decoding `CKA_ALLOWED_MECHANISMS`) in the PKCS#11 smart-card certificate enumeration (`client-core`). Also drops the unmaintained `paste` crate from the lockfile
- **cargo-audit clean** — CI installs `libopus-dev` so the `opus-ffi` feature links the system libopus instead of running `audiopus_sys`'s unmaintained source build; `.cargo/audit.toml` documents the remaining GTK3-pinned advisories

### Changed

- **Path-scoped CI** — PRs lint/test only the crate groups they touch (`crates/sbc`, `crates/client`); changes to the shared `uc-*`/`proto-*` core, workspace manifests, or the workflow widen to the full workspace, and pushes to `main` always run everything. A single `CI OK` status gates the result (`.github/workflows/ci.yml`)
- **Independent release tags** — SBC images are cut from `sbc-v*` (`release-sbc.yml`, formerly `release.yml` on `v*`); a new `release-client.yml` builds the soft-client desktop binaries and `client-ffi` libraries from `client-v*`. Bare `v*` tags no longer trigger a release
- **Integration tests** no longer run for client-only PRs (`integration.yml`)

## [0.9.0] — 2026-07-19

### Security

- **Path traversal rejection** — reverse-proxy catch-all now rejects dot-segment (`..`/`.`) paths (`sbc-api-server`)
- **Error detail suppression** — proxy upstream-failure responses no longer leak internal error strings
- **IP source validation** — provision server falls back to `ConnectInfo` peer address when `X-Forwarded-For` is absent
- **OIDC session check** — `/api/v1/auth/session` now validates OIDC bearer tokens alongside legacy HMAC, so Keycloak SSO users see correct authentication status

### Fixed

- **Regex dial-plan matching** — replaced `true` stub with real `regex::Regex` evaluation in `DialPattern::Regex` (`uc-routing`)
- **UTF-8 panic in number transforms** — `StripDigits` and `ReplacePrefix` now use `char_indices` instead of byte-index slicing (`uc-routing`)
- **Blocked route patterns** — blocked patterns now reject calls outright instead of being silently skipped, matching expected telecom semantics (`uc-routing`)
- **Via header copy** — SIP responses now copy all Via headers per RFC 3261, not just the first (`sbc-daemon`)
- **NaN/Infinity guard** — `burst_multiplier` validation rejects non-finite floats (`sbc-config`)
- **Keycloak `basic` scope** — OIDC client config now includes the `basic` scope so operator tokens carry the `sub` claim

### Changed

- **RTP port allocation** — replaced hardcoded port 20000 with an atomic wrap-around allocator (20000–40000 range) (`sbc-daemon`)
- **TCP/TLS connection cap** — accept loops bounded by a shared `Semaphore(10_000)` to prevent resource exhaustion (`sbc-daemon`)
- **Blocking DNS** — `to_socket_addrs()` moved off the async executor via `block_in_place` (`sbc-daemon`)
- **Config sync TOCTOU guard** — `restamp_uploaded` uses a `collected_at` timestamp so concurrent local edits during the upload round-trip are not clobbered (`sbc-config-sync`)
- **Config reload warning** — SIGHUP handler now logs that live Server/SipStack retain their original config snapshots (`sbc-daemon`)
- **Postgres sslmode** — DSN `sslmode` is now configurable via `values.yaml` instead of being hardcoded to `disable` (`deploy/helm`)

### Added

#### Enterprise Management Features (In Progress)

**Multi-Format Configuration Support** (`sbc-config`)

- Added `serde_yaml_ng` dependency for YAML configuration parsing
- New `ConfigFormat` enum with `Toml` and `Yaml` variants
- `ConfigFormat::from_extension()` for automatic format detection from file extension
- `load_from_file_with_format()` for explicit format loading
- `load_from_str_with_format()` for parsing configuration strings
- Auto-detection: `.yaml`/`.yml` files parse as YAML, all others as TOML
- Backward compatible: existing TOML workflows unchanged
- 20 tests passing for configuration crate

**gRPC Management API** (`sbc-grpc-api` new crate)

- New Protocol Buffer definitions for enterprise management
- Services: ConfigService, CallService, RegistrationService, SystemService, HealthService, ClusterService
- Proto files: config.proto, call.proto, registration.proto, system.proto, health.proto, cluster.proto
- Built with tonic 0.14 and prost 0.14
- Standard gRPC health checking protocol (grpc.health.v1)
- Cluster service feature-gated behind `cluster` feature flag
- 4 tests passing for gRPC API crate

**gRPC Server Implementation** (`sbc-daemon`)

- New `grpc_server` module with service implementations
- `GrpcServer` struct for managing gRPC server lifecycle
- `ConfigServiceImpl`: GetConfig, UpdateConfig, ValidateConfig, ReloadConfig RPCs
- `SystemServiceImpl`: GetVersion, GetStats, GetMetrics, ReloadTls, GetTlsStatus, Shutdown RPCs
- `HealthServiceImpl`: Standard gRPC health Check and Watch RPCs
- `CallServiceImpl`: ListCalls, GetCall, TerminateCall, GetCallStats, WatchCalls RPCs
- `RegistrationServiceImpl`: ListRegistrations, GetRegistration, DeleteRegistration, GetRegistrationStats RPCs
- `ClusterServiceImpl`: GetClusterStatus, ListNodes, GetNodeStatus, DrainNode, WatchCluster RPCs (cluster feature)
- ClusterService maps internal NodeRole/NodeState to protobuf enums
- ClusterService aggregates health from storage, discovery, and location services
- `GrpcConfig` schema in sbc-config for server configuration
- Feature-gated behind `grpc` feature flag (ClusterService also requires `cluster` feature)
- Integrated into Runtime with graceful shutdown support
- Runtime passes ClusterManager to GrpcServer when cluster feature enabled
- Default port 9090 (alongside REST API on 8080)
- TLS/mTLS support via `ServerTlsConfig` with certificate and CA configuration
- 61 tests passing for daemon crate (with cluster feature)

**Configuration Schema** (`sbc-config/schema.rs`)

- `GrpcConfig` struct with comprehensive options:
  - `enabled`: Enable/disable gRPC server
  - `listen_addr`: Bind address (default: 0.0.0.0:9090)
  - `tls_cert_path`, `tls_key_path`, `tls_ca_path`: TLS configuration
  - `require_mtls`: Mutual TLS requirement
  - `max_connections`: Connection limit
  - `request_timeout_secs`: Request timeout
  - `enable_reflection`: gRPC reflection service

**gRPC Reflection Service** (`sbc-grpc-api`, `sbc-daemon`)

- Added `tonic-reflection` v0.14 dependency to workspace
- Build script generates file descriptor set (`sbc_descriptor.bin`) for reflection
- `FILE_DESCRIPTOR_SET` constant exported from sbc-grpc-api (feature-gated behind `reflection`)
- New `grpc-reflection` feature flag in sbc-daemon enables reflection support
- Reflection service enabled at runtime via `enable_reflection` config option
- Allows service discovery via `grpcurl -plaintext localhost:9090 list`
- Compatible with all feature combinations (grpc, cluster, grpc-reflection)

**gRPC Integration Tests** (`sbc-integration-tests`)

- New `grpc_tests` module with comprehensive test coverage
- Proto message tests: Health, Config, System, Call, Registration services
- Cluster service tests (feature-gated behind `grpc-cluster`)
- Reflection service tests verifying FILE_DESCRIPTOR_SET
- Prelude export tests ensuring all types accessible
- Service trait tests with mock Health service implementation
- Message serialization tests using prost encode/decode
- New feature flags: `grpc`, `grpc-reflection`, `grpc-cluster`
- 35 gRPC-specific tests, 82 total tests with all features enabled

#### Phase 24.38: Button Event Handlers & Custom Dialogs (Completed)

**Button Event Handlers** (`client-gui-windows/src/views/*.rs`)

- Dialer view: Dialpad digits (0-9, *, #), Call, Clear, Backspace buttons
- Call view: Mute, Hold, Transfer, Hangup, Keypad buttons, audio device selection
- Contacts view: Add, Call, Edit, Favorite, Delete buttons, search text filtering
- Settings view: Register, Unregister, Refresh Certs, Use Cert, Save, Discard buttons

**Custom Dialogs Module** (`client-gui-windows/src/dialogs/`)

- `TransferDialog`: Modal dialog for call transfer with SIP URI input
- `ContactDialog`: Add/edit contact dialog with name, SIP URI, favorite checkbox
- `PinDialog`: Masked PIN entry dialog for smart card authentication
- `DtmfDialog`: Non-modal DTMF dialpad for sending tones during active calls

**App Handler Methods** (`client-gui-windows/src/app.rs`)

- Dialer handlers: `on_dialer_digit()`, `on_dialer_call()`, `on_dialer_clear()`, `on_dialer_backspace()`
- Call handlers: `on_call_mute()`, `on_call_hold()`, `on_call_transfer()`, `on_call_hangup()`, `on_call_keypad()`
- Contact handlers: `on_contact_add()`, `on_contact_call()`, `on_contact_edit()`, `on_contact_favorite()`, `on_contact_delete()`, `on_contact_search()`
- Settings handlers: `on_settings_register()`, `on_settings_unregister()`, `on_settings_refresh_certs()`, `on_settings_use_cert()`, `on_settings_save()`, `on_settings_discard()`
- DTMF support: `show_dtmf_dialog()`, `send_dtmf()` for RFC 4733 telephone events
- Transfer support: `show_transfer_dialog()`, `transfer_call()` for RFC 3515 REFER

#### Phase 24.37: Native Windows GUI Migration (Completed)

**Migration from egui/eframe to native-windows-gui**

- Replaced egui/eframe with native-windows-gui (NWG) 1.0 for true Windows native appearance
- Removed `tray-icon` dependency in favor of NWG's built-in `TrayNotification`
- Kept `winrt-notification` for Windows toast notifications (works independently of GUI)

**Main Application Window** (`client-gui-windows/src/app.rs`)

- `nwg::Window` as main application container (420x640)
- `nwg::TabsContainer` for view navigation (Dialer, Call, Contacts, Settings)
- `nwg::StatusBar` for status messages
- `nwg::AnimationTimer` (100ms) for SIP event polling
- RefCell-based interior mutability for NWG's event-driven model
- Rc-based app sharing across event handlers

**View Implementations**

- `DialerView`: TextInput, 12 dialpad buttons, Call/Clear/Backspace actions
- `CallView`: Labels for caller/status/duration, Mute/Hold/Transfer/Hangup buttons, audio device ComboBoxes
- `ContactsView`: ListBox with search filtering, CRUD action buttons, favorite indicators
- `SettingsView`: Account form fields, certificate ListBox, Register/Unregister buttons

**System Tray** (`client-gui-windows/src/tray.rs`)

- `nwg::TrayNotification` for system tray icon
- `nwg::Menu` with popup context menu (Show, Hide, Exit)
- Event handlers for tray icon click and menu selection
- Tray icon click shows main window

**Styling** (`client-gui-windows/src/style.rs`)

- Simplified to color constants (RGB tuples) and size definitions
- Removed egui-specific styling helpers
- Windows system theming handles most visual styling

#### Phase 15: Production Hardening (Completed)

**New Crate**: `uc-telemetry`

- OpenTelemetry distributed tracing integration
  - `TelemetryConfig` with builder pattern for traces, metrics, OTLP
  - `TelemetryProvider` managing tracer and meter providers
  - `SpanContext` with W3C Trace Context (traceparent) support
  - Standard SIP/VoIP span attributes (call_id, sip_method, etc.)
  - OTLP exporter support (optional `otlp` feature)
  - Tracing crate integration (optional `tracing` feature)
  - 18 tests passing

**TLS Certificate Rotation** (`uc-transport/cert_reload.rs`)

- `ReloadableTlsAcceptor` for hot certificate reloading
  - Uses `arc-swap` for lock-free atomic acceptor swapping
  - New connections use updated certificates
  - Existing connections continue with original certificates
  - `reload()` method for programmatic reload
  - `try_reload()` for signal handler use (logs errors)
  - Reload metrics: count and timestamp tracking
  - `CertReloadStats` for monitoring
  - 7 tests passing

#### Phase 25: SCTP RFC 9260 Full Compliance - Critical Items (Completed)

**Verification Tag Validation** (`uc-transport/sctp/association.rs`)

- RFC 9260 §8.5.1 compliant verification tag validation
  - `VerificationTagError` enum with variants: `InitNonZero`, `Mismatch`, `AbortTBitMismatch`, `ShutdownCompleteTBitMismatch`
  - `validate_verification_tag()` method checks V-tag on all received packets
  - INIT must have V-tag = 0, ABORT/SHUTDOWN-COMPLETE handle T-bit flag
  - Rejects packets with incorrect V-tag (silently drops or sends ABORT)

**Cookie Security Hardening** (`uc-transport/sctp/cookie.rs`)

- RFC 9260 §5.1.3 compliant cookie authentication (CNSA 2.0)
  - HMAC-SHA384 for cookie MAC (upgraded from placeholder)
  - 48-byte cryptographically secure random secret key
  - Cookie lifespan enforcement with expiration checking
  - Stale cookie detection via timestamp validation

**ERROR Chunk Handling** (`uc-transport/sctp/association.rs`)

- RFC 9260 §3.3.10 compliant error processing
  - `process_error_chunk()` handles all 14 error cause codes
  - Error causes: InvalidStreamIdentifier, MissingMandatoryParameter, StaleCookieError, OutOfResource, UnresolvableAddress, UnrecognizedChunkType, InvalidMandatoryParameter, UnrecognizedParameters, NoUserData, CookieReceivedWhileShuttingDown, RestartWithNewAddresses, UserInitiatedAbort, ProtocolViolation, Unknown
  - Graceful degradation - non-fatal errors don't abort association

**ECN Integration** (`uc-transport/sctp/congestion.rs`)

- RFC 9260 §7.2.5 compliant Explicit Congestion Notification
  - `on_ecn_ce_received()` method in CongestionController
  - Reduces cwnd to ssthresh (less aggressive than timeout)
  - Prevents double-reduction during fast recovery
  - `process_ecne()` handles ECNE chunks and sends CWR response
  - `process_cwr()` acknowledges peer's cwnd reduction
  - 3 new ECN tests (reduction, no-double-reduce, ecn-vs-timeout)

**Per-Path Congestion Control** (`uc-transport/sctp/path.rs`)

- RFC 9260 §7.1 compliant multi-homed congestion management
  - Each `Path` has dedicated `CongestionController` instance
  - Path-specific cwnd, ssthresh, flight_size tracking
  - `RtoCalculator` per path for RTT estimation
  - `PathManager` handles path selection and failover
  - Error counting and automatic path deactivation

**Tests**: 169 tests passing (76 RFC 9260 compliance + 9 integration + 84 unit)

#### Phase 25: SCTP RFC 9260 Full Compliance - Medium Priority (Completed)

**ASCONF Chunks** (`uc-transport/sctp/chunk.rs`, `association.rs`)

- RFC 5061 compliant Address Configuration Change support
  - `AsconfChunk` with ADD-IP, DELETE-IP, SET-PRIMARY-ADDRESS parameters
  - `AsconfAckChunk` for ASCONF response with success/error codes
  - `AsconfParam` enum: AddIp, DeleteIp, SetPrimaryAddress
  - `AsconfAckParam` with success/error correlation IDs
  - Multi-homing address management infrastructure
  - Serial number tracking for ASCONF request/response correlation

**Forward TSN / Partial Reliability** (`uc-transport/sctp/chunk.rs`, `association.rs`)

- RFC 3758 compliant PR-SCTP extension support
  - `ForwardTsnChunk` with new cumulative TSN and stream info
  - `ForwardTsnStream` struct for per-stream sequence number updates
  - Enables timed reliability and limited retransmission policies
  - Stream sequence number advancement for skipped chunks

**Stream Reset / RE-CONFIG** (`uc-transport/sctp/chunk.rs`, `association.rs`)

- RFC 6525 compliant stream reconfiguration support
  - `ReConfigChunk` for reconfiguration requests/responses
  - `ReConfigParam` enum: OutgoingSsnReset, IncomingSsnReset, SsnTsnReset, AddOutgoingStreams, AddIncomingStreams, Response
  - `ReConfigResult` enum: Success, Denied, WrongSsn, AlreadyInProgress, BadSequence, InProgress
  - Request/response sequence number tracking
  - Dynamic stream addition and SSN reset

**Full INIT Parameter Validation** (`uc-transport/sctp/association.rs`)

- RFC 9260 §5.1.2 compliant INIT/INIT-ACK validation
  - `InitValidationError` enum: InvalidInitiateTag, InvalidInboundStreams, InvalidOutboundStreams
  - Validates Initiate Tag MUST NOT be 0
  - Validates Number of Inbound/Outbound Streams MUST NOT be 0
  - Warns if A-RWND below minimum 1500 bytes
  - Applied to both `process_init()` and `process_init_ack()`

**Duplicate TSN Detection** (`uc-transport/sctp/association.rs`)

- RFC 9260 §6.2 compliant duplicate tracking
  - `received_tsns: HashSet<u32>` for gap tracking
  - `duplicate_tsns: Vec<u32>` for SACK duplicate reports
  - Duplicate TSNs reported in next SACK
  - Prevents replay attacks and handles network duplicates

**Immediate Flag Handling** (`uc-transport/sctp/association.rs`)

- RFC 9260 §6.8 compliant I-bit processing
  - `sack_immediately: bool` flag set on I-bit receipt
  - Triggers immediate SACK generation without delay
  - Supports low-latency signaling applications

**Multi-homing Infrastructure** (`uc-transport/sctp/association.rs`)

- RFC 9260 compliant multi-address support
  - `local_addresses: HashSet<SocketAddr>` for local addresses
  - `peer_addresses: HashSet<SocketAddr>` for peer addresses
  - ASCONF serial number tracking for dynamic updates
  - RE-CONFIG sequence number management

#### Phase 25: SCTP RFC 9260 Full Compliance - Lower Priority (Completed)

**PAD Chunk Support** (`uc-transport/sctp/chunk.rs`)

- RFC 4820 / RFC 9260 §3.3.14 compliant padding chunk
  - `PadChunk` struct for PMTU probing
  - `new(size)` and `from_bytes(padding)` constructors
  - `chunk_size()` helper for total size calculation
  - Encode/decode with proper 4-byte alignment

**AUTH Chunk Support** (`uc-transport/sctp/chunk.rs`)

- RFC 4895 compliant SCTP authentication chunk
  - `AuthChunk` struct with shared key ID, HMAC ID, and HMAC value
  - `HmacId` enum: Reserved, Sha1 (20 bytes), Sha256 (32 bytes)
  - `hmac_algorithm()` and `hmac_length()` helpers
  - Encode/decode roundtrip verified

**SACK Bundling Optimization** (`uc-transport/sctp/association.rs`)

- RFC 9260 §6.2 compliant delayed/bundled SACK
  - `on_data_received()` tracks DATA chunks since last SACK
  - `should_send_sack()` checks timer, every-other-DATA rule, and I-bit
  - `try_bundle_sack()` for bundling SACK with outgoing DATA
  - T4-sack timer (200ms) for delayed SACK generation
  - Immediate SACK on second DATA chunk per RFC requirement

**Heartbeat Bundling** (`uc-transport/sctp/association.rs`)

- RFC 9260 §8.3 compliant heartbeat optimization
  - `should_send_heartbeat()` checks idle paths and timer
  - `restart_heartbeat_timer()` tracks last data sent time
  - Heartbeat bundling with DATA chunks reduces overhead

**Path MTU Discovery** (`uc-transport/sctp/association.rs`)

- RFC 9260 §8.4 compliant PMTU probing
  - `path_mtu()` returns current discovered MTU
  - `start_pmtu_probe()` sends PAD chunks to probe larger MTU
  - `on_pmtu_probe_success()` updates MTU on successful probe
  - `on_pmtu_probe_failure()` handles ICMP Packet Too Big
  - Configurable PMTU min (576 IPv4 / 1280 IPv6) and max bounds

**T2-Shutdown Timer** (`uc-transport/sctp/timer.rs`)

- RFC 9260 §9.2 compliant shutdown retransmission timer
  - Already implemented as T2-shutdown in TimerManager
  - Handles SHUTDOWN-ACK retransmission timing
  - Proper state machine integration

**Tests**: 240 unit tests + 76 RFC compliance tests + 9 integration tests

#### Phase 22: High Availability - Storage Backends (Completed)

**Redis Backend** (`uc-storage/redis.rs`)

- Full `StorageBackend` implementation with bb8 connection pooling
  - All trait methods: get, set, delete, keys, increment
  - Extended methods: exists, set_nx, mget, mset, mdelete, ttl, expire, persist
  - Connection pool configuration (max size, idle timeout)
  - Health check via PING command
  - 20 tests (11 require running Redis server)

**PostgreSQL Backend** (`uc-storage/postgres.rs`)

- Full `StorageBackend` implementation with sqlx
  - Auto-migration: creates `kv_store` and `kv_counters` tables
  - TTL via `expires_at` TIMESTAMPTZ column
  - Pattern matching via `glob_to_like()` conversion
  - Connection pool configuration via `PgPoolOptions`
  - Health check via connection acquisition
  - 21 tests (11 require running PostgreSQL server)

**DNS-based Service Discovery** (`uc-discovery/dns.rs`)

- `DnsDiscovery` provider using hickory-resolver
  - SRV record lookup with address resolution
  - A/AAAA record lookup for simple discovery
  - `sort_peers()` for priority/weight ordering
  - `select_weighted_peer()` per RFC 2782
  - Health check via localhost resolution
  - Integration with `uc-dns` crate
  - 8 tests (2 require network)

**Kubernetes Service Discovery** (`uc-discovery/kubernetes.rs`)

- `KubernetesDiscovery` provider using kube-rs
  - In-cluster and kubeconfig client initialization
  - Kubernetes Endpoints API for service discovery
  - Named port and numeric port resolution
  - Metadata enrichment (pod name, node name, namespace, service)
  - Ready/not-ready endpoint distinction with priority weighting
  - Health check via namespace list API
  - 7 unit tests + integration tests (require K8s cluster)

**Registrar Storage Integration** (`proto-registrar`)

- `StorableBinding` DTO for serializing SIP bindings
  - Converts `std::time::Instant` to Unix timestamps
  - Full round-trip support with `to_binding()` conversion
  - Serializable binding state for external storage
- `AsyncLocationService` cache-aside wrapper
  - Wraps synchronous `LocationService` for async storage access
  - Cache-first reads with storage fallback
  - Write-through to storage with TTL (expires + 60s buffer)
  - Key format: `sip:binding:{aor}:{binding_key}`
  - `sync_cache()` for cache warming from storage
  - Health check via storage backend ping
  - Storage feature flag (`storage`) for optional dependency
  - 6 tests for StorableBinding + AsyncLocationService

**Cluster Integration Tests** (`sbc-integration-tests`)

- Comprehensive integration test suite for clustering infrastructure
  - Storage tests: basic operations, TTL, keys pattern, increment, health check
  - Discovery tests: static discovery, empty peers, health check, peer metadata
  - Membership tests: creation, add/remove node, get node, view version
  - Registrar tests: AsyncLocationService CRUD, cache reload, health check
  - End-to-end tests: cluster formation, registration flow, shared storage
  - 23 integration tests total
  - Feature flags: `cluster`, `redis`, `postgres`

**Dependencies Added**

- `arc-swap` 1.7: Lock-free atomic pointer swapping
- `chrono` 0.4: Timestamp handling for PostgreSQL TTL
- `bb8` 0.8: Connection pooling for Redis
- `bb8-redis` 0.18: Redis backend for bb8
- `redis` 0.27: Redis client
- `sqlx` 0.8: PostgreSQL async driver

#### Phase 24: SIP Soft Client (In Progress)

**New Crates** (`crates/client/`)

- `client-types`: Shared types for SIP soft client
  - `CallState` enum with full call lifecycle (Idle → Dialing → Ringing → Connected → Terminated)
  - `CallInfo` and `CallHistoryEntry` for call tracking and persistence
  - `CallFailureReason` and `CallEndReason` for detailed call disposition
  - `SipAccount` with smart card certificate configuration (NO password fields)
  - `CertificateConfig` for smart card (CAC/PIV) certificate selection
  - `CertificateSelectionMode`: PromptUser, SpecificCertificate, AutoSelect
  - `CertificateInfo` for certificate details (thumbprint, subject, issuer, validity)
  - `RegistrationState` with smart card states (WaitingForPin, SmartCardNotPresent, CertificateInvalid)
  - `TransportPreference::TlsOnly` (CNSA 2.0 - no UDP/TCP fallback)
  - `AudioConfig` with device selection and jitter buffer settings
  - `AudioDevice` and `AudioStatistics` for audio monitoring
  - `CodecPreference` enum: Opus, G722, G711Ulaw, G711Alaw
  - `Contact` and `PhoneNumber` types for contact management
  - `ClientError` and `ClientResult` error handling

- `client-audio`: Audio pipeline skeleton (CPAL integration planned)
  - `AudioError` and `AudioResult` types

- `client-sip-ua`: SIP User Agent implementation
  - `SipUaError` with smart card error types (SmartCardNotPresent, CertificateError)
  - `SipUaResult` type
  - `RegistrationAgent` for SIP REGISTER transactions
    - State management: Unregistered → Registering → Registered
    - Handles 200 OK, 401/407 rejection (mTLS only), 403, 423 responses
    - Registration refresh before expiry
    - `RegistrationEvent` for state changes and request sending
  - `CallAgent` for INVITE/BYE/CANCEL/ACK transactions
    - Outbound call flow: make_call → Dialing → Ringing → Connected
    - Hangup: CANCEL for pending calls, BYE for connected
    - SDP offer/answer event emission
    - Response handling for 1xx, 2xx, 3xx, 4xx-6xx status codes
    - Proper ACK generation for all final responses
    - `CallEvent` for state changes, SDP handling, request sending
  - `IceHandler` for ICE candidate gathering
    - Host, server-reflexive (STUN), and relay (TURN) candidates
    - SDP candidate formatting using `Candidate::to_sdp()`
    - SDP candidate parsing using `Candidate::from_sdp()`
    - ICE role handling (controlling/controlled)
    - `IceEvent` for state changes, candidates, connectivity
  - `DtlsHandler` for DTLS handshake
    - SRTP key derivation via DTLS-SRTP
    - Certificate fingerprint handling for SDP
    - Support for client and server roles
    - `DtlsEvent` for state changes, handshake completion
  - `MediaSession` coordinated secure media pipeline
    - Orchestrates ICE + DTLS + SRTP setup
    - `MediaSessionState`: New, Gathering, Connecting, Securing, Active, Closing, Closed, Failed
    - RtpPacket encryption via `SrtpProtect`
    - RtpPacket decryption via `SrtpUnprotect`
    - UDP socket management for media
    - `MediaSessionEvent` for state changes, candidates, credentials, ready notification

- `client-core`: Application core (Phase 24.4 Complete)
  - `settings.rs`: TOML-based settings persistence
    - `Settings`, `GeneralSettings`, `NetworkSettings`, `UiSettings` structs
    - `SettingsManager` with atomic save (temp file + rename)
    - Platform-specific paths via `directories` crate
    - Account management with set/get/remove operations
    - 6 tests passing
  - `contact_manager.rs`: JSON-based contact and call history storage
    - `ContactStore` with HashMap-based contact storage
    - `ContactManager` with CRUD operations
    - Contact search by name, phone number, or SIP URI
    - Partial phone number matching (suffix matching)
    - Call history with automatic trimming (max 1000 entries)
    - 8 tests passing
  - `call_manager.rs`: Call coordination between SIP UA and media
    - `CallManager` bridging CallAgent, MediaSession, and ContactManager
    - make_call/hangup with proper state tracking
    - SDP offer generation with ICE credentials
    - ICE credential parsing from SDP answers
    - Call history integration
    - Mute toggle support
    - 5 tests passing
  - `app.rs`: Main application coordinator
    - `ClientApp` managing registration, calls, settings, contacts
    - `AppState`: Starting, Ready, Registering, Registered, InCall, ShuttingDown
    - `AppEvent`: RegistrationStateChanged, CallStateChanged, IncomingCall, CallEnded, Error
    - Account registration via RegistrationAgent
    - Event broadcasting to GUI
    - Graceful shutdown with state persistence
  - `AppError` and `AppResult` types

- `client-gui`: Windows GUI implementation (Phase 24.5 Complete)
  - Main window with dark theme and navigation bar (Dialer, Call, Contacts, Settings)
  - `app.rs`: Main GUI application coordinator
    - `SipClientApp` implementing `eframe::App`
    - `ActiveView` enum for navigation state
    - Event-driven architecture connecting to client-core
    - Registration status indicator in navigation bar
    - Error dialog for user notifications
  - `views/dialer.rs`: Phone dialer view
    - Number pad with digits 0-9, *, #
    - URI input field with backspace and clear
    - Auto-formatting for sips: URIs
    - `DialerAction::Call(String)` for call initiation
  - `views/call.rs`: Active call view
    - Duration timer with mm:ss display
    - Remote party info display
    - Mute/Hold/Hangup button controls
    - `CallAction` enum: Hangup, Mute, Hold
    - Visual call state feedback
  - `views/contacts.rs`: Contacts list view
    - Search filtering by name or SIP URI
    - Favorites section with star indicators
    - Avatar initials display
    - Context menu with call/edit/delete options
    - `ContactsAction` enum: Call, Edit, Delete
  - `views/settings.rs`: Settings view
    - Tabbed interface: Account, Audio, General, About
    - Account configuration with smart card info
    - Audio device selection (input/output)
    - General settings (startup behavior, audio preferences)
    - About tab with version info
    - `SettingsAction` enum: Save, Register, Unregister
  - `tray.rs`: System tray integration
    - `SystemTray` with tray-icon crate
    - Menu items: Show window, Exit
    - `TrayAction` enum for event handling
    - Icon generation for tray display
  - `notifications.rs`: Windows toast notifications (Phase 24.6)
    - `NotificationManager` for toast notifications
    - `NotificationType` enum: IncomingCall, MissedCall, CallEnded, Error, RegistrationChanged
    - Uses `winrt-notification` on Windows
    - Integrated with app event handling

- `client-core`: Certificate store and security (Phase 24.6)
  - `cert_store.rs`: Certificate store access
    - `CertificateStore` for Windows Certificate Store
    - `CertStoreError` error types
    - Auto-select prefers ECDSA P-384 (CNSA 2.0)
    - Find by thumbprint, list, refresh operations
    - Stub data for cross-platform development
    - 8 tests for certificate operations

- `client-types`: Sensitive data types (Phase 24.6)
  - `sensitive.rs`: Memory-safe credential storage
    - `SmartCardPin` with zeroize-on-drop
    - `SessionToken` for SRTP/session secrets
    - `SrtpKeyMaterial` for SRTP master keys
    - `SensitiveString` for general sensitive data
    - All types implement Debug with [REDACTED]
    - 7 tests for sensitive types

**Phase 24.7: Deployment & Packaging**

- `crates/client/installer/` directory for Windows packaging
  - `usg-sip-client.wxs` - WiX v4.x MSI installer configuration
    - Program Files installation with proper permissions
    - Start Menu and Desktop shortcuts
    - Registry entries for uninstall
    - SIP/SIPS URI handler registration for click-to-call
    - Upgrade support via UpgradeCode
  - `build-installer.ps1` - PowerShell build script
    - Debug and Release build modes
    - CNSA 2.0 compliant code signing (SHA-384)
    - MSI creation via WiX Toolset
    - Portable ZIP package creation
  - `resources/license.rtf` - License agreement for installer
  - `resources/default-settings.toml` - Default configuration
  - `README.md` - Installer documentation

- `crates/client/client-gui/` Windows integration
  - `app.manifest` - Windows application manifest
    - UAC settings (asInvoker - no elevation required)
    - DPI awareness (Per-Monitor V2)
    - Visual styles (Common Controls 6)
    - Windows version compatibility (Windows 7+)
  - `build.rs` - Build script for Windows resources
    - Version info resource generation
    - Manifest embedding
    - Icon embedding support

**CNSA 2.0 Compliance Documentation**

- `CNSA_COMPLIANCE.md` in crates/client/
  - Algorithm restrictions (AES-256, P-384, SHA-384)
  - Crate-by-crate compliance status
  - Smart card authentication requirements
  - Key management practices

**Phase 24.8: Audio Pipeline**

- `client-audio` crate fully implemented
  - `device.rs`: Audio device enumeration and management (CPAL 0.17)
    - Cross-platform input/output device listing via `DeviceManager`
    - Device selection by name with fallback to default
    - Stream configuration for 8/16/48 kHz sample rates
    - Deprecated CPAL API workarounds
  - `jitter_buffer.rs`: Adaptive jitter buffer for RTP reordering
    - BTreeMap-based packet ordering by sequence number
    - `BufferedPacket` with sequence, timestamp, payload type, and data
    - Adaptive depth adjustment (40-200ms min/max)
    - Packet loss detection with `JitterBufferResult::Lost`
    - Jitter calculation per RFC 3550
    - `JitterBufferStats` for monitoring
  - `stream.rs`: CPAL audio capture/playback streams
    - `CaptureStream` for microphone input
    - `PlaybackStream` for speaker output
    - Ring buffer-based producer/consumer (ringbuf 0.4)
    - Support for i16 and f32 sample formats
    - Automatic mono mixdown from stereo
    - Non-blocking read/write operations
  - `codec.rs`: Codec encode/decode pipeline
    - `CodecPipeline` wrapper for G.711, G.722, Opus
    - Codec negotiation via `negotiate_codec()`
    - Payload type mapping and SDP capability generation
    - PLC (packet loss concealment) via silence generation
  - `rtp_handler.rs`: RTP packet send/receive
    - `RtpTransmitter` with sequence number and timestamp management
    - `RtpReceiver` with jitter buffer integration
    - SRTP encryption via `SrtpProtect` wrapper
    - SRTP decryption via `SrtpUnprotect` wrapper
    - Separate TX/RX contexts (different SSRCs and directions)
    - `RtpStats` for packet and byte counting
  - `pipeline.rs`: Main audio pipeline coordinator
    - `AudioPipeline` orchestrating full audio path
    - Capture → Encode → RTP TX / RTP RX → Decode → Playback
    - `PipelineConfig` for codec, port, SRTP keys, mute settings
    - `PipelineState`: Stopped, Starting, Running, Stopping
    - SRTP context setup with `SrtpKeyMaterial`
    - Mute control and pipeline statistics aggregation

**Phase 24.9: Audio Integration**

- `client-core` audio session management
  - `audio_session.rs`: Bridge between MediaSession and AudioPipeline
    - `AudioSession` coordinates SRTP keys with audio pipeline
    - `AudioSessionConfig` for flexible configuration
    - `AudioSessionConfigBuilder` for fluent API
    - 20ms audio processing loop via `tokio::time::interval`
    - Proper tick behavior (`MissedTickBehavior::Skip`)
    - Statistics reporting every 5 seconds
    - `AudioSessionEvent`: Started, Stopped, StatsUpdate, Error
  - `CallManager` audio integration
    - Audio session starts on `CallState::Connected`
    - Audio session stops on `CallState::Terminated`
    - `toggle_mute()` propagates to audio session
    - `audio_stats()` for real-time pipeline statistics
    - `set_preferred_codec()` for codec selection
  - 4 new tests for AudioSession

**Phase 24.10: Windows CryptoAPI Integration**

- `client-core` certificate store implementation
  - `cert_store.rs`: Full Windows CryptoAPI integration
    - `CertificateStore` for managing certificates from Windows Certificate Store
    - `CertificateInfo` with subject, issuer, validity dates, thumbprint, key algorithm
    - `CertOpenStore` for MY (Personal) certificate store access
    - `CertEnumCertificatesInStore` for certificate enumeration
    - `CertGetNameStringW` / `CertNameToStrW` for name extraction
    - `CertGetCertificateContextProperty` for smart card detection
    - `CertVerifyTimeValidity` for validity checking
    - EC curve OID parsing (P-256, P-384, P-521 detection)
    - Smart card reader detection via `CERT_KEY_PROV_INFO_PROP_ID`
    - CNSA 2.0 preference: prioritizes P-384 certificates
  - Cross-platform support
    - Full Windows implementation with `#[cfg(windows)]`
    - Stub certificate data for non-Windows platforms (development/testing)
    - `list_smart_card_readers()` returns detected readers on Windows
  - 7 tests for certificate store functionality

**Phase 24.11: Certificate Selection UI**

- `client-gui` security settings implementation
  - `settings.rs`: New Security tab in Settings view
    - Smart card reader detection and display
    - Certificate list with detailed information
    - Key algorithm badges (P-384 green, P-256 yellow, RSA red)
    - Smart card indicator for certificates on hardware tokens
    - Validity status indicators (valid/expired)
  - Certificate selection functionality
    - Manual certificate selection by thumbprint
    - Auto-select mode toggle (prefers ECDSA P-384)
    - Refresh certificates button with loading spinner
  - Certificate information display
    - Subject CN and issuer CN
    - Validity period (not before/not after)
    - Reader name for smart card certificates
- `client-core` certificate store updates
  - `list_smart_card_readers()` method for reader enumeration
- `app.rs` integration
  - `RefreshCertificates` and `SelectCertificate` actions
  - Real-time certificate loading from CertificateStore
  - Error handling with status message display

**Phase 24.12: Certificate Authentication Integration**

- `client-core` certificate export functionality
  - `cert_store.rs`: Certificate chain export methods
    - `get_certificate_chain()` retrieves DER-encoded certificates
    - `has_private_key()` verifies private key availability
    - Windows: extracts raw bytes from CERT_CONTEXT
    - Non-Windows: stub certificate for testing
  - `app.rs`: Certificate authentication support
    - `set_client_certificate()` for mTLS configuration
    - `client_certificate_thumbprint()` accessor
    - `has_client_certificate()` check
    - Certificate chain passed to CallManager
- `client-gui` certificate usage
  - `settings.rs`: UseCertificate action
    - "Use Selected Certificate" button
    - Private key verification before use
    - Status message feedback
  - `app.rs`: Certificate configuration flow
    - Pending certificate storage for delayed init
    - Certificate chain retrieval and validation

**Phase 24.13: PIN Entry UI**

- `client-gui` PIN dialog implementation
  - `app.rs`: Modal PIN dialog for smart card authentication
    - Masked password input field
    - Lock icon with clear visual styling
    - PIN attempt counter with lockout warning (max 3 attempts)
    - Enter key submission support
    - Focus management for keyboard-first input
    - Cancel button for user abort
  - `PinOperation` enum for tracking PIN context
    - `UseCertificate { thumbprint }` - certificate selection
    - `Register { account_id }` - SIP registration signing
    - `SignCall { call_id }` - DTLS call establishment
  - PIN dialog state management
    - `show_pin_dialog`, `pin_input`, `pin_error` fields
    - `pin_operation` for operation context
    - `pin_attempts` for retry tracking
  - Methods: `show_pin_dialog_for()`, `submit_pin()`, `cancel_pin()`, `use_certificate_with_pin()`
- `client-gui` Settings integration
  - `settings.rs`: `SettingsAction::PinRequired { thumbprint }` variant
- `client-core` async event support
  - `app.rs`: PIN-related AppEvent variants
    - `PinRequired { operation, thumbprint }` - trigger PIN dialog
    - `PinCompleted { success, error }` - report PIN result
  - `PinOperationType` enum: CertificateSelection, Registration, CallEstablishment
  - Exported in `lib.rs` for GUI access
- Integration with CertStoreError
  - Automatic PIN dialog on `CertStoreError::PinRequired`
  - Handles `CertStoreError::PinIncorrect` with error display
  - Smart card not present detection via `CertStoreError::SmartCardNotPresent`

**Phase 24.14: SIP Transport Layer**

- `client-core/sip_transport.rs` - SIP over TLS transport implementation
  - `SipTransport` struct for managing TLS connections
    - Connection pooling by peer SocketAddr
    - Automatic reconnection on connection loss
    - TLS 1.3 only (CNSA 2.0 compliance)
    - `send_request()` for sending SIP requests
    - `shutdown()` for graceful cleanup
  - `TlsConnection` for individual connection management
    - Async send/receive using tokio-rustls
    - BytesMut buffer for message reassembly
    - SIP message framing with Content-Length
  - `TransportEvent` enum for event-driven architecture
    - `ResponseReceived { response, source }` - incoming SIP response
    - `RequestReceived { request, source }` - incoming SIP request
    - `Connected { peer }` - TLS connection established
    - `Disconnected { peer, reason }` - connection lost
    - `Error { message }` - transport-level error
  - `InsecureCertVerifier` for development
    - Accepts all certificates during development
    - Production requires proper CA validation
  - Helper functions: `find_header_end()`, `extract_content_length()`
- `client-core/app.rs` - Transport integration
  - `sip_transport` and `transport_event_rx` fields
  - `poll_events()` for event-driven processing
  - `handle_transport_event()` for response routing
  - `handle_registration_event()` wired to transport
- Unit tests: 14 new tests for transport functionality
  - Header parsing tests
  - Content-Length extraction (standard and compact forms)
  - Transport creation and shutdown
  - Event serialization

**Phase 24.15: Call Signaling Integration**

- `client-core/call_manager.rs` - Call signaling wiring
  - `call_event_rx` field to receive CallAgent events
  - `poll_call_events()` to collect pending call events
  - `handle_sip_response()` for routing responses to CallAgent
  - `handle_sip_request()` for routing incoming requests
  - `handle_incoming_invite()`, `handle_incoming_bye()`, `handle_incoming_cancel()`
  - `find_call_by_sip_id()` for SIP Call-ID to app call ID mapping
- `client-core/app.rs` - Call event routing
  - `handle_call_agent_event()` for processing CallAgent events
  - Routes `SendRequest` events to SipTransport
  - CSeq-based response routing (REGISTER vs INVITE/BYE/CANCEL)
  - Incoming request routing to CallManager
- `client-sip-ua/call_agent.rs` - SIP Call-ID lookup
  - `find_call_by_sip_id()` method for call correlation
- Full call signaling path:
  - Outbound: CallAgent → CallEvent::SendRequest → SipTransport
  - Inbound: SipTransport → TransportEvent → CallManager → CallAgent

**Phase 24.16: Production Certificate Validation & mTLS**

- `client-core/sip_transport.rs` - Certificate verification and mTLS
  - `CertVerificationMode` enum with three modes:
    - `Insecure` - Accept all certificates (development only, with warnings)
    - `System` - Use OS trusted CA store (default for production)
    - `Custom` - Use user-provided CA certificates
  - `load_system_root_certs()` - Platform-specific CA loading
    - Windows: Windows Certificate Store (ROOT store)
    - macOS: Keychain
    - Linux: /etc/ssl/certs via rustls-native-certs
    - Graceful handling of partial load errors
  - `load_custom_root_certs()` - Custom CA certificate loading
    - Validates at least one cert is successfully added
  - `ClientCertResolver` for mTLS client authentication
    - Implements `ResolvesClientCert` trait
    - Provides certificate chain during TLS handshake
  - `TransportConfig` for builder-pattern configuration
    - `with_verification_mode()` - set verification mode
    - `with_client_certificate()` - configure client cert and optional private key
  - `SipTransport` updates:
    - `with_config()` - create transport with custom config
    - `set_verification_mode()` - change mode at runtime
    - `set_client_certificate()` - configure mTLS credentials
    - Hot-reload: closes existing connections on config change
- `client-core/app.rs` - ClientApp integration
  - `set_client_certificate()` - configure cert chain for DTLS
  - `set_client_certificate_with_key()` - full mTLS with private key
  - `set_verification_mode()` - change transport verification
  - `set_trusted_ca_certs()` - configure custom CAs
- `client-core/lib.rs` - Export new types
  - `CertVerificationMode`, `TransportConfig` exported for external use
- Unit tests: 10 new tests
  - Verification mode default and debug
  - Config builder pattern
  - Transport with insecure/system modes
  - Runtime verification mode change
  - System root cert loading
  - Custom root cert validation

**Phase 24.17: Response Sending for Incoming Calls**

- `client-core/sip_transport.rs` - Response sending capability
  - `send_response()` - Send SIP responses over existing TLS connections
  - `build_response_from_request()` - RFC 3261 §8.2.6 compliant response building
    - Copy Via headers (all, in order)
    - Copy From header unchanged
    - Copy To header with optional tag
    - Copy Call-ID and CSeq headers
    - Add Content-Length: 0 if no body
  - `generate_tag()` - Unique dialog tag generation
- `client-core/call_manager.rs` - Incoming call handling
  - `IncomingCallInfo` struct for tracking pending incoming calls
  - `handle_incoming_invite_from()` - Process incoming INVITE with source address
    - Automatic 100 Trying response (per RFC 3261 §8.2.6)
    - Automatic 180 Ringing response with To-tag
    - 486 Busy Here when already in a call
  - `accept_incoming_call()` - Accept with 200 OK and SDP answer
  - `reject_incoming_call()` - Reject with 486 Busy or 603 Decline
  - `has_incoming_call()` and `incoming_calls()` accessors
  - Helper functions: `parse_from_header()`, `extract_username_from_sip_uri()`
- `client-core/app.rs` - Transport integration
  - Handle `CallManagerEvent::SendResponse` to forward responses to transport
- `client-types/call.rs` - New end reason
  - `CallEndReason::LocalReject` for rejected incoming calls
- Unit tests: 11 new tests (66 total in client-core)

**Phase 24.18: Incoming Call UI**

- `client-gui/src/views/call.rs` - New call actions
  - `CallAction::Accept { call_id }` - Accept incoming call
  - `CallAction::Reject { call_id }` - Reject incoming call
- `client-gui/src/app.rs` - Incoming call dialog
  - `IncomingCallAlert` struct for tracking pending calls
  - `render_incoming_call_dialog()` - Modal dialog with caller info
  - Green Accept button and Red Reject button
  - Dialog shows on `AppEvent::IncomingCall`
  - Dialog clears on `AppEvent::CallEnded`
  - Handle Accept/Reject in `handle_call_action()`
- `client-core/app.rs` - ClientApp methods
  - `accept_incoming_call()` - Accept and transition to InCall
  - `reject_incoming_call()` - Reject with 486 Busy Here

**Phase 24.19: Full End-to-End Call Testing**

- `client-integration-tests/src/test_utils.rs` - Enhanced mock server
  - `create_invite_request()` - Generate INVITE requests for testing
  - `basic_sdp_offer()` - Generate test SDP offers with ICE/DTLS
  - `invite_100_trying()` - Generate 100 Trying responses
  - `invite_486_busy()` - Generate 486 Busy Here responses
  - `invite_603_decline()` - Generate 603 Decline responses
  - `create_bye_request()` - Generate BYE requests for call termination
  - `bye_200_ok()` - Generate 200 OK for BYE
  - `send_incoming_invite()` - Helper to simulate incoming calls
  - `generate_test_id()` - Unique ID generation for test branches/tags
- `client-integration-tests/src/call_flow_tests.rs` - Incoming call tests
  - `incoming_call_tests` module with 6 new tests:
    - `test_handle_incoming_invite` - INVITE handling with provisional responses
    - `test_accept_incoming_call` - Call acceptance with 200 OK
    - `test_reject_incoming_call` - Call rejection with 486 Busy
    - `test_accept_nonexistent_call_fails` - Error handling
    - `test_reject_nonexistent_call_fails` - Error handling
    - `test_incoming_calls_list` - Incoming call tracking
  - `mock_server_invite_tests` module with 7 tests:
    - Tests for INVITE, SDP, 100/486/603 responses, BYE
  - Helper function `parse_invite()` for parsing SIP messages
- `client-core/src/lib.rs` - Export `IncomingCallInfo` for tests
- Total: 54 integration tests passing

**Phase 24.20: Audio Pipeline Activation**

- `client-sip-ua/src/media_session.rs` - New accessors for audio integration
  - `remote_addr()` - Get remote media address after ICE establishment
  - `local_addr()` - Get local media address
  - `is_ready()` - Check if session is Active with SRTP ready
  - `srtp_contexts()` - Get outbound/inbound SRTP context references
- `client-core/src/call_manager.rs` - Improved audio lifecycle
  - Use real remote address from MediaSession when starting audio
  - Check `session.is_ready()` before extracting remote address
  - Log warning if media not ready (fallback to local address)
  - Audio starts on `CallState::Connected`, stops on `CallState::Terminated`
- New unit tests for MediaSession accessors (22 tests in client-sip-ua)

**Phase 24.21: GUI Certificate Verification Mode**

- `client-types/src/account.rs` - New `ServerCertVerificationMode` type
  - `System` (default) - Use OS trusted CA store
  - `Custom { ca_file_path }` - Use custom CA certificate file (PEM)
  - `Insecure` - Accept all certificates (DEVELOPMENT ONLY)
  - Serializable with serde for settings persistence
  - Helper methods: `label()`, `is_insecure()`, `custom_ca_path()`, `all_modes()`
- `client-core/src/settings.rs` - Added `server_cert_verification` to `NetworkSettings`
  - Persisted in settings.toml
  - Defaults to System (OS CA store)
- `client-gui/src/views/settings.rs` - Security tab UI enhancements
  - Verification mode dropdown (System/Custom/Insecure)
  - Custom CA file path input with Browse button
  - Insecure mode confirmation dialog with security warning
  - Visual warning banner when insecure mode is active
- `client-gui/src/app.rs` - New actions and handlers
  - `SetVerificationMode` - Apply verification mode change
  - `BrowseForCaFile` - Trigger file browser
  - `ConfirmInsecureMode` - User confirmation for insecure mode
- Total: 94 tests passing (28 client-types, 66 client-core)

#### Phase 24.22: Hold/Resume

- `client-sip-ua/src/call_agent.rs` - SIP re-INVITE for hold/resume
  - `hold_call()` - Put call on hold via re-INVITE with `a=sendonly` SDP
  - `resume_call()` - Resume held call via re-INVITE with `a=sendrecv` SDP
  - `send_reinvite()` - Shared helper for building and sending re-INVITE
  - `build_reinvite_request_static()` - Constructs re-INVITE SIP request
  - ClientInviteTransaction for tracking re-INVITE responses
- `client-core/src/call_manager.rs` - High-level hold/resume API
  - `hold_call()` - Generates hold SDP, sends re-INVITE, pauses audio
  - `resume_call()` - Generates resume SDP, sends re-INVITE, restores audio
  - `toggle_hold()` - Switches between Connected and OnHold states
  - `generate_hold_sdp()` / `generate_resume_sdp()` - SDP direction helpers
  - `generate_sdp_with_direction()` - Common SDP generation with configurable direction
- `client-core/src/app.rs` - Expose hold toggle to GUI
  - `toggle_hold()` - Returns true if now on hold, false if resumed
- `client-gui/src/app.rs` - Handle Hold action from UI
  - CallAction::Hold handler calls toggle_hold() and displays status
- Total: 88 tests passing (22 client-sip-ua, 66 client-core)

#### Phase 24.23: Future Enhancements (Hold UI, Multi-Call, MOH)

- `client-gui/src/views/call.rs` - Visual hold indicator
  - Prominent orange hold banner with pause icon (⏸) and "CALL ON HOLD" text
  - Orange duration text styling when on hold
  - `CallAction::SwitchTo { call_id }` for multi-call switching
- `client-types/src/call.rs` - Multi-call state tracking
  - `CallFocus` enum: Active, Held, Ringing
  - Exported from lib.rs for use across crates
- `client-core/src/call_manager.rs` - Multiple held calls support
  - Replace `active_call_id` with `focused_call_id` + `active_calls: Vec<String>`
  - `max_concurrent_calls` configuration (default: 2 for call waiting)
  - `switch_to_call()` - Hold current, resume target call
  - `all_call_ids()` / `all_call_info()` - Accessors for all active calls
  - Auto-hold current call when making/accepting second call
  - `hold_call_by_id()` / `resume_call_by_id()` - Direct call manipulation
  - MOH activation on hold, deactivation on resume
- `client-gui/src/app.rs` - Multi-call UI
  - `all_calls: Vec<CallInfo>` tracking for GUI state
  - `render_call_tabs()` - Tabs showing all active calls
  - Tab colors: green=focused, orange=held
  - Click to switch between calls
  - `SwitchTo` handler calling `switch_to_call()`
- `client-audio/src/file_source.rs` - NEW file for MOH audio
  - `FileAudioSource` for WAV file loading
  - Automatic mono conversion from stereo
  - Linear resampling to target sample rate
  - Continuous looping playback for MOH
  - 8 tests for file source operations
- `client-audio/src/pipeline.rs` - MOH integration
  - `moh_source: Option<FileAudioSource>` field
  - `moh_active: AtomicBool` for hold state
  - `set_moh_active()` / `is_moh_active()` / `has_moh()` accessors
  - `process_moh_frame()` - Send MOH audio instead of microphone
  - MOH loaded during pipeline start if configured
- `client-core/src/audio_session.rs` - MOH control
  - `moh_file_path` in AudioSessionConfig
  - `set_moh_active()` / `is_moh_active()` / `has_moh()` async methods
  - Audio processing loop uses MOH when active instead of capture
- `client-types/src/audio.rs` - MOH configuration
  - `moh_file_path: Option<String>` in AudioConfig (serde-serializable)
  - User-configurable MOH file path

#### Phase 24.24: Audio Ringtone & Auto-Answer

- `client-audio/src/ringtone.rs` - NEW file for ringtone playback
  - `RingtonePlayer` struct for incoming call audio
  - WAV file loading via `FileAudioSource` with resampling
  - Default dual-tone generator (440Hz + 480Hz, standard phone ring)
  - Ring buffer-based audio streaming to output device
  - Configurable ring device (separate from speaker output)
  - `start()` / `stop()` / `process_frame()` for playback control
  - Volume control and device selection
  - 4 tests for ringtone operations
- `client-audio/src/device.rs` - Ring device support
  - `get_output_device_by_name()` for ring device selection
- `client-types/src/audio.rs` - Ringtone configuration
  - `ringtone_file_path: Option<String>` in AudioConfig
- `client-core/src/settings.rs` - Auto-answer settings
  - `auto_answer_enabled: bool` in GeneralSettings
  - `auto_answer_delay_secs: u32` with default of 3 seconds
- `client-gui/src/app.rs` - Ringtone and auto-answer integration
  - `RingtonePlayer` field in SipClientApp
  - `auto_answer_timer: Option<(String, Instant)>` for delayed answer
  - `start_ringtone()` / `stop_ringtone()` / `check_auto_answer()` methods
  - `process_auto_answer()` called in update loop
  - Ringtone starts on IncomingCall event
  - Ringtone stops on Accept/Reject/CallEnded
- `client-gui/src/views/settings.rs` - Ringtone and auto-answer UI
  - "Incoming Calls" section in General settings tab
  - Auto-answer checkbox with delay slider (0-30 seconds)
  - Ring device dropdown
  - Ringtone file browser with WAV filter
  - Ring volume slider (0.0 - 1.0)
  - Supported format info display

#### Phase 24.25: DTMF Support (RFC 4733)

- `client-types/src/dtmf.rs` - NEW file for DTMF types
  - `DtmfDigit` enum representing all DTMF digits (0-9, *, #, A-D)
  - `DtmfEvent` struct with digit, end flag, volume, and duration
  - RFC 4733 event codes (0=digit 0, 10=*, 11=#, 12-15=A-D)
  - `encode()` / `decode()` for 4-byte RFC 4733 payload format
  - `from_char()` / `to_char()` for user input conversion
  - `duration_from_ms()` / `duration_to_ms()` for timestamp conversion
  - 8 tests for DTMF encoding/decoding
- `client-audio/src/rtp_handler.rs` - DTMF RTP transmission
  - `DTMF_PAYLOAD_TYPE` constant (101)
  - `DTMF_CLOCK_RATE` constant (8000 Hz)
  - `send_dtmf()` method in RtpTransmitter
  - Marker bit on first packet of event
  - End bit on final packets (3x for reliability)
  - 1 test for DTMF send
- `client-audio/src/pipeline.rs` - AudioPipeline DTMF support
  - `send_dtmf(digit, duration_ms)` method
  - Full event lifecycle: initial packet, continuation every 20ms, end packets
  - Duration increments with each continuation packet
- `client-core/src/audio_session.rs` - AudioSession DTMF forwarding
  - `send_dtmf()` delegates to pipeline
- `client-core/src/call_manager.rs` - CallManager DTMF API
  - `send_dtmf()` sends on focused call
  - Error handling for no active call
- `client-core/src/app.rs` - ClientApp public DTMF API
  - `send_dtmf(digit)` with default 100ms duration
- `client-gui/src/views/call.rs` - Dialpad UI
  - `CallAction::Dtmf { digit }` variant
  - `show_dialpad` toggle in CallView
  - Keypad toggle button in call controls
  - `render_dialpad()` with phone-style 4x3 grid
  - Click-to-send DTMF digits
- `client-gui/src/app.rs` - DTMF action handling
  - Handle `CallAction::Dtmf` by calling `app.send_dtmf()`
  - Status message shows sent digit

#### Phase 24.26: Audio Device Hot-Switching

- `client-audio/src/pipeline.rs` - Device switching in AudioPipeline
  - `switch_input_device()` - Recreate capture stream with new device
  - `switch_output_device()` - Recreate playback stream with new device
  - `input_device_name()` / `output_device_name()` accessors
  - Seamless switching without stopping RTP transmission
- `client-core/src/audio_session.rs` - AudioSession device switching
  - `switch_input_device()` / `switch_output_device()` methods
  - `input_device_name()` / `output_device_name()` accessors
  - Routes changes to pipeline when session is running
- `client-core/src/call_manager.rs` - CallManager device switching
  - `switch_input_device()` / `switch_output_device()` for active call
  - `current_input_device()` / `current_output_device()` accessors
- `client-core/src/app.rs` - ClientApp public device API
  - `switch_input_device()` / `switch_output_device()` public methods
  - `current_input_device()` / `current_output_device()` accessors
- `client-gui/src/views/call.rs` - Audio device menu in call view
  - `CallAction::SwitchInputDevice` / `CallAction::SwitchOutputDevice` variants
  - `show_audio_menu` toggle (mutually exclusive with dialpad)
  - `render_audio_menu()` with microphone and speaker dropdowns
  - Available devices listed with current selection highlighted
- `client-gui/src/app.rs` - Audio device integration
  - `available_inputs` / `available_outputs` device lists
  - `current_input_device` / `current_output_device` tracking
  - `refresh_audio_devices()` called when entering call view
  - Device switch action handlers with status messages

#### Phase 24.27: Codec Negotiation from SDP

- `client-core/src/call_manager.rs` - SDP codec negotiation
  - `parse_codec_from_sdp()` - Extract negotiated codec from SDP answer
    - Parses m=audio line for first payload type
    - Maps static payload types (0=PCMU, 8=PCMA, 9=G722)
    - Looks up dynamic payload types via rtpmap attributes (e.g., Opus)
  - `negotiated_codecs: HashMap<String, CodecPreference>` - Per-call codec storage
  - `handle_sdp_answer()` - Stores negotiated codec from remote SDP
  - `start_audio_session()` - Uses negotiated codec (falls back to preferred)
  - Cleanup: negotiated codec removed on call termination or hangup
- Unit tests for SDP codec parsing
  - `test_parse_codec_from_sdp_pcmu` - Static payload type 0
  - `test_parse_codec_from_sdp_pcma` - Static payload type 8
  - `test_parse_codec_from_sdp_g722` - Static payload type 9
  - `test_parse_codec_from_sdp_opus` - Dynamic payload type with rtpmap
  - `test_parse_codec_from_sdp_no_audio` - Missing m=audio line

#### Phase 24.28: Call Transfer Support (RFC 3515 REFER)

- `client-sip-ua/src/call_agent.rs` - REFER method implementation
  - `transfer_call()` - Initiates blind call transfer
    - Validates call state (Connected or OnHold only)
    - Returns error for invalid states (Dialing, Ringing, Terminated)
  - `send_refer()` - Builds and sends REFER request
    - Increments CSeq for new transaction
    - Creates `ClientNonInviteTransaction` for REFER
    - Sets call state to `CallState::Transferring`
  - `build_refer_request_static()` - RFC 3515 compliant REFER construction
    - `Refer-To` header with transfer target URI
    - `Referred-By` header with local AOR
    - Standard dialog headers (Call-ID, From, To, Via, CSeq)
    - Contact header for responses
- `client-core/src/call_manager.rs` - Transfer coordination
  - `transfer_call()` - Transfer focused call to target URI
  - `transfer_call_by_id()` - Transfer specific call by ID
  - Error handling for no active call scenario
- `client-core/src/app.rs` - Transfer API
  - `transfer_call()` - Public API for ClientApp
- `client-gui/src/views/call.rs` - Transfer UI
  - `CallAction::Transfer { target_uri }` - Transfer action variant
  - `show_transfer_dialog` / `transfer_target` state fields
  - Transfer button in call controls (arrows icon)
  - Modal transfer dialog with SIP URI input
  - Enter key support for quick submission
- `client-gui/src/app.rs` - Transfer action handler
  - Routes `CallAction::Transfer` to `ClientApp::transfer_call()`
  - Status messages for success/failure

#### Phase 24.29: NOTIFY Handling for REFER (RFC 3515)

- `client-sip-ua/src/call_agent.rs` - NOTIFY processing
  - `handle_notify()` - Process incoming NOTIFY for REFER subscriptions
    - Event header validation (Event: refer)
    - Subscription-State header parsing for final status detection
    - Automatic 200 OK response generation via `build_200_ok_for_notify()`
  - `parse_sipfrag()` - Extract SIP status code from NOTIFY body
    - Format: "SIP/2.0 {status-code} {reason-phrase}"
    - Maps to `ReferStatus` (Trying, Ringing, Success, Failed)
  - `ReferRequest` tracking in `CallSession`
    - Tracks implicit subscription state
    - Updates status from NOTIFY messages
  - `CallEvent::TransferProgress` - New event variant
    - call_id, target_uri, status, is_final fields
- `client-sip-ua/src/lib.rs` - Re-exports
  - `ReferStatus` re-exported for public access
- `client-core/src/call_manager.rs` - Transfer progress handling
  - `CallManagerEvent::TransferProgress` - New event variant
  - `handle_transfer_progress()` - Forward status to app layer
- `client-core/src/app.rs` - Application event handling
  - `AppEvent::TransferProgress` - New event variant
  - Routes `CallEvent::TransferProgress` to CallManager
  - Routes `CallManagerEvent::TransferProgress` to GUI
- `client-gui/src/app.rs` - GUI progress display
  - `AppEvent::TransferProgress` handler
  - Real-time status messages ("Trying...", "Ringing...", etc.)
  - Final result message on transfer completion

#### Phase 24.30: PIN Handling & Smart Card Signing

- `client-core/src/cert_store.rs` - Smart card signing support
  - `SignatureAlgorithm` enum - EcdsaSha384, EcdsaSha256, RsaSha384, RsaSha256
  - `sign_data()` - Sign data with certificate private key
    - Uses CryptAcquireCertificatePrivateKey to acquire NCrypt key handle
    - Signs via NCryptSignHash (Windows CryptoNG)
    - Supports ECDSA (no padding) and RSA (PKCS#1 padding)
    - Maps Windows error codes: NTE_USER_CANCELLED, SCARD_W_WRONG_CHV, etc.
  - `verify_pin()` - Verify smart card PIN without signing
    - Acquires key handle with CRYPT_ACQUIRE_SILENT_FLAG
    - Sets PIN via NCryptSetProperty with "SmartCardPin" property
    - Returns PinIncorrect, SmartCardNotPresent, or success
  - Non-Windows stub implementations
    - Deterministic fake signatures based on algorithm type
    - PIN validation accepts 4+ digit PINs for testing
- `client-core/src/lib.rs` - Public exports
  - `SignatureAlgorithm` exported for external use
- `client-gui/src/app.rs` - PIN dialog integration
  - `use_certificate_with_pin()` verifies PIN before configuring certificate
  - Handles CertStoreError::PinIncorrect with retry UI
  - Handles CertStoreError::SmartCardNotPresent with insertion prompt
  - PIN attempt tracking with lockout warning at 3 attempts
- 6 new tests for signing and PIN verification

#### Phase 24.31: Settings Persistence

- `client-gui/src/views/settings.rs` - Settings view data flow
  - `SettingsAction::Discard` variant - Trigger settings reload
  - `load_from_settings()` - Load Settings struct into view fields
    - Maps General, Audio, Network, UI settings to view state
    - Clears dirty flag after loading
  - `collect_settings()` - Collect view state into settings components
    - Returns (GeneralSettings, AudioConfig, NetworkSettings, UiSettings)
    - Maps view fields back to settings structs
  - `is_dirty()` / `clear_dirty()` - Dirty state management
- `client-gui/src/app.rs` - Save/Discard implementation
  - `SettingsManager` added to SipClientApp struct
  - Settings loaded from disk on startup via load_from_settings()
  - `save_settings()` - Persist settings to TOML file
    - Collects settings from view
    - Updates SettingsManager and saves atomically
    - Syncs with ClientApp if available
    - Shows status message on success/failure
  - `discard_settings()` - Reload settings from disk
    - Reloads from SettingsManager into view
    - Shows "Changes discarded" status
  - Exit prompt for unsaved changes
    - Intercepts close via ViewportCommand::CancelClose
    - Shows confirmation dialog with Save/Discard/Cancel
    - Also handles tray exit with dirty settings

#### Phase 24.32: Account Registration UI

- `client-gui/src/views/settings.rs` - Registration UI improvements
  - `registration_in_progress` field - Track registration state
  - `set_registration_in_progress()` - Toggle spinner visibility
  - `build_account()` - Create SipAccount from view fields
    - Validates required fields (SIP URI, Registrar)
    - Returns None if validation fails
  - Register button disabled when fields empty
  - Spinner shown during registration
- `client-gui/src/app.rs` - Registration handlers
  - `register_account()` - Initiate SIP registration
    - Builds SipAccount from view state
    - Calls ClientApp::register_account()
    - Shows error dialog on failure
  - `unregister_account()` - Initiate SIP unregistration
    - Calls ClientApp::unregister()
    - Error handling with status messages
  - `AppEvent::RegistrationStateChanged` handler updated
    - Clears registration spinner on final state
    - Handles Registered, Unregistered, and Failed states

#### Phase 24.33: Contact Management UI

- `client-gui/src/views/contacts.rs` - Contact CRUD dialogs
  - `ContactsAction` enum expanded with Add, ToggleFavorite, SaveContact, ConfirmDelete
  - `ContactDialogMode` enum for Add vs Edit modes
  - `open_add_dialog()` - Initialize empty dialog for new contact
  - `open_edit_dialog()` - Pre-populate fields from existing contact
  - `open_delete_dialog()` - Set up deletion confirmation
  - `render_contact_dialog()` - Modal with name, SIP URI, organization, notes, favorite
    - Validation: Name required, SIP URI must start with sip: or sips:
    - Cancel/Save buttons with visual feedback
  - `render_delete_dialog()` - Confirmation with contact name display
    - Warning message about irreversible action
    - Cancel/Delete buttons (Delete in red)
  - Favorite toggle button on contact row
  - Context menu with Call, Edit, Add/Remove Favorites, Delete options
  - `set_contacts()` - Load contacts from iterator with sorting
- `client-gui/src/app.rs` - Contact management integration
  - Added `ContactManager` field for persistence
  - Initialize ContactManager on startup, load contacts into view
  - `handle_contacts_action()` handlers for all actions:
    - `Add` - Opens add dialog
    - `Edit` - Loads contact into edit dialog
    - `Delete` - Opens delete confirmation
    - `ToggleFavorite` - Toggles and persists favorite status
    - `SaveContact` - Saves to ContactManager, refreshes view
    - `ConfirmDelete` - Removes from ContactManager, refreshes view
  - Auto-save contacts on all modifications

#### Phase 24.34: Server Certificate Verification

- `client-core/src/sip_transport.rs` - Certificate loading utilities
  - `load_certs_from_pem_file()` - Load CA certificates from PEM or DER files
  - `parse_pem_certificates()` - Parse PEM-encoded certificates with base64 decoding
  - Support for both PEM (.pem, .crt) and DER (.der, .cer) formats
  - Validation of loaded certificates
- `client-gui/src/app.rs` - Verification mode integration
  - `set_verification_mode()` rewritten to apply to SipTransport
    - Convert `ServerCertVerificationMode` → `CertVerificationMode`
    - Load certificates from file for Custom mode
    - Call `ClientApp::set_verification_mode()` to apply
    - Update UI cert count on success/failure
  - `browse_for_ca_file()` implemented with rfd
    - Native file dialog with certificate file filters
    - Validate certificate file before applying
    - Show error dialog if invalid
- `client-gui/src/views/settings.rs` - Certificate info display
  - Added `custom_ca_cert_count` field
  - Display "N certificate(s) loaded" in green when Custom mode active
  - `set_custom_ca_cert_count()` method for updating UI

**Dependencies Added (client-core)**

- `base64` 0.22: PEM certificate decoding

#### Phase 24.35: Platform-Specific UI Architecture

- Renamed `client-gui` to `client-gui-windows`
  - Crate is now explicitly Windows-only via `#![cfg(target_os = "windows")]`
  - Binary renamed from `sip-softclient` to `sip-softclient-windows`
  - Removed `[target.'cfg(windows)'.dependencies]` - `winrt-notification` now unconditional
  - Removed cross-platform fallback code from `notifications.rs`
- Platform-specific UI architecture established
  - `client-gui-windows`: Windows desktop (egui/eframe with winrt-notification)
  - `client-gui-macos`: macOS desktop (planned)
  - `client-gui-linux`: Linux desktop (planned)
  - `client-gui-android`: Android mobile (planned)
  - `client-gui-ios`: iOS mobile (planned)
- Shared crates remain cross-platform
  - `client-types`: Data types and models
  - `client-core`: Application logic, SIP transport, contact management
  - `client-sip-ua`: SIP user agent protocol
  - `client-audio`: Audio pipeline (requires platform audio backend)

#### Phase 24.36: Windows UI Optimization

- `client-gui-windows/src/style.rs` - New centralized styling module
  - Color constants: `COLOR_PRIMARY`, `COLOR_DANGER`, `COLOR_WARNING`, etc.
  - Call state colors: `COLOR_CALL_CONNECTED`, `COLOR_CALL_HOLD`, etc.
  - Registration status colors: `COLOR_REG_REGISTERED`, `COLOR_REG_FAILED`, etc.
  - Certificate quality colors for CNSA 2.0 compliance indicators
  - Base size constants for buttons, spacing, fonts
  - `UiScale` struct for DPI-aware responsive scaling
  - Styled text helpers: `heading()`, `body()`, `secondary()`, `display()`, etc.
  - Button helpers: `primary_button()`, `danger_button()`, `warning_button()`
  - `apply_dark_theme()` for consistent theme application
  - Keyboard shortcut constants in `style::keys` module
- `client-gui-windows/src/views/dialer.rs` - Updated with new style system
  - Uses `UiScale` for DPI-aware button and spacing sizes
  - Uses `style::dialpad_text()` and `style::primary_button()` helpers
  - Added `set_default_domain()` to fix hardcoded domain issue
  - Keyboard shortcut hint displayed
  - Alt+C shortcut support for calling
- `client-gui-windows/src/app.rs` - Keyboard shortcuts and styling
  - Added `handle_keyboard_shortcuts()` method for global shortcuts
  - Navigation: Alt+D (Dialer), Alt+K (Contacts), Alt+S (Settings)
  - Call controls: Alt+H/Escape (Hangup), Alt+M (Mute), Alt+O (Hold)
  - Incoming calls: Alt+A (Accept), Alt+R (Reject)
  - Settings: Ctrl+S (Save), F5 (Refresh certificates)
  - Navigation bar updated to use style module colors
  - Status bar updated with style module colors
  - Uses `style::apply_dark_theme()` for initialization
  - Hover text hints for keyboard shortcuts on buttons

**Security**

- Smart card authentication ONLY (CAC/PIV/SIPR token)
- NO password-based digest authentication
- Mutual TLS with client certificates from Windows Certificate Store
- TLS 1.3 only for signaling (CNSA 2.0 compliance)

**Dependencies Added**

- `hound` 3.5: WAV file reading for Music on Hold
- `cpal` 0.17: Cross-platform audio I/O
- `ringbuf` 0.4: Lock-free ring buffers for audio threads
- `egui` 0.33: Immediate mode GUI
- `eframe` 0.33: egui framework with wgpu backend
- `directories` 6: Platform-specific config paths
- `tray-icon` 0.21: System tray integration
- `rfd` 0.17: Native file dialogs
- `winrt-notification` 0.5: Windows toast notifications
- `windows` 0.62: Windows CryptoAPI for smart card access
- `uuid` 1.16: UUID generation for call IDs

#### CDR Export Endpoints

**uc-api - CDR Export Routes (NIST 800-53: AU-2, AU-3, AU-9)**

- New CDR management routes (`/api/v1/cdrs/*`):
  - `GET /` - List CDRs with pagination and filtering
  - `GET /:id` - Get specific CDR by call ID
  - `GET /export` - Bulk export CDRs in JSON or CSV format
  - `GET /stats` - Get CDR statistics and summary metrics
  - `GET /search` - Search CDRs by caller, callee, or criteria
  - `GET /correlation/:correlation_id` - Get related calls by correlation ID
  - `DELETE /purge` - Purge CDRs older than specified date

- CDR API types (`cdr.rs`):
  - `CdrQueryParams` with filtering: time range, caller, callee, status, trunk, direction, duration, IPs
  - `CdrExportFormat` enum: Json, Csv with content type and extension helpers
  - `CdrExportRequest` with filters, format, header inclusion, field selection, limit
  - `CdrStats` with totals, ASR, failure rate, calls by status/cause/trunk
  - `CdrSearchResult` for search response items
  - `CdrPurgeRequest` / `CdrPurgeResponse` for maintenance operations
  - Query parameter parsing from HTTP query strings

- Permissions: `cdr:read`, `cdr:export`, `cdr:admin`
- `SbcRoutes::cdrs()` added to `SbcRoutes::all()` aggregate

**Tests**: 11 new tests for CDR routes and types

#### DNS Integration

**uc-dns - DNS Resolution for SIP (New Crate)**

- New crate for DNS-based SIP routing:
  - `SipResolver` implementing RFC 3263 NAPTR → SRV → A/AAAA resolution chain
  - `SipTarget` with address, transport, hostname, priority, weight
  - `TransportPreference` enum: Any, Udp, Tcp, Tls, Sctp, WebSocket, WebSocketSecure
  - Support for numeric IP addresses (bypass DNS)
  - Cache-aware resolution with configurable TTL

- `SrvResolver` for SRV record handling (RFC 2782):
  - `SrvRecord` with priority, weight, port, target, addresses
  - Weighted selection algorithm per RFC 2782
  - `sip_srv_name()` for constructing SRV query names
  - SRV record parsing from DNS response strings

- `NaptrResolver` for NAPTR record handling (RFC 3403):
  - `NaptrRecord` with order, preference, flags, service, regexp, replacement
  - `NaptrService` enum: SipUdp, SipTcp, SipsTcp, SipSctp, SipWs, SipsWs
  - Transport selection from NAPTR service field
  - NAPTR record parsing from DNS response strings

- `EnumResolver` for ENUM lookup (RFC 6116):
  - E.164 number to ENUM domain conversion
  - `EnumResult` with number, URI, service, order, preference
  - NAPTR regexp application for URI derivation
  - Multi-domain support (e164.arpa, e164.org)

- `DnsCache` for TTL-based caching:
  - `CachedRecord<T>` with TTL tracking, expiration, age
  - `CacheEntry` enum: Address, Srv, Naptr, Enum, Negative
  - Configurable min/max TTL bounds
  - Negative cache for NXDOMAIN responses
  - LRU-style eviction when at capacity
  - `CacheStats` for utilization monitoring

- Configuration structures:
  - `DnsConfig` with server addresses, timeout, retries, cache settings
  - `SipResolverConfig` with transport preferences, NAPTR/SRV flags
  - `EnumConfig` with domain suffixes, preferred services
  - `TransportPref` with `naptr_service()` and `srv_prefix()` methods
  - `DefaultPorts` for transport-specific default ports

- Hickory-resolver integration (optional `resolver` feature):
  - `HickoryDnsResolver` for actual DNS queries using hickory-resolver 0.25
  - A/AAAA lookup with `lookup_addresses()`
  - SRV lookup with `lookup_srv()` and `lookup_sip_srv()`
  - NAPTR lookup with `lookup_naptr()`
  - Combined SRV + address resolution with `lookup_srv_with_addresses()`
  - Integration with `SipResolver` for full RFC 3263 resolution
  - TTL-based caching with hickory responses
  - IP passthrough for numeric addresses

**Tests**: 46 tests for DNS crate (38 base + 8 hickory integration)

#### Phase 23: Specialized Protocols

**uc-t38 - T.38 Fax Relay (RFC 4612)**

- New crate for T.38 real-time fax relay:
  - `UdptlTransport` for UDP Transport Layer with error correction
  - `UdptlPacket` encode/decode with redundancy and FEC support
  - `ErrorCorrectionMode` enum: None, Redundancy, Fec
  - `IfpPacket` per ITU-T T.38 with 16 data types
  - `T30Indication` for fax signal indications (CNG, CED, training, etc.)
  - `DataType` enum with V.21, V.27ter, V.29, V.17, V.34 support
  - `SignalDetector` with Goertzel algorithm for CNG/CED tone detection
  - `T30Signal` enum with 22 T.30 signal types
  - `FaxPhase` enum: PhaseA through PhaseE
  - `T38Session` with full state machine and session statistics
  - `T38SessionManager` for multi-session management
  - `T38Config` with UDPTL, session, and error correction settings
  - Auto-switch from audio to T.38 on CNG/CED detection

**uc-transport - SCTP Transport (RFC 4168)**

- New feature `sctp` for SCTP transport support:
  - `SctpAssociation` implementing `Transport` and `StreamTransport` traits
  - `SctpState` enum: Closed, CookieWait, CookieEchoed, Established, ShutdownPending, ShutdownSent, ShutdownAckSent
  - `SctpConfig` with full SCTP parameters (streams, retransmissions, heartbeat, RTO, MTU)
  - `StreamId` for multi-stream support
  - Multi-homing with `add_peer_address()` and `set_primary_path()`
  - `SctpListener` for accepting incoming associations (stub)

**uc-types - Transport Type Extension**

- Added `TransportType::Sctp` variant for SCTP transport

**Tests**: 25 new tests for T.38 crate

#### Phase 20: WebRTC & Modern Transports

**uc-transport - WebSocket Transport (RFC 7118)**

- New WebSocket transport module (`websocket.rs`):
  - `WebSocketTransport` implementing `Transport` and `StreamTransport` traits
  - `WebSocketListener` for accepting incoming connections
  - `WebSocketState` enum: Connecting, Open, Closing, Closed
  - SIP-over-WebSocket framing (text frames for SIP messages)
  - Binary frame support for SDP bodies
  - Ping/pong keepalive handling
  - Secure WebSocket (WSS) support with TLS
  - `SIP_SUBPROTOCOL` constant ("sip") per RFC 7118
- New feature flag `websocket` with dependencies:
  - `tokio-tungstenite` for WebSocket protocol
  - `futures-util` for stream combinators

**uc-webrtc - WebRTC Gateway (New Crate)**

- New crate for SIP-to-WebRTC interworking:
  - `WebRtcGateway` for SIP-to-WebRTC call bridging
  - `GatewayResponse` with session ID, SDP, ICE credentials, DTLS fingerprint
  - `GatewayStats` for monitoring (sessions created/completed/failed, active sessions)
  - Session creation from SIP calls
  - Bidirectional SDP processing (SIP-to-WebRTC, WebRTC-to-SIP)
  - ICE candidate handling for remote candidates

- `WebRtcSession` session management:
  - `WebRtcSessionState` enum: New, HaveLocalDescription, HaveRemoteDescription, Connecting, DtlsHandshaking, Connected, Disconnected, Failed, Closed
  - Local and remote SDP storage
  - ICE candidate tracking (local and remote)
  - ICE credentials (ufrag, pwd) management
  - DTLS fingerprint storage
  - SIP Call-ID association
  - Session age and idle time tracking
  - `SessionManager` for multi-session management with configurable limits

- `SdpMunger` for SDP transformation:
  - `WebRtcSdpMode` enum: SipToWebRtc, WebRtcToSip
  - RTP-to-SRTP profile conversion (RTP/AVP to RTP/SAVPF)
  - ICE credential extraction from SDP
  - DTLS fingerprint extraction
  - Configurable SDP transformation rules

- `TrickleIce` for ICE candidate trickling (RFC 8838):
  - `TrickleCandidate` with candidate string, m-line index, mid, ufrag
  - `TrickleState` enum: Idle, Gathering, Receiving, Complete
  - Local and remote candidate management
  - Broadcast channel for new candidate notifications
  - End-of-candidates indicator support
  - `TrickleManager` for multi-session trickle ICE handling

- Configuration structures:
  - `WebRtcConfig` with enabled flag and sub-configs
  - `IceConfig` for ICE parameters (STUN servers, trickle, lite mode)
  - `DtlsConfig` for DTLS parameters (fingerprint algorithm, role)
  - `SessionConfig` for session limits (max sessions, idle timeout)
  - `SdpConfig` for SDP transformation options

**Tests**: 24 new tests across WebRTC components

#### Phase 22: High Availability & Clustering

**uc-cluster - Core Clustering Primitives**

- New crate for cluster management:
  - `NodeId`, `NodeRole` (Primary/Secondary/Witness), `NodeState` types
  - `ClusterNode` with endpoints, health score, zone/region awareness
  - `ClusterMembership` manager with add/remove/get node operations
  - `QuorumPolicy` enum: Majority, All, Count, Weighted
  - `HealthChecker` with heartbeat tracking and suspect/dead thresholds
  - `HealthStatus` enum: Healthy, Suspect, Dead
  - `FailoverCoordinator` with automatic and manual failover
  - `SessionTakeoverHandler` trait for session migration
  - `FailoverPhase` enum for failover state tracking
  - `TakeoverResult` with transfer statistics
  - Failover strategies: PreferSameZone, PreferSameRegion, LeastLoaded, Priority

**uc-discovery - Service Discovery**

- New crate for peer discovery:
  - `DiscoveryProvider` trait with async discover method
  - `StaticDiscovery` for configured peer lists
  - `DnsDiscovery` stub for DNS SRV/A lookup (feature-gated)
  - `KubernetesDiscovery` stub for K8s API (feature-gated)
  - `GossipProtocol` for SWIM-style failure detection
  - `MemberStatus` enum: Alive, Suspect, Dead
  - `GossipMessage` variants: Ping, Ack, PingReq, Membership

**uc-storage - Storage Backends**

- New crate for pluggable storage:
  - `StorageBackend` trait with get/set/delete/keys/increment
  - `InMemoryBackend` with TTL support and glob-style pattern matching
  - `RedisBackend` stub (feature-gated)
  - `PostgresBackend` stub (feature-gated)
  - `StorageManager` with health checking

**uc-state-sync - State Replication Engine**

- New crate for distributed state:
  - CRDT implementations: `GCounter`, `PNCounter`, `LWWRegister`
  - `Replicable` trait for state that can be replicated
  - `StateReplicator` with configurable replication modes
  - `ReplicationMode` enum: Sync, Async, SemiSync
  - `ReplicationMessage` protocol for wire format
  - `StateSnapshot` for bulk state transfer
  - `SnapshotWriter` and `SnapshotReader` for chunked transfers
  - `EntryType` enum: KeyValue, Registration, CallState, Crdt, Config

**uc-aaa - AAA Integration**

- New crate for authentication/authorization/accounting:
  - `AaaProvider` trait with authenticate/authorize/accounting methods
  - `RadiusClient` for RADIUS server communication (using `radius-proto` from usg-radius)
    - Async UDP transport with configurable timeout and retries
    - Server failover support (primary/secondary)
    - Message-Authenticator HMAC-MD5 for request integrity
    - Full accounting support (Start, Stop, Interim)
    - RFC 2865 (Authentication) and RFC 2866 (Accounting) compliant
  - `DiameterClient` for 3GPP Cx/Dx interface (IMS authentication)
    - RFC 6733 Diameter base protocol support
    - Capabilities Exchange (CER/CEA) for session establishment
    - User-Authorization-Request (UAR) for IMS registration
    - Multimedia-Auth-Request (MAR) for authentication vectors
    - Server-Assignment-Request (SAR) for user data
    - TCP transport with async I/O
  - `AuthRequest` and `AuthResponse` types
  - `AccountingRecord` for CDR-style accounting
  - `AccountingType` enum: Start, Stop, Interim
  - Feature flags: `radius` (uses radius-proto), `diameter` (uses diameter crate)

**uc-transport - Pure Rust SCTP Implementation (RFC 9260)**

- Full SCTP protocol implementation for SIP signaling (RFC 4168):
  - `sctp/chunk.rs` (~1900 lines) - All RFC 9260 chunk types:
    - DATA, INIT, INIT-ACK, SACK, HEARTBEAT, HEARTBEAT-ACK
    - ABORT, SHUTDOWN, SHUTDOWN-ACK, ERROR, COOKIE-ECHO, COOKIE-ACK
    - SHUTDOWN-COMPLETE with proper encoding/decoding
    - `InitParam` enum for INIT parameters (IPv4/IPv6, cookie, etc.)
    - `ErrorCause` enum for all error cause codes
    - 4-byte padding per RFC specification
  - `sctp/packet.rs` (~300 lines) - Packet structure:
    - SCTP common header with CRC32c checksum (using `crc32c` crate)
    - Chunk bundling validation per RFC 9260 Section 6.10
    - Encode/decode with checksum verification
  - `sctp/state.rs` (~730 lines) - State machine:
    - Full RFC 9260 Section 4 state machine
    - 8 states: CLOSED, COOKIE-WAIT, COOKIE-ECHOED, ESTABLISHED, shutdown states
    - 16 event types (application, received chunks, timers)
    - 20 action types (send chunks, timers, notifications)
  - `sctp/mod.rs` - Public API:
    - `SctpConfig` with full SCTP parameters
    - `StreamId` for stream identification (stream 0 for SIP signaling)
    - `SctpAssociation` implementing `Transport` and `StreamTransport` traits
    - `SctpListener` for server-side listening
    - Multi-homing support (add_peer_address, set_primary_path)
  - `sctp/association.rs` - Data transfer and reliability:
    - `RetransmitEntry` for tracking sent chunks with timestamps
    - `add_to_retransmit_queue()` method for DATA queuing
    - `process_gap_ack_blocks()` for selective acknowledgment
    - `update_miss_indications()` for fast retransmit detection (3+ misses)
    - T3-rtx timer integration for retransmission triggering
    - Flow control enforcement (peer rwnd and cwnd checks)
    - `FragmentBuffer` for multi-fragment message reassembly
    - B/E flag handling for fragmented DATA chunks
    - Path MTU-based fragmentation on send
  - `sctp/connected.rs` - Real socket I/O:
    - 100ms timer check interval in background loop
    - T3-rtx expiration triggers retransmissions
    - Heartbeat timer sends HEARTBEAT chunks with RTT timestamps
    - Fast retransmit chunks sent on each timer tick
    - UDP encapsulation for NAT traversal (RFC 6951):
      - `use_udp_encapsulation` and `udp_encap_config` in ConnectedSctpConfig
      - Builder methods: `with_udp_encapsulation()`, `with_udp_encap_ports()`
      - `encode_packet()` and `decode_packet()` with automatic encapsulation
      - `is_udp_encapsulated()` accessor
      - 8-byte overhead per packet for UDP header
  - `sctp/timer.rs` - Timer enhancements:
    - Heartbeat timer support with RTT calculation
  - `sctp/chunk.rs` - ECN support (RFC 9260 §3.3.11-12):
    - `EcneChunk` for Explicit Congestion Notification Echo
    - `CwrChunk` for Congestion Window Reduced
    - Both contain lowest_tsn field in 8-byte format
    - Full encode/decode support in Chunk enum
  - Cryptographically secure random via `rand` crate
  - `SctpAssociation` stub deprecated in favor of `ConnectedSctpAssociation`
  - Feature flag: `sctp` (optional, requires `crc32c`, `rand`)
  - 43+ unit tests

**uc-snmp - SNMP Trap Generation**

- New crate for SNMP monitoring:
  - `TrapSender` for SNMPv2c trap generation
  - `SnmpTrap` struct with OID, values, and timestamp
  - `TrapType` enum with 14 trap types:
    - NodeUp, NodeDown, NodeDegraded
    - CallStart, CallEnd, CallFailed
    - RegistrationAdded, RegistrationRemoved, RegistrationExpired
    - QuorumLost, QuorumRestored
    - HighCpuUsage, HighMemoryUsage
    - CertificateExpiring

**uc-syslog - Syslog Forwarding**

- New crate for log forwarding:
  - `SyslogForwarder` with UDP and TCP transport
  - `SyslogMessage` with RFC 5424 and BSD format support
  - `Severity` enum: Emergency through Debug
  - `Facility` enum: Kern, User, Mail, Daemon, Auth, Syslog, etc.
  - Automatic hostname and process ID detection

**sbc-config - Configuration Integration**

- Feature flags for optional clustering components:
  - `cluster` feature enables uc-cluster, uc-discovery, uc-storage, uc-state-sync
  - `aaa` feature enables uc-aaa
  - `snmp` feature enables uc-snmp
  - `syslog` feature enables uc-syslog
  - `full` feature enables all optional features
- `MonitoringConfig` struct with metrics endpoint and per-call metrics options
- Re-exports for cluster config types when features enabled

**uc-api - Cluster API Endpoints**

- New cluster management routes (`/api/v1/cluster/*`):
  - `GET /status` - Cluster status and quorum information
  - `GET /members` - List all cluster members
  - `GET /members/:id` - Get specific member details
  - `POST /failover` - Initiate automatic failover
  - `POST /failover/manual` - Manual failover to specific target
  - `POST /drain` - Drain sessions for maintenance
  - `POST /rejoin` - Rejoin cluster after maintenance
  - `GET /state/sync-status` - State synchronization status
  - `POST /state/force-sync` - Force state synchronization
  - `GET /state/snapshot` - Get current state snapshot
  - `POST /state/snapshot/restore` - Restore from snapshot
- `SbcRoutes::all()` method combining all route groups

#### P0 Critical RFC Compliance Gaps

**proto-dtls (RFC 6347 §4.2.4, §4.2.6)**

- DTLS certificate verification (`verify.rs`):
  - `DtlsCertificateVerifier` with RFC 6347 §4.2.4 compliant verification
  - `CertificateChainValidator` for X.509 chain validation
  - `verify_certificate_chain()` with trusted CA store
  - `verify_self_signed()` for fingerprint-based WebRTC validation
  - `VerificationMode` enum: FullChain, FingerprintOnly, SelfSignedAllowed
  - `CertificateInfo` extraction (subject, issuer, validity, fingerprint)
  - CNSA 2.0 compliant: SHA-384 fingerprints, P-384/P-521 curves only

- DTLS Finished message validation:
  - `verify_finished_message()` per RFC 6347 §4.2.6
  - PRF-based verify_data computation with HMAC-SHA384
  - Handshake transcript hashing for verification
  - `FinishedMessageError` variants for specific failure modes

**proto-ice (RFC 7675 §6)**

- ICE consent revocation (`consent.rs`):
  - `revoke_consent()` for explicit consent withdrawal per RFC 7675 §6
  - `ConsentState::Revoked` for distinguishing revocation from expiration
  - `ConsentRevocationReason` enum: UserInitiated, SecurityConcern, SessionTerminating, MediaTimeout, PolicyViolation
  - `is_revoked()` and `revocation_reason()` accessors
  - Revoked state immediately stops all media transmission

**proto-turn (RFC 5766 §9, §12)**

- TURN Send/Data indications (`indication.rs`):
  - `SendIndication` struct per RFC 5766 §9
  - `DataIndication` struct per RFC 5766 §12
  - XOR-PEER-ADDRESS and DATA attribute handling
  - `encode()` methods for wire format generation
  - Indication class (0x10) message type handling

**proto-sip (RFC 3261 §13.2.2.4)**

- SIP redirect handling (`redirect.rs`):
  - `RedirectHandler` for 3xx response processing
  - `RedirectContact` with q-value priority parsing
  - `RedirectResult` enum: Redirect, TooManyRedirects, Failure, NoAlternatives
  - `process_redirect_response()` for 300-305 handling
  - `select_next_target()` with priority-based selection
  - Loop detection via visited URI tracking
  - Configurable max_redirects limit

#### P1 High Priority RFC Compliance Gaps

**proto-registrar (RFC 5626 §5.2)**

- SIP Outbound flow maintenance (`outbound.rs`):
  - `FlowTransport` enum: Udp, Tcp, Tls, WebSocket, WebSocketSecure
  - `FlowState` enum: Active, Probing, Suspect, Failed, Recovering
  - `FlowId` and `FlowToken` types for flow identification
  - `Flow` struct with keepalive tracking and health monitoring
  - `OutboundFlowManager` for multi-flow management
  - `FlowAction` enum for keepalive actions (STUN, CRLF, WebSocket ping)
  - Transport-specific keepalive selection per RFC 5626
  - Configurable intervals and failure thresholds

**proto-ice (RFC 8445 §7.2.2)**

- ICE aggressive nomination support:
  - `IceConfig.aggressive_nomination` flag (was already present)
  - `IceAgent::aggressive_nomination()` accessor
  - `IceAgent::should_nominate_check()` - determines USE-CANDIDATE inclusion
  - `IceAgent::create_connectivity_check()` - auto-applies nomination strategy
  - `IceAgent::create_connectivity_check_with_nomination()` - explicit control
  - Controlling agent only: controlled agents cannot nominate
  - Exported `IceConfig` from lib.rs

**proto-sdp (RFC 3264 §8.4)**

- SDP offer/answer media modification rules (`offer_answer.rs`):
  - `MediaModificationValidator` for RFC 3264 compliance validation
  - `MediaModification` and `MediaModificationType` for change description
  - `generate_answer()` - creates answer from offer with capability matching
  - `validate_answer()` - validates answer against offer
  - `compute_answer_direction()` - direction negotiation per §6.1
  - `hold_media_stream()` / `resume_media_stream()` - call hold support
  - `disable_media_stream()` / `enable_media_stream()` - port=0 handling
  - `LocalCapabilities` and `LocalMediaCapability` for endpoint configuration
  - `NegotiationResult` and `MediaNegotiationResult` for validation results
  - `HoldType` enum: SendOnly, Inactive

**proto-stun (RFC 5389 §10.2)**

- STUN long-term credential mechanism (`credential.rs`):
  - `LongTermCredentials` for client-side authentication
  - `LongTermCredentialValidator` for server-side validation
  - `AuthResult` enum: Success, ChallengeRequired, Failed, StaleNonce
  - `update_from_challenge()` for 401 response handling
  - `compute_key()` using SHA-384 (CNSA 2.0 compliant deviation from MD5)
  - `generate_nonce()` with HMAC-SHA384 signatures and timestamps
  - `validate_nonce()` with expiration checking
  - `create_challenge_response()` for 401 generation
  - `create_stale_nonce_response()` for 438 generation
  - Configurable nonce lifetime (default 10 minutes per RFC 5389)

#### Phase 19: SIP Authentication & Security

**proto-registrar (RFC 3261 §22)**

- SIP Digest authentication (`authentication.rs`):
  - `Authenticator` struct with nonce generation/validation
  - `NonceState` with expiration tracking and nonce count validation
  - `AuthChallenge` for 401/407 response generation
  - `AuthCredentials` with full digest auth parameter parsing
  - `AuthResult` enum: Success, ChallengeRequired, StaleNonce, Failed
  - `AuthAlgorithm` enum: MD5, SHA256, SHA512_256
  - `AuthQop` enum: Auth, AuthInt (integrity protection)
  - `AuthenticatedRegistrar` combining Registrar + Authenticator
  - Password lookup callback pattern for credential retrieval
  - Nonce count (nc) tracking for replay attack prevention
  - Stale nonce detection and renewal with opaque parameter

**proto-sip (RFC 3323/RFC 5765)**

- Topology hiding (`topology.rs`):
  - `TopologyHider` for SIP message anonymization
  - `TopologyHidingConfig` with external host and mode settings
  - `TopologyHidingMode` enum: None, Basic, Aggressive
  - Via header stripping for internal network addresses
  - `anonymize_via()` with received/rport parameter hiding
  - Contact header anonymization with external URI substitution
  - Record-Route rewriting with anonymized record routes
  - Call-ID obfuscation with bidirectional mapping
  - `obfuscate_call_id()` / `restore_call_id()` for symmetric operation
  - Internal network detection via configurable prefixes (RFC 1918)
  - `hide_outbound_request()` and `hide_inbound_response()` convenience methods

**proto-sdp (RFC 4568)**

- SRTP-SDES key exchange (`srtp.rs`):
  - `CryptoAttribute` parsing per RFC 4568 format
  - `CipherSuite` enum: AES_CM_128_HMAC_SHA1_80/32, F8_128_HMAC_SHA1_80, AEAD_AES_128/256_GCM
  - `KeyParams` with base64 keying material, lifetime, MKI support
  - `master_key()` and `master_salt()` extraction per cipher suite
  - `SessionParams` for KDR, UNENCRYPTED_SRTP/SRTCP, FEC options
  - `FecOrder` enum: FecSrtp, SrtpFec
  - `SrtpNegotiator` for cipher suite selection with preferences
  - `extract_crypto_attributes()` for SDP parsing
  - `supports_sdes()` and `uses_dtls_srtp()` protocol detection helpers
  - `generate_keying_material()` for SRTP key generation

#### P3 Low Priority RFC Compliance Gaps

**proto-sdp (RFC 3264 §6.2)**

- Multicast stream negotiation (`multicast.rs`):
  - `MulticastAddress` struct with IPv4/IPv6 scope detection
  - `MulticastNegotiator` for offer/answer multicast validation
  - `MulticastScope` enum: NodeLocal, LinkLocal, RealmLocal, AdminLocal, SiteLocal, Organization, Global
  - `MulticastValidation` struct with TTL and scope validation results
  - `is_multicast_address()` for detecting multicast addresses
  - `is_multicast_media()` for checking if media description uses multicast
  - TTL validation for IPv4 multicast
  - Administrative scope checking for IPv6 multicast

**proto-rtp (RFC 3550 §7)**

- RTP translators and mixers (`translator.rs`):
  - `RtpTranslator` for SSRC-preserving packet forwarding
  - `RtpMixer` for multi-source mixing with CSRC list management
  - `SourceState` for tracking per-source RTP state (sequence, timestamp, packets)
  - `SsrcCollisionDetector` for loop prevention
  - `TranslatorRtcpBuilder` for combined RTCP reports from multiple sources
  - `CsrcValidation` struct for CSRC list validation results
  - `validate_csrc_list()` function for RFC compliance checking
  - `MAX_CSRC_COUNT` constant (15) per RFC 3550

**proto-sip (RFC 3261 §16.6)**

- SIP proxy request forwarding (`proxy.rs`):
  - `ProxyContext` for proxy configuration (URI, transport, host, port)
  - `ProxyValidation` struct for request validation results
  - `ForwardingTarget` with priority, q-value, and transport override
  - `ForkingMode` enum: None, Parallel, Sequential
  - `RequestForwarder` implementing full RFC 3261 §16.6 compliance:
    - Max-Forwards validation and decrement (§16.3, §16.6 step 3)
    - Via header insertion at correct position (§16.6 step 8)
    - Record-Route header insertion (§16.6 step 5)
    - Loop detection via Via headers (§16.3 step 4)
    - Request forking with priority/q-value ordering
  - `ResponseProcessor` for upstream forwarding:
    - Topmost Via removal (§16.7)
    - Best response selection for forked requests (6xx > 2xx > 3xx priority)
  - Helper functions: `create_trying_response()`, `create_too_many_hops_response()`, `create_loop_detected_response()`

#### Phase 21: Advanced SBC Features

**proto-sip Header Manipulation Engine**

- Header manipulation engine (`manipulation.rs`):
  - `ManipulationAction` enum: Add, Set, Remove, RemoveMatching, Replace, RegexReplace, Rename, Copy, Prepend, Append
  - `ManipulationCondition` enum: Always, HeaderExists, HeaderMissing, HeaderContains, HeaderEquals, HeaderMatches, MethodEquals, Any, All, Not
  - `ManipulationRule` with priority ordering and enable/disable
  - `ManipulationPolicy` per-direction and per-message-type policies
  - `HeaderManipulator` with global and per-trunk policy management
  - `ManipulationContext` for request/response/trunk filtering
  - `ManipulationPresets` for common rules (normalize UA, strip PAI, RPID-to-PAI)
  - Basic regex pattern matching (^anchor, $anchor, capture groups)
  - Exported from lib.rs for public API access

**uc-siprec - SIPREC Call Recording (RFC 7865/7866)**

New crate for session recording:
- `config.rs` - Recording configuration:
  - `SrsEndpoint` for recording server (primary/backup, weight, health)
  - `RecordingMode` enum: Selective, AllCalls, OnDemand, Disabled
  - `RecordingTrigger` conditions (trunk, caller/callee pattern, header match, time window)
  - `RecordingMediaOptions` for audio/video/DTMF settings
  - `RecordingConfig` with max sessions, retry, exempt trunks

- `metadata.rs` - Recording metadata per RFC 7865:
  - `RecordingMetadata` top-level container
  - `SessionMetadata` with recording session ID, state, timestamps
  - `Participant` with AoR, display name, role, join/leave times
  - `MediaStream` with codec, SSRC, direction, participant association
  - `ParticipantRole` enum: Caller, Callee, Observer, Supervisor
  - `StreamDirection` enum: Send, Receive, SendReceive, Inactive
  - `to_xml()` method for RFC 7865 compliant XML generation

- `forking.rs` - Media forking:
  - `MediaForker` for RTP stream duplication management
  - `StreamFork` with source/dest/fork addresses and SSRC
  - `ForkingMode` enum: BothDirections, InboundOnly, OutboundOnly, Disabled
  - `ForkerState` lifecycle: Uninitialized, Initialized, Active, Paused, Stopped, Error
  - Packet/byte counting statistics per stream

- `session.rs` - Recording session management:
  - `RecordingSession` with full lifecycle state machine
  - `RecordingSessionState`: Created, Inviting, Proceeding, Active, OnHold, Terminating, Terminated, Failed
  - `SessionRecordingClient` (SRC) for managing recording sessions
  - `RecordingContext` for trigger evaluation
  - `SessionRecordingEvent` for session lifecycle notifications
  - Participant and stream management

**uc-transport QoS Module (RFC 2474/4594)**

- QoS DSCP marking (`qos.rs`):
  - `DscpValue` enum with all standard classes: BE, CS1-7, AF11-43, EF
  - `to_tos()` conversion (DSCP << 2)
  - `TrafficType` classification: VoiceMedia, VideoMedia, VoiceSignaling, VideoSignaling, Management
  - `QosConfig` with traffic type and enable flag
  - `TrunkQosPolicy` for per-trunk signaling/media QoS settings
  - `QosPolicyManager` with global defaults and trunk overrides
  - `apply_dscp()` for IPv4 (`IP_TOS`) and IPv6 (`IPV6_TCLASS`) sockets
  - Preset configs: `voice_signaling()`, `voice_media()`, `video_signaling()`, `video_media()`

**uc-policy Call Admission Control**

- CAC and bandwidth management (`cac.rs`):
  - `CallAdmissionController` central admission control:
    - Per-trunk and global session limits
    - Bandwidth tracking with codec estimation
    - Call rate limiting (CPS)
    - Emergency call bypass per RFC 4412
  - `TrunkCacLimits` configuration:
    - `max_sessions`, `max_bandwidth_kbps`, `max_cps`
    - `emergency_reserve_percent` for priority calls
    - `allowed_codecs` for codec restriction
  - `AdmissionDecision` enum: Admitted, Rejected, Queued
  - `RejectionReason` enum: MaxSessionsExceeded, BandwidthExceeded, RateLimitExceeded, TrunkDisabled, CodecNotAllowed
  - `CallPriority` per RFC 4412: Emergency, Critical, Priority, Normal, NonUrgent, BestEffort
  - `CodecBandwidth` estimates (G.711: 90kbps, G.729: 32kbps, G.722: 90kbps, Opus: 50kbps)
  - `TrunkStats` with session/bandwidth utilization metrics
  - Commit/release call tracking for real-time counters

#### P2 Medium Priority RFC Compliance Gaps

**proto-registrar (RFC 5627 §5.1)**

- Proxy GRUU routing (`gruu.rs`):
  - `GruuRouter` for RFC 5627 §5.1 compliant GRUU routing
  - `GruuRoutingResult` enum: Resolved, RegistrationExpired, NotFound, NotAGruu
  - `route()` - resolves GRUU URI to routing target
  - `route_to_binding()` - returns full Binding for GRUU
  - `is_gruu_active()` - checks if GRUU has active registration
  - `get_aor_for_gruu()` - extracts AOR for authorization
  - `extract_gruu_info()` - parses GRUU type (public vs temporary)
  - Path header forwarding for outbound flows
  - Lowest reg-id selection per RFC 5627 §5.1 for multiple flows

**proto-rtp (RFC 3550 §6.3.5)**

- RTCP transmission scheduling (`scheduler.rs`):
  - `RtcpScheduler` implementing RFC 3550 Appendix A.7 algorithm
  - `SessionParams` for bandwidth, members, senders configuration
  - `compute_deterministic_interval()` based on RTCP bandwidth and participants
  - `compute_interval()` with [0.5, 1.5] randomization per §6.3.5
  - Sender/receiver bandwidth separation (25%/75%) per §6.3.1
  - Initial interval halving per §6.3.6
  - Timer reconsideration for membership changes
  - `IntervalBounds` for interval validation
  - Constants: `RTCP_MIN_INTERVAL_SECS`, `RTCP_BANDWIDTH_FRACTION`, `RTCP_COMPENSATION_FACTOR`

**proto-dialog (RFC 6665 §7.2)**

- Event package validation (`subscription.rs`):
  - `EventPackageRegistry` for IANA registration validation per RFC 6665 §7.2
  - `EventPackageValidation` enum: Valid, UnregisteredAllowed, Invalid
  - `IANA_REGISTERED_EVENT_PACKAGES` constant with all known packages
  - `validate()` - validates event type against registry
  - `is_iana_registered()` - checks IANA registration status
  - `add_custom_package()` / `remove_custom_package()` - extension support
  - Strict mode (rejects unregistered) vs permissive mode (warns only)
  - Case-insensitive validation
  - Convenience functions: `validate_event_package()`, `is_event_package_registered()`

**proto-sdp (RFC 4566 §5.11)**

- Repeat times r= line support (`session.rs`):
  - `RepeatTimes` struct per RFC 4566 §5.11
  - `TimeValue` with compact notation support (d/h/m/s suffixes)
  - `Timing` extended with `repeat_times` field
  - `RepeatTimes::parse()` / `to_string()` for r= line handling
  - `TimeValue::from_days()`, `from_hours()`, `from_minutes()`, `from_seconds()`
  - `TimeValue::to_compact_string()` for efficient encoding
  - `RepeatTimes::daily()` / `weekly()` convenience constructors
  - `is_valid()` validation (interval, duration, offsets)
  - Full SDP parsing/generation roundtrip support
  - Exported `Origin`, `Timing`, `RepeatTimes`, `TimeValue` from lib.rs

#### RFC Compliance Gaps - Phase 18 Completion

**proto-ice (RFC 8445 §6.2, §9-10, RFC 7675)**

- ICE connectivity check implementation (`connectivity.rs`):
  - `ConnectivityCheck` struct for STUN-based connectivity verification
  - `ConnectivityChecker` with triggered check queue per RFC 8445 §6.1.4
  - `IceStunServer` for processing STUN Binding requests/responses
  - `CheckResult` states: Success, Failure, Timeout, RoleConflict, InvalidCredentials
  - USE-CANDIDATE nomination for controlled/controlling role
  - Role conflict handling with 487 error response
  - Transaction ID generation and tracking

- ICE consent and keepalive implementation (`consent.rs`):
  - `ConsentTracker` with 5-second check interval per RFC 7675
  - 30-second consent timeout with automatic expiration
  - `KeepaliveTracker` with 15-second STUN Binding indications
  - `ConsentKeepaliveManager` combining consent and keepalive logic
  - `ConsentState` enum: Pending, Granted, Expired
  - `ConsentKeepaliveAction` enum for poll-based state machine

**proto-dtls (RFC 5764)**

- SRTP keying material export (`srtp_export.rs`):
  - `SrtpKeyExporter` for DTLS-SRTP key derivation
  - `EXTRACTOR-dtls_srtp` exporter label per RFC 5764 §4.2
  - 88-byte keying material layout (2×32-byte keys + 2×12-byte salts)
  - `UseSrtpExtension` encode/decode for use_srtp TLS extension
  - HKDF-SHA384 PRF for CNSA 2.0 compliant key derivation
  - Support for AEAD_AES_256_GCM profile (profile ID 0x0008)

#### Crate Extraction: Complete proto-* Stack

- Extracted all SIP application crates into standalone `proto-*` crates for reuse:
  - `proto-sip`: RFC 3261 SIP protocol parsing and generation
  - `proto-transaction`: RFC 3261 §17 transaction state machine
  - `proto-dialog`: RFC 3261 §12 dialog management, RFC 3515 REFER, RFC 4028 session timers
  - `proto-b2bua`: RFC 7092 B2BUA taxonomy, RFC 5853 SBC requirements
  - `proto-registrar`: RFC 3261 §10 registration, RFC 5626 outbound, RFC 5627 GRUU
- All proto-* crates are standalone with minimal dependencies (no SBC-specific code)
- Designed for reuse by SBC and future Call Manager projects
- Publishable to crates.io as independent libraries

#### RFC Compliance Improvements

**proto-transaction (RFC 3261 §17, RFC 3262)**

- CSeq validation for transaction matching (RFC 3261 §17.1.3):
  - `CSeqTracker` struct for tracking sequence numbers and methods
  - `CSeqValidation` enum: Valid, Retransmission, TooLow, MethodMismatch
  - Request validation with `validate()` and response correlation with `validate_response()`
- RFC 3261 branch magic cookie constant (`RFC3261_BRANCH_MAGIC = "z9hG4bK"`)
- UPDATE method transaction support (RFC 3311) using non-INVITE state machine
- Reliable provisional responses (RFC 3262 - 100rel):
  - `RAck` header parsing and formatting
  - `ReliableProvisionalTracker` for UAS-side PRACK management
  - `ClientReliableProvisionalTracker` for UAC-side tracking
  - RSeq sequence management with T1/T2 retransmission timers
  - `supports_100rel()` and `requires_100rel()` header parsing

**proto-sip (RFC 3261, RFC 3327)**

- Path header support (RFC 3327) for proxy routing:
  - `HeaderName::Path` variant with `allows_multiple() = true`
  - Helper methods: `path_values()`, `add_path()`, `prepend_path()`
- Routing module (`routing.rs`) with Route/Record-Route processing:
  - `process_record_route()` for UAC/UAS route set construction
  - `construct_request_route()` for in-dialog request routing
  - Loose routing (`lr` parameter) detection and handling

**proto-dialog (RFC 3261 §12, RFC 3515, RFC 4028, RFC 6665)**

- Multi-dialog forking support (RFC 3261 §12.2.2):
  - `ForkKey` struct for matching forked responses by Call-ID and local tag
  - `ForkedDialogSet` for managing parallel early dialogs from proxy forking
  - Methods: `receive_provisional()`, `receive_2xx()`, `receive_error()`
  - Auto-termination of non-confirmed dialogs when one is confirmed
  - `dialogs_to_terminate()` returns list of dialogs needing BYE/CANCEL
- Enhanced REFER support (RFC 3515):
  - `ReferHandler` for transfer request management
  - `ReferSubscriptionState`: Pending, Active, Terminated
  - Implicit subscription lifecycle tracking
- Session timer improvements (RFC 4028):
  - `SessionTimerNegotiation` for offer/answer session timer handling
  - `handle_422_response()` for Min-SE negotiation
  - `RefresherRole` enum: UAC, UAS, Unspecified
- Event notification framework (RFC 6665):
  - `EventPackage` for event type identification (presence, dialog, message-summary)
  - `Subscription` for subscriber-side subscription management
  - `Notifier` for server-side subscription handling
  - `SubscriptionState`: Pending, Active, Terminated
  - `SubscriptionStateHeader` parsing and formatting
  - `TerminationReason` enum for subscription termination causes

**proto-b2bua (RFC 7092, RFC 5853, RFC 3960)**

- B2BUA mode characteristics (`mode.rs`):
  - `ModeCharacteristics` with SDP modification, media handling, topology hiding per mode
  - `SdpModification`: Passthrough, RewriteConnection, FullModification
  - `MediaHandling`: None, Relay, Inspect, Terminate
  - `TopologyHiding`: None, SignalingOnly, Full
- SDP rewriting for media anchoring (`sdp_rewrite.rs`):
  - `SdpRewriter` with mode-based SDP modification
  - `rewrite_offer_for_b_leg()` and `rewrite_answer_for_a_leg()`
  - Connection (`c=`) and media port (`m=`) rewriting
  - IPv4 and IPv6 address support
  - Hold/Resume SDP direction handling: `rewrite_for_hold()`, `rewrite_for_resume()`
- Helper functions: `extract_media_address()`, `is_hold_sdp()`, `is_connection_hold()`
- `SdpRewriteContext` for per-leg address management
- Early media handling (RFC 3960):
  - `EarlyMediaHandler` for 183 Session Progress with SDP
  - `EarlyMediaMode`: None, LocalRingback, Relay, Gate
  - `EarlyMediaSession` for per-leg early media state
  - `EarlyMediaAction` enum for handler responses
  - `is_early_media_response()` and `should_setup_early_media()` helpers

**proto-registrar (RFC 3261 §10, RFC 5626, RFC 5627)**

- GRUU service (RFC 5627):
  - `GruuService` for pub-gruu and temp-gruu generation
  - `GruuEntry` with instance association and expiration
  - Lookup methods: `lookup_by_gruu()`, `lookup_by_contact()`
  - GRUU parameter formatting in Contact header
- Outbound support improvements (RFC 5626):
  - Instance-ID and Reg-ID parameter handling
  - Outbound binding key generation: `{aor}:{instance_id}:{reg_id}`
  - Flow token support for connection reuse

#### Crate Extraction: proto-sip

- Extracted `sbc-sip` into standalone `proto-sip` crate for reuse
  - `proto-sip`: RFC 3261 compliant SIP protocol parsing and generation
  - Standalone crate with no SBC-specific dependencies (only `thiserror`, `bytes`)
  - Designed for reuse by SBC and future Call Manager projects
  - Publishable to crates.io as independent library

#### RFC 3261 Compliance Improvements (proto-sip)

- Structured header parsing module (`header_params.rs`):
  - `ViaHeader`: Parsed Via with transport, host, port, branch, received, rport, ttl, maddr
  - `NameAddr`: Parsed From/To/Contact with display-name, URI, tag, parameters
  - `CSeqHeader`: Parsed CSeq with sequence number and method
  - `MaxForwardsHeader`: Parsed Max-Forwards with decrement logic
  - Via branch magic cookie validation (`z9hG4bK` prefix)
  - Random tag and branch generation utilities
- Extension method support per RFC 3261 Section 7.1:
  - `Method::Extension(String)` variant for custom methods
  - Unknown methods now parse successfully instead of error
  - `is_extension()` and `is_rfc3261_core()` classification methods
- Mandatory header validation:
  - `Headers::validate_request_headers()` - Via, To, From, Call-ID, CSeq, Max-Forwards
  - `Headers::validate_response_headers()` - Via, To, From, Call-ID, CSeq
- New header convenience methods:
  - `via_parsed()`, `via_all_parsed()`, `via_branch()`
  - `from_parsed()`, `to_parsed()`, `from_tag()`, `to_tag()`
  - `cseq_parsed()`, `max_forwards()`, `contact_parsed()`, `expires()`
- Additional RFC 3261 Section 20 headers:
  - Content-Disposition, Content-Language, Min-Expires
  - Accept, Accept-Encoding, Accept-Language
  - Alert-Info, Call-Info, Date, Error-Info, In-Reply-To
  - MIME-Version, Organization, Priority, Reply-To, Retry-After
  - Server, Subject, Timestamp, User-Agent, Warning
  - Allow-Events, Session-Expires, Min-SE
  - P-Asserted-Identity, P-Preferred-Identity, Reason
  - Refer-To, Referred-By, Replaces
- Additional compact form support: Subject (s), Refer-To (r), Allow-Events (u), Event (o)
- URI parameter accessors: `user_param()`, `is_phone()`, `method_param()`, `ttl()`, `maddr()`
- `HeaderName::allows_multiple()` for multi-value header validation

#### SIP Authentication (RFC 2617)

- New authentication module (`auth.rs`):
  - `DigestChallenge`: Parsed WWW-Authenticate/Proxy-Authenticate headers
  - `DigestCredentials`: Parsed Authorization/Proxy-Authorization headers
  - `DigestAlgorithm`: MD5, SHA-256, SHA-512-256 support
  - `Qop`: Quality of Protection (auth, auth-int)
  - Stale nonce detection support
  - Round-trip parsing and generation

#### Message Builder Utilities

- New builder module (`builder.rs`):
  - `RequestBuilder`: Fluent API for constructing SIP requests
  - `ResponseBuilder`: Fluent API for constructing SIP responses
  - Automatic header generation (Content-Length, Via branch, tags)
  - Convenience methods: `invite()`, `register()`, `ok()`, `unauthorized()`
  - Auto-copy headers from request to response
  - SDP body helpers with Content-Type
- ID generation utilities:
  - `generate_call_id()`: Thread-safe unique Call-ID generation
  - `generate_branch()`: RFC 3261 compliant branch with magic cookie
  - `generate_tag()`: Unique tag generation for From/To headers

#### Transport Definitions (RFC 3261, RFC 7118)

- New transport module (`transport.rs`):
  - `Transport` enum: UDP, TCP, TLS, SCTP, WS, WSS, DTLS-UDP
  - Transport validation and properties
  - `is_reliable()`, `is_secure()`, `default_port()`
  - RFC 3261 core transport identification

#### Safety-Critical Code Compliance

- NASA "Power of 10" rules compliance documentation
- Debug assertions for invariant checking (Rule 5)
- Loop bounds documentation (Rule 2)
- All functions have bounded execution
- Power of 10 Rule 4 compliance: Refactored 10 functions exceeding 60 lines into smaller helpers:
  - `uc-policy/condition.rs`: Extracted `match_ip()`, `match_optional_string()`, `evaluate_all()`, `evaluate_any()` helpers
  - `proto-sdp/session.rs`: Created `SdpParseState` struct with 13 helper methods for SDP parsing
  - `proto-sip/auth.rs`: Extracted `get_required_param()`, `filter_extra_params()` for digest auth parsing
  - `proto-sip/uri.rs`: Extracted `parse_uri_params()`, `parse_user_info()`, `parse_host_port()`, `parse_uri_headers()`
  - `proto-sip/header_params.rs`: Extracted `parse_quoted_display_name()`, `extract_display_name()`, `extract_uri_and_params()`, `parse_nameaddr_params()`
  - `uc-cdr/format.rs`: Extracted `add_required_fields()`, `add_optional_fields()`, `add_timing_fields()`, `format_custom_fields()`
  - `uc-transport/tcp.rs`: Extracted `create_tcp_socket()`, `configure_socket_options()`, `bind_and_listen()`, `socket_to_tokio_listener()`
  - `proto-ice/candidate.rs`: Extracted `parse_sdp_core_fields()`, `parse_sdp_transport()`, `parse_sdp_address()`, `parse_sdp_optional_fields()`, `parse_related_address()`
  - `proto-rtp/packet.rs`: Extracted `parse_first_byte()`, `parse_second_byte()`, `parse_csrc_list()`, `parse_extension_header()`
  - `uc-routing/router.rs`: Extracted `resolve_trunk_group()`, `select_trunk_from_group()`

### Fixed

- Comprehensive clippy lint fixes across 73 files in proto-*, uc-*, and sbc-daemon crates:
  - Added `#[allow(clippy::unwrap_used, clippy::expect_used)]` to test modules
  - Fixed `Attestation::from_str()` to use `Attestation::parse()` in proto-stir-shaken
  - Fixed type mismatches for `&NameAddr` and `&Candidate` parameters
  - Removed `.unwrap()` calls on unit type returns
  - Added numeric literal separators (e.g., `604_800`, `0x1234_5678`)
  - Fixed float comparisons to use epsilon-based comparison
  - Added `Default` implementations for types with `new()` constructors
  - Converted constant assertions to `const _: () = { assert!(...) };` blocks
  - Fixed similar variable name warnings with `#[allow(clippy::similar_names)]`
  - Fixed wildcard patterns in match arms
  - Added crate-level allows for `significant_drop_tightening`, `future_not_send`, `unused_async`
  - Converted `match` expressions to `let...else` where appropriate
  - Fixed cast truncation warnings with explicit `#[allow]` attributes
  - Fixed enum variant name warnings with `#[allow(clippy::enum_variant_names)]`
  - Fixed struct field name warnings with `#[allow(clippy::struct_field_names)]`

### Removed

- `sbc-sip` crate (replaced by `proto-sip`)

### Changed

- `sbc-daemon`: Now depends on `proto-sip` instead of `sbc-sip`
- `sbc-transaction`: Now depends on `proto-sip` instead of `sbc-sip`
- `sbc-dialog`: Now depends on `proto-sip` instead of `sbc-sip`
- `sbc-dtls/cipher_suite.rs`: Rewritten for CNSA 2.0 compliance (only AES-256-GCM-SHA384)
- `sbc-dtls/Cargo.toml`: Removed webrtc-dtls dependency
- `sbc-codecs/g722.rs`: Now uses pure Rust ADPCM implementation via `G722AdpcmCodec`

---

#### Phase 17: Complete Stub Implementations

- Custom DTLS 1.2 implementation with aws-lc-rs replacing webrtc-dtls
  - `sbc-dtls/record.rs`: DTLS record layer with AES-256-GCM encryption
  - `sbc-dtls/handshake.rs`: Full handshake state machine (client and server)
  - TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 cipher suite (0xC02C)
  - P-384 ECDHE key exchange via `sbc-crypto`
  - TLS 1.2 PRF using HMAC-SHA384
  - SRTP keying material export per RFC 5764
  - Anti-replay protection with 64-bit sliding window
  - Cookie-based DoS protection (HelloVerifyRequest)
- STUN client implementation for server-reflexive candidate gathering
- TURN client implementation for relay candidate gathering
- ICE candidate gathering state machine updates
- G.722 ADPCM codec (pure Rust implementation)
  - QMF filter banks for sub-band splitting
  - Lower and higher band ADPCM encoding/decoding
- Opus FFI bindings via optional `opus-ffi` feature (audiopus crate)
- HMAC-SHA384 functions in `sbc-crypto/hkdf.rs` for TLS PRF

### Fixed

- Clippy warnings in `sbc-codecs` (format strings, bool_to_int_with_if, similar_names)
- Thread safety for `G722Codec` using `Mutex` instead of `RefCell`

---

#### Phase 1-2: Foundation & Transport
- Initial workspace structure with 27 crates organized in 9 layers
- Foundation crates: `sbc-types`, `sbc-crypto`, `sbc-audit`, `sbc-config`
- CNSA 2.0 cryptographic compliance enforcement via `sbc-crypto`
- NIST 800-53 Rev5 audit logging infrastructure via `sbc-audit`
- Transport crates: `sbc-transport`, `sbc-dtls`
- Project documentation: `CONTRIBUTING.md`, `CHANGELOG.md`
- Compliance documentation: `docs/NIST-800-53-CONTROLS.md`, `docs/CNSA-2-COMPLIANCE.md`

#### Phase 3: Protocol Core
- `sbc-sip`: SIP message parsing and generation
- `sbc-sdp`: SDP offer/answer model
- `sbc-rtp`: RTP packet handling
- `sbc-srtp`: Custom CNSA 2.0 compliant SRTP (AES-256-GCM, SHA-384 KDF)

#### Phase 4: NAT/ICE
- `sbc-stun`: STUN client/server
- `sbc-turn`: TURN relay
- `sbc-ice`: Full ICE implementation

#### Phase 5: Media Engine
- `sbc-codecs`: Opus, G.711 (pure Rust), G.722 codec support
- `sbc-media-engine`: Media relay and pass-through modes

#### Phase 6: SIP Application
- `sbc-transaction`: SIP transaction state machine
- `sbc-dialog`: SIP dialog management with session timers
- `sbc-b2bua`: B2BUA core per RFC 7092
- `sbc-registrar`: SIP registration with B2BUA and proxy modes

#### Phase 7: Security Services
- `sbc-stir-shaken`: STIR/SHAKEN with ES384 only (no ES256 per CNSA 2.0)
- `sbc-acl`: Access control lists with CIDR network matching
- `sbc-dos-protection`: Token bucket rate limiting with per-IP tracking

#### Phase 8: Orchestration & Management
- `sbc-policy`: Policy engine with conditions, actions, rules, and priority ordering
- `sbc-routing`: Dial plans, trunk management, LCR, and failover routing
- `sbc-cdr`: Call Detail Records with JSON/CSV export
- `sbc-api`: REST API framework with request/response types and routing
- `sbc-metrics`: Prometheus metrics (counters, gauges, histograms)
- `sbc-health`: Kubernetes liveness/readiness probes and health checks

#### Phase 9: Binaries & Integration
- `sbc-daemon`: Main SBC daemon with configuration loading, health checks, and graceful shutdown
- `sbc-cli`: Command-line interface with status, config, calls, health, and metrics commands
- `sbc-integration-tests`: Integration test suite for cross-crate testing

#### Phase 10: Async Runtime Integration

- Tokio async runtime integration in `sbc-daemon`
- Async UDP transport listeners with `sbc-transport` integration
- Unix signal handling with tokio (SIGTERM, SIGINT, SIGHUP)
- Async event loop for message processing with per-transport receive tasks
- Graceful shutdown with broadcast-based notification
- Health check polling loop with configurable interval
- Structured logging via tracing and tracing-subscriber

#### Phase 11: SIP Stack Integration

- SipStack module coordinating `sbc-sip`, `sbc-transaction`, `sbc-dialog`, `sbc-b2bua`, and `sbc-registrar`
- ProcessResult enum for message routing decisions (Response, Forward, NoAction, Error)
- SIP method handlers: REGISTER, INVITE, ACK, BYE, CANCEL, OPTIONS
- SIP processing integrated into transport receive loop
- Transaction, dialog, and call state management structures
- Support for both B2BUA registrar and proxy modes

#### Phase 12: Media Pipeline Integration

- MediaPipeline module coordinating `sbc-rtp`, `sbc-srtp`, `sbc-dtls`, `sbc-media-engine`, and `sbc-codecs`
- RTP/SRTP packet processing with relay and pass-through modes
- DTLS-SRTP key exchange for secure media transport
- Codec negotiation via CodecRegistry
- Session management with A-leg/B-leg addressing
- RTP sequence tracking and statistics

#### Phase 13: ICE/NAT Traversal Integration

- IceManager module coordinating `sbc-ice`, `sbc-stun`, and `sbc-turn`
- ICE session lifecycle management (create, gather, check, close)
- Candidate gathering with host and server-reflexive candidates
- Connectivity check state machine integration
- ICE-lite mode for server-side optimization
- STUN binding request/response processing
- ICE restart support for mid-session renegotiation
- Session statistics and monitoring

#### Phase 14: REST API Server

- ApiServer module providing HTTP management interface via axum
- Liveness probe endpoint (`GET /healthz`)
- Readiness probe endpoint (`GET /readyz`)
- Health status endpoint (`GET /api/v1/system/health`)
- Prometheus metrics endpoint (`GET /api/v1/system/metrics`)
- Server statistics endpoint (`GET /api/v1/system/stats`)
- Version endpoint (`GET /api/v1/system/version`)
- Calls listing endpoint (`GET /api/v1/calls`)
- Registrations listing endpoint (`GET /api/v1/registrations`)
- Graceful shutdown integration with SIP server
- JSON serialization for all API responses

#### Phase 15: Production Hardening

- Graceful shutdown with connection draining
  - ConnectionTracker for active calls, transactions, and registrations
  - Configurable drain timeout with periodic polling
  - DrainResult reporting with statistics
  - ForcedShutdown phase when timeout exceeded
- Configuration hot-reload via SIGHUP
  - Async config reload loop monitoring shutdown signal
  - ConfigReloadResult with change detection
  - Section-level change tracking (general, transport, media, security, logging)
- HTTPS support for API server
  - TLS 1.3 with CNSA 2.0 compliant cipher suites
  - Certificate and key loading from PEM files
  - tokio-rustls integration for async TLS
- Rate limiting integration with sbc-dos-protection
  - Per-IP token bucket rate limiting for SIP messages
  - Configurable via rate_limit section in config
  - RateLimitAction handling (Allow, Throttle, Reject, Block)
  - rate_limited counter in server statistics

#### Phase 16: Deployment & Operations

- Multi-stage Dockerfile for optimized container images
  - Rust 1.85 builder stage with cmake, pkg-config, libssl-dev
  - Minimal debian:bookworm-slim runtime image
  - Non-root user (UID 1000) for security
  - Health check via `sbc-cli health --quiet`
  - Exposed ports: SIP (5060/udp, 5060/tcp, 5061/tcp), API (8080, 8443), RTP (16384-16484/udp)
- Kubernetes manifests for production deployment
  - Namespace with Pod Security Standards (restricted)
  - Deployment with security context (non-root, read-only filesystem, dropped capabilities)
  - Services: LoadBalancer for SIP, ClusterIP for API and metrics
  - RBAC with minimal ServiceAccount permissions
  - PodDisruptionBudget (minAvailable: 1)
  - NetworkPolicies for defense in depth
- Helm chart for parameterized deployment
  - Configurable replicas, resources, and autoscaling
  - HorizontalPodAutoscaler support
  - ServiceMonitor for Prometheus Operator integration
  - Full config.toml templating from values.yaml
  - Network policies and security contexts
- Operational runbook documentation
  - Deployment procedures (Docker, Kubernetes, Helm)
  - Configuration hot-reload instructions
  - Graceful shutdown procedures
  - Monitoring and alerting guidance
  - Troubleshooting guide
  - Incident response procedures (P1-P4)
  - CNSA 2.0 compliance checklist
  - Maintenance procedures (certificate rotation, upgrades, backup/recovery)

### Security

- Enforced `#![forbid(unsafe_code)]` across all crates (documented exceptions only)
- CNSA 2.0 algorithm restrictions: AES-256 only, SHA-384+ only, P-384+ curves only
- Forbidden algorithms compile-time blocked: SHA-256, P-256, AES-128
- STIR/SHAKEN uses ES384 exclusively (ES256 forbidden)
- Container security: non-root user, read-only filesystem, dropped capabilities
- Kubernetes Pod Security Standards: restricted profile enforced
- Network segmentation via NetworkPolicies

[Unreleased]: https://github.com/usg/usg-uc-sbc/compare/v0.1.0...HEAD
