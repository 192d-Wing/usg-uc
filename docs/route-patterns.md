# Route Pattern Reference

Route patterns decide which calls to a trunk the SBC refuses, and to which trunk groups it routes the others. They are evaluated for calls that no registered phone answers, whether they come from a phone or from a trunk. Which patterns apply depends on the Calling Search Space (CSS) of the call:

| CSS of the call | Blocked patterns that apply | Routing patterns that apply |
|-----------------|-----------------------------|-----------------------------|
| The trunk group it arrived on names one (`css_id`) | those of that CSS | those of that CSS |
| None, and `routing.default_css` is not set | those of **every** partition | none |
| None, and `routing.default_css` names an existing CSS | those of the default CSS | those of the default CSS |
| The CSS, or the default CSS, does not exist | those of **every** partition | none |

A registered phone has no CSS of its own, so its calls never use the first row. A call that no pattern matches goes on to the dial plan.

Not subject to blocked patterns are calls that a registered phone answers, directly or through a DID mapping, and emergency calls. While the DID mappings are not loaded, the SBC does not know that a DID belongs to a phone, so a block can refuse a call to it.

Saved patterns are in force from the start of the daemon. Before the call routing policy change (2026-12), patterns saved through the API had no effect on live calls: review them before you upgrade from an earlier release.

Implementation notes:

- Matching is implemented in `uc-routing::SbcRouter` and is wired into `sbc-daemon` (`sip_stack/route_policy.rs`). There is one router per daemon: the start-up load and the gRPC sync write it, and calls are routed by it (test `e2e_tests.rs::a_saved_block_refuses_the_next_call`).
- The REST API for partitions, CSS, route patterns, route lists and trunk groups is served by **`sbc-api-server`** (default port 8080), not by `sbc-daemon`. Changes are pushed to the daemon over gRPC (`SbcSyncService`, `TrunkSyncService`), which updates the live router of that daemon. Other daemons of the site apply a change at their next start (POA&M-534). In the Helm chart, a pattern saved in the central configuration needs a restart of the daemon (POA&M-382).
- One validator (`sbc-config-store/src/route_policy.rs`) checks partitions, CSSs, route patterns and route lists in the site API, the central API and the daemon.
- If the saved patterns cannot be loaded at start, the daemon refuses non-emergency calls to trunks with 500 and `Retry-After: 30` and tries again every 30 seconds.
- `uc-routing::RoutePattern` carries its own number `transform`, applied inside `SbcRouter::route` before the route list/group is resolved. The REST API accepts it as `transform_type` / `transform_value` (validated on create/update), and the daemon sets it on the pattern (`parse_route_pattern`).

## Pattern Types

Numbers are compared in canonical form, so a pattern may hold only the characters `0-9`, `*`, `#` and `A`-`D`, with an optional leading `+`; a wildcard also `X` and one trailing `.`. Separators, spaces and an empty pattern are refused.

The leading `+` counts. A pattern that starts with `+` matches only numbers dialled with `+`; a routing pattern without it matches only numbers dialled without it. Only a **blocked** pattern without `+` matches both forms, see [Blocked Patterns](#blocked-patterns).

### Prefix (default)

Matches numbers that **start with** the given digits.

| Pattern | Matches | Does Not Match |
|---------|---------|----------------|
| `+1213` | +12131234567, +12139160002 | +14151234567 |
| `911` | 911, 9114 | 811 |
| `+1` | +12131234567, +18005551234 | +442071234567 |

### Exact

Matches the number **exactly** (no partial matching).

| Pattern | Matches | Does Not Match |
|---------|---------|----------------|
| `+12139160002` | +12139160002 | +12139160003 |
| `911` | 911 | 9114, 91 |

### Wildcard

Uses special characters for flexible matching:

- **`X`** = any single digit (0-9)
- **`.`** = any remaining digits (greedy, matches rest of string)
- All other characters match literally

| Pattern | Matches | Does Not Match |
|---------|---------|----------------|
| `+1XXXXXXXXXX` | +12131234567, +18005551234 | +442071234567, +1213123456 |
| `+1213XXXXXXX` | +12131234567, +12130000000 | +14151234567 |
| `9.` | 911, 9876543210 | 811 |
| `+1.` | +12131234567, +1 | +442071234567 |
| `XXXX` | 1234, 9876 | 123, 12345 |
| `+1XXX555XXXX` | +12135551234 | +12135561234 |

### Any

Matches **all numbers** unconditionally. Used as a catch-all or default route. The `pattern` field is not needed.

### Regex (library-only)

`uc-routing::DialPattern::Regex` exists in the routing library, but `regex` is not an accepted `pattern_type` anywhere a pattern enters the daemon. The REST API answers 400, and the gRPC sync, the start-up load and the seed file refuse it (`sbc-config-store/src/route_policy.rs`). TOML dial-plan loading rejects it via `DialPattern::from_kind`. Regex patterns cannot be created through the REST API.

## Route Pattern Fields

| Field | Required | Description |
|-------|----------|-------------|
| `id` | Yes | Unique identifier (e.g., `rp-emergency`) |
| `pattern` | Yes, except for `any` | The pattern string (see types above) |
| `pattern_type` | No | `prefix` (default), `exact`, `wildcard`, or `any` (exact, lower-case spelling). Any other value (including `regex`, `Prefix`, padded strings) or a non-string is rejected: the REST API answers 400. The daemon also refuses such a pattern from the database, a sync or the seed file, logs and audits it (`route-policy-rejected`) and keeps the previous version; for a block see [Blocked Patterns](#blocked-patterns). The `sbc_route_pattern_rejected_total` gauge counts daemon-side rejections. |
| `partition_id` | Yes | Partition this pattern belongs to |
| `route_group_id` | No | Trunk group to route matched calls to |
| `route_list_id` | No | Route list (ordered route groups; overrides route_group_id). See [Route List Failover](#route-list-failover) below. |
| `blocked` | No | `true` or `false` (default); any other value is refused. `true` rejects any call to a trunk that matches this pattern and to which it applies (see the table at the top) with **403 Forbidden** (checked before normal matches). Fails closed: no dial-plan or `default_trunk_group` fallback. Write block patterns without a leading `+` (e.g. `1900`); see Blocked Patterns below. |
| `description` | No | Human-readable description |
| `priority` | No | Lower number = higher priority (default: 100) |
| `transform_type` | No | Digit manipulation applied to the dialled number before routing: `none` (default), `strip_prefix`, `add_prefix`, `replace_prefix`, `replace`. Same spelling as dial-plan entries. |
| `transform_value` | With a transform | `strip_prefix`: number of leading digits to remove (> 0). `add_prefix`: digits to prepend. `replace_prefix`: `from|to`. `replace`: the whole replacement number. The API rejects a missing or malformed value with 400. |

## Routing Chain

``` mermaid
flowchart TD
    call["Call to a trunk"] --> tg["CSS of the trunk group it arrived on,<br>else routing.default_css"]
    tg --> css["Calling Search Space<br>(ordered list of Partitions)"]
    css --> p1["Partition 1 — Route Patterns<br>(matched by specificity then priority)"]
    p1 -->|match| rg["Route Group<br>(direct trunk selection)"]
    p1 -->|match| rl["Route List<br>(ordered Route Groups, tried in order)"]
    p1 -->|no match| p2["Partition 2 — Route Patterns …"]
    p2 -->|no match| dp["Dial plan, then<br>default trunk group"]
    dp -->|no match| ann["Announcement<br>(&quot;Number Not In Service&quot;)"]
```

## Pattern Specificity

The chart and this section describe a call with a CSS. A call without one is only compared with the blocked patterns of every partition.

Partitions are walked in CSS order and **the first partition containing any match wins**; later partitions are not consulted. Within that partition, when multiple patterns match, the highest specificity *score* wins. The score is a heuristic (`SbcRouter::pattern_specificity`), not a strict class ordering:

| Type | Score |
|------|-------|
| **Exact** | 2 × pattern length |
| **Prefix** | pattern length |
| **Wildcard** | number of literal characters before the first `X` or `.` |
| **Any** / **Regex** | 0 |

In practice this yields Exact > Prefix > Wildcard > Any for patterns of similar length, but a long prefix can outscore a short exact pattern (e.g. `+1213916` prefix scores 8, `911` exact scores 6).

If scores are equal, the `priority` field breaks the tie (lower = preferred). A `blocked` pattern matching the digits in the current partition rejects the call before any other pattern is considered.

### Blocked Patterns

A blocked match ends routing for that call (`SbcRouteOutcome::Blocked` in `uc-routing/src/sbc_router.rs`). The daemon answers **403 Forbidden**, releases admission slots, writes an `AuthorizationDecision` deny audit event with policy `route:blocked` (pattern id in the audit resource only, not in the SIP reason phrase), and increments `sbc_route_blocked_total`. It does **not** fall through to the dial plan or `routing.default_trunk_group`. Test: `sip_stack.rs::blocked_route_pattern_answers_403_without_dial_plan_or_default_fallback`.

- For a call without a CSS (every call from a registered phone, unless `routing.default_css` is set) a block in any partition applies. To limit blocks to some partitions, set `routing.default_css` (Helm: `sbcDaemon.config.default_css`).
- When a transform changes the number, the blocks are tested again on the number the trunk would receive.
- The dialled number is canonicalised first (`uc-types::DialedNumber`): visual separators (`-`, `.`, `(`, `)`, space), `%xx` escapes and URI parameters are removed, so `1-900-555-1212`, `(900)…` and `%2B1900…` are compared in canonical form.
- A block is also tested against the number with its `+` stripped, so a `1900` block catches `+19005551212`. The reverse is not done: a block written `+1900` does **not** catch a national-form dial `19005551212`. Write blocks without `+` (POA&M-535).
- A number dialled after a service code, such as `*67`, starts with that code. If your carrier accepts service codes, add a block for each code with the blocked prefix, for example `*671900` next to `1900` (POA&M-535).
- A malformed document that asks for a block is refused and reported, and never becomes an allowed route: the daemon installs it as a block if its pattern is usable, else it keeps a block saved earlier under that ID. If neither is possible, `sbc_route_blocks_unenforceable` counts it.
- For a call with a CSS, a block in a later partition does not apply if an earlier partition in the CSS already has a routable match.
- Emergency numbers ignore blocks (audited as `route:blocked-ignored`). A near-emergency number such as `+1911` is not exempt.
- An R-URI user that looks numeric but does not parse as a number (for example `+19005551234x`), or is empty or longer than 256 bytes, or has characters not allowed toward a trunk, is never routed to a trunk. The caller gets the same answer as for a number without a route: the announcement "Number Not In Service", or 480 where SRTP is required.

### Route List Failover

The daemon tries the route groups of a list in order (`uc-routing/src/router.rs`, `route_to_groups_for_tls`; test `test_route_to_groups_falls_through_and_lists_later_groups`). A group whose trunks cannot take the call is passed over, and the trunks of later groups are failover targets when an attempt fails, up to `routing.max_failover_attempts` for the call. Limit: the number is transformed once, by the pattern and the first member of the list; a transform of a later member is not applied.

## Examples

The routing examples with `+1` match numbers dialled as `+1...` only. If phones also dial without the `+`, add a second pattern. Write a **block** without the `+`, and give service codes a block of their own:

```json
{
  "id": "rp-block-900",
  "pattern": "1900",
  "pattern_type": "prefix",
  "partition_id": "pt-default",
  "blocked": true,
  "description": "Premium-rate numbers, dialled with or without +"
}
```

### Route all US numbers to a trunk group

```json
{
  "id": "rp-us-domestic",
  "pattern": "+1XXXXXXXXXX",
  "pattern_type": "wildcard",
  "partition_id": "pt-inbound",
  "route_group_id": "rg-internal-phones",
  "description": "US domestic numbers to internal phones"
}
```

### Route emergency calls

```json
{
  "id": "rp-emergency",
  "pattern": "911",
  "pattern_type": "exact",
  "partition_id": "pt-emergency",
  "route_group_id": "rg-psap",
  "priority": 1,
  "description": "Emergency calls to PSAP trunk"
}
```

### Catch-all with route list

```json
{
  "id": "rp-catch-all",
  "pattern_type": "any",
  "partition_id": "pt-default",
  "route_list_id": "rl-failover",
  "priority": 999,
  "description": "Default route with carrier failover"
}
```

### Strip +1 prefix and route

To strip a dialled `+1` before the call reaches the trunk, give the pattern a transform:

```json
{
  "id": "rp-us-e164",
  "pattern": "+1",
  "pattern_type": "prefix",
  "partition_id": "pt-pstn",
  "route_group_id": "rg-carrier",
  "transform_type": "strip_prefix",
  "transform_value": "2"
}
```

`+15551234567` is then routed as `5551234567`. Use `add_prefix` to put a `+1` back on, `replace_prefix` (`"011|+"`) to convert an international dial prefix to E.164, or `replace` to send every match to one fixed number.

## API Examples

These endpoints are served by **`sbc-api-server`** (the address below is an sbc-api instance), and are synced to the daemon over gRPC. `sbc-daemon` itself only exposes read-only `/api/v1/dialplans` and `/api/v1/cdrs` plus `/healthz` and `/readyz`. A `/api/v1/routelists` resource exists alongside the ones shown.

A document that breaks a rule is answered with 400 and not stored. The answer to a stored route pattern says whether it is in force: `applied: true`, or `applied: false` with a `message` when the daemon refused it, did not confirm it or could not be reached. Partitions, CSSs and route lists, and all deletes, do not say so; a failure there is at most in the log of sbc-api (POA&M-533).

### Create a partition

```bash
curl -X POST http://192.168.0.242:8080/api/v1/partitions \
  -H 'Content-Type: application/json' \
  -d '{"id": "pt-inbound", "name": "Inbound Partition"}'
```

### Create a CSS with partitions

`partitions` is required. With an empty list (`[]`) no pattern, and so no block, applies to calls that use the CSS.

```bash
curl -X POST http://192.168.0.242:8080/api/v1/css \
  -H 'Content-Type: application/json' \
  -d '{
    "id": "css-bulkvs",
    "name": "BulkVS Inbound",
    "partitions": ["pt-inbound"]
  }'
```

### Create a route pattern

```bash
curl -X POST http://192.168.0.242:8080/api/v1/routepatterns \
  -H 'Content-Type: application/json' \
  -d '{
    "id": "rp-all-calls",
    "pattern": "+1.",
    "pattern_type": "wildcard",
    "partition_id": "pt-inbound",
    "route_group_id": "rg-internal",
    "description": "Route all US calls to internal phones"
  }'
```

### Assign CSS to a trunk group

```bash
curl -X PUT http://192.168.0.242:8080/api/v1/trunkgroups/rg-bulkvs \
  -H 'Content-Type: application/json' \
  -d '{
    "id": "rg-bulkvs",
    "name": "BulkVS",
    "strategy": "priority",
    "css_id": "css-bulkvs"
  }'
```
