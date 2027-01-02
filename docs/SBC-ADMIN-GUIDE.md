# USG Session Border Controller — Administrator Guide

## Overview

The USG SBC is a SIP Session Border Controller that provides:

- **B2BUA call control** — Back-to-back user agent with full call state management
- **SIP registration** — Binding storage and location service; REGISTER authentication via OIDC Bearer tokens (`SBC_AUTH_MODE=bearer`) or RFC 7616 digest (`[digest_auth]`, HA1 credentials file). Both are off by default and they cannot be combined; REGISTER is unauthenticated unless one of them is enabled.
- **Call routing** — Dial plans with pattern matching, number transforms, trunk selection
- **Media relay** — RTP/SRTP relay (anchored; no transcoding in the live relay path)
- **Header manipulation** — Per-trunk and global SIP header rewriting
- **Topology hiding** — Via/Contact/Call-ID anonymization
- **Rate limiting** — Per-IP and global DoS protection
- **gRPC management API** — Real-time call and registration monitoring (requires `--features grpc`)
- **High availability** — Optional shared registration state in Redis/PostgreSQL (requires `--features cluster`; automatic failover and call-state replication are planned — see [CLUSTERING.md](CLUSTERING.md))

### Architecture

``` mermaid
flowchart LR
    ua["SIP UA<br>(A-leg)"]
    subgraph sbc["USG SBC"]
        b2bua["B2BUA"]
        relay["RTP Relay"]
    end
    trunk["SIP Trunk / PSTN<br>(B-leg)"]
    ua <-->|SIP| b2bua
    b2bua <-->|SIP| trunk
    ua <-->|RTP| relay
    relay <-->|RTP| trunk
```

### Optional pods

The SBC ships as a single `sbc-daemon` binary (or container) that handles
all subsystems in-process. Two subsystems can be split out into dedicated
pods when the deployment grows beyond a single node:

| Pod | Env var switch | What it does |
| --- | --- | --- |
| `sbc-announcement-server` | `SBC_ANNOUNCEMENT_URL` | RTP playback of "number not in service" / "all circuits busy" announcements on a dedicated media node. The daemon retains the SIP dialog; the pod binds the UDP socket and streams PCMU audio. Falls back to in-process if the URL is unset or the pod is unreachable. |
| `sbc-trunk-agent` | `SBC_TRUNK_SERVICES=external` | Carrier REGISTER and SIP OPTIONS health loops running outside the daemon. Reads trunk config from Postgres and pushes status snapshots to the daemon via gRPC. **Deploy exactly one replica** — two agents would double-REGISTER to carriers. |

Both pods use the same fallback pattern: when the env var is absent or
the pod is unreachable, the daemon runs the subsystem in-process, so
single-node deployments require no configuration changes.

See [architecture.md](architecture.md) for the full pod topology diagram.

---

## Installation

### Build from Source

```bash
# Standard build
cargo build --release --bin sbc-daemon

# With gRPC management API
cargo build --release --bin sbc-daemon --features grpc

# With clustering support
cargo build --release --bin sbc-daemon --features full

# CLI tool (basic — status, config, calls, health, metrics)
cargo build --release --bin sbc-cli

# CLI tool with trunk subcommands (connects directly to daemon gRPC :9091)
cargo build --release --bin sbc-cli --features grpc
```

### Binary Location

```
target/release/sbc-daemon
target/release/sbc-cli
```

---

## Configuration

The SBC is configured via a TOML file (default: `sbc.toml`). All sections are optional with sensible defaults.

### Starting the SBC

```bash
# Default config
./sbc-daemon

# Custom config file
./sbc-daemon -c /etc/sbc/sbc.toml

# Verbose logging
./sbc-daemon -c sbc.toml -vvv
```

### Minimal Configuration

```toml
[general]
instance_name = "sbc-01"
max_calls = 10000
max_registrations = 50000

[transport]
udp_listen = ["0.0.0.0:5060"]
```

---

## General Settings

```toml
[general]
# Unique name for this SBC instance (used in Via/Contact headers)
instance_name = "sbc-prod-01"

# Optional cluster identifier
cluster_id = "dc-east-1"

# Maximum concurrent calls
max_calls = 10000

# Extra concurrent calls above max_calls that only emergency calls may use
# (see "Emergency Calls"). Default: 10% of max_calls, at least 1. When set it
# must be 1..=max_calls.
# emergency_reserve_calls = 1000

# Upper bound (seconds) for a trunk's Retry-After on 503. Default 300,
# accepted range 1..=3600.
trunk_retry_after_max_secs = 300

# Maximum registration bindings per node (enforced). Counted by binding key
# (+sip.instance/reg-id, else contact URI) after authentication; a REGISTER
# that would exceed it gets 503 Retry-After: 60. Refreshes, re-registration
# of an existing binding and de-registration are always allowed. Expired
# registrations do not count. 0 is rejected.
max_registrations = 50000
```

---

## Transport Configuration

```toml
[transport]
# UDP listen addresses. A [::] wildcard is dual-stack (IPV6_V6ONLY=0):
# one socket serves IPv4 and IPv6; v4-mapped sources are canonicalized.
udp_listen = ["[::]:5060"]

# SIP-over-TCP listen addresses (dual-stack on [::] like UDP).
tcp_listen = ["[::]:5060"]

# SIP-over-TLS listen addresses. Requires security.tls_cert_path /
# tls_key_path — when the cert paths are not set, TLS listeners are
# skipped at startup with a warning (the daemon serves UDP/TCP only).
tls_listen = ["[::]:5061"]

# SIP over WebSocket (RFC 7118), plain ws only. The WebSocket transport
# does not terminate TLS, so `wss_listen` is rejected by validate_config:
# terminate TLS at a reverse proxy in front of ws_listen, or use tls_listen.
ws_listen = ["0.0.0.0:8080"]
```

If no listeners are configured, the SBC binds to `[::]:5060` (IPv6 with IPv4 fallback).

Stream transports (TCP/TLS) frame messages by `Content-Length`
(RFC 3261 §18.3) and return responses over the connection the request
arrived on. A missing, duplicate (even if equal), malformed or oversized
`Content-Length` on TCP/TLS closes the connection; a request gets a
minimal `400 Bad Request` first (counted in `framing_errors`). WebSocket
messages may omit `Content-Length` (RFC 7118 §5). Failed TLS handshakes
are logged and do not stop the listener.

Stream connection limits (NIST SC-5, SC-10):

```toml
[transport]
max_connections_per_listener = 10000  # pool per TCP/TLS/WS listener (1..=1000000)
max_connections_total = 20000         # node-wide ceiling, all listeners (1..=4000000)
max_connections_per_source = 128      # per IPv4 address / IPv6 prefix, all listeners
                                      # (1..=max_connections_per_listener); raise for
                                      # NATs or PBXs that funnel many phones
handshake_timeout_secs = 10           # TLS and WebSocket handshake deadline (1..=60)
first_message_timeout_secs = 30       # a new connection must send an accepted SIP
                                      # message within this (1..=tcp_idle_timeout_secs)
max_header_bytes = 16384              # bytes before the blank line ending the SIP
                                      # headers; over this closes (1024..=65535)
tcp_idle_timeout_secs = 300           # idle limit afterwards (30..=3600)
ws_require_sip_subprotocol = true     # refuse WS upgrades without `sip` (RFC 7118 §4)
v6_aggregate_prefix_len = 48          # IPv6 aggregate for the caps below (32..=64)
max_connections_per_v6_aggregate = 1024  # per IPv6 aggregate, all listeners (0 = off)
max_connections_per_v4_24 = 1024      # per IPv4 /24, all listeners (0 = off)
```

Aggregate caps (SR-58): every stream connection counts against its
source (`max_connections_per_source`) and also against the source's IPv6
`/v6_aggregate_prefix_len` prefix or IPv4 /24, so one delegated /56 or /48
cannot rotate through its /64s and take the listener pools. 6to4
(`2002::/16`) and NAT64 (`64:ff9b::/96`) sources count in the /24 of
their embedded IPv4 address. The per-source cap is checked first. A
connection refused at the aggregate is closed at accept, counted in
`conn_rejected_per_aggregate` and audited as `per_prefix_conn` (source =
the aggregate prefix or /24 network, threshold = the effective cap).
Configured trunk addresses (the trunk-group hosts that `[rate_limit]`
trusts) skip the aggregate level, so a co-tenant filling a trunk's /24 or
/48 cannot lock the trunk out; the trunk's per-source cap and accept rate
still apply. Only a `v6_aggregate_prefix_len` outside 32..=64 fails the
load. A prefix longer than `rate_limit.ipv6_prefix_len` is clamped to it,
and a cap above `max_connections_per_listener` is clamped to it; each
clamp logs a warning and writes a `ConfigurationChange` audit record
(`Modified`, admin `startup`) with the key and the configured and
effective values. A cap below `max_connections_per_source` is applied as
configured.

> **Tuning for NAT and enterprise sites:** with the defaults, more than
> 1024 concurrent TCP/TLS/WS connections from one IPv4 /24 or one IPv6 /48
> are refused. Size `max_connections_per_v4_24` above the phone count
> behind a large enterprise NAT or carrier-grade NAT pool in one /24, and
> `max_connections_per_v6_aggregate` above the phone count of a site
> delegated one /48 (raise `max_connections_per_source` as well when the
> phones share one NAT address or one /64). A cap of 0 turns that level
> off. The caps apply to every prefix; there is no per-prefix override
> (POA&M-455). Watch for `per_prefix_conn` audit records after a change.
>
> **Many prefixes at once:** the aggregate caps bound one prefix, not a
> spread of them. About `max_connections_per_listener /
> max_connections_per_v6_aggregate` distinct /48s (about 10 at the
> defaults) can still fill one listener pool (POA&M-454). Where no large
> IPv6 site connects, lower `max_connections_per_v6_aggregate` (for
> example to 256) so that more /48s are needed; a cap below
> `max_connections_per_source` is allowed. No pool share is reserved for
> trunks (POA&M-453).

Before a connection's first accepted message (one that parses as SIP),
bare CRLF keep-alives, partial-message drips and unparseable frames do
not count as activity; afterwards CRLF keep-alives keep an RFC 5626 flow
alive. On TCP/TLS a double-CRLF ping is answered with a single-CRLF pong
(RFC 5626 §4.4.1). `max_header_bytes` applies to every stream connection,
including trunk connections the SBC dials; a header block that does not
end within it closes the connection with no response.

Stream work that completes no message is charged to the source's
`rate_limit.per_ip_rps` bucket only, never to the `global_rps` bucket.
Nothing is charged when `rate_limit.enabled = false`.

- **Keep-alive pings.** The first run of pings on a connection in each
  window of max(15 s, `tcp_idle_timeout_secs` / 4) is free, so a UA that
  pings at the RFC 5626 interval always gets its pong. Each faster run
  costs one token. An over-rate ping gets no pong and does not count as
  activity; a blocked source's connection is closed. This is a deviation
  from the RFC 5626 §5.4 MUST: the UA treats the flow as failed after
  10 s (§4.4.1) and recovers it (§4.5), and the reconnect is itself
  subject to the connection and rate limiters.
- **Partial messages.** The first 4,096 bytes buffered for a message not
  yet complete are covered by the message's own token; each further
  4,096 bytes costs one token. Over rate, the connection is closed, so a
  peer sending large messages back-to-back may need a higher
  `per_ip_rps`.
- **WebSocket.** A WS message pays one token whatever its size.

WebSocket upgrades run off the accept loop under `handshake_timeout_secs`,
the reply echoes `Sec-WebSocket-Protocol: sip`, and WS messages and frames
are capped at 65,535 bytes. Each WS message must hold one complete SIP
message (RFC 7118 §5). An incomplete one is discarded, counted as a
framing error, costs one token (over rate closes the connection) and is
never joined to the next. Bytes after the first SIP message in a WS
message are discarded and counted as a framing error.

Accept admission (NIST SC-5, SC-7). Every stream accept is checked in
this order before any TLS or WebSocket handshake: a source blocked by the
stream per-source rate limiter (`[rate_limit]`) is dropped (a block earned
over UDP does not apply, and a configured trunk is not refused for a block
on its IPv6 prefix); then, on TCP and TLS
listeners, the per-source accept rate; then the connection caps above. TLS
connections then take a per-source handshake slot, and a node-wide slot
once the client has sent its first bytes; both are released as soon as the
handshake ends:

```toml
[transport]
accept_rate_per_source = 20     # new TCP/TLS connections/s per IPv4 address /
                                # IPv6 prefix, all listeners (0..=100000; 0 = off)
accept_burst_per_source = 50    # accepts at once (accept_rate_per_source..=1000000, >= 1)
max_handshakes_in_flight = 0    # node-wide TLS handshakes in progress
                                # (0..=max_connections_total; 0 = the larger of
                                # 64 per CPU core and max_connections_total / 8,
                                # at least 64, at most max_connections_total)
max_handshakes_per_source = 16  # TLS handshakes per source (>= 1; clamped to
                                # max_connections_per_source and 1/32 of the
                                # pool with a startup warning)
```

These checks apply even with `rate_limit.enabled = false`, and configured
trunks are not exempt from the per-source checks: a trunk that opens many
TLS connections at once needs `accept_rate_per_source` /
`accept_burst_per_source` sized for it.

Each IPv6 aggregate and IPv4 /24 (as for the aggregate connection caps)
also has an accept bucket of 16 times `accept_rate_per_source` and
`accept_burst_per_source` (320/s, 800 at once with the defaults) and may
hold at most 1/8 of the node-wide handshake pool in TLS handshakes at
once. Refusals are audited as `per_prefix_accept_rate` and
`per_prefix_handshake_busy`. Configured trunks skip these aggregate
checks. Size the per-source keys for a site whose phones reconnect
together from one /24 or /48: the aggregate allowance grows with them.

All the `[transport]` connection-limit keys in this section are read at
startup. A SIGHUP that changes one reports it as restart-required and
keeps the running values.

An accept over the source's rate, or over the per-source handshake cap, is
closed at once. The effective per-source handshake cap is the smallest of
`max_handshakes_per_source`, `max_connections_per_source` and 1/32 of the
node-wide pool, so at least 32 sources are needed to fill the pool. When
the pool is auto-sized or the per-source cap is clamped, the daemon logs
the values in force at startup ("Effective TLS handshake limits", plus a
warning when the per-source cap is clamped). A silent connection holds no
node-wide slot. A connection that has sent data and finds the pool full
waits for a slot for a quarter of `handshake_timeout_secs`, at most 1 s,
and is then dropped (counted as `handshake_slot_timeouts`). Once it has a
slot, the handshake must finish within half of `handshake_timeout_secs`,
at most 2 s, or it is dropped (counted as `handshake_slot_hold_timeouts`),
so a client that sends one byte and stalls frees its slot after 2 s. Drops
are audited in aggregate per source as `per_ip_accept_rate`,
`accept_blocked` and `handshake_busy` `RateLimitTriggered` records, not one
log line per socket; waits for a node-wide slot and hold-budget drops are
not audited.

Residual risk (POA&M-440): the pool can still be kept full by an attacker
that sends one byte on each connection from enough sources. With the
defaults (`max_connections_total` 20,000, so 2,500 slots up to 39 cores,
16 handshakes per source, 2 s hold), that takes at least 157 sources
opening about 1,250 connections per second between them (8 per source per
second, inside the default accept rate of 20). While it lasts, new TLS
clients are dropped after their slot wait and must retry. Raise
`max_handshakes_in_flight` or lower `max_handshakes_per_source` to raise
the number of sources needed.

Sources beyond the accept-bucket tracking limit (the smaller of
`rate_limit.max_tracked_sources` and `max_connections_total`) share one
overflow bucket of four times `accept_rate_per_source` with burst
`accept_burst_per_source` (80 per second, burst 50, with the defaults).
Idle buckets are evicted after 60 s, so with the defaults (20,000 tracked)
an IPv6 attacker that opens about 333 accepts per second from distinct /64s
of one /48 keeps the table full, and every new source then shares the
overflow bucket with it (POA&M-440, POA&M-441; see also POA&M-91).

WebSocket listeners apply the blocked-source check, the accept rate and
the connection caps, but not the node-wide handshake slots (the upgrade
costs no crypto). A direct WebSocket peer is keyed on its own address;
behind a proxy listed in `transport.ws_trusted_proxies` each client is
keyed on the address the proxy reports, and also takes a per-source
handshake slot until its upgrade completes (see "WebSocket behind a
reverse proxy" below).

Sizing: the accept bucket is per source key, so phones behind one NAT
address share it. With the defaults, 1,000 phones behind one IPv4 address
reconnecting together get 50 connections at once and then 20 per second, so
the last waits about 48 s. Raise `accept_rate_per_source` (and the burst) for
large NATs or PBXs; `max_connections_per_source` still bounds the total they
hold. Limits are per node: N nodes admit N times the rate.

`accept()` errors tied to one connection (for example a peer that reset
before the accept: ECONNABORTED, ECONNRESET, EPROTO, EPERM) do not slow
the listener and never count toward a back-off. Resource exhaustion (file
descriptor table full, no buffer space, out of memory) backs off, from
10 ms doubling to 1 s, with at most one warning per second; so do
listener-level or unknown errors (EBADF, EINVAL, ENOTSOCK, EOPNOTSUPP,
EFAULT, ...) once 64 arrive with no successful accept (a broken listener
socket).

File descriptors (NIST SC-5, SC-6, CM-6): at startup the daemon raises
its soft `RLIMIT_NOFILE` to the hard limit and checks that
`max_connections_total` + 1024 egress connections + the RTP port range
(`media.rtp_port_max - rtp_port_min + 1`, zero with an out-of-process
media plane) + the SIP listeners + 512 fds of headroom fit. If not, it
lowers `max_connections_total` (and `max_connections_per_listener` /
`max_connections_per_source` to at most it) to fit, logs an error and
records a configuration-change audit event; it refuses to start when
fewer than 64 connections fit (audited as an ungraceful shutdown). The
REST HTTPS connection cap (256) is counted too; the plain-HTTP API is not
(POA&M-212). On systemd hosts set `LimitNOFILE=` in the unit (65536 or
higher with in-process media). Each idle TCP/TLS connection holds a 4 KiB
read buffer and each idle WebSocket connection 8 KiB of buffers. In the
worst case a TLS connection holds about 128 KiB (a 64 KiB message buffer
plus TLS state) and a WebSocket connection about 256 KiB (WS) or 300 KiB
(WSS), because tungstenite buffers do not shrink after a maximum-size
message (`deploy/helm/sbc/DEPLOYING.md` shows the arithmetic); size the
caps against memory at those figures (the Helm chart's 6000 / 8000 fit a 2Gi
pod for TLS).

> **Note:** `ws_require_sip_subprotocol = false` admits WebSocket upgrades
> that offer no subprotocol. This is **not conformant with RFC 7118 §4**
> (the client MUST offer `sip`) and exists only for legacy clients; an
> offer that lists only other subprotocols is still refused.

#### WebSocket behind a reverse proxy (client address)

The daemon does not terminate WSS (`transport.wss_listen` is refused at
load). WebSocket clients reach it through a TLS-terminating reverse proxy
that forwards plain WS to a `ws_listen` address. Without further
configuration every such client has the proxy's address as its source,
so they all share one per-source connection slot, one rate-limit bucket
and one audit identity. These keys make the daemon use the real client
address instead (NIST SC-5, SC-7, AU-3):

```toml
[transport]
ws_listen = ["10.0.5.10:7080"]
ws_trusted_proxies = ["10.0.5.2/32", "10.0.5.3"]  # CIDR or bare IP; default []
ws_client_address = "proxy_v2"  # peer (default) | proxy_v2 | x_forwarded_for | forwarded
ws_max_handshakes_per_proxy = 1024  # 1..=max_connections_per_listener
```

| `ws_client_address` | Client address taken from | Typical proxy |
|---|---|---|
| `peer` | the TCP peer (no proxy handling) | none |
| `proxy_v2` | the PROXY protocol v2 preamble sent before the HTTP upgrade | L4 proxies and load balancers (HAProxy `send-proxy-v2`, Envoy PROXY protocol V2) |
| `x_forwarded_for` | the `X-Forwarded-For` request header | HTTP ingress controllers, nginx `http` |
| `forwarded` | the RFC 7239 `Forwarded` header, `for=` parameter | proxies that emit RFC 7239 |

`ws_trusted_proxies` rules (checked at load): each entry is an IP address
or a CIDR; prefix length 0 is refused (it would trust every address); an
IPv4-mapped entry such as `::ffff:10.0.5.0/120` is treated as the IPv4
network `10.0.5.0/24`. An entry broader than /16 (IPv4) or /48 (IPv6)
loads, but the daemon logs a startup warning.

How the address is chosen:

- The header or preamble is read only when the TCP peer is in
  `ws_trusted_proxies`. From any other peer it is ignored and the peer
  address is used, as with `peer`.
- For `x_forwarded_for` and `forwarded`, the hops are read right to left.
  Hops in `ws_trusted_proxies` are skipped, and the first hop that is not
  trusted is the client. Values a client puts to the left of that hop are
  never parsed or used. If every hop is trusted, the leftmost is used.
  Empty list elements (`a,,b`) and empty `Forwarded` pairs are ignored.
  Quoted `Forwarded` values may use backslash escapes. Only `for=` is
  read: `proto=`, `by=`, `host=` and `X-Forwarded-Proto` are ignored, so
  a client that used WSS to the proxy is recorded as WS (POA&M-457).
- A trusted proxy that sends no header or preamble, or an unparsable,
  `unknown` or obfuscated client address, is refused (HTTP 400 for the
  header modes). So is a PROXY v2 source with port 0 or an unspecified,
  multicast or broadcast address, and a PROXY v2 header with no address
  (`AF_UNSPEC`, UDP or `AF_UNIX`). The daemon never falls back to the
  proxy address. A PROXY v2 header longer than 16 + 536 bytes is refused
  without reading its body.
- A PROXY v2 `LOCAL` header (proxy health check) is admitted under the
  proxy address.

How the connection is admitted and keyed:

- Until the client address is known, a connection from a trusted proxy
  holds a listener and node-wide pool permit and one of the proxy's
  `ws_max_handshakes_per_proxy` pre-handshake slots. A proxy at that cap
  has further connections dropped (`ws_proxy_handshake_busy`).
- The client is admitted as soon as its address is known, before the
  WebSocket upgrade completes: right after the PROXY v2 preamble, or while
  checking the upgrade request for the header modes. Admission applies
  the stream rate limiter's block, the accept bucket, the per-source and
  aggregate connection caps, and the per-source handshake cap, all keyed
  on the client. When the stream rate limiter is busy at that moment, the
  blocked check is repeated on the client once the upgrade completes. A
  refused client is closed before the upgrade (PROXY v2) or answered
  `HTTP 503` with `Retry-After: 5` (header modes); other clients behind
  the same proxy are not affected. A direct (unproxied) WebSocket peer
  gets the blocked check, accept bucket and connection caps on its own
  address, with no handshake slot.
- The flow table, registrations and response routing stay keyed on the
  real socket (the proxy's address and source port), which is unique per
  connection. Two connections that claim the same client address, even
  through different proxies, never replace each other.
- The client address keys per-source admission, stream rate limiting,
  the unauthenticated per-user limiter, the VPS per-source checks,
  framing and admission audit records, SIP audit records, and the CDR
  `source_ip` / `source_port`. The CDR port is 0 when the proxy did not
  carry the client port (`X-Forwarded-For`, or `Forwarded` without one).
  Trunk classification and INVITE source admission stay on the socket, so
  a trusted proxy cannot claim a trunk address. The daemon does not add
  Via `received`/`rport` values; replies ride the connection.
- Refusals are counted in the `ws_proxy_header_missing`,
  `ws_proxy_header_invalid` and `ws_proxy_handshake_busy` statistics (not
  yet exported on the REST or metrics API, POA&M-93; the debug log carries
  each refusal) and audited once per flush as `RateLimitTriggered` records
  under the proxy address (`limit_name` `ws_proxy_header`,
  `ws_proxy_handshake_busy`). Client refusals are audited under the client
  (`per_ip_conn`, `per_ip_accept_rate`, `handshake_busy`, `accept_blocked`,
  and the `per_prefix_*` aggregates).

A non-`peer` mode with an empty `ws_trusted_proxies` fails validation. A
list with mode `peer` is accepted, and the daemon logs a warning at
startup that the list has no effect.

**Upgrade note (SR-59):** WebSocket listeners no longer skip the accept
bucket (the SR-56 exemption is removed). A reverse proxy in front of
`ws_listen` that is not in `ws_trusted_proxies` is an ordinary direct
peer, so every client behind it is charged to the proxy address's accept
bucket (default 20/s, burst 50). List the proxy in `ws_trusted_proxies`
with a `ws_client_address` other than `peer`, or raise
`accept_rate_per_source` / `accept_burst_per_source` to cover the proxy's
connection rate.

Proxy configuration, in generic terms. The proxy must replace or append
to `X-Forwarded-For` / `Forwarded` on the same field line it received
(rightmost element = the address it saw), never add a separate,
earlier line of its own:

- **HAProxy (TCP mode, PROXY v2):** a `mode tcp` frontend that terminates
  TLS, and a backend `server` line pointing at the `ws_listen` address
  with `send-proxy-v2`. Use `ws_client_address = "proxy_v2"`.
- **Envoy:** a TCP proxy with the PROXY protocol upstream transport
  socket set to version V2. Use `ws_client_address = "proxy_v2"`.
- **nginx:** nginx `stream` `proxy_protocol on;` sends only the PROXY v1
  text form, which the daemon does not accept. Use an nginx `http`
  `location` that proxies the WebSocket upgrade (`proxy_http_version 1.1`,
  the `Upgrade` and `Connection` headers) and sets
  `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` (this
  appends), with `ws_client_address = "x_forwarded_for"`.
- **RFC 7239 proxies:** configure the proxy to append a `Forwarded` element
  with `for=` (IPv6 quoted and bracketed, for example
  `for="[2001:db8::1]:4711"`). Use `ws_client_address = "forwarded"`.

> **Security:** list in `ws_trusted_proxies` only proxies you operate, and
> only their own addresses, never a client network. A trusted proxy can
> claim any client address, so it can choose the per-source key and the
> rate-limit bucket, and the source recorded in CDRs and audit records.
> Do not expose `ws_listen` to clients directly when a proxy is trusted;
> restrict it to the proxy network. PROXY v2 TLVs (TLS details, unique
> ID, CRC32c) are ignored, and CDRs do not record that a call came
> through a proxy (POA&M-456). In-daemon WSS termination is tracked as
> POA&M-457.

> **Note:** setting `security.tls_cert_path` also activates HTTPS on the
> REST API. Unless `transport.api_tls_listen` is set, the API server
> switches its main listener to HTTPS-only; set `api_tls_listen` (e.g.
> `"0.0.0.0:8443"`) to keep HTTP on `api_listen` and serve HTTPS
> side-by-side. The Helm chart does this automatically when
> `sbcDaemon.sipTls.secretName` is set.

---

### Zone external IP and STUN discovery (`[[zones]] external_ip`; changed 2026-11-27)

`external_ip` is the address a zone advertises in SDP, Via and Contact when it sits behind NAT. Set it in one of three ways:

| Value | Meaning |
|-------|---------|
| `"203.0.113.10"` | Literal public IP. Preferred: nothing on the network can change it. |
| `"eth2"` | Address of a local interface, resolved at startup. |
| `"stun:<ip>:<port>"` | Ask a STUN server **you operate** (IP literal, e.g. `"stun:192.0.2.1:3478"`) at startup and every `transport.stun_refresh_interval_secs` (default 300). |

**Breaking change (SR-33):** bare `"stun"`, which used a public Internet STUN server, and host-name servers (`"stun:stun.example.com:3478"`) now fail the config load. There is no default STUN server. STUN answers are not authenticated, so:

- The first answer sets the zone's external IP.
- A later answer with a different address is **not applied**. The SBC logs a warning and writes a `ConfigurationChange` audit record (admin `stun-monitor`, description `zone external_ip change refused: ...`) once per distinct answer. Restart the daemon to accept a new address, or set a literal IP.
- `[transport] stun_accept_external_ip_change = true` (default `false`) lets a different address replace the current one, but only after two refreshes in a row return it; the change is logged and audited (`... change applied: ...`). Use it only where the public address really changes (dynamic NAT) and the path to the STUN server is trusted.

Helm (sbc chart): the outside zone's address now comes from `sbcDaemon.config.outside_external_ip`, which is **required**: the public IP, or `stun:<ip>:<port>`. Rendering fails when it is unset or `stun`. Residual risk: NIST POA&M-502.

## SIP Registration

The SBC acts as a B2BUA registrar, storing user bindings in an in-memory location service. When clustering is enabled, bindings are replicated to Redis or PostgreSQL.

Registration is automatic — any SIP UA that sends a REGISTER request will have its bindings stored. Two authentication modes exist, both off by default: OIDC Bearer tokens (RFC 8898, `SBC_AUTH_MODE=bearer` plus `SBC_OIDC_ISSUER` — the mode used by the soft client's sign-in flow) and RFC 7616 digest (`[digest_auth]`, see below). With neither, the daemon logs `REGISTER is UNAUTHENTICATED: any peer can register any user` at startup.

### Transport to registered phones

A REGISTER records the source address and the transport it actually arrived on (not the `Via` or the Contact `transport=`). Calls to that phone go back on the same flow: UDP to the source address, or the phone's own accepted TCP/TLS connection. The SBC never dials a phone and never falls back to UDP. If a TCP/TLS-registered phone's connection has closed, the INVITE is not sent and the caller gets a 503 until the phone reconnects and registers again. Before this change such calls went out over UDP. A binding with a TCP/TLS Contact but no recorded flow (for example one created by the API or replicated from another node) is not routed.

### Contacts in a REGISTER (changed 2026-12-29)

- **At most 64 contacts.** One REGISTER may carry at most 64 contacts, counted over all its Contact headers. A REGISTER with more gets 400 and nothing is stored. The limit is fixed. Phones normally send one or two.
- **Unreadable Contact.** A Contact with an unclosed quote or angle bracket gets 400, and nothing of that REGISTER is stored.
- **`Contact: *`** (remove all registrations of the user) must be the only contact, and the request must have `Expires: 0`. Any other use gets 400 and the existing registrations stay (RFC 3261 §10.2.2, §10.3).
- **Log and audit.** The 400 carries no detail. The reason is in a `warn` line (`Contact set of REGISTER refused, 400`, at most one per second, with a `suppressed` count) and, with `logging.audit_enabled`, in a denied `AuthorizationDecision` with policy `register-contacts`; see "Logging".
- **Expired registrations** no longer use up the contact limit of a user or `general.max_registrations`. An expired registration receives no calls from the moment it expires. Its memory is freed afterwards in small steps, so after many registrations expire together this takes a while.

### Authentication

- **Bearer (wired)**: set `SBC_AUTH_MODE=bearer` and `SBC_OIDC_ISSUER` (optionally an extra CA for the internal IdP). Tokens are validated via `proto-jwt` (JWKS cache). Only `ES384` tokens signed by an EC P-384 key are accepted (CNSA 2.0); `RS256`, `PS256` and `ES256` tokens get 401. The IdP must sign access tokens with ES384; Keycloak signs with RS256 by default (see `docs/CLIENT-PROVISIONING-OIDC.md` "Token signing"). Tokens must carry `exp`, `iss` and `aud`; `nbf` is checked when present. Accepted audiences come from `SBC_OIDC_AUDIENCE` (comma-separated, default `sbc`); if it resolves to an empty set, `SBC_OIDC_ISSUER` is unset or is not an `https://` URL (see "OIDC issuer: https only"), or the extra CA file cannot be read or parsed, the daemon does not start (`bearer_auth` init error).
- **Digest (wired, off by default)**: `[digest_auth]` in `sbc.toml` with an HA1 credentials file; see the next section.
- The two cannot be combined. With `SBC_AUTH_MODE=bearer` and `digest_auth.require_auth = true` the daemon refuses to start. `SBC_AUTH_MODE` is compared trimmed and case-insensitively, so a whitespace-padded value such as `" bearer "` now enables bearer mode (it did not before this change).

### OIDC issuer: https only (changed 2026-12-29)

The token-signing keys are fetched from the OIDC issuer, so its URL must be `https://`, with a host and without user name, password, query or fragment. A service with any other issuer **does not start**, and there is no setting to allow it:

| Service | Variable | Checked | Helm value |
| ------- | -------- | ------- | ---------- |
| `sbc-daemon` | `SBC_OIDC_ISSUER` | with `SBC_AUTH_MODE=bearer` | `sbcDaemon.oidc.issuer`, else `sbcClientConfig.oidc.issuer` |
| `sbc-api-server` | `SBC_OIDC_ISSUER` | when set | `sbcApi.oidc.issuer` |
| `sbc-client-config-server` | `SBC_CLIENT_CONFIG_OIDC_ISSUER` | always | `sbcClientConfig.oidc.issuer` |
| `central-config-api` | `CENTRAL_OIDC_ISSUER` | always | `api.oidc.issuer` (central-config chart) |

- The error names the variable and the rule, not the configured URL.
- The Helm charts check the same rule and refuse to render, for example `sbcApi.oidc.issuer must be an https:// URL with a host and without user information, query or fragment`. The sbc chart also checks `sbcFrontend.oidc.issuer`, the issuer the dashboard signs in with.
- The `jwks_uri` in the issuer's metadata must be https too, and redirects are not followed: configure the issuer's final URL.
- **Before upgrading**, look for `http://` issuers in your values files and environment. `helm template` with your values shows the error without touching the cluster. An IdP with a private CA works through the extra CA file.

### Digest authentication (`[digest_auth]`)

REGISTER digest authentication per RFC 7616 / RFC 8760. Off by default: without the section, or with `require_auth = false`, REGISTER behaves as before. With `require_auth = true` every REGISTER is challenged with 401 and must carry a valid digest for a user in the credentials file. Initial INVITEs are not challenged (no 407; POA&M-271).

```toml
[digest_auth]
require_auth     = true
realm            = "sip.example.mil"
# algorithm      = "SHA-256"              # default; or "SHA-512-256"
credentials_file = "/etc/usg-sbc/digest.ha1"
# nonce_ttl_secs = 300                    # default 300, range 30..=3600
```

| Key | Default | Rule |
|-----|---------|------|
| `require_auth` | `false` | `true` requires `realm` and `credentials_file`. |
| `realm` | none | 1..=255 bytes of printable ASCII without `"`, `\`, `:` or whitespace. Every line of the credentials file must carry the same realm. |
| `algorithm` | `"SHA-256"` | `"SHA-256"` or `"SHA-512-256"`. `SHA-512-256` is FIPS 180-4 SHA-512/256, not SHA-512 truncated to 256 bits. `MD5` and `-sess` variants fail the config load. |
| `credentials_file` | none | Absolute path. The config holds the path only; validation does not open the file, the daemon does at startup. |
| `nonce_ttl_secs` | `300` | 30..=3600. After it a valid digest is re-challenged with `stale=true`. |

Validation (the config load fails):

- `require_auth = true` without `realm` or without `credentials_file`.
- `require_auth = false` (or absent) with any of `realm`, `credentials_file`, `algorithm` or `nonce_ttl_secs` set, even to the default value. Leave them commented out while digest is off.
- An unknown key in the section.

The daemon refuses to start when `require_auth = true` and the credentials file cannot be loaded, or when bearer mode is also selected.

**No MD5.** The SBC never accepts MD5 digest as a server and holds no MD5 HA1. Phones that can only do MD5 digest cannot register while `require_auth = true`; their attempts are audited as `digest:algorithm_mismatch`. One challenge is sent, for the configured algorithm only.

**Use TLS.** Digest over `udp`, `tcp` or `ws` exposes usernames and responses that can be attacked offline, and is outside the CNSA exception for SIP digest (POA&M-110). The daemon logs a warning at startup when `require_auth = true` and such a listener is configured; it does not refuse to start (POA&M-314).

#### Credentials file

One entry per line; `#` comments and blank lines are allowed:

```text
# username:realm:algorithm:ha1hex
alice:sip.example.mil:SHA-256:<64 hex characters>
alice:sip.example.mil:SHA-512-256:<64 hex characters>
```

- `ha1hex` is `H(username:realm:password)` with the named algorithm, 64 hex characters for both algorithms (upper-case is accepted). The password itself is never stored.
- `algorithm` is `SHA-256` or `SHA-512-256`. A user may have one line per algorithm; the daemon uses the one for `digest_auth.algorithm`, and a user without it is treated as unknown. An `MD5` or `-sess` line fails the whole load.
- `username` is 1..=255 bytes of ASCII in the RFC 3261 `user` production: letters, digits, `-_.!~*'()`, `&=+$,;?/` and `%HH` escapes. No `@`, space, quote, backslash or non-ASCII character. It is compared byte for byte (case-sensitive) with the digest username and must equal the user part of the AOR the phone registers; a valid digest for another AOR gets 403.
- Plain UTF-8 without a byte order mark (a BOM is a line 1 error).
- One bad line, a duplicate (username, algorithm), a realm that differs from `digest_auth.realm`, or no entry at all for the configured algorithm fails the whole load. Errors name the line number and the rule, never the line, the username or the HA1.
- File checks: a regular file, not a symlink, no group or other permission bit (mode `0600` or `0400`), owned by the daemon's user or root, at most 64 MiB and 1,000,000 entries. A symlinked parent directory is not detected (POA&M-315).
- The file is not encrypted by the SBC (POA&M-312). An HA1 is password-equivalent for its realm; treat the file like a private key and keep it on an encrypted volume.
- Memory: roughly 150-250 bytes per user while loaded (estimate, not measured); a reload briefly needs about twice that plus the file size.

An HA1 can be computed without the password reaching the process list or the shell history (bash; `printf` is a shell builtin):

```bash
read -rs PW    # type the password; it is not echoed
printf '%s:%s:%s' alice sip.example.mil "$PW" | openssl dgst -sha256 -r | cut -d' ' -f1
# for SHA-512-256: openssl dgst -sha512-256 -r
unset PW
```

#### Reloading credentials

`SIGHUP` re-reads the credentials file and swaps the whole table at once; it is the only operator path for a credential reload. A file that fails to load keeps the previous credentials (never an empty table, never unauthenticated), is logged at error, audited and counted in `sbc_digest_credentials_reload_failures_total`. Nonces already issued stay valid across a reload.

`require_auth`, `realm`, `algorithm`, `credentials_file` (the path) and `nonce_ttl_secs` are restart-only. A SIGHUP with any of them changed logs that a restart is needed and keeps running with the old values; only the file contents are reloaded.

Removing a user from the file stops that user's new REGISTERs and refreshes from the next reload. Existing bindings are not removed: they, and call admission for their contact address, last until the registration expires (POA&M-311).

Users created through `sbc-api-server` (`/users`) are not read by the daemon; only this file is a credential source (POA&M-310).

#### Failure backoff

Repeated wrong passwords for one username are slowed down, whatever address they come from. The thresholds are fixed, not configurable (POA&M-316):

- 5 wrong responses are free. Each further one opens a backoff window: 1 s, doubling up to 5 minutes. The count is forgotten after 15 minutes without a failure, or on a correct response outside a window.
- During a window, REGISTERs for that username get the same 401 as a wrong password, even with the right password. There is no `Retry-After`; a phone may prompt for the password. The window always ends by itself, and attempts inside it do not extend it.
- A phone that is already registered keeps refreshing: a request from the exact source address and port of a live binding of that user's AOR is still verified, for up to 3 wrong responses per window. A phone whose NAT port mapping changed is not exempt until it registers again outside a window.
- At the longest window, one wrong guess every 5 minutes keeps a username closed to every device that is not currently registered (a rebooted phone, a new device). Alert on `sbc_digest_verify_throttled_total`.
- State is per node and is not shared in a cluster.

Audit reasons (with `logging.audit_enabled`, rate limited per source): `digest:<reason>` for each reject, `digest:throttled` for a request refused inside a window, `digest:throttle_tripped` when a window opens. Credential loads and reloads are audited as `ConfigurationChange` (user counts only) and `CryptoKeyOperation` with `key_id = "digest_auth.credentials"` and a success or failure outcome.

Metrics: `sbc_digest_verify_<outcome>_total` (including `throttled`), `sbc_digest_credentials_users`, `sbc_digest_credentials_reload_failures_total`, `sbc_digest_throttle_overflow_total`.

Other limits: only the first `Authorization` header of a REGISTER is examined (POA&M-313). One username can hold 64 nonces at a time; past that, the user's oldest nonce is retired and the device using it is re-challenged once.

#### Kubernetes

The Helm chart does not yet render `[digest_auth]` or deliver the credentials file (chart follow-up). A plain Secret volume mount does not pass the file checks: Secret files are presented through symlinks, and with the chart's pod security context (uid 1000, `fsGroup: 1000`) they are root-owned and group-readable, which the loader refuses. `subPath` with `defaultMode: 0400` is not enough: it removes the symlink but not the group bit under `fsGroup`, and a `subPath` mount never sees Secret updates, so a SIGHUP could not pick up a rotation. The file has to be copied to a `0400` file owned by the daemon's uid, the way the chart's init container already copies the STIR/SHAKEN signing key. This has not been tested on a cluster.

#### Clusters, upgrades and rollback

- Every node needs the same file and realm; distributing it is the operator's job. A node with an older file rejects users the others accept. A nonce issued by one node is not valid on another, so the phone is challenged again there (POA&M-272).
- A build without this change (0.10.0 and earlier) ignores the `[digest_auth]` section without an error. A node rolled back to such a build while the config says `require_auth = true` accepts REGISTER unauthenticated. Check for the `REGISTER is UNAUTHENTICATED` startup warning after a rollback, and do not run mixed versions with digest on.

---

## Call Routing

### Overview

When an INVITE arrives, the SBC routes it through this pipeline:

1. **Location Service lookup** — check if the destination is a registered user, directly or through a DID mapping (skipped for emergency calls)
2. **Route patterns** — blocked patterns refuse the call; a routing pattern of the call's calling search space selects trunk groups (see [Route Pattern Reference](route-patterns.md))
3. **Dial plan matching** — if no route pattern matched, match the Request-URI against dial plan entries, then use the default trunk group, if there is one
4. **Trunk selection** — select the best trunk from the matched trunk group
5. **Number transformation** — apply prefix strip/add/replace transforms and screen the result again
6. **Failover** — if the selected trunk fails, try the next trunk in order

Emergency calls take their own path, see `emergency_trunk_group` below.

### Routing Configuration

```toml
[routing]
# Enable dial plan-based routing
use_dial_plan = true

# Maximum trunk failover attempts per call
max_failover_attempts = 3

# Default trunk group when no dial plan entry matches (outbound calls only)
default_trunk_group = "us-domestic"

# Trunk group that emergency calls are force-routed to (optional)
emergency_trunk_group = "psap"

# Calling search space of calls to trunks that have none: every call from a
# registered phone, and from a trunk group without css_id (optional)
# default_css = "css-phones"

# Let phones call out through trunks although REGISTER is not authenticated,
# where this file sets up no trunks for normal calls. Default: false
# allow_unauthenticated_trunk_calls = false
```

- `default_trunk_group` applies only to calls whose direction is not inbound. A call arriving from a configured trunk (inbound) that matches no dial-plan entry gets no default fallback and is answered as no route. **Behaviour change (2026-11-06):** earlier builds used the default group for inbound misses too. Test: `uc-routing/src/router.rs::qa_default_trunk_group_is_outbound_only_and_both_matches_inbound`.
- `emergency_trunk_group` must name a `[[trunk_groups]]` id, or config load fails (`sbc-config/src/validate.rs`, test `emergency_trunk_group_must_exist`). When set, a call whose canonical dialled number is an emergency number (for example `911`, `9-1-1`, `%39%311`) is sent to this group with the canonical number in the R-URI user, ignoring route-pattern blocks. If the group cannot take the call, or the key is not set, the route patterns with blocks left out, the dial plan and the default trunk group are tried in that order. They are also tried when a trunk was sent the call and failed it, see [Trunk Failover](#trunk-failover). A registered phone or a DID mapping never receives an emergency call. An emergency call with no route at all gets **503 without Retry-After**, an `error!` log, an `emergency_unrouted` audit event and `sbc_emergency_unrouted_total`. At startup, and after each later load that brings a missing part of the saved configuration, the daemon logs and audits each emergency number that has no route (`SipStack::check_emergency_routability`). This check does not run on each gRPC router sync. Tests: `sip_stack.rs::emergency_call_force_routed_to_emergency_trunk_group`, `unroutable_emergency_call_gets_503_without_retry_after`.
- Dialled numbers are canonicalised before routing, blocking and VPS screening (`uc-types::DialedNumber`). An R-URI user that looks numeric but is malformed (for example `+19005551234x`), empty, over 256 bytes, or that has characters not allowed toward a trunk, is not routed to a trunk. The caller gets the same answer as for a number without a route (an announcement, or 480 where SRTP is required), audited as `dialled-user-invalid`.
- **`default_css`**: without it, a blocked route pattern in **any** partition refuses a call to a trunk that has no calling search space, and no route pattern routes it. With it, the blocks and routes of that calling search space apply. If the ID does not exist, every block stays in force; the daemon logs an error, writes the audit record `default-css-unknown` and sets `sbc_route_default_css_unknown` to 1. Read at startup only.
- **`allow_unauthenticated_trunk_calls`**: where REGISTER is not authenticated (neither digest nor bearer) and this file has no trunk groups, dial plans or `[routing]` section for normal calls, calls from phones to the saved trunks are refused with 403. Emergency calls, calls from trunks and calls between phones are not affected. An emergency trunk group in this file does not lift the refusal; an empty `[routing]` section does. Require authentication, or set this key to `true` where nobody but your phones can reach the SIP ports. Elsewhere the key has no effect and gives a warning. Read at startup only.
- A file whose only trunk group is the one `emergency_trunk_group` names loads, and has no default trunk group unless it names one. An unknown key in `[routing]` is ignored with a warning that names it.
- **Saved configuration not loaded.** If the database cannot be read at startup, the daemon tries again every 30 seconds. Until the saved route patterns are loaded, non-emergency calls to trunks get 500 with `Retry-After: 30`; while any saved part is missing, a call without a route gets the same. A seed file that cannot be read or parsed refuses all non-emergency calls to trunks in the same way until it is corrected and the daemon restarted. With trunks only in the database, no call, 911 included, reaches a trunk after a start until the database has been read. An emergency trunk group in this file, with an IP address as `host`, works without the database; the Helm chart writes one from `sbcDaemon.emergencyTrunks`.
- Gauges: `sbc_route_patterns_active`, `sbc_route_patterns_blocked`, `sbc_route_blocks_unenforceable`, `sbc_route_policy_unavailable`, `sbc_route_default_css_unknown`, `sbc_route_css_unresolved_total`, `sbc_register_emergency_refused_total`. Alert when `sbc_route_policy_unavailable`, `sbc_route_default_css_unknown` or `sbc_route_blocks_unenforceable` is above 0.

### Dial Plans

Dial plans contain entries that match call destinations by pattern, direction, domain, and source trunk. All four filters are enforced on live calls (`Router::route_call` with `DialPlan::match_extended`; test `sip_stack.rs::dial_plan_direction_source_trunk_and_domain_are_enforced`). A call is inbound when its source is a configured trunk, and outbound otherwise. `pattern_type` must be `exact`, `prefix`, `wildcard` or `any`; any other value fails config load.

Dial plans pushed through the REST API (JSON) carry the pattern and kind only; direction, domain and source trunk are not applied to them.

```toml
[[dial_plans]]
id = "main"
name = "Production Dial Plan"
active = true
```

### Dial Plan Entries

Each entry specifies what to match and where to route:

```toml
# Outbound: US domestic calls
[[dial_plans.entries]]
direction = "outbound"          # inbound, outbound, or both
pattern_type = "prefix"         # exact, prefix, wildcard, or any
pattern_value = "+1"
trunk_group = "us-domestic"
transform_type = "strip_prefix" # none, strip_prefix, add_prefix, replace_prefix
transform_value = "2"           # strip "+1" (2 chars)
priority = 10                   # lower = higher priority

# Outbound: international calls via access code
[[dial_plans.entries]]
direction = "outbound"
pattern_type = "prefix"
pattern_value = "011"
trunk_group = "international"
transform_type = "replace_prefix"
transform_value = "011|+"       # "011" becomes "+"
priority = 20

# Inbound: calls from BulkVS to @uc.mil domain → downstream call manager
[[dial_plans.entries]]
direction = "inbound"
source_trunk = "bulkvs-1"       # only match calls from this trunk
domain_pattern = "uc.mil"       # match uc.mil and *.uc.mil
pattern_type = "prefix"
pattern_value = ""              # match any number
trunk_group = "downstream-cm"
destination_type = "trunk_group"
priority = 5

# Inbound: DID to registered user
[[dial_plans.entries]]
direction = "inbound"
pattern_type = "prefix"
pattern_value = "+1555"
destination_type = "registered_user"  # look up in location service
transform_type = "strip_prefix"
transform_value = "5"                 # strip "+1555" → local ext
priority = 15

# Emergency: matches both directions
[[dial_plans.entries]]
direction = "both"
pattern_type = "exact"
pattern_value = "911"
trunk_group = "emergency"
priority = 1

# Wildcard: 11-digit US dialing
[[dial_plans.entries]]
direction = "outbound"
pattern_type = "wildcard"
pattern_value = "1XXXXXXXXXX"   # X = any digit
trunk_group = "us-domestic"
transform_type = "add_prefix"
transform_value = "+"           # add + prefix
priority = 30

# Voicemail: static destination
[[dial_plans.entries]]
direction = "both"
pattern_type = "exact"
pattern_value = "*86"
destination_type = "static_uri"
static_destination = "sip:voicemail@vm.uc.mil:5060"
priority = 1
```

#### Pattern Types

| Type | Example | Matches |
|------|---------|---------|
| `exact` | `"911"` | Only `"911"` |
| `prefix` | `"+1"` | `"+15551234567"`, `"+1800..."` |
| `wildcard` | `"1XXXXXXXXXX"` | 11-digit numbers starting with 1 (`X` = any digit, `.` = any remaining) |
| `any` | — | Matches everything |

#### Direction

| Value | Meaning |
|-------|---------|
| `outbound` | Calls from registered users to external destinations |
| `inbound` | Calls arriving from trunks to internal destinations |
| `both` | Matches in either direction |

#### Destination Types

| Value | Behavior |
|-------|----------|
| `trunk_group` | Route to the specified trunk group (default) |
| `registered_user` | Look up the (transformed) number in the location service |
| `static_uri` | Route to a fixed SIP URI |

#### Number Transforms

| Type | Value | Example |
|------|-------|---------|
| `none` | — | No transformation |
| `strip_prefix` | `"2"` (count) | `"+15551234567"` → `"5551234567"` |
| `add_prefix` | `"+"` (prefix) | `"15551234567"` → `"+15551234567"` |
| `replace_prefix` | `"011\|+"` (from\|to) | `"01144..."` → `"+44..."` |

#### Domain Matching

The `domain_pattern` field matches the host part of the Request-URI:

- `"uc.mil"` — matches `uc.mil` and `sip.uc.mil`, not `evil-uc.mil` (suffix match on a label boundary)
- `"*.mil"` — matches `mil` and any `.mil` domain, not `evilmil`
- Comparison is ASCII case-insensitive
- Omitted — matches any domain

#### Source Trunk Filtering

The `source_trunk` field restricts an entry to calls arriving from a specific trunk:

```toml
source_trunk = "bulkvs-1"  # a trunk id or a trunk group id
```

The value may be a trunk group id or a trunk id; a trunk id is resolved to its trunk group at load, and the entry matches calls whose inbound trunk belongs to that group (so all trunks in the same group match). An unknown id produces a load-time warning and the entry never matches. An entry with `source_trunk` set never matches a call that did not come from a trunk.

This enables different routing for the same number pattern based on which carrier delivered the call.

---

## Trunk Groups

Trunk groups define collections of SIP trunks (carriers, gateways, downstream systems) with selection strategies and failover.

```toml
[[trunk_groups]]
id = "us-domestic"
name = "US Domestic Trunks"
strategy = "least_connections"   # selection strategy

  [[trunk_groups.trunks]]
  id = "bulkvs-1"
  host = "sip.bulkvs.com"
  port = 5060
  protocol = "udp"               # udp, tcp, or tls — see note below
  priority = 1                   # lower = preferred
  weight = 70                    # for weighted selection
  max_calls = 200                # capacity limit
  cooldown_secs = 30             # recovery time after failures
  max_failures = 5               # failures before cooldown

  [[trunk_groups.trunks]]
  id = "bulkvs-2"
  host = "sip2.bulkvs.com"
  port = 5060
  protocol = "udp"
  priority = 1
  weight = 30
  max_calls = 200

  [[trunk_groups.trunks]]
  id = "telnyx-backup"
  host = "sip.telnyx.com"
  port = 5060
  protocol = "tls"               # needs security.trunk_tls_ca_path and transport.tls_listen
  priority = 2                   # lower priority = used for failover
  max_calls = 100
```

> **Trunk `protocol`**: every request toward a trunk (INVITE, failover INVITE, ACK, CANCEL, BYE, re-INVITE, retransmissions) is sent over the trunk's own protocol. For `tcp` and `tls` the SBC opens and reuses an outbound connection and reads the trunk's responses from it. A `tls` trunk gets a `sips:` Request-URI and a `SIP/2.0/TLS` Via with the `tls_listen` port. A `tls` trunk needs `transport.tls_listen`, and a `tcp` trunk needs `transport.tcp_listen`; otherwise the config is rejected. A trunk that stops reading has its connection closed after a 2 s write deadline, and the INVITE fails over. A failed dial is remembered for 2 s, and sends to that trunk inside that window fail at once. Its certificate is always verified against `security.trunk_tls_ca_path` (required once any trunk uses TLS) and against `tls_server_name`, or against `host` when that is unset. An IP-literal host is matched against an IP SAN. If the handshake or verification fails, the call fails over to the next trunk on that trunk's protocol, or the caller gets a 503. The SBC never retries over plaintext.
>
> ```toml
> [security]
> trunk_tls_ca_path = "/etc/sbc/trunk-ca.pem"   # CAs for trunk server certs (not tls_ca_path)
>
>   [[trunk_groups.trunks]]
>   protocol = "tls"
>   tls_server_name = "sip.telnyx.com"   # optional; defaults to host
>   tls_client_cert = false              # true: present security.tls_cert_path (mTLS)
> ```
>
> The trunk's server certificate and its CA chain must be ECDSA P-384 / SHA-384; RSA and P-256 trunk certificates are refused (see Security > TLS Configuration).
>
> `tls_server_name` and `tls_client_cert` are accepted only on `tls` trunks. `tls_server_name` must be a DNS name or IP address without a port. `tls_client_cert = true` needs `security.tls_cert_path` / `tls_key_path`. `security.min_tls_version` applies to trunk connections too. Cipher suites and key exchange are limited to CNSA 2.0 (TLS 1.3 `TLS_AES_256_GCM_SHA384`, ML-KEM-1024 or P-384). A TLS handshake or verify failure is logged as a warning and counted in `sip_egress_connect_failures_total`; it does not produce its own audit event. Trunk connects time out after 5 s, and the SBC holds at most 1024 trunk connections.
>
> A group may mix `tls` and `udp`/`tcp` trunks. Without `require_tls`, failover from a TLS trunk to a UDP trunk is allowed and sends that attempt in clear. Set `require_tls` (below) if plaintext failover is not acceptable.

### TLS-only trunk groups (`require_tls`)

NIST 800-53 Rev5 SC-8 (POA&M-48 closed). Set `require_tls = true` on a group to keep every call routed to it off clear-text transports:

```toml
[security]
trunk_tls_ca_path = "/etc/sbc/trunk-ca.pem"
require_tls_trunks = false      # true: every trunk group is TLS-only; groups cannot opt out

[[trunk_groups]]
id = "pstn"
require_tls = true              # default false
```

- Primary selection and every failover hop consider only trunks with `protocol = "tls"`, whatever the selection strategy. UDP/TCP trunks in the group stay configured, health-checked and visible. They are just never selected for this group.
- If no TLS trunk is usable, the INVITE gets **503** and is never tried over UDP/TCP. When the policy is the cause (only UDP/TCP trunks could have taken the call, or the group has no trunk at all), the 503 carries `Reason: Q.850;cause=79;text="no TLS trunk"` and **no Retry-After** (retrying cannot help). When the TLS trunks are down, cooling down or at `max_calls`, the 503 carries Retry-After as for "no usable trunk".
- **`sips:` calls:** an INVITE whose Request-URI is `sips:` is TLS-only in every group on its route, with or without `require_tls`, including failover and the next group in a route list (RFC 3261 §26.2.2). A `sip:` INVITE is unaffected.
- **Audit:** when the policy causes the refusal (a UDP/TCP trunk would otherwise have taken the call), the record is `InviteDenied` with reason `no-tls-trunk`. When the TLS trunks are simply down or full, the reason stays `no-usable-trunk`. The CDR is 503 / `NoRoute` in both cases.
- **Metrics** (unlabelled, monotonic): `routing_tls_required_skips` counts non-TLS trunks excluded, per routing decision. `routing_tls_required_rejects` counts group-level refusals; a later group in the route may still carry the call, so it is not a count of failed calls.
- **Reload:** `require_tls`, `security.require_tls_trunks` and any `[[trunk_groups]]` edit take effect only after a **restart**. A SIGHUP reload stores them but reports them under `restart_required` and logs a warning.
- **CA check:** a TLS trunk arriving through the API/TrunkSync while `security.trunk_tls_ca_path` is unset logs an error at startup replay and on every sync; such a trunk cannot connect (calls fail closed).
- **Audit of changes:** sbc-api-server trunk-group/trunk create, update and delete, and central-config trunk-group upserts and deletes, write a `ConfigurationChange` record (who, group, old -> new `require_tls`, changed trunk protocols, outcome) when `require_tls` or a trunk protocol changes.
- **Validation:**
  - Config file: a group with `require_tls` (or any group, when `security.require_tls_trunks` is set) must contain a `tls` trunk, otherwise the config is rejected. An empty group is also rejected.
  - REST API (`/api/v1/trunkgroups` group create/update and the `/trunks` add, update and delete calls): a non-bool `require_tls` or a protocol outside `udp`/`tcp`/`tls` returns **400**. A `require_tls` group that has trunks but no TLS trunk returns **422** and nothing is stored. This also applies to deleting the last TLS trunk. An empty `require_tls` group is accepted with `"warnings": ["require_tls group has no TLS trunk; calls will be rejected"]`, so a group can be created first and its trunks added after.
  - Central config: the same checks apply, except that an empty `require_tls` group also returns 422.
  - The sbc-api server cannot see the daemon's `security.require_tls_trunks`. With the global key on, a TLS-less API group is refused at call time (503 plus the metric and audit record above).
- **API/synced trunk transport:** API, TrunkSync, config-store and central trunks use `protocol` or, if that is absent, `transport` (the dashboard field). Values are `udp`, `tcp` or `tls`, case-insensitive. An absent value means `udp`. An unknown value causes the daemon to skip that trunk with a warning. An absent `port` means 5061 for TLS and 5060 otherwise; a port outside 1-65535 is rejected by the APIs (400) and skipped by the daemon. A non-bool `require_tls` reaching the daemon is treated as `true` (fail closed). `tls_server_name` and `tls_client_cert` are read for TLS trunks.
- **central-config-api exit codes:** 0 clean shutdown, 2 configuration error, 3 state (store) init failure, 4 listener bind failure, 5 server error while running, 6 audit logger init failure (the service refuses to start without its audit trail).
- **Per group only (POA&M-57).** A route (route list or dial plan) that names a TLS-only group and then a plain group can still fail over to the plain group's UDP trunks for a `sip:` call. Set `require_tls` on every group in the route, or use `security.require_tls_trunks`.
- Turning `security.require_tls_trunks` off does not clear the flag on groups already loaded (fails safe); restart to apply.
- **Signaling only:** `require_tls` does not require SRTP on the B-leg. Configure media security separately. Trunk TLS is limited to CNSA 2.0 suites (POA&M-26 closed).
- **Clusters:** upgrade every node before enabling the flag. Older nodes ignore it and also send API trunks over UDP.

### Trunk registration socket

A trunk with `register_enabled` registers over UDP (POA&M-275).

- **In the daemon** REGISTER leaves from the UDP SIP listener, so that the registration keeps the NAT mapping of the port that takes the calls open. The listener on the signaling address of the trunk's `zone` is used, else one on all addresses (`[::]`, `0.0.0.0`), else any other that can reach the registrar. If none can, for example an IPv6 registrar with only an IPv4 listener, the registration fails; `sbc-cli trunk registrations` shows the reason.
- The Via names the listener's address, or the zone's signaling address for a listener on all addresses. The Contact names the zone's `external_ip` if there is one. Both have the listener's port. For a listener on all addresses the system's routing selects the source address of the packet, as for calls.
- The first REGISTER goes out when the daemon starts to read its listeners, after the saved configuration is loaded. Until then the state is `Initializing`.
- **In `sbc-trunk-agent`** see `SBC_TRUNK_BIND_IP` under [Trunk Agent](#trunk-agent).

### Trunk registration digest: MD5 policy (POA&M-255)

Applies to trunks that REGISTER (`register_enabled`), which come only from the trunk store / REST API / TrunkSync JSON. Set it on the trunk object:

```json
{ "register_enabled": true, "allow_md5_digest": true }
```

- Absent or `null`: MD5 is refused. Trunk REGISTER always goes over UDP (POA&M-275), so a carrier that offers only MD5 fails registration. SHA-256 / SHA-512-256 challenges are always answered.
- `true`: MD5 is answered when it is the only offer. Each registration attempt that may use MD5 logs a warning. MD5 is not CNSA (POA&M-276).
- `false`: MD5 refused.
- A non-bool value (`"true"`, `1`) is rejected by the REST API with **400**. A non-bool value already in the store is treated as `false` and logged.
- **Breaking:** before this change MD5 was answered by default. Trunks registering to MD5-only carriers need `"allow_md5_digest": true`.
- **Config file:** `allow_md5_digest` on a `[[trunk_groups.trunks]]` entry is a validation error (with any value). Config-file trunks do not REGISTER, so the key would have no effect.
- When a 401/407 carries challenges for several realms, one Authorization/Proxy-Authorization is sent per realm. If any realm offers only algorithms the policy refuses, the registration fails. There is no expected-realm allow-list (POA&M-277).
- **Clusters:** upgrade every node before relying on the new default. Older nodes ignore the key and still answer MD5.

### RFC 3325 trust domain (`trust_domain`)

```toml
[[trunk_groups]]
id = "core-pbx"
trust_domain = true             # default false
```

- `trust_domain = true` treats every trunk in the group as inside the RFC 3325 trust domain: P-Asserted-Identity and P-Preferred-Identity received from it are kept, and egress `Privacy: id` keeps PAI toward it. `false` (the default when unset) strips PAI/PPI from inbound INVITEs and applies `Privacy` toward the group as an untrusted peer (including dropping the Identity header when From is anonymized). Registered endpoints are always untrusted. Trunk groups created through the API have no trust setting and are always untrusted (POA&M-287).
- **Breaking change (fail-closed default):** earlier releases defaulted to `true`. After upgrading, set `trust_domain = true` explicitly on every group under your administrative control whose PAI you rely on; otherwise PAI from those peers is stripped and no longer feeds STIR attestation or CDRs. Config load warns for each trunk with `stir_shaken.sign = true` in a group that is not trusted, whether set to `false` or left unset (`sbc-config/src/validate.rs` `routing_warnings`; tests `signing_trunk_outside_trust_domain_warns`, `signing_trunk_with_unset_trust_domain_warns`). See NIST AC-21.
- **Trunks are matched per protocol (SR-04).** An inbound request is from a trunk only when its source IP is the trunk's host *and* it arrived over the trunk's `protocol` or a stronger transport: a `udp` trunk also matches TCP and TLS (large requests, RFC 3261 §18.1.1), a `tcp` trunk also matches TLS, a `tls` trunk matches TLS only. A UDP datagram from a `protocol = "tls"` trunk's address is not that trunk: its PAI is stripped, it is per-user rate limited, it gets no STIR verification or Identity passthrough and no trunk CSS, and an INVITE from it gets 403 unless it is a registered endpoint flow. Set `protocol` to the weakest transport the peer actually sends on; a trunk configured `tls` that sends over UDP or TCP gets 403. Inbound STIR/SHAKEN settings follow the matched trunk (address and configured protocol); if that key has no STIR entry for the trunk's group (for example after a REST/gRPC resync changed its protocol), the same group's entries on the same address are used (verify if any of them verifies; the Identity header is always stripped, never passed through), never another group's. In-dialog requests on a trunk call are accepted over the trunk's configured `protocol` or a stronger transport, so a `udp` trunk whose INVITE came over TCP may send later requests over UDP. A call whose INVITE arrived over TLS or had a `sips:` Request-URI accepts in-dialog requests over a secure transport only (TLS, or WSS). The source port is not checked. REST/gRPC-synced trunks use their JSON `protocol` (else `transport`) the same way.
- `trust_domain = true` with any trunk whose `protocol` is not `"tls"` logs a load warning (`config.routing_warning`): that peer's PAI is kept, and may be STIR-signed, on source address and transport alone, and UDP source addresses can be spoofed off-path. The daemon logs the same warning, once per non-TLS source, when a trusted group is synced over REST/gRPC. It is a warning only; TLS is not enforced. Use `protocol = "tls"` for trust-domain peers (POA&M-397; tests `trust_domain_on_udp_trunk_warns`, `trust_domain_on_tcp_trunk_warns`; the sync-path warning is not tested).
- Takes effect after a restart, like other `[[trunk_groups]]` edits.

### Trunk transport: breaking changes (POA&M-5)

- A config with any `protocol = "tls"` trunk is rejected unless `security.trunk_tls_ca_path` is set to an absolute path. Setting it with no TLS trunk is also rejected. The public web PKI is not trusted for trunks.
- A `tls` trunk without `transport.tls_listen`, or a `tcp` trunk without `transport.tcp_listen`, is rejected.
- The B-leg Request-URI host and port are now the trunk's `host` and `port` (`sips:` for TLS, `;transport=tcp` for TCP) instead of the dialled host. Trunks that expected the SBC domain in the Request-URI need a header-manipulation rule or a config change.
- B-leg transaction timers follow the trunk's protocol, not the caller's: a TCP caller to a UDP trunk now gets UDP retransmissions on the B-leg.
- Calls to registered phones use the transport the phone registered on (see SIP Registration).

### Stored secrets in management API responses

Applies to the site API (`/api/v1/trunkgroups`, `/api/v1/trunkgroups/{group_id}/trunks/{trunk_id}`) and the central API (`/v1/sites/{site}/trunkgroups`, `/v1/sites/{site}/phones`).

- Reads return `"***REDACTED***"` in place of a non-empty trunk `sip_password`, phone line `sip_password` or phone `directory.ldap_password`, for every role. Empty and `null` values are returned as-is.
- On write, send the marker back to keep the stored value. A new value replaces it; `""` or `null` clears it. A marker on a new entry (no stored value) is cleared, never stored.
- A phone line marker is kept only for the stored line with the same `index`, `sip_username` and `directory_number`.
- If a write keeps the marker but changes where the secret is sent, it is refused with **422** and `"error": "secret_reentry_required"`, with `field` naming the changed field (for example `trunks[0].host`, `lines[0].sip_server`, `directory.ldap_server`, `mac_address`; a single-trunk update names the bare field, such as `host`). Re-enter the secret in the same request. Destination fields: trunk `host`, `port`, `protocol`/`transport`, `tls_server_name`, `sip_username`; phone `mac_address`; line `sip_username`, `sip_server`, `sip_port`, `transport`; LDAP `ldap_server`, `ldap_port`, `ldap_tls`, `ldap_bind_dn`. On a single-trunk update, omitting `sip_password` counts as keeping it.
- Central template writes (`PUT /v1/templates/trunk_group/{id}`) drop markers.
- Central still stores these secrets in plaintext and sends them to sites over the sync API (POA&M-425). Set `ldap_tls = true` wherever an LDAP bind password is configured; it is not enforced.

### Selection Strategies

| Strategy | Behavior |
|----------|----------|
| `priority` | Always select the trunk with the lowest priority number |
| `round_robin` | Cycle through trunks in order |
| `weighted_random` | Random selection weighted by `weight` field |
| `least_connections` | Select the trunk with fewest active calls |
| `best_success_rate` | Select the trunk with highest success rate (auto-learns) |

### Trunk Failover

The SBC router and the dial-plan router return the selected route groups; the remaining usable trunks, in selection order, form the failover list (capped by `routing.max_failover_attempts`).

The call moves to the next trunk when the current trunk answers **408, 500, 502, 503 or 504**, when Timer B fires, or when the trunk URI cannot be resolved. 503 and timeouts are the RFC 3263 §4.3 triggers; 500/502/504 are local B2BUA policy. The SBC does **not** fail over on any other 4xx (for example 486) or on 6xx; those are relayed to the caller. It also does not fail over once a 2xx or a reliable (100rel) 18x carrying SDP has been relayed to the caller; a 180 without SDP, an unreliable 183, or a reliable 18x without SDP does not stop failover.

Each failover attempt is a new B-leg INVITE (new Call-ID, branch, From tag, CSeq) with the same SDP and the translated number. Intermediate failures are not shown to the caller. When all trunks are exhausted, the last trunk's final response is relayed (Timer B exhausted gives 408).

A transport error on the **first send** of a B-leg INVITE also fails over at once, without waiting for Timer B (32 s): a UDP send error, a TCP/TLS connect, handshake or write failure, or the 30 s send timeout. The failed attempt counts as a trunk failure but does not start a cooldown, and each attempt fails over at most once. If no trunk is left the caller gets 503 (RFC 3261 §8.1.3.1). Send failures of retransmissions, ACK, CANCEL and in-dialog requests are only logged.

**Emergency calls** differ in these points:

- After the trunks of the first route come those of the later ones: `emergency_trunk_group`, route patterns, dial plan, default trunk group. `max_failover_attempts` counts for each route, and the SBC sends at most 8 INVITEs when there is a later route. Each later route with a usable trunk gets at least one.
- While another trunk can take the call, the SBC leaves a trunk that has sent nothing for 4 seconds. The last trunk gets all of Timer B. A trunk that sent any response, `100 Trying` included, keeps the call.
- After a TLS trunk, a later route is used only with TLS trunks. If the emergency trunks use TLS and the saved ones do not, there is no failover between them.

Limitations: the failover INVITE keeps the original Request-URI host and scheme and the UDP Via transport (see the POA&M in [NIST-800-53-CONTROLS.md](NIST-800-53-CONTROLS.md)).

### Trunk Capacity and Cooldown

- `max_calls` is enforced **per SBC node**. A trunk at `max_calls` is skipped. When every trunk in the route is full or down, the caller gets `503` with `Retry-After: 5`. `max_calls = 0` is rejected by validation.
- A trunk that answers 503 goes into cooldown. If the 503 carries `Retry-After` with delta-seconds, the cooldown is that many seconds (down to 1 s), capped at `general.trunk_retry_after_max_secs` (default 300, max 3600). A trailing comment or `;duration=` parameter is ignored. A missing, zero or malformed value uses `cooldown_secs`.
- Emergency calls may exceed a trunk's `max_calls` by its `emergency_reserve_calls` (default 10% of `max_calls`, at least 1; when set must be 1..=`max_calls`). Normal calls never use the reserve.
- After `max_failures` consecutive failures a trunk enters cooldown for `cooldown_secs` and is excluded from selection; it becomes available again afterwards. `max_failures = 0` is rejected.

### VPS Rule Matching

Notes on `[[vps.rules]]` and the VPS blocklists (full schema: [VPS-ARCHITECTURE.md](VPS-ARCHITECTURE.md)).

- **`source_ip`** takes an exact IPv4 or IPv6 address (`203.0.113.5`), a CIDR network (`198.51.100.0/24`, `2001:db8::/32`) or `*` (any source). An exact address matches only that address. A CIDR matches every address in the network; host bits are ignored. An IPv4-mapped IPv6 source (`::ffff:198.51.100.7`) matches IPv4 rules. Anything else, including partial wildcards such as `198.51.100.*`, fails config validation and the SBC does not start. Rewrite `198.51.100.*` as `198.51.100.0/24`. Before this release the value was compared as a substring, so CIDR and wildcard rules never matched and an exact-IP rule also matched any address containing it. Check allow rules under `default_action = "deny"`: they now admit only the listed address or network.
- **Caller number** (`blocked_caller_prefixes`, `caller_prefix`) comes from the From URI. The URI scheme is matched case-insensitively (`SIP:`, `Sips:`, `TEL:`).
- **Translated numbers.** VPS deny rules and route-pattern blocks first run on the dialed number. When a route-pattern or dial-plan transform changes the number, they run again on the translated number before the call goes to the trunk. A match refuses the call with 403 (or the deny rule's `status_code`) and is audited like a block on the dialed number. This includes the blocks for calls without a calling search space. Example: with a `callee_prefix = "1900"` deny rule and a dial-plan entry that adds a leading `1` to 10-digit numbers, a call to `9005551234` is refused. On the second pass only an explicit deny rule refuses a call. `default_action = "deny"` applies once, to the dialed number. An allow rule written for the dialed form does not need a copy for the translated form. Emergency calls are not screened again.

### Emergency Calls

Emergency numbers are set in the VPS section and apply whether or not the VPS is enabled. The default list (`911`, `933`, `112`) is used only when `[vps]` is absent or does not set `emergency_numbers`; a list set there applies also with `enabled = false`.

```toml
[vps]
# Exact match on the dialed Request-URI user, before number translation.
# "+" and visual separators (- . ( ) space) are ignored; no prefix match
# (9111 and 988 are not emergency numbers). At most 32 entries of at most
# 32 characters, using digits, *, # and +. An empty list turns the bypass
# off (a warning is logged at startup).
emergency_numbers = ["911", "933", "112"]
```

For an emergency call the SBC skips the VPS caller-prefix blocklist, rate limits, `per_callee_max_concurrent`, STIR/SHAKEN screening and deny rules. It can use the emergency reserve above `general.max_calls` and above each trunk's `max_calls`. Past `max_calls + emergency_reserve_calls` it gets 503 like any other call; that 503 carries no `Retry-After`.

Still enforced for emergency calls: operator source-IP block entries in the VPS, source admission (ACL; see below), authentication, the per-source-IP flood limiter, draining, Max-Forwards, trunk reachability and trunk cooldown.

A phone cannot register as a number on this list: the REGISTER gets 403, after authentication where that is required, audited as `emergency-number-registration`. If one of the numbers is an extension at your site, change the extension or the list; calls to a number taken off the list are no longer emergency calls.

Each admitted emergency call is audited as an `AuthorizationDecision` with `policy = "emergency-bypass"` and the source IP, and counted in `sbc_emergency_calls_admitted`.

**Source admission.** An initial INVITE is admitted only from a configured trunk (source IP on the trunk's configured `protocol` or a stronger transport) or from the exact flow of a live registration: the source IP, port and transport the REGISTER arrived on and, for TCP/TLS/WS, the same connection. Another host behind the phone's NAT address, the same IP from another UDP port, a UDP REGISTER followed by a TCP INVITE, a new TCP/TLS connection, and an expired, de-registered or deleted registration all get 403, audited as an `AuthorizationDecision` with `policy = "source-admission"`. Emergency calls follow the same rule: a phone whose NAT mapping changed must re-register before it can call (POA&M-398). Register UAs over TCP or TLS, where the SBC answers RFC 5626 CRLF keep-alives, so they call on the flow they registered on. On UDP the SBC answers no STUN keep-alive and does not support the RFC 5626 `outbound` option: rely on the UA's own NAT keep-alives or a short registration interval. Registrations are per node. One flow is indexed for at most 64 AORs, and the index holds at most `general.max_registrations` flows. A REGISTER beyond either limit still gets 200, but that AOR (or flow) cannot place calls from the flow once nothing indexed on it is live; this is counted in `sbc_flow_index_overflow_total` and logged at `warn` at most once per second. Flow keys do not carry an IPv6 scope id, so link-local SIP peers with the same address on different interfaces are not told apart. With `[digest_auth] require_auth = false` (the default) anyone who reaches the SBC can register, so admission ties calls to a registered flow but authenticates no caller. Without a per-INVITE challenge, a registered UDP flow can still be spoofed by a sender who knows its NAT port (POA&M-271).

**Transaction table.** The SBC holds at most 65,536 server INVITE transactions and 65,536 server non-INVITE transactions (fixed; not a config key). OPTIONS is answered without a transaction and never fills the table. When a table is full, a new request gets 503 with `Retry-After: 5`, a CANCEL or an in-dialog request other than INVITE is handled without a transaction so calls can still end, a re-INVITE (including a session-timer refresh) gets 503, and emergency INVITEs may use 1,024 more entries. Each such request increments `sbc_transaction_table_full_total`; a steady increase means a flood or a capacity problem. On UDP a completed non-INVITE transaction is kept for 32 s (RFC 3261 Timer J), so the table holds about 32 s of non-INVITE traffic (POA&M-490).

### Trunk OPTIONS Health

Trunks can be probed with SIP OPTIONS. For a config-file trunk:

```toml
  [[trunk_groups.trunks]]
  id = "bulkvs-1"
  # ...
  options_ping_enabled = true        # default false
  options_ping_interval_secs = 30    # default 30; must be 5..=3600 when enabled
```

A trunk that the OPTIONS monitor (or, in agent mode, a gRPC `PublishTrunkStatus` report) marks down is skipped by new calls; in-flight calls are not affected. It is used again when it is marked up. Trunks created through the API are monitored the same way.

Each trunk is pinged over its own `protocol`, on IPv4 or IPv6:

| `protocol` | How it is pinged |
| --- | --- |
| `udp` | From the IP address of the trunk's zone and a port of its own, never the SIP port. The Via carries that port and `rport` (RFC 3581). With no zone address of the trunk's address family (IPv4 or IPv6), the ping leaves from the address the system routes from. A firewall between the SBC and the trunk must let the answer back to that port. |
| `tcp` | On a new connection for each ping, closed after the answer. |
| `tls` | As `tcp`, over TLS with the certificate checks of the trunk's calls: `security.trunk_tls_ca_path`, `security.trunk_tls_crl_path`, `security.min_tls_version`, and the trunk's `tls_server_name` and `tls_client_cert`. A `tls` trunk is never pinged over TCP or UDP. |

A trunk is up when it answers 2xx within 5 seconds of the request. On UDP the request is sent again after 0.5, 1.5 and 3.5 seconds without an answer (RFC 3261 Timer E). No answer, any other final status, a refused connection or a failed TLS handshake marks it down after one ping. Enable the ping only for trunks that answer OPTIONS with 2xx: a carrier that answers 403, 404 or 405 is marked down although it takes calls.

The health of a trunk is **unknown**, and calls still use it, until its first ping has a result. It stays unknown when the trunk cannot be pinged the way its calls go: a `tls` trunk without `security.trunk_tls_ca_path`, or with `tls_client_cert` and no client certificate loaded. The log then says `Trunk cannot be pinged over its own protocol`. When the SBC itself cannot send a ping, the health is left as it was and the log says `OPTIONS ping could not be sent`: the zone address is not on the host, the trunk name does not resolve, a local limit or firewall rule stops the send, or the host has no network. After three such pings in a row a trunk that was down becomes unknown, and calls use it again. `sbc-cli trunk list` shows `unknown`; in the API and gRPC, `reachable` is `false` with `total_pings` 0.

**Changes to saved trunks apply at once.** When a trunk group is created, edited or deleted through the API, the SBC brings the pings and the carrier registration of its trunks in line, without a restart:

- A new trunk, or one with any changed setting, starts with new pings and a new registration. Its health is unknown, so calls use it until its first ping has a result.
- A trunk that did not change keeps its registration and its health. If it is down, it stays down.
- Calls in progress still count towards `max_calls` after the change. A cooldown goes on too, unless the trunk's `host`, `port`, `protocol`, TLS server name, `tls_client_cert` or cooldown time changed. If `max_calls` is now lower than the calls in progress, the trunk takes no new call until enough of them have ended; an emergency call can still use the reserve above the new limit. A trunk that is taken out of its group and added again starts at zero.
- The SBC looks up the host names of the trunks before it changes anything. If that takes longer than the 10 s the management API waits, the change is saved but **not in force**: save the group again once the names resolve. Once the lookups are done, the change is completed even if the caller gives up.
- A deleted trunk, or one with `options_ping_enabled` or `register_enabled` switched off, is no longer pinged or registered. The same goes for registration when `sip_username` or `sip_password` is missing. The SBC does not send the carrier an un-REGISTER, so the carrier's binding lasts until it expires.

Health and registration are kept by trunk `id`: use each `id` in one trunk group only. In agent mode the agent makes the change at its next poll; see [Trunk Agent](#trunk-agent).

### Number Translation

The translated number from the SBC router (`transformed_number`) or the dial plan (`destination`) is written to the user part of the B-leg Request-URI and To header (also on failover attempts). The per-callee concurrency limit (`per_callee_max_concurrent`) is keyed on the dialed number, before translation. A trunk always receives the canonical form of the number, translated or not: visual separators, escapes and user parameters (`;ext`, `;phone-context` and others) are not passed on (POA&M-100). A translated number longer than 64 characters or containing characters outside the RFC 3261 unreserved/user-unreserved set (for example `;`, `?`, `%`, `@`, `<`, `>`, spaces or line breaks) is rejected: the caller gets 500 and nothing is sent to the trunk. The Request-URI host is still taken from the A-leg Request-URI, not from the trunk.

---

## Media Configuration

```toml
[media]
# Media relay mode: only "Relay" is accepted. "PassThrough" and
# "SignalingOnly" are rejected by validation; media.realm_modes must be empty.
default_mode = "Relay"

# Must be the default set (order-insensitive); any other list is rejected
codecs = ["Opus", "G722", "G711Ulaw", "G711Alaw"]

# RTP port range for media relay. A relayed call takes 2 pairs; size the
# range for 2 pairs per call (max_calls plus the emergency reserve), or
# calls beyond it are refused with 503 (startup warning
# config.media_capacity_warning).
rtp_port_min = 16384
rtp_port_max = 32768

[media.srtp]
# Require SRTP on every call leg (default true). Enforced on call-leg SDP:
# cleartext RTP and INVITEs without an SDP offer get 488. Emergency calls are
# exempt, but not from every SDP rule. See "Required SRTP on call legs". Restart required.
required = true
profile = "AeadAes256Gcm"        # only value; constrains SDES a=crypto lines only
# "Passthrough" (default) relays SRTP/DTLS opaquely, end to end; "Terminate"
# has the SBC terminate DTLS-SRTP on each leg (requires [media.dtls]
# sidecar_socket and fingerprint_file — the daemon aborts at startup
# otherwise). With a remote media plane that reports no DTLS fingerprint,
# "Terminate" refuses new calls with 488. Any other value fails to load.
# See "Call-leg SRTP keying (SDES)". Restart required.
mode = "Passthrough"

[media.dtls]
# Optional operator-provided DTLS identity; when unset the SBC generates a
# self-signed P-384 certificate at startup.
cert_path = "/etc/sbc/dtls-cert.pem"
key_path = "/etc/sbc/dtls-key.pem"
fingerprint_hash = "Sha384"      # Sha384 (default) or Sha512; validated, not read
                                 # by the daemon. Peers' fingerprints must be
                                 # sha-384 or sha-512 whatever it says.
# Required when srtp.mode = "Terminate": the Go DTLS-SRTP terminator
# sidecar's Unix socket and the file it publishes its fingerprint to.
sidecar_socket = "/run/sbc/dtls-sidecar.sock"
fingerprint_file = "/run/sbc/dtls-fingerprint"
```

**DTLS peer requirements in `Terminate` mode (changed 2026-11-16).** The DTLS
sidecar accepts only peers on the CNSA 2.0 profile. There is no setting to
relax it. A peer must:

- negotiate DTLS 1.2 with `TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384` and the
  SRTP profile `AEAD_AES_256_GCM`;
- present a certificate with an ECDSA P-384 key and signal its `sha-384`
  fingerprint in SDP;
- sign its handshake with ECDSA P-384/SHA-384 (a P-384 peer that signs with
  SHA-256, as stock pion does, is refused);
- use ECDHE on secp384r1. Since 2026-11-29 (sidecar on pion/dtls v3.1.16)
  secp384r1 may appear anywhere in the peer's `supported_groups`: a peer
  that lists X25519 or P-256 first gets secp384r1. Before, such a peer was
  refused with a fatal `handshake_failure` alert unless it listed secp384r1
  first (NIST POA&M-336, closed). Rebuild the `dtls-terminator` image to
  get this;
- support the extended master secret (RFC 7627).

Before this change only the cipher suite, the SRTP profile and the
fingerprint hash were restricted, so endpoints that connected before may now
be refused. When the SBC is the DTLS client and the far end insists on
another ECDHE group, the handshake fails when its deadline expires and the
far end receives no alert. Only pion-based peers were tested. Details:
`sidecar/dtls-terminator/README.md`, `docs/CNSA-2-COMPLIANCE.md` (DTLS-SRTP).

### DTLS sidecar operation (`Terminate` mode; changed 2026-11-17)

Applies only with `media.srtp.mode = "Terminate"`. The behaviour in this
section was tested in local runs on macOS. The sidecar's Go tests and one
soft-client call through the relay and the sidecar also passed in CI on
Linux (x86_64) on 2026-11-17. Memory use has not been measured on Linux
(NIST POA&M-339, POA&M-342).

**The sidecar now holds each DTLS association for the whole call.** Before
this change it closed the association, with `close_notify`, as soon as it had
handed the SRTP keys to the SBC. It now keeps it open until the SBC ends the
call, at which point it sends one `close_notify` to the peer. It also answers
a peer that retransmits its last handshake flight. There is no idle or
lifetime timer in the sidecar: a session lasts as long as the call.

**Upgrade the sidecar before any soft client that performs DTLS-SRTP.** A
soft client built from the client DTLS-SRTP change (feat/client-dtls-wiring)
stops its audio when it receives `close_notify` and ends the call about one
second later (`media-security: dtls-closed-by-peer`) unless a BYE arrives.
Against an older sidecar that is every call. The sidecar and the SBC are
upgraded together by the Helm chart; outside Helm, replace the sidecar
binary first.

**Stopping or restarting the sidecar ends the DTLS association of every
call in progress** (NIST POA&M-341):

- A graceful stop (SIGTERM or SIGINT, including a liveness-probe restart:
  three failed probes 20 s apart in the Helm chart) sends `close_notify` on
  every leg and waits at most 5 s for the sessions to finish. A peer that
  honours `close_notify` ends its call; the soft client does, within about
  one second.
- A crash or an out-of-memory kill sends nothing. Peers are not told.
- In both cases the SBC keeps the SRTP keys and **keeps relaying media on
  those calls until signalling ends them**; it does not end the calls itself
  (NIST POA&M-340). Nothing is sent in plaintext and no key changes.
- A restarted sidecar has a new identity and fingerprint. The SBC reads the
  fingerprint file again for each new call.
- The SBC logs one warning per leg, so a sidecar restart with N terminated
  calls up writes 2N warnings (see the reason table below).

Drain first: restart the sidecar on purpose only when no terminated call is
up on that node. Stop offering new calls to the node and wait for the active
calls to end. There is no command that drains the sidecar by itself.

**Session limit.** The sidecar runs one session per terminated media leg, two
per call. `-max-sessions N` (default 10000, or the environment variable
`DTLS_TERMINATOR_MAX_SESSIONS`) caps them; set it to 2 x `max_calls`. A value
below 1, or an environment value that is not an integer, stops the sidecar at
startup. At the limit a new leg is refused and that call fails to set up;
calls in progress are not affected and the liveness probe keeps passing.

**Memory.** Because sessions live for the whole call, the number of calls
sizes the sidecar:

```text
memory limit  >=  16 MiB + max_calls x 150 KiB, plus headroom for the Go collector
GOMEMLIMIT    ~=  90 % of the memory limit
```

For `max_calls = 5000` that is 749 MiB, hence a 1Gi limit and
`GOMEMLIMIT=920MiB` (the Helm defaults). For 10000 calls: about 1.5 GiB,
limit 2Gi, `GOMEMLIMIT=1840MiB`. If the limit is reached the kernel kills the
sidecar and every call loses its DTLS association at once, without
`close_notify`. Caveats, all open under NIST POA&M-342:

- The 150 KiB per call is one measurement on macOS arm64 (100 established
  sessions). It was taken before the sidecar's per-session read buffer was
  reduced and was not repeated. **Linux memory use has not been measured.**
- The 16 MiB for the process itself is an assumption, not a measurement.
- Not included: what a session's own peer can make the sidecar keep until
  the call ends: up to 16 KiB of handshake input before the handshake
  completes and 16 KiB after it, held in at most 128 fragments, about 55 KiB
  per session. When sizing for hostile peers use
  `16 MiB + max_calls x 260 KiB`. Handshakes still in
  progress share a fixed 32 MiB pool for their input; when it is full, new
  handshakes fail at their timeout until others end, and the once-a-minute
  `sessions:` line shows `handshake_pool_bytes` and `handshake_pool_refused`.
- The limit of 2 x `max_calls` has no slack: sessions that are still closing
  count against it, so at full load a new leg can be refused.
- The sidecar does not check its file-descriptor limit against
  `-max-sessions`.

Measure the sidecar's resident memory on Linux at your `max_calls` before
enabling termination at scale.

**Helm values** (`sbcDaemon.dtlsTerminate`):

| Value | Default | Meaning |
|-------|---------|---------|
| `maxSessions` | `0` | The sidecar's `-max-sessions`. `0` renders 2 x `sbcDaemon.config.max_calls`. |
| `goMemLimit` | `"920MiB"` | `GOMEMLIMIT` for the sidecar. Empty: the variable is not set. Raise it together with `resources.limits.memory`. |
| `resources.limits.memory` | `1Gi` (was `256Mi`) | Sized for `max_calls: 5000` with the formula above. |
| `resources.requests.memory` | `128Mi` (was `64Mi`) | |

**SBC log record `dtls.association.closed`.** The SBC writes one record per
terminated leg when its DTLS association ends, with the fields `event`,
`call_id`, `leg` (`A` or `B`), `remote` (the peer's address) and `reason`.
It is a log record, not an audit event or a CDR field.

| `reason` | Level | Meaning |
|----------|-------|---------|
| `call-ended` | info | Normal: the call ended and the sidecar closed the association. |
| `peer-close-notify` | warn | The peer ended the association during the call with `close_notify` (see the note below). |
| `peer-fatal-alert` | warn | The peer ended the association during the call with a fatal alert (see the note below). |
| `sidecar-shutdown` | warn | The sidecar was stopped while the call was up. |
| `sidecar-connection-lost` | warn | The connection to the sidecar ended during the call: the sidecar crashed or was killed. |
| `sidecar-close-timeout` | warn | The call ended and the sidecar did not close the association within 500 ms. |
| `sidecar-error` | warn | The sidecar reported an end the SBC has no token for; its text is in the `detail` field. |

For every reason except `call-ended` the message says that SRTP relaying on
that leg continues until signalling ends the call.

`peer-close-notify` and `peer-fatal-alert` are **inferred** by the sidecar.
Its DTLS library reports both as the same event; the sidecar takes an alert
it sent itself as the answer to a `close_notify`, and the absence of one as a
fatal alert. The label can be wrong if the library earlier sent an alert of
its own on that association. Either reason does show that the peer ended the
association; treat the distinction as advisory.

**Rate limit on DTLS after the handshake.** On a terminated leg the SBC
forwards DTLS datagrams that arrive after the handshake (a retransmitted last
flight, an alert) to the sidecar at no more than a burst of 8 and then 4 per
second. The rest are dropped, counted, and logged with the call id on the
first and every 1000th drop ("post-handshake DTLS from the peer dropped").
Media is not affected. Someone sending from a peer's address at that rate can
keep the peer's `close_notify` from reaching the sidecar; the call then ends
by signalling only (NIST POA&M-335).

**Sidecar log lines** (container log; the sidecar does not know call ids):

- `sessions: active=N peak=N max=N refused=N handshake_pool_bytes=N handshake_pool_refused=N`, once a minute while there
  are sessions. This is the only view of the session count: there is no
  metric (NIST POA&M-342). Collect the container log and alert on `refused`
  rising or `active` approaching `max`.
- `session limit reached (max-sessions=N): M connection(s) refused so far`,
  on the first refusal and every 1000th.
- `session: association ended: <reason>`, for a peer-initiated end or a
  shutdown. Nothing is logged for a normal call end.
- `session: N datagram(s) ... dropped after the handshake`, once per
  session, when forged unprotected DTLS records were dropped.
- `session: N datagram(s) withheld from the handshake: ...`, once per
  session, when datagrams were over the pre-handshake budget, the handshake
  pool was full, or carried a handshake message_seq the peer never sends
  (NIST POA&M-520). The SBC logs the matching warn line
  `DTLS handshake pump dropped datagrams from the peer's IP` with
  `dropped_budget`.

### Call-leg SRTP keying (SDES)

The SBC checks the SRTP keying in every SDP body that crosses it: the
initial INVITE offer, the callee's 18x/2xx answer (or offer, when the INVITE
had no SDP), re-INVITE and UPDATE offers and answers, and PRACK and other
in-dialog bodies it relays. The SDES and fingerprint rules have no setting;
they follow `media.srtp.mode`. `media.srtp.required` adds the rules in
"Required SRTP on call legs" below. Tested in local runs on macOS
(2026-11-17).

**Rules in `Passthrough` mode (the default).**

- An SDES key (`a=crypto`, RFC 4568) carries the SRTP master key in clear
  text inside the SDP. It crosses only when the hop it arrived on **and**
  the hop it is sent on are both SIP over TLS. UDP, TCP and WS hops do not
  count, whatever their network. When a key crosses on an initial INVITE,
  failover for that call uses TLS trunks only.
- Only `AEAD_AES_256_GCM` crosses (CNSA 2.0), with exactly one `inline:`
  key of 44 octets (256-bit key and 96-bit salt), a tag of 1-9 digits, an
  optional lifetime of at most 2^48 and an optional MKI (`value:length`,
  length 1-128). Session parameters other than `KDR` (0-24), `WSH` (at
  least 64) and `FEC_ORDER`, each at most once, make a line unacceptable;
  this includes `FEC_KEY`, `UNENCRYPTED_SRTP`, `UNENCRYPTED_SRTCP`,
  `UNAUTHENTICATED_SRTP` and `-` extension parameters.
- **Offers are stripped, then refused if nothing is left.** Unacceptable
  `a=crypto` lines are removed from an offer. When a section has no
  acceptable line left, the whole offer is refused with 488; streams are
  not declined one by one.
- **Answers are never stripped.** An answer must carry exactly one
  acceptable `a=crypto` line on each active SDES section, else it is
  refused.
- `a=crypto` on a DTLS m-line (`UDP/TLS/RTP/SAVP(F)`,
  `TCP/DTLS/RTP/SAVP(F)`, `TCP/TLS/RTP/SAVP(F)`) or on a declined (port 0)
  section is always removed. Session-level `a=crypto` is removed from
  offers and refused in answers.
- MIKEY (`a=key-mgmt`, RFC 4567) is not supported: removed from offers,
  refused in answers and refused when it is the only keying of a section.
- Cleartext `RTP/AVP` is refused only under `media.srtp.required` (see
  below).
- In passthrough the endpoints negotiate DTLS-SRTP end to end; the SBC does
  not check the profile they agree on. It checks only the fingerprint hash
  (next rule).

**DTLS fingerprints (both modes, whatever `media.srtp.required` says).** An
active DTLS m-line (`UDP/TLS/RTP/SAVP(F)`, `TCP/DTLS/RTP/SAVP(F)`,
`TCP/TLS/RTP/SAVP(F)`, `UDP/DTLS/SCTP`, `TCP/DTLS/SCTP`) needs an
`a=fingerprint` with hash `sha-384` or `sha-512` (CNSA 2.0) and a value of
48 or 64 hex octets. Media-level lines apply, else session-level ones. Other
`a=fingerprint` lines are removed from offers and answers. The body is
refused only when an active DTLS m-line keeps none: `fingerprint_missing`
(399) when it had none, `fingerprint_hash_not_allowed` (306) when all it had
were `sha-256`, `sha-1`, `md5` or malformed.

**Rules in `Terminate` mode.** The SBC keys each leg with DTLS-SRTP, so
every `a=crypto` line is removed, from answers too. A section left with no
DTLS keying is refused. Both legs need an accepted fingerprint; with
`media.srtp.required = false` a leg without one is relayed opaquely (SRTP to
RTP interworking is not supported). `Terminate` without a DTLS identity (a
remote media plane that reports no fingerprint) refuses every new call with
488 `dtls_termination_unavailable`, logged at `error` once; emergency calls
are relayed opaquely instead.

**Bodies the SBC does not parse.** In-dialog bodies relayed opaquely
(PRACK, INFO, MESSAGE, NOTIFY and their responses) are refused when they
have a `Content-Encoding` other than `identity`, when they are `multipart/*`
and contain an `application/sdp` or a nested multipart part, or when they
are not `application/sdp` and contain `a=crypto` or `a=key-mgmt`. INVITE,
re-INVITE, UPDATE, 18x and 2xx bodies are checked whole, whatever their
`Content-Type`.

**SDP the SBC cannot read (stricter since 2026-12-29).** An SDP body is
refused with 488 `malformed_sdp`, for **emergency calls too** and whatever
`media.srtp.required` says, when it has:

- a blank or tab before the type letter of a line (an indented line) or
  between the letter and its `=` (`c =IN ...`);
- an m-line without a format (`m=audio 4000 RTP/AVP`), with a missing field
  or with a port that is not a number from 0 to 65535;
- an upper-case `M=` line in an otherwise readable body, a NUL, a bare CR or
  invalid UTF-8.

Tabs or repeated blanks between the fields of a line, line ends without CR,
and upper-case `C=` and `A=` are accepted and written in the normal form.
Every body that crosses carries the SBC's own media address and port on
every `c=` line and every active m-line. If the SBC cannot do that because
its own media address is not usable, the request or call gets 500 without a
`Warning`, and an `error` line points to the zone media addresses.

**Attributes that do not cross.** The SBC removes attributes that name
another media address or path: `a=candidate`, `a=ice-*` and the other ICE
lines, `a=rtcp`, `a=altc`, `a=ccap`, `a=source-filter` and the like, and
the capability attributes `a=acap`, `a=alt` and `a=cpar` (T.38 parameters
and bandwidth lines in `a=cpar` are kept).

**What a refusal does.**

| Refused body | Result |
| ------------ | ------ |
| Initial INVITE offer | 488 to the caller; nothing is sent to a trunk; CDR `PolicyDenied`, 488. Cleartext media, an unsupported protocol, the fingerprint rule, a delayed offer and Terminate without identity are refused before routing, so no slot or port is taken (a `multipart/*` offer is checked after routing) |
| 183 answer | CANCEL to the callee, 488 to the caller. A reliable 183 that carried the offer (INVITE without SDP) is first PRACKed with an answer that declines every stream |
| 2xx to the initial INVITE | ACK and BYE to the callee, 488 to the caller (who never sees the 2xx); no media relay is started. Also when the answer passes the SDP rules but the relay it would start does not (for example a Terminate leg without an accepted fingerprint under `media.srtp.required`). A retransmitted 2xx is re-ACKed only. When the 2xx carried an offer, the ACK carries an answer that declines every stream (none when the offer cannot be read) |
| re-INVITE, UPDATE or relayed in-dialog request | 488 to the sender; the request is not forwarded and the session stays as it was |
| 2xx to a re-INVITE or UPDATE on an answered call | ACK (re-INVITE), 488 to the offerer, BYE on both legs |
| 2xx to an UPDATE before the call is answered | 488 to the UPDATE, CANCEL to the callee, 488 on the caller's INVITE |
| Response to a relayed request (PRACK 200 and the like) | 488 to the originator; the call ends (BYE on both legs once answered, else CANCEL and 488) |

A refused answer that ends the call writes a CDR with disposition `Failed`,
release cause `PolicyDenied`, release side `Sbc` and status 488, also when
the call had been answered. A re-INVITE whose 2xx was refused is not
re-ACKed if the 2xx is retransmitted (POA&M-350).

**`Warning` header.** Each 488 carries `Warning: <code> <host> "<text>"`
(RFC 3261 §20.43). `<host>` is `general.instance_name` for an initial
INVITE and the SBC's local address on that leg otherwise. When topology
hiding applies toward the leg, the SBC removes `Warning` (see "Topology
Hiding"), so the peer sees a 488 without it.

| Audit label | Code | Text |
| ----------- | ---- | ---- |
| `malformed_sdp` | 399 | `Malformed session description` |
| `no_acceptable_crypto_suite` | 306 | `No acceptable SRTP keying` |
| `sdes_over_insecure_signalling` | 399 | `SDES keying requires TLS on every hop` |
| `sdes_not_terminable` | 399 | `SDES keying cannot be terminated` |
| `unsupported_key_management` | 306 | `Key management method not supported` |
| `sdp_in_multipart` | 399 | `SDP in a multipart body is not relayed` |
| `unpoliced_body` | 399 | `Encoded or non-SDP keying body is not relayed` |
| `cleartext_media` | 302 | `SRTP is required` |
| `unsupported_protocol` | 302 | `Media transport protocol not supported` |
| `fingerprint_missing` | 399 | `DTLS fingerprint required` |
| `fingerprint_hash_not_allowed` | 306 | `Only sha-384 and sha-512 DTLS fingerprints are accepted` |
| `delayed_offer` | 399 | `Delayed offer not supported when SRTP is required` |
| `dtls_termination_unavailable` | 399 | `DTLS-SRTP termination unavailable` |

**Audit and logs.** With `logging.audit_enabled`, each refusal is an
`AuthorizationDecision` with `granted = false` and policy
`media_security:<label>`; the action is the SIP method, or `answer` for a
response. A refusal that ends a call also records `CallTerminated` with
reason `PolicyTerminated`. Refused offers, 183 answers and initial 2xx
answers are also logged at `warn` with the Call-ID and label. No log line, audit record or `Warning` carries SDP, key
material or fingerprints. An offer the SBC rewrote is logged only at
`debug`, with counts of removed lines; removed SRTP capability attributes
are logged at `warn` (see "`required = false`" below). There are no metrics for this policy
and refusals are not aggregated per source (POA&M-347).

**Limits.** The TLS check covers the two hops the SBC terminates, not hops
beyond its peers (POA&M-348). When the callee's 2xx to an INVITE without SDP
carries an offer and is accepted, the SBC ACKs it without an answer
(POA&M-349, pre-existing); with `media.srtp.required = true` such INVITEs
are refused up front (POA&M-351). One failing active m-line refuses the
whole body (POA&M-353). A PRACK the SBC builds goes to the stored B-leg
target, not the early dialog's remote target and route set (POA&M-54).

**Upgrading (behaviour change).** Calls that worked before may now be
refused or changed:

- SDES keys to or from a UDP or TCP hop: before, `a=crypto` crossed
  unread. Now the call or re-INVITE is refused with 488 `Warning: 399`.
  Use SIP over TLS on both sides, or DTLS-SRTP.
- `AES_CM_128_HMAC_SHA1_80` / `_32`, `AES_256_CM_*` and other non-GCM
  suites: removed from offers; an offer or answer with only those suites
  gets 488 `Warning: 306`.
- `a=crypto` lines with more than one `inline:` key, or with `FEC_KEY`,
  `UNENCRYPTED_*`, `UNAUTHENTICATED_SRTP` or unknown session parameters:
  removed from offers, refused in answers.
- Relayed in-dialog bodies that are compressed (`Content-Encoding`),
  `multipart/*` with SDP, or non-SDP bodies with `a=crypto` / `a=key-mgmt`:
  refused with 488 `Warning: 399`; a refused response ends the call.
- `a=key-mgmt` (MIKEY) is no longer relayed.
- `a=fingerprint` with `sha-256`, `sha-1` or `md5`: removed; a DTLS m-line
  left with no `sha-384` / `sha-512` fingerprint is refused, also with
  `media.srtp.required = false`.

### Required SRTP on call legs (`media.srtp.required`)

`media.srtp.required` (default `true`) is enforced on every SDP offer and
answer that crosses the SBC, on top of the rules above. It is enforced in
signalling only: the media relay, and a remote media node
(`SBC_MEDIA_SRTP_REQUIRED`), do not refuse cleartext packets themselves
(POA&M-352). Tested in local runs on macOS (2026-11-17).

**What `required = true` accepts.** Every active m-line other than
`m=image <port> udptl` (T.38, see `[media.t38]`) must be:

- a DTLS profile (`UDP/TLS/RTP/SAVP(F)`, `TCP/DTLS/RTP/SAVP(F)`,
  `TCP/TLS/RTP/SAVP(F)`, `UDP/DTLS/SCTP`, `TCP/DTLS/SCTP`) with an accepted
  fingerprint, or
- in `Passthrough` only, `RTP/SAVP(F)` keeping an acceptable SDES line
  (which needs TLS on both hops).

In `Terminate` mode only DTLS passes.

| SDP content | Label | Code |
| ----------- | ----- | ---- |
| `RTP/AVP(F)`, or `RTP/SAVP(F)` with no keying left | `cleartext_media` | 302 |
| `UDP`, `TCP`, `udptl` outside `m=image`, `TCP/TLS/RTP/AVP(F)`, BFCP, MSRP, unknown protocols | `unsupported_protocol` | 302 |
| No active stream left that the relay can carry (see "Chat and WebSocket streams"; also with `required = false` and for emergency calls) | `unsupported_protocol` | 302 |
| An answer on an audio call that puts an active `m=image` where the offer had another stream (unless `udptl` accepted by the T.38 rules) | `unsupported_protocol` | 302 |
| Initial INVITE with no body, a non-SDP body, or `multipart/*` without an SDP part (delayed offer) | `delayed_offer` | 399 |
| `media.srtp.mode = "Terminate"` with no DTLS identity (any new call, whatever `required` says) | `dtls_termination_unavailable` | 399 |

One failing active m-line refuses the whole body; the stream is not
declined in place (POA&M-353); the exception is the next paragraph. Declined
(port 0) m-lines are not checked. Refusals follow "What a refusal does"
above.

**Chat and WebSocket streams (changed 2026-12-29).** The media relay cannot
carry MSRP chat or BFCP over WebSocket, because the two ends connect to each
other through a URI. The SBC recognises such a stream by its transport (an
`MSRP`, `WS` or `WSS` part, for example `TCP/TLS/MSRP` or `TCP/WSS/BFCP`) or
by an `a=path` or `a=websocket-uri` line. With `required = false`, and in
emergency calls:

- the SBC **declines the stream** (port 0) and the rest of the call goes on,
  for example the audio;
- an offer with **no other active stream gets 488** `Warning: 302`, and the
  callee is not called. **This includes emergency calls:** a chat-only call
  to an emergency number is refused. The phone has to call with audio;
- an answer that keeps only such a stream ends the call.

With `required = true`, any other offer with an active MSRP or WebSocket
stream is refused as a whole, as the table says. A declined stream is not logged.
BFCP over plain TCP or TLS (`TCP/BFCP`, `TCP/TLS/BFCP`) is not declined by
this rule; the SBC anchors one stream per call (POA&M-293).

**No route.** Under `required` a call that nothing routes gets **480**
instead of the "number not in service" announcement, which answers with
cleartext RTP. Emergency calls still get the announcement.

**Emergency calls.** A call whose dialled number (the Request-URI user
before any translation) is in `vps.emergency_numbers` is exempt from
`required`, and with `Terminate` without a DTLS identity it is relayed
opaquely. The fingerprint and SDES rules still apply, and so do two rules
that refuse an emergency call with 488: SDP the SBC cannot read (see "Call-leg
SRTP keying") and an offer whose only active streams are chat or WebSocket
streams (above). When the exemption admits a call the configured policy would
have refused, the SBC logs a warning and, with `logging.audit_enabled`,
records one `AuthorizationDecision` per call with `granted = true` and policy
`media_security:emergency_cleartext`. It is written once the offer was
accepted and re-anchored; a later step can still refuse the call, so the
record alone does not show that the call was placed. A refused emergency
offer has only the denied record.

**Recording.** `recording.enabled = true` with `required = true` and
`mode = "Passthrough"` fails validation: a passthrough relay cannot record
SRTP calls. Use `mode = "Terminate"`, or `required = false` to record
cleartext calls only.

**`required = false`.** Cleartext RTP crosses. The DTLS fingerprint and SDES
rules still apply. A delayed offer is relayed, and the answer in the
caller's ACK is not checked (POA&M-351). Chat and WebSocket streams are
declined (above).

**SRTP offered only as an alternative (changed 2026-12-29).** Some phones
offer plain `RTP/AVP` and list SRTP as an alternative (SDP capability
negotiation, RFC 5939: `a=acap` with a key or fingerprint). The SBC does not
negotiate this. It removes the alternative and logs, for each such SDP body:

```text
SRTP keying offered in SDP capability attributes is not relayed; attributes removed
```

with the Call-ID and the number of removed attributes. **With `required =
false` the call is then completed unencrypted**, even if both phones support
SRTP. The same holds for emergency calls; with `required = true` any other
such call is refused (`cleartext_media`). To get SRTP, set the phones to offer
it directly (`UDP/TLS/RTP/SAVP`, or `RTP/SAVP` with TLS signalling on both
sides).

**Reload.** `[media.srtp]` is read at startup. A configuration reload reports
a change as restart-required and does not apply it.

**Upgrading (behaviour change).** With the default `required = true`, calls
that worked before may now be refused:

- cleartext `RTP/AVP` calls, re-INVITEs and UPDATEs: 488 `Warning: 302`, or
  the call is ended when the answer is cleartext. Set `required = false` to
  keep cleartext RTP;
- delayed-offer INVITEs (no SDP): 488 `Warning: 399` before routing;
- unrouted calls: 480 instead of the announcement;
- peers that sign only `sha-256` fingerprints: refused **even with
  `required = false`** (`Warning: 306`);
- offers with a cleartext or non-RTP stream next to secured audio (video,
  BFCP, MSRP): the whole offer is refused;
- `recording.enabled` with `mode = "Passthrough"` no longer loads unless
  `required = false`.

Since 2026-12-29, also with `required = false` **and for emergency calls**:

- SDP with indented lines or an m-line without a format: 488 `Warning: 399`;
- MSRP chat and BFCP over WebSocket: the stream is declined; with no other
  active stream the call gets 488 `Warning: 302`;
- SRTP offered only as an RFC 5939 alternative: removed with a warning, the
  call stays unencrypted.

### T.38 fax relay (`[media.t38]`)

The SBC can carry T.38 fax (RFC 3362 `m=image ... udptl t38`) after an
audio-to-fax re-INVITE, and back. UDPTL is relayed opaquely on the call's
existing media ports: the relay follows each gateway to its new UDPTL port.
It is off by default.

```toml
[media.t38]
enabled = false            # default; image offers get 488 (Warning 304)
allow_cleartext = false    # must be true to enable T.38 when srtp.required = true
max_bit_rate = 14400       # T38MaxBitRate cap (2400..=33600); higher values are lowered
max_datagram = 1400        # T38FaxMaxDatagram cap (64..=1472)
max_buffer = 4096          # T38FaxMaxBuffer cap (64..=65535)
allowed_ec = ["t38UDPRedundancy", "t38UDPFEC", "t38UDPNoEC"]  # non-empty, no duplicates
```

- UDPTL is **cleartext** (no SRTP). With `media.srtp.required = true`,
  `enabled = true` fails validation unless `allow_cleartext = true`.
- With `media.srtp.mode = "Terminate"` the daemon logs a warning: calls whose
  media is DTLS-SRTP terminated refuse T.38 with 488.
- `udptl` is the only transport; `TCP`/`TCPTL` image offers get 488.
- An offer the SBC refuses gets 488 locally and is not forwarded. The
  Warning code is 304 when T.38 is disabled or the call is being recorded
  (`recording.on_failure = "reject"`), 305 for an unsupported
  transport, a disallowed `T38FaxUdpEC` or a DTLS-terminated leg, and 399
  for malformed T.38 SDP. If the far
  side refuses (non-2xx or port 0), the call stays on audio. If the far side
  accepts with malformed T.38 attributes, the SBC sends BYE on both legs.
- Every switchover is audited (`media_switchover`, event type `Call`).
  Fields: `call_id` (internal session id), `from_kind` and `to_kind`
  (`audio`/`image`), `originator` (`a_leg`/`b_leg`), `outcome`
  (`accepted`, `rejected_local`, `rejected_remote`, `failed`), `reason`
  (`t38_disabled`, `srtp_terminate`, `unsupported_transport`,
  `malformed_t38_sdp`, `ec_not_allowed`, `remote_488`, `remote_port0`,
  `relay_update_failed`, `recording_active`, or null), `transport` (`udptl` or null),
  `max_bit_rate` (after clamping, or null) and `remote_media` (the
  answering leg's new `ip:port`, set only on `accepted`). A refused
  image-only initial INVITE is recorded as an `AuthorizationDecision` with
  policy `t38:<reason>` and a rejected CDR, not as `media_switchover`.
  Switchovers are counted: `sbc_t38_switchover_{to_t38,to_audio}_{accepted,rejected_local,rejected_remote,failed}_total`,
  `sbc_t38_active_calls`, `sbc_udptl_packets_relayed_total`.
- `[media.t38]` is read at startup. A config reload reports it as
  restart-required.
- Known gaps: POA&M-290 to POA&M-294.

Values for `profile`, `fingerprint_hash` and `codecs` are the Rust enum variant names (see `deploy/config/config.toml` for the canonical example).

### Media Mode and Codecs

The live relay always anchors media (`Relay`) and does not transcode. The `Transcoder` in `sbc-media-core` is not in the live relay path. Validation therefore rejects:

- `media.default_mode` other than `"Relay"` (the `sbc-media` pod also refuses any `SBC_MEDIA_DEFAULT_MODE` other than `relay` at startup);

  **sbc-media control listener.** `SBC_MEDIA_GRPC_LISTEN` (default `127.0.0.1:9096`) must be a loopback address unless mutual TLS is configured: `SBC_MEDIA_GRPC_TLS_CERT_FILE`, `SBC_MEDIA_GRPC_TLS_KEY_FILE` and `SBC_MEDIA_GRPC_TLS_CLIENT_CA_FILE` (all three or none), plus a non-empty `SBC_MEDIA_GRPC_ALLOWED_CLIENT_NAMES` (SAN DNS names or URIs of permitted clients, checked on every MediaController RPC). There is no plaintext listener off loopback; a violation exits with code 2. On the daemon, `SBC_MEDIA_CONTROLLER_TLS_CA_FILE`, `SBC_MEDIA_CONTROLLER_TLS_CERT_FILE` and `SBC_MEDIA_CONTROLLER_TLS_KEY_FILE` (all three or none) enable the matching client; every `SBC_MEDIA_CONTROLLER_URL[S]` entry must then be `https://` (without them, every entry must be a loopback host: `127.0.0.0/8`, `[::1]` or `localhost`), and the verified server name is the URL host (DNS name or IP SAN) unless `SBC_MEDIA_CONTROLLER_TLS_DOMAIN` overrides it. A partial or inconsistent setting stops the daemon at startup. `deploy/test/docker-compose.pool.yml` shows a two-node pool over mTLS. The gRPC health service on that listener is not name-checked but still needs a client certificate from the CA. Open: `AllocatePorts` ownership and duplicate `CreateSession` (POA&M-383).
- any entry in `media.realm_modes`;
- a `media.codecs` list that is not exactly the default set (order does not matter; subsets, single codecs and duplicates are rejected; an empty list is rejected by the "at least one codec" check).

Codec names:

| Codec | Config name | Payload Type | Clock Rate | Bandwidth |
|-------|-------------|-------------|------------|-----------|
| G.711 u-law (PCMU) | `G711Ulaw` | 0 | 8 kHz | 64 kbps |
| G.711 A-law (PCMA) | `G711Alaw` | 8 | 8 kHz | 64 kbps |
| G.722 | `G722` | 9 | 16 kHz | 64 kbps |
| Opus | `Opus` | 111 (dynamic) | 48 kHz | 6-510 kbps |

---

## Header Manipulation

SIP header manipulation rules can be applied globally or per-trunk.

```toml
[header_manipulation]

# Global rules (applied to all calls)
[[header_manipulation.global_rules]]
name = "strip-internal-headers"
direction = "outbound"           # inbound, outbound, or both
action = "remove"                # add, set, remove, replace, prepend, append
header = "X-Internal-ID"

[[header_manipulation.global_rules]]
name = "add-sbc-id"
direction = "outbound"
action = "add"
header = "X-SBC-Instance"
value = "sbc-prod-01"

# Per-trunk rules
[[header_manipulation.trunk_rules]]
trunk_id = "bulkvs-1"
name = "set-user-agent"
action = "set"
header = "User-Agent"
value = "USG-SBC/1.0"

[[header_manipulation.trunk_rules]]
trunk_id = "bulkvs-1"
name = "strip-pai"
action = "remove"
header = "P-Asserted-Identity"
```

### Actions

| Action | Behavior |
|--------|----------|
| `add` | Add a new header (allows duplicates) |
| `set` | Set header value (replaces if exists, adds if not) |
| `remove` | Remove all instances of the header |
| `replace` | Replace a pattern in the header value |
| `prepend` | Add a prefix to the header value |
| `append` | Add a suffix to the header value |

Rules apply to every instance of a header, and a condition matches if any
instance matches. If a rule produces a header that does not parse, or one
longer than the header length limit, the SBC discards the rule's changes and
rejects the B-leg INVITE with 500. It also writes an audit record with
policy `sip.header_manipulation.failed:<rule>`.

The SBC owns these headers, so they cannot be manipulated: `Via` (`v`),
`Content-Length` (`l`), `CSeq` and `Call-ID`. A rule that targets one of
them, in any letter case, is refused when the configuration loads.

---

## Topology Hiding

Topology hiding prevents internal network information from leaking to external networks.

```toml
[topology_hiding]
enabled = true
mode = "full"                    # required when enabled: "signaling_only" or "full"
external_host = "sbc.uc.mil"    # hostname to present externally
external_port = 5060
obfuscate_call_id = true         # replace internal Call-IDs
external_tls_port = 5061         # port presented for TLS / sips: elements (default 5061, must be non-zero)
internal_networks = ["10.20.0.0/16", "fd00:1::/32"]  # extra internal CIDRs (bare IP = single host)
internal_domains = ["corp.example"]                  # extra internal DNS domains (matches d and *.d)
```

`internal_networks` and `internal_domains` add to the built-in internal set
(RFC 1918, RFC 6598 100.64/10, loopback, link-local, IPv6 ULA, and the
domains `localhost`, `local`, `internal`, `lan` and `home.arpa`). Hosts are
matched as IP addresses or DNS labels, not by string prefix, so
`10.example.com` is not internal. A CIDR prefix longer than /32 (IPv4) or
/128 (IPv6), a malformed CIDR, or an invalid domain fails validation, and
the daemon will not start. All three keys are optional. Older configurations
that omit them load with the defaults shown.

The same internal set (or the built-in set alone when topology hiding is
off) also limits relayed media: a caller whose signalling address is outside
it cannot name an internal address in its SDP as the relay target. Callers
that are not configured trunks also cannot name a port below 1024 or a
trunk host, and no leg can name an SBC address. A refused SDP address is
logged ("Ignoring disallowed media address in SDP") and not relayed to.

Scope: topology hiding is applied to every request and response sent
toward a hidden leg (POA&M-155). Toward a hidden leg the SBC also removes
`Server`, `User-Agent` and `Warning`, reduces `Reason` to
`protocol;cause=N`, and rewrites the SDP `o=` line to username `-` and
address `external_host` (POA&M-181). SDP `c=` lines are not rewritten by
topology hiding; without a media relay the peer's media address passes
through (accepted residual, POA&M-215). If a Via, Contact, Record-Route or
SDP `o=` value cannot be rewritten, the message is not forwarded partly
rewritten: it fails closed, an audit record with policy
`sip.topology_hiding.failed:<header>` (or `:sdp-o`) is written, and the
failure is counted in `sbc_topology_hiding_failures_total`.

### Modes

When `enabled = true`, `mode` must be exactly `signaling_only` or `full`
(case-sensitive). `none`, `basic`, any other value, or a missing `mode` key
(its default is `none`) is a validation error and the SBC refuses to start
or reload (POA&M-183). To turn topology hiding off, set `enabled = false`;
`mode` is then not checked. BREAKING: an enabled section that relied on the
default `mode` or used `basic` must be changed to `signaling_only` or `full`.

| Mode | Behavior |
| ---- | -------- |
| `signaling_only` | Anonymize Via headers, replace internal IPs |
| `full` | Anonymize Via, Contact, Record-Route, and optionally Call-ID |

---

## Security

### TLS Configuration

```toml
[security]
tls_cert_path = "/etc/sbc/tls-cert.pem"
tls_key_path = "/etc/sbc/tls-key.pem"
min_tls_version = "1.3"         # "1.3" (default) or "1.2"; applied to SIP-TLS listeners
curve = "P384"                   # P384 or P521; validated only (see note)
require_mtls = false             # SIP-TLS clients must present a certificate (needs tls_ca_path)
# tls_ca_path = "/etc/sbc/client-ca.pem"   # PEM bundle of CAs issuing client certificates
```

Notes on what the daemon actually does with these keys:

- `tls_cert_path` / `tls_key_path` (wired): used for SIP-over-TLS listeners (`transport.tls_listen`) and REST HTTPS. Must be set together. The key file must be a regular file (not a symlink), mode `0600` or `0400`, owned by the SBC user, and at most 64 KiB, and it must hold an ECDSA P-384 or P-521 key. RSA and P-256 keys are rejected. Otherwise the listener does not start, and a reload keeps the previous key. `security.curve` is not yet used to require one specific curve (POA&M-166).
- `min_tls_version` (wired): SIP-TLS listeners accept TLS 1.3 only by default; `"1.2"` also admits TLS 1.2 clients (`ECDHE-ECDSA-AES256-GCM-SHA384` only). Cipher suites and key exchange are limited to CNSA 2.0. The REST HTTPS listener uses rustls defaults (TLS 1.2 permitted) and is not affected by this key.
- `curve` only constrains the configuration enum; the key type of the loaded certificate is not checked (P-256/RSA certificates are accepted by rustls).
- `trunk_tls_ca_path` (wired): PEM bundle of the CAs that issue trunk server certificates. Required when any trunk uses `protocol = "tls"`; separate from `tls_ca_path` (client CA for the listener). See Trunk Groups.
- `require_mtls` (wired for SIP-TLS and gRPC): the SIP-TLS listener requires a client certificate chaining to `tls_ca_path`; `validate_config` rejects `require_mtls = true` without `tls_cert_path` and `tls_ca_path`. The gRPC listener has its own `[grpc] require_mtls` / `tls_ca_path`.
- Certificate revocation is checked only on paths with a CRL configured (see "Certificate revocation (CRL files)" below). Without one, a revoked client, trunk, recorder or syslog collector certificate that chains to the configured CA is accepted (POA&M-401).

**Peer certificate requirements (changed by SR-14, breaking).** Every TLS
connection built on the CNSA provider accepts a peer only if it signs with
ECDSA P-384 / SHA-384 and every issuing CA key and certificate signature
below the trust anchor is ECDSA P-384 / ecdsa-with-SHA384 (the anchor's
self-signature is not checked). This applies to:

- SIP-TLS clients presenting a certificate under `require_mtls` (CAs in `tls_ca_path`);
- TLS trunks (`trunk_tls_ca_path`), with or without `tls_client_cert`;
- the SIPREC recorder (`recording.srs_tls_ca_file`);
- the RFC 5425 CDR syslog collector (`[cdr.syslog]`);
- STIR/SHAKEN `x5u` certificate repositories (HTTPS, system web PKI);
- soft clients connecting to the SBC (they check the SBC certificate the same way).

RSA (any size), P-256, P-521 and Ed25519 leaves are refused, and so is a
P-384 leaf issued by an RSA or P-256 CA. There is no override. Reissue peer
certificates and intermediate CAs as P-384 before upgrading. A failed
handshake is not audited (POA&M-49), except a revocation rejection (below).
Revocation is checked only where a CRL is configured (POA&M-401).
ML-DSA-87 peers are not accepted yet (POA&M-404). The daemon gRPC channels and the
sbc-media controller channel do not use this provider and are unchanged.

The SBC's own certificate (`tls_cert_path`) is not checked at load beyond
its key curve (POA&M-404). Use a P-384 key and a P-384 / SHA-384 chain: soft clients and
other usg-uc SBCs refuse a P-521 SBC certificate.

### Certificate revocation (CRL files)

The SBC can check peer certificates against CRL files on its TLS paths
(SR-29; NIST 800-53 IA-5(2)). It is off until a CRL path is set, and each
path is set on its own:

| TLS path | CRL key | Needs |
|---|---|---|
| SIP-TLS listener, client certificates | `security.tls_crl_path` | `require_mtls = true`, `tls_ca_path` |
| TLS trunks (with or without `tls_client_cert`) | `security.trunk_tls_crl_path` | `trunk_tls_ca_path` |
| SIPREC recorder | `recording.srs_tls_crl_file` | `recording.enabled = true` |
| CDR syslog collector | `cdr.syslog.crl_path` | `cdr.enabled` and `cdr.syslog.enabled` |

```toml
[security]
require_mtls = true
tls_ca_path = "/etc/sbc/client-ca.pem"
tls_crl_path = "/etc/sbc/client-crl"        # file or directory
trunk_tls_ca_path = "/etc/sbc/trunk-ca.pem"
trunk_tls_crl_path = "/etc/sbc/trunk-crl"

[security.revocation]                       # one policy for every path
check_depth = "chain"        # "chain" (default) | "end_entity"
client_unknown = "deny"      # SIP-TLS clients: "deny" (default) | "allow"
server_unknown = "deny"      # trunks, recorder, syslog: "deny" (default) | "allow"
expired_crl = "reject"       # "reject" (default) | "ignore"
require = false              # true: every enabled TLS path needs a CRL path
```

**CRL files.** A CRL path is an absolute path to a PEM file (one or more
`X509 CRL` blocks), a DER file, or a directory. In a directory the SBC reads
`*.pem`, `*.crl` and `*.der` files and skips names that start with `.`; any
other file name is an error (a misnamed CRL is never skipped silently). A
symlink inside the directory is followed only when it points to a regular
file inside the same directory (the layout of a Kubernetes ConfigMap or
Secret volume); the path itself must not be a symlink. Limits: 256 files or
CRLs, 64 MiB per file, 256 MiB in total. Each issuer may have only one CRL
in a path. Delta CRLs and indirect CRLs are refused. A path that cannot be
read, holds no CRL or breaks one of these rules fails that TLS path at
startup in the same way as a bad CA bundle: the SIP-TLS listener, the trunk
TLS clients, the recorder or the CDR pipeline does not start.

**Coverage.** With `check_depth = "chain"` every certificate below the trust
anchor is checked, so each CA in the chain needs a CRL from its issuer: the
leaf's issuing CA's CRL, and for an intermediate CA the root's CRL (ARL).
With `"deny"` a certificate that no CRL covers is refused (`unknown_status`).
Use `"end_entity"` to check only the leaf, or `"allow"` to accept
certificates no CRL covers. `client_unknown = "allow"` with mutual TLS logs a
warning at startup.

**Expiry.** A CRL whose `nextUpdate` has passed is "expired". With
`expired_crl = "reject"` every handshake that needs it fails until a fresh
CRL is installed (fail closed). An expired CRL at startup does not stop the
SBC: it starts, logs an error, records the expired count in the startup
audit event, and that path refuses the affected peers. `"ignore"` keeps using
the expired CRL and logs a warning at startup. There is no grace period.

**Updating CRLs.** CRLs are read once at startup. To apply a new CRL,
replace the files and restart the SBC (with Helm, roll the pods). Plan the
restart before the current CRL's `nextUpdate`; the
`tls_crl_next_update_seconds` metric shows the time left. The SBC does not
download CRLs from distribution points; fetch them with a separate job. In a
cluster every node needs the same CRL files. With the sbc Helm chart, set
`sbcDaemon.trunkTls.crlConfigMap` or `crlSecretName` (each key one CRL file;
mounted as a directory at `/etc/sbc/trunk-crl`) and the
`sbcDaemon.revocation` values.

**Audit and metrics.** At startup each path with CRLs writes a
`TlsRevocationListLoaded` event (Configuration: role, path, CRL count,
revoked entries, earliest `nextUpdate`, expired count, policy). A refused
peer writes `TlsPeerCertificateRejected` (Security: role, reason, peer
address, count), at most once per role and reason per 60 s; later rejections
in the window are counted on the next event. Reasons: `revoked`,
`unknown_status`, `crl_expired`, `crl_invalid` (a CRL whose signature does
not verify against its issuer). Roles: `sip_tls`, `trunk_tls`, `srs_tls`,
`cdr_syslog`. Metrics: `tls_revocation_rejections_total{role,reason}`,
`tls_revocation_enabled{role}` and `tls_crl_next_update_seconds{role}`
(seconds until the earliest `nextUpdate`; negative once passed; 0 without a
CRL).

**Failure behaviour.** A trunk whose certificate is refused fails like any
other trunk TLS failure: the call fails over to the next trunk on that
trunk's protocol, or the caller gets a 503. Nothing is retried over UDP or
TCP. A refused recorder is handled by `recording.on_failure`. A refused
syslog collector is not connected; CDRs stay on disk.

**Cost.** The CRL signature is checked on every full handshake. Measured
locally (in-memory TLS 1.3 handshake, `cargo bench -p uc-transport --bench
crl_handshake`): about 0.5 ms without a CRL, 0.7 ms with a 1,000-entry CRL
and 2.0 ms with a 100,000-entry CRL (about 2.1 MB). Keep CRLs small on the
SIP-TLS listener, where handshakes are driven by clients; a CRL set larger
than 8 MiB is logged as a warning at startup.

**Session resumption.** A resumed TLS session is not re-verified, so a
session established before a CRL's `nextUpdate` can still be resumed after
it (until the session or ticket expires or the SBC restarts). Restarting the
SBC to load a fresh CRL also clears all sessions.

**Not covered (POA&M-401).** CRL reload without restart, expiry warnings and
grace periods, load-time checks of the CRL signature against the CA bundle,
OCSP (stapling and client checks), CRL download, the daemon and sbc-media
gRPC channels, and management-plane HTTPS.

### Rate Limiting

```toml
[rate_limit]
enabled = true
global_rps = 10000              # Global requests per second
per_ip_rps = 100                # Per source IP
per_user_rps = 50               # Per From user (after parsing); 0 disables. Over the rate → 503 + Retry-After: 1
burst_multiplier = 2.0          # Allow short bursts
ipv6_prefix_len = 64            # IPv6 sources keyed per /64 (32..=128); v4-mapped = IPv4
max_tracked_sources = 65536     # per-source buckets (1024..=4194304)
max_blocked_sources = 16384     # blocked-source cap (1..=max_tracked_sources)
overflow_rps = 0                # shared bucket for new sources past the cap;
                                # 0 = auto (1000 clamped to per_ip_rps..=global_rps)
block_duration_secs = 60        # block after exceeding 2x per_ip_rps (1..=86400)
udp_auto_block = false          # true = UDP sources over 2x per_ip_rps are blocked too
trunk_rps = 0                   # per configured trunk address, never blocked;
                                # 0 = auto (max(per_ip_rps*10, 1000) clamped to global_rps),
                                # else per_ip_rps..=global_rps
sweep_interval_secs = 10        # expired blocks / idle buckets sweep (1..=300)
audit_interval_secs = 60        # rejection audit aggregation interval (1..=3600)
audit_max_records_per_interval = 1024  # per-interval audit record cap (1..=65536)
```

The per-source limiter runs first; the global limiter is consulted only
for messages the per-source limiter allowed, and it never blocks a source.

UDP and stream (TCP, TLS, WebSocket) traffic use separate per-source
limiters with the same `per_ip_rps`. A block earned on one does not affect
the other. UDP source addresses can be spoofed, so by default a UDP source
over 2x `per_ip_rps` has its excess messages rejected but is not blocked.
Set `udp_auto_block = true` for the earlier behaviour. Stream sources are
still blocked for `block_duration_secs`. `max_tracked_sources` and
`max_blocked_sources` apply per limiter: the UDP and stream limiters can
each hold that many entries.

The resolved host addresses of configured trunk groups (config file and
API) are trusted sources on both limiters, regardless of `trust_domain`.
Trust affects rate limiting only, not source admission or privacy handling
(AC-21). Each address has its own bucket of `trunk_rps` (burst
`trunk_rps × burst_multiplier`), matched on the exact address, not its IPv6
prefix. A trunk over its bucket is rejected, never auto-blocked, and a
block on its IPv6 prefix (`ipv6_prefix_len`) does not apply to it. An
explicit block of the source made before it was trusted is bypassed while
it is trusted and applies again when it is untrusted; on untrust, an
explicit block made while trusted moves to the block map and, for IPv6,
covers the whole prefix. Trust extends to every host that
sends from a configured address, for example all hosts behind a shared NAT
address. At most 4096 addresses are trusted; past that the lowest addresses
are kept, the rest use `per_ip_rps`, and a warning is logged. Trunk traffic
still counts against `global_rps` (POA&M-451). Spoofed UDP using a trunk's
exact address can still exhaust that trunk's bucket; use TLS trunks or edge
uRPF/ACLs (POA&M-448). Registered endpoints are not trusted (POA&M-449).
A hostname trunk is trusted at the addresses resolved when its group was
loaded (POA&M-450). `udp_auto_block` and `trunk_rps` apply only when
`enabled = true`.
Rate-limit audit records (`RateLimitTriggered`) are aggregated, not per
packet. `limit_name` values: `per_ip_rps` (rejections per source per
interval, from either limiter), `trunk_rps_udp` / `trunk_rps_stream`
(rejections of a trusted trunk address on the UDP or stream limiter;
`threshold` = effective `trunk_rps`; UDP-sourced records can be spoofed,
so `trunk_rps_udp` does not prove the trunk sent the traffic; not subject to
`audit_max_records_per_interval`, at most one per trusted address per
limiter),
`global_rps` (source `0.0.0.0`), `overflow_rps` (source `::`),
`per_ip_blocked_drops` (messages dropped while the source was blocked),
`per_ip_conn` (connection-cap rejections), `per_prefix_conn`,
`per_prefix_accept_rate` and `per_prefix_handshake_busy` (aggregate
connection-cap, accept-rate and handshake-cap rejections; source = the IPv6
aggregate prefix or IPv4 /24 network, `threshold` = the effective cap or
aggregate rate), `listener_conn` / `total_conn`
(accepts dropped on a full listener or node-wide pool; source `0.0.0.0`,
one warning logged per interval), `framing` (stream Content-Length
framing rejections and discarded partial WS messages, per source),
`per_ip_accept_rate` (TCP and TLS accepts over
`transport.accept_rate_per_source`, per source; `threshold` = that rate),
`accept_blocked` (stream accepts dropped because the source is blocked;
`threshold` 0), `handshake_busy` (TLS accepts over the effective
per-source handshake cap; `threshold` = that effective cap, after the
clamp to `max_connections_per_source` and 1/32 of the pool),
`per_ip_block:/<prefix>:<secs>s` (immediate; source is the blocked
address or IPv6 prefix, `request_count` 0), `per_ip_unblock` (immediate)
and `per_ip_rps_suppressed` (sum beyond the per-interval cap; `threshold`
= number of suppressed entries).

`global_rps` and `per_ip_rps` feed three `uc-dos-protection` token-bucket limiters in `sbc-daemon/src/server.rs` (UDP per-source, stream per-source, global). `general.max_calls` additionally rejects INVITEs with 503 once the concurrent-call limit is reached. When rate limits are exceeded:

- **Throttle**: Suggested delay (logged at debug level, message still processed)
- **Reject**: Message silently dropped (`rate_limited` stat incremented)
- **Block**: Message dropped and the source remains blocked for the limiter's block duration (stream sources; UDP sources only with `udp_auto_block = true`; never trusted trunk addresses)

`per_user_rps` is enforced in `sbc-daemon` (`sip_stack.rs::user_rate_limit`, `user_limiter.rs`):

- **Keying.** A request on a flow bound by an authenticated REGISTER whose AOR user equals the From user is keyed on that AOR. Otherwise it is keyed on the source network (IPv4 /32, IPv6 /64) plus the canonical From user (at most 64 bytes), so a spoofed `From` from another network does not drain the victim's bucket.
- **Burst** is fixed at `per_user_rps × 2.0`; `burst_multiplier` is not applied to this limiter (POA&M-101).
- **Capacity.** At most 65,536 buckets, of which unauthenticated keys may use 49,152 (75%). One network may hold 64 unauthenticated users; further From users from that network share one bucket. When the table is full, new keys are allowed untracked, `sbc_user_limiter_overflow_total` is incremented and a warning is logged at most every 10 s.
- **Exemptions.** Requests from configured trunks are not per-user limited (they are bounded by trunk `max_calls` and VPS caps). An INVITE whose R-URI user is an emergency number is never limited and increments `sbc_user_limiter_emergency_bypass_total`; alert on this counter (POA&M-103). ACK is never limited. A request whose From URI has no user part is not per-user limited (POA&M-102).
- The audit `RateLimitTriggered` `limit_name` is `per_user_rps:auth:<aor>` or `per_user_rps:unauth:<net>` (no raw user).

---

## Logging

```toml
[logging]
level = "info"                   # trace, debug, info, warn, error
format = "json"                  # json or text
output = "stdout"                # stdout, stderr, or a file path (appended)
audit_enabled = true             # default; NIST AU-2 audit trail (uc-audit, SHA-384 hash-chained records)
audit_path = "/var/log/sbc/audit.log"   # JSON lines; omit to emit audit records on the log (target "audit")
audit_max_file_mb = 64           # 1..=4096; rotate before the file exceeds this
audit_max_files = 16             # 1..=1024 rotated files kept
audit_on_full = "overwrite_oldest"   # overwrite_oldest | stop
```

`level` is the base log level; `-v` / `-vv` raise it to debug / trace and `RUST_LOG`, when set and valid, replaces the default filter (`sbc=<level>,warn`). In every case the filter admits target `audit` at `info`, so audit records written to the log (no `audit_path`) cannot be filtered out by `level` or `RUST_LOG` (`off` and `audit=off` included); turn audit off only with `audit_enabled = false`. In the Helm chart audit records go to stdout for the cluster log pipeline; on that path tamper evidence is the hash chain carried in each record. The subscriber is configured from this section before anything else logs. With `audit_enabled`, the daemon records startup/shutdown, REGISTER authentication outcomes (bearer or digest), INVITE admission and VPS rejections, call establishment and termination (with duration and reason), rate-limit rejections, emergency-bypass grants, trunk failovers (`TrunkFailover`, reason: status, timeout or transport error) and trunk reachability changes (`TrunkReachabilityChanged`, source: OPTIONS or trunk agent). `AuthorizationDecision` records carry `source_ip` when it is known. Each record carries a sequence number and a SHA-384 hash chain for tamper evidence (`uc-audit`).

Rejections an unauthenticated sender can drive at line rate are rate limited per window (`rate_limit.audit_interval_secs`), like digest and in-dialog rejects. An INVITE refused by source admission is an `AuthorizationDecision` with policy `source-admission`, and a failed bearer REGISTER is an `AuthenticationAttempt` (method `Jwt`) with `failure_reason` `bearer:invalid_token`, `bearer:invalid_request`, `bearer:insufficient_scope` or `bearer:forbidden`. Source-admission rejects and bearer failures each have their own aggregation table. The first one per source prefix (IPv4 /24, IPv6 /64) and policy in a window is written at once; later ones are counted and written as one record with `;count=<n>;prefix=<prefix>` when the window closes. Its `source_ip` is the last source seen, which may be spoofed: the prefix is the attribution. A bearer `forbidden` (the token verified but its subject may not register the AOR) is recorded with the token subject as `identity` and `failure_reason` `bearer:forbidden;aor=<percent-encoded AOR>`, aggregated per prefix and subject. From, Request-URI, AOR and subject are capped at 256 bytes with control characters removed. A REGISTER refused with 400 for its Contact set is an `AuthorizationDecision` with policy `register-contacts` and the AOR as `resource`; `identity` is the token subject, else the AOR verified by digest, else `unauthenticated:<aor>` when nothing verified the request. It belongs to the in-dialog and signalling class and is aggregated per source IP (`;count=<n>`; the counted record names the last subject). Each class (digest, in-dialog and signalling rejects, source admission, bearer, and bearer `forbidden` with a subject, which has its own table) writes at most 256 records per window. 64 of them are kept for the end-of-window flush, which writes suppressed counts highest first, so a source that keeps failing gets its own record (with identity and count) even after a one-shot flood of new spoofed sources used up the rest. Events beyond the budget are folded into one summary per window (`<class>:over-budget;count=<n>;keys=<k>;top=<key>/<identity>/<n>,...`, identity `*`, naming the four highest folded keys), counted in `sbc_signaling_audit_over_budget_total`. The five classes therefore write at most 1,285 records per window. Worst case, at 0.9 to 1.4 KiB per record, that is 68 to 106 MiB/h at the default 60 s window, so these classes alone turn over the default audit capacity (1.06 GiB) in about 10 to 16 h, or in about 10 to 16 min at the minimum 1 s window. Post-admission INVITE denials (policy, media security, VPS, no route, translation, privacy, `cdr-unavailable`, T.38) and the legacy registrar 401 path are still audited per request and are outside this bound (POA&M-431). Counters: `sbc_source_admission_rejects_total`, `sbc_bearer_register_failures_total`; records lost to a full aggregation table are counted in `sbc_signaling_audit_dropped_total` and chained as one `audit_records_dropped` record per window. The per-request log lines of these two paths are limited to one per second (with a `suppressed` count). Distinct sources in one prefix share a record, and an IPv6 sender spread over more than 4096 /64s overflows into counted drops (POA&M-431).

Audit writes never block call handling. Records go onto a queue of 4096 and a background thread writes them. If the queue is full or the writer thread has died, the record is **dropped** and counted, and an error is logged at most once every 10 s. On shutdown the daemon waits up to 2 s for the queue to drain; records still queued after that are lost. Watch these:

- health component `audit`: unhealthy when the writer thread has exited; degraded while the last dropped record is less than 60 s old (message `N audit records dropped, last Ns ago`), healthy again after that. The 60 s window is fixed, not configurable;
- gauge `sbc_audit_records_dropped` (records dropped since start; never reset). Because health recovers after 60 s, a short burst of drops between health polls can leave no trace in health status. Alert on any increase of this counter (for example `increase(sbc_audit_records_dropped[5m]) > 0`), not only on the `audit` health status;
- gauge `sbc_audit_writer_alive` (1 or 0);
- gauge `sbc_emergency_calls_admitted` (emergency calls admitted so far).

Sink write failures (for example a full disk) are counted in `sbc_audit_write_failures` and in `sbc_audit_records_dropped`, and the `audit` health component is unhealthy while writes fail. Lost records are recorded in the chain as `audit_records_dropped` records (`reason`: `queue_full`, `sink_write_failed`, `torn_tail`, `aggregated` or `capacity_exhausted`). External parsers must accept this event type.

**Audit file (`audit_path`).** The file is created 0640, its directory 0750. On start the daemon resumes the sequence and hash chain from the last complete record in the file. The open is refused when the path is a symlink or not a regular file, when the parent directory is group- or world-writable, or when the file is non-empty but holds no valid record (this includes a file holding only a torn fragment). When `audit_path` is set and the file cannot be opened or resumed (including any refused open above), sbc-daemon does not start: it logs the path and reason and exits with code 3 (other startup failures exit 1). **Behaviour change (2026-11-06):** earlier builds fell back to the log and kept running. Move the file aside or fix the path/permissions, investigate the file, then restart. With `audit_path` unset, records go to the log (target `audit`) as before. Lines that cannot be parsed are left in place on resume, and `sbc-cli audit verify` will then fail on that file. Each process needs its own file.

**Audit file rotation and capacity (AU-4, AU-5).** Before a record would make the file larger than `audit_max_file_mb`, the file is fsynced and renamed to `<audit_path>.<first sequence, 20 digits>` (never over an existing file; after a chain restart at sequence 0 next to older files the number continues above the newest existing name, so names only grow and their order is rotation order, independent of the clock) and a new file is started. The chain continues across files, and the first record of each new file is an `audit_file_rotated` event carrying the closed file's path, SHA-384 and last sequence. At most `audit_max_files` rotated files are kept, so the trail on disk is at most `(audit_max_files + 1) x audit_max_file_mb` (defaults: 17 x 64 MiB = 1.06 GiB). When a rotation would exceed that, `audit_on_full` applies: `overwrite_oldest` (default) deletes the oldest rotated file (lowest number; never the newest), chains an `audit_file_deleted` event (`reason = "capacity"`, with the deleted `first_sequence` and `last_sequence`) and logs an error; it also reclaims the oldest rotated file (never the newest) once when a write fails because the volume is full (`reason = "disk_full"`); `stop` keeps every file and refuses new records (counted as lost, `audit_records_dropped` with `capacity_exhausted`, health `audit` unhealthy) until an operator moves rotated files away, after which writing resumes. Only regular files named exactly `<audit_path>.<20 digits>` are counted or deleted. When the current file is empty and rotated files exist (a crash right after a rotation), the chain resumes from the newest rotated file. Ship rotated files off-box (AU-4(1)) before the bound drops them. There is no free-space check or percentage-of-capacity warning: the bound is configured, not measured, so size the volume for it (POA&M-430). Gauges: `sbc_audit_file_rotations_total`, `sbc_audit_files_deleted_total`, `sbc_audit_capacity_halted` (1 while records are refused for lack of space). Notices that could not be chained (more than 1024 pending) and failed capacity deletions are counted in the audit stats and logged. With `audit_path` unset the three keys do not apply (a startup warning says so). Changing `audit_path`, `audit_max_file_mb`, `audit_max_files` or `audit_on_full` needs a restart; a reload reports them as restart-required.

**Verifying the audit file.** `sbc-cli audit verify [--require-anchor] <FILE>...` runs offline. It checks that each line is the canonical serialisation of its record, that sequences are contiguous and that the SHA-384 chain links across the files, taken in the order of their first sequence (so `sbc-cli audit verify /var/log/sbc/audit.log*` checks a rotated set as one chain). A file given twice (the same inode under two names, as a crash during rotation can leave) is checked once. Each supplied rotated file is also compared with the SHA-384 in its `audit_file_rotated` record (a mismatch fails), and a set that does not start at sequence 0 is reported as explained (`NOTE`, an `audit_file_deleted` record covers the missing head) or not (`WARN`). It prints `OK` per file, `WARN UNANCHORED` when the first file does not start at the genesis record, and exits 1 on the first failure. `--require-anchor` turns the unanchored warning into a failure. Verification stops at the first bad line. The chain is unkeyed: a pass shows the files are self-consistent, not who wrote them (POA&M-130).

**sbc-api-server and central-config-api audit files.** Set `SBC_API_AUDIT_PATH` (sbc-api-server) or `CENTRAL_API_AUDIT_PATH` (central-config-api) to an absolute path to write the same hash-chained JSON-lines file. An empty value means unset, which sends records to the log. A relative path is rejected. Rotation and capacity work as for the daemon, set by `SBC_API_AUDIT_MAX_FILE_MB`, `SBC_API_AUDIT_MAX_FILES` and `SBC_API_AUDIT_ON_FULL` (central-config-api: `CENTRAL_API_AUDIT_MAX_FILE_MB`, `CENTRAL_API_AUDIT_MAX_FILES`, `CENTRAL_API_AUDIT_ON_FULL`); same ranges and defaults; an invalid value stops startup. These two servers have no metrics endpoint, so rotation and capacity events are visible only in their audit trail and logs (alert on `audit_file_deleted` and `capacity_exhausted` records in the log pipeline). Both servers fail closed: if the file cannot be opened (same rules as above, including a torn-only file), sbc-api-server exits with code 5 (the same code it uses for a server error while running; the log line `audit logger init failed; refusing to start` tells them apart) and central-config-api with code 6. Move the file aside and investigate before restarting. While the sink is failing, `/readyz` reports not ready (central-config-api also reports `audit` as not ready when the writer is dead).

---

## STIR/SHAKEN

The SBC can sign outbound INVITEs (authentication service, RFC 8224 §5) and verify inbound Identity headers (verification service, RFC 8224 §6.2, ATIS-1000074). Both are off by default and enabled per trunk.

**Breaking change (0.10):** `verification_enabled` now defaults to `false` (it was `true` and verified nothing). The flat keys `certificate_path`, `private_key_path`, `certificate_url`, `ca_bundle_path`, `default_attestation` and `max_passport_age_secs` are accepted for one release as deprecated aliases (a warning is logged) and map to the nested keys below. `default_attestation` now defaults to `C`.

```toml
[stir_shaken]
signing_enabled = true
verification_enabled = true
algorithm = "ES256"                    # SHAKEN mandates ES256 (CNSA exception); ES384 is rejected

[stir_shaken.signing]
certificate_url = "https://certs.example.com/sti.pem"   # x5u; https only
private_key_path = "/etc/sbc/certs/sti.key"             # PKCS#8 P-256; regular file, mode 0600/0400, owned by the SBC user, not a symlink
certificate_path = "/etc/sbc/certs/sti.pem"             # must match the key, be valid now, carry TNAuthList
key_source = "file"                                     # "pkcs11" is reserved and rejected

[stir_shaken.attestation]
default = "C"
owned_numbers = ["1202555*"]          # A needs an owned number provisioned for the caller's own registration (see below); authenticated otherwise = B
[[stir_shaken.attestation.rules]]     # evaluated first; first match wins
source_trunk = "pbx-group"
orig_prefix = "1703"
attest = "B"

[stir_shaken.verification]
failure_policy = "mark"               # "mark" (verstat=TN-Validation-Failed, continue) | "pass-through" | "reject"
require_identity = false              # true: 428 when a verify trunk sends no SHAKEN Identity
trust_anchors_path = "/etc/sbc/certs/sti-cr"   # STI-CR PEM bundle or directory (*.pem/*.crt/*.cer)
trust_anchor_refresh_secs = 86400     # also reloaded on SIGHUP
cert_fetch_timeout_ms = 1500          # 100..=5000
cert_cache_entries = 4096             # 1..=100000
cert_cache_ttl_secs = 3600            # capped by Cache-Control and the cert's notAfter
negative_cache_ttl_secs = 60
max_cert_bytes = 16384
max_concurrent_fetches = 32           # beyond this (or 4 per x5u host) an INVITE fails fast (cert-fetch-busy)
x5u_allow_hosts = []                  # optional allow-list; empty = any public host on port 443
max_passport_age_secs = 60

[[trunk_groups.trunks]]
id = "carrier-a"
host = "198.51.100.10"
stir_shaken = { sign = true, verify = true, strip_inbound_identity = true }
```

Per-trunk `sign`/`verify` require the global switch; validation rejects them otherwise. `strip_inbound_identity = false` marks a trunk trusted: its Identity headers are relayed to the B-leg verbatim and the call is not re-signed.

**Signing.** The PASSporT is signed after routing, number translation and header manipulation, so `orig`/`dest` match the wire: `orig` is the B-leg P-Asserted-Identity user (else From), `dest` the B-leg Request-URI user. The B-leg From stays the SBC's own identity. Toward a `sign = true` trunk the SBC adds a P-Asserted-Identity with the caller's number (unless a header-manipulation rule already set one): the A-leg P-Asserted-Identity when the call comes from a configured trunk (RFC 3325 trust domain; a PAI from any other source is ignored), else the A-leg From user when the source is a trunk or an authenticated endpoint. From several P-Asserted-Identity values the SBC takes the same one it verifies (see "Which caller number is verified"); if one of them cannot be read, it adds none. The value is rebuilt as `<sip:NUMBER@domain;user=phone>`. The B-leg `Date` header is set to the signing time, replacing any relayed A-leg `Date`, so it matches `iat` (RFC 8224 §4.1). If no number qualifies, the INVITE is sent unsigned and a `StirSignFailure` (`bad-number`) is audited. Trunks with `sign = false` get no added PAI.

**Attestation for registered endpoints.** A call from a registered phone (not a trunk) counts as authenticated only when REGISTER authentication is enabled and the INVITE arrives from the same source IP, port and transport on which a successful REGISTER for that AOR was received, and that registration is still live. The From user must be the AOR user or a DID mapped to it. Consequences:

- **A** requires a REGISTER over **TCP or TLS** and the INVITE on that same flow, with the calling number provisioned for that registration and listed in `owned_numbers`.
- **UDP-registered phones get at most B**, because a UDP source can be spoofed and the SBC does not challenge INVITEs.
- Bindings created through the management API or by cluster replication, and phones registered on another cluster node, do not count. Calls from them get the default (C) unless a rule matches.
- These limits apply to the built-in decision. `[[stir_shaken.attestation.rules]]` are evaluated first and set whatever level they name, so a rule with `attest = "A"` overrides them; write rules accordingly.
- On TCP/TLS the binding is **per connection**: A applies only to INVITEs on the same connection that carried the REGISTER. When the connection closes the binding is dropped; a phone that reconnects (even from the same IP and port) must re-REGISTER on the new connection before A applies again, and until then its calls are treated as unauthenticated. A de-REGISTER removes the binding only when sent on the same connection. The binding is not tied to the TLS client certificate (POA&M-70).
- At registration capacity a new flow may not be indexed (the full-table cleanup runs at most once per second); such a caller is unauthenticated until a later REGISTER.
- On failover the Identity is removed and the step is redone for the next trunk: re-signed with a fresh `iat` if it signs, no Identity or added PAI if it does not (a relayed Identity from a trusted ingress trunk is relayed again).

**Verification.** The certificate named by `info`/`x5u` is fetched over HTTPS only, after an SSRF check (loopback, private, link-local/metadata, CGNAT, multicast, ULA, documentation and mapped forms are refused; the connection goes to the vetted address; no redirects; body and time limits), validated to the trust anchors, and cached. The repository's HTTPS certificate and web-PKI chain must be ECDSA P-384 / SHA-384 (TLS 1.2 or 1.3). **A public STI certificate repository that serves an RSA or P-256 web-PKI chain cannot be fetched from, and calls signed with its certificates fail verification (436 with `reject`).** Check each repository you depend on before upgrading. There is no override (accepted risk, POA&M-404). Such refusals log a warning naming the repository host (at most once a minute). The STI certificate itself may still be P-256 (ES256). A cache miss waits up to `cert_fetch_timeout_ms`. The result sets `verstat` on the B-leg P-Asserted-Identity URI (on the From only when there is no PAI; `TN-Validation-Passed` only on a value with the verified number, see "Which caller number is verified"), is passed to `[vps.stir_shaken]` screening (so `mode = "enforce"` with `minimum_attestation` can block), and is recorded in the CDR. `reject` answers 436 Bad Identity Info (bad info / certificate unobtainable), 437 Unsupported Credential (untrusted certificate / algorithm), 403 Stale Date (`iat` outside `max_passport_age_secs`) or 438 Invalid Identity Header (any other failure), with `Reason: SIP;cause=<code>;text="..."`; 428 Use Identity Header with `require_identity` when there is no SHAKEN Identity header. `ppt=div` PASSporTs are ignored (RFC 8946 is not implemented), so with `require_identity` an INVITE carrying only `div` Identity headers gets 428. An `x5u` URL with a fragment (`#...`) is refused (436 with `reject`). One SIP source runs at most 2 concurrent certificate fetches per repository host (4 per host in all); over that the call takes the `cert-fetch-busy` path. There is no replay cache and no revocation checking. National-format numbers (no leading `+`) are compared and signed as received, without country-code normalisation (POA&M-44). Identity headers from a trunk with `strip_inbound_identity = false` are relayed whatever the verification result (POA&M-42).

**Which caller number is verified (changed 2026-12-29).** The SBC compares the number in the PASSporT (`orig`) with one number only, the one the INVITE asserts:

1. the first P-Asserted-Identity value whose number starts with `+` (tel or SIP URI);
2. else the first other `tel:` URI, or SIP URI with `user=phone`;
3. else the first P-Asserted-Identity value that has only digits;
4. else, when no P-Asserted-Identity value is a number, the From.

If the PASSporT covers any other number, for example only the From although a P-Asserted-Identity is present, verification fails and the trunk's `failure_policy` applies: with `mark` the call goes on with `TN-Validation-Failed`, with `reject` it gets 438. A trunk that sends a P-Asserted-Identity but signs only the From number now fails verification, so check your trunks before you use `reject`. If one P-Asserted-Identity value cannot be read, the INVITE asserts no caller number and verification does not pass either.

`TN-Validation-Passed` is written only on a header value that carries the verified number, never on the SBC's own From. Calls to registered phones and to trunks with `sign = false` get no added P-Asserted-Identity, so a phone that shows a "verified" mark from the From no longer shows it.

`[stir_shaken]` and its `signing`, `attestation` and `verification` tables reject unknown keys. A deprecated flat key that disagrees with its nested replacement (including `max_passport_age_secs` and `default_attestation`) is an error.

**CDR (schema v2).** `stir_attestation` (level the SBC signed with), `stir_verstat`, `stir_verify_reason`, `stir_inbound_attestation`, `stir_x5u_host` (host only). CSV inserts the four new columns before `prev_hash,hash`.

**Audit.** `StirKeyLoaded`, `StirTrustAnchorsReloaded`, `StirTrustAnchorReloadFailed`, `StirSignFailure` and `StirVerifyFailure` (aggregated: one per trunk and reason per 10 s, with a count and the last source IP and Call-ID hash), and `StirAuditEventsDropped` (the aggregator table was full and events were dropped; also counted in `stir_audit_events_dropped_total`).

**Metrics.** `stir_sign_ok_total`, `stir_sign_failed_total`, `stir_verify_passed_total`, `stir_verify_failed_total`, `stir_verify_absent_total`, `stir_verify_rejected_total`, `stir_verify_parked_calls`, `stir_cert_cache_entries`, `stir_signing_cert_expiry_seconds`, `stir_audit_events_dropped_total` (unlabelled gauges).

**Metrics.** `stir_sign_ok_total`, `stir_sign_failed_total`, `stir_verify_{passed,failed,absent,rejected}_total`, `stir_verify_parked_calls`, `stir_cert_cache_entries`, `stir_signing_cert_expiry_seconds`.

---

## Call Recording (SIPREC)

The SBC can record calls by acting as a SIPREC session recording client (SRC, RFC 7866). For each call that matches the recording trigger it opens a second SIP session, the recording session (RS), to a recorder (session recording server, SRS) and sends the recorder a copy of both parties' audio as two send-only SRTP streams, with RFC 7865 metadata naming the two participants. Recording is **off by default**.

What has been verified: unit and integration tests in which the test itself plays the recorder. **No interoperability run against a real recorder product has been made.** Run your own acceptance test against your recorder before relying on it.

### Enabling recording

```toml
[recording]
enabled = true
notice_acknowledged = true            # you attest that call parties are told about recording
srs_uri = "sips:srs.example.net:5061" # sips: only; no maddr, no transport parameter
srs_tls_ca_file = "/etc/sbc/certs/srs-ca.pem"
# srs_tls_server_name = "srs.example.net"  # default: the srs_uri host

record_all = false                    # trigger: every call, or ...
trunk_groups = ["carriers"]           # ... calls with a leg on a listed trunk group
zones = []                            # ... or in a listed zone

max_sessions = 256                    # 1..=10000, per node
rs_invite_timeout_ms = 5000           # 1000..=32000
on_failure = "reject"                 # reject (default) | continue
recordpref_never = "ignore"           # ignore (default) | honour
# srs_zone = "internal"               # zone whose media address the recorder streams use
```

| Key | Default | Meaning |
|-----|---------|---------|
| `enabled` | `false` | Turns recording on. |
| `notice_acknowledged` | `false` | Must be `true` to enable. The SBC gives call parties **no in-band recording indication** (no `a=record`; POA&M-303), so notifying them is your responsibility. |
| `srs_uri` | none | The recorder. `sips:` only, with a host; `maddr` and any `transport` parameter are rejected. |
| `srs_tls_ca_file` | none | PEM CA bundle used to verify the recorder's certificate. Only this bundle is trusted for the recorder. Must exist. |
| `srs_tls_server_name` | `srs_uri` host | Name checked against the recorder's certificate. |
| `record_all`, `trunk_groups`, `zones` | `false`, `[]`, `[]` | The trigger. At least one is required. Names must exist in the configuration. |
| `max_sessions` | `256` | Concurrent recording sessions on this node. |
| `rs_invite_timeout_ms` | `5000` | How long the SBC waits for the recorder's final answer to the recording INVITE. |
| `on_failure` | `reject` | What happens to a matched call that cannot be recorded. See "Failure policy". |
| `recordpref_never` | `ignore` | What to do when a call party's SDP carries `a=recordpref:off`. See "Participant opt-out". |
| `srs_zone` | unset | Zone whose media address the recorder streams are sent from and advertised in the recording session. Must name a configured zone. Unset: the SBC's source address toward the recorder. |

The table rejects unknown keys. Field rules are checked even when `enabled = false`. The section is read at startup: a configuration reload reports a change as restart-required and does not apply it.

**Breaking defaults.** `on_failure` now defaults to `reject` (the schema shipped earlier defaulted to `continue`; no deployed configuration could have enabled recording before this release). `recordpref_never` defaults to `ignore`.

**The trigger.** A call matches when `record_all = true`, or when its ingress or egress leg is on a listed trunk group or in a listed zone. The trigger is evaluated once, when the INVITE arrives. For trunk groups it matches if the route's first trunk **or any of its failover targets** is in a listed group. A call on such a route is therefore recorded even when it completes on a trunk whose group is not listed. Calls that do not match are not affected by anything in this section.

**Startup warnings.** With recording enabled the daemon logs a warning at load for each of these:

1. `media.srtp.mode = passthrough` (loads only with `media.srtp.required = false`): only cleartext-RTP calls can be recorded; SRTP calls that match the trigger are refused or torn down (`reject`) or left unrecorded (`continue`).
2. `on_failure = reject` with `recordpref_never = honour`: any call party can keep its call unrecorded by sending `a=recordpref:off`.
3. `record_all = true` with `max_sessions` below this node's `general.max_calls`: calls beyond `max_sessions` are refused with 503 (`reject`) or left unrecorded (`continue`). The defaults (`max_sessions = 256`, `max_calls = 10000`) raise this warning as soon as `record_all = true`.

**Startup refusals.** With recording enabled the daemon refuses to start when:

- a remote media plane is configured (`SBC_MEDIA_CONTROLLER_URL` or `SBC_MEDIA_CONTROLLER_URLS`). The media control channel does not carry SRTP keys, so recording works only with the in-process media relay (POA&M-301);
- there is no SIP TLS listener with a certificate (`transport.tls_listen`, `security.tls_cert_path`, `security.tls_key_path`). The recording session advertises that listener;
- the `srs_uri` host does not resolve within 5 seconds;
- `srs_tls_ca_file`, or the SBC certificate or key, cannot be loaded;
- the SBC has no local media address toward the recorder (no route, and `srs_zone` has no media address).

Configuration validation separately rejects `enabled = true` without `notice_acknowledged = true`, `srs_uri`, `srs_tls_ca_file`, a trigger, or `transport.tls_listen`, and `enabled = true` with `media.srtp.required = true` and `media.srtp.mode = "Passthrough"` (set `mode = "Terminate"`, or `required = false` to record cleartext calls only).

### Which calls can be recorded

The SBC records answered two-party audio calls whose media it can read:

- cleartext RTP (`RTP/AVP`, `RTP/AVPF`) on the relay, or
- DTLS-SRTP that the SBC terminates (`media.srtp.mode = "Terminate"`).

A matched call is **not recordable** when the SBC has no plaintext audio to copy:

- **SDES or DTLS-SRTP passthrough**: the call parties key SRTP end to end and the SBC only relays ciphertext;
- **ZRTP**: an SDP that announces it (`a=zrtp-hash`). Encryption above RTP that the SDP does not announce cannot be detected, and such a call is recorded as ciphertext;
- **late offer**: an INVITE without SDP;
- **T.38 fax**: an image-only call, or a switch to T.38 during a recorded call;
- no usable audio stream, or no codec in common between offer and answer.

Not recorded on any call: **early media** (the recording session starts when the call is answered), RTCP, and anything before the recorder has answered. The time from call answer to recorder answer is reported as `start_offset_ms` in the `recording_started` audit event.

A call re-negotiated mid-call (re-INVITE or UPDATE) to media the SBC cannot read stops being recorded, and the failure policy applies.

### Failure policy

`on_failure` decides what happens to a matched call that cannot be recorded or whose recording fails.

With `on_failure = "reject"` (default, fail closed):

| When the problem is known | What the SBC does |
|---------------------------|-------------------|
| At the INVITE: the offer is not recordable | `488 Not Acceptable Here` with `Warning: 399 <host> "Session cannot be recorded"`. The callee is not dialled. |
| At the INVITE: no free `max_sessions` slot | `503 Service Unavailable` with `Retry-After: 5`. The callee is not dialled. |
| At the callee's answer: the answer makes the call not recordable | The 200 is not relayed. The caller gets 488 with the Warning; the callee gets ACK then BYE. |
| At the callee's answer: the recorder streams cannot be prepared | The 200 is not relayed. The caller gets 503; the callee gets ACK then BYE. |
| After the call is connected: the recorder is unreachable, fails TLS, rejects or does not answer the recording INVITE, sends a bad answer, or hangs up mid-call; or the call is re-negotiated to unreadable media | BYE to both parties. CDR disposition and release cause `recording_failure`. |

In the last row the call carries unrecorded audio from answer until the failure is known, at most `rs_invite_timeout_ms` (default 5 s) for a recorder that does not answer. The SBC does not hold back media until the recorder is up.

With `on_failure = "continue"` the call proceeds or stays up unrecorded in every case above, and the failure is audited.

**Emergency calls are never refused or torn down for recording**, whatever `on_failure` says. They continue unrecorded and the failure is audited with action `emergency_continued`.

**T.38 on a recorded call.** Under `reject` a re-INVITE to T.38 is refused locally with 488 and `Warning: 304` and the call stays on audio. Under `continue` the switch is relayed and the recording session is ended; if the call later returns to audio it is not recorded again (POA&M-305).

### Participant opt-out (`recordpref_never`)

RFC 7866 lets a call party ask not to be recorded with `a=recordpref:off` in its SDP. The SBC also accepts `a=recordpref:never`, which is not an RFC value, as an alias.

- `ignore` (default): the request is ignored and the call is recorded.
- `honour`: the call is not recorded and stays up. It is audited as `recording_skipped` and its CDR says `recording = "opt_out"`. **Any party to any matched call, including an external caller, can switch recording off for that call with one SDP line, and `on_failure = reject` does not prevent it.** Choose `honour` only when your recording policy requires the SBC to respect participant preference.

Other `recordpref` values (`on`, `pause`, `nopreference`) have no effect.

### Recorder requirements and interoperability limits

- **TLS 1.3 only.** The SBC connects to the recorder with TLS 1.3 regardless of `security.min_tls_version`. The recorder's certificate must chain to `srs_tls_ca_file`, match the server name, and be ECDSA P-384 / SHA-384 with a P-384 / SHA-384 CA chain; RSA and P-256 recorder certificates are refused. If the recorder asks for a client certificate the SBC presents its SIP TLS certificate (this path is not covered by a test).
- **SRTP with SDES `AEAD_AES_256_GCM` only.** The recording offer carries one `a=crypto:1 AEAD_AES_256_GCM` line per stream and nothing else. A recorder that supports only `AES_CM_128_HMAC_SHA1_80` answers 488 and every matched call fails recording (`srs_not_acceptable_488`). Confirm AES-256-GCM support before enabling.
- **The recorder must accept both streams and every offered payload format.** Its answer must keep both `m=audio` lines (`RTP/SAVP`, `a=recvonly`, a unicast address) and list exactly the payload formats the SBC offered. A recorder that drops a codec, declines a stream or answers `a=inactive` fails the recording (`srs_bad_answer`).
- **No RTCP.** The SBC sends RTP only on the recording session: no sender reports and no CNAME (POA&M-301). The offer carries `a=rtcp-mux`. A recorder that requires RTCP for synchronisation or liveness will not work correctly.
- **Stream identity.** Each recorder stream has an SSRC and sequence numbers chosen by the SBC, not the call party's. Packet loss on the call shows as a timestamp gap, not a sequence gap.
- **Recorder address.** The recorder's signaling address is resolved once at startup and pinned; a DNS change needs a restart. NAPTR / SRV records are not used (POA&M-304). The recorder's media address may differ from its signaling address.
- **Recorder-initiated requests.** The SBC answers the recorder's BYE and OPTIONS. A re-INVITE from the recorder gets 488 and an UPDATE gets 405, so pause / resume and metadata snapshot requests are not supported (POA&M-308).
- **No metadata updates.** The recorder receives one metadata snapshot, in the recording INVITE. Holds, transfers and re-INVITEs are not reported (POA&M-305).
- **No liveness check.** A recorder that stops silently mid-call, without sending BYE, is not detected: the call continues and its CDR still says `recorded` (POA&M-300).
- **Recording session Call-ID.** Recording sessions use the Call-ID form `rs-<32 hex digits>@<general.instance_name>`, which can be used to tell them apart in traces. The `recording_session_id` in audit events and CDRs is a different value (the RFC 7865 session UUID).
- **Cluster.** Recording-session state is per node and not replicated (POA&M-307).

### Sizing

- **`max_sessions` is per node.** A slot is taken when the INVITE of a matched call arrives and held until the call ends, so ringing calls count. With `record_all = true` set `max_sessions` to the node's `general.max_calls`.
- **RTP ports.** A recorded call uses four RTP port pairs from `media.rtp_port_min..rtp_port_max` instead of two (four RTP ports, each with its reserved RTCP port). Size the range for `4 * recorded calls + 2 * other calls` pairs.
- **Teardown rate.** BYEs to the recorder are sent at most 64 per 100 ms (640 per second). After a mass teardown of N recorded calls the recorder sees the last BYE about N / 640 seconds later. The queue holds `max_sessions + 64` entries. A BYE that does not fit, or that the recorder connection cannot take, is dropped and counted in `sbc_recording_rs_bye_dropped_total`; the recorder then ends that session by its own media timeout. At shutdown, queued BYEs are sent only while the daemon's timer loop is still running, so some may be lost.
- **Recorder outage.** Sending to the recorder never delays the call's own media. Copies that cannot be sent are dropped and counted (`sbc_recording_fork_dropped_total`).

### Audit events

With `logging.audit_enabled`, recording produces these events (type `Call`). `call_id` is the SBC's internal session id; `recording_session_id` is the RFC 7865 session UUID that the recorder also receives.

| Event | Fields |
|-------|--------|
| `recording_started` | `call_id`, `recording_session_id`, `start_offset_ms`, `relay` (`opaque`, `dtls_terminated`) |
| `recording_stopped` | `call_id`, `recording_session_id`, `reason` (`call_ended`, `srs_bye`, `media_not_recordable`, `shutdown`), `duration_ms` |
| `recording_failed` | `call_id`, `recording_session_id` (when one exists), `reason`, `action`, `sip_status` (when the recorder sent one) |
| `recording_skipped` | `call_id`, `reason` (`participant_opt_out`) |

`recording_failed` reasons: `no_session_slot`, `media_not_recordable`, `fork_setup`, `srs_unreachable`, `srs_tls`, `srs_rejected`, `srs_not_acceptable_488`, `srs_timeout`, `srs_bad_answer`, `srs_bye`, `remote_media_unsupported`, `call_ended_during_setup`.

`recording_failed` actions: `call_rejected` (refused or torn down by `reject`), `continued_unrecorded`, `emergency_continued`, `call_already_ended` (the call ended on its own while the recording was being set up).

A recording that was active and then fails produces both `recording_stopped` and `recording_failed`. A call ended by the policy also produces `CallTerminated` with `PolicyTerminated`. A refused T.38 switch is a `media_switchover` event with reason `recording_active`.

### CDR fields (schema v4)

CDR schema v4 adds two fields. Readers and `sbc-cli cdrs verify` still accept v1 to v3 files, and the hash chain covers the new fields.

| Field | Values |
|-------|--------|
| `recording` | Absent when the call did not match the trigger. `recorded`: the recording session was up until the call ended. `partial`: it ended before the call did. `failed`: it could not be set up. `not_recordable`: the SBC could not read the media or had no free slot. `opt_out`: a participant opted out and `recordpref_never = "honour"`. |
| `recording_session_id` | The RFC 7865 session UUID (not the recording session's SIP Call-ID). Use it to find the recording at the recorder. |

Calls refused or ended by the policy have `disposition = "recording_failure"` and `release_cause = "recording_failure"`; the reject CDR of a call refused at the INVITE carries the `recording` tag as well.

`recorded` means the recording session was established and no failure was signalled before the call ended. It does **not** prove that audio reached the recorder: there are no per-call packet counts behind it (POA&M-300). Reconcile CDRs against the recorder's own records when completeness matters.

In CSV output the two columns are inserted after `media_kinds`, so later columns move by two. Consumers that read CSV by position must be updated; read by header name instead. The gRPC `CdrRecord` carries them as `recording` (47) and `recording_session_id` (48).

### Metrics and alerting

Exported with the daemon's other metrics. All are numeric series without labels; the `_total` series only increase while the process runs.

| Metric | Meaning |
|--------|---------|
| `sbc_recording_sessions_active` | `max_sessions` slots held (includes ringing calls and sessions being set up) |
| `sbc_recording_started_total`, `sbc_recording_stopped_total` | Recording sessions started / stopped |
| `sbc_recording_skipped_total` | Calls not recorded because of a participant opt-out |
| `sbc_recording_calls_rejected_total` | Calls refused or torn down by `on_failure = reject` |
| `sbc_recording_failed_<reason>_total` | One per `recording_failed` reason listed above |
| `sbc_recording_rs_bye_dropped_total` | BYE / CANCEL / ACK to the recorder that could not be queued or sent |
| `sbc_recording_fork_packets_total`, `sbc_recording_fork_dropped_total` | RTP packets sent to the recorder / copies dropped (whole process, not per call) |

The SBC does not send alerts itself. Recorder failure must be alerted on from these metrics or from the audit events (NIST AU-5; SRG-NET-000088-VVSM-00101). The rules below are **examples** for Prometheus: they are not shipped with the SBC and have not been tested against a running system. Adjust thresholds, windows and the `max_sessions` figure to your deployment.

```yaml
groups:
  - name: sbc-recording
    rules:
      # A recorder-side failure: unreachable, TLS, rejected, timeout, bad answer, hung up.
      - alert: SbcRecorderFailing
        expr: >
          sum by (instance) (increase({__name__=~"sbc_recording_failed_srs_.+_total"}[5m])) > 0
        labels:
          severity: critical
        annotations:
          summary: "Recorder failures on {{ $labels.instance }}; matched calls are being refused or left unrecorded"

      # Calls refused or torn down because they could not be recorded.
      - alert: SbcRecordingCallsRejected
        expr: increase(sbc_recording_calls_rejected_total[5m]) > 0
        labels:
          severity: critical

      # Calls that matched the trigger but were not recorded for a local reason.
      - alert: SbcRecordingNotRecordable
        expr: >
          increase(sbc_recording_failed_media_not_recordable_total[15m])
          + increase(sbc_recording_failed_no_session_slot_total[15m])
          + increase(sbc_recording_failed_fork_setup_total[15m]) > 0
        labels:
          severity: warning

      # Audio copies to the recorder are being dropped.
      - alert: SbcRecordingForkDropping
        expr: increase(sbc_recording_fork_dropped_total[5m]) > 0
        for: 2m
        labels:
          severity: critical

      # Sessions are held but nothing is being sent to the recorder.
      # Can also fire when every matched call is still ringing or on hold.
      - alert: SbcRecordingNoMedia
        expr: sbc_recording_sessions_active > 0 and increase(sbc_recording_fork_packets_total[5m]) == 0
        for: 5m
        labels:
          severity: warning

      # Close to max_sessions (256 here).
      - alert: SbcRecordingSlotsNearLimit
        expr: sbc_recording_sessions_active > 0.9 * 256
        for: 5m
        labels:
          severity: warning

      # The recorder was not told that sessions ended.
      - alert: SbcRecordingByeDropped
        expr: increase(sbc_recording_rs_bye_dropped_total[15m]) > 0
        labels:
          severity: warning
```

When audit logs are forwarded to a SIEM, alert there on `recording_failed` with any action, and treat `action = "continued_unrecorded"` or `"emergency_continued"` as calls that took place without a recording.

### Known gaps (POA&M)

- POA&M-300: no recorder liveness check; `recorded` not backed by per-call packet counts; BYEs to the recorder at shutdown are best effort.
- POA&M-301: no recording on remote media nodes; no RTCP to the recorder; SDES / DTLS passthrough calls not recordable; early media not recorded; the recorder stream keeps one SSRC across a call-party SSRC change; the recorder may name a media address on another host.
- POA&M-303: no `a=record` indication to participants.
- POA&M-304: no NAPTR / SRV for the recorder; no ML-KEM hybrid key exchange.
- POA&M-305: no metadata updates; a T.38 switch ends or is refused on a recorded call.
- POA&M-307: recording-session state is not replicated.
- POA&M-308: recorder re-INVITE (488), UPDATE (405) and snapshot requests are not supported.

See [NIST-800-53-CONTROLS.md](NIST-800-53-CONTROLS.md) ("SIPREC call recording") and [RFC_COMPLIANCE_GAPS.md](RFC_COMPLIANCE_GAPS.md).

---

## Call Detail Records

Each call attempt that passes source admission produces one Call Detail Record (CDR, schema v4 for answered calls and v5 for unanswered attempts; readers and `sbc-cli cdrs verify` accept v1 to v5 files) when it ends: answered, cancelled, failed, rejected at admission, by policy or for lack of a route, or rejected by the trunk with a 4xx/5xx/6xx. INVITEs that only draw a 401/407 challenge produce no CDR unless `record_auth_challenges = true`. Traffic dropped by the ACL or DoS protection, and INVITEs refused by source admission (403, neither a trunk nor a registered flow; audited as an `AuthorizationDecision`), produce no CDR. A retransmitted INVITE that is rejected again within 32 s does not produce a second CDR.

```toml
[cdr]
enabled = true
format = "jsonl"                    # jsonl (default) | csv
directory = "/var/lib/usg-sbc/cdr"  # absolute path; created 0750, files 0640
# node_id = "sbc-a"                 # default: general.instance_name, then $HOSTNAME
rotate_size_mb = 100                # 1..=4096
rotate_interval = "1h"              # "0" = size only, otherwise 5m..=24h (s, m, h)
retention_files = 2232              # safety cap on closed files; 0 = no count limit
retention_days = 90                 # authoritative age limit; 0 = none (both 0 is rejected)
separate_attempts = true            # unanswered attempts in their own cdra- files
attempts_rotate_size_mb = 4         # 1..=4096
attempts_retention_files = 2232     # attempts-stream cap, >= 1 (same rule as retention_files)
attempts_retention_days = 90
fsync_interval_ms = 1000            # 0 = fsync after every record; max 60000
queue_capacity = 8192               # 64..=1000000
ring_capacity = 10000               # recent CDRs kept in memory for the API; 0..=200000
hash_chain = true                   # SHA-384 chain over records
record_unanswered = "all"           # all | routed | none
record_auth_challenges = false
pii = "full"                        # full | mask_caller | hash
# pii_hash_key_file = "/etc/usg-sbc/cdr-hmac.key"   # required with pii = "hash"
on_failure = "continue"             # continue | reject_new_calls

[cdr.syslog]
enabled = false
target = "tls://collector.example.net:6514"   # TLS only (RFC 5425)
# ca_path = "/etc/usg-sbc/syslog-ca.pem"
facility = 16
```

The table rejects unknown keys. Validation also rejects a relative `directory` or key path, `pii = "hash"` without `pii_hash_key_file`, a key file given with any other `pii` mode, out-of-range sizes and intervals, a `node_id` outside `[A-Za-z0-9._-]{1,64}`, a syslog `target` that is not `tls://host:port`, `retention_files = 0` together with `retention_days = 0`, `attempts_retention_files = 0` while `separate_attempts = true` (the attempts stream always has a byte bound), attempts keys changed from their defaults while `separate_attempts = false`, and, with a time rotation, `retention_files x rotate_interval` shorter than `retention_days` (for each stream; the error gives the minimum file count). **Upgrade note:** the old default of 168 hourly files (7 days) is now rejected against `retention_days = 90`; so is any shorter `rotate_interval` with the default caps (for example `"15m"` needs 8640 files). With `rotate_interval = "0"` (size only) the cap cannot be checked and a startup warning (with the worst-case size) is logged instead. At startup the daemon logs the worst-case bytes per stream: `(retention_files + 1) x rotate_size_mb` and `(attempts_retention_files + 1) x attempts_rotate_size_mb` (defaults 218 GiB and 8.7 GiB; size the volume or lower the caps). A shared volume with the audit file is not recommended: put CDRs on their own volume. The `[cdr.syslog]` keys are validated even while `syslog.enabled = false`. When CDRs are enabled and the directory cannot be created or written, the daemon refuses to start (AU-5).

The syslog connection is TLS 1.3 with the CNSA provider; the collector's certificate and its CA chain must be ECDSA P-384 / SHA-384. RSA and P-256 collector certificates are refused.

**Files.** Files are named `cdr-{node}-{YYYYmmddTHHMMSS}.{jsonl|csv}` (UTC), with `_NNN` added if the name already exists. A JSONL file starts with a header line `{"schema_version":1,"type":"header","node_id":..,"created_ms":..,"chain_start":..,"first_sequence":..}`, followed by one record per line. A CSV file starts with a `# usg-sbc cdr ...` comment line carrying the same values, then a fixed header row. A CSV value that starts with `= + - @`, TAB or CR gets a leading `'` so spreadsheets do not run it as a formula, so E.164 numbers appear as `'+1...`. When a file is closed by rotation or shutdown, a `<file>.sha384` sidecar in `sha384sum` format is written next to it. The open file is never deleted.

**Retention (AU-11).** `retention_days` is authoritative: after each rotation every closed file older than it (by mtime) is deleted with its sidecar. `retention_files` is a safety cap on what is left, which bounds the volume (AU-4); size it so `retention_files x rotate_interval` covers `retention_days`. When size rotation outpaces `rotate_interval` (more answered calls, or more unanswered attempts, than the volume was sized for), the cap can still delete a file of that stream younger than `retention_days`: that deletion is flagged early, logged at error level and counted, not prevented (POA&M-432). Every deletion is chained as a `cdr_file_deleted` audit event with the path, `stream`, `reason` (`age` or `count_cap`), `age_secs` and `early`. Hot reload applies new retention values to both streams; the next rotation applies them (several deletions at once are each audited).

**Attempts stream (schema v5).** With `separate_attempts = true` (default), CDRs of every call that was never answered (no `answer_ms`: SBC rejects, routed calls that failed, busy, no answer, cancelled) go to `cdra-{node}-{timestamp}.{ext}` files with their own sequence, hash chain, sidecars, file size (`attempts_rotate_size_mb`) and retention (`attempts_retention_files`, `attempts_retention_days`). Their `record_id` is `{node}-a{sequence}`, and records and the file header carry `"stream":"attempts"` with `schema_version = 5`. Traffic that never completes a call therefore rotates and evicts only attempts files (older attempts are lost under a sustained flood, each deletion audited; POA&M-433). Only answered calls stay in `cdr-{node}-*` files, unchanged: `record_id` `{node}-{sequence}`, `schema_version = 4`, no `stream` key. **Billing and reporting that read unanswered attempts (busy, no answer, cancelled, failed) must now also read `cdra-*` files.** In the in-memory ring used by the API, attempts use at most a quarter of `ring_capacity` and are evicted first, so a reject flood does not push answered calls out of `ListCdrs`/`GetCdr`. CSV attempts files carry `stream=attempts` in the comment line and have no extra column. Both streams go to the syslog sink and the in-memory ring; `sbc-cli cdrs verify` checks each stream's files separately (pass `cdr-*` and `cdra-*` as two runs). `separate_attempts = false` keeps the single v4 stream.

**Integrity.** The chain and sidecars are tamper-evident only. They are unkeyed and unsigned, so anyone who can write the CDR directory can rewrite records, chain and sidecars together (no AU-10 non-repudiation; signing is on the POA&M). Anchor the files off-host by keeping the `CdrFileRotated` audit events (enable the uc-audit chain and forward it) or by enabling the syslog sink; `cdrs verify` prints a reminder. With `hash_chain = true`, each record carries `prev_hash` and `hash`, where `hash` is SHA-384 over the previous hash followed by the record's canonical JSON with `hash` empty. The `sequence` number continues across restarts and the chain continues from the last complete record of the newest file. A torn final line (crash mid-write), or a CSV row with a quoted CR/LF, is skipped and reported as `chain_ok = false`; the sequence is never reset while records exist. If none of the newest 8 files holds a complete record, startup fails rather than reuse record ids. `sbc-cli cdrs verify <file>...` checks the header, sequence continuity and every hash, and checks that each file continues the one before it. A CSV file is covered by its sidecar digest only.

**PII.** By default numbers are stored as received. `mask_caller` replaces all but the last four characters of the caller fields with `*`. `hash` replaces caller and callee fields with hex HMAC-SHA-384 under the key file, which must hold at least 48 bytes and must not be a symlink or readable by group or other (mode 0600 or 0400); the daemon refuses to start otherwise. The file is opened with `O_NOFOLLOW` and its type and mode are checked on the open handle. A Kubernetes Secret volume fails this check, because Secret files are `..data/` symlinks with mode 0644 (or 0440) by default. Mount the key with `subPath` (a regular file, not a symlink) and `defaultMode: 0400`, or copy it in an initContainer (`install -m 0400 /secret/key /var/lib/sbc/keys/cdr-hmac.key`) and point `pii_hash_key_file` at the copy. The Helm chart has no PII key option and mounts no key; add the volume to the daemon Deployment as described. A symlinked parent directory is not detected. CDR content is never written to the tracing log. Hot reload applies changes to `pii`, `record_unanswered` and the retention keys. Changes to sinks, the directory or the format need a restart.

**Failure handling.** Emitting a CDR never blocks call handling. If the queue is full or the writer has stopped, the record is dropped and counted. The health component `cdr` reports unhealthy when the writer has exited or a file write failed in the last 60 s, and degraded when a record was dropped or the syslog sink failed in the last 5 minutes. The syslog sink runs on its own thread with its own queue (4096 records, DNS resolution capped at 5 s, at most one lookup in flight, and the last good collector address reused while the resolver fails): a slow or unreachable collector never delays file writes; records it cannot take are counted in `sbc_cdr_syslog_dropped_total` and kept in the file. With `on_failure = "reject_new_calls"`, new non-emergency INVITEs get `503` (with `Retry-After`) while the `cdr` health component is unhealthy, and each refusal is audited as an `AuthorizationDecision` with policy `cdr-unavailable`. Emergency calls are always admitted. Writer failures, drops and file rotations are also recorded on the audit trail (`CdrSinkFailure`, `CdrFileRotated`).

**Recording fields (schema v4).** `recording` and `recording_session_id` say whether a call that matched the `[recording]` trigger was recorded; calls refused or ended by the recording policy have disposition and release cause `recording_failure`. In CSV the two columns are inserted after `media_kinds`. See "Call Recording (SIPREC)".

**Metrics.** `sbc_cdr_emitted_total`, `sbc_cdr_dropped_queue_full_total`, `sbc_cdr_dropped_writer_dead_total`, `sbc_cdr_write_errors_total`, `sbc_cdr_syslog_dropped_total`, `sbc_cdr_queue_depth`, `sbc_cdr_rotations_total`, `sbc_cdr_writer_alive`, `sbc_cdr_last_write_timestamp_seconds`, `sbc_cdr_attempts_written_total`, `sbc_cdr_files_deleted_age_total`, `sbc_cdr_files_deleted_cap_total` and `sbc_cdr_files_deleted_early_total`. Alert on any increase of `sbc_cdr_files_deleted_early_total`.

**Deployment.** The daemon fails to start when the CDR directory is not writable. The error names the directory and the `cdr.directory` and `cdr.enabled` keys. The container image creates `/var/lib/usg-sbc/cdr` owned by the `sbc` user. The Helm chart sets `cdr.directory = "/var/lib/sbc/cdr"` on its own volume (`sbcDaemon.cdr.persistence`, 8 GiB by default), so a CDR burst cannot fill the user/config store. It rotates every 6 h (`rotateInterval`; each file sealed by its sidecar four times a day) and keeps 372 files per stream (93 days), up to 16 MiB per calls file and 4 MiB per attempts file (`attemptsRotateSizeMb`). Size the volume by traffic: the worst case is `(retentionFiles + 1) x rotateSizeMb + (attemptsRetentionFiles + 1) x attemptsRotateSizeMb` (373 x 16 + 373 x 4 MiB = 7.3 GiB); keep about 5 % headroom; a smaller volume fills before the caps apply. On a host install, create the directory yourself or run the Ansible playbook with `-e sbc_host_install=true --tags cdr`. Calls still up at shutdown get a CDR with `release_cause = "shutdown"` before the writer closes its file.

**Access.** sbc-api serves `GET /api/v1/cdrs` (filters `start`, `end` in epoch ms, `caller`, `callee`, `disposition`, `trunk`, `page_token`, `page_size` up to 500), `GET /api/v1/cdrs/{record_id}` and `GET /api/v1/cdrs/stats` with the `cdr:read` permission, and `GET /api/v1/cdrs/export?format=jsonl|csv` with `cdr:export`. Each export is audited (`CdrExport` with an `outcome` of `success`, `truncated`, `failed` or `busy`; caller and callee filter values are recorded as `<redacted>`), a refused `cdr:*` request is audited as an `AuthorizationDecision`, one export runs at a time per sbc-api replica, and an export returns at most 50 000 records. The legacy admin credential holds both permissions. An OIDC token reaches sbc-api only with the `config-admin` scope **and** realm role `fleet-admin` with `sites` containing `*` (otherwise 403 `insufficient role`, audited as an `AuthorizationDecision` deny with policy `sbc-api-oidc`); a fleet admin holds both CDR permissions. The `config-admin` scope alone grants nothing. These endpoints read the node's in-memory ring. The files remain the durable record. There is no delete or purge endpoint. The CLI equivalents are `sbc-cli cdrs list|show|export` (gRPC, `--features grpc`) and `sbc-cli cdrs verify` (offline).

The daemon gRPC `CdrService` does no per-user permission check (sbc-api enforces `cdr:read` / `cdr:export`), so it is mounted only when `grpc.require_mtls = true` or `grpc.listen_addr` is a loopback address; otherwise the daemon logs a warning and sbc-api answers the CDR endpoints with 503. In Helm, `sbcDaemon.grpcMtls.enabled` is `true` by default and needs a cert-manager `clusterIssuer` (ECDSA P-384 server and client certificates are issued) or existing `serverSecretName`/`clientSecretName` Secrets (plus `trunkAgentClientSecretName` with the trunk agent); rendering fails without one. sbc-api and sbc-trunk-agent then dial the daemon over mTLS (`SBC_DAEMON_GRPC_TLS_{CA,CERT,KEY}_FILE`, all three or none; with them set the URL must be `https://`). With `require_mtls`, the daemon also checks every gRPC call (all services) against `grpc.allowed_client_names`: the client certificate must have a SAN DNS name, SAN URI or subject CN on the list, or the call fails with `PERMISSION_DENIED` and an `AuthorizationDecision` deny (policy `grpc.allowed_client_names`) is audited. An empty list is accepted only on a loopback listener (any certificate that chains to `tls_ca_path` is then admitted and a startup warning is logged); off loopback it is a config error. The chart sets the list to its client certificate CNs (`<fullname>-sbc-api`, plus `<fullname>-sbc-trunk-agent` when the trunk agent is enabled) unless `sbcDaemon.grpcMtls.allowedClientNames` is given. Use a dedicated issuer for this CA (`issuerKind: Issuer`, a namespaced CA Issuer used for nothing else): with a shared ClusterIssuer, other workloads can obtain certificates from the same CA. The daemon audits every gRPC CDR read as `CdrExport`. The `user` is the authenticated certificate name (`cert:<name>@<peer>`), and the caller-asserted `x-sbc-user` (`api:<user>` or `cli:<user>`) is recorded separately as `on_behalf_of`. On a loopback listener without mTLS there is no authentication: `user` is `unauthenticated@<peer>`, and access relies on host or pod isolation (POA&M). `sbc-cli cdrs` has no TLS client: run it against a loopback listener on the host. The gRPC server and the sbc-api client use tonic's default TLS suites, not the CNSA 2.0 profile (POA&M); the P-384 certificates alone do not make the negotiated suite compliant.

**Cluster.** CDRs are per node, so `node_id` and `sequence` identify where a record came from. The daemon has no dialog takeover yet (an in-dialog request for a call this node does not hold gets 481), so `failover_takeover` is never set and a call lost in a node crash produces no CDR on any node.

**Known gaps (POA&M).** An operator `TerminateCall` produces no `operator_terminated` CDR, because the RPC is not implemented. No BYE is sent to either leg at shutdown. SCTP A-legs are recorded with `transport = "tcp"`. `stir_attestation` is always empty in schema v1 records (written before the STIR/SHAKEN release). The syslog sink sends no client certificate. Its TLS 1.3 connection does not restrict cipher suites to the CNSA 2.0 set. See the POA&M in [NIST-800-53-CONTROLS.md](NIST-800-53-CONTROLS.md).

---

## Monitoring

### Health Endpoints

`sbc-daemon` itself serves only kubelet probes and two read-only resources on `transport.api_listen` (default port 8080):

| Endpoint | Served by | Description |
|----------|-----------|-------------|
| `GET /healthz` | sbc-daemon | Liveness check |
| `GET /readyz` | sbc-daemon | Readiness check |
| `GET /api/v1/dialplans`, `GET /api/v1/dialplans/{id}/entries` | sbc-daemon | Read-only view of the live dial plans |
| `GET /api/v1/cdrs` | sbc-daemon | Read-only CDR list |
| `GET /api/v1/system/health` | sbc-api-server | Detailed health status |
| `GET /api/v1/system/stats` | sbc-api-server | Call/registration statistics |
| `GET /api/v1/system/metrics` | sbc-api-server | Prometheus metrics |
| `GET /api/v1/system/tls`, `POST /api/v1/system/tls/reload` | sbc-api-server | TLS status / certificate reload |

System health, stats and metrics (and all configuration CRUD) moved to the `sbc-api-server` pod, which talks to the daemon over gRPC. There is no root `/metrics` path.

### gRPC Management API

Requires `--features grpc`:

```toml
[grpc]
enabled = true
listen_addr = "127.0.0.1:9091"   # default (loopback); off loopback needs require_mtls = true
tls_cert_path = "/etc/sbc/grpc-cert.pem"   # required with require_mtls
tls_key_path = "/etc/sbc/grpc-key.pem"
tls_ca_path = "/etc/sbc/grpc-ca.pem"       # client CA for mTLS
require_mtls = false             # enforced for gRPC when true
# allowed_client_names = ["sbc-api"]   # client cert SAN DNS/URI or CN; needs require_mtls; max 64
max_connections = 100
request_timeout_secs = 30
enable_reflection = false        # requires --features grpc-reflection
```

**Listener policy.** With `enabled = true`, a `listen_addr` that is not a loopback address (`0.0.0.0` and `[::]` included) requires `require_mtls = true` and a non-empty `allowed_client_names`, and `require_mtls = true` requires all three of `tls_cert_path`, `tls_key_path` and `tls_ca_path`. Any violation is a config error: the daemon does not start, and a reload that introduces it is rejected. A plaintext listener is therefore always loopback-only, and an off-loopback listener checks an allow-listed client certificate on every RPC of every service. **Behaviour change (2026-11-17):** the default `listen_addr` moved from `0.0.0.0:9090` to `127.0.0.1:9091`, and a plaintext non-loopback listener was previously accepted.

**Admin RPC audit.** `SbcSyncService.Remove{Partition,CallingSearchSpace,RoutePattern,RouteList}`, `TrunkSyncService.RemoveTrunkGroup`, `DialPlanSyncService.RemoveDialPlan`, `DidMappingSyncService.RemoveDirectoryNumber`, `RegistrationService.DeleteRegistration`, `CallService.TerminateCall`, `SystemService.Shutdown`, `SystemService.ReloadTls`, `TrunkHealthService.RegisterTrunk` and (with `--features cluster`) `ClusterService.DrainNode` each emit a `ConfigurationChange` record: `admin` is `cert:<name>@<peer>` (or `unauthenticated@<peer>` on the loopback listener) and `description` is `grpc <Service>/<Rpc> target=<id> outcome=<ok|noop|gRPC code>`, with the target stripped of control characters and capped at 256 bytes. `ok` means the change was applied; `noop` means the RPC was accepted but nothing changed (no router or SIP stack on this daemon, unknown trunk, TLS not enabled). The operation is identified by the description; `ReloadTls` also keeps its `CryptoKeyOperation` record. A `Sync*` call is not recorded, except when the daemon refuses the partition, calling search space, route pattern or route list.

Available gRPC services and their wiring state:

- **CallService** — `ListCalls`, `GetCall`, `GetCallStats`, `WatchCalls` wired; `TerminateCall` returns `UNIMPLEMENTED`
- **RegistrationService** — `ListRegistrations`, `GetRegistration`, `DeleteRegistration`, `GetRegistrationStats` wired
- **ConfigService** — `GetConfig`, `ValidateConfig` wired; `UpdateConfig` and `ReloadConfig` return `UNIMPLEMENTED`
- **SystemService** — `GetVersion`, `GetStats`, `GetMetrics`, `ReloadTls`, `GetTlsStatus` wired; `Shutdown` returns `UNIMPLEMENTED`
- **Health** — standard gRPC health check (includes cluster components with `--features cluster`)
- **TrunkHealthService** — List trunk health and registration status (reads from in-process monitor or `sbc-trunk-agent` snapshot, transparently)
- **TrunkStatusPublishService** — Receives status snapshots from `sbc-trunk-agent` (consumed by the agent pod, not by operators directly); served by every build with `--features grpc`, also together with `cluster` or `grpc-reflection`
- **TrunkSyncService**, **DialPlanSyncService**, **DidMappingSyncService**, **SbcSyncService** — push trunk-group / dial-plan / DID / partition-CSS-route-pattern-route-list changes from `sbc-api-server` into the live router
- **ClusterService** (with `--features cluster`) — `GetClusterStatus`, `ListNodes`, `GetNodeStatus`, `DrainNode`, `WatchCluster` wired; `InitiateFailover` and `UndoFailover` return `UNIMPLEMENTED`

---

## Announcement Playback

When a call cannot be completed (unallocated DID, all trunks in cooldown,
etc.) the daemon plays a PCMU announcement to the caller before sending BYE.
By default this runs in-process. For deployments where media should not
terminate on the signaling node, set `SBC_ANNOUNCEMENT_URL` to point at a
running `sbc-announcement-server` pod.

```sh
SBC_ANNOUNCEMENT_URL=https://sbc-announcement.sbc-system.svc.cluster.local:9095
SBC_ANNOUNCEMENT_TLS_CA_FILE=/etc/sbc/announcement-tls/ca.crt
SBC_ANNOUNCEMENT_TLS_CERT_FILE=/etc/sbc/announcement-tls/tls.crt
SBC_ANNOUNCEMENT_TLS_KEY_FILE=/etc/sbc/announcement-tls/tls.key
# SBC_ANNOUNCEMENT_TLS_DOMAIN=<name>   optional server-name override
```

The channel is mTLS. A plaintext `http://` URL is accepted only for a pod on
loopback. The daemon refuses to start (exit 2) on an incomplete
`SBC_ANNOUNCEMENT_TLS_*` set, an `http://` URL with TLS, or a remote URL
without TLS. The Helm chart sets all of these when `sbcAnnouncement.enabled`.

**Fallback behaviour**: if the env var is unset, or the pod is unreachable at
call time (DNS failure, TCP connection refused or reset before TLS, no answer
within 2 s), the daemon plays the announcement in-process. If the pod refuses
the request (a limit is reached, the destination is refused, the client
certificate is not allowed) or the TLS handshake or certificate check fails,
the daemon does not play the announcement: the caller gets 503 (limit) or
480. In-process playback has the pod's default limits (128 concurrent plays,
32 per destination IP, 30 s per play; 503 beyond a cap) and applies the same
destination checks; `SBC_ANNOUNCEMENT_ALLOWED_DEST_CIDRS`
(comma-separated CIDRs, at most 256) restricts it to media networks. All
plays share one connection to the pod, rebuilt after a failure or when the
client certificate file changes.

**Announcement pod configuration** (env vars on `sbc-announcement-server`;
an invalid value stops startup with exit 2):

| Variable | Default | Description |
| --- | --- | --- |
| `SBC_ANN_GRPC_LISTEN` | `0.0.0.0:9095` | gRPC listener address. Off loopback it requires the three TLS files and the client allow-list. |
| `SBC_ANN_GRPC_TLS_CERT_FILE` / `_KEY_FILE` / `_CLIENT_CA_FILE` | *(none)* | Server certificate, key, and the CA that client certificates must chain to (all three or none). |
| `SBC_ANN_GRPC_ALLOWED_CLIENT_NAMES` | *(none)* | Comma-separated client certificate SAN DNS names / URIs admitted on every Play (at most 64). |
| `SBC_ANN_ADVERTISED_IP` | *(required)* | IP embedded in SDP and returned to the daemon in the `Bound` event. Must be reachable by calling phones/carriers. |
| `SBC_ANN_BIND_IP` | `0.0.0.0` | Local IP to bind RTP sockets on. |
| `SBC_ANN_RTP_PORT_MIN` | *(ephemeral)* | Lower bound of RTP port range. |
| `SBC_ANN_RTP_PORT_MAX` | *(ephemeral)* | Upper bound of RTP port range. |
| `SBC_ANN_DEFAULT_DELAY_MS` | `200` | Silence before the first media frame (ms, at most 2000). |
| `SBC_ANN_MAX_PLAYS` | `128` | Concurrent plays per replica (1..4096). |
| `SBC_ANN_MAX_PLAYS_PER_DEST` | `32` | Concurrent plays to one destination IP (at most `SBC_ANN_MAX_PLAYS`). |
| `SBC_ANN_MAX_PLAY_SECS` | `30` | Longest play, initial delay included (1..120). |
| `SBC_ANN_ALLOWED_DEST_CIDRS` | *(any)* | Comma-separated media CIDRs RTP may be sent to (at most 256). |
| `SBC_ANN_ALLOW_LOOPBACK_DEST` | `false` | `true` admits loopback destinations. Lab only. |

Unspecified, broadcast, multicast, link-local and (without the lab flag)
loopback destinations and port 0 are always refused, also when embedded in a
NAT64 or 6to4 address, and so is an IPv6 destination when RTP is bound on
IPv4. Playback stops when the daemon drops the stream, the connection dies,
or a send fails permanently. The listener accepts TLS 1.3
`TLS_AES_256_GCM_SHA384` with ML-KEM-1024 / P-384 only and ECDSA P-384 /
SHA-384 certificate signatures only, and exits with code 3, after a random
0-10 s delay, when its certificate, key or client CA file changes (restart
to reload). It serves no gRPC Health service; probe the port over TCP.

The pod is stateless and scales horizontally, and any replica can serve any
call. Each daemon keeps one connection to the pod Service, so its plays go to
one replica until that connection is rebuilt. Caps are per replica.

---

## Trunk Agent

By default, carrier REGISTER and SIP OPTIONS health loops run inside
`sbc-daemon`. For deployments where SIP registration must originate from a
node with a stable public IP (separate from the signaling node), or where
trunk restarts should not affect the SIP-serving process, run
`sbc-trunk-agent` as a separate pod.

Set the following on `sbc-daemon` to disable its own trunk loops:

```sh
SBC_TRUNK_SERVICES=external
```

The agent reads trunk configuration from Postgres, runs OPTIONS probes and
outbound REGISTER, and pushes status snapshots to the daemon's
`TrunkStatusPublishService` gRPC endpoint on the configured interval. The
existing `TrunkHealthService` RPCs (used by `sbc-cli trunk list` and the
dashboard) automatically read from the agent's snapshot when the daemon's
own loops are disabled — no CLI or dashboard changes are required.

> **Single-replica requirement**: run exactly **one** replica of
> `sbc-trunk-agent`. A second instance would send duplicate REGISTER
> requests to every carrier, causing authentication failures and potential
> carrier-side rate limiting. Use `strategy: Recreate` (not RollingUpdate)
> in the Deployment so the old pod terminates before the new one starts.

**Trunk agent configuration** (env vars on `sbc-trunk-agent`):

| Variable | Default | Description |
| --- | --- | --- |
| `SBC_POSTGRES_URL` | *(required)* | Postgres DSN — same database the daemon reads. |
| `SBC_DAEMON_GRPC_URL` | *(required)* | gRPC URL of the daemon's management port (`:9091`). |
| `SBC_AGENT_GRPC_LISTEN` | `0.0.0.0:9096` | gRPC health probe listener. |
| `SBC_INSTANCE_NAME` | `$HOSTNAME` | Agent identity reported in status snapshots. |
| `SBC_SIP_CONTACT_IP` | *(unset)* | SIP Contact IP for REGISTER. Must be the public IP visible to carriers. If unset, carriers may route inbound calls to the agent pod IP instead of the daemon — set this in almost all deployments. |
| `SBC_TRUNK_BIND_IP` | *(unset)* | Local IP. The REGISTERs of all trunks leave from one socket on UDP `:5060` of it, for NAT keepalive; UDP OPTIONS pings leave from another port of it. The agent does not share that port: while another process has it (the daemon in the same network namespace, say), registration fails with an error in `sbc-cli trunk registrations` and is tried again. If unset, REGISTER leaves from any free port. |
| `SBC_TRUNK_TLS_CA_FILE` | *(unset)* | PEM trust anchors for pinging `tls` trunks; use the file the daemon has as `security.trunk_tls_ca_path`. If unset, `tls` trunks are not pinged and their health stays unknown. An unreadable file stops the agent. The file is read at start only: **restart the agent when it changes.** The Helm chart sets it from `sbcDaemon.trunkTls`. |
| `SBC_TRUNK_TLS_MIN_VERSION` | `1.3` | `1.3` or `1.2`; use the daemon's `security.min_tls_version`. |
| `SBC_TRUNK_POLL_SECS` | `30` | How often to poll Postgres for trunk config changes. |
| `SBC_PUBLISH_INTERVAL_SECS` | `10` | How often to push a status snapshot to the daemon, at most `600`. A trunk reported down is used again after three intervals without a new report; see below. |

The agent applies a change to a saved trunk at its next poll
(`SBC_TRUNK_POLL_SECS`). Until then it pings and registers the trunk as it was.
The daemon routes by the new settings at once and treats an edited trunk as
unknown. A result for the old settings that arrives in between can mark the
trunk down until the agent has read the change. The daemon ignores such a
result for a trunk whose pings were switched off.

Trunks are pinged as described in [Trunk OPTIONS Health](#trunk-options-health),
with two limits: the agent has no client certificate, so the health of a trunk
with `tls_client_cert` stays unknown, and it does not check CRLs (POA&M-401),
so a trunk whose certificate is revoked can show as up while the daemon refuses
its calls.

**The agent does not judge a trunk by its own TLS settings.** Its trust anchors
and lowest TLS version can differ from those of the daemon, for example after a
CA change when only the daemon was restarted. When the agent cannot verify a
trunk's certificate, or has no TLS version or cipher suite in common with the
trunk, it leaves the health as it was and logs `OPTIONS ping failed on TLS
settings`. After three such pings in a row a trunk that was down becomes
unknown, and calls use it again. Until the settings are corrected the agent does
not notice an outage behind the TLS handshake. A refused connection, a timeout
or any other failure of the trunk still marks it down. That includes a trunk
that only closes the connection when it does not accept the TLS version, so keep
`SBC_TRUNK_TLS_MIN_VERSION` the same as the daemon's setting.

**A "down" from the agent expires.** The daemon uses a trunk again when the agent
has not repeated its report for three publish intervals (at least 30 seconds, at
most 30 minutes; 3 minutes for an agent that does not send its interval). This
covers an agent that was stopped, has crashed or cannot reach the daemon. The
check runs every 5 seconds, logs `has not reported it since` and writes a
`trunk_reachability_changed` audit record with source `agent_silent`. A call to
a trunk that is still down then waits for the failover to the next trunk. The
last snapshot stays visible in `sbc-cli trunk list` with its age.

### Monitoring trunk health from the CLI

`sbc-cli` (built with `--features grpc`) can query trunk state directly from the
daemon's gRPC management port:

```sh
# OPTIONS-ping health for every trunk
sbc-cli trunk list

# Outbound-registration status for every trunk
sbc-cli trunk registrations

# Target a remote daemon
sbc-cli --grpc-url http://sbc-daemon.sbc.svc.cluster.local:9091 trunk list
```

When `sbc-trunk-agent` is deployed (`SBC_TRUNK_SERVICES=external`), a
**staleness indicator** is printed to stderr before the table:

| Indicator | Condition | Meaning |
| --- | --- | --- |
| `OK       Snapshot Xs ago` | `age ≤ 30 s` | Agent is healthy and reporting normally |
| `WARNING  Snapshot Xs ago` | `30 s < age ≤ 120 s` | Agent is slow or backlogged |
| `STALE    Snapshot Xs ago` | `age > 120 s` | Agent may be down — data unreliable |
| `WARNING  No snapshot received yet` | `age = 0` | Agent not yet connected or not running |

No indicator is printed when trunk services run in-process (default mode).

---

## Clustering (Optional)

Requires `--features cluster` (plus `redis` / `postgres` for those backends; `--features full` enables everything). Without the feature the `[cluster]` and `[storage]` sections are ignored. What is wired today is **shared registration state** in the storage backend plus cluster health reporting; heartbeat, automatic failover, session takeover and call-state replication are planned. See [CLUSTERING.md](CLUSTERING.md) for the full status table.

> **Migration (2026-11-07, breaking).** `cluster.enabled = true` now requires `[cluster.auth]` with `key_file` (a file of at least 48 random bytes, mode 0600 or stricter; group/other-readable files are refused) and `key_id`. Startup aborts if the section is missing or the key cannot be loaded. The key is loaded and a per-boot `PeerAuthenticator` is built, but there is no peer transport yet, so it authenticates nothing on the wire (POA&M-241, POA&M-264).
>
> **Migration (2026-11-07, breaking).** With the `cluster` feature, sbc-config validates storage transport when the config is loaded. Startup fails unless PostgreSQL uses `ssl_mode = "verify_full"` (or `verify_ca`) and Redis uses a `rediss://` URL, or the backend table sets `allow_insecure_transport = true` (logged as `warn!` event `storage.insecure_transport_allowed`). A `[storage.redis]` / `[storage.postgres]` table must exist for the selected backend. `verify_certificate = false`, `#insecure` URLs, a half client cert/key pair, a `tls` block on a `redis://` URL and `cluster_mode = true` are always refused. TLS uses aws-lc-rs default suites, not CNSA-pinned (POA&M-240).

```toml
[cluster]
enabled = true
cluster_id = "production"
node_id = "sbc-01"
role = "primary"                 # primary, secondary, witness (key is `role`, not `node_role`)

[cluster.auth]                   # required when enabled = true
key_file = "/etc/sbc/cluster.key" # >= 48 bytes, mode 0600
key_id = 1

[cluster.heartbeat]              # parsed, not used yet (planned)
interval_ms = 1000
suspect_threshold = 3
dead_threshold = 5

[cluster.replication]            # parsed, not used yet (planned)
mode = "semi_synchronous"       # synchronous, asynchronous, semi_synchronous
batch_size = 100

[cluster.failover]               # parsed, not used yet (planned)
auto_failover = true
failure_detection_timeout_ms = 5000
drain_timeout_ms = 30000
strategy = "prefer_same_zone"    # prefer_same_zone, prefer_same_region, least_loaded, priority

[cluster.admission]              # wired (POA&M-1 phase 1)
split = "per_node"               # per_node (default: each node enforces the full cap) | divide
expected_nodes = 1               # 1-64; only with split = "divide"

[storage]                        # wired
backend = "redis"                # memory, redis, postgres
key_prefix = "sbc:"

[storage.redis]
url = "rediss://redis:6379"      # redis:// fails at startup unless allow_insecure_transport = true
pool_size = 10                   # cluster_mode = true is refused
```

---

## Signal Handling

| Signal | Action |
|--------|--------|
| `SIGTERM` / `SIGINT` | Graceful shutdown (drain connections, flush state) |
| `SIGHUP` | Re-reads `sbc.toml` into the daemon's shared config snapshot only. The running `Server` and `SipStack` keep their original settings (the daemon logs that a restart is required). With `[digest_auth] require_auth = true` it also re-reads the digest credentials file; a file that fails to load keeps the previous credentials. TLS certificate reload is done via gRPC `SystemService.ReloadTls` or `sbc-api-server` `POST /api/v1/system/tls/reload`, not SIGHUP. |

---

## Operational Notes

### CNSA 2.0 Compliance

The SBC is designed for CNSA 2.0 compliance:

- SIP-over-TLS is TLS 1.3 by default (1.2 with `min_tls_version = "1.2"`); CNSA 2.0 suites and groups only; peer certificates and chains must be ECDSA P-384 / SHA-384
- SRTP with AEAD_AES_256_GCM (256-bit) — the only profile the media plane accepts
- DTLS-SRTP (DTLS 1.2, Go terminator sidecar) with SHA-384 fingerprint and a self-signed P-384 SBC identity
- Call-leg SDP: only `sha-384` / `sha-512` DTLS fingerprints and `AEAD_AES_256_GCM` SDES keys cross the SBC

See [CNSA-2-COMPLIANCE.md](CNSA-2-COMPLIANCE.md) for details.

### NIST 800-53 Rev5 Controls

The SBC implements controls from NIST 800-53 Rev5 (wiring state in parentheses):

- **AC-3/AC-4**: Source admission (trunk IP and transport, or the exact flow of a live registration) and routing / topology hiding (wired)
- **AU-2/AU-3/AU-5**: Audit logging (wired, on by default, `logging.audit_enabled`; non-blocking writer, drops counted and exposed in health and metrics)
- **AU-14**: Call recording as a SIPREC recording client (wired, off by default, partial; fail closed by default; see "Call Recording (SIPREC)")
- **CM-2/CM-6**: Configuration management (wired)
- **AC-7**: Per-username failure backoff for REGISTER digest (wired, partial, only with `[digest_auth]`; fixed thresholds, per node)
- **IA-2**: REGISTER authentication (wired, off by default: OIDC Bearer via `SBC_AUTH_MODE=bearer`, or RFC 7616 digest via `[digest_auth]` with an HA1 credentials file; no per-INVITE challenge; SIP mTLS planned)
- **SC-5**: DoS protection (rate limiting, `max_calls` admission, per-trunk `max_calls`, `per_callee_max_concurrent`, `max_registrations` — wired, per node; bounded emergency reserve)
- **SC-7**: Boundary protection (topology hiding — wired)
- **SC-8**: Transmission confidentiality (TLS 1.3 SIP listeners, AEAD SRTP, `media.srtp.required` on call-leg SDP — wired; signalling only, no media-plane backstop)
- **SC-13**: Cryptographic protection (FIPS aws-lc-rs provider — wired)
- **SC-24**: Fail in known state (single-node graceful shutdown wired; cluster failover planned)

See [NIST-800-53-CONTROLS.md](NIST-800-53-CONTROLS.md) for details.

### Performance Considerations

- Each active call uses 2 RTP relay tasks (A→B and B→A)
- RTP port range should be sized for `2 * max_concurrent_calls` ports; a recorded call (`[recording]`) uses four port pairs instead of two
- The jitter buffer and codec state are per-session (no shared state contention)
- Rate limiter uses per-IP token buckets with O(1) check time
