# SIP-Based Session Border Controller (SBC) RFC Implementation Guide

## Overview

This document provides a comprehensive summary of RFCs required for implementing a CNSA 2.0 compliant SIP-based Session Border Controller (SBC). It includes core specifications, SBC-specific functionality, security protocols, and SRTP key exchange mechanisms.

---

## Table of Contents

1. [Core SIP RFCs](#1-core-sip-rfcs)
2. [SBC-Specific Functionality RFCs](#2-sbc-specific-functionality-rfcs)
3. [Security RFCs](#3-security-rfcs)
4. [SRTP Key Exchange RFCs](#4-srtp-key-exchange-rfcs)
5. [RFC Dependencies](#5-rfc-dependencies)
6. [Implementation Priority Order](#6-implementation-priority-order)
7. [CNSA 2.0 Cryptographic Considerations](#7-cnsa-20-cryptographic-considerations)

---

## 1. Core SIP RFCs

### RFC 3261 - SIP: Session Initiation Protocol

**Title:** SIP: Session Initiation Protocol

**Status:** Standards Track (Core)

**Summary:** Defines the application-layer control (signaling) protocol for creating, modifying, and terminating sessions with one or more participants, including Internet telephone calls, multimedia distribution, and multimedia conferences.

**Key SBC Implementation Requirements:**
- **User Agent Server (UAS) Core:** Must implement all UAS processing functions for handling incoming requests
- **User Agent Client (UAC) Core:** Must implement all UAC processing functions for generating requests
- **Proxy Core:** Must implement stateful proxy functionality for routing requests
- **Transaction Layer:** Must maintain transaction state machines for both client and server transactions
- **Transport Layer:** Must support UDP, TCP, and TLS transports
- **Dialog Management:** Must properly maintain dialog state for INVITE-initiated sessions
- **Header Processing:** Must correctly parse and generate all mandatory SIP headers (Via, From, To, Call-ID, CSeq, Contact, Max-Forwards)
- **Authentication:** Must support Digest authentication (RFC 2617; RFC 7616 and RFC 8760 for SHA-256 and SHA-512-256) for both client and server roles
- **Registration:** Must handle REGISTER requests and maintain binding tables
- **Response Handling:** Must generate and process all response classes (1xx, 2xx, 3xx, 4xx, 5xx, 6xx)

**CNSA 2.0 Notes:**
- TLS cipher suites must use AES-256-GCM only
- Certificate validation must use SHA-384 or SHA-512 for fingerprints
- RSA and ECDSA certificates will need migration to ML-DSA-87 by 2035

**Current implementation (sbc-daemon), call-path responses:**

| Condition | Response | Notes |
|-----------|----------|-------|
| Route pattern `blocked` matched | 403 Forbidden | No dial-plan or default-group fallback; audited `route:blocked` |
| Emergency number with no route | 503, no `Retry-After` | Audited `emergency_unrouted` |
| Numeric-looking malformed, empty or >256-byte R-URI user | 404 | Number Not In Service announcement, then the final response |
| Per-user rate exceeded | 503, `Retry-After: 1` | Keyed on the authenticated AOR, else source /32 or /64 plus canonical From user; trunk sources, ACK and emergency INVITEs are exempt |

Open: RFC 3966 `;phone-context` is dropped (POA&M-100) and `urn:service:sos` is not classified as emergency; see `docs/RFC_COMPLIANCE_GAPS.md`.

---

### RFC 3263 - Locating SIP Servers

**Title:** Session Initiation Protocol (SIP): Locating SIP Servers

**Status:** Standards Track

**Summary:** Defines DNS procedures for determining the location of SIP servers including transport protocols supported.

**Key SBC Implementation Requirements:**
- **NAPTR Lookup:** Must perform NAPTR queries to determine available transports and services
- **SRV Lookup:** Must perform SRV queries to determine server addresses and ports
- **A/AAAA Lookup:** Must resolve hostnames to IPv4/IPv6 addresses
- **Transport Selection:** Must implement transport preference ordering (TLS > TCP > UDP for SIPS URIs)
- **Failover:** Must implement failover to backup servers based on SRV priority/weight
- **Load Balancing:** Must respect SRV weight values for load distribution
- **Deterministic Ordering:** For stateless proxies, must define deterministic ordering for equal-priority SRV records
- **SIPS URI Handling:** Must enforce TLS-only transport for SIPS URIs

**Current implementation (sbc-daemon):** no NAPTR/SRV; trunk hosts are resolved with A/AAAA only. Failover is across configured trunks in the selected route groups, not SRV targets: 408, Timer B and 503 (RFC 3263 §4.3) plus 500/502/504 (local policy) move the call to the next trunk, and a transport error on the first send of a B-leg INVITE also fails over. A trunk's 503 `Retry-After` sets the trunk cooldown, clamped to `general.trunk_retry_after_max_secs`. A `sips:` Request-URI makes only TLS trunks eligible in every routed group (RFC 3261 §26.2.2); with none eligible the SBC answers 503 with `Reason: Q.850;cause=79` (RFC 6432) and no `Retry-After`. Trunks without a port default to 5061 for TLS and 5060 otherwise. Open: the last trunk's 503 is relayed unchanged when failover is exhausted (RFC-004). See `docs/RFC_COMPLIANCE_GAPS.md`.

**CNSA 2.0 Notes:**
- DNSSEC validation SHOULD be implemented for DNS security
- Consider using DNS-over-TLS (DoT) or DNS-over-HTTPS (DoH) for DNS query confidentiality

---

### RFC 3264 - SDP Offer/Answer Model

**Title:** An Offer/Answer Model with Session Description Protocol (SDP)

**Status:** Standards Track

**Summary:** Defines the mechanism for two entities to negotiate a common view of a multimedia session using SDP.

**Key SBC Implementation Requirements:**
- **Offer Generation:** Must generate valid SDP offers compliant with RFC 4566
- **Answer Generation:** Must generate valid SDP answers that are compatible with received offers
- **Media Negotiation:** Must implement codec negotiation matching offerer/answerer capabilities
- **Port Handling:** Must correctly handle port zero (stream rejection)
- **Glare Handling:** Must detect and resolve glare conditions (simultaneous offers)
- **Re-INVITE Processing:** Must handle session modification via re-INVITE
- **Hold/Resume:** Must implement call hold (sendonly/recvonly/inactive) and resume
- **Attribute Matching:** Must preserve session-level vs media-level attribute semantics

**CNSA 2.0 Notes:**
- SDP fingerprint attributes (for DTLS-SRTP) must use SHA-384 or SHA-512, NOT SHA-256

**Implementation status: T.38 re-INVITE switchover (sbc-daemon, 2026-11-08):**

- Off by default (`media.t38.enabled = false`); refused offers get 488 with Warning 304 (disabled, or the call is being recorded under `recording.on_failure = reject`), 305 (unsupported transport, EC not allowed, SRTP-terminated call) or 399 (malformed T.38 SDP) and are not forwarded (`sbc-daemon/src/t38.rs` `warning_for`; tests `t38_disabled_is_refused_locally_with_488`, `t38_local_reject_reasons`).
- The relay moves to the new remote only after the 2xx; a non-2xx or port-0 answer leaves it unchanged; a malformed 2xx answer is ACKed and both legs get BYE (tests `t38_switchover_moves_relay_only_after_2xx_and_back`, `t38_remote_rejects_leave_relay_unchanged`, `t38_malformed_answer_byes_both_legs`, `t38_race_back_to_audio_glare_then_remote_488_keeps_image`, `t38_b_leg_originated_and_all_declined_offer`).
- Port 0 is preserved on declined m-lines (`proto-b2bua` `rewrite_connection_and_port`, test `test_port_zero_preserved`).
- UDPTL is relayed opaquely on the anchored ports, with re-latch to the new source (`sbc-media-core` `relay_leg`; integration test `audio_to_t38_and_back_relays_opaque_udptl_from_new_ports`). The latch is exact-first: the gateway's SDP `ip:port` latches at once, another port on its IP only after a 500 ms grace, so a gateway that sends from an unsignalled port loses up to 500 ms at the start (NIST POA&M-345).
- Every switchover outcome is audited as `media_switchover`.
- Gaps: POA&M-290 (no UDPTL inspection, truncation over 2048 bytes), -291 (no TCPTL/DTLS), -293 (one anchored stream), -294 (answer not checked against the offer, no live reload). SDP-less re-INVITE and 183 early-media answers are not T.38-classified.

**Implementation status: required SRTP on call legs (sbc-daemon; local macOS run, 2026-11-17):**

- **Deviation (delayed offer, RFC 3261 §13.3.1 / RFC 3264 §5):** with `media.srtp.required = true` (the default) an initial INVITE without an SDP offer gets 488 `Warning: 399` before routing, because the answer would arrive in the caller's ACK, after the call is answered (NIST POA&M-351; test `delayed_offer_is_refused_488_before_routing_when_required`). Emergency calls are exempt. With `required = false` the ACK answer is relayed unchecked.
- **Deviation (whole-body refusal, §6 / §8):** one non-compliant active m-line refuses the whole offer or answer; the stream is not declined with port 0 (NIST POA&M-353; test `cleartext_video_with_srtp_audio_refuses_whole_offer`). Declined m-lines are not checked.
- A refused late offer is still answered: the ACK to a refused 2xx and the PRACK to a refused reliable 183 carry an answer that declines every stream (`proto-b2bua` `declined_answer`; tests `refused_late_offer_2xx_is_acked_with_declined_answer`, `refused_reliable_183_offer_is_pracked_with_declined_answer`). The PRACK goes to the stored B-leg target, not the early dialog's remote target (NIST POA&M-54).
- An answer on an audio call may not put an active `m=image` where the offer had another stream unless T.38 accepts it (test `image_answer_to_audio_offer_is_refused`).
- Details: `docs/RFC_COMPLIANCE_GAPS.md` "sbc-daemon call-leg media security", `docs/SBC-ADMIN-GUIDE.md` "Required SRTP on call legs".

---

### RFC 4566 - SDP: Session Description Protocol

**Title:** SDP: Session Description Protocol

**Status:** Standards Track

**Summary:** Defines the format for describing multimedia sessions for announcement, invitation, and initiation purposes.

**Key SBC Implementation Requirements:**
- **Parser Implementation:** Must parse all mandatory SDP fields (v=, o=, s=, c=, t=, m=)
- **Generator Implementation:** Must generate compliant SDP messages
- **Media Description:** Must support audio, video, and application media types
- **Connection Data:** Must handle both IPv4 and IPv6 connection addresses
- **Bandwidth:** Must parse and honor bandwidth (b=) restrictions
- **Encryption Keys:** Must support key attributes (a=crypto, a=fingerprint)
- **RTP Payload Types:** Must correctly map payload types to codecs
- **Attribute Processing:** Must handle both session-level and media-level attributes
- **UTF-8 Support:** Must properly handle UTF-8 encoding

**CNSA 2.0 Notes:**
- All cryptographic parameters in SDP must comply with CNSA 2.0 requirements

---

### RFC 3550 - RTP: A Transport Protocol for Real-Time Applications

**Title:** RTP: A Transport Protocol for Real-Time Applications

**Status:** Standards Track

**Summary:** Defines the real-time transport protocol for end-to-end delivery of data with real-time characteristics including payload type identification, sequence numbering, timestamping, and delivery monitoring.

**Key SBC Implementation Requirements:**
- **RTP Header Processing:** Must parse and generate 12-byte minimum RTP headers
- **Sequence Number Handling:** Must track sequence numbers for reordering/loss detection
- **Timestamp Processing:** Must handle timestamps for synchronization
- **SSRC Management:** Must track synchronization source identifiers
- **CSRC Lists:** Must handle contributing source identifiers for mixers
- **Payload Type Mapping:** Must correctly map payload types to codecs
- **RTCP Processing:** Must implement Sender Reports (SR), Receiver Reports (RR), SDES, BYE, APP packets
- **RTCP Bandwidth:** Should limit RTCP to 5% of session bandwidth
- **Media Relay:** As a B2BUA, must implement RTP relay/proxy functionality
- **Jitter Buffer:** May implement jitter buffer for quality improvement

**CNSA 2.0 Notes:**
- RTP payloads must be encrypted using SRTP with AES-256-GCM

---

### RFC 3711 - SRTP: The Secure Real-time Transport Protocol

**Title:** The Secure Real-time Transport Protocol (SRTP)

**Status:** Standards Track

**Summary:** Defines the SRTP profile of RTP providing confidentiality, message authentication, and replay protection.

**Key SBC Implementation Requirements:**
- **Encryption:** Must implement AES-128 and AES-256 counter mode encryption
- **Authentication:** Must implement HMAC-SHA1 for packet authentication (80-bit or 32-bit tags)
- **Replay Protection:** Must implement replay list/bitmap for replay attack prevention
- **Key Derivation:** Must implement the SRTP key derivation function from master keys
- **Master Key Management:** Must securely handle master key and master salt
- **Cryptographic Context:** Must maintain per-stream cryptographic contexts
- **SRTCP:** Must implement Secure RTCP with mandatory fields (index, encrypt-flag, auth tag)
- **ROC Handling:** Must track and synchronize rollover counter
- **MKI Support:** Should support Master Key Identifier for key switching

**CNSA 2.0 Notes:**
- **CRITICAL:** Must use AES-256-GCM (AEAD_AES_256_GCM) exclusively
- **CRITICAL:** HMAC-SHA1 authentication is NOT compliant with CNSA 2.0; use AES-GCM authenticated encryption
- Must use 256-bit master keys minimum
- Consider implementing RFC 7714 (AES-GCM for SRTP) for CNSA 2.0 compliance

---

## 2. SBC-Specific Functionality RFCs

### RFC 5853 - Requirements from SIP SBC Deployments (Informational)

**Title:** Requirements from Session Initiation Protocol (SIP) Session Border Control (SBC) Deployments

**Status:** Informational

**Summary:** Describes functions commonly implemented in SBCs and explores underlying requirements that led to these practices.

**Key SBC Implementation Requirements:**
- **Topology Hiding:** Strip/modify Via, Record-Route headers; replace Contact URIs; modify Call-IDs
- **Media Traffic Management:** Control codecs, enforce policies, implement lawful intercept hooks
- **NAT Traversal:** Handle endpoints behind NAT, maintain NAT bindings
- **Access Control:** Implement ACLs for signaling and media
- **DoS Protection:** Rate limiting, connection throttling, anomaly detection
- **Interworking:** Protocol translation, codec transcoding when necessary
- **Security Gateway:** Terminate and re-originate encrypted sessions
- **Call Admission Control:** Prevent over-subscription of resources

---

### RFC 7092 - A Taxonomy of SIP Back-to-Back User Agents

**Title:** A Taxonomy of Session Initiation Protocol (SIP) Back-to-Back User Agents

**Status:** Informational

**Summary:** Identifies common B2BUA roles to provide taxonomy for other documents.

**Key SBC Implementation Requirements:**
- **Signaling-only B2BUA:** May operate only on signaling without media path insertion
- **SDP-Modifying Signaling-only B2BUA:** Modifies SDP but not in media path
- **Media Relay B2BUA:** Terminates and re-originates RTP without payload inspection
- **Media-aware B2BUA:** Inspects RTP headers/RTCP without codec processing
- **Media Termination B2BUA:** Full media termination including codec processing
- **Role Selection:** Must clearly define which B2BUA role(s) are implemented
- **Header Manipulation:** Based on role, modify/strip/add appropriate headers

---

### RFC 8445 - ICE: Interactive Connectivity Establishment

**Title:** Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal

**Status:** Standards Track (Obsoletes RFC 5245)

**Summary:** Defines the ICE protocol for NAT traversal in UDP-based multimedia sessions.

**Key SBC Implementation Requirements:**
- **Full ICE Implementation:** Should implement full ICE agent (not lite) for maximum compatibility
- **Candidate Gathering:** Must gather host, server-reflexive, and relay candidates
- **STUN Client:** Must implement STUN Binding requests for connectivity checks
- **TURN Client:** Should implement TURN for relay candidate allocation
- **Candidate Prioritization:** Must implement candidate priority formula
- **Connectivity Checks:** Must perform STUN-based connectivity checks on candidate pairs
- **Nomination:** Must implement regular nomination (aggressive nomination deprecated)
- **ICE Restart:** Must support ICE restart via new credentials
- **Trickle ICE:** Should support trickle ICE for faster setup (RFC 8838)
- **Lite Implementation Option:** May implement ICE-lite for server-side deployment

**CNSA 2.0 Notes:**
- STUN message integrity should use stronger algorithms when available

---

### RFC 5245 - ICE (Original, Obsoleted)

**Title:** Interactive Connectivity Establishment (ICE): A Protocol for Network Address Translator (NAT) Traversal for Offer/Answer Protocols

**Status:** Obsoleted by RFC 8445

**Summary:** Original ICE specification, now replaced by RFC 8445.

**Implementation Note:** Implement RFC 8445 instead; understand RFC 5245 for legacy interoperability only.

---

### RFC 8839 - SDP Offer/Answer Procedures for ICE

**Title:** Session Description Protocol (SDP) Offer/Answer Procedures for Interactive Connectivity Establishment (ICE)

**Status:** Standards Track (Obsoletes RFC 5245 Section 15)

**Summary:** Defines SDP attributes and offer/answer procedures for ICE.

**Key SBC Implementation Requirements:**
- **ice-ufrag Attribute:** Must generate and parse ICE username fragment
- **ice-pwd Attribute:** Must generate and parse ICE password
- **candidate Attribute:** Must generate and parse candidate lines with all components
- **ice-options Attribute:** Must support ICE extensions signaling (trickle, ice2)
- **ice-lite Attribute:** Must support signaling lite implementation
- **ice-mismatch Attribute:** Must detect and signal ICE mismatch conditions
- **remote-candidates Attribute:** Must support for controlling agent role
- **ice-pacing Attribute:** Should support pacing interval configuration
- **ICE Restart Detection:** Must detect restart via changed credentials

---

### RFC 5626 - Managing Client-Initiated Connections in SIP (SIP Outbound)

**Title:** Managing Client-Initiated Connections in the Session Initiation Protocol (SIP)

**Status:** Standards Track

**Summary:** Defines behaviors allowing requests to be delivered on existing connections established by User Agents.

**Key SBC Implementation Requirements:**
- **Edge Proxy Role:** Must function as edge proxy for outbound connections
- **Flow Token:** Must generate and process flow tokens in URIs
- **Connection Persistence:** Must maintain persistent TCP/TLS connections from UAs
- **Keep-Alive Processing:** Must process STUN keep-alives or CRLF keep-alives
- **Flow Failure Detection:** Must detect and handle connection failures
- **ob Parameter:** Must process "ob" URI parameter in Contact/Path headers
- **430 Response:** Must generate "430 Flow Failed" response when appropriate
- **Path Header:** Must add Path header with flow token for registrations
- **Multiple Flows:** Should support multiple outbound flows per registration

---

### RFC 5761 - Multiplexing RTP and RTCP on a Single Port

**Title:** Multiplexing RTP Data and Control Packets on a Single Port

**Status:** Standards Track

**Summary:** Describes multiplexing RTP and RTCP on a single UDP port and its signaling.

**Key SBC Implementation Requirements:**
- **Packet Demultiplexing:** Must distinguish RTP from RTCP based on payload type field
- **rtcp-mux Attribute:** Must support SDP "a=rtcp-mux" attribute
- **Negotiation:** Must properly negotiate mux capability via offer/answer
- **Payload Type Constraints:** Must ensure RTP PT values don't conflict with RTCP types (64-95)
- **Unicast Sessions:** Should support mux for unicast to ease NAT traversal
- **Backward Compatibility:** Must fall back to separate ports when peer doesn't support mux

---

## 3. Security RFCs

### RFC 5630 - The Use of the SIPS URI Scheme

**Title:** The Use of the SIPS URI Scheme in the Session Initiation Protocol (SIP)

**Status:** Standards Track

**Summary:** Clarifies the meaning and usage of SIPS URI scheme and TLS in SIP.

**Key SBC Implementation Requirements:**
- **SIPS Enforcement:** Must use TLS for all hops when SIPS URI is used
- **TLS-Only:** SIPS implies TLS-only, not "best-effort TLS"
- **Certificate Validation:** Must validate server certificates for outbound TLS
- **Mutual TLS:** Should support mutual TLS for server-to-server connections
- **No transport=tls:** Must not use deprecated "transport=tls" parameter
- **Last-Hop Exception:** Must NOT use RFC 3261 last-hop exception for SIPS
- **Request-URI Preservation:** Must maintain SIPS scheme when forwarding

**CNSA 2.0 Notes:**
- TLS 1.3 only (TLS 1.2 acceptable during transition)
- Cipher suites: TLS_AES_256_GCM_SHA384 only
- Certificates: minimum P-384 curves (transitioning to ML-DSA-87)
- NO SHA-256 - use SHA-384 minimum

---

### RFC 4474 - SIP Identity (Obsoleted)

**Title:** Enhancements for Authenticated Identity Management in the Session Initiation Protocol (SIP)

**Status:** Obsoleted by RFC 8224

**Summary:** Original SIP identity mechanism using Identity and Identity-Info headers.

**Implementation Note:** Implement RFC 8224 instead; understand RFC 4474 for legacy compatibility only.

---

### RFC 8224 - Authenticated Identity Management in SIP

**Title:** Authenticated Identity Management in the Session Initiation Protocol (SIP)

**Status:** Standards Track (Obsoletes RFC 4474)

**Summary:** Defines mechanism for securely identifying originators of SIP requests using PASSporT tokens.

**Key SBC Implementation Requirements:**
- **Authentication Service (AS):** May act as authentication service to sign PASSporT tokens
- **Verification Service (VS):** Must act as verification service to validate Identity headers
- **Identity Header:** Must parse and validate Identity header containing PASSporT
- **PASSporT Processing:** Must implement PASSporT encoding/decoding (RFC 8225)
- **Certificate Handling:** Must retrieve and validate certificates from info parameter URL
- **Date Validation:** Must validate PASSporT timestamp within acceptable skew
- **Origination Identifier Validation:** Must validate calling party identity against PASSporT
- **438 Response:** Must generate "438 Invalid Identity Header" for validation failures
- **428 Response:** Must generate "428 Use Identity Header" when identity required but absent
- **436 / 437 Responses:** "436 Bad Identity Info" when the `info` URI cannot be used or dereferenced; "437 Unsupported Credential" when the credential is untrusted or its algorithm unsupported
- **403 Stale Date:** when `iat` is outside the freshness window (RFC 8224 §6.2.2)

**USG SBC status (sbc-daemon):** Wired, off by default. On `verify = true` trunks the verifier maps failures to 428/436/437/438 and 403 "Stale Date" (`proto-stir-shaken/src/verification.rs` `FailureReason::sip_code`), with a `Reason: SIP;cause=N;text="..."` header. These responses are sent only with `failure_policy = "reject"`; the **default is `mark`** (forward with `verstat=TN-Validation-Failed`). The signer sets `Date` to match `iat`. Not implemented: `div` PASSporTs (RFC 8946), replay cache, certificate revocation. See `docs/SBC-ADMIN-GUIDE.md` (STIR/SHAKEN).

**CNSA 2.0 Notes:**
- PASSporT signatures must transition to ML-DSA-87
- ES384 (ECDSA with P-384 and SHA-384) acceptable during transition
- NO ES256 (P-256/SHA-256), except where SHAKEN requires it: the USG SBC uses ES256 under a documented CNSA exception (ATIS-1000074; NIST POA&M-27, see `docs/CNSA-2-COMPLIANCE.md`)

---

### RFC 8225 - PASSporT: Personal Assertion Token

**Title:** PASSporT: Personal Assertion Token

**Status:** Standards Track

**Summary:** Defines JSON Web Token format for secure telephone identity assertion.

**Key SBC Implementation Requirements:**
- **JWT Processing:** Must implement JWT parsing and generation
- **PASSporT Claims:** Must handle "orig", "dest", "iat" claims
- **JWS Signatures:** Must validate ES256 and ES384 signatures
- **Certificate Chain Validation:** Must validate certificate chain to trusted root
- **Telephony Number Format:** Must handle E.164 telephone numbers in claims

**CNSA 2.0 Notes:**
- Use ES384 (P-384 + SHA-384) or ES512 (P-521 + SHA-512)
- Transition to ML-DSA-87 based signatures
- NO ES256

---

### RFC 5763 - DTLS-SRTP Framework

**Title:** Framework for Establishing a Secure Real-time Transport Protocol (SRTP) Security Context Using Datagram Transport Layer Security (DTLS)

**Status:** Standards Track

**Summary:** Specifies using SIP to establish SRTP security context using DTLS.

**Key SBC Implementation Requirements:**
- **Fingerprint Attribute:** Must generate and parse "a=fingerprint" SDP attribute
- **Setup Attribute:** Must handle "a=setup" attribute (active/passive/actpass/holdconn)
- **DTLS Role Negotiation:** Must negotiate DTLS client/server roles via SDP
- **Hash Algorithm:** Must support fingerprint hash algorithms (SHA-256, SHA-384, SHA-512)
- **Certificate Binding:** Must validate that DTLS certificate matches SDP fingerprint
- **SIP Identity Integration:** Should use RFC 8224 to protect fingerprint integrity

**CNSA 2.0 Notes:**
- **CRITICAL:** Fingerprint hash must be SHA-384 or SHA-512, NOT SHA-256
- DTLS certificates must use P-384 minimum (transitioning to ML-KEM/ML-DSA)

**Implementation status: call-leg fingerprints (sbc-daemon; local macOS run, 2026-11-17):**

- **Deviation (RFC 8122 §5, RFC 8827):** only `sha-384` and `sha-512` fingerprints with a value of the matching length cross the SBC. Other `a=fingerprint` lines are stripped from offers and answers; a body whose active DTLS m-line keeps none is refused (488, `Warning: 399` when none was present, `306` when all were stripped), whatever `media.srtp.required` says. `sha-256`-only peers, which RFC 8122 and RFC 8827 allow, are refused (`proto-b2bua/src/media_policy.rs` `fingerprint_acceptable`; tests `sha256_only_fingerprint_offer_is_refused`, `sha512_fingerprint_is_accepted`, `required_false_still_enforces_sha384_fingerprints`).
- In `media.srtp.mode = "Terminate"` the SBC terminates DTLS on each leg with its own fingerprint and needs an accepted fingerprint from both peers; `Terminate` without a DTLS identity refuses new calls (tests `relay_plan_requires_identity_and_both_fingerprints`, `terminate_mode_without_identity_refuses_new_calls`).
- In `Passthrough` the SBC does not take part in the handshake and does not check the `use_srtp` profile the endpoints negotiate.

---

### RFC 5764 - DTLS Extension for SRTP Keys

**Title:** Datagram Transport Layer Security (DTLS) Extension to Establish Keys for the Secure Real-time Transport Protocol (SRTP)

**Status:** Standards Track

**Summary:** Defines DTLS extension to establish keys for SRTP/SRTCP.

**Key SBC Implementation Requirements:**
- **DTLS-SRTP Extension:** Must implement use_srtp DTLS extension
- **SRTP Protection Profiles:** Must negotiate SRTP protection profiles
- **Key Export:** Must implement SRTP key material export from DTLS
- **Demultiplexing:** Must demultiplex DTLS, SRTP, STUN on same port
- **DTLS Version:** Must support DTLS 1.2, should support DTLS 1.3
- **Alert Handling:** Must properly handle DTLS alerts

**CNSA 2.0 Notes:**
- Use SRTP_AEAD_AES_256_GCM protection profile
- DTLS cipher suites must use AES-256-GCM only
- Key exchange must use P-384 ECDHE minimum (transitioning to ML-KEM-1024)

---

## 4. SRTP Key Exchange RFCs

### RFC 4568 - SDP Security Descriptions (SDES)

**Title:** Session Description Protocol (SDP) Security Descriptions for Media Streams

**Status:** Standards Track

**Summary:** Defines SDP crypto attribute for negotiating SRTP keying material.

**Key SBC Implementation Requirements:**
- **Crypto Attribute Parsing:** Must parse "a=crypto" attribute with all components
- **Crypto Suite Support:** Must support standard crypto suites (AES_CM_128_HMAC_SHA1_80, etc.)
- **Inline Key:** Must parse and generate inline keying material (base64 encoded)
- **Key Parameters:** Must handle session parameters (lifetime, MKI, etc.)
- **Offer/Answer:** Must implement SDES negotiation per offer/answer model
- **Multiple Crypto Lines:** Must handle multiple crypto attribute offers
- **Tag Matching:** Must match crypto tags between offer and answer

**CNSA 2.0 Notes:**
- **CRITICAL:** SDES inherently insecure without TLS protection of signaling
- If using SDES, MUST use SIPS (TLS) for signaling
- Crypto suite must be AEAD_AES_256_GCM
- **Recommendation:** Prefer DTLS-SRTP over SDES for CNSA 2.0 compliance

**Implementation status (sbc-daemon, fix/sdes-key-policy; local macOS run, 2026-11-17):**

- The SBC relays SDES; it does not generate or consume call-leg SDES keys. `proto-b2bua/src/media_policy.rs` `apply_media_security` checks every SDP body that crosses it.
- **Deviation (CNSA 2.0):** only `AEAD_AES_256_GCM` with one 44-octet inline key is relayed. `AES_CM_128_HMAC_SHA1_80` and every other suite are stripped from offers and refused in answers, so the "standard crypto suites" requirement above is not met by design.
- Signalling: the key crosses only when both hops the SBC terminates are SIP over TLS (hop by hop, NIST POA&M-348).
- Multiple crypto lines: an offer keeps every acceptable line; an answer must carry exactly one acceptable line per active SDES section.
- Tag matching: answer tags are **not** cross-checked against the offer.
- Session parameters: allow-list (`KDR`, `WSH`, `FEC_ORDER`); lifetime at most 2^48; MKI length 1-128.
- With `media.srtp.required = true` an active `RTP/SAVP(F)` stream needs an acceptable SDES line to cross; one with no keying at all is cleartext media (488 `Warning: 302`). In Terminate SDES never passes.
- Details: `docs/RFC_COMPLIANCE_GAPS.md` "sbc-daemon call-leg media security", `docs/SBC-ADMIN-GUIDE.md` "Call-leg SRTP keying (SDES)".

---

### RFC 5763/5764 - DTLS-SRTP

(See Security RFCs section above for detailed requirements)

**Summary for Key Exchange Context:**
- Preferred key exchange mechanism for CNSA 2.0 compliance
- Key exchange occurs on media path, independent of signaling
- Provides perfect forward secrecy
- Integrates with SIP Identity for fingerprint protection

---

### RFC 6189 - ZRTP: Media Path Key Agreement

**Title:** ZRTP: Media Path Key Agreement for Unicast Secure RTP

**Status:** Informational

**Summary:** Defines Diffie-Hellman key agreement protocol for SRTP in the media path.

**Key SBC Implementation Requirements:**
- **ZRTP Messages:** Must implement Hello, HelloACK, Commit, DHPart1/2, Confirm1/2, Conf2ACK
- **DH Key Exchange:** Must implement Diffie-Hellman key exchange
- **SAS Calculation:** Must calculate and optionally display Short Authentication String
- **Key Continuity:** Should implement key continuity using cached shared secrets
- **ZID Management:** Must generate and maintain unique 96-bit ZRTP ID
- **Perfect Forward Secrecy:** Must destroy session keys after call
- **MitM Detection:** Should implement SAS verification mechanism

**CNSA 2.0 Notes:**
- DH groups must use P-384 minimum (DH3k not CNSA compliant)
- Hash algorithms must be SHA-384 or SHA-512
- ZRTP may need extensions for post-quantum key exchange (ML-KEM-1024)
- Symmetric cipher must be AES-256

---

## 5. RFC Dependencies

### Dependency Graph

```
                        ┌─────────────┐
                        │  RFC 3261   │ (SIP Core)
                        │   (Base)    │
                        └──────┬──────┘
                               │
          ┌────────────────────┼────────────────────┐
          │                    │                    │
          ▼                    ▼                    ▼
    ┌─────────────┐     ┌─────────────┐     ┌─────────────┐
    │  RFC 3263   │     │  RFC 4566   │     │  RFC 5626   │
    │  (DNS)      │     │   (SDP)     │     │ (Outbound)  │
    └─────────────┘     └──────┬──────┘     └─────────────┘
                               │
                        ┌──────┴──────┐
                        │  RFC 3264   │
                        │(Offer/Answer)│
                        └──────┬──────┘
                               │
     ┌─────────────────────────┼─────────────────────────┐
     │                         │                         │
     ▼                         ▼                         ▼
┌─────────────┐          ┌─────────────┐          ┌─────────────┐
│  RFC 3550   │          │  RFC 8445   │          │  RFC 4568   │
│   (RTP)     │          │   (ICE)     │          │   (SDES)    │
└──────┬──────┘          └──────┬──────┘          └─────────────┘
       │                        │
       ▼                        ▼
┌─────────────┐          ┌─────────────┐
│  RFC 3711   │          │  RFC 8839   │
│  (SRTP)     │          │ (SDP-ICE)   │
└──────┬──────┘          └─────────────┘
       │
       ├────────────────────────┐
       │                        │
       ▼                        ▼
┌─────────────┐          ┌─────────────┐
│  RFC 5763   │          │  RFC 6189   │
│(DTLS-SRTP   │          │   (ZRTP)    │
│ Framework)  │          └─────────────┘
└──────┬──────┘
       │
       ▼
┌─────────────┐
│  RFC 5764   │
│(DTLS-SRTP)  │
└─────────────┘
```

### Security Stack Dependencies

```
┌─────────────┐     ┌─────────────┐
│  RFC 5630   │     │  RFC 8224   │
│   (SIPS)    │     │(SIP Identity)│
└──────┬──────┘     └──────┬──────┘
       │                   │
       │                   ▼
       │            ┌─────────────┐
       │            │  RFC 8225   │
       │            │ (PASSporT)  │
       └─────┬──────┴─────────────┘
             │
             ▼
       TLS/DTLS Layer
```

---

## 6. Implementation Priority Order

### Phase 1: Foundation (Required First)

| Priority | RFC | Title | Rationale |
|----------|-----|-------|-----------|
| 1.1 | RFC 3261 | SIP Core | Foundational protocol - nothing works without this |
| 1.2 | RFC 4566 | SDP | Session description required for all media negotiation |
| 1.3 | RFC 3264 | Offer/Answer | Mandatory for SIP session establishment |
| 1.4 | RFC 3263 | DNS Procedures | Required for server location and failover |
| 1.5 | RFC 3550 | RTP | Required for media transport |

### Phase 2: Security Baseline (Critical for CNSA 2.0)

| Priority | RFC | Title | Rationale |
|----------|-----|-------|-----------|
| 2.1 | RFC 5630 | SIPS/TLS | TLS required for signaling security |
| 2.2 | RFC 3711 | SRTP | Media encryption baseline |
| 2.3 | RFC 5763 | DTLS-SRTP Framework | Preferred key exchange for CNSA 2.0 |
| 2.4 | RFC 5764 | DTLS-SRTP | Complete DTLS-SRTP implementation |

### Phase 3: SBC Core Functions

| Priority | RFC | Title | Rationale |
|----------|-----|-------|-----------|
| 3.1 | RFC 7092 | B2BUA Taxonomy | Defines SBC architectural role |
| 3.2 | RFC 5853 | SBC Requirements | Defines required SBC functions |
| 3.3 | RFC 5761 | RTP/RTCP Mux | Simplifies NAT traversal |
| 3.4 | RFC 5626 | SIP Outbound | Client connection management |

### Phase 4: NAT Traversal

| Priority | RFC | Title | Rationale |
|----------|-----|-------|-----------|
| 4.1 | RFC 8445 | ICE | NAT traversal protocol |
| 4.2 | RFC 8839 | SDP for ICE | ICE SDP procedures |
| 4.3 | RFC 5245 | ICE (Legacy) | Legacy interoperability only |

### Phase 5: Enhanced Security

| Priority | RFC | Title | Rationale |
|----------|-----|-------|-----------|
| 5.1 | RFC 8224 | SIP Identity | Caller authentication |
| 5.2 | RFC 8225 | PASSporT | Identity token format |
| 5.3 | RFC 4474 | Legacy Identity | Legacy interoperability |

### Phase 6: Alternative Key Exchange (Optional)

| Priority | RFC | Title | Rationale |
|----------|-----|-------|-----------|
| 6.1 | RFC 4568 | SDES | Alternative to DTLS-SRTP (less secure) |
| 6.2 | RFC 6189 | ZRTP | End-to-end encryption option |

---

## 7. CNSA 2.0 Cryptographic Considerations

### Algorithm Requirements Summary

| Function | CNSA 2.0 Requirement | NOT Allowed | Notes |
|----------|---------------------|-------------|-------|
| Symmetric Encryption | AES-256 only | AES-128 | Use GCM mode |
| Hash Functions | SHA-384, SHA-512 | SHA-256, SHA-1 | SHA3-384/512 for hardware only |
| Key Exchange | ML-KEM-1024 | RSA, DH, ECDH (P-256) | P-384 ECDHE acceptable during transition |
| Digital Signatures | ML-DSA-87 | RSA, ECDSA (P-256) | P-384 ECDSA acceptable during transition |
| TLS Version | TLS 1.3 (TLS 1.2 acceptable) | TLS 1.1 and below | |
| DTLS Version | DTLS 1.3 (DTLS 1.2 acceptable) | DTLS 1.0 | |

### Protocol-Specific Requirements

#### TLS/DTLS Configuration
```
Cipher Suites (Priority Order):
1. TLS_AES_256_GCM_SHA384 (TLS 1.3)
2. TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384 (TLS 1.2 transition)

Key Exchange:
- Current: ECDHE with P-384 curve
- Target (by 2035): ML-KEM-1024

Certificates:
- Current: ECDSA with P-384
- Target (by 2035): ML-DSA-87
```

#### SRTP Configuration
```
Protection Profiles:
- REQUIRED: SRTP_AEAD_AES_256_GCM (RFC 7714)
- NOT ALLOWED: SRTP_AES_256_CM_HMAC_SHA1_80 (uses SHA-1)
- NOT ALLOWED: SRTP_AES_128_CM_HMAC_SHA1_80

Key Derivation:
- Use HKDF-SHA384 where possible
```

#### SDP Fingerprint
```
Allowed:
- a=fingerprint:sha-384 <hash>
- a=fingerprint:sha-512 <hash>

NOT Allowed:
- a=fingerprint:sha-256 <hash>
- a=fingerprint:sha-1 <hash>
```

#### PASSporT/STIR Signatures
```
Current (Transition):
- ES384 (ECDSA P-384 with SHA-384)
- ES512 (ECDSA P-521 with SHA-512)

NOT Allowed:
- ES256 (ECDSA P-256 with SHA-256)

Target (by 2035):
- ML-DSA-87 based signatures
```

### Migration Timeline

| Milestone | Date | Requirement |
|-----------|------|-------------|
| Begin transition | 2025 | Support CNSA 2.0 algorithms |
| Support & Prefer | 2026-2027 | CNSA 2.0 preferred for network equipment |
| Exclusive Use | 2030 | VPNs, routers exclusively CNSA 2.0 |
| Full Compliance | 2033 | All NSS cryptography quantum-resistant |
| Legacy Removal | 2035 | All classical algorithms removed |

### Implementation Recommendations

1. **Immediate Actions:**
   - Remove AES-128 from all configurations
   - Remove SHA-256 from fingerprints and signatures
   - Implement AES-256-GCM for SRTP
   - Configure TLS 1.3 with AES-256-GCM-SHA384

2. **Short-term (by 2026):**
   - Implement P-384 based ECDHE and ECDSA
   - Update certificate infrastructure for P-384
   - Implement SHA-384 for all hashing operations

3. **Medium-term (by 2030):**
   - Implement hybrid key exchange (classical + post-quantum)
   - Begin ML-KEM-1024 integration for key exchange
   - Begin ML-DSA-87 integration for signatures

4. **Long-term (by 2035):**
   - Complete migration to post-quantum algorithms
   - Remove all classical asymmetric cryptography

### Recorded Implementation Deviations (CDR change)

These are deviations in the shipped code from the guidance above. They are recorded so the security profile and the NIST POA&M in `docs/NIST-800-53-CONTROLS.md` stay aligned.

1. **CDR syslog (RFC 5424 / 5425 / 6587) does not use `uc-syslog`.** `uc-syslog` has no TLS and pulls in tokio, so `uc-cdr` (`src/sink.rs` `SyslogSink`) hand-formats RFC 5424 messages: MSGID `CDR`, UTF-8 BOM, JSON MSG and RFC 6587 octet counting. `sbc-daemon/src/cdr.rs` `TlsSyslogConnector` supplies the TLS transport. That transport is TLS 1.3 only (`uc_transport::tls::create_client_config`). Like the SIP-TLS configs, it does not restrict cipher suites or key-exchange groups, so the suite list in "TLS/DTLS Configuration" is not enforced on it either (POA&M-26). It presents no client certificate, so RFC 5425 mutual authentication is absent (POA&M-15). See `docs/RFC_COMPLIANCE_GAPS.md`, section "sbc-daemon CDR".
2. **The sbc-api to sbc-daemon gRPC channel is not on the CNSA 2.0 TLS profile.** Both the daemon's tonic `ServerTlsConfig` and sbc-api's client use tonic's default rustls provider and suites, which allow TLS 1.2, AES-128 and X25519. The suite settings in "TLS/DTLS Configuration" above are therefore **not** enforced on this channel. The Helm chart's certificates are ECDSA P-384, but that does not make the negotiated suite compliant. Tracked as POA&M-16 (`// POAM: SEC-9` in `sbc-daemon/src/grpc_server/mod.rs`, `// POAM:` in `sbc-api-server/src/state.rs`). Cross-reference: `docs/CNSA-2-COMPLIANCE.md`.

3. **SIPREC SRC (RFC 7866) is implemented as a subset, off by default.** With `[recording] enabled = true` (`sbc-config` `schema.rs` `RecordingConfig`, `deny_unknown_fields`; keys in `docs/SBC-ADMIN-GUIDE.md` "Call recording") `sbc-daemon` records answered two-party audio calls whose media it can read: it sends a recording-session INVITE (`Require: siprec`, `+sip.src`, RFC 7865 metadata, SDES `AEAD_AES_256_GCM` offer) to a `sips:` SRS over TLS 1.3 and forks both legs as send-only SRTP (`sbc-daemon/src/recording.rs`, `sip_stack/recording_session.rs`, `sbc-media-core/src/recording_fork.rs`). Deviations from RFC 7866 and related guidance: TLS 1.3 only toward the SRS and `AEAD_AES_256_GCM` only (an SRS limited to TLS 1.2 fails the TLS handshake; one limited to AES_CM_128 answers 488 to the offer); no RTCP on the recording session (§8.1.1, §8.1.5.1; POA&M-301); no `a=record` indication to participants (§7.1.2; POA&M-303); `a=recordpref:off` is acted on only when `recordpref_never = "honour"` (default `ignore`); no metadata update after the initial snapshot (POA&M-305); SRS re-INVITE gets 488 and UPDATE 405 (§6.2; POA&M-308); the SRS answer must accept every offered payload format; the next hop is pinned to the address resolved at startup (no RFC 3263 NAPTR / SRV; POA&M-304); no recording on remote media nodes, of SDES / DTLS passthrough, ZRTP, late-offer or T.38 calls, or of early media (POA&M-301); no RS liveness check (POA&M-300). Recorder failure follows `on_failure` (default `reject`). A T.38 re-INVITE on a recorded call gets 488 with Warning 304 under `reject`. Tested against a fake SRS only; no real SRS interoperability run. Tests: `answered_call_sends_rs_invite_on_the_recorder_flow`, `rs_answer_activates_the_fork_and_call_end_byes_the_srs`, `qa_real_pipeline_forks_decryptable_media_to_the_fake_srs`, `recording_enabled_rules`, `reload_reports_recording_as_restart_required`. See `docs/RFC_COMPLIANCE_GAPS.md` ("SIPREC session recording client") and `docs/NIST-800-53-CONTROLS.md` POA&M-300..308.

4. **DTLS-SRTP termination (RFC 5763 / 5764 / 6347): association lifetime, post-handshake filtering and the SBC's reaction to a closed association (2026-11-17).** Applies with `media.srtp.mode = "Terminate"`; the SBC's DTLS endpoint is the Go sidecar (`sidecar/dtls-terminator`, pion/dtls v3.1.5 when this item was written, v3.1.16 since 2026-11-29), whose CNSA-only profile and its interoperability cost are recorded in `docs/RFC_COMPLIANCE_GAPS.md` ("SBC Go DTLS sidecar"). All evidence for this item is local test runs on macOS; nothing was run on Linux. The Go sidecar tests named below (the `Test...` names) and the DTLS-SRTP interop suites (`srtp_audio_end_to_end`, `interop_pion`, `dtls_interop_pion`, `dtls_sbc_sidecar`) passed again against pion/dtls v3.1.16 on 2026-11-29, in local runs on macOS arm64 only.
   - **Association lifetime (RFC 5764 §5.1.2, RFC 6347 §4.2.4): met since 2026-11-17.** The sidecar keeps each leg's DTLS association open for the whole call, answers a retransmitted final flight, and sends one `close_notify` when the SBC ends the call (`service/session.go` `holdAssociation`; the relay waits up to 500 ms for that record to reach the peer, `sbc-media-core/src/srtp_relay.rs` `SIDECAR_CLOSE_GRACE`). Before, the association was closed with `close_notify` right after key export. Tests `TestNoCloseNotifyAfterReadyWhileIPCOpen`, `TestRetransmittedFinalClientFlightAnsweredAfterReady`, `TestRelayHalfCloseEndsSessionWithOneCloseNotify`, `call_end_half_closes_the_sidecar_and_relays_its_close_notify`.
   - **Deviation (RFC 5764 §5.1.2): the SRTP session outlives a DTLS association that ends mid-call.** When a peer sends an authenticated `close_notify` or fatal alert, or the sidecar stops or crashes, the SBC logs one `dtls.association.closed` record for the leg (`call_id`, `leg`, `remote`, `reason`) and keeps relaying SRTP on it under the existing keys until signalling ends the call (NIST POA&M-340, POA&M-341). The `reason` tokens are `call-ended`, `peer-close-notify`, `peer-fatal-alert`, `sidecar-shutdown`, `sidecar-connection-lost`, `sidecar-close-timeout` and `sidecar-error`. `peer-close-notify` versus `peer-fatal-alert` is inferred by the sidecar (pion reports both as end-of-stream) and is advisory.
   - **Plaintext gate (RFC 6347 §4.2.4, RFC 5246 §7.1).** pion does not authenticate epoch-0 records, and pion v3.1.5 acted on them for the life of a connection. Since pion v3.1.16 (2026-11-29) pion itself discards epoch-0 alerts, ChangeCipherSpec and application data once its handshake has completed (`TestPionDiscardsUnprotectedCloseNotifyAfterHandshake`), so for those the gate below is a second line; it still bounds the epoch-0 handshake records pion acts on. After the handshake the sidecar drops every datagram carrying an epoch-0 record other than handshake or a well-formed ChangeCipherSpec (one octet, value 1), and passes at most 32 datagrams with epoch-0 handshake or ChangeCipherSpec records per association, within 60 s of the handshake's end (`plaintextgate.go`). A conformant peer's retransmissions of its final flight fit: with a 1 s doubling timer five fall inside 60 s. Once the budget is spent or the window is over, a datagram that coalesces the epoch-1 `Finished` with epoch-0 records is dropped whole, and an epoch-0 `ClientHello` is dropped, so a restart of the association on the same 5-tuple (RFC 6347 §4.2.8, a SHOULD) is not supported. Tests `TestPlaintextGateHandshakeBudget`, `TestHandshakeFloodAfterHandshakeIsBounded`, `TestMalformedChangeCipherSpecDoesNotAlertThePeer`, `TestForgedUnprotectedAlertsDoNotEndAnEstablishedAssociation`. Residuals: NIST POA&M-335.
   - **Relay rate limit on post-handshake DTLS.** A terminated leg forwards DTLS-class datagrams to the sidecar at a burst of 8 and then 4 per second (`srtp_relay.rs` `DtlsForwardBucket`). It is not applied during the handshake: the relay leg starts only after both legs have exported keys. A flood from the peer's address can keep a genuine `close_notify` or retransmitted final flight from reaching the sidecar, which has the effect of a lost datagram (RFC 5246 §7.2.1 is not violated by loss); the call then ends by signalling. Test `terminate_relay_leg_rate_limits_post_handshake_dtls`. NIST POA&M-335.
   - **Single SRTP context per association (RFC 3711 §3.2.3).** A relay leg has one receive context for the association, not one per SSRC. A peer that changes its SSRC after its sequence number has wrapped is not followed on that leg. The soft client therefore keeps its SSRC across audio pipeline restarts and, as a deliberate deviation from RFC 7160 §4.1, across a clock-rate change (NIST POA&M-338).
   - Operator guidance (sidecar restart, session limit, memory sizing, log records): `docs/SBC-ADMIN-GUIDE.md`, "DTLS sidecar operation".

5. **SIP over WebSocket behind a reverse proxy (RFC 7118, RFC 7239, PROXY protocol v2; 2026-11-24).** The daemon serves plain WS only; WSS is terminated by an operator-run proxy (POA&M-457), so a client that used WSS to the proxy is handled as WS. From a proxy in `transport.ws_trusted_proxies` the client address comes from PROXY v2, `X-Forwarded-For` or `Forwarded` (`for=` only) and keys per-client admission, rate limits, CDRs and audit; the flow table and response routing stay on the real socket. PROXY v1 is not accepted, PROXY v2 TLVs are ignored, and the daemon adds no Via `received`/`rport` (POA&M-456). See `docs/RFC_COMPLIANCE_GAPS.md`, section "sbc-daemon stream and WebSocket transport", and `docs/SBC-ADMIN-GUIDE.md`, "WebSocket behind a reverse proxy".

---

## Sources

### Core SIP RFCs
- [RFC 3261 - SIP Core](https://datatracker.ietf.org/doc/html/rfc3261)
- [RFC 3263 - Locating SIP Servers](https://datatracker.ietf.org/doc/html/rfc3263)
- [RFC 3264 - SDP Offer/Answer](https://datatracker.ietf.org/doc/html/rfc3264)
- [RFC 4566 - SDP](https://datatracker.ietf.org/doc/html/rfc4566)
- [RFC 3550 - RTP](https://datatracker.ietf.org/doc/html/rfc3550)
- [RFC 3711 - SRTP](https://datatracker.ietf.org/doc/html/rfc3711)

### SBC-Specific RFCs
- [RFC 5853 - SBC Requirements](https://datatracker.ietf.org/doc/html/rfc5853)
- [RFC 7092 - B2BUA Taxonomy](https://datatracker.ietf.org/doc/html/rfc7092)
- [RFC 8445 - ICE](https://datatracker.ietf.org/doc/html/rfc8445)
- [RFC 8839 - SDP for ICE](https://datatracker.ietf.org/doc/rfc8839/)
- [RFC 5626 - SIP Outbound](https://datatracker.ietf.org/doc/html/rfc5626)
- [RFC 5761 - RTP/RTCP Mux](https://datatracker.ietf.org/doc/html/rfc5761)

### Security RFCs
- [RFC 5630 - SIPS URI](https://datatracker.ietf.org/doc/html/rfc5630)
- [RFC 8224 - SIP Identity](https://datatracker.ietf.org/doc/html/rfc8224)
- [RFC 8225 - PASSporT](https://www.rfc-editor.org/rfc/rfc8225)
- [RFC 5763 - DTLS-SRTP Framework](https://datatracker.ietf.org/doc/html/rfc5763)
- [RFC 5764 - DTLS-SRTP](https://datatracker.ietf.org/doc/html/rfc5764)

### Key Exchange RFCs
- [RFC 4568 - SDES](https://datatracker.ietf.org/doc/html/rfc4568)
- [RFC 6189 - ZRTP](https://datatracker.ietf.org/doc/rfc6189/)

### CNSA 2.0 References
- [NSA CNSA 2.0 Algorithms](https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF)
- [CNSA 2.0 FAQ](https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF)
- [SafeLogic CNSA 2.0 Compliance Guide](https://www.safelogic.com/compliance/cnsa-2)
- [Wikipedia - CNSA](https://en.wikipedia.org/wiki/Commercial_National_Security_Algorithm_Suite)
