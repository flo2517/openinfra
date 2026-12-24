# ADR-069 Amendment (Proposed): challenge frame and relay answer

## Status

Proposed. The number is to be assigned by the coordinator; the text is the same wherever it lands. Nothing here is accepted until the security reviewer has read the implementing PR. Refs #54 (gateway nodes).

## Context

Amendment 1 (accepted) proves endpoint ownership with a signed challenge. Two gaps stop it from working through the relay: the gateway's probe had no framing byte that a relay could tell from an opening, and the probe did not sign the challenge, while the Agent's challenge gate refuses unsigned challenges.

## Decision

1. **Framing.** A challenge starts with the kind byte `0x01`. An opening starts with `0x02` and is unchanged. An unknown first byte closes the connection with no answer. A version that does not know `0x01` must never take it for a stream opening.
2. **Frame layout.** `0x01 | gateway account (32) | expires (u64 BE) | message length (u16 BE) | message | gateway signature (64)`. The message length is checked before any allocation and is capped at the longest valid message (146 + 64 bytes).
3. **Message.** `nonce (32) | genesis (32) | provider account (32) | lease (u64 BE) | finalized block (u64 BE) | block hash (32) | address length (u16 BE) | address`. The address is 1 to 64 bytes and must match the length exactly.
4. **Signature.** The gateway signs `domain | gateway account | transport key | expires (u64 BE) | message` with Ed25519, where the domain is `openinfra/gateway-challenge-auth/v2\0`. It is distinct from the opening's domain tag, so a signature for one cannot stand for the other.
5. **Expiry.** `expires` must not be in the past and must not be more than 60 seconds ahead of the relay's clock.
6. **Relay check, then Agent check.** The relay checks that the frame names a lease it runs, the gateway that owns the line, the line's genesis and provider, and the host name the line publishes, and checks the gateway's signature itself. Only then does it ask the Agent, which checks the signature again and signs only the fixed structure for a lease it runs now. The relay never holds the Agent's key and never forwards a challenge byte to the container.
7. **Limits.** The frame must arrive within 2 s, the Agent's answer within 3 s. Answers are limited per source prefix, per gateway account and in total, over a one-minute sliding window. A refused challenge spends nothing and does not reach the Agent.

## Consequences

- The gateway's probe changes wire format. Probes from an older gateway are closed by the relay, not answered.
- Go and Rust must share the vectors in `internal/gateway/testdata/gateway-auth-go.json`. The Rust side (`challenge_gate.rs`, the v2 message) is a separate patch.

## Tests required

- Relay: a valid challenge is answered and the container is never checked; wrong address, expired, bad signature, unknown lease and unknown first byte all get no answer; the per-source limit holds.
- Gateway: the probe's frame round-trips and the auth vector is pinned.
- Agent (Rust, separate patch): the answer only for a lease it runs, the same vector.
