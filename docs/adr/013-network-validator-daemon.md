# ADR-013: Network Validator daemon — implementation architecture

## Status

Accepted. Amendment 1 (end of this file, 2026-12-23) moves the Agent's address to a record the
provider signs, kept off chain, and the validator allowlist to finalized chain state. Amendment 2
(2026-12-23) publishes the network's mailbox list in the chain spec.

**Implementation status (post-acceptance):** all five slices from §3 are
now implemented. Slice 5 (round closing/disputes) split across two
binaries by necessity, not by choice: `dispute_round` is directly signed
by the disputing validator's own account (`cmd/networkvalidator dispute`,
alongside slices 1/4's other directly-signed calls), but
`resolve_dispute` is `SuspensionOrigin`-gated (`EnsureRoot` in this
runtime) -- only the Control Plane's own bridge/sudo account can call it,
so it lives in `cmd/controlplane-admin resolve-dispute` instead, sudo-
wrapped the same way provider registration's `EnsureActive` already is.
`dispute_round` is deliberately a manual CLI action, never triggered by
the challenge loop itself (§9's own reasoning: an automated dispute on
every disagreement would just move the trust problem, not solve it). The
pallet's dispute_round also authorizes the scored *provider* to dispute,
not only a committee validator -- that path is real on-chain but not yet
reachable by any tool in this MVP, since a provider has no independent
chain-signing path (AGENTS.md's frozen rule: the Provider Agent never
talks to the chain directly). A future Control-Plane-proxied
`dispute_round_for`, mirroring `register_provider_for`'s already-accepted
delegation pattern, is the natural way to close that gap -- not attempted
here since it wasn't asked for.

## Context

ADR-011 accepted the Network Validator *protocol* (identity, stake, committee
assignment, evidence submission, aggregation, disputes, incentives) and the
pallet that enforces it (`pallet-network-validator`, `blockchain/pallets/
network-validator/`) is real: registration/exit/suspend/reinstate, quorum-
gated evidence submission with self-scoring and duplicate-submission
rejection, trimmed-mean aggregation into `pallet-reputation`, and disputes —
36+ tests, all real chain state, no scaffolding (issue #29 discussion).

What does not exist anywhere in the codebase is the Network Validator
itself: a process that registers a validator identity, discovers which
providers it is assigned to challenge, calls `SolveChallenge` against those
providers' Agents, evaluates the result, and submits `submit_evidence`/
`close_round`. `agent-api`'s `solve_challenge` handler has existed since
before this ADR (compute/storage/availability challenge types) but nothing
calls it. `pallet-network-validator::committee()`/`is_assigned()` are plain
`impl<T: Config> Pallet<T>` helpers, not exposed through a custom Runtime
API — there is no way for an off-chain client to ask the chain "am I
assigned to provider X this round" other than replicating the deterministic
`blake2(parent_hash, provider, round)` selection locally, which is by design
(ADR-011 §1: assignment is public once the block is known, not secret).

ADR-011 explicitly deferred to implementation: "the Control Plane's
validator-allowlist push mechanism to Agents" and, by omission, the daemon's
very existence, language, and deployment shape. This ADR closes those gaps.
It also surfaces and resolves one gap ADR-011 did not address: **how does an
independently operated Network Validator learn a provider's Agent network
endpoint at all?** `pallet-provider-registry::Providers` stores only
`(owner, public_key, status)` — no endpoint. `agent_endpoint` exists only in
the Control Plane's Postgres (from `BeginJoinRequest`), which an independent
third party has no access to today.

## Decision

### 1. Where this lives, and in what language

The daemon is `control-plane/cmd/networkvalidator`, a new Go binary in the
existing `control-plane` module — **not** a new top-level directory or a
Rust crate, for one concrete reason: `internal/blockchainbridge` already
has working, tested SCALE encoding/decoding, extrinsic construction, and
signing (`Registrar.submitSigned`/`signCall`/`finalizedAccountNonce`) built
and proven against this exact runtime across #38/#39/#48/#49/#64/#69/#70.
Rebuilding that in Rust to keep every chain-facing component in one
language would cost real time for zero protocol benefit — the validator is
a chain + gRPC client, not a consensus participant, so it carries none of
the runtime's `no_std`/floats/unchecked-arithmetic constraints that justify
Rust elsewhere in `AGENTS.md`.

This does **not** make the daemon part of "the Control Plane" as an
operator boundary: `cmd/networkvalidator` is independently buildable and
runnable, needs no Postgres/Redis, and authenticates to the chain with its
own operator-supplied key, never the bridge account's. An independent
operator clones the repo (or pulls a released binary) and runs one binary,
same as `agent-cli`.

### 2. Identity

A Network Validator's chain identity is an Ed25519 keypair, PKCS#8 PEM,
loaded the same way `blockchainbridge.NewRegistrarFromPKCS8File` already
loads the Control Plane bridge key. `Registrar` is generalized (it already
was: it's "an Ed25519 account that can sign and submit extrinsics," nothing
CP-specific in its low-level `signCall`/`submitSigned`) with new
validator-lifecycle and evidence methods alongside its existing lease/
provider-registry/resource-market ones. The bridge account and a validator
account are never the same key in any real deployment; nothing in the code
enforces that today beyond operational discipline, matching how nothing
stops a provider's key and the bridge's key from colliding either.

### 3. Sequencing (this ADR scopes all of it; implementation lands in slices)

1. **Identity and lifecycle** (first implementation slice, this issue):
   `register_validator`, `request_exit`, `withdraw_unbonded` as directly
   signed (not sudo-wrapped) extrinsics, plus a `status` command reading
   `Validators`/`ActiveValidatorSet` at the finalized head. Self-contained,
   depends on nothing else in this ADR, directly exercises ADR-011 §1's
   trust boundary ("validators submit their own signed extrinsics, not
   through the bridge") end-to-end for the first time.
2. **Agent endpoint discovery** (blocks step 4): the Control Plane gains a
   new, unauthenticated, read-only, rate-limited HTTP endpoint --
   `GET /api/v1/agent-endpoint/{provider_id}` on the existing dashboard HTTP
   listener (already public/read-only by design; see `internal/dashboard`)
   -- returning `{agent_endpoint, public_key}` for a provider whose
   `provider_id` (the sha256 hash already used everywhere) is given. This is
   not a new trust boundary: the same data already renders in the public
   dashboard's provider list, and `agent_endpoint` was never secret (an
   Agent's mTLS listener rejects any client without a Control-Plane-issued
   or -allowlisted certificate regardless of who knows its address).
   Rate-limited via the existing `internal/ratelimit` package, keyed by
   caller IP, to bound scraping cost -- not an auth boundary.
3. **Validator allowlist push to Agents**: extends the existing heartbeat
   response (`ReportHeartbeatResponse`) with a repeated list of active
   Network Validators' public keys, refreshed every heartbeat (~15s) the
   same way liveness already refreshes. The Agent's mTLS server gains a
   second `ClientCAs` pool entry class: accept a client certificate if it
   chains to the existing Control Plane CA *or* if the client's public key
   (extracted from the cert) is in the most recently pushed validator
   allowlist. A validator's own certificate is self-signed over its Ed25519
   chain key (no separate validator PKI, per ADR-011 §2's explicit
   decision) -- the Agent trusts the *key*, pushed by the Control Plane,
   not a CA chain, for this second client class.
4. **Challenge loop**: poll the finalized head; for each active round tick,
   recompute `committee(provider, round)` locally in Go (replicating the
   pallet's deterministic blake2 selection -- both sides derive the same
   value from public inputs, so no chain call is needed to check
   self-assignment beyond reading `parent_hash`); for each provider this
   validator is assigned to, resolve its endpoint (step 2), call
   `SolveChallenge` over mTLS (step 3) for each in-scope dimension, score
   the result, and call `submit_evidence`. Requires extending
   `SolveChallengeRequest.Type` with `TYPE_NETWORK`/`TYPE_RELIABILITY`
   (ADR-011 §2) -- proto work, its own slice.
5. **Round closing and disputes**: `close_round` once quorum is visible;
   `dispute_round` as an explicit operator CLI action, not automated (a
   validator disputing algorithmically on every disagreement would just
   move the trust problem, not solve it -- disputes stay a deliberate,
   attributable human action for the MVP).

Slices 2-5 are substantial and are **not** part of this ADR's accompanying
implementation PR -- tracked as issue #78, in this priority order, since
each genuinely blocks the next (no endpoint discovery -> no challenge calls
possible; no allowlist push -> every challenge call gets mTLS-rejected by
the Agent).

## Consequences

- `internal/blockchainbridge.Registrar` becomes shared infrastructure for
  two different account roles (CP bridge, Network Validator), not
  CP-bridge-only as its doc comments previously implied -- those comments
  need updating as part of the first slice's PR.
- The dashboard's HTTP listener gains a second, narrower public endpoint
  beyond the existing overview JSON. It carries the same "never secret,
  bounded, rate-limited" properties the existing `/api/v1/overview` and
  `/dashboard/` already have -- not a new trust model, but it is a new
  concrete surface that needs its own tests (bounded provider_id input,
  rate limit enforced, unknown provider returns 404 not 500).
- The Agent's mTLS trust model changes from "exactly one CA, exactly one
  client class" to "one CA plus one dynamically pushed key allowlist,
  two client classes" -- the exact increase in attack surface ADR-011 §
  "Consequences" already flagged and required tests for (unauthorized
  validator rejected, expired allowlist entry rejected).
- Until slices 2-5 land, `pallet-network-validator`'s evidence pipeline has
  no real submitter other than whatever manual/test tooling exists --
  registering as a validator (slice 1) does not yet mean a validator can
  do any scoring. This is an honest, visible gap, not a silent one: the
  daemon's `status` command should say so explicitly rather than imply
  readiness.

## Amendment 1: signed endpoint record and the validator set read from the chain (Accepted 2026-12-23, decided by the coordinator under Florian's delegation for technical ADRs)

The decision: a provider's address stays **off chain**. The provider signs it, mailboxes serve it, and
the chain only says which key may sign. This replaces §3 step 2 (address from the dashboard) as the main
source and §3 step 3 (allowlist pushed by the Control Plane) whenever the Agent has a chain client.

This text was written after the code (main at `aaa08283`) and describes what the code does. Code
comments cite it as "ADR-013 amendment §1" to "§6"; the section numbers below match them. Where the code
does not do what the design or another text says, §9 lists it. The operator's page is
`docs/provider-agent/endpoint-records.md`.

### Why

A validator round must reach a provider with the Control Plane stopped (ADR-043 §2, K6). Before this
amendment it could not: the address came from the Control Plane's dashboard, and the Agent's list of
validators came from the Control Plane's heartbeat and expired after 600 s. The address does not go on
chain either: an on-chain address is public for ever, and many providers run from home (ADR-065).

### §1. Validator set from the chain

- With a chain client (`chain_mode` verify or pull) the finalized `ActiveValidatorSet` is the only list
  of validators the Agent admits. The heartbeat's list is ignored. Without a chain client the heartbeat's
  list is used, with its 600 s expiry, as before.
- The set names identities. The Agent admits each one's present key (ADR-049 Amendment 6), not the
  account it registered under.
- It is read every 30 s and replaces the previous list as a whole. It does not expire. A failed read, a
  read at an older head, or an empty read after a non-empty one keeps the last list and is logged.
- The last list is saved on disk (mode 0600), bound to the chain's genesis, or to the hash of the chain
  spec file while the genesis is not known. A missing, corrupt or foreign copy is logged and not used.

### §2. The record

All integers are big-endian. The Ed25519 signature covers the domain followed by the body.

| Part | Encoding | Rule |
|---|---|---|
| domain (signed, not sent) | `openinfra-endpoint-record-v1\0` | fixed |
| format_version | u32 | 1, any other is refused |
| chain_genesis | 32 bytes | must be this chain's genesis |
| provider_public_key | 32 bytes | the key that signs the record |
| signed_at | u64, unix seconds | at most 60 s ahead of the reader's clock |
| endpoint | u32 length, then bytes | 1 to 256 bytes of printable ASCII (`0x21` to `0x7e`), `host:port`, see §5 |
| ingress_kbps, egress_kbps | u64 each | the provider's own declared bandwidth |
| key_pin | 32 bytes | SHA-256 of the SubjectPublicKeyInfo of the Agent's TLS certificate |
| signature | 64 bytes | Ed25519 |

The whole record is at most 1024 bytes. Trailing bytes are refused. Both implementations check in the
same order (size, layout, version, chain, endpoint characters, signature, time) and are held together by
one committed vector: `agent-core/src/endpoint_record.rs` and `internal/endpointrecord`.

**Order.** Records of one key are ordered by `signed_at` alone. There is no counter: one record with the
highest counter value would have blocked every later one.

**Lifetime.** A record is valid for 86,400 s after `signed_at`. The lifetime is a constant of the format,
not a field, so a provider cannot choose a longer one.

**The key inside the record proves nothing by itself.** `Verify` checks the signature against the key
the record carries. The caller must compare that key with the provider's present key in finalized chain
state, and must check that the provider is Verified or Active.

**The mailbox's store.** Off unless `cmd/mailbox` runs with `--endpoint-records`. The routes are
`PUT` and `GET /endpoint-records/{provider_public_key_hex}`.

- One record per provider key, in memory only, 4096 at most. A full store first drops expired records.
- A PUT is kept only if the record verifies, its key is the one in the path, and that key is the present
  key of a Verified or Active provider. The provider list is read from finalized state every 60 s, never
  per request. It is still used for 5 minutes when reads fail; after that every PUT gets 503.
- A PUT whose `signed_at` is not newer than the held one gets 409. The same bytes again get 204, so an
  Agent can refill a mailbox that restarted.
- A GET returns the held record until it expires, then 404. A missing record gives 404 only once the
  mailbox could accept that key's record for six minutes (`--endpoint-warmup`), and 503 before. That time
  counts from the first good provider-list read that has the key as Verified or Active, and starts again
  after the list went stale. A new provider, a key just rotated to, a key that is not live and a full store
  therefore give 503.
- 30 PUTs per minute per source address (per /64 for IPv6).
- The store does not check the `host:port` form or the address range. Every reader applies §5 itself.

### §3. What the validator does with it

With mailboxes (Amendment 2 says which), every mailbox is asked in parallel under one deadline of 5 s, and
the validator verifies each answer itself. It keeps the newest valid record per provider account and uses
it for 5 minutes before it reads again.

| Situation | What the validator does |
|---|---|
| A valid record is held | dials it |
| The held record has expired and no newer one is found | still dials it: a provider that stops publishing is challenged at its last known address, and no answer there scores zero |
| No record is held, and every counted mailbox answered 404 | asks the dashboard; with `VALIDATOR_DASHBOARD_FALLBACK=off`, scores zero without dialing |
| The provider's own signed record fails §5, and none is held | scores zero, no dial, dashboard not asked |
| No record is held, and a counted mailbox failed or answered anything else | with the fallback off: no score, tried again later. With it on: the dashboard is asked |
| The provider is not Verified or Active on chain | no dial, no score |

- "No record" and "refused" need counted mailboxes of at least two parties (Amendment 2, §B) and no failure among them in that read. A
  mailbox that gave no usable answer for 10 minutes is left out of the count, which never goes below two.
  With one party there is no such verdict, unless the test switch
  `VALIDATOR_SINGLE_MAILBOX_VERDICTS=true` is set.
- A missing record is not scored in the first 10 minutes after the provider became live for this
  validator, or after its key changed (at most once an hour for key changes).
- The fallback is on by default. An address from the dashboard is not signed by the provider and not
  pinned, and it does not count for K6.
- Declared bandwidth is rounded down to whole Mbps. If either direction is then 0, the Network dimension
  is not scored. The declaration is the provider's own, and it is not compared with its market offer.

### §4. The Control Plane's part

None for a provider that publishes and an Agent with a chain client. The heartbeat's validator list and
the dashboard's `agent-endpoint` route stay for deployments without them.

### §5. Address rules

- `host:port`, no scheme, no path. The port is 1 to 65535. The host is an IP literal in canonical text, or
  a DNS name of letter-digit-hyphen labels that is not made only of digits and dots (`127.1` and
  `2130706433` are refused).
- Only public unicast addresses. Refused: private, loopback, link-local, multicast, unspecified, `0.0.0.0/8`,
  `100.64.0.0/10`, `240.0.0.0/4`, unique-local IPv6, IPv4-mapped IPv6, NAT64 `64:ff9b::/96`, 6to4
  `2002::/16` and `::/96`. `VALIDATOR_ALLOW_PRIVATE_ENDPOINTS=true` lifts this for local stacks only.
- A name is resolved once per dial. If any address it gives is refused, the endpoint is refused. The
  connection goes to the first checked address, not to a second lookup.
- The Agent converts its configured `https://host:port` to this form at start and does not start if it
  cannot, when mailboxes are configured. It checks the form, not the range: an Agent with a private address
  starts, publishes it, and is refused by validators.

**§5b. Publisher rules (the Agent).** Off unless there are mailboxes (Amendment 2, §A).

- It signs with its identity key, which is the provider's present key on chain.
- `signed_at` strictly increases, across restarts and clock changes. The last value is saved before a
  record is sent (`<state_path>-endpoint-signed-at`). If the saved value is more than 60 s ahead of the
  clock, nothing new is signed until the clock catches up.
- It signs at start and again when a third of the lifetime remains. In between it sends the same bytes to
  each mailbox every 300 s, or after 30, 60, 120, 240 and then 300 s when a mailbox refuses or is down.
- The address, the bandwidth, the TLS certificate and the identity key are read once, at start. A change
  of any of them takes effect at the next restart, which signs a new record.

### §6. The TLS key pin

- The pin is on the public key, so a renewed certificate for the same key keeps matching.
- The validator compares the pin with the key the Agent presents. On a mismatch it reads the record once
  more and dials once more if the pin changed; then the challenge fails.
- An all-zero pin means "not pinned": it is logged and the dial goes on.
- When the operator gives a CA file for Agents, the certificate must also verify against it. Without one,
  only the pin is checked, and the certificate's issuer and dates are not.
- The pin is not what makes a challenge honest: the answer is signed, and it is checked with the
  provider's key from the chain.

### §7. Key rotation (ADR-049 Amendment 6)

- The provider's account never changes; its signing key does. The mailbox stores and serves by **key**; the
  validator holds records by **account** and looks up the present key in finalized state.
- `rotate-key` needs the Agent stopped. The restarted Agent signs a record with the new key, and
  publishes it once the mailbox has read the new key from the chain (60 s at most between two reads).
- As soon as the validator reads the new key it drops the record held under the old one and asks for the
  new key's record. The 10-minute window of §3 starts again.
- The mailbox refuses new records under the old key at its next list read. It does not delete the one it
  holds, which stays readable until it expires. A reader that asks by the present key never sees it.

### §8. What it protects, and privacy

- A mailbox, or anyone between it and the reader, cannot forge or change a record. They can withhold one,
  delay it, or serve an older one that is still valid. This is why a reader uses at least two mailboxes of
  different operators, and why it keeps the highest `signed_at` it has seen.
- **Transport.** A record is signed, but "no record" is not, and it lowers a provider's score. The Agent and
  the validator therefore reach mailboxes over `https://` (TLS 1.3, Ed25519 certificates, ADR-048), verified
  with a CA file the operator configures, not with the system's authorities. `http://` needs a development
  switch on each side.
- **Privacy.** The record is public: anyone who knows a provider's key can GET it. It is a signed link
  between a key and an address, and **anyone who reads it can keep it for ever**. Expiry stops readers from
  acting on it; it does not erase it or make the signature less verifiable. Someone who polls the mailboxes
  can build a provider's address history. Off chain means that the network does not itself keep that
  history for everyone. It does not make the address secret. A provider that must hide a home address needs
  an address that is not its home's.

### §9. Where code and text differ

Found while writing this amendment, at `aaa08283`. None is corrected here. A seventh, mailboxes
reached over `http://` only, is closed: see "Transport" in §8.

1. **The held record does not survive a validator restart.** The reviewed design kept the last valid
   record on disk. The code keeps it in memory. After a restart, a provider whose record has expired is
   "no record", not "expired": it is scored zero without a dial, or, with the fallback on, reached through
   the dashboard. The rule "the dashboard never replaces a record once held" therefore holds only within one
   run of the process.
2. **No re-signing at the moment the TLS key changes.** The design asks for it and `next_action` has the
   input for it, but the Agent always passes "unchanged", because the served certificate is fixed until a
   restart. The module comment "republished on any change of its endpoint or bandwidth" is true only
   through a restart.
3. **One configured mailbox.** Closed with Amendment 2: the comments and the operator's page now say that
   a single mailbox does not decide alone, unless the test switch is set.
4. **"Refused" does not cover a held record.** If the provider publishes a newer record that fails §5, the
   validator keeps using the older one it holds.
5. **Wrong-key error.** The Rust side reports a key that is not a curve point as `BadKey`, the Go side as
   `ErrBadSignature`. Both refuse the record, and the mailbox answers 403.
6. **Encoding note.** The Rust comment says the endpoint is UTF-8. Both sides accept printable ASCII only.

### Reuse by other readers

Another component that needs a provider's address (a gateway, for example) uses the same record under the
same rules: the key from finalized state, §5 before any dial, and the newest `signed_at`. Continuing to
dial an **expired** record is a rule for scoring, not for traffic: a component that carries a tenant's
traffic treats an expired record as missing. A different statement, such as the address of one lease,
needs its own domain string and its own ADR.

### Alternatives considered

- **The address on chain:** needs no mailbox, and publishes home addresses for ever.
- **A counter for the order:** a single record at the maximum value blocks the key for good.
- **Pinning the certificate:** each renewal would fail challenges until the record is sent again.

## Amendment 2: the network's mailbox list (Accepted 2026-12-23, decided by the coordinator under Florian's delegation for technical ADRs)

The decision: each network publishes **one list of mailboxes in its chain spec file**, and the Agents and
the validators both use it by default. Each entry names the one certificate authority (CA) that may vouch
for that mailbox. The code comes with this text. The operator's page is
`docs/provider-agent/endpoint-records.md`.

### Why

Since #762 a provider with no record is scored zero. Until now each side chose its mailboxes alone:

- An honest provider that published to other mailboxes than those the validators read was scored zero, and
  nothing told it so (RR11).
- One CA file served every mailbox, so the authority of one operator could vouch for the mailbox of
  another, and one party could then give both "no record" answers (HT2).

### §A. The list

It is the `endpointMailboxes` property of the chain spec:

```json
"properties": {
  "endpointMailboxes": [
    { "url": "https://mailbox.example:8443", "operator": "Example", "ca": "-----BEGIN CERTIFICATE-----\n..." }
  ]
}
```

- 1 to 8 entries, each with exactly these three fields. `url` is `https://host[:port][/prefix]` in one
  spelling. `ca` is one certificate of an authority with an Ed25519 key (ADR-048).
- One bad entry refuses the whole list. The Agent and the validator then do not start, also when the operator
  set their own list, since it could not be compared. Both programs run the same accepted and
  refused cases (`control-plane/internal/networkvalidator/testdata/network-mailboxes.json`).
- **Both sides read it from the spec file they were given, never from a node.** The genesis hash does not
  cover the properties, so a node run by someone else could name its own mailboxes. The Agent reads
  `chain_spec_path` and obeys its `chain_spec_sha256` pin. The validator trusts only a file its operator
  installed, `VALIDATOR_CHAIN_SPEC_FILE`, and does not ask even its own node (`system_properties`): it
  cannot tell its own node from a remote one behind the same address.
- Both print the SHA-256 of the list at start, the same value for the same list. `networkvalidator mailboxes
  <file>` checks a file and prints it.
- An Agent that has a chain and an advertised endpoint publishes to **every** entry. This is new: with a
  published list, publication is on without a setting. The Agent says at start that the address is public.
  An empty `advertised_endpoint` opts out, and validators then find no record.
- An operator's own list (`AGENT_ENDPOINT_MAILBOXES`, `VALIDATOR_ENDPOINT_MAILBOXES`) replaces the published
  one, with a warning on both sides. If it has no mailbox in common with the published list, the validator
  logs an error at start and the Agent logs one at start and every hour.

### §B. Which mailboxes count as two

- Each mailbox is verified with its own CA only. There is no common pool.
- "No record" and "refused" need mailboxes of two parties. Two mailboxes are one party if they have the same
  host, a CA key in common, or the same `operator`. The key is compared, not the certificate: a renewed
  certificate for the same key is the same authority. Parties are formed once, on the whole list: a
  mailbox that falls silent still ties the two it links.
- The same rule applies to an operator's own list. It takes one CA file per mailbox, in the same order. A
  single file for all is accepted, and those mailboxes then count as one and give no such verdict.
- Two names and two keys do not prove two operators. Whoever publishes the list vouches for that.

### §C. Changing the list

- **A change means a new spec file and a restart** of the Agent and the validator. Nothing is updated
  while they run. The genesis and the chain do not change, but the file's hash does: an Agent with
  `chain_spec_sha256` needs the new value.
- Order: Agents first, validators after. The old and the new list share entries of at least two parties
  until everyone has moved. Otherwise a healthy provider is "no record" for a validator that moved before it.
- The Agent's saved copy of the validator list is bound to the `id` and `genesis` of the spec file, not to
  the file's hash, so it stays valid when only the properties or the boot nodes change. This also fixes
  Amendment 1 §1 for the light client: the copy was compared with the file's hash before the sync and
  saved under the genesis hash after it, so it was refused at the next start. A copy written by an earlier version is
  refused once and replaced at the next read of the chain.

### Alternatives considered

- **The list on chain, changed by governance:** a change would reach everyone without a new file or a
  restart, and finalized state would protect the list. It needs a runtime change, a pallet and rules for
  admission. It stays a later option, for when mailboxes change often or have many operators. §B would not
  change.
- **`system_properties` of the validator's own node:** see §A.
- **Public certificate authorities:** they do not issue Ed25519 certificates (ADR-048), and any of them
  could vouch for any mailbox.
