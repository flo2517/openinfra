# ADR-065: Peer-to-peer WireGuard mesh between a tenant's leases

## Status

Accepted (by the repository owner, in-session on 2026-12-21: the owner chose *« Accepter tel quel »* on the question *« Acceptes-tu l'ADR-065 pour que je construise le mesh P2P ? »*). This settles the five open questions at the end in the direction the Decision already takes. Delivery follows the slices below; until slice 4 passes, K8 is still reported as not passing. Slice 4 passed on 2026-12-23 (suite 99, CI run 51451725613, head `06c3abbb`): K8 passes, with the limits recorded in `ROADMAP.md` (v4.0).

This is the mesh part of the gate ADR-012 §6 names **ADR-020** ("P2P mesh and DHT discovery"), narrowed by ADR-043 §5. It covers issue #53 and kill-test row K8. It does **not** cover ingress gateways (#54), DNS (#55) or DHT discovery (#56), which stay gated.

**Numbering note.** `065` follows ADR-064, the highest number on `main` when this was written. No open pull request claims it.

## Context

### What K8 and #53 ask for

ADR-043 §2 defines K8 as "two workloads of the same lease reach each other", with no Control Plane or Portal running. #53 asks for peer-to-peer key exchange, a tunnel only where a finalized lease authorizes it, authenticated and replay-resistant key publication, bounded revocation without a central push, and a rollback path.

### What exists today, read from source

- `control-plane/internal/wireguard` runs inside the Control Plane process. Its `Configure` step runs `wg set` with a freshly generated private key and adds, as the only peer, the public key derived from that same private key. It never receives another workload's key.
- Its `AttachNamespace` step calls `openinfra-wireguard-attach`, a helper that this repository does not contain.
- It is disabled unless `WIREGUARD_INTERFACE` is set.

So, from reading the code (not from running it), K8 does not pass today even with the Control Plane up. There is no working mesh to migrate from.

### What "workloads of the same lease" can mean

A lease carries one workload: `pallet-lease::Lease` has one `resource_hash`, and `pallet-scheduling` keys one scheduling record per lease and one lease per workload id. Two workloads of one lease cannot exist. This ADR reads K8 as **two workloads in two leases that the same tenant has put in the same network**, and amends the row's wording accordingly (Decision §1).

### What earlier ADRs already fix

- ADR-010: a peer exists only for a finalized, live lease, is isolated to the workload's network namespace, and disappears when the lease ends.
- ADR-012 §3: no personal data on-chain. §4: every new signed message carries a subject, a sequence or nonce, and a deadline.
- ADR-044 §2: the Agent's chain reads and writes are a closed list. Extending it needs a further ADR, which is this one.
- ADR-045 §4: a provider's IP address is not put on-chain; direct reachability was deferred to this gate.
- ADR-048: no NIST curves. ADR-050: hybrid post-quantum protection for long-lived identities and stored encryption.

## Decision

### 1. A network is a set of leases that the tenant signs into it

A new pallet, `pallet-mesh`, holds membership. A network is identified by `(consumer, network_tag)`, where `network_tag` is 32 bytes the tenant chooses.

| Call | Signer | Condition |
|---|---|---|
| `join_network(lease_id, network_tag)` | tenant | caller is the lease's `consumer`; the lease is live and has at least one delivery locator; it is in no other network; the network has fewer than `MaxNetworkMembers` (16) |
| `leave_network(lease_id)` | tenant | caller is the lease's `consumer` |
| `publish_mesh_key(lease_id, wg_public_key)` | provider | caller is the lease's `provider`; the lease is live and a member; no other member of the network shows this key |

- **Default deny.** A lease in no network has no tunnel. Sharing a consumer is not enough.
- A lease gets a **slot** (0 to 15) when it joins.
- A terminal lease leaves automatically through the existing `OnLeaseTerminal` hook, which removes its slot and key.
- Membership takes a small deposit held from the tenant and released on leave or terminal (ADR-046 §3 pattern).
- The Agent meshes a lease only if it verified that lease's spec as a tenant-signed (ADR-045 v2) commitment. It refuses custodial ones, so that a Portal holding the bridge key cannot join other people's workloads together.

K8 becomes: **two workloads of one tenant network reach each other**.

### 2. One fresh key per lease, the public half on-chain

The Agent generates a new X25519 WireGuard key pair for each lease it joins to the mesh. The private key stays on the provider host in a mode-0600 file, survives an Agent restart, and is destroyed when the lease leaves. The public key is published with `publish_mesh_key`. Rotation is the same call again; the chain keeps only the latest key.

WireGuard names a peer by its key, so within one network the chain refuses a key that another member shows (`KeyAlreadyInNetwork`). The first to publish wins. An Agent whose key was taken makes a new pair and publishes again. A key is free again once its member has replaced it or left.

No central introducer is needed: a peer is authentic if its key is the one the lease's provider signed on-chain, and it is authorized if both leases are in the same network in finalized state.

### 3. Endpoints travel off-chain, encrypted and signed

The provider's address and port are **never** on-chain. Each Agent builds, per peer, a **peer record**:

- signed by the provider key, over: genesis hash, network, sender lease id, recipient lease id, WireGuard public key, sequence, deadline block;
- encrypted to the recipient provider's existing `EncryptionKeys` X-Wing key: the endpoint, and the pre-shared key material of §4.

The record is delivered to the mailboxes already listed for the recipient lease (`DeliveryLocators`, ADR-045 §4). Unlike the spec envelope, which a mailbox deletes at confirmation, the latest record per sender and recipient is kept until the recipient lease ends. The mailbox gains two operations for it, accepted only from the provider of a lease that is a member of the same network. A mailbox can withhold a record. It cannot read the endpoint or forge a record. A recipient rejects a record whose sequence is not greater than the last one accepted, whose deadline has passed, or whose key differs from the on-chain key. A new record is sent on address change and before the deadline.

The advertised address comes from the Agent's configuration. Non-public addresses are refused, as for mailbox locators (#302), except under an explicit development flag.

A new member finds peers from finalized membership alone, so there is no separate bootstrap node.

### 4. Post-quantum protection of tunnel traffic

WireGuard's handshake is X25519 only, so recorded traffic is exposed to a future quantum attacker. Each pair therefore uses WireGuard's pre-shared key slot: the member with the lower slot encapsulates to the other's X-Wing key and puts the ciphertext in its peer record. Both derive the pre-shared key with HKDF, bound to the genesis hash, the network, both lease ids and both WireGuard public keys.

### 5. The Agent owns the tunnels, through a narrow privileged helper

- One WireGuard interface per meshed lease. It is created in the host namespace and moved into the workload's network namespace, so the UDP socket stays on the host and the workload gets no capability, key or socket.
- A small separate binary, `openinfra-mesh-helper`, runs with the needed network privileges and accepts three verbs over a local socket: attach, set peers, detach. The Agent itself gains no privilege. The helper validates that the target container is one the Agent manages.
- Overlay address: `10.254.0.(slot + 1)/27`, unique within the network, with no allocator. Each peer's `AllowedIPs` is exactly its own `/32`, so a peer cannot send as another.
- Ports come from a bounded range the operator opens.

### 6. Reconciliation, revocation and failure

The Agent recomputes the wanted peer set from **finalized** state on every new finalized head, and applies the difference. It never acts on best-block state.

- **Revocation** (leave, terminal lease, key rotation): the peer is removed within one reconciliation of finality, at most 10 seconds after the Agent sees the finalized block.
- **Expiry**: the Agent removes the peer at the lease's `end` block even if no terminal transition has been written.
- **Dispute**: a Disputed lease counts as ended. Its Agent removes the interface and key, and its peers drop it. A dispute never leads back to an active lease.
- **Stale chain view**: if finality is older than ADR-044's `MaxFinalityLag` (20 blocks), the Agent removes all mesh peers and reports `mesh: stale`. Workloads keep running. This bounds how long a revoked peer can stay connected through a cut-off Agent.
- **Unreachable peer**: no handshake within 3 minutes is reported per peer in the Agent's status and logs as unreachable. It is never reported as connected.
- **Stopped Agent**: the helper removes an interface whose peers nobody has set for 2 minutes, so a revocation does not wait for an Agent that is gone.
- **Restart**: interfaces are reconciled from chain state; an interface with no matching live membership is deleted.

### 7. Reachability limit in the first release

There is no relay and no NAT traversal beyond WireGuard's own endpoint roaming and a 25-second persistent keepalive. **At least one provider of each pair must be reachable on its UDP port.** Two providers both behind unreachable NAT do not connect, and this is reported as unreachable. A relay belongs with gateways (#54). The scheduler does not yet filter on reachability.

### 8. Changes to the Agent's chain scope (extends ADR-044 §2)

- Reads, finalized only: `pallet-mesh` membership and keys, `pallet-provider-registry::EncryptionKeys` of peer providers, `pallet-scheduling::DeliveryLocators`.
  Also `Keys.CurrentKey` (ADR-049 Amendment 6), which Amendment 2 adds to this list: the present signing key of this provider and of each peer's provider.
- Writes, signed by the provider key: `publish_mesh_key`, only for leases naming this provider. Fees follow ADR-046.

### 9. Rollout and rollback (ADR-012 §7)

The mesh is off by default on both sides: no lease is meshed unless the tenant calls `join_network`, and no Agent participates without `mesh.enabled`. Rollback is turning the flag off. The Control Plane overlay (`internal/wireguard`) stays in the tree for one release, as #53 requires, then is removed by a separate change.

## Delivery slices

1. `pallet-mesh`, runtime integration, `spec_version` bump.
2. Peer record contract in `protocol/proto`, mailbox operations.
3. Agent: keys, reconciler, mesh helper.
4. `tenantctl` join and leave, E2E suite for K8 across two providers, the K8 row of suite 90.
5. After one release: remove `control-plane/internal/wireguard`.

## Threat model

| Actor | Can | Cannot |
|---|---|---|
| Mailbox operator | withhold or delay peer records; see which leases exchange them and when | read endpoints, forge or alter a record |
| Member provider | read traffic of its own workload; learn the addresses of its peers' providers; go silent | impersonate another member's address; join a network the tenant did not sign it into |
| Outside node | see UDP packets | complete a handshake or learn membership it could not read from the chain |
| Portal or Control Plane | nothing for tenant-signed leases | add, remove or redirect a peer |
| Anyone reading the chain | see which leases share a network, and WireGuard public keys | learn provider addresses from chain state |

The mesh helper protects the host and containers that are not the Agent's; it does not protect a tenant's mesh from a compromised Provider Agent, which holds the keys of the leases it runs and chooses their peers.

Accepted residuals: the network graph is public; tenants' providers learn each other's addresses; the pre-shared key rests on the providers' long-lived X-Wing keys, so it gives post-quantum secrecy but no post-quantum forward secrecy.

## Tests required

Pallet: each refusal in §1, terminal hook, deposit, slot reuse. Agent, one test each for the cases #53 names: establishment, lease expiry mid-session, revocation, a peer advertising a key it does not hold (record key differs from chain), a partitioned peer, and an unauthorized peer. Plus: replayed and expired records, stale-finality teardown, restart reconciliation, non-public endpoint refusal. E2E: two workloads on two providers reach each other with the Control Plane stopped, and stop reaching each other after `leave_network`.

## Alternatives rejected

- **Mesh every lease of one consumer automatically.** No new pallet, but it connects workloads the tenant never asked to connect, and the shared bridge consumer of custodial leases would connect different users.
- **Endpoints on-chain.** Simpler, but publishes and keeps forever the home address of some providers (ADR-012 §3).
- **libp2p or a gossip overlay.** Adds a second transport stack and discovery that K8 does not need; membership is already on-chain.
- **A WireGuard sidecar container per workload** instead of a host helper. No host daemon, but the UDP port must be published when the workload is created and the socket proxy must allow added capabilities.
- **Userspace WireGuard inside the Agent.** Still needs privileges for the interface and the namespace, with more code in the privileged process.

## Consequences

- One new pallet and one new privileged component on the provider host, which needs a security review before it ships.
- The kill test's K8 wording changes (ADR-043 §2) on acceptance, and ADR-012 §6 records that the mesh part of ADR-020 is fulfilled here.
- Providers that want meshed workloads must open a UDP port range.

## Questions settled at acceptance

Each was accepted with the recommended answer.

1. **K8 reading.** Two leases that one tenant signs into a network, rather than "one lease"? Recommended: yes.
2. **Reachability.** Ship without relay or NAT traversal, so one side of each pair needs a reachable UDP port? Recommended: yes.
3. **Addresses.** Keep provider addresses off-chain, encrypted in mailboxes, at the cost of depending on a mailbox to establish a tunnel? Recommended: yes.
4. **Privilege.** Allow a small privileged helper on the provider host? Recommended: yes.
5. **Post-quantum.** Include the X-Wing pre-shared key in the first release? Recommended: yes.

## Amendment 1: bounding what a member can make Agents send

**Status: Accepted 2026-12-22, decided by the coordinator under Florian's delegation** (technical ADRs; money, security, the owner's machine and the project's goal stay the owner's).

**Problem.** An Agent cannot check that the address in a peer record is the sender's. A member provider can name any public address, and each Agent that shares a network with it then sends WireGuard handshake initiations there.

**What changes.**

- An Agent neither advertises nor dials an address that is not public: private, loopback, link-local, carrier-grade NAT, multicast, documentation and reserved ranges, by the same rule as mailbox locators. A declared development network (a setting that is off by default) allows private ranges, never loopback, link-local or group addresses.
- An address that does not answer gets a burst of 30 seconds, another after 2 minutes, a last one after 10 more minutes, and is then abandoned. After abandonment, a newly announced record buys one burst, no sooner than 30 minutes later. The count belongs to the address, whoever names it, on whatever port.
- An Agent dials at most 4 different addresses announced by one provider within an hour, whatever leases that provider holds.
- Two live members that show the same WireGuard key are both left unconfigured, since WireGuard knows a peer by its key. The others are not affected.
- A handshake that comes back from an address clears its count. A connected peer is left to WireGuard's own endpoint tracking.
- A peer record is valid for about one hour (1,200 blocks of 3 seconds) and sent again at half that time. Past its deadline, its address is dialled once per start of the Agent, and not at all 24 hours after the deadline (Amendment 2).

**What remains (accepted in the first release).** A member can still aim the Agents it shares a network with at a third party. Per Agent and target this is about 30 packets (under 6 KB) over 13 minutes, then about 10 packets every 30 minutes for as long as the member keeps sending records. It adds up over Agents: up to 15 in one network, more if the member holds leases in many tenants' networks. These bounds are about addresses announced in records. WireGuard also sends to the source address of a connected peer's last authenticated packet, which the peer chooses: a member able to forge source addresses can have the replies to it, workload traffic included, sent elsewhere.

The bounds are held by the running Agent. They are kept in memory, so a restart starts them again. An Agent that stops leaves the interface as it last set it, and the kernel goes on retrying those addresses until the interface is removed. An Agent must reconcile at least every 15 seconds for the figures above to hold. A pass therefore waits at most 8 seconds for the chain, reads every lease and every member side by side, and takes a source that has not answered as one that cannot be read (§6): the tunnels stay for the outage grace, then every peer is dropped.

**Cost to honest peers.** After an outage longer than 13 minutes, two peers may take about 30 more minutes to reconnect. It is sooner if one of the two Agents restarted, since it starts its counts again and dials.

Since the count belongs to the address, a member can also delay another member's first connection by up to about 30 minutes, by naming that member's real address in its own record before that member joins or returns. It cannot be kept out longer: each burst dials every record that names the address, and its answer clears the count. This is an accepted limit.

## Amendment 2: peer records

**Status: Accepted 2026-12-23, decided by the coordinator under Florian's delegation** (technical ADRs; money, security posture, the owner's machine and the project's goal stay the owner's). The mailbox routes come first; the Agent's side follows.

**The record.** For each other member of its network, the provider of a meshed lease sends one record, `openinfra.mesh.v1.PeerRecord`. A mailbox can read the network, both lease ids, both WireGuard keys, a sequence and a deadline block. The IP address and UDP port, and from the lower slot the encapsulation of the pre-shared key, are sealed to the recipient provider's on-chain X-Wing key and padded to one size. The signature covers the genesis hash, every outer field and the hash of the sealed part.

**Which key signs.** The provider's present key, `Keys.CurrentKey[account]` (ADR-049 Amendment 6), or the account without one. The Agent and the mailbox use it for records and for reads. An accepted record keeps its signer and is dropped when the present key changes. A rotation is among the changes that make the sender send again at once.

**Mailboxes.** `PUT /peer-records/{recipient}/{sender}` and `GET /peer-records/{recipient}`, off unless the mailbox's operator turns them on. They are the ones the recipient lease names on chain (`DeliveryLocators`) and the operator's own, which the Agent reaches as spec delivery does, over http, which is enough for tests. Verified https for the operator's mailboxes is required before a real network: the Agent takes `https://` entries in `chain.mailboxes`, each verified against the bundle in `chain.mailbox_ca_files` alone. A mailbox takes a record only if both leases are members of that network under those keys, its deadline is ahead of the finalized head by at most 1,220 blocks, and its sequence is not above its deadline. It serves a recipient's records to that lease's provider only, over a recent block number. It keeps the latest per sender and recipient, 32 senders per recipient, 8 KiB each and 64 MiB in all, turns away for a minute a source (an IPv4 address or an IPv6 /64) whose signatures it keeps refusing, which means no proxy may sit in front of it, and drops a record when it expires, when its sender's key changes or when the recipient's lease ends. A mailbox can withhold or delay. It cannot read an address, forge a record or add a peer. It does see the address each Agent connects from.

**Order.** A sender's sequence is the greater of its last one plus one and the finalized block. A recipient takes only a greater one, never one above the deadline, and starts again when the sender's present key changes.

**Trust and timing.** Membership, keys, providers and locators are read from finalized state. Nothing pushed by a Control Plane or Portal is used, and the mesh needs `chain.chain_mode: pull`. The exchange runs beside the reconciliation passes: a pass takes what has arrived and never waits on a mailbox. A record taken from an exchange is checked again against the pass's own view (network, both WireGuard keys, the sender's present key), and an exchange still running when a lease leaves writes nothing back for it.

**Expiry.** The deadline governs whether a record is **accepted**; an expired record never is. A record already accepted keeps its peer, its pre-shared key and the endpoint WireGuard holds, until a newer record or until something on chain or in the signer changes: membership, lease end, mesh key, provider key, network. So a mailbox that withholds cannot break a working pair, and revocation never depended on expiry (§6). The recorded address is different: past the deadline it gets one burst of handshakes per start of the Agent, and none from 24 hours (28,800 blocks) after it. A peer connected on such a record is shown as connected on an old record.

**Kept state.** Accepted records, sequence floors and pre-shared keys stay on disk, readable by the Agent's user only, tagged with the genesis and discarded on another chain. A stale finalized view still drops every peer (§6). The pre-shared key used with a peer is the pair's current one, not the one stored with the record.

**Addresses.** An IP literal and a port, no DNS name. The sender advertises and the recipient accepts only a port of 1024 or above and an address that is public by the rule of mailbox locators (Amendment 1), to which 6to4, Teredo and `3fff::/20` are added. An endpoint WireGuard learns from an authenticated handshake is not filtered by these rules (Amendment 1).

**Accepted limits.** No ML-DSA signature, since the chain holds no ML-DSA key for a provider. A read's signature can be replayed against another mailbox for about 100 blocks, which yields sealed bytes and timing only. A member that never publishes is shown as unreachable and is not penalised.
