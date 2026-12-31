#![cfg_attr(not(feature = "std"), no_std)]
// The runtime macro expands once per pallet and passes the default limit of 128.
#![recursion_limit = "256"]

#[cfg(feature = "std")]
include!(concat!(env!("OUT_DIR"), "/wasm_binary.rs"));

extern crate alloc;
use alloc::{vec, vec::Vec};
use polkadot_sdk::frame_support;
use polkadot_sdk::{
    polkadot_sdk_frame::{
        self as frame,
        deps::sp_genesis_builder,
        runtime::{apis, prelude::*},
    },
    *,
};

mod migrations;
#[cfg(any(test, feature = "finality-recovery"))]
mod recovery;
#[cfg(feature = "finality-recovery")]
type RecoveryStep = recovery::ReplaceAuthorities;
#[cfg(not(feature = "finality-recovery"))]
type RecoveryStep = ();
mod signature;
pub use signature::AccountSignature;
// Golden-byte fixtures (issue #276 item 1): the cross-workspace encoding
// contract with `provider-agent/crates/agent-chain` -- test-only, no
// production code path.
#[cfg(test)]
mod golden_fixtures;
#[cfg(test)]
mod metadata_export;

/// The most block authors (Aura) and finality voters (GRANDPA) the chain takes.
pub const MAX_AUTHORITIES: u32 = 16;

/// The block time every block-counted duration below derives from: Aura's
/// slot, twice pallet-timestamp's `MinimumPeriod`. Audit #341: the windows
/// were approved as durations but counted at 6 s a block, so they lasted half
/// as long on this 3 s chain.
pub const BLOCK_TIME_MS: u64 = 3_000;
const _: () = assert!(
    60_000 % BLOCK_TIME_MS == 0,
    "a minute is a whole number of blocks"
);
pub const MINUTES: u32 = (60_000 / BLOCK_TIME_MS) as u32;
pub const HOURS: u32 = 60 * MINUTES;
pub const DAYS: u32 = 24 * HOURS;

#[runtime_version]
pub const VERSION: RuntimeVersion = RuntimeVersion {
    spec_name: alloc::borrow::Cow::Borrowed("openinfra-runtime"),
    impl_name: alloc::borrow::Cow::Borrowed("openinfra-runtime"),
    authoring_version: 1,
    // ADR-032: bumped 3 -> 4 alongside transaction_version below, for
    // ChargeTip's new TxExtension element -- matching this repo's
    // established practice (#37's spec_version-only bump for the
    // manual-sealing -> Aura/GRANDPA move) of bumping spec_version for a
    // consensus/transaction-validity-affecting change, not for every
    // pallet addition (six pallets landed since #37 without a further
    // bump).
    //
    // ADR-038 §4 (issue #50, slice 1a): bumped 4 -> 5 for pallet-resource-market's
    // ResourceOffer schema change (zone + virtualization_capable). Unlike the
    // six no-bump pallet additions above, this change CARRIES an
    // OnRuntimeUpgrade storage migration (SingleBlockMigrations) -- and the
    // executive only runs migrations when runtime_upgraded() sees the
    // version change, so without this bump existing chains would keep
    // old-shape offers that the new runtime can no longer decode.
    // transaction_version is unchanged: the new extrinsics
    // (declare_offer_attributes[_for]) extend the call space, not the
    // SCALE shape of an extrinsic's `extra` field.
    //
    // Issue #234 (PR #248, option A): bumped 5 -> 6. pallet-escrow's
    // metering verification now checks the Agent's shipped off-chain
    // signing layout, which changes (a) the SCALE encoding of the
    // stream_settle/complete_and_payout calls (MeteringSummary gains a
    // workload_id BoundedVec and its period endpoints widen to u64 Unix
    // seconds), (b) EscrowRecord's storage layout (last_period_end
    // u32 -> u64), and (c) the signature-verification logic itself.
    // The Control Plane bridge's exact-match version gate (registrar.go's
    // supportedSpecVersion) exists to refuse a runtime whose encoding it
    // does not speak: without this bump, a bridge built from #248 would
    // pass the gate against an old-runtime node and submit encodings the
    // old runtime decodes with the old field layout (and vice versa).
    // This bump is also the version boundary issue #249's storage_version
    // + migration work hangs on.
    //
    // Issue #255 (branch A1, issue #228 Phase A): bumped 6 -> 7.
    // pallet-scheduling gains confirm_deployed_by_provider (ADR-044 §2's
    // provider-signed deployment confirmation, call_index 4) and the
    // TerminalLeaseBlocks storage (ADR-047 §4's terminal-block
    // registration): #255's working rule bumps spec_version whenever
    // calls or storage change. No OnRuntimeUpgrade migration needed --
    // the new map starts empty and no existing record changes shape.
    // Stacked on #263 (spec 6 / transaction 3): the numbers renumber at
    // integration if the merge order changes.
    //
    // Issue #240 (ADR-047 §1): bumped 7 -> 8 -- renumbered from the 6 -> 7
    // this branch carried before #255/#264 merged, the renumber this PR's
    // body promised. pallet-network-validator now defines rounds itself
    // (`RoundLength` constant, `current_round() = block_number /
    // RoundLength`), and submit_evidence/close_round enforce the round
    // window at dispatch. This is a validation change only -- every
    // extrinsic keeps its exact SCALE call encoding (same pallet/call
    // indices, same argument shapes), so transaction_version stays 4;
    // the bump exists because a daemon that derived rounds against an
    // old runtime (where `round` was an unenforced caller-supplied
    // number) must not be able to pass registrar.go's exact-match gate
    // against the new one, and vice versa -- the same refusal logic that
    // motivated the 5 -> 6 bump. No storage migration: no stored shape
    // changed.
    //
    // Issue #249 (pallet-escrow storage_version + migration gate): bumped
    // 8 -> 9 -- renumbered from the 6 -> 7 this branch carried before
    // #264/#268 merged. #248 widened EscrowRecord.last_period_end u32 ->
    // u64 without a storage-version boundary of its own, so pre-#248
    // records decode unsafely under the new layout --
    // last_streamed_at=Some records corrupt SILENTLY (garbage
    // last_period_end: escrow unsettled forever, premature refund
    // possible). This bump carries pallet-escrow's first
    // #[pallet::storage_version] declaration (1 = the post-#248 layout)
    // and the VersionedMigration<0, 1> gate registered in
    // SingleBlockMigrations below: the executive only runs migrations
    // when runtime_upgraded() sees a version change, so without this
    // bump the gate would never run on an existing chain. The gate is a
    // GATE, not a rewrite: it refuses the upgrade (panics) over pre-#248
    // escrow state instead of guessing a conversion, because the widened
    // field's unit changed (block number -> Unix seconds) and no record
    // carries enough information to convert it faithfully. Chains holding
    // pre-#248 state must be reset (the documented remedy) or
    // hand-migrated before upgrading -- see blockchain/MIGRATION.md.
    // transaction_version stays 4: the gate adds no call-encoding change.
    //
    // Issue #252 (ADR-038 §4 release hook, ADR-047 §4 terminal block):
    // bumped 9 -> 10 -- renumbered from the 8 -> 9 this branch carried
    // before #269 merged, the renumber this PR's body promised.
    // pallet-lease gains the OnLeaseTerminal hook: every transition into
    // a terminal state (Active -> Completed, Active -> Expired, Disputed
    // -> Completed) now writes pallet-resource-market's Committed ledger
    // (saturating release of the scheduling record's committed amounts)
    // and pallet-scheduling's TerminalLeaseBlocks map (first-write-wins
    // terminal-block registration). #255's working rule bumps
    // spec_version whenever calls or storage change; here it is STORAGE
    // BEHAVIOUR that changes -- no call is added or re-encoded
    // (update_lease_state keeps its exact SCALE shape, the transition
    // table is untouched), so transaction_version stays 4. A bridge
    // built against spec 9 expects terminal transitions to leak capacity
    // and to record no terminal block; the gate's exact-match is what
    // refuses that bridge against the new runtime, and vice versa. No
    // storage migration: no stored shape changed (Committed and
    // TerminalLeaseBlocks already exist, they simply gain writers).
    //
    // Issue #285: bumped 10 -> 11 -- #275 changed runtime CODE (DbWeight =
    // RocksDbWeight, and the measured WeightInfo for pallet-scheduling and
    // pallet-lease) but landed under spec 10, leaving main with two
    // different runtime WASMs sharing one spec_version. frame-system's
    // can_set_code (48.0.0, src/lib.rs:2435-2437) refuses any set_code
    // whose spec_version does not strictly increase
    // (SpecVersionNeedsToIncrease), so a chain running the post-#272
    // runtime could never upgrade to the post-#275 one -- the owner's
    // OnChainSchedulingEnabled flag-on that #275 was meant to unblock
    // would have needed a fresh chain instead, and the Go bridge's
    // supportedSpecVersion gate (plus the Agent's version gate) could not
    // tell the two runtimes apart. #255's rule, as restated in #285: bump
    // spec_version on EVERY runtime code change -- calls, storage, weights,
    // DbWeight, constants or logic; two runtimes must never share a
    // spec_version. transaction_version stays 4: no call encoding changed.
    // No storage migration: no stored shape changed.
    //
    // Issue #229 slice 1 (ADR-045, tenant on-chain identity + spec
    // delivery -- ADR-043 §5's Stage 1 gate, kill-test rows K2/K4):
    // bumped 11 -> 12. Renumbered at integration: #285/#294 took 11
    // first (this branch carried 11 before that bump merged, and the
    // owner's review on this PR -- 2026-12-09 -- sets the post-rebase
    // target at main+1 = 12); this bump SUPERSEDES #285's -- 12 > 11,
    // so set_code from either the spec-10 or the spec-11 runtime is
    // accepted. THREE call/storage changes ride together:
    // (a) pallet-provider-registry gains set_encryption_key (call_index
    // 6) and its EncryptionKeys storage map -- ADR-045 §3's dedicated
    // hybrid X-Wing encryption key (ADR-050 §2 stage 0: never
    // X25519-only), a SEPARATE map so no stored record changes shape
    // (no migration; pre-existing providers are simply key-less, which
    // is exactly ADR-045 §3's "not eligible for v2" semantics);
    // (b) pallet-lease gains request_completion (call_index 2) --
    // ADR-045 §5's consumer-signed stop (Active -> Completed through
    // the same terminal arm as update_lease_state);
    // (c) pallet-scheduling's schedule_workload gains the trailing
    // spec_version: u8 argument (ADR-045 §2/§3: the declared
    // commitment version selects the eligibility rule -- v2 requires
    // the chosen provider's encryption key), and pallet-scheduling
    // gains the EncryptionKeySource seam its runtime bridge resolves
    // against (a)'s map. #255's working rule bumps spec_version
    // whenever calls or storage change; all three do. No
    // OnRuntimeUpgrade migration: no existing record changes shape.
    // transaction_version moves alongside (below) for the new call
    // encodings + the re-encoded schedule_workload.
    //
    // Issue #229 slice 2 (ADR-045 §4, mailbox delivery -- the on-chain
    // half of #229's second slice): bumped 12 -> 13. Renumbered at
    // integration if another bump merges first (the branch carried 13
    // before the rebase; main+1 at push time is the target -- the same
    // convention #291's renumber note established). TWO changes ride
    // together, both in pallet-scheduling: (a) schedule_workload gains
    // the trailing `delivery` argument -- ADR-045 §4's bounded mailbox
    // locators (up to two, 128 bytes each) -- and the WorkloadScheduled
    // event carries it (bounded, public-endpoint-only, ADR-012 §3);
    // (b) the new DeliveryLocators storage map (per-lease locators,
    // removed at terminalization through issue #252's hook's new third
    // effect and by abandon_unstarted_lease). #255's working rule bumps
    // spec_version whenever calls or storage change; both do. No
    // OnRuntimeUpgrade migration: no existing record changes shape (the
    // locators are a NEW map, a deliberate choice over a
    // SchedulingRecord field -- the #248/#249 lesson -- and the map
    // starts empty). transaction_version moves alongside (below): the
    // schedule_workload call is RE-ENCODED (a new argument), the
    // 4 -> 5 / 5 -> 6 precedent verbatim.
    //
    // Issue #271 (escrow legacy quarantine replaces the panic-gate):
    // bumped 13 -> 14 -- renumbered per this PR's own coordination
    // clause ("whichever PR merges second renumbers to main+1 and
    // re-syncs the four constants"): #291 (ADR-045 slice 1) landed the
    // 11 -> 12 bump first, #296 (ADR-045 slice 2) landed the 12 -> 13
    // bump second (owner, 2026-12-09), and this PR -- the third to land
    // -- takes 14. #269's EscrowLegacyLayoutGate PANICKED inside
    // on_runtime_upgrade over pre-#248 escrow state -- which does not
    // refuse an upgrade, it HALTS the chain (set_code at block N
    // finalizes; SingleBlockMigrations run at block N+1 under the new
    // code; the panic makes N+1 invalid and every retry re-panics). This
    // bump carries the replacement: the migration quarantines legacy-
    // shaped Escrows entries (raw bytes into pallet-escrow's new
    // LegacyQuarantine map, removed from Escrows -- every settlement path
    // fails EscrowNotFound, the chain keeps producing blocks), pallet-escrow
    // gains the DisputeOrigin-gated release_quarantined_escrow extrinsic
    // (call_index 9) and the LegacyQuarantine storage, and the operator's
    // refusal moved off-chain into the migration's try-runtime pre_upgrade
    // hook (the runtime's new `try-runtime` feature). The bump is
    // load-bearing for the migration exactly as 8 -> 9 was for #249's
    // gate: the executive only runs SingleBlockMigrations when
    // runtime_upgraded() sees a version change.
    //
    // Issue #230 (ADR-046 -- transaction fees and anti-spam, the Stage 1
    // gate ADR-043 §5 names for ADR-044 §7's pull dispatch and ADR-045
    // §7's tenant-signed submission): bumped 14 -> 15. Renumbered at
    // integration per the owner's 2026-12-09 directive: #295 (the escrow
    // legacy quarantine) landed the 13 -> 14 bump first, so this PR --
    // the second to land on top of it -- takes main+1 = 15 (the
    // convention #291's renumber note established). FOUR changes ride
    // together, per #255's rule (a spec_version bump on EVERY runtime
    // code change -- calls, storage, weights, constants or logic):
    // (a) pallet-transaction-payment is WIRED: ChargeTransactionPayment
    //     replaces ADR-032's ChargeTip at the same TxExtension position,
    //     and fees + tips are BURNED (FungibleAdapter<Balances, ()> --
    //     the SDK's `()` OnUnbalanced drops the imbalance; ADR-046 §1:
    //     "They go to no account" -- no treasury, no block authors);
    // (b) CheckEra becomes CheckMortalEra -- the #277 review note's
    //     mortal era (period 64, anchored at the verified finalized
    //     head), Immortal REFUSED: once fees can reap an account (free
    //     balance below the existential deposit), an immortal extrinsic's
    //     replay window after a nonce reset is no longer free;
    // (c) the §3 deposits + §4 bound: pallet-scheduling's schedule_workload
    //     holds SchedulingDeposit (fixed + per-100-bytes delivery part)
    //     under its own HoldReason (the runtime's first tagged holds,
    //     never `reserve`), released at terminalization (the #252 hook's
    //     FOURTH effect, through pallet-lease's OnLeaseTerminal) and
    //     abandonment; PendingLeases caps each consumer at
    //     MaxPendingPerConsumer = 16 unconfirmed leases;
    //     pallet-provider-registry's set_encryption_key holds
    //     EncryptionKeyDeposit (idempotent on rotation; no removal path
    //     exists, so it persists with the state it prices);
    // (d) the §2 duty refunds: confirm_deployed_by_provider,
    //     abandon_unstarted_lease (ADR-044 §2's Phase B failure report --
    //     agent-chain's abandon.rs reuses its release path),
    //     submit_heartbeat (windowed: at most one refund per
    //     HeartbeatRefundInterval), submit_response, submit_proof, and
    //     submit_score return DispatchResultWithPostInfo with Pays::No on
    //     their first success; failures and repeats keep their fee.
    // No OnRuntimeUpgrade migration for THIS bump: no existing record
    // changes shape (the new maps start empty; the hold machinery is
    // pallet-balances'). [Historical note, added by the 16 -> 17 bump
    // below: the runtime has since gained its third registered migration
    // -- ADR-047 §3's challenge-clearing sweep. This line described the
    // 14 -> 15 bump only.]
    //
    // Issue #231 (ADR-047 §2 -- RoundSeed, the validator-challenge slice
    // of Stage 1's last gate): bumped 15 -> 16. pallet-network-validator
    // gains ADR-047 §2's per-round committee seed: a RoundSeed storage
    // map (round -> parent_hash), an on_initialize hook that writes it at
    // the first block of each round and prunes it once the closing window
    // (ROUND_CLOSE_WINDOW_ROUNDS) has passed -- one insert and one removal
    // per round, bounded at ROUND_CLOSE_WINDOW_ROUNDS + 1 entries -- and
    // committee()'s draw folds the seed in,
    // blake2_256((provider, round, nth, RoundSeed[round])), so a round's
    // committee is unpredictable until that round starts (the residual the
    // ADR names: the Aura block author can nudge parent_hash slightly;
    // VRF/commit-reveal is the named follow-up). Rounds with no stored
    // seed -- round 0, whose first block is genesis and never runs
    // on_initialize, and the round in progress when this upgrade lands --
    // keep the pre-§2 draw, which is ADR-047 §7 step 2's "committees
    // change only for rounds that start after the upgrade" made literal.
    // #255's rule bumps spec_version whenever calls, storage, weights,
    // constants or logic change; here STORAGE (a new map) and LOGIC (the
    // hook + the draw) both change. No OnRuntimeUpgrade migration: the new
    // map starts empty, and no existing record changes shape.
    // transaction_version stays 8: no call is added, removed, or
    // re-encoded -- the seed is an internal on_initialize mechanism, and
    // every extrinsic keeps its exact SCALE call encoding (the same
    // argument that kept transaction_version at 4 for #240's
    // validation-only change). The drift tests on both sides (blockchain-
    // bridge's supportedSpecVersion, tenantclient's, and agent-chain's
    // EXPECTED_SPEC_VERSION) move in lockstep.
    //
    // Issue #231 slice 2/6 (ADR-047 §3 -- remove root-issued challenges):
    // bumped 16 -> 17. pallet-availability loses its root-issued
    // challenge mechanism: the `issue_challenge` (call_index 1) and
    // `submit_response` (call_index 2) calls, the `Challenge` struct, the
    // `Challenges`/`PendingChallenges`/`NextChallengeId` storage, the
    // ChallengeIssued/ChallengeValidated events, the seven challenge
    // errors, and the ChallengeOrigin/MaxPendingChallenges/MaxChallenge-
    // Lifetime config items are REMOVED -- validator rounds (ADR-011)
    // are the challenge mechanism, and the provider-signed
    // `submit_response` path only ever answered root-issued challenges
    // (ADR-047 §3: "No caller exists in the codebase, so nothing breaks"
    // -- re-verified at branch time: no Go, Agent, proto, or e2e caller).
    // Call indices 1/2 are a deliberate HOLE, not a renumbering:
    // `submit_proof` keeps call_index 3, and FRAME gives every call
    // variant an explicit `#[codec(index = N)]`, so each surviving
    // call's SCALE encoding is byte-identical to before. The pallet
    // declares storage version 1 and the runtime registers
    // `MigrateValidatorChallenges`, a VersionedMigration<0,1> that clears
    // every Challenges/PendingChallenges/NextChallengeId key by RAW KEY
    // (no value decode -- the struct they would decode through is gone;
    // NextChallengeId is the named minimal extension of the ADR's text:
    // orphaned the moment the calls die, so the sweep purges it too).
    // The bump is load-bearing for the migration exactly as 4 -> 5 was
    // for #218's: the executive only runs SingleBlockMigrations when
    // runtime_upgraded() sees a version change. #255's rule bumps
    // spec_version on EVERY runtime code change; here CALLS, STORAGE,
    // EVENTS, ERRORS, CONFIG and WEIGHTS all change. The five aligned
    // version locations (this literal, registrar.go, the networkvalidator
    // fake chain, agent-chain's verifier.rs, tenantclient's client.go)
    // move in lockstep, and transaction_version moves 8 -> 9 with them
    // -- the call-space change: see its own note below.
    //
    // Issue #231 slice 3/6 (ADR-047 §4 + Amendment 1 + Amendment 2 --
    // settle_provider_reward): bumped 17 -> 18. pallet-rewards gains the
    // permissionless `settle_provider_reward` (call_index 2): every reward
    // input is read from finalized state (the lease, the deploy
    // confirmation, the terminal block, the scheduling record, the escrow,
    // the reputation dimensions) instead of asserted by the root caller,
    // and the points always go to the lease's provider, never to the
    // caller (Amendment 2 §1). pallet-escrow's `EscrowRecord` gains the
    // block-number field `last_period_end_block` (Amendment 2 §2:
    // settle_provider_reward's streaming clip anchor; `last_period_end`
    // keeps its Unix-seconds unit and its overlap-check role, unchanged),
    // written by `complete_and_payout` and `stream_settle` -- a layout
    // change, shipped with the versioned `MigrateEscrowPeriodBlock`
    // (VersionedMigration<1, 2>) behind pallet-escrow's declared storage
    // version bump 1 -> 2: the #218/#271 discipline (bump the version AND
    // register the migration together). #255's rule bumps spec_version on
    // EVERY runtime code change; here CALLS, STORAGE, EVENTS, ERRORS,
    // CONFIG, WEIGHTS and the migration all change. The five aligned
    // version locations (this literal, registrar.go, the networkvalidator
    // fake chain, agent-chain's verifier.rs, tenantclient's client.go)
    // move in lockstep, and transaction_version moves 9 -> 10 with them
    // -- the new call's encoding: see its own note below.
    // spec_version 18 -> 19, transaction_version 10 -> 11 (issue #231,
    // ADR-047 §7 step 4 -- slice 6/6: remove calculate_reward and
    // RewardOrigin). pallet-rewards loses the root-gated calculate_reward
    // (call_index 0) and its RewardCalculated event, and the RewardOrigin
    // config item goes with them. Call index 0 is a deliberate HOLE:
    // claim_reward keeps call_index 1 and settle_provider_reward keeps
    // call_index 2, so every surviving call's SCALE encoding is unchanged.
    // The call REMOVAL still changes the chain's call vocabulary, so
    // transaction_version moves under #255's rule, the same reasoning that
    // moved 8 -> 9 for slice 2's removals. The RewardCalculated variant's
    // removal shifts the later rewards event indices down by one; no Go or
    // Agent code decodes those indices (the bridge reads RewardBalances
    // only). The extrinsic ENVELOPE is unchanged (runtimeExtrinsicVersion
    // stays 4). The agent-chain build constants and registrar.go's
    // supported versions are synced to 19/11 in this same PR.
    // Issue #333 (ADR-049 §1/§8 stage A): bumped 18 -> 20 (19 is PR #354's,
    // ADR-047 slice 6: this change is rebased on it). #255's rule bumps
    // spec_version on EVERY runtime code change; here a PALLET, its
    // calls, storage, events, errors, config and weights are ADDED
    // (pallet-governance at index 21, APPENDED -- no existing index
    // moves). Nothing existing changes behaviour: no origin accepts the
    // new governance origin yet. transaction_version moves 11 -> 12 with
    // it (see below). The five aligned version locations (this literal,
    // registrar.go, the networkvalidator fake chain, agent-chain's
    // verifier.rs, tenantclient's client.go) move in lockstep.
    //
    // Issue #334 (ADR-049 §2/§8 stage B): bumped 20 -> 21. Five origins --
    // SuspensionOrigin, DisputeOrigin, FeeGovernanceOrigin, SlashAppealOrigin,
    // SchedulingModeOrigin -- change from EnsureRoot to
    // EitherOfDiverse<EnsureRoot, EnsureGovernance> (a runtime code/config
    // change; root stays for the one-release rollback window, PauseOrigin
    // stays root-only). No call is added, removed or re-encoded, so
    // transaction_version stays 12. The five aligned version locations move
    // in lockstep.
    // Issue #335 (ADR-049 §3/§8 stage C): bumped 21 -> 22; transaction_version
    // 12 -> 13. pallet-provider-registry gains `activate` (call_index 7, a NEW
    // call encoding), `set_status` splits its origin by edge, and every edge
    // into Active is bond-gated (issue #192). No existing call is re-encoded;
    // the five aligned version locations move in lockstep.
    // Issue #336 (ADR-049 §7/§8 stage D, part 1): bumped 22 -> 23.
    // pallet-sudo's call type becomes the SCALE-identical `SudoCall` newtype
    // that refuses governance-only calls, the base call filter refuses a
    // direct `Sudo::set_key`, and pallet-governance gains `RootCalls` (the
    // named calls a proposal runs as Root). No call is added, removed or
    // re-encoded (SudoCall's bytes equal RuntimeCall's, asserted by a test),
    // so transaction_version stays 13.
    // Issue #337 (ADR-049 §2, slice 1): bumped 23 -> 24; transaction_version
    // 13 -> 14. pallet-resource-market loses `announce_offer_for`,
    // `remove_offer_for` and `declare_offer_attributes_for` (call_index 2, 3
    // and 5, retired) with their root-gated AnnounceOrigin: a call was
    // REMOVED, so the transaction encoding changes. The five aligned version
    // locations move in lockstep.
    // Issue #337 (ADR-049 §2, slice 2): bumped 24 -> 25; transaction_version
    // 14 -> 15. pallet-provider-registry loses `register_provider_for`
    // (call_index 2, retired) with its root-gated RegistrationOrigin: a
    // provider registers itself with `register_provider`. A call was REMOVED,
    // so the transaction encoding changes.
    // Issue #337 (ADR-045 Amendment 2): bumped 25 -> 26; transaction_version
    // 15 -> 16. pallet-lease loses `update_lease_state` (call_index 1,
    // retired) with its root-gated origin, and gains the signed
    // lifecycle: `activate_lease` (3, the provider), `expire_lease` (4,
    // anyone after the deadline), `dispute_lease` (5, the consumer) and
    // `resolve_lease_dispute` (6, governance). A call was removed and four
    // were added, so the transaction encoding changes.
    // Issue #337 (ADR-049 Amendment 3): bumped 26 -> 27. pallet-provider-registry
    // loses `Config::StatusOrigin`: `Registered -> Verified` moves to
    // `VerificationOrigin` (governance or root until 31) and
    // `set_status(Verified -> Active)` is refused for every origin (the
    // provider's own `activate()` is the only way). No call is added,
    // removed or re-encoded, so transaction_version stays 16. Also adds the
    // `fast-governance` Cargo feature (off by default).
    // Audit #341: bumped 27 -> 28. pallet-reputation loses its three
    // extrinsics (submit_score, update_vector, record_availability), so
    // transaction_version moves 16 -> 17. Also: unbonding deactivates a
    // provider, slashes stop at the bond, create_lease refuses the
    // scheduler's id range, and the sudo key loses raw storage writes,
    // supply changes and sudo_as. The block-counted windows are derived from
    // BLOCK_TIME_MS and doubled, so they last the approved durations.
    // Abandoning a lease that already ended no longer releases capacity.
    // ADR-029 Amendment 1: bumped 28 -> 29, transaction_version 17 -> 18.
    // fund_escrow takes usage limits, MeteringSummary gains final_statement
    // and release_payout is added.
    // spec_version 30 -> 31, transaction_version 19 -> 20: ADR-049 Amendment 4
    // (new calls Governance::admit_validator and remove_member). Same step:
    // the migrated gates lose Root (ADR-049 §8), the sudo key dispatches the
    // emergency set only (§7) and secp256k1 signatures are refused (§4).
    // ADR-045 Amendment 7: bumped 31 -> 32, transaction_version 20 -> 21.
    // pallet-scheduling gains cancel_unstarted_lease; no migration.
    // 32 -> 33, transaction_version stays 21: the runtime gains the
    // `finality-recovery` build feature. No call, event or storage changes.
    // ADR-049 Amendment 6 (issue #341): 33 -> 34, transaction_version
    // 21 -> 22. New pallet-keys (index 27), the CheckRetiredKey extension
    // (no bytes on the wire) and register_provider refusing any key but
    // the one the signer acts with. No storage migration.
    // 34 -> 35, transaction_version stays 22: measured weights for
    // resource-market, rewards, availability, provider-slashing and
    // provider-registry. No call, event or storage changes.
    // 35 -> 36, transaction_version 22 -> 23: schedule_replica_group added
    // (ADR-038 Amendments 1 and 2). No storage migration.
    // 36 -> 37, transaction_version 23 -> 24: pallet-mesh at index 22 (ADR-065),
    // three new calls. A lease leaves its network when it ends, is cancelled
    // or is abandoned. No storage migration.
    // 37 -> 38, transaction_version 24 -> 25: five additions in one version.
    // ADR-069: pallet-gateway at index 26, three new calls. InitBondAmount
    // writes the starting bond.
    // ADR-054 slices 2 and 3: declare_offer_gpu is added, ResourceOffer gains
    // the GPU fields (MigrateResourceOfferGpu) and BoundedRequirements gains
    // gpu_count, which re-encodes schedule_workload and schedule_replica_group.
    // ADR-074: pallet-storage at index 23, two new calls.
    // ADR-073: pallet-queue-registry at index 24, three new calls.
    // ADR-076: pallet-epoch at index 25, three new calls.
    // 38 -> 39, transaction_version 25 -> 26: withdrawing an offer keeps what
    // leases hold; validators vote on registered providers only and clear_round
    // is added (ADR-047 Amendment 4); proofs count one by one (ADR-047
    // Amendment 5); a proposal does not outlive a runtime upgrade (ADR-049);
    // a round's score is its median and a round waits for its whole committee
    // while it takes evidence (ADR-011 Amendments 1 and 2);
    // the gateway's update call is added (ADR-069 Amendment 4). No storage
    // migration: governance's RuntimeSince is written by its upgrade hook.
    // 39 -> 40: a metering statement names its chain (ADR-029 Amendment 3). No
    // call, storage or transaction version changes, and no migration.
    // 40 -> 41: governance keeps the results of ended proposals (ADR-049
    // Amendment 7), in new storage. No call changes and no migration.
    // 41 -> 42: submit_proof and its storage are removed, with a migration that
    // clears it (ADR-047 Amendment 6).
    // 42 -> 43: a validator's suspension follows its account (ADR-018
    // Amendment 1), in new storage. No call changes and no migration.
    // 43 -> 44: commitments of the storage nodes, their challenge windows and the
    // validators' service addresses (ADR-080), in new storage. No migration.
    // 44 -> 45: a dispute ruling names the score (ADR-018 Amendment 2), a silent
    // seat counts for the score held (ADR-011 Amendment 3), and an ended lease
    // says why (ADR-045 Amendment 10), in new storage. A lease of create_lease
    // that never started can be closed (ADR-045 Amendment 11). No migration.
    // 45 -> 46, transaction_version stays 29: a ruling that upholds a dispute
    // sets the provider's score and judges a storage challenge round again
    // (ADR-018 Amendment 3). No call, event or storage changes.
    // 46 -> 47, transaction_version stays 29: the weight part of a fee is
    // charged as computed, and an order pays for the candidates it scanned
    // (ADR-046 Amendment 3). No call, event or storage changes.
    // 47 -> 48, transaction_version stays 29: rules corrected after a review of
    // the whole code (ADR-018 Amendment 4, ADR-036 Amendment 2, ADR-038
    // Amendment 3, ADR-045 Amendment 13, ADR-047 Amendment 7), one new error in
    // pallet-scheduling and one in pallet-provider-slashing. An open slash appeal
    // has a deposit, in one new map and under one new hold reason. No call or
    // event changes and no migration.
    // 48 -> 49: pallet-authorities at index 28 (ADR-085), six new calls. It does
    // nothing until governance adopts the present authorities. No migration.
    // 49 -> 50: a deposit for each queue record and the call `remove`, call 3 of
    // pallet-queue-registry (ADR-073 Amendment 4). No migration: a record from
    // before holds none.
    spec_version: 50,
    impl_version: 1,
    apis: RUNTIME_API_VERSIONS,
    // ADR-032: bumped 1 -> 2. transaction_version signals a change to the
    // SCALE-decoded shape of an extrinsic's `extra` field, independent of
    // whether any pallet call/dispatch logic changed -- exactly what
    // appending ChargeTip as TxExtension's tenth element does. This field
    // has never changed since genesis before this: control-plane's
    // TestSupportedTransactionVersionMatchesRuntime (added alongside this
    // change) is this repo's first drift guard for it, closing the same
    // gap issue #123 found for spec_version alone.
    //
    // Issue #234 (PR #248, option A): bumped 2 -> 3. The SCALE-decoded
    // shape of the stream_settle/complete_and_payout calls' argument
    // changed: MeteringSummary gains a workload_id BoundedVec (compact
    // length prefix) and its period endpoints widen from BlockNumber
    // (u32) to u64 -- a transaction-encoding change, independent of
    // dispatch logic. The extrinsic ENVELOPE (TxExtension with ChargeTip,
    // signer/era/signature layout) is unchanged; the bridge's
    // runtimeExtrinsicVersion stays 4.
    //
    // Issue #255 (branch A1, issue #228 Phase A): bumped 3 -> 4. The new
    // extrinsic adds a call encoding to the chain's call space
    // (confirm_deployed_by_provider, call_index 4) -- #255's working rule
    // moves transaction_version when the call encoding changes, and the
    // registrar's exact-match version gate exists precisely to refuse a
    // runtime whose call vocabulary the bridge does not speak, so the
    // constant and registrar.go's supportedTransactionVersion must move
    // in lockstep (the drift tests catch a one-sided bump). The narrower
    // reading in #218's note above -- new calls extend the call space
    // without moving this number -- predates #255's rule; under that
    // rule the call-space change bumps both numbers. The extrinsic
    // ENVELOPE (TxExtension/ChargeTip, signer/era/signature layout) is
    // unchanged, so runtimeExtrinsicVersion stays 4.
    //
    // Issue #229 slice 1 (ADR-045): bumped 4 -> 5. Same #255-rule
    // reasoning as 3 -> 4, three call-encoding changes: two NEW call
    // encodings join the chain's call space (pallet-provider-registry's
    // set_encryption_key, call_index 6; pallet-lease's
    // request_completion, call_index 2) and one EXISTING call is
    // re-encoded (pallet-scheduling's schedule_workload gains the
    // trailing spec_version: u8 argument). The registrar's exact-match
    // gate exists precisely to refuse a runtime whose call vocabulary
    // the bridge does not speak, so registrar.go's
    // supportedTransactionVersion (and the networkvalidator fake chain's
    // values) move in lockstep -- the drift tests catch a one-sided
    // bump. The extrinsic ENVELOPE (TxExtension/ChargeTip,
    // signer/era/signature layout) is unchanged, so the bridge's
    // runtimeExtrinsicVersion stays 4. The agent-chain build constants
    // (EXPECTED_SPEC_VERSION / EXPECTED_TRANSACTION_VERSION, issue
    // #276's drift guard) are synced to 12/5 in this same PR -- the
    // owner's review on this PR directed the sync (the drift test
    // parses this literal; a mismatch fails the Provider Agent job,
    // whose path guard now also fires on blockchain/runtime/ changes).
    //
    // Issue #229 slice 2 (ADR-045 §4): bumped 5 -> 6. Same #255-rule
    // reasoning as 4 -> 5, ONE call-encoding change: pallet-scheduling's
    // schedule_workload is re-encoded -- the trailing `delivery`
    // argument (ADR-045 §4's bounded mailbox locators) joins the call.
    // No NEW call indexes join the chain's call space (the hook's
    // delivery removal is an internal effect, not an extrinsic), so
    // this is the re-encoding half of the rule only. The registrar's
    // exact-match gate exists precisely to refuse a runtime whose call
    // vocabulary the bridge does not speak, so registrar.go's
    // supportedTransactionVersion (and the networkvalidator fake
    // chain's values) move in lockstep -- the drift tests catch a
    // one-sided bump. The extrinsic ENVELOPE (TxExtension/ChargeTip,
    // signer/era/signature layout) is unchanged, so the bridge's
    // runtimeExtrinsicVersion stays 4. The agent-chain build constants
    // (EXPECTED_SPEC_VERSION / EXPECTED_TRANSACTION_VERSION, issue
    // #276's drift guard) are synced to 13/6 in this same PR.
    //
    // Issue #271 (escrow legacy quarantine): bumped 6 -> 7 -- renumbered
    // per this PR's own coordination clause ("whichever PR merges second
    // renumbers to main+1"): #291 landed the 4 -> 5 bump, #296 landed
    // the 5 -> 6 bump, and this PR -- the third to land -- takes 7.
    // pallet-escrow gains a new call -- release_quarantined_escrow
    // (call_index 9), the DisputeOrigin-gated release of a legacy-
    // quarantined escrow's reserved remainder. #255's working rule moves
    // transaction_version when the call encoding changes: the new
    // extrinsic adds a call encoding to the chain's call space (the same
    // reasoning that moved 3 -> 4 for confirm_deployed_by_provider), and
    // the registrar's exact-match gate exists to refuse a runtime whose
    // call vocabulary the bridge does not speak, so the constant and
    // registrar.go's supportedTransactionVersion move in lockstep (the
    // drift tests catch a one-sided bump). The extrinsic ENVELOPE
    // (TxExtension/ChargeTip, signer/era/signature layout) is unchanged,
    // so runtimeExtrinsicVersion stays 4.
    //
    // Issue #230 (ADR-046 §1 + the #277 review note): bumped 7 -> 8 --
    // renumbered at integration per the owner's 2026-12-09 directive
    // (#295 landed the 6 -> 7 bump first; this PR takes main+1 = 8). The
    // extension's IDENTITY changes at the same tuple position:
    // ChargeTransactionPayment replaces ChargeTip -- ADR-046 §1 keeps the
    // tip's WIRE format (one trailing Compact<Balance>, Balance = u64:
    // the same bytes ChargeTip encoded, so Go's signCall and the Agent's
    // codec keep producing the same extra tip bytes), but the extension
    // now CHARGES and BURNS -- exactly what transaction_version exists to
    // signal. And the era every signer may carry changes: CheckMortalEra
    // refuses Immortal, and a mortal era binds the signature payload to
    // its anchor block's hash (the CheckMortality implicit) instead of
    // the genesis an Immortal era's birth block (0) contributed -- the
    // signed payload's shape moves with it. The registrar's exact-match
    // gate exists precisely to refuse a runtime whose transaction shape
    // the bridge does not speak, so registrar.go's
    // supportedTransactionVersion (and the networkvalidator fake chain's
    // values + the agent-chain build constants) move in lockstep -- the
    // drift tests catch a one-sided bump. The extrinsic ENVELOPE format
    // (runtimeExtrinsicVersion = 4: the TxExtension layout's version) is
    // unchanged -- the extension swap kept the wire, and the era is a
    // per-extrinsic VALUE the signer chooses, not a format change.
    //
    // Issue #231 slice 2/6 (ADR-047 §3): bumped 8 -> 9. The call
    // REMOVALS change the chain's call encoding: pallet-availability's
    // call space loses call_index 1 (issue_challenge) and 2
    // (submit_response), so a client still speaking the old vocabulary
    // can send encodings this runtime no longer decodes. #255's working
    // rule moves transaction_version when the call encoding changes --
    // the same reasoning that moved 3 -> 4 for
    // confirm_deployed_by_provider's ADDITION and 6 -> 7 for
    // release_quarantined_escrow's -- and the registrar's exact-match
    // gate exists precisely to refuse a runtime whose call vocabulary the
    // bridge does not speak, so the constant and registrar.go's
    // supportedTransactionVersion move in lockstep (the drift tests catch
    // a one-sided bump). The surviving calls keep their exact indices --
    // submit_heartbeat 0, submit_proof 3; the hole is NOT a renumbering
    // -- so no surviving call's encoding moves. The extrinsic ENVELOPE
    // (runtimeExtrinsicVersion = 4: the TxExtension layout's version) is
    // unchanged. The agent-chain build constants (EXPECTED_SPEC_VERSION /
    // EXPECTED_TRANSACTION_VERSION, issue #276's drift guard) are synced
    // to 17/9 in this same PR.
    //
    // Issue #231 slice 3/6 (ADR-047 §4 + Amendment 2): bumped 9 -> 10.
    // Amendment 2's dependency note left this one conditional --
    // "transaction_version stays as is, unless the slice also changes a
    // call" -- and the ruling is: THIS SLICE ADDS A CALL. Verified at
    // branch time (359f4a0): `settle_provider_reward` existed nowhere in
    // the runtime (only §4's prose named it); slice 3 adds it as
    // pallet-rewards' call_index 2. A new call encoding joins the chain's
    // call space -- the same #255-rule reasoning that moved 3 -> 4 for
    // confirm_deployed_by_provider's ADDITION and 6 -> 7 for
    // release_quarantined_escrow's -- and the registrar's exact-match gate
    // exists precisely to refuse a runtime whose call vocabulary the bridge
    // does not speak, so the constant and registrar.go's
    // supportedTransactionVersion move in lockstep (the drift tests catch
    // a one-sided bump). No EXISTING call is re-encoded: the escrow layout
    // change is storage, not call encoding, and the surviving rewards
    // calls keep indices 0/1. The extrinsic ENVELOPE (runtimeExtrinsicVersion
    // = 4: the TxExtension layout's version) is unchanged. The agent-chain
    // build constants (EXPECTED_SPEC_VERSION / EXPECTED_TRANSACTION_VERSION,
    // issue #276's drift guard) are synced to 18/10 in this same PR.
    //
    // Issue #333 (ADR-049 stage A): bumped 11 -> 12 (11 is PR #354's). The
    // change ADDS calls -- pallet-governance's propose/vote/execute/expire
    // at pallet index 21 -- and the repo's rule (3 -> 4 for
    // confirm_deployed_by_provider, 6 -> 7 for release_quarantined_escrow,
    // 9 -> 10 for settle_provider_reward) moves transaction_version for
    // every new call encoding joining the chain's call space, so the
    // registrar's exact-match gate keeps refusing a runtime whose call
    // vocabulary the bridge does not speak. No EXISTING call is
    // re-encoded. The agent-chain build constants are synced to 20/12 in
    // this same PR.
    // 22 -> 23: schedule_replica_group joins the call space.
    // 23 -> 24: pallet-mesh's three calls (index 22).
    // 24 -> 25: the calls of pallet-storage (index 23), pallet-queue-registry
    // (24), pallet-epoch (25) and pallet-gateway (26), declare_offer_gpu, and
    // gpu_count in both schedule calls.
    // 25 -> 26: network-validator's clear_round and the gateway's update.
    // 26 -> 27: submit_proof leaves the call space. No other call is re-encoded.
    // 27 -> 28: bucket storage's calls 2 to 10 and network-validator's
    // set_service_address.
    // 28 -> 29: network-validator's resolve_dispute takes the corrected score,
    // and pallet-lease's close_unstarted_lease (call 7).
    // 29 -> 30: pallet-authorities' six calls (index 28).
    // 30 -> 31: `queue_registry.remove` (index 24, call 3).
    transaction_version: 31,
    system_version: 1,
};

#[cfg(feature = "std")]
pub fn native_version() -> NativeVersion {
    NativeVersion {
        runtime_version: VERSION,
        can_author_with: Default::default(),
    }
}

/// ADR-046 §1 (issue #230): the MORTAL-ONLY replacement for
/// `frame_system::CheckEra` (`CheckMortality`). The note that named it
/// (PR #277's review, non-blocking, carried by #230): an immortal signed
/// extrinsic can be replayed if the account's nonce ever resets (account
/// reaped and recreated); once #230 introduces fees, an account's free
/// balance can fall below the existential deposit and be reaped, so the
/// immortality guarantee stops being free. This extension keeps
/// `CheckMortality`'s wire format and signing-payload contribution
/// EXACTLY -- same `Era` encoding (Immortal 0x00, Mortal a 2-byte
/// period/phase u16 LE), same `Implicit` (the hash of the era's birth
/// block, which is what binds the signature to a block window), same
/// longevity -- and changes one rule: an Immortal era is refused.
///
/// Refusal happens in `implicit()`, the earliest point the pipeline
/// reaches: an Immortal extrinsic can never build a signing payload, so
/// the pool rejects it and `apply_extrinsic` rejects it -- pre-#230
/// Immortal extrinsics die with this runtime upgrade, which is what
/// closes the replay window (a client-side-only switch to mortal eras
/// would leave every previously signed Immortal extrinsic valid forever).
/// The error is this runtime's first `InvalidTransaction::Custom` code
/// (1 = "immortal era refused"; the standard variants all describe
/// something else -- the signature is not bad, the birth block exists,
/// the call is fine).
///
/// Wire compatibility with `CheckMortality` is deliberate: the extrinsic
/// ENVELOPE's `extra` layout does not move (era ++ nonce ++ tip), only
/// the era VALUE clients are allowed to carry changes -- and the
/// transaction_version bump (below) is what makes a mismatched client
/// refuse instead of silently diverging. Clients sign mortal eras
/// anchored at their verified finalized head (the Agent: `agent-chain`'s
/// codec/submit; the Control Plane bridge: `registrar.go`'s signCall),
/// period 64 blocks -- the review note's example, anchored per its
/// "anchored at the verified finalized head".
#[derive(Encode, Decode, DecodeWithMemTracking, Clone, Eq, PartialEq, TypeInfo)]
#[scale_info(skip_type_params(T))]
pub struct CheckMortalEra<T: frame_system::Config + Send + Sync>(
    pub sp_runtime::generic::Era,
    core::marker::PhantomData<T>,
);

// Manual Debug (the CheckMortality pattern): a derive would attach a
// `T: Debug` bound the runtime's generated Runtime type does not carry.
impl<T: frame_system::Config + Send + Sync> core::fmt::Debug for CheckMortalEra<T> {
    #[cfg(feature = "std")]
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "CheckMortalEra({:?})", self.0)
    }
    #[cfg(not(feature = "std"))]
    fn fmt(&self, _: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        Ok(())
    }
}

impl<T: frame_system::Config + Send + Sync> TransactionExtension<T::RuntimeCall>
    for CheckMortalEra<T>
{
    const IDENTIFIER: &'static str = "CheckMortalEra";
    type Implicit = T::Hash;
    type Pre = ();
    type Val = ();

    fn implicit(&self) -> Result<Self::Implicit, TransactionValidityError> {
        // The one rule this extension adds: mortal only. See the struct
        // doc for why (the #277 review note's replay threat, closed at
        // the earliest pipeline point).
        if self.0.is_immortal() {
            return Err(InvalidTransaction::Custom(1).into());
        }
        // Identical to CheckMortality's implicit: the era's birth block
        // at the current block, whose hash the signature payload binds.
        // A pruned birth block (the era is too old) is AncientBirthBlock,
        // exactly as CheckMortality reports it.
        let current_u64 = <frame_system::Pallet<T>>::block_number().saturated_into::<u64>();
        let n = self
            .0
            .birth(current_u64)
            .saturated_into::<BlockNumberFor<T>>();
        if !<frame_system::BlockHash<T>>::contains_key(n) {
            Err(InvalidTransaction::AncientBirthBlock.into())
        } else {
            Ok(<frame_system::Pallet<T>>::block_hash(n))
        }
    }

    fn weight(&self, _: &T::RuntimeCall) -> Weight {
        // Only the mortal branch is reachable (Immortal never gets here:
        // implicit() refuses it first), so the mortal weight is the whole
        // weight -- frame-system's own measured extension weight for a
        // mortal transaction (the runtime's ExtensionsWeightInfo is the
        // SDK's measured () impl).
        <T::ExtensionsWeightInfo as frame_system::ExtensionsWeightInfo>::check_mortality_mortal_transaction()
    }

    fn validate(
        &self,
        origin: <T::RuntimeCall as sp_runtime::traits::Dispatchable>::RuntimeOrigin,
        _call: &T::RuntimeCall,
        _info: &DispatchInfoOf<T::RuntimeCall>,
        _len: usize,
        _self_implicit: Self::Implicit,
        _inherited_implication: &impl Encode,
        _source: TransactionSource,
    ) -> ValidateResult<Self::Val, T::RuntimeCall> {
        // Identical to CheckMortality's validate: the longevity is the
        // era's remaining window -- the pool's own expiry mechanism, and
        // the replay bound's off-chain half (an expired era's extrinsic
        // leaves the pool by itself).
        let current_u64 = <frame_system::Pallet<T>>::block_number().saturated_into::<u64>();
        let valid_till = self.0.death(current_u64);
        Ok((
            ValidTransaction {
                longevity: valid_till.saturating_sub(current_u64),
                ..Default::default()
            },
            (),
            origin,
        ))
    }

    sp_runtime::impl_tx_ext_default!(T::RuntimeCall; prepare);
}

/// ADR-049 Amendment 6: the key an identity acts with is the statement key it
/// may register: its own account until it rotates, its present key after.
pub struct ActingKeyOnly;
impl pallet_provider_registry::KeyOwnership<interface::AccountId> for ActingKeyOnly {
    fn is_own_key(owner: &interface::AccountId, public_key: &[u8; 32]) -> bool {
        AsRef::<[u8; 32]>::as_ref(&pallet_keys::Pallet::<Runtime>::acting_key(owner)) == public_key
    }
}

parameter_types! {
    /// ADR-049 Amendment 6: burned at each rotation. Provisional until the
    /// owner confirms the amount.
    pub const RotationFee: u64 = 10;
    /// Moved to a new key for the fees of the calls it will sign: an order
    /// withdraws up to 211 units at signing (ADR-046 Amendment 3).
    pub const RotationFloat: u64 = 250;
    /// How far ahead a signed rotation's deadline may be: one hour.
    pub const MaxRotationDeadline: u32 = 60 * MINUTES;
}

pub struct KeyRules;
impl pallet_keys::IdentityRules for KeyRules {
    // `act_as` refuses `sudo`, so a rotated sudo account could not pause.
    fn may_rotate(identity: &interface::AccountId) -> bool {
        pallet_sudo::Key::<Runtime>::get().as_ref() != Some(identity)
    }

    // The list of records only keeps a new key from orphaning its own roles
    // (a present key signs nothing but `act_as` and transfers). A pallet that
    // gives accounts a role extends it.
    fn is_fresh(new_key: &interface::AccountId) -> bool {
        let bytes: [u8; 32] = new_key.clone().into();
        frame_system::Pallet::<Runtime>::account_nonce(new_key) == 0
            && pallet_sudo::Key::<Runtime>::get().as_ref() != Some(new_key)
            && !pallet_provider_registry::Providers::<Runtime>::contains_key(new_key)
            && !pallet_provider_registry::ProviderByKey::<Runtime>::contains_key(bytes)
            && !pallet_network_validator::Validators::<Runtime>::contains_key(new_key)
            && !pallet_governance::Members::<Runtime>::contains_key(new_key)
            && !Authorities::is_operator(new_key)
    }

    fn rotate_statement_key(
        identity: &interface::AccountId,
        outgoing: &interface::AccountId,
        new_key: &interface::AccountId,
        ed25519: bool,
    ) -> frame::deps::sp_runtime::DispatchResult {
        if !pallet_provider_registry::Providers::<Runtime>::contains_key(identity) {
            return Ok(());
        }
        // Statements are verified as Ed25519: another key could never be paid.
        if !ed25519 {
            return Err(pallet_keys::Error::<Runtime>::BadNewKeySignature.into());
        }
        pallet_provider_registry::Pallet::<Runtime>::rotate_public_key(
            identity,
            outgoing.clone().into(),
            new_key.clone().into(),
        )
    }
}

/// What a present key may have `act_as` dispatch: anything but the sudo calls.
/// `act_as` itself is refused by the pallet.
pub struct ActAsCalls;
impl frame_support::traits::Contains<RuntimeCall> for ActAsCalls {
    fn contains(call: &RuntimeCall) -> bool {
        !matches!(call, RuntimeCall::Sudo(_))
    }
}

/// What a present key may sign itself.
pub struct PresentKeyCalls;
impl frame_support::traits::Contains<RuntimeCall> for PresentKeyCalls {
    fn contains(call: &RuntimeCall) -> bool {
        matches!(
            call,
            RuntimeCall::Keys(pallet_keys::Call::act_as { .. })
                | RuntimeCall::Balances(
                    pallet_balances::Call::transfer_allow_death { .. }
                        | pallet_balances::Call::transfer_keep_alive { .. }
                        | pallet_balances::Call::transfer_all { .. }
                )
        )
    }
}

/// Measured by `pallet-scheduling-benchmarks::keys` (steps 10, repeat 20); the
/// worst case of a rotation is a provider's second one. `act_as` adds the
/// weight of the call it carries.
pub struct KeysWeightInfo;
impl pallet_keys::WeightInfo for KeysWeightInfo {
    fn act_as() -> Weight {
        measured(33_500_000, 3_722, 5, 2)
    }

    fn rotate() -> Weight {
        measured(379_000_000, 9_586, 23, 15)
    }

    fn rotate_by_signature() -> Weight {
        measured(425_000_000, 9_586, 23, 15)
    }
}

impl pallet_keys::Config for Runtime {
    type RuntimeCall = RuntimeCall;
    type Currency = Balances;
    type Rules = KeyRules;
    type ActAsCalls = ActAsCalls;
    type PresentKeyCalls = PresentKeyCalls;
    type RotationFee = RotationFee;
    type RotationFloat = RotationFloat;
    type MaxDeadline = MaxRotationDeadline;
    type WeightInfo = KeysWeightInfo;
}

type TxExtension = (
    frame_system::AuthorizeCall<Runtime>,
    frame_system::CheckNonZeroSender<Runtime>,
    frame_system::CheckSpecVersion<Runtime>,
    frame_system::CheckTxVersion<Runtime>,
    frame_system::CheckGenesis<Runtime>,
    // ADR-046/#230: CheckEra's mortal-only replacement -- same tuple
    // position, same wire format, Immortal refused (see CheckMortalEra).
    CheckMortalEra<Runtime>,
    // ADR-049 Amendment 6: refuses what a key rotation retired, before the
    // nonce and the fee. No bytes on the wire.
    pallet_keys::CheckRetiredKey<Runtime>,
    frame_system::CheckNonce<Runtime>,
    frame_system::CheckWeight<Runtime>,
    frame_system::WeightReclaim<Runtime>,
    // ADR-046 §1 (issue #230): ChargeTransactionPayment replaces ADR-032's
    // ChargeTip at the SAME tenth position. The wire format is unchanged
    // (one trailing Compact<Balance> tip, Balance = u64 -- the same bytes
    // ChargeTip encoded); the extension's IDENTITY changes (it now charges
    // and burns), which is what the transaction_version bump signals.
    // Priority keeps working: ChargeTransactionPayment derives priority
    // from tip AND fee (ADR-032 §2's resubmission behaviour preserved).
    pallet_transaction_payment::ChargeTransactionPayment<Runtime>,
);

#[frame_construct_runtime]
mod runtime {
    #[runtime::runtime]
    #[runtime::derive(
        RuntimeCall,
        RuntimeEvent,
        RuntimeError,
        RuntimeOrigin,
        RuntimeFreezeReason,
        RuntimeHoldReason,
        RuntimeSlashReason,
        RuntimeLockId,
        RuntimeTask,
        RuntimeViewFunction
    )]
    pub struct Runtime;

    #[runtime::pallet_index(0)]
    pub type System = frame_system::Pallet<Runtime>;
    #[runtime::pallet_index(1)]
    pub type Timestamp = pallet_timestamp::Pallet<Runtime>;
    #[runtime::pallet_index(2)]
    pub type Sudo = pallet_sudo::Pallet<Runtime>;
    #[runtime::pallet_index(3)]
    pub type Balances = pallet_balances::Pallet<Runtime>;
    #[runtime::pallet_index(4)]
    pub type Aura = pallet_aura::Pallet<Runtime>;
    #[runtime::pallet_index(5)]
    pub type Grandpa = pallet_grandpa::Pallet<Runtime>;
    #[runtime::pallet_index(10)]
    pub type ProviderRegistry = pallet_provider_registry::Pallet<Runtime>;
    #[runtime::pallet_index(11)]
    pub type ResourceMarket = pallet_resource_market::Pallet<Runtime>;
    #[runtime::pallet_index(12)]
    pub type Lease = pallet_openinfra_lease::Pallet<Runtime>;
    #[runtime::pallet_index(13)]
    pub type Reputation = pallet_reputation::Pallet<Runtime>;
    #[runtime::pallet_index(14)]
    pub type Rewards = pallet_openinfra_rewards::Pallet<Runtime>;
    #[runtime::pallet_index(15)]
    pub type Availability = pallet_availability::Pallet<Runtime>;
    #[runtime::pallet_index(16)]
    pub type NetworkValidator = pallet_network_validator::Pallet<Runtime>;
    #[runtime::pallet_index(17)]
    pub type Escrow = pallet_escrow::Pallet<Runtime>;
    #[runtime::pallet_index(18)]
    pub type ProviderSlashing = pallet_provider_slashing::Pallet<Runtime>;
    #[runtime::pallet_index(19)]
    pub type Scheduling = pallet_scheduling::Pallet<Runtime>;
    // ADR-046 §1 (issue #230): the fee pallet. Index 20 -- every existing
    // pallet keeps its index (the Agent's codec and the Go bridge pin
    // Scheduling at 19 and the lease/registry/scheduling maps by name;
    // a new pallet APPENDS, it never renumbers).
    #[runtime::pallet_index(20)]
    pub type TransactionPayment = pallet_transaction_payment::Pallet<Runtime>;
    // ADR-049 §1 / §8 stage A (issue #333): validator-quorum governance.
    // Index 21 -- appended, nothing renumbered. INERT: no origin in this
    // runtime accepts its `Governance` origin yet (stage B wires it).
    #[runtime::pallet_index(21)]
    pub type Governance = pallet_governance::Pallet<Runtime>;
    // ADR-065: membership of the tenant's WireGuard mesh.
    #[runtime::pallet_index(22)]
    pub type Mesh = pallet_mesh::Pallet<Runtime>;
    // ADR-074: the pointer to a tenant's sealed bucket manifest.
    #[runtime::pallet_index(23)]
    pub type BucketStorage = pallet_storage::Pallet<Runtime>;

    // ADR-069: the registry of bonded gateways. It knows no lease and no route.
    #[runtime::pallet_index(26)]
    pub type Gateway = pallet_gateway::Pallet<Runtime>;
    // ADR-073: the commitments-only queue registry. Index 24, the pallet's
    // own RUNTIME_PALLET_INDEX.
    #[runtime::pallet_index(24)]
    pub type QueueRegistry = pallet_queue_registry::Pallet<Runtime>;

    // ADR-076 (#350): on-chain epoch record for fencing replicated volumes and
    // database groups.
    #[runtime::pallet_index(25)]
    pub type Epoch = pallet_epoch::Pallet<Runtime>;
    #[runtime::pallet_index(27)]
    pub type Keys = pallet_keys::Pallet<Runtime>;
    // ADR-085: who runs each authority, and how its keys are replaced.
    #[runtime::pallet_index(28)]
    pub type Authorities = pallet_authorities::Pallet<Runtime>;
}

parameter_types! {
    pub const Version: RuntimeVersion = VERSION;
    pub const MaxCapabilitiesLen: u32 = 256;
    // ADR-038 §4's proposed zone-name bound: matches typical
    // availability-zone name lengths; zone was heartbeat-only until now,
    // so there is no existing on-chain bound to mirror.
    pub const MaxZoneLen: u32 = 64;
    // ADR-054 §3.4: GPU capacity bounds on an offer.
    pub const MaxGpusPerOffer: u8 = 16;
    pub const MaxGpuClassLen: u32 = 32;
    // ADR-054 Q1: the named models chosen by the owner. Keep in step with
    // the Agent's agent-inventory::gpu_class.
    pub const GpuClasses: &'static [&'static [u8]] = &[
        b"nvidia-t4",
        b"nvidia-rtx-4090",
        b"nvidia-a100-80g",
        b"nvidia-h100-80g",
    ];
    // ADR-038 §3's bounded candidate mirror: the proposed 1024, grounded
    // the same way the ADR grounds it (MaxValidators=256's precedent with
    // a deliberate multiple; the dev stack runs 3 providers).
    pub const MaxSchedulableProviders: u32 = 1024;
    // ADR-038 §2's abandon window. The orchestrator's worst-case retry
    // path (DefaultRetryPolicy: MaxAttempts=10, BaseBackoff=5s doubling to
    // MaxBackoff=10min) waits 9 times before giving up on attempt 10
    // (retry() gives up WITHOUT waiting after the final failed attempt):
    // 5+10+20+40+80+160+320+600+600 = 1835s ~= 30.6min. Aura's
    // MinimumPeriod is 1500ms, so 4096 blocks span >= 102min under ANY
    // legal block cadence -- the timeout can never race a legitimate
    // retry path, and abandoned capacity is released within hours instead
    // of persisting forever.
    pub const DeploymentTimeout: u32 = 4096;
    // ADR-045 Amendment 7 (owner decision, 2026-12-22): a tenant who cancels
    // an unstarted lease within about ten minutes of scheduling it loses the
    // base scheduling deposit; later the provider is late and all of it is
    // returned.
    pub const CancelFeeWindow: u32 = 10 * MINUTES;
    pub const MaxLeaseDuration: u32 = 1_000_000;
    pub const DefaultReputation: u32 = 500;
    pub const MaxReputation: u32 = 1_000;
    pub const MaxRewardResourceUnits: u64 = 1_000_000_000;
    pub const MaxRewardDuration: u64 = 10_000_000;
    pub const MinValidatorStake: u64 = 1_000;
    pub const ValidatorUnbondingPeriod: u32 = DAYS; // ~1 day
    pub const MaxValidatorSubmissionsPerRound: u32 = 32;
    // Two seats of five may be silent. Each then counts for the score the
    // provider has (ADR-011 Amendment 3), so three that agree still set it.
    pub const ValidatorMinQuorum: u32 = 3;
    pub const ValidatorTargetCommitteeSize: u32 = 5;
    pub const MaxNetworkValidators: u32 = 256;
    // ADR-047 §1 (issue #240): one validator round is 100 finalized
    // blocks -- the value the Go daemon's DefaultRoundLengthBlocks has
    // always used, which this constant now makes authoritative: the
    // daemon reads it back from runtime metadata instead of keeping its
    // own copy, so `round = block_number / RoundLength` means the same
    // thing on both sides at every block boundary. At this runtime's
    // ~3s block time that is a ~5-minute round.
    pub const ValidatorRoundLength: u64 = if cfg!(feature = "fast-challenges") {
        20
    } else {
        100
    };
    // ~30 minutes to contest a closed round.
    pub const ValidatorDisputeWindow: u32 = 30 * MINUTES;
    // ADR-047 Amendment 3: the bond a dispute reserves, the same order as
    // one upheld dispute's slash.
    pub const ValidatorDisputeBond: u64 = 100;
    pub const ValidatorMaxOpenDisputes: u32 = 3;
    // ADR-047 Amendment 3: how long governance has to rule before the
    // dispute can be rejected by anyone. A full proposal (voting,
    // timelock, execution window) with one voting period to put it forward.
    pub const ValidatorDisputeResolutionPeriod: u32 = 2 * GOVERNANCE_VOTING_PERIOD
        + GOVERNANCE_EXECUTION_DELAY
        + GOVERNANCE_EXECUTION_WINDOW;
    pub const ValidatorPointsPerAcceptedSubmission: u64 = 10;
    // ADR-018 §3: bounded per-incident slash, deliberately a fraction of
    // MinValidatorStake (10%) rather than the whole bond -- repeated
    // upheld disputes compound instead of one governance call being able
    // to destroy a participant's entire stake at once.
    pub const ValidatorSlashAmount: u64 = 100;
    // ADR-029 §4.3: self-service refund window for an uncompleted escrow.
    // ~1 day, same order of magnitude as
    // ValidatorUnbondingPeriod -- long enough that a slow-but-honest relayer
    // still has time to submit completion evidence before a payer reclaims
    // its funds.
    pub const EscrowRefundWindow: u32 = DAYS;
    // ADR-029 §4.4/§7: mirrors ValidatorDisputeWindow -- ~30 minutes to
    // contest a settled escrow.
    pub const EscrowDisputeWindow: u32 = 30 * MINUTES;
    // ADR-029 Amendment 2: the time governance has to rule on a dispute, and
    // the deposit of whoever opens one.
    pub const EscrowDisputeLapse: u32 = 7 * DAYS;
    pub const EscrowDisputeDeposit: u64 = 10;
    // ADR-029 §1/§6: safety cap on a single evidence record's claimed
    // period_end - period_start. Not the
    // expected reporting cadence (that is #20's own, much shorter,
    // metering-interval concern) -- this only bounds how large one
    // complete_and_payout call's claimed period may be.
    //
    // UNITS: SECONDS, stated explicitly. Since issue #234 (PR #248)
    // pallet-escrow compares this bound against the evidence's signed
    // Unix-second period span (the Agent has no block-number concept),
    // so the value is no longer a block count: 86_400 preserves the
    // "~1 day" intent this constant has carried since ADR-029 (the old
    // 14_400 was "~1 day at 6s blocks" -- under #234's unit change that
    // would have silently become 4 hours). The Agent's own
    // MAX_METERING_PERIOD_SECONDS = 3600 (agent-api) remains the
    // strictest constraint in practice; this on-chain bound is
    // deliberately looser, per ADR-029's layering.
    pub const EscrowMaxMeteringPeriod: u64 = 86_400;
    // ADR-029 §4.1/§7: dust threshold, just above ExistentialDeposit --
    // rejects escrows too small to be worth the storage.
    pub const MinEscrowAmount: u64 = 100;
    // ADR-029 §5: bounded per-incident reliability penalty on
    // resolve_dispute's RefundPayer outcome, in basis points (0..=10_000).
    // 10%, the same fraction ValidatorSlashAmount uses of MinValidatorStake
    // -- a repeated upheld dispute compounds rather than one governance
    // call zeroing a provider's reliability score at once.
    pub const EscrowReliabilityPenaltyBps: u16 = 1_000;
    // ADR-030 Sec4: compile-time hard cap on the governed FeeBasisPoints
    // rate -- 2,000 bps (20%). Generous room for governance to adjust the
    // rate for years of plausible commission-style pricing without a
    // runtime upgrade, while hard-blocking any single set_fee_basis_points
    // call from reaching anything close to confiscatory without one.
    pub const EscrowMaxFeeBasisPoints: u16 = 2_000;
    // ADR-036 §3/§1: same order of magnitude as MinValidatorStake -- a
    // placeholder ratio, not a calibrated economic figure (Balance is not
    // pegged to a real-world unit anywhere in this codebase yet).
    pub const MinProviderStake: u64 = 1_000;
    // ADR-036 §1: mirrors ValidatorUnbondingPeriod's own ~1 day -- the same
    // order of magnitude already accepted for the symmetric validator bond.
    pub const ProviderUnbondingPeriod: u32 = DAYS;
    // ADR-036 §3: 5,000 bps (50%), deliberately generous to the provider --
    // pallet-rewards already scales rewards linearly by availability, so
    // slashing is reserved for delivery closer to "not delivering" than
    // "delivering poorly".
    pub const AvailabilityBreachThresholdBps: u16 = 5_000;
    // ADR-036 §3: 8,000 bps (80% of TargetCommitteeSize, i.e. >= 4 of 5 at
    // today's genesis parameters) -- strictly higher than MinQuorum's 60%
    // needed merely to close a round; a slash needs the network's
    // strongest available attestation, not its minimum viable one.
    pub const SlashConfidenceThresholdBps: u16 = 8_000;
    // ADR-036 §3: strictly consecutive round numbers, mirroring MinQuorum
    // = 3 and ADR-018 §5's own forward note that one bad round never
    // slashes over a consecutive-rounds window.
    pub const ProviderBreachRounds: u32 = 3;
    // ADR-036 §3: flat, 15% of MinProviderStake -- deliberately higher
    // than ValidatorSlashAmount's 10% of MinValidatorStake, reflecting
    // that a confirmed availability breach harms a paying tenant directly,
    // while staying well short of a full-bond wipeout on one incident for
    // the same single-key-governance-risk reason ADR-018 §3 gives.
    pub const ProviderSlashAmount: u64 = 150;
    // ADR-036 §3: ~1 day, matching ValidatorUnbondingPeriod's
    // existing magnitude -- long enough for a provider to assemble
    // off-chain counter-evidence for a human-reviewed appeal.
    pub const SlashAppealWindow: u32 = DAYS;
    // ADR-036 Amendment 2: what governance has to answer an appeal, counted
    // from the end of that window. As long as an escrow dispute has.
    pub const SlashAppealResolutionPeriod: u32 = 7 * DAYS;
    // The bond of a round dispute, the other way a provider contests a score.
    pub const SlashAppealDeposit: u64 = ValidatorDisputeBond::get();
    // --- ADR-046 (issue #230): fee, deposit, and anti-spam parameters --
    // ADR-046 §6: "runtime constants set at implementation, chosen so
    // that a normal tenant workflow costs a small fraction of
    // MinProviderStake, and documented in the runtime next to the
    // existing economic constants." Balance = u64, ExistentialDeposit = 1,
    // MinProviderStake = MinValidatorStake = 1_000: the unit is coarse
    // (ADR-046 §6 names redenomination as the public-launch prerequisite),
    // so every parameter here is anchored to the stake, not to a fiat
    // price. Rationale per constant inline.

    /// ADR-046 §3: the fixed part of the per-lease scheduling deposit --
    /// 10 = 1% of MinProviderStake, the per-lease floor. Held (refundable)
    /// from the caller at schedule_workload; released at terminalization,
    /// completion, or abandonment.
    pub const SchedulingDeposit: u64 = 10;
    /// ADR-046 §3: the per-byte part of the scheduling deposit, per 100
    /// bytes of the `delivery` argument's SCALE encoding (ceiling) --
    /// 1 unit per 100 bytes, the same unit price the length fee uses:
    /// one documented price for a byte, whether it costs block space
    /// (fee, burned) or storage (deposit, held). The maximum delivery
    /// (two 128-byte locators + prefix = 257 bytes) adds 3.
    pub const SchedulingDepositPerHundredBytes: u64 = 1;
    /// ADR-065 §1: held from the tenant per lease in a mesh network, the
    /// same per-state floor as the other ADR-046 §3 deposits.
    pub const MeshMembershipDeposit: u64 = 10;
    /// ADR-065 §1. Slot `n` gets `10.254.0.(n + 1)/27` (ADR-065 §5), so this
    /// must not pass the /27's 30 host addresses.
    pub const MaxNetworkMembers: u32 = 16;
    /// ADR-046 §3: `set_encryption_key`'s deposit -- "a small deposit",
    /// 10 = 1% of MinProviderStake, the same per-state floor as the
    /// scheduling fixed part. The key's size is fixed by type (1216
    /// bytes), so a flat deposit prices its permanent state; the ADR
    /// releases it when the key is removed, and no removal path exists
    /// (issue #230's survey: "overwritten on rotation, never removed"),
    /// so it persists with the state until one does.
    pub const EncryptionKeyDeposit: u64 = 10;
    /// ADR-069: the starting gateway bond, decided by the owner on 2026-12-22.
    /// Governance can change it.
    pub const GatewayDefaultBond: u64 = 100;
    /// Endpoint bound in bytes (a `host:port` fits well inside this).
    pub const MaxGatewayEndpointLen: u32 = 128;
    /// ADR-074 §3: held from the tenant per published bucket, the same
    /// per-state floor as the other ADR-046 §3 deposits. The record's size
    /// is bounded by type.
    pub const BucketDeposit: u64 = 10;
    /// ADR-080 §2: held from the tenant per node it commits data with, and
    /// returned with the record. Set by the owner (2026-12-24).
    pub const CommitmentDeposit: u64 = 10;
    /// ADR-080 §2: held from the tenant per entry of a commitment's history,
    /// until the entry is pruned. Set by the owner (2026-12-24).
    pub const CommitmentSpanDeposit: u64 = 3;
    /// ADR-080 §2: a node has a day to accept a proposal.
    pub const CommitmentProposalLifetime: u32 = 28_800;
    /// ADR-080 §2: how long the chain can still tell what a day of storage came
    /// to, and so how long a day can be claimed. Set by the owner (2026-12-24).
    pub const StorageRetentionDays: u64 = if cfg!(feature = "fast-challenges") {
        1
    } else {
        90
    };
    /// ADR-080 §4: a challenge asks at least 13 leaves of 4 KiB per commitment,
    /// so this bounds what one validator asks of a node at 13 MiB.
    pub const MaxCommitmentsPerNode: u32 = 256;
    /// ADR-076 Amendment 1: held from the tenant per epoch record, the same
    /// floor as the other ADR-046 §3 deposits.
    pub const EpochDeposit: u64 = 10;
    /// ADR-046 §4: the per-account bound on unconfirmed scheduled
    /// leases -- the ADR's proposed 16, accepted verbatim ("MaxPending-
    /// PerConsumer starts at 16"). A lease leaves the bound at
    /// confirmation, abandonment, or terminalization.
    pub const MaxPendingPerConsumer: u32 = 16;
    /// Replicas per group (ADR-038 Amendment 1). Raising it takes a runtime
    /// upgrade with `schedule_replica_group` measured again.
    pub const MaxReplicasPerGroup: u32 = 8;
    /// ADR-046 §2: the heartbeat refund window -- at most one refunded
    /// `submit_heartbeat` per 5 blocks. The ADR names the duty and leaves
    /// the window to the implementation; 5 blocks is the on-chain
    /// expression of the system's declared heartbeat cadence
    /// (providerjoin's `defaultHeartbeatInterval` = 15s at the runtime's
    /// ~3s Aura cadence). An honest heartbeat is refunded; spam beating
    /// that cadence pays for every beat inside the window.
    pub const HeartbeatRefundInterval: u32 = 5;
}

#[derive_impl(frame_system::config_preludes::SolochainDefaultConfig)]
impl frame_system::Config for Runtime {
    type Block = Block;
    type Version = Version;
    type AccountData = pallet_balances::AccountData<u64>;
    // ADR-049 §7 (issue #336): the direct `Sudo::set_key` is refused.
    type BaseCallFilter = RuntimeBaseCallFilter;
    // Issue #217: the SDK's zero default (`()`, whose Get<RuntimeDbWeight>
    // is 0/0) made every weight computed through DbWeight compute to zero
    // -- storage-migration weights, FRAME machinery charging DB reads /
    // writes, all of it free. The node's storage backend is RocksDB (the
    // service's kvdb-rocksdb), so the honest wiring is the SDK's own
    // benchmarked RocksDB constants: frame_support's
    // `weights::constants::RocksDbWeight` (read 25_000 ns, write
    // 100_000 ns -- the reference values frame-support ships for the
    // default Substrate backend, the same ones the substrate node's own
    // runtime wires).
    type DbWeight = frame_support::weights::constants::RocksDbWeight;
    // ADR-038 §4's ResourceOffer schema change (zone + virtualization_capable)
    // needs a real OnRuntimeUpgrade migration; the executive runs these on
    // runtime upgrades, which the spec_version bump below triggers. This is
    // the codebase's first registered migration. Issue #249 added the
    // second (a panic-gate over pre-#248 escrow state -- which HALTED the
    // chain instead of refusing the upgrade); issue #271 replaced that gate
    // with a QUARANTINE: pre-#248-shaped Escrows entries move, as raw
    // bytes, into pallet-escrow's LegacyQuarantine and every settlement
    // path fails EscrowNotFound on them -- the chain keeps producing
    // blocks, and the operator's refusal lives off-chain, in the
    // migration's try-runtime pre_upgrade hook. Issue #231 slice 2/6
    // (ADR-047 §3) added the third: a VersionedMigration<0,1> that clears
    // pallet-availability's removed root-issued challenge storage
    // (Challenges/PendingChallenges/NextChallengeId) by RAW KEY -- no
    // value decode, no operator gate (nothing to quarantine: the calls
    // that owned the state are gone, and the bound is structural --
    // <= 33 keys per ever-challenged provider). Issue #231 slice 3/6
    // (ADR-047 Amendment 2 §2) added the fourth: a VersionedMigration<1,2>
    // that backfills `EscrowRecord`'s new `last_period_end_block` field on
    // every existing entry -- from `settled_at` where the escrow is
    // settled and never disputed, `None` otherwise -- behind pallet-
    // escrow's declared storage version 1 -> 2. It MUST stay after
    // `MigrateEscrowStorageVersion` in this tuple: a chain still at
    // version 0 (quarantine incomplete) is correctly read as "not yet"
    // by the 1 -> 2 gate, and the next upgrade runs both in order.
    // ADR-047 Amendment 3 adds `MigrateValidatorRoundSets`
    // (pallet-network-validator 0 -> 1), independent of the others.
    // ADR-049 Amendment 4 adds `MigrateGovernanceMembers`
    // (pallet-governance 0 -> 1).
    type SingleBlockMigrations = (
        migrations::MigrateResourceOfferAttributes,
        // ADR-054 §3.4: after MigrateResourceOfferAttributes (needs version 1).
        migrations::MigrateResourceOfferGpu,
        migrations::MigrateEscrowStorageVersion,
        migrations::MigrateValidatorChallenges,
        // After MigrateValidatorChallenges (needs version 1).
        migrations::MigrateAvailabilityProofs,
        migrations::MigrateEscrowPeriodBlock,
        migrations::MigrateValidatorRoundSets,
        migrations::MigrateGovernanceMembers,
        // ADR-069: the starting gateway bond, if none is stored yet.
        pallet_gateway::migrations::InitBondAmount<Runtime>,
        // Replaces the voters in the emergency runtime only (recovery.rs).
        RecoveryStep,
    );
}

#[derive_impl(pallet_timestamp::config_preludes::TestDefaultConfig)]
impl pallet_timestamp::Config for Runtime {
    type OnTimestampSet = Aura;
    type MinimumPeriod = frame::traits::ConstU64<{ BLOCK_TIME_MS / 2 }>;
}

impl pallet_aura::Config for Runtime {
    type AuthorityId = sp_consensus_aura::sr25519::AuthorityId;
    type DisabledValidators = ();
    type MaxAuthorities = frame::traits::ConstU32<MAX_AUTHORITIES>;
    type AllowMultipleBlocksPerSlot = frame::traits::ConstBool<false>;
    type SlotDuration = pallet_aura::MinimumPeriodTimesTwo<Runtime>;
}

impl pallet_grandpa::Config for Runtime {
    type RuntimeEvent = RuntimeEvent;
    type WeightInfo = ();
    type MaxAuthorities = frame::traits::ConstU32<MAX_AUTHORITIES>;
    type MaxNominators = frame::traits::ConstU32<0>;
    type MaxSetIdSessionEntries = frame::traits::ConstU64<0>;
    type KeyOwnerProof = sp_core::Void;
    type EquivocationReportSystem = ();
}

parameter_types! {
    /// ADR-085: how long an authority's operator waits between two replacements
    /// of its keys: one hour.
    pub const AuthorityReplaceDelay: u32 = 60 * MINUTES;
}

/// An operator signs for itself: the present key of another identity signs
/// nothing but `act_as`, and a retired key signs nothing.
pub struct AuthorityOperators;
impl pallet_authorities::OperatorRules for AuthorityOperators {
    fn may_operate(account: &interface::AccountId) -> bool {
        !pallet_keys::IdentityOfKey::<Runtime>::contains_key(account)
            && !pallet_keys::RetiredKeys::<Runtime>::contains_key(account)
    }
}

/// Measured (`AuthoritiesBench`), with sixteen authorities.
pub struct AuthoritiesWeightInfo;
impl pallet_authorities::WeightInfo for AuthoritiesWeightInfo {
    fn adopt() -> Weight {
        measured(500_000_000, 180_000, 110, 75)
    }

    fn admit() -> Weight {
        measured(250_000_000, 6_000, 12, 6)
    }

    fn remove() -> Weight {
        measured(80_000_000, 6_000, 6, 7)
    }

    fn set_operator() -> Weight {
        measured(80_000_000, 6_000, 8, 5)
    }

    fn replace_keys() -> Weight {
        measured(250_000_000, 6_000, 12, 8)
    }

    fn report_double_vote() -> Weight {
        measured(250_000_000, 6_000, 10, 9)
    }

    fn apply() -> Weight {
        measured(150_000_000, 6_000, 14, 12)
    }
}

impl pallet_authorities::Config for Runtime {
    type AdminOrigin = pallet_governance::EnsureGovernance;
    type Rules = AuthorityOperators;
    type ReplaceDelay = AuthorityReplaceDelay;
    type WeightInfo = AuthoritiesWeightInfo;
}

/// ADR-049 §7: the bounded emergency set, the only calls the sudo key may
/// dispatch with `Root`. Today that is the escrow circuit breaker
/// (`PauseOrigin`). It is an allow-list: a call added to any pallet is
/// refused until it is listed here, which takes an ADR that classifies it as
/// an emergency action.
fn is_emergency_call(call: &RuntimeCall) -> bool {
    matches!(
        call,
        RuntimeCall::Escrow(pallet_escrow::Call::set_paused { .. })
    )
}

/// The calls an executed governance proposal dispatches with `Root`
/// (`pallet_governance::Config::RootCalls`): the runtime upgrade, the sudo key
/// rotation and the escrow circuit breaker (so that a chain without a sudo key
/// can still pause and lift it), which need `Root` and are small enough to be
/// proposed. `set_code`
/// itself is NOT listed -- a runtime blob exceeds `MaxCallSize`; the hash
/// authorisation is the path.
pub struct GovernanceRootCalls;
impl frame_support::traits::Contains<RuntimeCall> for GovernanceRootCalls {
    fn contains(call: &RuntimeCall) -> bool {
        matches!(
            call,
            RuntimeCall::System(
                frame_system::Call::authorize_upgrade { .. }
                    | frame_system::Call::authorize_upgrade_without_checks { .. }
            ) | RuntimeCall::Sudo(pallet_sudo::Call::set_key { .. })
                | RuntimeCall::Escrow(pallet_escrow::Call::set_paused { .. })
        )
    }
}

/// The call type `pallet-sudo` dispatches as `Root`. SCALE-identical to
/// [`RuntimeCall`] (a single-field newtype), so the `Sudo::sudo(call)`
/// encoding is unchanged -- but every call outside the emergency set (see
/// [`is_emergency_call`]) is refused at dispatch with `CallFiltered`
/// (ADR-049 §7).
#[derive(
    Clone,
    PartialEq,
    Eq,
    Debug,
    codec::Encode,
    codec::Decode,
    codec::DecodeWithMemTracking,
    scale_info::TypeInfo,
)]
pub struct SudoCall(RuntimeCall);

impl frame_support::dispatch::GetDispatchInfo for SudoCall {
    fn get_dispatch_info(&self) -> frame_support::dispatch::DispatchInfo {
        self.0.get_dispatch_info()
    }
}

impl frame_support::traits::UnfilteredDispatchable for SudoCall {
    type RuntimeOrigin = RuntimeOrigin;

    fn dispatch_bypass_filter(
        self,
        origin: RuntimeOrigin,
    ) -> frame_support::dispatch::DispatchResultWithPostInfo {
        if !is_emergency_call(&self.0) {
            return Err(frame_system::Error::<Runtime>::CallFiltered.into());
        }
        self.0.dispatch_bypass_filter(origin)
    }
}

/// `frame_system`'s base call filter: the sudo key can no longer call
/// `Sudo::set_key` directly either, nor act as another account through
/// `Sudo::sudo_as` (ADR-049 §7). `Root` dispatches that
/// bypass the filter -- governance's [`GovernanceRootCalls`] -- are
/// unaffected, which is the point.
pub struct RuntimeBaseCallFilter;
impl frame_support::traits::Contains<RuntimeCall> for RuntimeBaseCallFilter {
    fn contains(call: &RuntimeCall) -> bool {
        !matches!(
            call,
            RuntimeCall::Sudo(
                pallet_sudo::Call::set_key { .. } | pallet_sudo::Call::sudo_as { .. }
            )
        )
    }
}

#[derive_impl(pallet_sudo::config_preludes::TestDefaultConfig)]
impl pallet_sudo::Config for Runtime {
    // ADR-049 §7 (issue #336): see `SudoCall`.
    type RuntimeCall = SudoCall;
}

#[derive_impl(pallet_balances::config_preludes::TestDefaultConfig)]
impl pallet_balances::Config for Runtime {
    type ExistentialDeposit = frame::traits::ConstU64<1>;
    type AccountStore = System;
}

// --- ADR-046 §1 (issue #230): the fee conversions ------------------------
//
// Fee = base fee + length fee + weight fee (the pallet's formula), all
// integer-only (AGENTS.md), with a CONSTANT fee multiplier to start
// (`ConstFeeMultiplier` of 1: the end of every block writes it; ADR-046 §1 names the dynamic, congestion-driven
// multiplier as a later change, made only once real load data exists).
//
// The unit is too coarse to price a single extrinsic finely (ADR-046
// §6: with ExistentialDeposit = 1 and stakes of 1_000, the smallest
// meaningful fee is 1 unit), so the weight conversion carries a FIXED
// 1-unit floor: without it, every small extrinsic's weight fee would
// truncate to zero and an unfunded account's extrinsic would validate
// for free -- ADR-046's own required test ("an unfunded account's
// extrinsic is rejected at validation") demands no extrinsic is free.
// The floor is the degree-0 polynomial term; the linear term is 1 unit
// per 1e9 picoseconds of ref_time (~1 ms).

/// ADR-046 §1's WeightToFee: fixed 1 unit + 1 unit per 1e9 ps of
/// ref_time. Used for BOTH the base-fee component (the pallet evaluates
/// WeightToFee at the class's base_extrinsic weight) and the weight
/// component. Saturating polynomial evaluation -- integer-only, no
/// overflow path (the SDK's FeePolynomial saturates every step).
pub struct FeeWeightToFee;

impl frame_support::weights::WeightToFeePolynomial for FeeWeightToFee {
    type Balance = u64;

    fn polynomial() -> frame_support::weights::WeightToFeeCoefficients<u64> {
        use frame_support::weights::WeightToFeeCoefficient;
        // [fixed 1] + [1 per 1e9 ps]
        vec![
            WeightToFeeCoefficient {
                coeff_integer: 1,
                coeff_frac: sp_runtime::Perbill::zero(),
                negative: false,
                degree: 0,
            },
            WeightToFeeCoefficient {
                coeff_integer: 0,
                coeff_frac: sp_runtime::Perbill::from_rational(1u32, 1_000_000_000u32),
                negative: false,
                degree: 1,
            },
        ]
        .into()
    }
}

/// ADR-046 §1's LengthToFee: 1 unit per 100 bytes, pure linear (the
/// pallet evaluates it at Weight(len, 0), so the "weight" input is the
/// extrinsic's length). The same unit price the scheduling deposit's
/// per-byte part uses -- one documented price for a byte.
pub struct FeeLengthToFee;

impl frame_support::weights::WeightToFeePolynomial for FeeLengthToFee {
    type Balance = u64;

    fn polynomial() -> frame_support::weights::WeightToFeeCoefficients<u64> {
        use frame_support::weights::WeightToFeeCoefficient;
        vec![WeightToFeeCoefficient {
            coeff_integer: 0,
            coeff_frac: sp_runtime::Perbill::from_rational(1u32, 100u32),
            negative: false,
            degree: 1,
        }]
        .into()
    }
}

parameter_types! {
    /// ADR-046 §1: the weight part of a fee is charged as computed.
    pub const ConstantFeeMultiplier: pallet_transaction_payment::Multiplier =
        pallet_transaction_payment::Multiplier::from_u32(1);
}

impl pallet_transaction_payment::Config for Runtime {
    type RuntimeEvent = RuntimeEvent;
    // ADR-046 §1: "Fees and tips are burned. They go to no account."
    // The SDK's unbalance handler for `()` DROPS the imbalance
    // (`OnUnbalanced for ()` -- frame-support's default
    // `on_nonzero_unbalanced` is `drop`), which is exactly a burn: the
    // withdrawn fee leaves total issuance and reaches nobody. No
    // treasury, no block author -- Chain Authorities are not economic
    // actors (ADR-012 §1), and the treasury already earns ADR-030's
    // protocol fee.
    type OnChargeTransaction = pallet_transaction_payment::FungibleAdapter<Balances, ()>;
    type WeightToFee = FeeWeightToFee;
    type LengthToFee = FeeLengthToFee;
    // ADR-046 §1: a constant fee multiplier of one. The end of every block
    // writes it, so it needs no migration.
    type FeeMultiplierUpdate =
        pallet_transaction_payment::ConstFeeMultiplier<ConstantFeeMultiplier>;
    // No extrinsic in this runtime is DispatchClass::Operational (every
    // call is Normal; the Aura/GRANDPA inheritables are bare, unsigned,
    // and never reach this extension), so the multiplier is inert. 1 =
    // the neutral value; a future Operational surface re-decides it.
    type OperationalFeeMultiplier = frame::traits::ConstU8<1>;
    // The SDK's own measured charge_transaction_payment weight (the
    // pallet's `()` WeightInfo impl -- frame-omni-bencher figures, not
    // stubs).
    type WeightInfo = ();
}

/// Bridges `pallet-escrow`'s per-payer open-escrow counter into
/// `pallet-provider-registry`'s narrow `EscrowPayerInspector` trait
/// (ADR-036 §5, mirroring `EscrowPayerInspectorBridge` below): `bond_stake`
/// must not succeed for an account that currently has escrow funds locked
/// as `payer`.
pub struct ProviderRegistryEscrowInspectorBridge;
impl pallet_provider_registry::EscrowPayerInspector<interface::AccountId>
    for ProviderRegistryEscrowInspectorBridge
{
    fn has_open_escrow(payer: &interface::AccountId) -> bool {
        pallet_escrow::PayerOpenEscrowCount::<Runtime>::get(payer) > 0
    }
}

/// Bridges `pallet-network-validator`'s registry into
/// `pallet-provider-registry`'s narrow `ValidatorRegistrationInspector`
/// trait (ADR-036 §5, mirroring `EscrowValidatorInspectorBridge` below):
/// `bond_stake` must not succeed for an account that is currently a
/// registered Network Validator, regardless of status.
pub struct ProviderRegistryValidatorInspectorBridge;
impl pallet_provider_registry::ValidatorRegistrationInspector<interface::AccountId>
    for ProviderRegistryValidatorInspectorBridge
{
    fn is_registered(account: &interface::AccountId) -> bool {
        pallet_network_validator::Validators::<Runtime>::contains_key(account)
    }
}

/// Bridges `pallet-provider-slashing`'s pending-slash storage into
/// `pallet-provider-registry`'s narrow `ProviderSlashInspector` trait
/// (ADR-036 §6): `request_unbond`/`withdraw_unbonded` must not succeed
/// while a live pending slash exists for the caller, in any dimension.
pub struct ProviderSlashInspectorBridge;
impl pallet_provider_registry::ProviderSlashInspector<interface::AccountId>
    for ProviderSlashInspectorBridge
{
    fn has_pending_slash(provider: &interface::AccountId) -> bool {
        SCORE_DIMENSIONS.into_iter().any(|dimension| {
            pallet_provider_slashing::PendingSlashes::<Runtime>::contains_key((provider, dimension))
        })
    }
    fn newly_bonded(provider: &interface::AccountId) {
        // The length of a round is a constant above zero: this cannot fail.
        let Ok(round) = NetworkValidator::current_round() else {
            return;
        };
        for dimension in SCORE_DIMENSIONS {
            ProviderSlashing::count_rounds_after(provider, dimension, round);
        }
    }
}

const SCORE_DIMENSIONS: [pallet_provider_slashing::ScoreDimension; 5] = [
    pallet_provider_slashing::ScoreDimension::Compute,
    pallet_provider_slashing::ScoreDimension::Storage,
    pallet_provider_slashing::ScoreDimension::Network,
    pallet_provider_slashing::ScoreDimension::Availability,
    pallet_provider_slashing::ScoreDimension::Reliability,
];

/// Measured (`ProviderRegistryBench`): each call that moves a provider in or
/// out of the scheduling mirror runs against the full list.
pub struct ProviderRegistryWeightInfo;

impl pallet_provider_registry::WeightInfo for ProviderRegistryWeightInfo {
    fn register_provider() -> Weight {
        measured(33_700_000, 3_576, 7, 4)
    }

    fn set_status() -> Weight {
        measured(119_000_000, 36_789, 9, 4)
    }

    fn bond_stake() -> Weight {
        measured(170_000_000, 4_000, 14, 9)
    }

    fn request_unbond() -> Weight {
        measured(129_000_000, 46_496, 12, 5)
    }

    fn withdraw_unbonded() -> Weight {
        measured(76_800_000, 13_668, 11, 4)
    }

    fn set_encryption_key() -> Weight {
        measured(95_300_000, 3_751, 7, 5)
    }

    fn activate() -> Weight {
        measured(120_000_000, 36_789, 9, 4)
    }
}

impl pallet_provider_registry::Config for Runtime {
    type KeyOwnership = ActingKeyOnly;
    // ADR-049 Amendment 3 (issue #337): Registered -> Verified is a
    // governance act (two thirds of the active validators + the timelock).
    // `StatusOrigin` is gone, and with it the Control Plane's root arm on
    // Verified -> Active: the provider activates itself through `activate`
    // and `set_status` refuses that edge for every origin.
    type VerificationOrigin = pallet_governance::EnsureGovernance;
    // ADR-049 stage C: Active -> Suspended, Suspended -> Active, -> Removed
    // go to governance (root stays one release, the rollback arm).
    type AdjudicationOrigin = pallet_governance::EnsureGovernance;
    // ADR-038 §3: status changes that can toggle Active notify the
    // scheduling mirror (the pallet answers its own seam's notifications).
    type SchedulableMirror = Scheduling;
    // ADR-036 §1: reuses pallet_balances, the same ReservableCurrency
    // already backing Network Validator stake and escrow `payer`
    // reservations -- no new asset pallet.
    type Currency = Balances;
    // ADR-046 §3 (issue #230): the encryption-key deposit's tagged hold.
    type RuntimeHoldReason = RuntimeHoldReason;
    type EncryptionKeyDeposit = EncryptionKeyDeposit;
    type EscrowInspector = ProviderRegistryEscrowInspectorBridge;
    type ValidatorInspector = ProviderRegistryValidatorInspectorBridge;
    type SlashInspector = ProviderSlashInspectorBridge;
    type MinStake = MinProviderStake;
    type UnbondingPeriod = ProviderUnbondingPeriod;
    type WeightInfo = ProviderRegistryWeightInfo;
}

/// Measured (`MarketBench`): an offer change that joins or leaves a full
/// scheduling mirror.
pub struct ResourceMarketWeightInfo;
impl pallet_resource_market::WeightInfo for ResourceMarketWeightInfo {
    fn announce_offer() -> Weight {
        measured(116_000_000, 37_103, 8, 4)
    }

    fn remove_offer() -> Weight {
        measured(97_400_000, 33_299, 7, 4)
    }

    fn declare_offer_attributes() -> Weight {
        measured(30_900_000, 4_093, 5, 3)
    }

    fn declare_offer_gpu() -> Weight {
        measured(29_200_000, 4_093, 5, 3)
    }
}

impl pallet_resource_market::Config for Runtime {
    type ProviderRegistry = ProviderRegistry;
    // ADR-049 §2 (issue #337): AnnounceOrigin and the three `_for` calls it
    // gated are gone; a provider publishes its own offer.
    type MaxCapabilitiesLen = MaxCapabilitiesLen;
    type MaxZoneLen = MaxZoneLen;
    type MaxGpusPerOffer = MaxGpusPerOffer;
    type MaxGpuClassLen = MaxGpuClassLen;
    type GpuClasses = GpuClasses;
    // ADR-038 §3: every announce/remove notifies the scheduling mirror.
    type SchedulableMirror = Scheduling;
    type WeightInfo = ResourceMarketWeightInfo;
}

// --- ADR-038: pallet-scheduling's bridges -------------------------------
// The runtime owns every cross-pallet wiring (the established direction:
// LeaseExistsBridge, RegisteredProviderInspector, the registry's inspector
// bridges). The pallets hold no compile dependency on each other's
// scheduling surface; these five structs are the seams pallet-scheduling's
// narrow traits resolve to.

/// Eligibility is `ProviderStatus::Active` (ADR-038 §1) -- read straight
/// from the registry's storage, the same fact pallet-lease's
/// ActiveProviderLookup already gates on.
pub struct SchedulingEligibilityBridge;
impl pallet_scheduling::EligibilitySource<interface::AccountId> for SchedulingEligibilityBridge {
    fn is_active(provider: &interface::AccountId) -> bool {
        pallet_provider_registry::Providers::<Runtime>::get(provider)
            .is_some_and(|record| record.status == pallet_provider_registry::ProviderStatus::Active)
    }
}

/// ADR-045 §3's v2 eligibility fact (issue #229 slice 1): whether the
/// provider published a hybrid encryption key through
/// pallet-provider-registry's set_encryption_key. Read straight from the
/// registry's EncryptionKeys map -- the same narrow-bridge direction
/// every other scheduling seam uses. Absence = not eligible for v2;
/// pallet-scheduling consults this ONLY for SPEC_VERSION_V2 requests.
pub struct SchedulingEncryptionKeyBridge;
impl pallet_scheduling::EncryptionKeySource<interface::AccountId>
    for SchedulingEncryptionKeyBridge
{
    fn has_encryption_key(provider: &interface::AccountId) -> bool {
        pallet_provider_registry::EncryptionKeys::<Runtime>::contains_key(provider)
    }
}

/// ADR-038 §4's candidate facts: the offer's declared zone and VM
/// capability plus the AVAILABLE capacity -- Offers minus Committed, a
/// checked subtraction performed fresh per scan (never cached, never a
/// wrapped number: a provider whose commitments exceed a shrunk offer has
/// negative availability and is simply not a candidate until releases
/// restore it).
pub struct SchedulingCandidateBridge;
impl pallet_scheduling::CandidateSource<interface::AccountId> for SchedulingCandidateBridge {
    fn candidate_info(provider: &interface::AccountId) -> Option<(Vec<u8>, bool, u32, u64, u64)> {
        let offer = pallet_resource_market::Offers::<Runtime>::get(provider)?;
        let committed = pallet_resource_market::Committed::<Runtime>::get(provider);
        Some((
            offer.zone.to_vec(),
            offer.virtualization_capable,
            offer.cpu.checked_sub(committed.cpu)?,
            offer.ram.checked_sub(committed.ram)?,
            offer.storage.checked_sub(committed.storage)?,
        ))
    }
    fn has_offer(provider: &interface::AccountId) -> bool {
        pallet_resource_market::Offers::<Runtime>::contains_key(provider)
    }
    fn available_gpus(provider: &interface::AccountId) -> u8 {
        pallet_resource_market::Offers::<Runtime>::get(provider).map_or(0, |offer| {
            offer
                .gpu_count
                .saturating_sub(pallet_resource_market::CommittedGpus::<Runtime>::get(
                    provider,
                ))
        })
    }
}

/// ADR-038 §4's ledger entry points, forwarded to pallet-resource-market's
/// internal (non-extrinsic) reserve/release.
pub struct SchedulingCapacityBridge;
impl pallet_scheduling::CapacityLedger<interface::AccountId> for SchedulingCapacityBridge {
    fn reserve_gpus(
        provider: &interface::AccountId,
        count: u8,
    ) -> frame_support::dispatch::DispatchResult {
        pallet_resource_market::Pallet::<Runtime>::reserve_gpus(provider, count)
    }
    fn release_gpus(provider: &interface::AccountId, count: u8) {
        pallet_resource_market::Pallet::<Runtime>::release_gpus(provider, count)
    }
    fn reserve(
        provider: &interface::AccountId,
        cpu: u32,
        ram: u64,
        storage: u64,
    ) -> frame_support::dispatch::DispatchResult {
        pallet_resource_market::Pallet::<Runtime>::reserve_capacity(
            provider,
            &pallet_resource_market::CapacityCommitment { cpu, ram, storage },
        )
    }
    fn release(provider: &interface::AccountId, cpu: u32, ram: u64, storage: u64) {
        pallet_resource_market::Pallet::<Runtime>::release_capacity(
            provider,
            &pallet_resource_market::CapacityCommitment { cpu, ram, storage },
        )
    }
}

/// The reputation seam: the on-chain vector in rank.go's dimension order
/// ([compute, storage, network, availability, reliability]; the pallet's
/// `global` field is the unweighted fold, which scheduling recomputes
/// itself via globalBps), plus the MaxReputation/DefaultReputation pair
/// rank.go already keeps in sync by hand.
pub struct SchedulingReputationBridge;
impl pallet_scheduling::ReputationSource<interface::AccountId> for SchedulingReputationBridge {
    fn reputation_vector(provider: &interface::AccountId) -> Option<[u32; 5]> {
        pallet_reputation::ReputationVectors::<Runtime>::get(provider).map(|v| {
            [
                v.compute,
                v.storage,
                v.network,
                v.availability,
                v.reliability,
            ]
        })
    }
    fn max_score() -> u32 {
        MaxReputation::get()
    }
    fn default_score() -> u32 {
        DefaultReputation::get()
    }
}

/// The lease seam: pallet-lease's internal, non-extrinsic creation entry
/// point (ADR-038 §2 -- pallet-lease remains the only writer of Leases)
/// plus the existence probe the bounded lease-id allocator skips on.
pub struct SchedulingLeaseBridge;
impl pallet_scheduling::LeaseCreator<interface::AccountId, BlockNumberFor<Runtime>>
    for SchedulingLeaseBridge
{
    fn create_lease(
        consumer: interface::AccountId,
        lease_id: u64,
        provider: interface::AccountId,
        resource_hash: [u8; 32],
        duration: BlockNumberFor<Runtime>,
    ) -> frame_support::dispatch::DispatchResult {
        pallet_openinfra_lease::Pallet::<Runtime>::create_lease_internal(
            consumer,
            lease_id,
            provider,
            resource_hash,
            duration,
        )
    }
    fn lease_exists(lease_id: u64) -> bool {
        pallet_openinfra_lease::Leases::<Runtime>::contains_key(lease_id)
    }
    fn lease_state(lease_id: u64) -> Option<pallet_openinfra_lease::LeaseState> {
        // OQ6's confirmation gate reads the lease's state through the
        // seam -- scheduling never touches pallet-lease's storage
        // directly, this bridge is the one read.
        pallet_openinfra_lease::Leases::<Runtime>::get(lease_id).map(|lease| lease.state)
    }
    fn close_unstarted_lease(lease_id: u64, reason: pallet_openinfra_lease::EndReason) {
        pallet_openinfra_lease::Pallet::<Runtime>::close_unstarted(lease_id, reason);
        // ADR-065 §1: the terminal hook never fires for a lease that did not
        // start, so it leaves its mesh network here.
        pallet_mesh::Pallet::<Runtime>::remove_lease(lease_id);
    }
    fn close_started_lease(lease_id: u64) {
        pallet_openinfra_lease::Pallet::<Runtime>::complete_on_closing(lease_id);
    }
    fn lease_cancelled(lease_id: u64) {
        // Closing fails only if the payer's reservation is already short.
        // The escrow then stays funded and refundable after RefundWindow.
        let _ = frame_support::storage::with_storage_layer(|| {
            pallet_escrow::Pallet::<Runtime>::close_for_cancelled_lease(lease_id)
        });
    }
}

/// ADR-065 §1: the lease facts pallet-mesh gates on.
pub struct MeshLeaseBridge;
impl pallet_mesh::LeaseSource<interface::AccountId> for MeshLeaseBridge {
    fn mesh_lease(lease_id: u64) -> Option<pallet_mesh::MeshLease<interface::AccountId>> {
        let lease = pallet_openinfra_lease::Leases::<Runtime>::get(lease_id)?;
        let open = matches!(
            lease.state,
            pallet_openinfra_lease::LeaseState::Created
                | pallet_openinfra_lease::LeaseState::Active
        );
        Some(pallet_mesh::MeshLease {
            consumer: lease.consumer,
            provider: lease.provider,
            live: open && frame_system::Pallet::<Runtime>::block_number() < lease.end,
            has_delivery_locator: pallet_scheduling::DeliveryLocators::<Runtime>::get(lease_id)
                .is_some_and(|locators| !locators.is_empty()),
        })
    }
}

impl pallet_mesh::Config for Runtime {
    type LeaseSource = MeshLeaseBridge;
    type Currency = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type MembershipDeposit = MeshMembershipDeposit;
    type MaxNetworkMembers = MaxNetworkMembers;
    type WeightInfo = MeshWeightInfo;
}

/// Measured (`MeshBench`): a full network and max-shape delivery locators.
pub struct MeshWeightInfo;
impl pallet_mesh::WeightInfo for MeshWeightInfo {
    fn join_network() -> Weight {
        measured(137_265_000, 5_097, 10, 6)
    }

    fn publish_mesh_key() -> Weight {
        measured(136_910_000, 43_768, 23, 3)
    }

    fn leave_network() -> Weight {
        measured(102_000_000, 4_535, 8, 6)
    }
}

/// ADR-038 §4's terminal-transition hook (issue #252) + ADR-047 §4's
/// terminal-block registration + ADR-045 §4's delivery-locator removal
/// (issue #229 slice 2), resolved for pallet-lease: the four methods
/// forward to the pallets that own the facts -- the scheduling record
/// read (the committed amounts and the provider they were reserved
/// against), the saturating capacity release (pallet-resource-market),
/// the first-write-wins terminal-block entry (pallet-scheduling), and
/// the delivery-locator removal (pallet-scheduling's
/// DeliveryLocators). Same direction as the five bridges above: the
/// runtime owns the wiring, and pallet-lease holds no compile
/// dependency on pallet-scheduling or pallet-resource-market (the trait
/// is pallet-lease's own; the dependency graph stays acyclic, since
/// pallet-scheduling already depends on pallet-lease's LeaseState).
pub struct LeaseTerminalBridge;
impl pallet_openinfra_lease::OnLeaseTerminal<interface::AccountId, BlockNumberFor<Runtime>>
    for LeaseTerminalBridge
{
    fn scheduled_reservation(lease_id: u64) -> Option<(interface::AccountId, u32, u64, u64)> {
        pallet_scheduling::ScheduledLeases::<Runtime>::get(lease_id)
            .map(|record| (record.provider, record.cpu, record.ram, record.storage))
    }
    fn release(provider: &interface::AccountId, cpu: u32, ram: u64, storage: u64) {
        pallet_resource_market::Pallet::<Runtime>::release_capacity(
            provider,
            &pallet_resource_market::CapacityCommitment { cpu, ram, storage },
        )
    }
    fn record_terminal_block(
        lease_id: u64,
        at: BlockNumberFor<Runtime>,
    ) -> frame_support::dispatch::DispatchResult {
        // First-write-wins insert, infallible by construction; the
        // pallet's hook ignores the result deliberately.
        pallet_scheduling::Pallet::<Runtime>::record_terminal_lease_block(lease_id, at)
    }
    fn clear_delivery(lease_id: u64) {
        // ADR-045 §4 (issue #229 slice 2): the third effect at the ONE
        // terminal insertion point -- the lease's mailbox locators die
        // with the lease. Idempotent unconditional removal; leases
        // without locators (the custodial v1 shape) are no-ops.
        pallet_scheduling::Pallet::<Runtime>::clear_delivery_locators(lease_id);
        // ADR-065 §1: a terminal lease also leaves its mesh network.
        pallet_mesh::Pallet::<Runtime>::remove_lease(lease_id);
    }
    fn release_scheduling(lease_id: u64) {
        // ADR-046 §3/§4 (issue #230): the fourth effect at the ONE
        // terminal insertion point -- the lease's scheduling deposit is
        // released and its consumer's pending slot freed (pallet-
        // scheduling's release_scheduling; idempotent by construction --
        // record-less leases and re-fires are no-ops). Abandonment
        // covers the scheduling-side other end inside pallet-scheduling
        // itself (an abandoned lease never reaches a terminal arm).
        pallet_scheduling::Pallet::<Runtime>::release_scheduling(lease_id);
    }
    fn closed_unstarted(lease_id: u64) {
        <SchedulingLeaseBridge as pallet_scheduling::LeaseCreator<
            interface::AccountId,
            BlockNumberFor<Runtime>,
        >>::lease_cancelled(lease_id);
    }
}

/// ADR-038 §3's O(N) weight for pallet-scheduling, MEASURED (issue #253):
/// the frame_benchmarking suite in `pallet-scheduling-benchmarks` ran
/// `schedule_workload` across a `Linear<1, 1024>` candidate sweep -- every
/// seeded candidate carrying all four candidate facts (registry status,
/// offer, committed ledger, reputation vector), so the fitted per-candidate
/// term is the production worst case, not an eligibility-miss shortcut --
/// and the CLI's min-squares analysis fitted `base + N x per_candidate`.
/// These constants are that fit: CI run 48224883320 (`Blockchain /
/// Benchmarks` job, 2026-12-09, GitHub-hosted ubuntu-24.04 runner,
/// `--steps=10 --repeat=20`; the run's `bench-weights.json` artifact and
/// the fitted analysis are in the job log). The measured shape confirms
/// the ADR's: **reads = 9 + (4 x n)** -- exactly the four-reads-per-candidate
/// scan `score_candidate` performs -- over a fixed base of 7 writes.
///
/// Issue #229 slice 1 (ADR-045 §3) moved the wired formula to
/// **reads = 9 + (5 x n)**: the v2 branch of the scan adds one read per
/// candidate (the EncryptionKeySource lookup), the benchmark suite now
/// measures that heavier path, and ONE weight covers both versions
/// (v1 carries the upper bound -- the conservative direction). The
/// ref_time constants above are still the v1-path fit; the re-fit from
/// the first Benchmarks CI run including this change is named in the PR.
///
/// Issue #229 slice 2 (ADR-045 §4) moves schedule_workload's DERIVED
/// write term 7 -> 8: the bounded `delivery` argument's DeliveryLocators
/// insert (the benchmark suite now measures the max-shape delivery --
/// two 128-byte locators -- so the fitted shape carries the write; an
/// empty delivery -- the custodial v1 argument -- saves the write, and
/// the declared weight stays the upper bound, FRAME charging one weight
/// per call regardless of arguments). PER_CAND is unchanged (the
/// delivery write is O(1), outside the scan). DERIVED, not measured:
/// the ref_time/proof constants are still CI run 48224883320's fit; the
/// re-fit from the first Benchmarks CI run including this change is
/// named in the PR (the #291 precedent for a same-PR derived bump).
///
/// The fit's validity range is [1, MaxSchedulableProviders] (= the suite's
/// `MAX_CANDIDATES` = 1024): the weight is evaluated at the runtime's bound
/// below; if the bound ever grows, re-run the suite with the higher ceiling
/// (the guard test names this coupling).
///
/// The DbWeight terms are the canonical generated-weights form: the
/// measured ref_time prices the benchmark machine, the DbWeight terms price
/// the production RocksDB -- issue #217's fix is what makes them non-zero
/// and honest. Weights change no call encoding and no storage shape, so
/// per the repo's bump rule (#255: calls or storage change) neither
/// spec_version nor transaction_version moves.
pub struct SchedulingWeightInfo;

impl pallet_scheduling::WeightInfo for SchedulingWeightInfo {
    fn schedule_replica_group(n: u32, _delivery_locators: u32, candidates: u32) -> Weight {
        // Measured with two locators per replica and a GPU in each request,
        // over 1 to 8 replicas and 8 to 1024 candidates. Every replica scans
        // every candidate, and a candidate is read from the database once
        // however many replicas scan it. At 1024 candidates the time per
        // replica is 10% above the slowest Benchmarks job seen, at eight
        // replicas (364 ms).
        let n = u64::from(n);
        let c = u64::from(candidates);
        measured(500_000_000, 3_951, 10 + 2 * n + 6 * c, 6 + 8 * n)
            .saturating_add(Weight::from_parts(43_837_380, 3_358).saturating_mul(c))
            .saturating_add(Weight::from_parts(140_000_000, 2_476).saturating_mul(n))
            .saturating_add(Weight::from_parts(43_320_313, 0).saturating_mul(n * c))
    }
    fn schedule_workload(candidates: u32) -> Weight {
        // Measured on the heaviest path (a version 2 spec, two locators, a
        // GPU), fitted over 1 to 1024 candidates.
        let n = u64::from(candidates);
        measured(138_637_000, 4_015, 11 + 6 * n, 13)
            .saturating_add(Weight::from_parts(46_684_921, 3_358).saturating_mul(n))
    }

    fn abandon_unstarted_lease() -> Weight {
        // Measured: a started lease, which also ends, with max-shape delivery
        // locators and a place in a full mesh network, so every removal has a key
        // to remove.
        measured(420_000_000, 5_600, 18, 15)
    }

    /// Measured (`SchedulingBench`): a funded escrow, cancelled inside the
    /// fee window.
    fn cancel_unstarted_lease() -> Weight {
        measured(366_958_000, 5_838, 22, 17)
    }

    fn confirm_deployed() -> Weight {
        // Measured (same run; median): ref_time 23_899_000 ps, reads 7,
        // writes 3. The proof size is the later Benchmarks run's.
        //
        // Issue #230 (ADR-046 §4): reads 7 -> 9, writes 3 -> 4 --
        // DERIVED: the first confirmation frees the consumer's pending
        // slot (the ScheduledWorkloads consumer lookup 1R + the
        // PendingLeases removal 1R + 1W). NOT a duty (ADR-046 §2's table
        // names confirm_deployed_by_provider), so no refund path changes
        // its cost. RE-FIT from the first Benchmarks CI run including
        // this change (named in the PR).
        let db = <Runtime as frame_system::Config>::DbWeight::get();
        Weight::from_parts(55_600_000, 750)
            .saturating_add(db.reads(9))
            .saturating_add(db.writes(4))
    }

    fn confirm_deployed_by_provider() -> Weight {
        // Measured (same run; median): ref_time 24_913_000 ps, reads 7,
        // writes 3. The proof size is the later Benchmarks run's.
        //
        // Issue #230 (ADR-046 §2/§4): reads 7 -> 9, writes 3 -> 4 --
        // DERIVED, same op set as confirm_deployed's bump (the consumer
        // lookup + the pending-slot removal); the duty refund itself
        // (Pays::No in the post-dispatch info) changes no storage op --
        // the fee machinery lives in the transaction-payment extension,
        // priced by ITS OWN weight (ChargeTransactionPayment's measured
        // charge_transaction_payment), not by this call's. RE-FIT from
        // the first Benchmarks CI run including this change (named in
        // the PR).
        let db = <Runtime as frame_system::Config>::DbWeight::get();
        Weight::from_parts(56_200_000, 750)
            .saturating_add(db.reads(9))
            .saturating_add(db.writes(4))
    }

    fn set_on_chain_scheduling() -> Weight {
        // Measured (same run; median): ref_time 8_369_000 ps, reads 4,
        // writes 3, proof_size 25.
        let db = <Runtime as frame_system::Config>::DbWeight::get();
        Weight::from_parts(15_500_000, 25)
            .saturating_add(db.reads(4))
            .saturating_add(db.writes(3))
    }
}

/// `pallet-lease`'s WeightInfo. `activate_lease`, `expire_lease` and
/// `request_completion` are measured by the lease benchmark suite through the
/// real `OnLeaseTerminal` bridge (steps 10, repeat 20), with a scheduled
/// record behind the lease: the worst case. `dispute_lease` is derived, and
/// `resolve_lease_dispute` runs the same terminal arm as
/// `request_completion`.
pub struct LeaseWeightInfo;

impl pallet_openinfra_lease::WeightInfo for LeaseWeightInfo {
    fn create_lease() -> Weight {
        measured(50_000_000, 4_000, 6, 3)
    }

    fn activate_lease() -> Weight {
        measured(26_800_000, 3_689, 5, 3)
    }

    fn expire_lease() -> Weight {
        // Measured with the terminal hook, on a member of a full mesh network.
        measured(242_000_000, 5_490, 17, 14)
    }

    fn dispute_lease() -> Weight {
        // Measured: Active -> Disputed fires no hook.
        measured(36_302_000, 3_689, 5, 3)
    }

    fn resolve_lease_dispute() -> Weight {
        // Measured: Disputed -> Completed runs the terminal hook. Governance
        // adds its own weight on top.
        measured(290_000_000, 5_567, 18, 15)
    }

    fn request_completion() -> Weight {
        // Measured with the terminal hook, on a member of a full mesh network.
        // A Disputed lease takes the same arm.
        measured(278_700_000, 5_490, 17, 14)
    }

    fn close_unstarted_lease() -> Weight {
        // Measured with a funded escrow, closed by another account than the
        // consumer. The time is 1.5 times a local run's: the Benchmarks job
        // has read up to 40% above it.
        measured(140_000_000, 4_214, 12, 7)
    }
}

impl pallet_scheduling::Config for Runtime {
    type Eligibility = SchedulingEligibilityBridge;
    // ADR-045 §3's v2 eligibility fact (issue #229 slice 1): the v2
    // branch of schedule_workload's candidate scan requires it.
    type EncryptionKey = SchedulingEncryptionKeyBridge;
    type CandidateSource = SchedulingCandidateBridge;
    type CapacityLedger = SchedulingCapacityBridge;
    type Reputation = SchedulingReputationBridge;
    type LeaseCreator = SchedulingLeaseBridge;
    // ADR-038 §8's rollback flag + the deploy-confirmation report share
    // this origin: the same root trust class pallet-lease's former root origin
    // already carries for lease transitions. schedule_workload itself is
    // permissionless inside the pallet.
    // ADR-049 §8: governance alone.
    type SchedulingModeOrigin = pallet_governance::EnsureGovernance;
    type MaxSchedulableProviders = MaxSchedulableProviders;
    type MaxZoneLen = MaxZoneLen;
    type DeploymentTimeout = DeploymentTimeout;
    type CancelFeeWindow = CancelFeeWindow;
    // ADR-046 §3/§4 (issue #230): the deposit's tagged holds and the
    // per-consumer pending bound. Currency = the same pallet-balances
    // instance every other economic path uses; the MutateHold half is
    // what the deposit moves funds through (never `reserve` -- the ADR's
    // rule; the reserve-based role guards read bookkeeping maps and
    // ignore holds, confirmed for this wiring).
    type Currency = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type SchedulingDeposit = SchedulingDeposit;
    type SchedulingDepositPerHundredBytes = SchedulingDepositPerHundredBytes;
    type MaxPendingPerConsumer = MaxPendingPerConsumer;
    type MaxReplicasPerGroup = MaxReplicasPerGroup;
    // ADR-038 §3's "benchmarked O(N)" weight, wired MEASURED (issue
    // #253): SchedulingWeightInfo above carries the frame_benchmarking
    // suite's fitted constants (CI run 48224883320 -- base + N x
    // per_candidate, reads 9 + 4n -- the production per-candidate read
    // set), replacing the RocksDbWeight derivation #250 shipped until the
    // suite landed. With #252's release hook (#272) merged, #253 was the
    // remaining prerequisite for flipping OnChainSchedulingEnabled (§8):
    // extrinsics are feeless (no pallet-transaction-payment yet), so
    // these weights are the only block-stuffing defense on a
    // permissionless decision surface. (#217's DbWeight fix is what makes
    // the canonical DbWeight terms in the measured weights non-zero.)
    type WeightInfo = SchedulingWeightInfo;
}

pub struct RegisteredProviderInspector;
impl pallet_availability::ProviderInspector<interface::AccountId> for RegisteredProviderInspector {
    fn is_registered(provider: &interface::AccountId) -> bool {
        pallet_provider_registry::Providers::<Runtime>::contains_key(provider)
    }
}
impl pallet_network_validator::ProviderInspector<interface::AccountId>
    for RegisteredProviderInspector
{
    fn is_registered(provider: &interface::AccountId) -> bool {
        pallet_provider_registry::Providers::<Runtime>::contains_key(provider)
    }
}
impl pallet_reputation::ProviderInspector<interface::AccountId> for RegisteredProviderInspector {
    fn is_registered(provider: &interface::AccountId) -> bool {
        pallet_provider_registry::Providers::<Runtime>::contains_key(provider)
    }
}

/// Bridges `pallet-network-validator`'s registry into the narrow
/// `NetworkValidatorInspector` trait `reputation` declares, mirroring `RegisteredProviderInspector` above (ADR-011).
pub struct ActiveValidatorLookup;
impl pallet_reputation::NetworkValidatorInspector<interface::AccountId> for ActiveValidatorLookup {
    fn is_active(validator: &interface::AccountId) -> bool {
        NetworkValidator::is_active(validator)
    }
}

pub struct ActiveProviderLookup;
impl pallet_openinfra_lease::ProviderLookup<interface::AccountId> for ActiveProviderLookup {
    fn is_lease_eligible(provider: &interface::AccountId) -> bool {
        <ProviderRegistry as pallet_provider_registry::ProviderInspector<interface::AccountId>>::is_active(provider)
    }
}

impl pallet_openinfra_lease::Config for Runtime {
    // ADR-045 Amendment 2: the root lease origin is gone. A lease moves by the
    // signature of the party each transition concerns (provider activates,
    // consumer stops or disputes, anyone expires after the deadline); only
    // the exit from `Disputed` is an adjudication, and it uses the same
    // governance origin as escrow's `DisputeOrigin` (ADR-049 §8).
    type DisputeResolutionOrigin = pallet_governance::EnsureGovernance;
    type ProviderLookup = ActiveProviderLookup;
    // ADR-038 §4's terminal-transition hook (issue #252): release the
    // lease's committed capacity + record its terminal block on every
    // terminal transition, through the bridge above.
    type OnLeaseTerminal = LeaseTerminalBridge;
    type MaxDuration = MaxLeaseDuration;
    type UnstartedTimeout = DeploymentTimeout;
    // Issue #253 item 2 (PR #272 review O-2): update_lease_state carries
    // the MEASURED terminal-path weight (LeaseWeightInfo above -- the
    // Active -> Completed transition through the REAL OnLeaseTerminal
    // bridge); create_lease keeps its pre-existing zero stub (ADR-038 §3
    // names the sibling pallets' stubbed weights as pre-existing, out of
    // scope here).
    type WeightInfo = LeaseWeightInfo;
}

impl pallet_reputation::Config for Runtime {
    // No extrinsic: pallet-network-validator's round aggregation is the only
    // writer (ADR-011 §5), through `ScoringReputationUpdater`.
    type ProviderInspector = RegisteredProviderInspector;
    type ValidatorInspector = ActiveValidatorLookup;
    type DefaultScore = DefaultReputation;
    type MaxScore = MaxReputation;
}

/// ADR-047 §4's read-only seams for `settle_provider_reward` (issue #231
/// slice 3): the four fact-owning pallets, bridged the same narrow-trait
/// way every other cross-pallet seam here is (pallet-lease holds no
/// compile dependency on pallet-scheduling; pallet-escrow redeclares
/// `LeaseExists`; ...). pallet-rewards stays the only writer of
/// `RewardBalances`; these bridges only ever READ, and the runtime owns
/// the wiring so the dependency graph stays acyclic.
///
/// §4's lease facts: the reward goes to the lease's provider; the
/// consumer is the escrow-payer identity Amendment 1 checks; `terminal`
/// maps pallet-lease's transition table's terminal arms (Completed /
/// Expired -- a `Disputed` lease is NOT terminal, its only exit is
/// root-gated).
pub struct RewardsLeaseBridge;
impl pallet_openinfra_rewards::LeaseInspector<interface::AccountId> for RewardsLeaseBridge {
    fn lease(lease_id: u64) -> Option<pallet_openinfra_rewards::LeaseView<interface::AccountId>> {
        pallet_openinfra_lease::Leases::<Runtime>::get(lease_id).map(|lease| {
            pallet_openinfra_rewards::LeaseView {
                provider: lease.provider,
                consumer: lease.consumer,
                terminal: matches!(
                    lease.state,
                    pallet_openinfra_lease::LeaseState::Completed
                        | pallet_openinfra_lease::LeaseState::Expired
                ),
            }
        })
    }
}

/// §4's duration + resource-units inputs: the scheduling record's
/// committed amounts (absent = the custodial path's shape, which §4's
/// scope refuses), the deploy-confirmation block (the map's 0 default is
/// the unconfirmed signal -- turned into `None` here so the pallet never
/// has to know it), and the terminal block (recorded by issue #252's
/// hook on every terminal transition).
pub struct RewardsSchedulingBridge;
impl pallet_openinfra_rewards::SchedulingInspector<BlockNumberFor<Runtime>>
    for RewardsSchedulingBridge
{
    fn scheduled_resources(lease_id: u64) -> Option<(u32, u64, u64)> {
        pallet_scheduling::ScheduledLeases::<Runtime>::get(lease_id)
            .map(|record| (record.cpu, record.ram, record.storage))
    }
    fn deploy_confirmation(lease_id: u64) -> Option<BlockNumberFor<Runtime>> {
        let at = pallet_scheduling::DeployConfirmations::<Runtime>::get(lease_id);
        if at.is_zero() {
            None
        } else {
            Some(at)
        }
    }
    fn terminal_block(lease_id: u64) -> Option<BlockNumberFor<Runtime>> {
        pallet_scheduling::TerminalLeaseBlocks::<Runtime>::get(lease_id)
    }
}

/// Amendment 1's payment-condition facts. `streamed` is
/// `last_streamed_at.is_some()` (Amendment 2 §4's streaming-vs-one-shot
/// signal -- `complete_and_payout` never sets it), `charged_nonzero` is
/// `cumulative_charged != 0`, and `last_period_end_block` is Amendment 2
/// §2's clip anchor. The state enum is mapped variant for variant onto
/// the pallet's own mirror (the runtime owns the mapping, so neither
/// pallet depends on the other's types).
pub struct RewardsEscrowBridge;
impl pallet_openinfra_rewards::EscrowInspector<interface::AccountId, BlockNumberFor<Runtime>>
    for RewardsEscrowBridge
{
    fn escrow(
        lease_id: u64,
    ) -> Option<pallet_openinfra_rewards::EscrowView<interface::AccountId, BlockNumberFor<Runtime>>>
    {
        pallet_escrow::Escrows::<Runtime>::get(lease_id).map(|escrow| {
            let state = match escrow.state {
                pallet_escrow::EscrowState::Funded => {
                    pallet_openinfra_rewards::EscrowStateView::Funded
                }
                pallet_escrow::EscrowState::Completed => {
                    pallet_openinfra_rewards::EscrowStateView::Completed
                }
                pallet_escrow::EscrowState::Refunded => {
                    pallet_openinfra_rewards::EscrowStateView::Refunded
                }
                pallet_escrow::EscrowState::Disputed => {
                    pallet_openinfra_rewards::EscrowStateView::Disputed
                }
                pallet_escrow::EscrowState::Degraded => {
                    pallet_openinfra_rewards::EscrowStateView::Degraded
                }
            };
            pallet_openinfra_rewards::EscrowView {
                payer: escrow.payer,
                provider: escrow.provider,
                state,
                settled_at: escrow
                    .settled_at
                    .map(|at| pallet_escrow::Pallet::<Runtime>::dispute_window_from(lease_id, at)),
                charged_nonzero: !escrow.cumulative_charged.is_zero(),
                streamed: escrow.last_streamed_at.is_some(),
                last_period_end_block: escrow.last_period_end_block,
            }
        })
    }
}

/// §4's reputation + availability inputs: the stored scalar score (the
/// legacy `ReputationScores` map -- `None` when the provider has no
/// stored score, which the settlement reads as no multiplier) and the
/// availability dimension from validator rounds, in basis points
/// (pallet-reputation's own public reader, which inverts the
/// round-aggregation scaling and defaults a never-scored provider to the
/// runtime's `DefaultReputation` vector).
pub struct RewardsReputationBridge;
impl pallet_openinfra_rewards::ReputationInspector<interface::AccountId>
    for RewardsReputationBridge
{
    fn stored_score(provider: &interface::AccountId) -> Option<u32> {
        pallet_reputation::ReputationScores::<Runtime>::get(provider)
    }
    fn availability_bps(provider: &interface::AccountId) -> u16 {
        pallet_reputation::Pallet::<Runtime>::dimension_score_bps(
            provider,
            pallet_reputation::pallet::VectorDimension::Availability,
        )
    }
}

/// Measured (`RewardsBench`): a settlement of a streamed escrow.
pub struct RewardsWeightInfo;
impl pallet_openinfra_rewards::WeightInfo for RewardsWeightInfo {
    fn claim_reward() -> Weight {
        measured(25_800_000, 3_681, 5, 3)
    }

    fn settle_provider_reward() -> Weight {
        measured(105_000_000, 4_900, 16, 4)
    }
}

impl pallet_openinfra_rewards::Config for Runtime {
    type MaxResourceUnits = MaxRewardResourceUnits;
    type MaxDuration = MaxRewardDuration;
    type MaxReputation = MaxReputation;
    // ADR-047 Amendment 1: the SAME constant pallet-escrow's
    // `dispute_escrow` measures against (ADR-029 §4.4), so a settlement
    // can never wait on a different window than the dispute it waits out.
    type DisputeWindow = EscrowDisputeWindow;
    // ADR-047 §4's read-only seams (the bridges above).
    type LeaseInspector = RewardsLeaseBridge;
    type SchedulingInspector = RewardsSchedulingBridge;
    type EscrowInspector = RewardsEscrowBridge;
    type ReputationInspector = RewardsReputationBridge;
    type WeightInfo = RewardsWeightInfo;
}

/// Measured (`AvailabilityBench`): a refunded heartbeat.
pub struct AvailabilityWeightInfo;
impl pallet_availability::WeightInfo for AvailabilityWeightInfo {
    fn submit_heartbeat() -> Weight {
        measured(36_900_000, 3_788, 6, 4)
    }
}

/// Measured (`GatewayBench`): an endpoint of the longest allowed length.
pub struct GatewayWeightInfo;
impl pallet_gateway::WeightInfo for GatewayWeightInfo {
    fn register() -> Weight {
        measured(89_500_000, 173, 7, 4)
    }

    fn deregister() -> Weight {
        measured(77_666_000, 497, 6, 4)
    }

    fn set_bond_amount() -> Weight {
        measured(15_400_000, 25, 4, 3)
    }

    fn update() -> Weight {
        measured(30_000_000, 342, 5, 3)
    }
}

impl pallet_gateway::Config for Runtime {
    type Currency = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type UpdateOrigin = pallet_governance::EnsureGovernance;
    type DefaultBond = GatewayDefaultBond;
    type MaxEndpointLen = MaxGatewayEndpointLen;
    type WeightInfo = GatewayWeightInfo;
}

/// Measured (`EpochBench`).
pub struct EpochWeightInfo;
impl pallet_epoch::WeightInfo for EpochWeightInfo {
    fn create() -> Weight {
        measured(86_600_000, 103, 6, 4)
    }

    fn advance() -> Weight {
        measured(25_600_000, 230, 5, 3)
    }

    fn remove() -> Weight {
        measured(78_000_000, 385, 6, 4)
    }
}

impl pallet_epoch::Config for Runtime {
    type Currency = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type EpochDeposit = EpochDeposit;
    type WeightInfo = EpochWeightInfo;
}

impl pallet_availability::Config for Runtime {
    type ProviderInspector = RegisteredProviderInspector;
    // ADR-046 §2 (issue #230): the heartbeat duty-refund window.
    type HeartbeatRefundInterval = HeartbeatRefundInterval;
    type WeightInfo = AvailabilityWeightInfo;
}

/// Applies closed-round aggregates to the reputation vector, mapping the
/// scoring pallet's `ScoreDimension` onto `pallet-reputation`'s own
/// `VectorDimension` so neither pallet depends on the other's types.
pub struct ScoringReputationUpdater;
impl pallet_network_validator::ReputationUpdater<interface::AccountId>
    for ScoringReputationUpdater
{
    fn record_dimension_score(
        provider: &interface::AccountId,
        dimension: pallet_network_validator::ScoreDimension,
        score_bps: u16,
    ) -> frame::deps::sp_runtime::DispatchResult {
        pallet_reputation::Pallet::<Runtime>::set_dimension_score(
            provider,
            Self::map_dimension(dimension),
            score_bps,
        )
    }

    fn dimension_score(
        provider: &interface::AccountId,
        dimension: pallet_network_validator::ScoreDimension,
    ) -> u16 {
        pallet_reputation::Pallet::<Runtime>::dimension_score_bps(
            provider,
            Self::map_dimension(dimension),
        )
    }
}

impl ScoringReputationUpdater {
    fn map_dimension(
        dimension: pallet_network_validator::ScoreDimension,
    ) -> pallet_reputation::pallet::VectorDimension {
        use pallet_network_validator::ScoreDimension;
        use pallet_reputation::pallet::VectorDimension;
        match dimension {
            ScoreDimension::Compute => VectorDimension::Compute,
            ScoreDimension::Storage => VectorDimension::Storage,
            ScoreDimension::Network => VectorDimension::Network,
            ScoreDimension::Availability => VectorDimension::Availability,
            ScoreDimension::Reliability => VectorDimension::Reliability,
        }
    }
}

/// Credits validator Reward Points through `pallet-rewards`, which stays
/// the only writer of reward balances (ADR-011 §5).
pub struct ValidatorRewardsBridge;
impl pallet_network_validator::ValidatorRewards<interface::AccountId> for ValidatorRewardsBridge {
    fn accrue(
        validator: &interface::AccountId,
        points: u64,
    ) -> frame::deps::sp_runtime::DispatchResult {
        pallet_openinfra_rewards::Pallet::<Runtime>::accrue_points(validator, points)
    }
}

/// Bridges `pallet-escrow`'s per-payer open-escrow counter into
/// `pallet-network-validator`'s narrow `EscrowPayerInspector` trait (the
/// reserve-contamination fix's reverse guard, symmetric to
/// `EscrowValidatorInspectorBridge` below): `register_validator` must not
/// succeed for an account that currently has funds locked in an open
/// escrow as `payer`.
pub struct EscrowPayerInspectorBridge;
impl pallet_network_validator::EscrowPayerInspector<interface::AccountId>
    for EscrowPayerInspectorBridge
{
    fn has_open_escrow(payer: &interface::AccountId) -> bool {
        pallet_escrow::PayerOpenEscrowCount::<Runtime>::get(payer) > 0
    }
}

/// Measured (`RatingsBench`): the largest active set and the most submissions
/// or counted validators.
pub struct NetworkValidatorWeightInfo;
impl pallet_network_validator::WeightInfo for NetworkValidatorWeightInfo {
    fn register_validator() -> Weight {
        measured(126_000_000, 9_408, 10, 5)
    }

    // Walks the governance electorate (`may_leave`, ADR-049 Amendment 4). One
    // write above the measured six: the suspension a leaving validator keeps.
    fn request_exit() -> Weight {
        measured(1_833_000_000, 24_237, 264, 8)
    }

    fn withdraw_unbonded() -> Weight {
        measured(88_080_000, 9_479, 8, 6)
    }

    fn suspend() -> Weight {
        measured(90_000_000, 9_319, 6, 4)
    }

    fn reinstate() -> Weight {
        measured(101_000_000, 9_287, 7, 4)
    }

    fn submit_evidence() -> Weight {
        measured(115_000_000, 11_864, 11, 3)
    }

    fn close_round() -> Weight {
        measured(820_000_000, 14_978, 80, 75)
    }

    // One read above the measured 47, for a caller that is exiting.
    fn dispute_round() -> Weight {
        measured(525_200_000, 19_062, 49, 40)
    }

    // One write per counted validator (30) above the measured 106: each may be
    // exiting and lose the last of its bond.
    fn resolve_dispute() -> Weight {
        measured(2_300_000_000, 29_277, 112, 136)
    }

    fn expire_dispute() -> Weight {
        measured(459_800_000, 10_070, 45, 40)
    }

    fn clear_round() -> Weight {
        measured(100_000_000, 5_932, 6, 5)
    }

    fn set_service_address() -> Weight {
        measured(60_000_000, 1_074, 5, 3)
    }
}

impl pallet_network_validator::Config for Runtime {
    type Currency = Balances;
    type ReputationUpdater = ScoringReputationUpdater;
    type ValidatorRewards = ValidatorRewardsBridge;
    // Suspend/reinstate is root-gated for the MVP; a validator
    // committee/governance origin is ADR-011 §5 follow-up work, not decided
    // by this pallet yet.
    // ADR-049 §8: governance alone;
    // gates suspend, reinstate AND resolve_dispute.
    type SuspensionOrigin = pallet_governance::EnsureGovernance;
    // Reserve-contamination fix: register_validator must not bond stake for
    // an account with funds locked in an open escrow as payer.
    type EscrowInspector = EscrowPayerInspectorBridge;
    // ADR-036 §5: third edge of the same guard -- register_validator must
    // not succeed for an account with an open provider bond.
    // ProviderRegistry implements ProviderBondInspector directly, so no
    // separate bridge type is needed here.
    type ProviderBondInspector = ProviderRegistry;
    type ProviderInspector = RegisteredProviderInspector;
    type StorageRounds = StorageRoundsBridge;
    type MinStake = MinValidatorStake;
    type UnbondingPeriod = ValidatorUnbondingPeriod;
    type MaxSubmissionsPerRound = MaxValidatorSubmissionsPerRound;
    type MinQuorum = ValidatorMinQuorum;
    type TargetCommitteeSize = ValidatorTargetCommitteeSize;
    type MaxValidators = MaxNetworkValidators;
    // ADR-047 §1 (issue #240): rounds are defined by the runtime, not by
    // the daemon's convention -- see the constant's own doc comment.
    type RoundLength = ValidatorRoundLength;
    type DisputeWindow = ValidatorDisputeWindow;
    type PointsPerAcceptedSubmission = ValidatorPointsPerAcceptedSubmission;
    type SlashAmount = ValidatorSlashAmount;
    type DisputeBond = ValidatorDisputeBond;
    type MaxOpenDisputesPerAccount = ValidatorMaxOpenDisputes;
    type DisputeResolutionPeriod = ValidatorDisputeResolutionPeriod;
    type Departure = GovernanceMembershipBridge;
    type WeightInfo = NetworkValidatorWeightInfo;
}

/// Bridges `pallet-network-validator`'s bonded set into
/// `pallet-governance`'s narrow [`pallet_governance::ValidatorSet`] trait
/// (ADR-049 §1: the governance body IS the `ActiveValidatorSet`, not a
/// separate council).
pub struct GovernanceValidatorSetBridge;
impl pallet_governance::ValidatorSet<interface::AccountId> for GovernanceValidatorSetBridge {
    fn is_active(who: &interface::AccountId) -> bool {
        pallet_network_validator::Pallet::<Runtime>::is_active(who)
    }

    fn active() -> alloc::vec::Vec<interface::AccountId> {
        pallet_network_validator::ActiveValidatorSet::<Runtime>::get().into_inner()
    }

    fn is_suspended(who: &interface::AccountId) -> bool {
        pallet_network_validator::Validators::<Runtime>::get(who).is_some_and(|record| {
            matches!(
                record.status,
                pallet_network_validator::ValidatorStatus::Suspended
            )
        })
    }
}

/// Governance's hold on the validator set (ADR-049 Amendment 4): an admitted
/// validator it cannot spare may not exit, and an exiting one loses its
/// admission.
pub struct GovernanceMembershipBridge;
impl pallet_network_validator::ValidatorDeparture<interface::AccountId>
    for GovernanceMembershipBridge
{
    fn may_leave(validator: &interface::AccountId) -> bool {
        pallet_governance::Pallet::<Runtime>::may_leave(validator)
    }

    fn on_exit(validator: &interface::AccountId) {
        pallet_governance::Pallet::<Runtime>::end_membership(validator);
    }

    fn weight() -> Weight {
        let db = <Runtime as frame_system::Config>::DbWeight::get();
        // The set, one admission read per validator and the proposal counter.
        // Derived, not measured.
        Weight::from_parts(289_000_000, 25_600)
            .saturating_add(db.reads(258))
            .saturating_add(db.writes(1))
    }
}

/// ADR-049 §1 (owner decision 2026-12-08): ~3 hours.
const GOVERNANCE_VOTING_PERIOD_BLOCKS: u32 = 3 * HOURS;
/// ADR-049 §1 (owner decision 2026-12-08): ~1 day -- the
/// repo's "~1 day" convention shared by ValidatorUnbondingPeriod,
/// ProviderUnbondingPeriod and SlashAppealWindow.
const GOVERNANCE_EXECUTION_DELAY_BLOCKS: u32 = DAYS;
/// ADR-049 Amendment 3 (issue #337): the `fast-governance` feature shortens
/// both periods so the local development stack and the E2E suites can verify
/// a provider in about a minute instead of a day. It exists ONLY for the
/// local testnet image (`deployments/docker-compose.yml` builds the node with
/// it); the default and release builds never enable it, the public testnet
/// compose does not pass it, and a runtime test pins the default constants.
#[cfg(feature = "fast-governance")]
const GOVERNANCE_VOTING_PERIOD: u32 = 30;
#[cfg(not(feature = "fast-governance"))]
const GOVERNANCE_VOTING_PERIOD: u32 = GOVERNANCE_VOTING_PERIOD_BLOCKS;
#[cfg(feature = "fast-governance")]
const GOVERNANCE_EXECUTION_DELAY: u32 = 5;
#[cfg(not(feature = "fast-governance"))]
const GOVERNANCE_EXECUTION_DELAY: u32 = GOVERNANCE_EXECUTION_DELAY_BLOCKS;
/// Blocks an approved proposal stays executable after its timelock.
const GOVERNANCE_EXECUTION_WINDOW: u32 = DAYS;

parameter_types! {
    pub const GovernanceVotingPeriod: u32 = GOVERNANCE_VOTING_PERIOD;
    pub const GovernanceExecutionDelay: u32 = GOVERNANCE_EXECUTION_DELAY;
    // An implementation bound ADR-049 does not set (see the PR notes): an
    // approval is executable for one more day after the timelock, then the
    // proposal can only expire.
    pub const GovernanceExecutionWindow: u32 = GOVERNANCE_EXECUTION_WINDOW;
    // ADR-049 §1 (owner decision 2026-12-08): the anti-spam bound, no deposit.
    pub const GovernanceMaxActiveProposalsPerValidator: u32 = 4;
    // ADR-049 §1 bootstrap floor: the validator MinQuorum.
    pub const GovernanceMinActiveValidators: u32 = ValidatorMinQuorum::get();
    // Bound on a proposal's SCALE-encoded call. Fits every adjudication /
    // parameter call stages B-C migrate; a runtime upgrade (`set_code`,
    // stage D) is far larger and needs its own preimage mechanism, which
    // ADR-049 §7 leaves to that stage.
    pub const GovernanceMaxCallSize: u32 = 4_096;
    // Ended proposals kept on chain, approved ones and others apart (ADR-049
    // Amendment 7).
    pub const GovernanceMaxEndedProposals: u32 = 256;
}

/// `pallet-governance`'s weights: measured (`GovernanceBench`, 256 bonded
/// validators, all admitted, and a max-size stored call), re-measured with
/// the membership rules of ADR-049 Amendment 4.
///
/// `propose`, `vote` and `execute` also pay for the path the benchmark does not
/// take: with fewer voters than the floor, `electorate_size` walks the member
/// map and reads each member's validator record (`SUSPENDED_READS`,
/// `SUSPENDED_PROOF`, derived). The dispatched call's own weight is added by
/// `execute`'s `call_weight_bound`.
pub struct GovernanceWeightInfo;
impl GovernanceWeightInfo {
    const SUSPENDED_READS: u64 = 256;
    const SUSPENDED_PROOF: u64 = 30_000;
}
impl pallet_governance::WeightInfo for GovernanceWeightInfo {
    fn propose() -> Weight {
        measured(
            1_510_000_000,
            24_063 + Self::SUSPENDED_PROOF,
            264 + Self::SUSPENDED_READS,
            5,
        )
    }

    fn vote() -> Weight {
        measured(
            2_130_000_000,
            36_852 + Self::SUSPENDED_PROOF,
            264 + Self::SUSPENDED_READS,
            3,
        )
    }

    fn execute() -> Weight {
        measured(
            2_120_000_000,
            33_281 + Self::SUSPENDED_PROOF,
            265 + Self::SUSPENDED_READS,
            6,
        )
    }

    fn expire() -> Weight {
        measured(80_000_000, 12_933, 8, 6)
    }

    fn admit_validator() -> Weight {
        measured(63_080_000, 2_023, 8, 4)
    }

    fn remove_member() -> Weight {
        measured(1_480_000_000, 24_033, 264, 4)
    }
}

impl pallet_governance::Config for Runtime {
    type Proposal = RuntimeCall;
    type CallOrigin = RuntimeOrigin;
    // ADR-049 §7 (issue #336, stage D): the named calls governance runs as Root.
    type RootCalls = GovernanceRootCalls;
    type Validators = GovernanceValidatorSetBridge;
    type AdmissionOrigin = pallet_governance::EnsureGovernance;
    type VotingPeriod = GovernanceVotingPeriod;
    type ExecutionDelay = GovernanceExecutionDelay;
    type ExecutionWindow = GovernanceExecutionWindow;
    type MaxActiveProposalsPerValidator = GovernanceMaxActiveProposalsPerValidator;
    type MinActiveValidators = GovernanceMinActiveValidators;
    type MaxCallSize = GovernanceMaxCallSize;
    type MaxVotes = MaxNetworkValidators;
    type MaxEndedProposals = GovernanceMaxEndedProposals;
    type WeightInfo = GovernanceWeightInfo;
}

/// Who `pallet-storage` accepts as a manifest holder: a registered provider
/// that is not suspended or removed -- the rule the storage client applies to
/// the nodes it connects to (ADR-068 §3).
pub struct StorageHolderBridge;
impl pallet_storage::HolderSource<interface::AccountId> for StorageHolderBridge {
    fn may_hold(who: &interface::AccountId) -> bool {
        use pallet_provider_registry::pallet::ProviderStatus;
        pallet_provider_registry::Providers::<Runtime>::get(who).is_some_and(|provider| {
            !matches!(
                provider.status,
                ProviderStatus::Suspended | ProviderStatus::Removed
            )
        })
    }
}

/// Measured (`StorageBench`), each call on the path that stores or releases
/// the most.
pub struct StorageWeightInfo;
impl pallet_storage::WeightInfo for StorageWeightInfo {
    fn set_manifest() -> Weight {
        measured(109_000_000, 568, 9, 4)
    }

    fn remove_bucket() -> Weight {
        measured(80_100_000, 546, 6, 4)
    }

    fn propose_commitment() -> Weight {
        measured(145_000_000, 1_187, 9, 5)
    }

    fn withdraw_proposal() -> Weight {
        measured(84_000_000, 526, 7, 5)
    }

    fn accept_commitment() -> Weight {
        measured(160_000_000, 1_804, 12, 9)
    }

    fn end_commitment() -> Weight {
        measured(165_000_000, 1_275, 10, 7)
    }

    fn clear_commitment() -> Weight {
        measured(135_000_000, 1_162, 8, 6)
    }

    fn prune_spans(n: u32) -> Weight {
        measured(160_000_000, 919, 9, 5)
            .saturating_add(measured(32_000_000, 292, 1, 1).saturating_mul(n.into()))
    }

    fn remove_day() -> Weight {
        measured(28_000_000, 314, 5, 3)
    }
}

/// The validators' rounds, as `pallet-storage` reads them.
pub struct StorageRoundSource;
impl pallet_storage::RoundSource for StorageRoundSource {
    fn current_round() -> u64 {
        // Fails only if a round had no length.
        pallet_network_validator::Pallet::<Runtime>::current_round().unwrap_or_default()
    }

    fn seed(round: u64) -> Option<[u8; 32]> {
        pallet_network_validator::RoundSeed::<Runtime>::get(round).map(Into::into)
    }
}

pub struct StorageRoundsBridge;
impl pallet_network_validator::StorageRounds<interface::AccountId> for StorageRoundsBridge {
    fn closed(provider: &interface::AccountId, round: u64, score_bps: u16, submissions: u32) {
        BucketStorage::round_closed(provider, round, score_bps, submissions);
    }

    fn disputed(provider: &interface::AccountId, round: u64) {
        BucketStorage::round_disputed(provider, round);
    }

    fn settled(
        provider: &interface::AccountId,
        round: u64,
        overturned: bool,
        corrected_score_bps: Option<u16>,
    ) {
        BucketStorage::round_settled(provider, round, overturned, corrected_score_bps);
    }
}

impl pallet_storage::Config for Runtime {
    type Currency = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type BucketDeposit = BucketDeposit;
    type Holders = StorageHolderBridge;
    type CommitmentDeposit = CommitmentDeposit;
    type SpanDeposit = CommitmentSpanDeposit;
    type ProposalLifetime = CommitmentProposalLifetime;
    type RetentionDays = StorageRetentionDays;
    type MaxCommitmentsPerNode = MaxCommitmentsPerNode;
    type Rounds = StorageRoundSource;
    type WeightInfo = StorageWeightInfo;
}

parameter_types! {
    /// ADR-073 R-Q4: queues one account may ever register, retired ones
    /// included. The ADR leaves the number to review.
    pub const MaxQueuesPerOwner: u32 = 64;
    /// ADR-073 Amendment 4: held for each queue record until its owner removes
    /// it, the floor the other ADR-046 §3 deposits start from.
    pub const QueueDeposit: u64 = 10;
}

/// Measured (`QueueRegistryBench`).
pub struct QueueRegistryWeightInfo;
impl pallet_queue_registry::WeightInfo for QueueRegistryWeightInfo {
    fn register() -> Weight {
        measured(120_000_000, 4_000, 9, 7)
    }

    fn update_commitment() -> Weight {
        measured(27_700_000, 3_800, 5, 3)
    }

    fn retire() -> Weight {
        measured(27_600_000, 3_800, 5, 3)
    }

    fn remove() -> Weight {
        measured(110_000_000, 4_100, 9, 7)
    }
}

impl pallet_queue_registry::Config for Runtime {
    type MaxQueuesPerOwner = MaxQueuesPerOwner;
    type Currency = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type QueueDeposit = QueueDeposit;
    type WeightInfo = QueueRegistryWeightInfo;
}

/// Bridges `pallet-provider-registry`'s already-on-chain
/// `Provider.public_key` into escrow's narrow `ProviderKeyLookup` trait
/// (ADR-029 §3), so `pallet-escrow` carries no hard compile dependency on
/// `pallet-provider-registry`.
pub struct ProviderKeyLookupBridge;
impl pallet_escrow::ProviderKeyLookup<interface::AccountId> for ProviderKeyLookupBridge {
    fn public_key(provider: &interface::AccountId) -> Option<[u8; 32]> {
        // A retired key pays no statement, nor does the own account of an
        // identity that has rotated (ADR-049 Amendment 6).
        pallet_provider_registry::Providers::<Runtime>::get(provider)
            .map(|record| record.public_key)
            .filter(|key| {
                let account = interface::AccountId::new(*key);
                !pallet_keys::RetiredKeys::<Runtime>::contains_key(&account)
                    && !pallet_keys::CurrentKey::<Runtime>::contains_key(&account)
            })
    }
}

/// View of a lease for escrow (ADR-029 Amendments 1 and 2): its parties and
/// term from `pallet-lease`, the reserved resources from `pallet-scheduling`
/// when the lease was placed on-chain, and the block it became terminal.
pub struct EscrowLeaseInspectorBridge;
impl pallet_escrow::LeaseInspector<interface::AccountId> for EscrowLeaseInspectorBridge {
    fn lease(
        lease_id: pallet_escrow::LeaseId,
    ) -> Option<pallet_escrow::LeaseView<interface::AccountId>> {
        let lease = pallet_openinfra_lease::Leases::<Runtime>::get(lease_id)?;
        let resources =
            pallet_scheduling::ScheduledLeases::<Runtime>::get(lease_id).map(|record| {
                pallet_escrow::LeaseResources {
                    cpu_millicores: record.cpu,
                    ram_mb: record.ram,
                    storage_gb: record.storage,
                }
            });
        use pallet_openinfra_lease::pallet::LeaseState;
        let now = frame_system::Pallet::<Runtime>::block_number();
        let over_since = match lease.state {
            // A lease made terminal before the chain recorded that block
            // counts as over since it began.
            LeaseState::Completed | LeaseState::Expired => Some(
                pallet_scheduling::TerminalLeaseBlocks::<Runtime>::get(lease_id)
                    .map_or(lease.start, |block| block.min(lease.end)),
            ),
            LeaseState::Created | LeaseState::Active | LeaseState::Disputed => {
                (now >= lease.end).then_some(lease.end)
            }
        };
        Some(pallet_escrow::LeaseView {
            provider: lease.provider,
            consumer: lease.consumer,
            resources,
            started: lease.state != LeaseState::Created,
            over_since: over_since.map(u64::from),
        })
    }

    fn complete_on_closing(lease_id: pallet_escrow::LeaseId) {
        pallet_openinfra_lease::Pallet::<Runtime>::complete_on_closing(lease_id)
    }
}

/// Applies escrow's dispute-loss consequence (ADR-029 §5) to a provider's
/// `Reliability` reputation dimension, through `pallet-reputation`'s
/// existing non-extrinsic `set_dimension_score` entry point -- the same
/// pattern `ScoringReputationUpdater` above already uses, so
/// `pallet-reputation` stays the only writer of the reputation vector
/// regardless of which pallet triggered the update.
pub struct EscrowReputationPenaltyBridge;
impl pallet_escrow::ReputationPenalty<interface::AccountId> for EscrowReputationPenaltyBridge {
    fn apply(
        provider: &interface::AccountId,
        penalty_bps: u16,
    ) -> frame::deps::sp_runtime::DispatchResult {
        let current = pallet_reputation::Pallet::<Runtime>::dimension_score_bps(
            provider,
            pallet_reputation::pallet::VectorDimension::Reliability,
        );
        let penalized = current.saturating_sub(penalty_bps);
        pallet_reputation::Pallet::<Runtime>::set_dimension_score(
            provider,
            pallet_reputation::pallet::VectorDimension::Reliability,
            penalized,
        )
    }
}

/// Bridges `pallet-network-validator`'s registry into `pallet-escrow`'s
/// narrow `ValidatorRegistrationInspector` trait (the reserve-contamination
/// fix): checks presence in `Validators` regardless of status --
/// `Active`, `Suspended`, and `Exiting` all still hold real bonded stake
/// reserved until `withdraw_unbonded` actually releases it, unlike
/// `ActiveValidatorLookup` above, which deliberately narrows to `Active`
/// for a different purpose (gating submission rights).
pub struct EscrowValidatorInspectorBridge;
impl pallet_escrow::ValidatorRegistrationInspector<interface::AccountId>
    for EscrowValidatorInspectorBridge
{
    fn is_registered(account: &interface::AccountId) -> bool {
        pallet_network_validator::Validators::<Runtime>::contains_key(account)
    }
}

/// One benchmark result: execution time and proof size as measured, reads and
/// writes priced at the runtime's database weight.
fn measured(ref_time: u64, proof_size: u64, reads: u64, writes: u64) -> Weight {
    let db = <Runtime as frame_system::Config>::DbWeight::get();
    Weight::from_parts(ref_time, proof_size).saturating_add(db.reads_writes(reads, writes))
}

/// Measured (`EscrowBench`): both payout tranches due, a protocol fee, and
/// statements signed over the longest workload id.
pub struct EscrowWeightInfo;
impl pallet_escrow::WeightInfo for EscrowWeightInfo {
    fn fund_escrow() -> Weight {
        measured(119_000_000, 4_378, 13, 6)
    }

    fn stream_settle() -> Weight {
        measured(363_000_000, 10_508, 25, 11)
    }

    fn complete_and_payout() -> Weight {
        // Also completes the lease, which leaves a full mesh network.
        measured(770_000_000, 14_365, 37, 24)
    }

    fn refund_escrow() -> Weight {
        measured(177_000_000, 4_707, 16, 8)
    }

    fn dispute_escrow() -> Weight {
        measured(274_000_000, 9_424, 17, 11)
    }

    fn resolve_dispute() -> Weight {
        measured(198_000_000, 9_424, 17, 11)
    }

    fn release_payout() -> Weight {
        measured(209_000_000, 9_358, 17, 11)
    }

    fn release_quarantined_escrow() -> Weight {
        measured(64_900_000, 4_354, 8, 5)
    }

    fn set_paused() -> Weight {
        measured(23_200_000, 3_555, 5, 4)
    }

    fn set_fee_basis_points() -> Weight {
        measured(18_600_000, 3_533, 5, 3)
    }

    fn set_treasury_account() -> Weight {
        measured(20_500_000, 3_551, 5, 3)
    }
}

impl pallet_escrow::Config for Runtime {
    // Sec2: reuses pallet_balances, the same ReservableCurrency already
    // backing Network Validator stake -- no new asset pallet.
    type Currency = Balances;
    type ProviderKeyLookup = ProviderKeyLookupBridge;
    type LeaseInspector = EscrowLeaseInspectorBridge;
    // The chain clock bounds how much usage a statement can charge.
    type UnixTime = Timestamp;
    type ReputationPenalty = EscrowReputationPenaltyBridge;
    // Reserve-contamination fix: fund_escrow must not accept a payer who
    // is currently a registered Network Validator.
    type ValidatorInspector = EscrowValidatorInspectorBridge;
    // ADR-036 §5: third edge of the same guard -- fund_escrow must not
    // accept a payer with an open provider bond. ProviderRegistry
    // implements ProviderBondInspector directly, so no separate bridge
    // type is needed here.
    type ProviderBondInspector = ProviderRegistry;
    // Sec4.5/Sec9: the sole remaining sudo-key surface in this pallet.
    // ADR-049 §8: governance alone.
    // Closes ADR-047 Amendment 1's named residual: a disputed lease's
    // reward no longer hangs on one root key's adjudication.
    type DisputeOrigin = pallet_governance::EnsureGovernance;
    // Sec10: emergency circuit breaker.
    type PauseOrigin = frame_system::EnsureRoot<Self::AccountId>;
    // ADR-030 Sec3: governs set_fee_basis_points/set_treasury_account,
    // ADR-049 §8: governance alone; the timelock is its ExecutionDelay.
    type FeeGovernanceOrigin = pallet_governance::EnsureGovernance;
    type RefundWindow = EscrowRefundWindow;
    type DisputeWindow = EscrowDisputeWindow;
    type MaxMeteringPeriodSeconds = EscrowMaxMeteringPeriod;
    type MinEscrowAmount = MinEscrowAmount;
    type ReliabilityPenaltyBps = EscrowReliabilityPenaltyBps;
    type MaxFeeBasisPoints = EscrowMaxFeeBasisPoints;
    type BlockTimeMillis = frame::traits::ConstU64<BLOCK_TIME_MS>;
    type DisputeLapse = EscrowDisputeLapse;
    type DisputeDeposit = EscrowDisputeDeposit;
    type DepositHolds = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type WeightInfo = EscrowWeightInfo;
}

/// Bridges `pallet-network-validator`'s closed rounds into
/// `pallet-provider-slashing`'s narrow `AvailabilityRoundOracle` trait
/// (ADR-036 §2): the oracle can only ever return an already-committed
/// `RoundResult`, never a raw submission. Maps that pallet's own
/// `ScoreDimension`/`RoundStatus` onto this crate's locally-declared
/// copies, the same "redeclared per pallet, mapped by the runtime" pattern
/// `ScoringReputationUpdater::map_dimension` above already uses.
pub struct AvailabilityRoundOracleBridge;
impl AvailabilityRoundOracleBridge {
    fn map_dimension(
        dimension: pallet_provider_slashing::ScoreDimension,
    ) -> pallet_network_validator::ScoreDimension {
        use pallet_network_validator::ScoreDimension as NV;
        use pallet_provider_slashing::ScoreDimension as PS;
        match dimension {
            PS::Compute => NV::Compute,
            PS::Storage => NV::Storage,
            PS::Network => NV::Network,
            PS::Availability => NV::Availability,
            PS::Reliability => NV::Reliability,
        }
    }

    fn map_status(
        status: pallet_network_validator::pallet::RoundStatus,
    ) -> pallet_provider_slashing::RoundViewStatus {
        use pallet_network_validator::pallet::RoundStatus as NV;
        use pallet_provider_slashing::RoundViewStatus as PS;
        match status {
            NV::Final => PS::Final,
            NV::Disputed => PS::Disputed,
            NV::DisputeUpheld => PS::DisputeUpheld,
            NV::DisputeRejected => PS::DisputeRejected,
        }
    }
}
impl
    pallet_provider_slashing::AvailabilityRoundOracle<interface::AccountId, BlockNumberFor<Runtime>>
    for AvailabilityRoundOracleBridge
{
    fn round(
        provider: &interface::AccountId,
        round: u64,
        dimension: pallet_provider_slashing::ScoreDimension,
    ) -> Option<pallet_provider_slashing::RoundView<BlockNumberFor<Runtime>>> {
        pallet_network_validator::Rounds::<Runtime>::get((
            provider,
            round,
            Self::map_dimension(dimension),
        ))
        .map(|result| pallet_provider_slashing::RoundView {
            status: Self::map_status(result.status),
            score_bps: result.score_bps,
            submissions: result.submissions,
            committee_target: result.committee_target,
            closed_at: result.closed_at,
            counts_toward_breach: dimension != pallet_provider_slashing::ScoreDimension::Storage
                || BucketStorage::is_ordinary_round(provider, round),
        })
    }

    fn dispute_window() -> BlockNumberFor<Runtime> {
        ValidatorDisputeWindow::get()
    }
}

/// Bridges `pallet-provider-slashing::execute_slash`/`resolve_slash_appeal`
/// into `pallet-provider-registry`'s internal, non-extrinsic `slash_bond`
/// entry point (ADR-036 §1/§6), so `pallet-provider-registry` stays the
/// only writer of `ProviderBonds` regardless of which pallet triggers a
/// change -- the same pattern `ScoringReputationUpdater`/
/// `ValidatorRewardsBridge` above already use for their own internal
/// writer pallets.
pub struct ProviderStakeSlasherBridge;
impl pallet_provider_slashing::ProviderStakeSlasher<interface::AccountId, u64>
    for ProviderStakeSlasherBridge
{
    fn slash(provider: &interface::AccountId, amount: u64) -> (u64, bool) {
        pallet_provider_registry::Pallet::<Runtime>::slash_bond(provider, amount)
    }
    fn has_bond(provider: &interface::AccountId) -> bool {
        pallet_provider_registry::ProviderBonds::<Runtime>::get(provider)
            .is_some_and(|bond| bond.stake > 0)
    }
}

/// Measured (`SlashingBench`): a slash that suspends the provider and takes it
/// out of a full scheduling mirror.
pub struct ProviderSlashingWeightInfo;
impl pallet_provider_slashing::WeightInfo for ProviderSlashingWeightInfo {
    fn record_breach() -> Weight {
        measured(95_000_000, 9_500, 11, 3)
    }

    fn appeal_slash() -> Weight {
        measured(180_000_000, 3_800, 7, 6)
    }

    fn resolve_slash_appeal() -> Weight {
        measured(220_000_000, 37_100, 13, 11)
    }

    fn execute_slash() -> Weight {
        measured(220_000_000, 37_100, 13, 11)
    }
}

impl pallet_provider_slashing::Config for Runtime {
    type Balance = u64;
    type AvailabilityRoundOracle = AvailabilityRoundOracleBridge;
    type ProviderStakeSlasher = ProviderStakeSlasherBridge;
    // Bounded window resolution origin (ADR-036 §6): EnsureRoot for the
    // MVP, the same reused-origin choice every dispute/suspension path in
    // this runtime already makes.
    // ADR-049 §8: governance alone.
    type SlashAppealOrigin = pallet_governance::EnsureGovernance;
    type AvailabilityBreachThresholdBps = AvailabilityBreachThresholdBps;
    type SlashConfidenceThresholdBps = SlashConfidenceThresholdBps;
    type BreachRounds = ProviderBreachRounds;
    type ProviderSlashAmount = ProviderSlashAmount;
    type SlashAppealWindow = SlashAppealWindow;
    type AppealResolutionPeriod = SlashAppealResolutionPeriod;
    type AppealDeposit = SlashAppealDeposit;
    type Currency = Balances;
    type RuntimeHoldReason = RuntimeHoldReason;
    type WeightInfo = ProviderSlashingWeightInfo;
}

/// FRAME's `types_common::BlockOf` with [`AccountSignature`] in place of
/// `MultiSignature`.
type Block = sp_runtime::generic::Block<
    sp_runtime::generic::Header<u32, sp_runtime::traits::BlakeTwo256>,
    sp_runtime::generic::UncheckedExtrinsic<
        sp_runtime::MultiAddress<sp_runtime::AccountId32, ()>,
        RuntimeCall,
        AccountSignature,
        TxExtension,
    >,
>;
type RuntimeExecutive =
    Executive<Runtime, Block, frame_system::ChainContext<Runtime>, Runtime, AllPalletsWithSystem>;

// ---------------------------------------------------------------------------
// Issue #253: the benchmarking wiring (runtime-benchmarks feature only).
//
// The suite itself lives in `pallet-scheduling-benchmarks` -- a separate
// crate because the fact pallets the O(N) scan reads (provider-registry,
// resource-market, reputation) depend on pallet-scheduling itself, so an
// in-crate benchmarks.rs could not seed them without a cycle (the SDK's
// own answer to this structure: pallet-session-benchmarking). It is
// registered here under the real pallet's name, and instantiated at
// T = Runtime below, so every benchmark dispatch runs against the
// production wiring.
// ---------------------------------------------------------------------------

/// The suite's superset config: `Runtime` already satisfies every
/// supertrait (each pallet's own Config impl above), so the body only
/// adds the funding seam ADR-046 §3 (issue #230) needs: the benchmark
/// setups' Exact deposit holds require endowed callers, and "mint" is
/// not generically expressible through pallet-scheduling's MutateHold-
/// only Currency bound -- the runtime implements it over its own
/// pallet-balances wiring.
#[cfg(feature = "runtime-benchmarks")]
impl pallet_scheduling_benchmarks::Config for Runtime {
    fn endow_account(who: &Self::AccountId, amount: u64) {
        // Fully qualified: the trait name is not otherwise in scope here,
        // and `use ... as _` would not bind it for the qualified path.
        <Balances as frame_support::traits::fungible::Mutate<interface::AccountId>>::mint_into(
            who, amount,
        )
        .expect("the benchmark setup endows its accounts");
    }

    fn seed_active_validators(validators: &[interface::AccountId]) {
        // Real `pallet-network-validator` storage: the same two writes a
        // registration leaves behind (the record `is_active` reads and the
        // enumerable set `active_count` reads). The stake value does not
        // change the measured read/write set.
        for who in validators {
            pallet_network_validator::Validators::<Runtime>::insert(
                who,
                pallet_network_validator::ValidatorRecord {
                    status: pallet_network_validator::ValidatorStatus::Active,
                    stake: MinValidatorStake::get(),
                    registered_at: 0,
                },
            );
        }
        pallet_network_validator::ActiveValidatorSet::<Runtime>::put(
            frame_support::BoundedVec::try_from(validators.to_vec())
                .expect("the benchmark set fits MaxNetworkValidators"),
        );
        for who in validators {
            pallet_governance::Members::<Runtime>::insert(who, 0);
        }
    }

    fn governance_origin() -> RuntimeOrigin {
        pallet_governance::GovernanceOrigin::Governance.into()
    }

    fn remark_proposal(len: u32) -> RuntimeCall {
        frame_system::Call::<Runtime>::remark {
            remark: alloc::vec![0u8; len as usize],
        }
        .into()
    }

    fn keys_remark() -> RuntimeCall {
        frame_system::Call::<Runtime>::remark {
            remark: alloc::vec::Vec::new(),
        }
        .into()
    }
}

#[cfg(feature = "runtime-benchmarks")]
mod benches {
    // The pallet-name strings the CLI matches (`--pallet=pallet_scheduling`,
    // `--pallet=pallet_openinfra_lease`); the instance strings name the
    // wrapper types the Benchmark impl below dispatches through.
    polkadot_sdk::frame_benchmarking::define_benchmarks!(
        [pallet_scheduling, SchedulingBench::<Runtime>]
        [pallet_openinfra_lease, LeaseBench::<Runtime>]
        // Issue #229 slice 1 (ADR-045 §3): set_encryption_key's suite.
        // The Benchmarks CI job's --pallet list names only the two
        // suites above, so this one is measured by running the CLI with
        // --pallet=pallet_provider_registry until that one-line list
        // extension lands (named follow-up in the PR; .github is out of
        // this slice's authorized surface).
        [pallet_provider_registry, ProviderRegistryBench::<Runtime>]
        // ADR-049 stage A (issue #333): pallet-governance's four extrinsics.
        [pallet_governance, GovernanceBench::<Runtime>]
        [pallet_escrow, EscrowBench::<Runtime>]
        [pallet_keys, KeysBench::<Runtime>]
        [pallet_resource_market, MarketBench::<Runtime>]
        [pallet_openinfra_rewards, RewardsBench::<Runtime>]
        [pallet_availability, AvailabilityBench::<Runtime>]
        [pallet_provider_slashing, SlashingBench::<Runtime>]
        [pallet_network_validator, RatingsBench::<Runtime>]
        [pallet_mesh, MeshBench::<Runtime>]
        [pallet_gateway, GatewayBench::<Runtime>]
        [pallet_epoch, EpochBench::<Runtime>]
        [pallet_authorities, AuthoritiesBench::<Runtime>]
        [pallet_queue_registry, QueueRegistryBench::<Runtime>]
        // ADR-074: pallet-storage's two extrinsics.
        [pallet_storage, StorageBench::<Runtime>]
    );
}

impl_runtime_apis! {
    impl apis::Core<Block> for Runtime {
        fn version() -> RuntimeVersion { VERSION }
        fn execute_block(block: <Block as frame::traits::Block>::LazyBlock) { RuntimeExecutive::execute_block(block) }
        fn initialize_block(header: &HeaderFor<Runtime>) -> ExtrinsicInclusionMode { RuntimeExecutive::initialize_block(header) }
    }
    impl apis::Metadata<Block> for Runtime {
        fn metadata() -> OpaqueMetadata { OpaqueMetadata::new(Runtime::metadata().into()) }
        fn metadata_at_version(version: u32) -> Option<OpaqueMetadata> { Runtime::metadata_at_version(version) }
        fn metadata_versions() -> Vec<u32> { Runtime::metadata_versions() }
    }
    impl apis::BlockBuilder<Block> for Runtime {
        fn apply_extrinsic(extrinsic: ExtrinsicFor<Runtime>) -> ApplyExtrinsicResult { RuntimeExecutive::apply_extrinsic(extrinsic) }
        fn finalize_block() -> HeaderFor<Runtime> { RuntimeExecutive::finalize_block() }
        fn inherent_extrinsics(data: InherentData) -> Vec<ExtrinsicFor<Runtime>> { data.create_extrinsics() }
        fn check_inherents(block: <Block as frame::traits::Block>::LazyBlock, data: InherentData) -> CheckInherentsResult { data.check_extrinsics(&block) }
    }
    impl apis::TaggedTransactionQueue<Block> for Runtime {
        fn validate_transaction(source: TransactionSource, tx: ExtrinsicFor<Runtime>, block_hash: <Runtime as frame_system::Config>::Hash) -> TransactionValidity {
            RuntimeExecutive::validate_transaction(source, tx, block_hash)
        }
    }
    impl sp_consensus_aura::AuraApi<Block, sp_consensus_aura::sr25519::AuthorityId> for Runtime {
        fn slot_duration() -> sp_consensus_aura::SlotDuration {
            sp_consensus_aura::SlotDuration::from_millis(Aura::slot_duration())
        }
        fn authorities() -> Vec<sp_consensus_aura::sr25519::AuthorityId> {
            pallet_aura::Authorities::<Runtime>::get().into_inner()
        }
    }
    impl sp_consensus_grandpa::GrandpaApi<Block> for Runtime {
        fn grandpa_authorities() -> sp_consensus_grandpa::AuthorityList {
            Grandpa::grandpa_authorities()
        }
        fn current_set_id() -> sp_consensus_grandpa::SetId {
            Grandpa::current_set_id()
        }
        /// The node calls this when it has seen a key vote twice. No call of this
        /// runtime runs unsigned: the proof goes to the node's log, from where
        /// anyone can send it (`networkvalidator report-double-vote`).
        fn submit_report_equivocation_unsigned_extrinsic(
            equivocation_proof: sp_consensus_grandpa::EquivocationProof<
                <Block as frame::traits::Block>::Hash,
                frame::deps::sp_runtime::traits::NumberFor<Block>,
            >,
            _key_owner_proof: sp_consensus_grandpa::OpaqueKeyOwnershipProof,
        ) -> Option<()> {
            log::error!(
                "double finality vote, proof to report: {:?}",
                frame::deps::sp_core::hexdisplay::HexDisplay::from(&codec::Encode::encode(&equivocation_proof)),
            );
            Some(())
        }
        /// Empty: the proof is checked against the lists the chain keeps. The node
        /// drops what it saw if this answers nothing.
        fn generate_key_ownership_proof(
            _set_id: sp_consensus_grandpa::SetId,
            _authority_id: sp_consensus_grandpa::AuthorityId,
        ) -> Option<sp_consensus_grandpa::OpaqueKeyOwnershipProof> {
            Some(sp_consensus_grandpa::OpaqueKeyOwnershipProof::new(Vec::new()))
        }
    }
    impl apis::SessionKeys<Block> for Runtime {
        /// Makes the two keys of an authority in the node's own keystore, with the
        /// proofs `pallet-authorities` asks for (ADR-085): the Aura key's, then the
        /// GRANDPA key's. `owner` is the operator's 32 bytes; without them there
        /// is no proof. Called by `author_rotateKeysWithOwner`, never from a block.
        fn generate_session_keys(
            owner: Vec<u8>,
            seed: Option<Vec<u8>>,
        ) -> apis::OpaqueGeneratedSessionKeys {
            use sp_core::{crypto::key_types, Encode};
            let aura = sp_io::crypto::sr25519_generate(key_types::AURA, seed.clone());
            let grandpa = sp_io::crypto::ed25519_generate(key_types::GRANDPA, seed);
            let proof = <[u8; 32]>::try_from(owner).ok().and_then(|operator| {
                let message =
                    Authorities::possession_message(&operator.into(), &aura.0, &grandpa.0);
                Some((
                    sp_io::crypto::sr25519_sign(key_types::AURA, &aura, &message)?,
                    sp_io::crypto::ed25519_sign(key_types::GRANDPA, &grandpa, &message)?,
                ))
            });
            apis::OpaqueGeneratedSessionKeys {
                keys: (aura, grandpa).encode(),
                proof: proof.map(|proof| proof.encode()).unwrap_or_default(),
            }
        }

        fn decode_session_keys(encoded: Vec<u8>) -> Option<Vec<(Vec<u8>, apis::KeyTypeId)>> {
            use sp_core::crypto::key_types;
            let (aura, grandpa) = encoded.split_at_checked(32).filter(|(_, rest)| rest.len() == 32)?;
            Some(vec![
                (aura.to_vec(), key_types::AURA),
                (grandpa.to_vec(), key_types::GRANDPA),
            ])
        }
    }
    impl apis::AccountNonceApi<Block, interface::AccountId, interface::Nonce> for Runtime {
        fn account_nonce(account: interface::AccountId) -> interface::Nonce { System::account_nonce(account) }
    }
    impl apis::GenesisBuilder<Block> for Runtime {
        fn build_state(config: Vec<u8>) -> sp_genesis_builder::Result { build_state::<RuntimeGenesisConfig>(config) }
        fn get_preset(id: &Option<PresetId>) -> Option<Vec<u8>> { get_preset::<RuntimeGenesisConfig>(id, genesis_config_presets::get_preset) }
        fn preset_names() -> Vec<PresetId> { genesis_config_presets::preset_names() }
    }
    /// Issue #253: the benchmarking runtime API the node's
    /// `benchmark pallet` subcommand drives (the CLI calls the
    /// `Benchmark_dispatch_benchmark` / `Benchmark_benchmark_metadata`
    /// exports this impl compiles into the benchmarking WASM). Only
    /// present under `runtime-benchmarks`: the production runtime carries
    /// no benchmark dispatch surface at all.
    #[cfg(feature = "runtime-benchmarks")]
    impl frame_benchmarking::Benchmark<Block> for Runtime {
        fn benchmark_metadata(
            extra: bool,
        ) -> (
            Vec<frame_benchmarking::BenchmarkList>,
            Vec<frame_support::traits::StorageInfo>,
        ) {
            use frame_benchmarking::BenchmarkList;
            use pallet_scheduling_benchmarks::{
                authorities::AuthoritiesBench,
                availability::AvailabilityBench,
                escrow::EscrowBench,
                keys::KeysBench,
                mesh::MeshBench,
                gateway::GatewayBench,
                epoch::EpochBench,
                queue_registry::QueueRegistryBench,
                market::MarketBench,
                ratings::RatingsBench,
                rewards::RewardsBench,
                slashing::SlashingBench,
                GovernanceBench, LeaseBench, ProviderRegistryBench, SchedulingBench, StorageBench,
            };

            let mut list = Vec::<BenchmarkList>::new();
            list_benchmarks!(list, extra);

            // No pallet in this runtime declares #[pallet::whitelist_storage]
            // items today, so there is no pallet-provided storage info to
            // report; the CLI's storage analysis degrades gracefully.
            let storage_info = Vec::<frame_support::traits::StorageInfo>::new();
            (list, storage_info)
        }

        fn dispatch_benchmark(
            config: frame_benchmarking::BenchmarkConfig,
        ) -> Result<Vec<frame_benchmarking::BenchmarkBatch>, alloc::string::String> {
            use frame_benchmarking::BenchmarkBatch;
            use pallet_scheduling_benchmarks::{
                authorities::AuthoritiesBench,
                availability::AvailabilityBench,
                escrow::EscrowBench,
                keys::KeysBench,
                mesh::MeshBench,
                gateway::GatewayBench,
                epoch::EpochBench,
                queue_registry::QueueRegistryBench,
                market::MarketBench,
                ratings::RatingsBench,
                rewards::RewardsBench,
                slashing::SlashingBench,
                GovernanceBench, LeaseBench, ProviderRegistryBench, SchedulingBench, StorageBench,
            };
            use sp_storage::TrackedStorageKey;

            // No pallet whitelists storage keys (see benchmark_metadata),
            // and the benchmarking macro whitelists the caller account, the
            // system well-known keys, and the transactional layer itself.
            let whitelist: Vec<TrackedStorageKey> = Vec::new();

            let mut batches = Vec::<BenchmarkBatch>::new();
            let params = (&config, &whitelist);
            add_benchmarks!(params, batches);
            Ok(batches)
        }
    }
}

pub mod genesis_config_presets {
    use super::*;
    use serde_json::Value;

    pub fn development_config_genesis() -> Value {
        frame_support::build_struct_json_patch!(RuntimeGenesisConfig {
            aura: pallet_aura::GenesisConfig {
                authorities: vec![sp_keyring::Sr25519Keyring::Alice.public().into()]
            },
            grandpa: pallet_grandpa::GenesisConfig {
                authorities: vec![(sp_keyring::Ed25519Keyring::Alice.public().into(), 1)]
            },
            sudo: SudoConfig {
                key: Some(sp_keyring::Sr25519Keyring::Alice.to_account_id())
            },
            // Without a treasury that exists no escrow can be settled
            // (ADR-030).
            balances: pallet_balances::GenesisConfig {
                balances: vec![(sp_keyring::Sr25519Keyring::Alice.to_account_id(), 1_000_000)]
            },
            escrow: pallet_escrow::GenesisConfig {
                treasury_account: Some(sp_keyring::Sr25519Keyring::Alice.to_account_id())
            },
        })
    }
    pub fn get_preset(id: &PresetId) -> Option<Vec<u8>> {
        let patch = match id.as_ref() {
            sp_genesis_builder::DEV_RUNTIME_PRESET => development_config_genesis(),
            _ => return None,
        };
        Some(
            serde_json::to_string(&patch)
                .expect("genesis JSON serialization is infallible")
                .into_bytes(),
        )
    }
    pub fn preset_names() -> Vec<PresetId> {
        vec![PresetId::from(sp_genesis_builder::DEV_RUNTIME_PRESET)]
    }
}

pub mod interface {
    use super::Runtime;
    use polkadot_sdk::{polkadot_sdk_frame as frame, *};

    pub type Block = super::Block;
    pub use frame::runtime::types_common::OpaqueBlock;
    pub type AccountId = <Runtime as frame_system::Config>::AccountId;
    pub type Nonce = <Runtime as frame_system::Config>::Nonce;
}

/// Whether this build carries a test stack's shortened clocks (`fast-governance`,
/// `fast-challenges`). The node makes no public chain spec from such a build.
pub const TEST_CLOCKS: bool = cfg!(any(
    feature = "fast-governance",
    feature = "fast-challenges"
));

#[cfg(test)]
mod tests {
    use super::*;
    use codec::Encode;
    use polkadot_sdk::sp_runtime::traits::TxBaseImplication;

    /// A chain with a fee and no treasury account that exists can settle no
    /// escrow (ADR-030): no named preset may start that way.
    #[test]
    fn every_genesis_preset_starts_with_a_treasury_that_exists() {
        use polkadot_sdk::sp_runtime::BuildStorage;
        for name in genesis_config_presets::preset_names() {
            let patch: serde_json::Value = serde_json::from_slice(
                &genesis_config_presets::get_preset(&name).expect("the preset exists"),
            )
            .expect("the preset is JSON");
            // As a chain spec does: the patch over the default configuration.
            let mut full = serde_json::to_value(RuntimeGenesisConfig::default())
                .expect("the default configuration serializes");
            for (pallet, fields) in patch.as_object().expect("the preset is an object") {
                for (field, value) in fields.as_object().expect("a pallet's fields") {
                    full[pallet][field] = value.clone();
                }
            }
            let config: RuntimeGenesisConfig =
                serde_json::from_value(full).expect("the preset is a genesis config");
            let mut ext: sp_io::TestExternalities =
                config.build_storage().expect("the preset builds").into();
            ext.execute_with(|| {
                let treasury =
                    pallet_escrow::TreasuryAccount::<Runtime>::get().expect("a treasury is set");
                assert!(System::account_exists(&treasury));
            });
        }
    }

    /// ADR-049 Amendment 3's pin: the DEFAULT build carries ADR-049 §1's
    /// governance periods (about 3 hours of voting, about 1 day of timelock).
    /// Only the `fast-governance` feature, built into the local testnet image,
    /// may shorten them.
    #[cfg(not(feature = "fast-governance"))]
    #[test]
    fn the_default_build_pins_the_adr_049_governance_periods() {
        assert_eq!(GovernanceVotingPeriod::get(), 3_600);
        assert_eq!(GovernanceExecutionDelay::get(), 28_800);
    }

    /// The storage challenge clock of a release (ADR-080). Only the
    /// `fast-challenges` feature, for test stacks, may shorten it.
    #[cfg(not(feature = "fast-challenges"))]
    #[test]
    fn the_default_build_pins_the_storage_challenge_clock() {
        use pallet_storage::commitments::{CHALLENGE_ONE_IN, DAY_ROUNDS, FAST_CHALLENGES_KEY};
        assert_eq!(ValidatorRoundLength::get(), 100);
        assert_eq!(StorageRetentionDays::get(), 90);
        assert_eq!((CHALLENGE_ONE_IN, DAY_ROUNDS), (12, 288));
        sp_io::TestExternalities::default().execute_with(|| {
            <BucketStorage as frame_support::traits::OnInitialize<u32>>::on_initialize(1);
            assert!(!frame_support::storage::unhashed::exists(
                FAST_CHALLENGES_KEY
            ));
        });
    }

    /// Every block-counted window lasts, at this runtime's real slot time, the
    /// duration it was approved as. Changing the slot without the counts, or
    /// the reverse, fails here.
    #[test]
    fn the_windows_last_the_durations_they_were_approved_as() {
        const MINUTE_MS: u64 = 60_000;
        const DAY_MS: u64 = 24 * 60 * MINUTE_MS;
        let lasts_ms = |blocks: u32| u64::from(blocks) * Aura::slot_duration();

        assert_eq!(Aura::slot_duration(), BLOCK_TIME_MS);
        for day_window in [
            ValidatorUnbondingPeriod::get(),
            ProviderUnbondingPeriod::get(),
            SlashAppealWindow::get(),
            EscrowRefundWindow::get(),
            GOVERNANCE_EXECUTION_DELAY_BLOCKS,
            GovernanceExecutionWindow::get(),
        ] {
            assert_eq!(lasts_ms(day_window), DAY_MS);
        }
        assert_eq!(lasts_ms(GOVERNANCE_VOTING_PERIOD_BLOCKS), 180 * MINUTE_MS);
        assert_eq!(lasts_ms(ValidatorDisputeWindow::get()), 30 * MINUTE_MS);
        assert_eq!(lasts_ms(EscrowDisputeWindow::get()), 30 * MINUTE_MS);
    }

    /// ADR-049 Amendment 4, through the real pallets: the sudo key cannot
    /// admit a validator, an exit ends the admission, three admitted
    /// validators cannot exit, and one of them can still be suspended without
    /// stopping governance.
    #[test]
    fn admission_is_governance_only_and_a_suspension_still_counts() {
        use frame_support::{assert_noop, assert_ok, traits::Currency as _};
        let mut ext = sp_io::TestExternalities::default();
        ext.execute_with(|| {
            System::set_block_number(1);
            let accounts: Vec<interface::AccountId> = (5_u8..=9)
                .map(|n| interface::AccountId::from([n; 32]))
                .collect();
            for who in &accounts {
                let _ = pallet_balances::Pallet::<Runtime>::deposit_creating(who, 10_000);
                assert_ok!(NetworkValidator::register_validator(
                    RuntimeOrigin::signed(who.clone()),
                    MinValidatorStake::get()
                ));
            }
            let governance =
                || RuntimeOrigin::from(pallet_governance::GovernanceOrigin::Governance);
            let signed = |index: usize| RuntimeOrigin::signed(accounts[index].clone());

            assert_noop!(
                Governance::admit_validator(RuntimeOrigin::root(), accounts[0].clone()),
                frame::deps::sp_runtime::traits::BadOrigin
            );
            for who in &accounts[..4] {
                assert_ok!(Governance::admit_validator(governance(), who.clone()));
            }

            // Four admitted: one may go.
            assert_ok!(NetworkValidator::request_exit(signed(0)));
            assert!(!pallet_governance::Members::<Runtime>::contains_key(
                &accounts[0]
            ));

            // Three admitted: none may exit.
            assert_noop!(
                NetworkValidator::request_exit(signed(1)),
                pallet_network_validator::Error::<Runtime>::ValidatorRequired
            );

            // One can be suspended. It loses its voice and still counts, so
            // the other two go on governing and it cannot exit meanwhile.
            assert_ok!(NetworkValidator::suspend(governance(), accounts[1].clone()));
            let remark = || {
                Box::new(RuntimeCall::System(frame_system::Call::remark {
                    remark: Vec::new(),
                }))
            };
            assert_noop!(
                Governance::propose(signed(1), remark()),
                pallet_governance::Error::<Runtime>::NotActiveValidator
            );
            let id = pallet_governance::NextProposalId::<Runtime>::get();
            assert_eq!(Governance::electorate(id).len(), 2);
            assert_eq!(Governance::electorate_size(id, 2), 3);
            assert_ok!(Governance::propose(signed(2), remark()));
            assert_noop!(
                NetworkValidator::request_exit(signed(1)),
                pallet_network_validator::Error::<Runtime>::ValidatorRequired
            );

            // A validator that was never admitted is free to go.
            assert_ok!(NetworkValidator::request_exit(signed(4)));
        });
    }

    /// ADR-047 Amendment 3: governance must be able to rule before anyone
    /// can expire a dispute, and a validator's stake must stay bonded
    /// longer than a round can still be closed.
    #[test]
    fn dispute_and_unbonding_periods_leave_room_for_a_ruling() {
        assert!(
            ValidatorDisputeResolutionPeriod::get()
                > GovernanceVotingPeriod::get() + GovernanceExecutionDelay::get()
        );
        assert!(
            u64::from(ValidatorUnbondingPeriod::get())
                > (pallet_network_validator::ROUND_CLOSE_WINDOW_ROUNDS + 2)
                    * ValidatorRoundLength::get()
        );
    }

    /// The local testnet build verifies a provider in a few blocks.
    #[cfg(feature = "fast-governance")]
    #[test]
    fn fast_governance_shortens_the_periods_to_a_few_blocks() {
        assert!(GovernanceVotingPeriod::get() <= 60);
        assert!(GovernanceExecutionDelay::get() <= 10);
        assert!(
            GovernanceExecutionDelay::get() > 0,
            "the timelock never reaches zero"
        );
    }

    /// ADR-045 Amendment 2's required test 6: the retired lease call (call
    /// index 1) no longer exists in the runtime's call vocabulary, and the
    /// root lease origin no longer appears in this file's code, comments
    /// aside.
    #[test]
    fn the_retired_lease_call_is_gone_from_the_runtime() {
        use codec::Decode;
        // Pallet 12, the retired call_index 1, lease 7, state Active: the
        // exact bytes the old call encoded. It must not decode as a call.
        let mut retired = vec![12_u8, 1];
        retired.extend_from_slice(&7_u64.to_le_bytes());
        retired.push(1);
        assert!(
            RuntimeCall::decode(&mut &retired[..]).is_err(),
            "call_index 1 of pallet-lease is retired and must not decode"
        );
        // The four signed calls decode at their indices.
        for (index, args) in [
            (3_u8, 7_u64.to_le_bytes().to_vec()),
            (4, 7_u64.to_le_bytes().to_vec()),
            (6, 7_u64.to_le_bytes().to_vec()),
        ] {
            let mut bytes = vec![12_u8, index];
            bytes.extend_from_slice(&args);
            assert!(
                RuntimeCall::decode(&mut &bytes[..]).is_ok(),
                "lease call_index {index} must decode"
            );
        }
        let mut dispute = vec![12_u8, 5];
        dispute.extend_from_slice(&7_u64.to_le_bytes());
        dispute.extend_from_slice(&[9_u8; 32]);
        assert!(RuntimeCall::decode(&mut &dispute[..]).is_ok());
        // No code line names the retired call or its origin.
        let code_hits: Vec<&str> = include_str!("lib.rs")
            .lines()
            .filter(|line| {
                let t = line.trim_start();
                !t.starts_with("//")
            })
            .filter(|line| {
                line.contains(concat!("Lease", "Origin"))
                    || line.contains(concat!("update_lease", "_state"))
            })
            .collect();
        assert!(
            code_hits.is_empty(),
            "retired lease surface in code: {code_hits:?}"
        );
    }

    /// Drives a lease to `to` through the SIGNED calls of ADR-045
    /// Amendment 2, each from the account the ADR names (the provider
    /// activates, the consumer stops or disputes, anyone expires,
    /// governance resolves).
    /// The pre-amendment tests moved every lease with one root call; this
    /// keeps their intent while every move goes through its real
    /// authorization.
    fn drive_lease(
        lease_id: u64,
        to: pallet_openinfra_lease::LeaseState,
    ) -> polkadot_sdk::sp_runtime::DispatchResult {
        use pallet_openinfra_lease::{LeaseState, Pallet as Lease};
        let lease = pallet_openinfra_lease::Leases::<Runtime>::get(lease_id)
            .ok_or(pallet_openinfra_lease::Error::<Runtime>::LeaseNotFound)?;
        match (lease.state, to) {
            (_, LeaseState::Active) => {
                Lease::<Runtime>::activate_lease(RuntimeOrigin::signed(lease.provider), lease_id)
            }
            (_, LeaseState::Expired) => Lease::<Runtime>::expire_lease(
                RuntimeOrigin::signed(interface::AccountId::from([0xEE; 32])),
                lease_id,
            ),
            (_, LeaseState::Disputed) => Lease::<Runtime>::dispute_lease(
                RuntimeOrigin::signed(lease.consumer),
                lease_id,
                [0xD1; 32],
            ),
            (LeaseState::Disputed, LeaseState::Completed) => {
                Lease::<Runtime>::resolve_lease_dispute(governance_origin(), lease_id)
            }
            (_, LeaseState::Completed) => Lease::<Runtime>::request_completion(
                RuntimeOrigin::signed(lease.consumer),
                lease_id,
            ),
            (_, LeaseState::Created) => {
                Err(pallet_openinfra_lease::Error::<Runtime>::InvalidStateTransition.into())
            }
        }
    }

    /// ADR-038 end-to-end on the real pallets: register + bond + activate
    /// a provider, announce an offer, flip §8's rollback flag, and let a
    /// permissionless schedule_workload have the chain pick the provider --
    /// asserting the decision, the lease, and the capacity reservation
    /// commit together; that a zero-duration attempt commits nothing to
    /// the real ledger; that the submitting consumer's replay is an
    /// idempotent no-op; that a different consumer's replay of the
    /// same hash is WorkloadIdTaken; and OQ6's confirmation gate on the
    /// real lease ledger (confirm while alive, refused once terminal).
    #[test]
    fn on_chain_scheduling_end_to_end() {
        use frame_support::{assert_noop, assert_ok, BoundedVec};
        use polkadot_sdk::sp_runtime::BuildStorage;
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let provider = interface::AccountId::from([3_u8; 32]);
        let caller = interface::AccountId::from([1_u8; 32]);
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![(provider.clone(), 1_000_000), (caller.clone(), 1_000_000)],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);

            // Register, bond (MinProviderStake = 1000), activate.
            assert_ok!(
                pallet_provider_registry::Pallet::<Runtime>::register_provider(
                    RuntimeOrigin::signed(provider.clone()),
                    [3_u8; 32]
                )
            );
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::bond_stake(
                RuntimeOrigin::signed(provider.clone()),
                1_000
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::set_status(
                governance_origin(),
                provider.clone(),
                pallet_provider_registry::ProviderStatus::Verified
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::activate(
                RuntimeOrigin::signed(provider.clone())
            ));

            // Announce an offer -- the mirror admits the provider (the
            // registry's set_status and the market's announce both notify).
            assert_ok!(pallet_resource_market::Pallet::<Runtime>::announce_offer(
                RuntimeOrigin::signed(provider.clone()),
                4_000, // cpu millicores
                4_096, // ram mb
                512,   // storage gb
                BoundedVec::try_from(vec![1_u8]).unwrap()
            ));

            // ADR-038 §8's rollback flag, flipped by the governed origin.
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::set_on_chain_scheduling(
                    governance_origin(),
                    true
                )
            );

            // Zero-duration rejection (pallet-lease's ZeroDuration): the
            // dispatch fails at the lease seam. The pallet's own records
            // are absent, and the capacity reservation schedule_workload
            // had already made reverts with the failed dispatch -- the real
            // Committed ledger keeps nothing (the atomicity ADR-038 §2
            // demands, exercised against the real pallets).
            assert_noop!(
                outcome(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                    RuntimeOrigin::signed(caller.clone()),
                    [43_u8; 32],
                    pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                    pallet_scheduling::BoundedRequirements {
                        cpu_millicores: 1_000,
                        ram_mb: 100,
                        storage_gb: 10,
                        gpu_count: 0,
                    },
                    pallet_scheduling::BoundedConstraints {
                        required_zone: BoundedVec::default(),
                        min_reputation_bps: 0,
                        requires_vm: false,
                    },
                    0, // duration -> pallet-lease's ZeroDuration
                    pallet_scheduling::SPEC_VERSION_V1,
                    pallet_scheduling::BoundedDelivery::default(),
                )),
                pallet_openinfra_lease::Error::<Runtime>::ZeroDuration
            );
            assert!(pallet_scheduling::ScheduledWorkloads::<Runtime>::get([43_u8; 32]).is_none());
            assert_eq!(
                pallet_resource_market::Committed::<Runtime>::get(&provider),
                pallet_resource_market::CapacityCommitment::default(),
                "the failed dispatch committed nothing to the real ledger"
            );

            // The permissionless decision.
            let hash = [42_u8; 32];
            assert_ok!(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                RuntimeOrigin::signed(caller.clone()),
                hash,
                pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                pallet_scheduling::BoundedRequirements {
                    cpu_millicores: 1_000,
                    ram_mb: 100,
                    storage_gb: 10,
                    gpu_count: 0,
                },
                pallet_scheduling::BoundedConstraints {
                    required_zone: BoundedVec::default(),
                    min_reputation_bps: 0,
                    requires_vm: false,
                },
                100,
                pallet_scheduling::SPEC_VERSION_V1,
                pallet_scheduling::BoundedDelivery::default(),
            ));

            // Decision, lease, and reservation committed together.
            let lease_id = pallet_scheduling::ScheduledWorkloads::<Runtime>::get(hash)
                .map(|w| w.lease_id)
                .expect("schedule_workload must record its decision");
            let record = pallet_scheduling::ScheduledLeases::<Runtime>::get(lease_id)
                .expect("the scheduling record must exist");
            assert_eq!(record.provider, provider);
            assert_eq!(record.cpu, 1_000);
            assert_eq!(record.ram, 100);
            assert_eq!(record.storage, 10);
            assert_eq!(
                pallet_resource_market::Committed::<Runtime>::get(&provider),
                pallet_resource_market::CapacityCommitment {
                    cpu: 1_000,
                    ram: 100,
                    storage: 10
                },
                "the requirements are committed against the provider's offer"
            );
            assert!(pallet_openinfra_lease::Leases::<Runtime>::contains_key(
                lease_id
            ));
            let lease = pallet_openinfra_lease::Leases::<Runtime>::get(lease_id).unwrap();
            assert_eq!(lease.provider, provider);
            assert_eq!(lease.consumer, caller);
            assert_eq!(lease.resource_hash, hash);

            // The idempotent replay: the SAME consumer retrying the same
            // workload hash gets the same lease -- nothing reserved twice,
            // no second decision (the relayer-lost-response contract).
            assert_ok!(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                RuntimeOrigin::signed(caller.clone()),
                hash,
                pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                pallet_scheduling::BoundedRequirements {
                    cpu_millicores: 1_000,
                    ram_mb: 100,
                    storage_gb: 10,
                    gpu_count: 0,
                },
                pallet_scheduling::BoundedConstraints {
                    required_zone: BoundedVec::default(),
                    min_reputation_bps: 0,
                    requires_vm: false,
                },
                100,
                pallet_scheduling::SPEC_VERSION_V1,
                pallet_scheduling::BoundedDelivery::default(),
            ));
            assert_eq!(
                pallet_scheduling::ScheduledWorkloads::<Runtime>::get(hash).map(|w| w.lease_id),
                Some(lease_id),
                "the replay resolves to the same lease"
            );
            assert_eq!(
                pallet_resource_market::Committed::<Runtime>::get(&provider),
                pallet_resource_market::CapacityCommitment {
                    cpu: 1_000,
                    ram: 100,
                    storage: 10
                },
                "the replay reserved nothing twice"
            );

            // A DIFFERENT consumer resubmitting the hash is refused: the
            // idempotency key names one workload commitment exactly once,
            // and only its consumer may replay it.
            assert_noop!(
                outcome(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                    RuntimeOrigin::signed(interface::AccountId::from([9_u8; 32])),
                    hash,
                    pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                    pallet_scheduling::BoundedRequirements {
                        cpu_millicores: 1_000,
                        ram_mb: 100,
                        storage_gb: 10,
                        gpu_count: 0,
                    },
                    pallet_scheduling::BoundedConstraints {
                        required_zone: BoundedVec::default(),
                        min_reputation_bps: 0,
                        requires_vm: false,
                    },
                    100,
                    pallet_scheduling::SPEC_VERSION_V1,
                    pallet_scheduling::BoundedDelivery::default(),
                )),
                pallet_scheduling::Error::<Runtime>::WorkloadIdTaken
            );
            assert_eq!(
                pallet_resource_market::Committed::<Runtime>::get(&provider),
                pallet_resource_market::CapacityCommitment {
                    cpu: 1_000,
                    ram: 100,
                    storage: 10
                },
                "the refused replay committed nothing"
            );

            // OQ6's gate against the REAL ledger (issue #228 Phase A
            // follow-up, ADR-047 §4), in three acts:
            // (1) the scheduled provider confirms its own deployment
            // while the lease is alive -- Created, the real pallet-
            // lease's creation state, read through the seam's
            // lease_state;
            // (2) root terminalizes the lease along pallet-lease's
            // transition table (Created -> Active -> Expired; Expired
            // requires block_number >= end), and the provider's late
            // retry is STILL the idempotent no-op -- the replay check
            // precedes the gate, which guards the WRITE;
            // (3) a second lease that terminalizes WITHOUT ever being
            // confirmed is refused by BOTH writers with the dedicated
            // error, and no marker is written.

            // (1) The in-life confirmation: the provider activates the
            // lease, then confirms it (a `Created` lease is refused).
            System::set_block_number(5);
            assert_noop!(
                pallet_scheduling::Pallet::<Runtime>::confirm_deployed_by_provider(
                    RuntimeOrigin::signed(provider.clone()),
                    lease_id
                ),
                pallet_scheduling::Error::<Runtime>::LeaseNotStarted
            );
            assert_ok!(drive_lease(
                lease_id,
                pallet_openinfra_lease::LeaseState::Active
            ));
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::confirm_deployed_by_provider(
                    RuntimeOrigin::signed(provider.clone()),
                    lease_id
                )
            );
            assert_eq!(
                pallet_scheduling::DeployConfirmations::<Runtime>::get(lease_id),
                5
            );

            // (2) Terminalization, then the late retries: Ok no-ops,
            // the marker keeps the first (valid, in-life) confirmation.
            let end = pallet_openinfra_lease::Leases::<Runtime>::get(lease_id)
                .expect("the lease exists")
                .end;
            System::set_block_number(end);
            assert_ok!(drive_lease(
                lease_id,
                pallet_openinfra_lease::LeaseState::Expired
            ));
            // ADR-038 §4's hook (issue #252) fired on this terminal
            // transition against the REAL ledger: the committed capacity
            // is released back to zero, and ADR-047 §4's terminal block
            // is recorded as this transition's block.
            assert_eq!(
                pallet_resource_market::Committed::<Runtime>::get(&provider),
                pallet_resource_market::CapacityCommitment::default(),
                "the terminal transition released the lease's committed capacity"
            );
            assert_eq!(
                pallet_scheduling::TerminalLeaseBlocks::<Runtime>::get(lease_id),
                Some(end),
                "the terminal block is the transition's block"
            );
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::confirm_deployed_by_provider(
                    RuntimeOrigin::signed(provider.clone()),
                    lease_id
                )
            );
            assert_ok!(pallet_scheduling::Pallet::<Runtime>::confirm_deployed(
                governance_origin(),
                lease_id
            ));
            assert_eq!(
                pallet_scheduling::DeployConfirmations::<Runtime>::get(lease_id),
                5,
                "the marker keeps the first (valid, in-life) confirmation"
            );

            // (3) The unconfirmed terminal lease: both writers refused.
            let hash2 = [44_u8; 32];
            assert_ok!(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                RuntimeOrigin::signed(caller.clone()),
                hash2,
                pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                pallet_scheduling::BoundedRequirements {
                    cpu_millicores: 1_000,
                    ram_mb: 100,
                    storage_gb: 10,
                    gpu_count: 0,
                },
                pallet_scheduling::BoundedConstraints {
                    required_zone: BoundedVec::default(),
                    min_reputation_bps: 0,
                    requires_vm: false,
                },
                100,
                pallet_scheduling::SPEC_VERSION_V1,
                pallet_scheduling::BoundedDelivery::default(),
            ));
            let lease_id2 = pallet_scheduling::ScheduledWorkloads::<Runtime>::get(hash2)
                .map(|w| w.lease_id)
                .expect("the second decision is recorded");
            assert_ok!(drive_lease(
                lease_id2,
                pallet_openinfra_lease::LeaseState::Active
            ));
            let end2 = pallet_openinfra_lease::Leases::<Runtime>::get(lease_id2)
                .expect("the second lease exists")
                .end;
            System::set_block_number(end2);
            assert_ok!(drive_lease(
                lease_id2,
                pallet_openinfra_lease::LeaseState::Expired
            ));
            // The second lease's terminal transition released its
            // capacity too: the ledger is back to zero (the first
            // lease's release above already drained the first
            // reservation), and its terminal block is recorded likewise.
            assert_eq!(
                pallet_resource_market::Committed::<Runtime>::get(&provider),
                pallet_resource_market::CapacityCommitment::default(),
                "the second terminal transition released the second lease's capacity"
            );
            assert_eq!(
                pallet_scheduling::TerminalLeaseBlocks::<Runtime>::get(lease_id2),
                Some(end2)
            );
            assert_noop!(
                pallet_scheduling::Pallet::<Runtime>::confirm_deployed_by_provider(
                    RuntimeOrigin::signed(provider.clone()),
                    lease_id2
                ),
                pallet_scheduling::Error::<Runtime>::LeaseTerminalOrExpired
            );
            assert_noop!(
                pallet_scheduling::Pallet::<Runtime>::confirm_deployed(
                    governance_origin(),
                    lease_id2
                ),
                pallet_scheduling::Error::<Runtime>::LeaseTerminalOrExpired
            );
            assert_eq!(
                pallet_scheduling::DeployConfirmations::<Runtime>::get(lease_id2),
                0,
                "the refused confirmation wrote no marker"
            );
        });
    }

    /// ADR-038 §4's terminal-transition hook (issue #252) end to end on
    /// the REAL ledger: each of the three terminal arms -- Active ->
    /// Completed, Active -> Expired, and Disputed -> Completed (the
    /// third terminal path PR #264's review O-1 added) -- releases
    /// exactly the scheduling record's committed amounts from the real
    /// Committed ledger and records the transition's block in the real
    /// TerminalLeaseBlocks map (ADR-047 §4's settle_provider_reward
    /// input). A lease with NO scheduling record (the custodial-bridge
    /// path's shape: a direct create_lease) terminalizes without panic
    /// and without touching the ledger -- the documented no-op, since no
    /// on-chain capacity was ever committed for it -- while still
    /// recording its terminal block.
    #[test]
    fn terminal_transitions_release_capacity_on_the_real_ledger() {
        use frame_support::{assert_ok, BoundedVec};
        use polkadot_sdk::sp_runtime::BuildStorage;
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let provider = interface::AccountId::from([3_u8; 32]);
        let caller = interface::AccountId::from([1_u8; 32]);
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![(provider.clone(), 1_000_000), (caller.clone(), 1_000_000)],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);

            // The same setup as on_chain_scheduling_end_to_end: register,
            // bond, activate, announce an offer, flip §8's flag.
            assert_ok!(
                pallet_provider_registry::Pallet::<Runtime>::register_provider(
                    RuntimeOrigin::signed(provider.clone()),
                    [3_u8; 32]
                )
            );
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::bond_stake(
                RuntimeOrigin::signed(provider.clone()),
                1_000
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::set_status(
                governance_origin(),
                provider.clone(),
                pallet_provider_registry::ProviderStatus::Verified
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::activate(
                RuntimeOrigin::signed(provider.clone())
            ));
            assert_ok!(pallet_resource_market::Pallet::<Runtime>::announce_offer(
                RuntimeOrigin::signed(provider.clone()),
                4_000, // cpu millicores
                4_096, // ram mb
                512,   // storage gb
                BoundedVec::try_from(vec![1_u8]).unwrap()
            ));
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::set_on_chain_scheduling(
                    governance_origin(),
                    true
                )
            );

            // Three scheduled leases, 1_000/100/10 committed each.
            let mut lease_ids = [0_u64; 3];
            for (i, seed) in [51_u8, 52, 53].into_iter().enumerate() {
                assert_ok!(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                    RuntimeOrigin::signed(caller.clone()),
                    [seed; 32],
                    pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                    pallet_scheduling::BoundedRequirements {
                        cpu_millicores: 1_000,
                        ram_mb: 100,
                        storage_gb: 10,
                        gpu_count: 0,
                    },
                    pallet_scheduling::BoundedConstraints {
                        required_zone: BoundedVec::default(),
                        min_reputation_bps: 0,
                        requires_vm: false,
                    },
                    100,
                    pallet_scheduling::SPEC_VERSION_V1,
                    pallet_scheduling::BoundedDelivery::default(),
                ));
                lease_ids[i] = pallet_scheduling::ScheduledWorkloads::<Runtime>::get([seed; 32])
                    .expect("the decision is recorded")
                    .lease_id;
            }
            assert_eq!(
                pallet_resource_market::Committed::<Runtime>::get(&provider),
                pallet_resource_market::CapacityCommitment {
                    cpu: 3_000,
                    ram: 300,
                    storage: 30
                },
                "three reservations committed against the provider's offer"
            );

            // Arm 1 -- Active -> Completed, at block 10.
            assert_ok!(drive_lease(
                lease_ids[0],
                pallet_openinfra_lease::LeaseState::Active
            ));
            System::set_block_number(10);
            assert_ok!(drive_lease(
                lease_ids[0],
                pallet_openinfra_lease::LeaseState::Completed
            ));
            assert_eq!(
                pallet_resource_market::Committed::<Runtime>::get(&provider),
                pallet_resource_market::CapacityCommitment {
                    cpu: 2_000,
                    ram: 200,
                    storage: 20
                },
                "Active -> Completed released exactly the first record's amounts"
            );
            assert_eq!(
                pallet_scheduling::TerminalLeaseBlocks::<Runtime>::get(lease_ids[0]),
                Some(10),
                "the terminal block is the transition's block"
            );

            // Arm 2 -- Active -> Disputed -> Completed, at block 20:
            // Disputed is NOT terminal (the hook must not fire on
            // Active -> Disputed), Completed is, and this arm releases
            // too.
            assert_ok!(drive_lease(
                lease_ids[1],
                pallet_openinfra_lease::LeaseState::Active
            ));
            assert_ok!(drive_lease(
                lease_ids[1],
                pallet_openinfra_lease::LeaseState::Disputed
            ));
            assert_eq!(
                pallet_scheduling::TerminalLeaseBlocks::<Runtime>::get(lease_ids[1]),
                None,
                "Active -> Disputed is not terminal: nothing recorded"
            );
            System::set_block_number(20);
            assert_ok!(drive_lease(
                lease_ids[1],
                pallet_openinfra_lease::LeaseState::Completed
            ));
            assert_eq!(
                pallet_resource_market::Committed::<Runtime>::get(&provider),
                pallet_resource_market::CapacityCommitment {
                    cpu: 1_000,
                    ram: 100,
                    storage: 10
                },
                "Disputed -> Completed released exactly the second record's amounts"
            );
            assert_eq!(
                pallet_scheduling::TerminalLeaseBlocks::<Runtime>::get(lease_ids[1]),
                Some(20)
            );

            // Arm 3 -- Active -> Expired, at the lease's end block.
            assert_ok!(drive_lease(
                lease_ids[2],
                pallet_openinfra_lease::LeaseState::Active
            ));
            let end = pallet_openinfra_lease::Leases::<Runtime>::get(lease_ids[2])
                .expect("the third lease exists")
                .end;
            System::set_block_number(end);
            assert_ok!(drive_lease(
                lease_ids[2],
                pallet_openinfra_lease::LeaseState::Expired
            ));
            assert_eq!(
                pallet_resource_market::Committed::<Runtime>::get(&provider),
                pallet_resource_market::CapacityCommitment::default(),
                "Active -> Expired released the third record: the ledger is back to zero"
            );
            assert_eq!(
                pallet_scheduling::TerminalLeaseBlocks::<Runtime>::get(lease_ids[2]),
                Some(end)
            );

            // The lease-sans-record case on the real ledger: a direct
            // create_lease (the custodial path's shape) has no scheduling
            // record, so no on-chain capacity was ever committed for it.
            // Terminalizing it must not panic and must not touch the
            // ledger -- but its terminal block is recorded regardless.
            let recordless = 5_u64;
            assert_ok!(
                pallet_openinfra_lease::Pallet::<Runtime>::create_lease_internal(
                    caller.clone(),
                    recordless,
                    provider.clone(),
                    [9_u8; 32],
                    100
                )
            );
            assert_ok!(drive_lease(
                recordless,
                pallet_openinfra_lease::LeaseState::Active
            ));
            System::set_block_number(160);
            assert_ok!(drive_lease(
                recordless,
                pallet_openinfra_lease::LeaseState::Completed
            ));
            assert_eq!(
                pallet_resource_market::Committed::<Runtime>::get(&provider),
                pallet_resource_market::CapacityCommitment::default(),
                "no scheduling record: no on-chain capacity was ever committed, nothing to release"
            );
            assert_eq!(
                pallet_scheduling::TerminalLeaseBlocks::<Runtime>::get(recordless),
                Some(160),
                "the terminal block is a property of the lease, recorded regardless"
            );
        });
    }

    /// ADR-054: every way a lease ends gives its GPUs back on the real ledger,
    /// exactly once, and a disputed lease keeps them.
    #[test]
    fn every_lease_end_releases_its_gpus_once() {
        use frame_support::{assert_ok, BoundedVec};
        use pallet_openinfra_lease::LeaseState;
        use pallet_resource_market::CommittedGpus;
        use pallet_scheduling::Pallet as Scheduling;
        use polkadot_sdk::sp_runtime::BuildStorage;
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let tenant = interface::AccountId::from([1_u8; 32]);
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![
                (interface::AccountId::from([3_u8; 32]), 1_000_000),
                (tenant.clone(), 1_000_000),
            ],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);
            let provider = setup_provider(false);
            assert_ok!(Scheduling::<Runtime>::set_on_chain_scheduling(
                governance_origin(),
                true
            ));
            assert_ok!(
                pallet_resource_market::Pallet::<Runtime>::declare_offer_gpu(
                    RuntimeOrigin::signed(provider.clone()),
                    6,
                    BoundedVec::try_from(b"nvidia-t4".to_vec()).unwrap()
                )
            );
            let schedule = |seed: u8| {
                outcome(Scheduling::<Runtime>::schedule_workload(
                    RuntimeOrigin::signed(tenant.clone()),
                    [seed; 32],
                    pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                    pallet_scheduling::BoundedRequirements {
                        cpu_millicores: 100,
                        ram_mb: 10,
                        storage_gb: 1,
                        gpu_count: 1,
                    },
                    pallet_scheduling::BoundedConstraints {
                        required_zone: BoundedVec::default(),
                        min_reputation_bps: 0,
                        requires_vm: false,
                    },
                    100,
                    pallet_scheduling::SPEC_VERSION_V1,
                    pallet_scheduling::BoundedDelivery::default(),
                ))
            };
            let leases: Vec<u64> = (0x60..0x66)
                .map(|seed| {
                    assert_ok!(schedule(seed));
                    pallet_scheduling::ScheduledWorkloads::<Runtime>::get([seed; 32])
                        .unwrap()
                        .lease_id
                })
                .collect();
            let held = || CommittedGpus::<Runtime>::get(&provider);
            assert_eq!(held(), 6);
            assert!(schedule(0x66).is_err(), "no GPU is left");

            // Cancelled before it starts.
            assert_ok!(Scheduling::<Runtime>::cancel_unstarted_lease(
                RuntimeOrigin::signed(tenant.clone()),
                leases[0]
            ));
            assert_eq!(held(), 5);

            for lease in &leases[1..5] {
                assert_ok!(drive_lease(*lease, LeaseState::Active));
            }
            // Completed.
            assert_ok!(drive_lease(leases[1], LeaseState::Completed));
            assert_eq!(held(), 4);
            // Disputed keeps the GPU, the resolution releases it.
            assert_ok!(drive_lease(leases[2], LeaseState::Disputed));
            assert_eq!(held(), 4);
            assert_ok!(drive_lease(leases[2], LeaseState::Completed));
            assert_eq!(held(), 3);
            // Abandoned: it never started.
            System::set_block_number(
                1 + <Runtime as pallet_scheduling::Config>::DeploymentTimeout::get(),
            );
            let abandon = |lease| {
                Scheduling::<Runtime>::abandon_unstarted_lease(
                    RuntimeOrigin::signed(tenant.clone()),
                    lease,
                )
            };
            assert_ok!(abandon(leases[5]));
            assert_eq!(held(), 2);
            // Expired. Abandoning it afterwards gives nothing back twice.
            System::set_block_number(
                pallet_openinfra_lease::Leases::<Runtime>::get(leases[3])
                    .unwrap()
                    .end
                    .max(System::block_number()),
            );
            assert_ok!(drive_lease(leases[3], LeaseState::Expired));
            assert_eq!(held(), 1);
            for lease in [leases[0], leases[1], leases[2], leases[3], leases[5]] {
                let _ = abandon(lease);
            }
            assert_eq!(held(), 1, "the last running lease keeps its GPU");

            // ADR-045 Amendment 10: abandoning an ended lease does not change why it ended.
            use pallet_openinfra_lease::EndReason;
            let ends: Vec<_> = leases
                .iter()
                .map(|lease| {
                    pallet_openinfra_lease::LeaseEnds::<Runtime>::get(lease).map(|end| end.reason)
                })
                .collect();
            assert_eq!(
                ends,
                [
                    Some(EndReason::CancelledBeforeStart),
                    Some(EndReason::TenantStopped),
                    Some(EndReason::GovernanceRuling),
                    Some(EndReason::TermOver),
                    None,
                    Some(EndReason::AbandonedBeforeStart),
                ]
            );
        });
    }

    /// A provider withdraws its offer while a lease runs, then announces
    /// again: the new offer keeps the lease's CPU, RAM, storage and GPUs
    /// reserved, and the end of the lease gives them back.
    #[test]
    fn a_new_offer_still_counts_the_leases_of_the_old_one() {
        use frame_support::{assert_noop, assert_ok, BoundedVec};
        use pallet_openinfra_lease::LeaseState;
        use pallet_resource_market::{Committed, CommittedGpus, Pallet as Market};
        use pallet_scheduling::Pallet as Scheduling;
        use polkadot_sdk::sp_runtime::BuildStorage;
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let tenant = interface::AccountId::from([1_u8; 32]);
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![
                (interface::AccountId::from([3_u8; 32]), 1_000_000),
                (tenant.clone(), 1_000_000),
            ],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);
            let provider = setup_provider(false);
            assert_ok!(Scheduling::<Runtime>::set_on_chain_scheduling(
                governance_origin(),
                true
            ));
            let declare_gpus = || {
                Market::<Runtime>::declare_offer_gpu(
                    RuntimeOrigin::signed(provider.clone()),
                    2,
                    BoundedVec::try_from(b"nvidia-t4".to_vec()).unwrap(),
                )
            };
            let schedule = |seed: u8, cpu_millicores, ram_mb, storage_gb, gpu_count| {
                outcome(Scheduling::<Runtime>::schedule_workload(
                    RuntimeOrigin::signed(tenant.clone()),
                    [seed; 32],
                    pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                    pallet_scheduling::BoundedRequirements {
                        cpu_millicores,
                        ram_mb,
                        storage_gb,
                        gpu_count,
                    },
                    pallet_scheduling::BoundedConstraints {
                        required_zone: BoundedVec::default(),
                        min_reputation_bps: 0,
                        requires_vm: false,
                    },
                    100,
                    pallet_scheduling::SPEC_VERSION_V1,
                    pallet_scheduling::BoundedDelivery::default(),
                ))
            };
            assert_ok!(declare_gpus());
            // Of 4 000 millicores, 4 096 MB, 512 GB and 2 GPUs.
            assert_ok!(schedule(0x70, 3_000, 3_000, 400, 2));
            let lease = pallet_scheduling::ScheduledWorkloads::<Runtime>::get([0x70; 32])
                .unwrap()
                .lease_id;
            assert_ok!(drive_lease(lease, LeaseState::Active));

            assert_ok!(Market::<Runtime>::remove_offer(RuntimeOrigin::signed(
                provider.clone()
            )));
            assert_ok!(Market::<Runtime>::announce_offer(
                RuntimeOrigin::signed(provider.clone()),
                4_000,
                4_096,
                512,
                BoundedVec::default()
            ));
            assert_ok!(declare_gpus());

            for (seed, cpu, ram, storage, gpus) in [
                (0x71, 1_001, 1, 1, 0),
                (0x72, 1, 1_097, 1, 0),
                (0x73, 1, 1, 113, 0),
                (0x74, 1, 1, 1, 1),
            ] {
                assert_noop!(
                    schedule(seed, cpu, ram, storage, gpus),
                    pallet_scheduling::Error::<Runtime>::NoEligibleProvider
                );
            }

            assert_ok!(drive_lease(lease, LeaseState::Completed));
            assert!(!Committed::<Runtime>::contains_key(&provider));
            assert!(!CommittedGpus::<Runtime>::contains_key(&provider));
            assert_ok!(schedule(0x75, 4_000, 4_096, 512, 2));
        });
    }

    /// ADR-073 Amendment 2: the storage key and value the Go reader decodes
    /// (`internal/queueregistry`, `TestReaderMatchesTheRuntime`).
    #[test]
    fn queue_registry_storage_layout() {
        let owner = interface::AccountId::from([5_u8; 32]);
        let key = pallet_queue_registry::Queues::<Runtime>::hashed_key_for(&owner, [9_u8; 32]);
        let value = pallet_queue_registry::QueueRecord {
            commitment: [2; 32],
            version: 3,
            retired: true,
        }
        .encode();
        let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        assert_eq!(hex(&key), "670cb6c350ddd61762549522235660d5b5cd230cad01da4acb0378dad6ed82e97761d915d8128235013205e44e6f9d400505050505050505050505050505050505050505050505050505050505050505c31a7a4064b2bdc1adbe1a0157befeb00909090909090909090909090909090909090909090909090909090909090909");
        assert_eq!(
            hex(&value),
            "02020202020202020202020202020202020202020202020202020202020202020300000001"
        );
    }

    // --- ADR-047 §4 (issue #231 slice 3): settle_provider_reward -------

    /// The accounts + lease of a fully eligible `settle_provider_reward`
    /// scenario on the REAL ledger (see [`settle_eligible_lease`]).
    struct SettleFixture {
        lease_id: u64,
        provider: interface::AccountId,
        third_party: interface::AccountId,
    }

    /// Builds the fully eligible one-shot scenario end to end on the real
    /// pallets -- the wiring test ADR-047 §4's inputs need: a registered,
    /// bonded, Active provider with its REAL Ed25519 key (the escrow
    /// verifies evidence signatures against it), an announced offer, §8's
    /// flag flipped, a treasury configured (ADR-030's fee split fails
    /// closed without one), and then the whole lifecycle: tenant-signed
    /// `schedule_workload` -> Created -> Active -> the provider's own
    /// `confirm_deployed_by_provider` (ADR-044 §2/§3) -> the tenant funds
    /// the escrow (ADR-029/045) -> `complete_and_payout` at block 10 with
    /// provider-signed evidence (charge 20 at the 2/cpu rate), a closing that
    /// completes the lease (ADR-029 Amendment 2, firing #252's hook: the
    /// terminal block is recorded). Returns the ext and
    /// the fixture; the caller advances the block past the dispute window
    /// (settled at 10 + `EscrowDisputeWindow`) and settles.
    fn settle_eligible_lease() -> (sp_io::TestExternalities, SettleFixture) {
        use frame_support::{assert_ok, BoundedVec};
        use polkadot_sdk::sp_runtime::BuildStorage;
        use sp_core::crypto::Pair as _;

        let tenant = interface::AccountId::from([1_u8; 32]);
        let third_party = interface::AccountId::from([4_u8; 32]);
        let treasury = interface::AccountId::from([5_u8; 32]);
        let provider_pair = sp_core::ed25519::Pair::from_seed(&[0x47_u8; 32]);
        let provider_key: [u8; 32] = provider_pair.public().into();
        let provider = interface::AccountId::from(provider_key);

        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![
                (provider.clone(), 1_000_000),
                (tenant.clone(), 1_000_000),
                (third_party.clone(), 1_000_000),
                (treasury.clone(), 1_000),
            ],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        let fixture = ext.execute_with(|| {
            System::set_block_number(1);
            assert_ok!(
                pallet_provider_registry::Pallet::<Runtime>::register_provider(
                    RuntimeOrigin::signed(provider.clone()),
                    provider_key
                )
            );
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::bond_stake(
                RuntimeOrigin::signed(provider.clone()),
                1_000
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::set_status(
                governance_origin(),
                provider.clone(),
                pallet_provider_registry::ProviderStatus::Verified
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::activate(
                RuntimeOrigin::signed(provider.clone())
            ));
            assert_ok!(pallet_resource_market::Pallet::<Runtime>::announce_offer(
                RuntimeOrigin::signed(provider.clone()),
                4_000, // cpu millicores
                4_096, // ram mb
                512,   // storage gb
                BoundedVec::try_from(vec![1_u8]).unwrap()
            ));
            // ADR-030: the fee split fails closed without a treasury --
            // configure it the way governance would.
            assert_ok!(pallet_escrow::Pallet::<Runtime>::set_treasury_account(
                governance_origin(),
                treasury.clone()
            ));
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::set_on_chain_scheduling(
                    governance_origin(),
                    true
                )
            );
            // The tenant signs schedule_workload itself (ADR-045 §1: the
            // signer IS the identity) -- the lease's consumer is the
            // tenant, and the scheduling record carries the committed
            // amounts §4's resource-units input reads.
            assert_ok!(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                RuntimeOrigin::signed(tenant.clone()),
                [0x47_u8; 32],
                pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                pallet_scheduling::BoundedRequirements {
                    cpu_millicores: 1_000,
                    ram_mb: 100,
                    storage_gb: 10,
                    gpu_count: 0,
                },
                pallet_scheduling::BoundedConstraints {
                    required_zone: BoundedVec::default(),
                    min_reputation_bps: 0,
                    requires_vm: false,
                },
                100,
                pallet_scheduling::SPEC_VERSION_V1,
                pallet_scheduling::BoundedDelivery::default(),
            ));
            let lease_id = pallet_scheduling::ScheduledWorkloads::<Runtime>::get([0x47_u8; 32])
                .expect("the decision is recorded")
                .lease_id;
            assert_ok!(drive_lease(
                lease_id,
                pallet_openinfra_lease::LeaseState::Active
            ));
            // The provider confirms its own deployment (the marker is
            // written at block 1 -- §4's duration starts here).
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::confirm_deployed_by_provider(
                    RuntimeOrigin::signed(provider.clone()),
                    lease_id
                )
            );
            // The tenant funds the escrow for the lease's provider. The chain
            // clock (milliseconds) bounds what a statement may charge.
            pallet_timestamp::Now::<Runtime>::put(1_700_000_000_000);
            assert_ok!(pallet_escrow::Pallet::<Runtime>::fund_escrow(
                RuntimeOrigin::signed(tenant.clone()),
                lease_id,
                provider.clone(),
                1_000,
                pallet_escrow::PriceSchedule {
                    cpu_core_second: 2,
                    ram_mb_second: 1,
                    storage_gb_second: 3,
                    network_mb: 5,
                },
                1,
                // The reserved resources of the scheduled lease above.
                pallet_escrow::UsageLimits {
                    cpu_millicores: 1_000,
                    ram_mb: 100,
                    storage_gb: 10,
                    network_mb_per_second: 0,
                },
            ));
            // Block 10: the (only) period settles through
            // complete_and_payout -- 10 cpu core-seconds at 2 = 20.
            System::set_block_number(10);
            pallet_timestamp::Now::<Runtime>::put(1_700_000_010_000);
            let mut evidence = pallet_escrow::MeteringSummary {
                workload_id: BoundedVec::try_from(b"settle-fixture".to_vec()).unwrap(),
                lease_id,
                sequence: 1,
                period_start: 1_700_000_000,
                period_end: 1_700_000_010,
                metering_schema_version: 1,
                cpu_core_seconds: 10,
                ram_mb_seconds: 0,
                storage_gb_seconds: 0,
                network_egress_mb: 0,
                network_ingress_mb: 0,
                gpu_seconds: 0,
                final_statement: true,
                signature: [0u8; 64],
            };
            let payload = pallet_escrow::Pallet::<Runtime>::metering_signing_payload(&evidence);
            evidence.signature = provider_pair.sign(&payload).0;
            assert_ok!(pallet_escrow::Pallet::<Runtime>::complete_and_payout(
                RuntimeOrigin::signed(third_party.clone()),
                lease_id,
                evidence
            ));
            // The accepted closing completed the lease (ADR-029 Amendment 2),
            // and the terminal arm recorded the terminal block (#252's hook,
            // §4's duration end point).
            assert_eq!(
                pallet_openinfra_lease::Leases::<Runtime>::get(lease_id).map(|lease| lease.state),
                Some(pallet_openinfra_lease::LeaseState::Completed)
            );
            assert_eq!(
                pallet_scheduling::TerminalLeaseBlocks::<Runtime>::get(lease_id),
                Some(10)
            );
            System::set_block_number(20);
            SettleFixture {
                lease_id,
                provider,
                third_party,
            }
        });
        (ext, fixture)
    }

    /// ADR-029 Amendment 2 §4 (issue #51): a provider that ends a healthy
    /// lease early loses only the rest of that lease. It is paid for what it
    /// measured, the tenant takes the remainder back, the penalty for a breach
    /// comes from the bond, and its other lease goes on being billed and paid.
    #[test]
    fn a_provider_that_stops_early_loses_only_future_income() {
        use frame_support::{assert_ok, traits::Currency};
        use sp_core::crypto::Pair as _;

        const START_MS: u64 = 1_700_000_000_000;
        let (mut ext, fixture) = settle_eligible_lease();
        ext.execute_with(|| {
            let tenant = interface::AccountId::from([1_u8; 32]);
            let provider = fixture.provider.clone();
            let submitter = RuntimeOrigin::signed(fixture.third_party.clone());
            let window = EscrowDisputeWindow::get();
            // The charge of the fixture's own lease is paid first.
            let at = |block: u32| {
                System::set_block_number(block);
                pallet_timestamp::Now::<Runtime>::put(START_MS + u64::from(block) * 3_000);
            };
            at(11 + window);
            assert_ok!(Escrow::release_payout(submitter.clone(), fixture.lease_id));

            let open_lease = |workload: [u8; 32]| {
                assert_ok!(Scheduling::schedule_workload(
                    RuntimeOrigin::signed(tenant.clone()),
                    workload,
                    pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                    pallet_scheduling::BoundedRequirements {
                        cpu_millicores: 1_000,
                        ram_mb: 100,
                        storage_gb: 10,
                        gpu_count: 0,
                    },
                    pallet_scheduling::BoundedConstraints {
                        required_zone: BoundedVec::default(),
                        min_reputation_bps: 0,
                        requires_vm: false,
                    },
                    10_000,
                    pallet_scheduling::SPEC_VERSION_V1,
                    pallet_scheduling::BoundedDelivery::default(),
                ));
                let lease_id = pallet_scheduling::ScheduledWorkloads::<Runtime>::get(workload)
                    .expect("scheduled")
                    .lease_id;
                assert_ok!(drive_lease(
                    lease_id,
                    pallet_openinfra_lease::LeaseState::Active
                ));
                assert_ok!(Escrow::fund_escrow(
                    RuntimeOrigin::signed(tenant.clone()),
                    lease_id,
                    provider.clone(),
                    1_000,
                    pallet_escrow::PriceSchedule {
                        cpu_core_second: 2,
                        ram_mb_second: 0,
                        storage_gb_second: 0,
                        network_mb: 0,
                    },
                    1,
                    pallet_escrow::UsageLimits {
                        cpu_millicores: 1_000,
                        ram_mb: 100,
                        storage_gb: 10,
                        network_mb_per_second: 0,
                    },
                ));
                lease_id
            };
            let statement = |lease_id, sequence, cpu_core_seconds, final_statement| {
                let now = pallet_timestamp::Now::<Runtime>::get() / 1_000;
                let mut evidence = pallet_escrow::MeteringSummary {
                    workload_id: BoundedVec::try_from(b"early-stop".to_vec()).unwrap(),
                    lease_id,
                    sequence,
                    period_start: now - 10,
                    period_end: now,
                    metering_schema_version: 1,
                    cpu_core_seconds,
                    ram_mb_seconds: 0,
                    storage_gb_seconds: 0,
                    network_egress_mb: 0,
                    network_ingress_mb: 0,
                    gpu_seconds: 0,
                    final_statement,
                    signature: [0u8; 64],
                };
                let payload = Escrow::metering_signing_payload(&evidence);
                evidence.signature = sp_core::ed25519::Pair::from_seed(&[0x47_u8; 32])
                    .sign(&payload)
                    .0;
                evidence
            };

            let stopped = open_lease([0x51; 32]);
            let kept = open_lease([0x52; 32]);
            let tenant_before = Balances::free_balance(&tenant);
            let provider_before = Balances::free_balance(&provider);

            // Far from its end, the provider closes the first lease: 50 is
            // owed, 950 goes back at once, with the tenant's scheduling deposit.
            let stop_block = 100 + window;
            at(stop_block);
            assert_ok!(Escrow::complete_and_payout(
                submitter.clone(),
                stopped,
                statement(stopped, 1, 25, true)
            ));
            assert_eq!(
                pallet_openinfra_lease::Leases::<Runtime>::get(stopped).map(|lease| lease.state),
                Some(pallet_openinfra_lease::LeaseState::Completed)
            );
            assert_eq!(
                Balances::free_balance(&tenant),
                tenant_before + 950 + SchedulingDeposit::get()
            );

            // The breach penalty takes the whole bond, and suspends.
            let issuance = <Balances as Currency<_>>::total_issuance();
            let (slashed, suspended) =
                ProviderRegistry::slash_bond(&provider, MinProviderStake::get());
            assert_eq!((slashed, suspended), (MinProviderStake::get(), true));
            assert_eq!(
                <Balances as Currency<_>>::total_issuance(),
                issuance - slashed
            );
            assert_eq!(Balances::free_balance(&provider), provider_before);

            // The other lease is billed after that, and both charges are paid
            // when their window closes. The network's 1 percent is 1 on the second
            // charge and rounds to nothing on the first.
            at(stop_block + 1);
            assert_ok!(Escrow::stream_settle(
                submitter.clone(),
                kept,
                statement(kept, 1, 50, false)
            ));
            assert_eq!(
                pallet_openinfra_lease::Leases::<Runtime>::get(kept).map(|lease| lease.state),
                Some(pallet_openinfra_lease::LeaseState::Active)
            );
            at(stop_block + 2 + window);
            assert_ok!(Escrow::release_payout(submitter.clone(), stopped));
            assert_ok!(Escrow::release_payout(submitter, kept));
            assert_eq!(Balances::free_balance(&provider), provider_before + 50 + 99);
        });
    }

    /// ADR-047 §4 + Amendment 2 test 8, end to end on the REAL ledger: a
    /// NON-Agent third party settles the eligible lease, and the points
    /// go to the lease's provider -- not to the caller. This is also the
    /// wiring test for §4's four read-only bridges: every input (the
    /// lease, the deploy confirmation, the terminal block, the scheduling
    /// record, the escrow, the reputation dimensions) is read through
    /// them from the real pallets' storage, and the escrow's new
    /// `last_period_end_block` field is asserted written by the real
    /// `complete_and_payout`.
    ///
    /// The expected points, from the fixture's inputs: resource units
    /// 1_000 + 100 + 10 = 1_110; duration = terminal (10, the closing) - confirmed
    /// (1) = 9 (one-shot: no clip); reputation = no stored score -> 0
    /// (the neutral 1.0x); availability = the default vector's 500 ->
    /// 5_000 bps -> 50 percent. 1_110 * 9 * 1_000 * 50 / 100_000 =
    /// 4_995.
    #[test]
    fn settle_provider_reward_settles_a_real_lease_for_the_provider_not_the_caller() {
        use frame_support::{assert_noop, assert_ok};
        let (mut ext, fixture) = settle_eligible_lease();
        ext.execute_with(|| {
            // Past the dispute window of the escrow settled at block 10.
            System::set_block_number(11 + EscrowDisputeWindow::get());

            // The escrow's block field, written by the real ledger's
            // complete_and_payout (Amendment 2 §2's writer).
            let escrow = pallet_escrow::Escrows::<Runtime>::get(fixture.lease_id).unwrap();
            assert_eq!(escrow.last_period_end_block, Some(10));

            // A third party -- no role in the lease -- settles.
            assert_ok!(
                pallet_openinfra_rewards::Pallet::<Runtime>::settle_provider_reward(
                    RuntimeOrigin::signed(fixture.third_party.clone()),
                    fixture.lease_id
                )
            );
            assert_eq!(
                pallet_openinfra_rewards::RewardBalances::<Runtime>::get(&fixture.provider),
                4_995
            );
            assert_eq!(
                pallet_openinfra_rewards::RewardBalances::<Runtime>::get(&fixture.third_party),
                0,
                "the caller earns nothing from settling someone else's lease"
            );
            assert_eq!(
                pallet_openinfra_rewards::ProcessedLeases::<Runtime>::get(fixture.lease_id),
                Some(4_995)
            );
            let found = System::events().into_iter().any(|record| {
                matches!(
                    record.event,
                    RuntimeEvent::Rewards(pallet_openinfra_rewards::Event::RewardSettled {
                        lease_id,
                        provider,
                        points: 4_995,
                    }) if lease_id == fixture.lease_id && provider == fixture.provider
                )
            });
            assert!(
                found,
                "RewardSettled was not emitted with the expected fields"
            );

            // Once per lease: a second call -- from anyone -- is refused.
            assert_noop!(
                pallet_openinfra_rewards::Pallet::<Runtime>::settle_provider_reward(
                    RuntimeOrigin::signed(fixture.provider.clone()),
                    fixture.lease_id
                ),
                pallet_openinfra_rewards::Error::<Runtime>::LeaseAlreadyRewarded
            );
        });
    }

    /// ADR-047 slice 5 (issue #231) / ADR-043 §2's kill test: rounds and
    /// rewards keep running with no Control Plane. The lifecycle is the
    /// same real-ledger scenario as `settle_provider_reward_settles_...`;
    /// what this adds is the claim that matters for the kill test. After
    /// the fixture's setup, every step is either a signed extrinsic from
    /// a tenant or a provider or a third party, or a block hook driven by
    /// block production. No root origin and no Control Plane account is
    /// used. (The fixture's own root calls -- provider status, the offer
    /// flag, the treasury, lease activation -- are the same configuration
    /// steps the other settle tests use.)
    ///
    /// Asserted, in order:
    /// 1. Rounds advance on their own. Blocks 0..=450 are driven through
    ///    `NetworkValidator`'s hook, and `current_round()` follows the
    ///    block number. The round seed is absent before a round's first
    ///    block and present at every block from it on, checked before and
    ///    after the hook at each block.
    /// 2. Rewards settle with no operator. Past the dispute window, a
    ///    third party with no role in the lease calls
    ///    `settle_provider_reward`. The points (4_995, the same
    ///    arithmetic as the sibling test) go to the provider, and the
    ///    second call is refused.
    ///
    /// 3. The validator challenge path runs with no operator. Six fresh
    ///    accounts register as Network Validators with the minimum stake.
    ///    For the ended round 5 (inside the closing window), the committee
    ///    of five draws from them, and the sixth is the outsider. Evidence
    ///    is admitted only from assigned members, once per validator.
    ///    `close_round` is refused
    ///    before quorum and for an open or out-of-window round, then
    ///    commits the median (7_000) to reputation, and accrues
    ///    points only to the three submissions that survived trimming.
    ///    The round cannot be closed twice or re-submitted.
    #[test]
    fn rounds_and_rewards_run_on_chain_alone_with_no_control_plane() {
        use frame_support::{assert_noop, assert_ok, traits::Hooks as _};
        let (mut ext, fixture) = settle_eligible_lease();
        ext.execute_with(|| {
            // 1. Rounds run on block production alone.
            for block in 0..=450_u32 {
                System::set_block_number(block);
                let round_length = ValidatorRoundLength::get();
                let want_round = u64::from(block) / round_length;
                let is_round_start = u64::from(block) % round_length == 0;
                // Before the hook: a round's seed is absent at its first
                // block (not yet written) and present at every later
                // block of that round (written at the start).
                assert_eq!(
                    pallet_network_validator::RoundSeed::<Runtime>::contains_key(want_round),
                    !is_round_start,
                    "block {block}: before the hook, round {want_round} seed presence"
                );
                NetworkValidator::on_initialize(block);
                assert_eq!(
                    NetworkValidator::current_round().expect("RoundLength is nonzero"),
                    want_round,
                    "block {block}"
                );
                // After the hook: the seed is present at every block of
                // the round. (This test does not assert that the hook
                // skips non-start blocks; it checks presence only.)
                assert!(
                    pallet_network_validator::RoundSeed::<Runtime>::contains_key(want_round),
                    "block {block}: round {want_round} has no seed after the hook"
                );
            }
            assert_eq!(NetworkValidator::current_round().expect("nonzero"), 4);

            // 2. Rewards settle with no operator, once the dispute window of
            // the escrow settled at block 10 has passed. The clock then
            // returns to block 450 for the round scenario below.
            System::set_block_number(11 + EscrowDisputeWindow::get());
            assert_ok!(
                pallet_openinfra_rewards::Pallet::<Runtime>::settle_provider_reward(
                    RuntimeOrigin::signed(fixture.third_party.clone()),
                    fixture.lease_id
                )
            );
            assert_eq!(
                pallet_openinfra_rewards::RewardBalances::<Runtime>::get(&fixture.provider),
                4_995
            );
            assert_noop!(
                pallet_openinfra_rewards::Pallet::<Runtime>::settle_provider_reward(
                    RuntimeOrigin::signed(fixture.provider.clone()),
                    fixture.lease_id
                ),
                pallet_openinfra_rewards::Error::<Runtime>::LeaseAlreadyRewarded
            );
            System::set_block_number(450);

            // 3. The validator challenge path, with no operator. Six
            // fresh accounts fund themselves through `Currency` (not a
            // root call) and register with the minimum stake. None of
            // them is a bonded provider or an escrow payer.
            use frame_support::traits::Currency as _;
            let validators: Vec<interface::AccountId> = (10_u8..16)
                .map(|n| interface::AccountId::from([n; 32]))
                .collect();
            for validator in &validators {
                let _ = pallet_balances::Pallet::<Runtime>::deposit_creating(validator, 10_000);
                assert_ok!(NetworkValidator::register_validator(
                    RuntimeOrigin::signed(validator.clone()),
                    MinValidatorStake::get()
                ));
            }
            let provider = fixture.provider.clone();
            // They take seats from the next round's first block: run into
            // round 5 (seats fixed at block 500), then into round 6, where
            // round 5 has ended and is inside the closing window.
            for block in 451..=650_u32 {
                System::set_block_number(block);
                NetworkValidator::on_initialize(block);
            }
            let round = 5_u64;
            let dimension = pallet_network_validator::ScoreDimension::Reliability;
            let committee = NetworkValidator::committee(&provider, round);
            assert_eq!(committee.len(), 5, "target committee of five");
            let outsider = validators
                .iter()
                .find(|validator| !committee.contains(validator))
                .expect("six validators, five on the committee")
                .clone();
            let submit = |who: &interface::AccountId, round: u64, score: u16, hash: u8| {
                NetworkValidator::submit_evidence(
                    RuntimeOrigin::signed(who.clone()),
                    provider.clone(),
                    round,
                    dimension,
                    score,
                    10,
                    [hash; 32],
                )
            };

            // Refusals on the submission path.
            assert_noop!(
                submit(&outsider, round, 6_000, 0xA0),
                pallet_network_validator::Error::<Runtime>::NotAssignedToRound
            );
            assert_noop!(
                submit(&provider, round, 6_000, 0xA1),
                pallet_network_validator::Error::<Runtime>::NotAnActiveValidator
            );
            assert_noop!(
                submit(&committee[0], 2, 6_000, 0xA2),
                pallet_network_validator::Error::<Runtime>::RoundNotOpen
            );
            assert_noop!(
                submit(&committee[0], round, 10_001, 0xA3),
                pallet_network_validator::Error::<Runtime>::ScoreOutOfBounds
            );

            // First submission, then the refusals that depend on it.
            assert_ok!(submit(&committee[0], round, 5_000, 0x01));
            assert_noop!(
                submit(&committee[0], round, 6_000, 0x02),
                pallet_network_validator::Error::<Runtime>::DuplicateSubmission
            );
            assert_ok!(submit(&committee[1], round, 6_000, 0x02));

            // Two submissions is below MinQuorum (3): closing is refused,
            // and so is closing a round that has not ended yet.
            assert_noop!(
                NetworkValidator::close_round(
                    RuntimeOrigin::signed(outsider.clone()),
                    provider.clone(),
                    round,
                    dimension
                ),
                pallet_network_validator::Error::<Runtime>::QuorumNotReached
            );
            assert_noop!(
                NetworkValidator::close_round(
                    RuntimeOrigin::signed(outsider.clone()),
                    provider.clone(),
                    6,
                    dimension
                ),
                pallet_network_validator::Error::<Runtime>::RoundNotEnded
            );
            assert_noop!(
                NetworkValidator::close_round(
                    RuntimeOrigin::signed(outsider.clone()),
                    provider.clone(),
                    0,
                    dimension
                ),
                pallet_network_validator::Error::<Runtime>::RoundOutsideClosingWindow
            );

            // The remaining three committee members complete the round.
            assert_ok!(submit(&committee[2], round, 7_000, 0x03));
            assert_ok!(submit(&committee[3], round, 8_000, 0x04));
            assert_ok!(submit(&committee[4], round, 9_000, 0x05));

            // Any active validator may close, including one off the
            // committee. The median of 5_000..9_000 is 7_000. Trimming leaves
            // 6_000..8_000, and only those three earn points.
            assert_ok!(NetworkValidator::close_round(
                RuntimeOrigin::signed(outsider.clone()),
                provider.clone(),
                round,
                dimension
            ));
            assert_eq!(
                pallet_reputation::Pallet::<Runtime>::dimension_score_bps(
                    &provider,
                    pallet_reputation::pallet::VectorDimension::Reliability
                ),
                7_000
            );
            let points = ValidatorPointsPerAcceptedSubmission::get();
            assert_eq!(
                pallet_openinfra_rewards::RewardBalances::<Runtime>::get(&committee[0]),
                0,
                "the lowest score is trimmed"
            );
            for survivor in &committee[1..4] {
                assert_eq!(
                    pallet_openinfra_rewards::RewardBalances::<Runtime>::get(survivor),
                    points
                );
            }
            assert_eq!(
                pallet_openinfra_rewards::RewardBalances::<Runtime>::get(&committee[4]),
                0,
                "the highest score is trimmed"
            );

            // A closed round is closed for good: no second close, and no
            // late evidence for it.
            assert_noop!(
                NetworkValidator::close_round(
                    RuntimeOrigin::signed(outsider.clone()),
                    provider.clone(),
                    round,
                    dimension
                ),
                pallet_network_validator::Error::<Runtime>::RoundAlreadyClosed
            );
            assert_noop!(
                submit(&committee[0], round, 5_000, 0x06),
                pallet_network_validator::Error::<Runtime>::RoundAlreadyClosed
            );
        });
    }

    /// A replica group of any allowed size has to fit in one extrinsic, or
    /// the chain refuses it before it runs.
    #[test]
    fn every_replica_group_size_fits_in_a_block() {
        use polkadot_sdk::frame_support::{dispatch::DispatchClass, traits::Get};
        use polkadot_sdk::frame_system::limits::BlockWeights;

        let limits: BlockWeights = <Runtime as frame_system::Config>::BlockWeights::get();
        let max = limits
            .get(DispatchClass::Normal)
            .max_extrinsic
            .expect("normal extrinsics are bounded");
        let most = <Runtime as pallet_scheduling::Config>::MaxReplicasPerGroup::get();
        for replicas in 1..=most {
            let weight =
                <SchedulingWeightInfo as pallet_scheduling::WeightInfo>::schedule_replica_group(
                    replicas,
                    replicas * 2,
                    MaxSchedulableProviders::get(),
                );
            assert!(weight.all_lte(max), "{replicas} replicas: {weight:?}");
        }
    }

    /// Every call measured here has to fit in one extrinsic
    /// with its arguments at their bounds: its declared weight plus the
    /// signed extensions'. A call that does not is refused before it runs.
    #[test]
    fn every_measured_call_fits_in_a_block() {
        use polkadot_sdk::frame_support::dispatch::{DispatchClass, GetDispatchInfo};
        use polkadot_sdk::frame_system::limits::BlockWeights;
        use polkadot_sdk::sp_runtime::{generic::Era, traits::TransactionExtension};

        let limits: BlockWeights = <Runtime as frame_system::Config>::BlockWeights::get();
        let max = limits
            .get(DispatchClass::Normal)
            .max_extrinsic
            .expect("normal extrinsics are bounded");
        let extensions: TxExtension = (
            frame_system::AuthorizeCall::new(),
            frame_system::CheckNonZeroSender::new(),
            frame_system::CheckSpecVersion::new(),
            frame_system::CheckTxVersion::new(),
            frame_system::CheckGenesis::new(),
            CheckMortalEra(Era::mortal(64, 0), core::marker::PhantomData),
            pallet_keys::CheckRetiredKey::new(),
            frame_system::CheckNonce::from(0),
            frame_system::CheckWeight::new(),
            frame_system::WeightReclaim::new(),
            pallet_transaction_payment::ChargeTransactionPayment::from(0),
        );
        let weight = |call: &RuntimeCall| {
            call.get_dispatch_info()
                .call_weight
                .saturating_add(extensions.weight(call))
        };

        let who = interface::AccountId::from([1u8; 32]);
        let hash = [1u8; 32];
        let replicas = <Runtime as pallet_scheduling::Config>::MaxReplicasPerGroup::get();
        let delivery = pallet_scheduling::BoundedDelivery::try_from(vec![
            [0u8; pallet_scheduling::MAX_DELIVERY_LOCATOR_LEN];
            2
        ])
        .expect("two locators");
        let requirements = pallet_scheduling::BoundedRequirements {
            cpu_millicores: 1,
            ram_mb: 1,
            storage_gb: 1,
            gpu_count: u8::MAX,
        };
        let constraints = pallet_scheduling::BoundedConstraints::<Runtime> {
            required_zone: vec![b'z'; MaxZoneLen::get() as usize]
                .try_into()
                .expect("at the bound"),
            min_reputation_bps: 10_000,
            requires_vm: true,
        };

        let price = pallet_escrow::PriceSchedule {
            cpu_core_second: 1,
            ram_mb_second: 1,
            storage_gb_second: 1,
            network_mb: 1,
        };
        let statement = |final_statement| pallet_escrow::MeteringSummary {
            workload_id: vec![b'w'; 64].try_into().expect("at the bound"),
            lease_id: 1,
            sequence: 1,
            period_start: 0,
            period_end: u64::MAX,
            metering_schema_version: 1,
            cpu_core_seconds: u64::MAX,
            ram_mb_seconds: u64::MAX,
            storage_gb_seconds: u64::MAX,
            network_egress_mb: u64::MAX,
            network_ingress_mb: u64::MAX,
            gpu_seconds: u64::MAX,
            final_statement,
            signature: [0; 64],
        };

        let dimension = pallet_network_validator::ScoreDimension::Compute;
        let calls: Vec<RuntimeCall> = vec![
            pallet_scheduling::Call::schedule_replica_group {
                group_commitment: hash,
                workload_id_hashes: vec![hash; replicas as usize]
                    .try_into()
                    .expect("at the bound"),
                deliveries: vec![delivery; replicas as usize]
                    .try_into()
                    .expect("at the bound"),
                profile: pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                requirements,
                constraints,
                duration: 1,
                spec_version: pallet_scheduling::SPEC_VERSION_V2,
            }
            .into(),
            pallet_scheduling::Call::abandon_unstarted_lease { lease_id: 1 }.into(),
            pallet_scheduling::Call::cancel_unstarted_lease { lease_id: 1 }.into(),
            pallet_openinfra_lease::Call::expire_lease { lease_id: 1 }.into(),
            pallet_openinfra_lease::Call::close_unstarted_lease { lease_id: 1 }.into(),
            pallet_openinfra_lease::Call::request_completion { lease_id: 1 }.into(),
            pallet_mesh::Call::join_network {
                lease_id: 1,
                network_tag: hash,
            }
            .into(),
            pallet_mesh::Call::publish_mesh_key {
                lease_id: 1,
                wg_public_key: hash,
            }
            .into(),
            pallet_mesh::Call::leave_network { lease_id: 1 }.into(),
            pallet_gateway::Call::register {
                endpoint: vec![b'g'; MaxGatewayEndpointLen::get() as usize]
                    .try_into()
                    .expect("at the bound"),
                transport_key: hash,
            }
            .into(),
            pallet_gateway::Call::deregister {}.into(),
            pallet_gateway::Call::update {
                endpoint: vec![b'g'; MaxGatewayEndpointLen::get() as usize]
                    .try_into()
                    .expect("at the bound"),
                transport_key: hash,
            }
            .into(),
            pallet_gateway::Call::set_bond_amount { amount: u64::MAX }.into(),
            pallet_storage::Call::set_manifest {
                bucket_id: hash,
                sequence: 1,
                manifest_id: [1; 16],
                blob_id: hash,
                holders: vec![who.clone(); pallet_storage::MAX_HOLDERS as usize]
                    .try_into()
                    .expect("at the bound"),
            }
            .into(),
            pallet_storage::Call::remove_bucket { bucket_id: hash }.into(),
            pallet_storage::Call::propose_commitment {
                node: who.clone(),
                sequence: 1,
                root_hash: hash,
                leaf_count: 1,
            }
            .into(),
            pallet_storage::Call::withdraw_proposal { node: who.clone() }.into(),
            pallet_storage::Call::reject_proposal {
                tenant: who.clone(),
            }
            .into(),
            pallet_storage::Call::remove_expired_proposal {
                node: who.clone(),
                tenant: who.clone(),
            }
            .into(),
            pallet_storage::Call::accept_commitment {
                tenant: who.clone(),
                sequence: 1,
                root_hash: hash,
                leaf_count: 1,
            }
            .into(),
            pallet_storage::Call::end_commitment {
                node: who.clone(),
                tenant: who.clone(),
            }
            .into(),
            pallet_storage::Call::clear_commitment {
                node: who.clone(),
                tenant: who.clone(),
            }
            .into(),
            pallet_storage::Call::prune_spans {
                node: who.clone(),
                tenant: who.clone(),
            }
            .into(),
            pallet_storage::Call::remove_day {
                node: who.clone(),
                day: u64::MAX,
            }
            .into(),
            pallet_epoch::Call::create {
                resource: hash,
                writer: who.clone(),
                group_hash: hash,
            }
            .into(),
            pallet_epoch::Call::advance {
                resource: hash,
                expected_epoch: 1,
                new_writer: who.clone(),
                group_hash: hash,
            }
            .into(),
            pallet_epoch::Call::remove { resource: hash }.into(),
            pallet_queue_registry::Call::register {
                queue_id_hash: hash,
                commitment: hash,
            }
            .into(),
            pallet_queue_registry::Call::update_commitment {
                queue_id_hash: hash,
                commitment: hash,
            }
            .into(),
            pallet_queue_registry::Call::retire {
                queue_id_hash: hash,
            }
            .into(),
            pallet_queue_registry::Call::remove {
                queue_id_hash: hash,
            }
            .into(),
            pallet_escrow::Call::release_payout { lease_id: 1 }.into(),
            pallet_escrow::Call::fund_escrow {
                lease_id: 1,
                provider: who.clone(),
                max_charge: u64::MAX,
                price,
                metering_schema_version: 1,
                limits: pallet_escrow::UsageLimits {
                    cpu_millicores: u32::MAX,
                    ram_mb: u64::MAX,
                    storage_gb: u64::MAX,
                    network_mb_per_second: u64::MAX,
                },
            }
            .into(),
            pallet_escrow::Call::stream_settle {
                lease_id: 1,
                evidence: statement(false),
            }
            .into(),
            pallet_escrow::Call::complete_and_payout {
                lease_id: 1,
                evidence: statement(true),
            }
            .into(),
            pallet_escrow::Call::refund_escrow { lease_id: 1 }.into(),
            pallet_escrow::Call::dispute_escrow {
                lease_id: 1,
                reason_hash: hash,
            }
            .into(),
            pallet_escrow::Call::release_quarantined_escrow { lease_id: 1 }.into(),
            pallet_escrow::Call::set_paused { paused: true }.into(),
            pallet_network_validator::Call::register_validator { stake: u64::MAX }.into(),
            pallet_network_validator::Call::request_exit {}.into(),
            pallet_network_validator::Call::withdraw_unbonded {}.into(),
            pallet_network_validator::Call::submit_evidence {
                provider: who.clone(),
                round: 1,
                dimension,
                score_bps: 10_000,
                sample_count: u32::MAX,
                payload_hash: hash,
            }
            .into(),
            pallet_network_validator::Call::close_round {
                provider: who.clone(),
                round: 1,
                dimension,
            }
            .into(),
            pallet_network_validator::Call::dispute_round {
                provider: who.clone(),
                round: 1,
                dimension,
            }
            .into(),
            pallet_network_validator::Call::expire_dispute {
                provider: who.clone(),
                round: 1,
                dimension,
            }
            .into(),
            pallet_network_validator::Call::clear_round {
                provider: who.clone(),
                round: 1,
                dimension,
            }
            .into(),
        ];
        for call in &calls {
            assert!(weight(call).all_lte(max), "{call:?}: {:?}", weight(call));
        }

        // Calls governance runs carry its own weight on top.
        let rulings: [RuntimeCall; 6] = [
            pallet_escrow::Call::resolve_dispute {
                lease_id: 1,
                outcome: pallet_escrow::DisputeOutcome::PayProvider(u64::MAX),
            }
            .into(),
            pallet_escrow::Call::set_fee_basis_points { new_bps: 500 }.into(),
            pallet_escrow::Call::set_treasury_account {
                new_account: who.clone(),
            }
            .into(),
            pallet_network_validator::Call::suspend {
                validator: who.clone(),
            }
            .into(),
            pallet_network_validator::Call::reinstate {
                validator: who.clone(),
            }
            .into(),
            pallet_network_validator::Call::resolve_dispute {
                provider: who,
                round: 1,
                dimension,
                uphold: true,
                corrected_score_bps: Some(0),
            }
            .into(),
        ];
        for ruling in rulings {
            let execute: RuntimeCall = pallet_governance::Call::execute {
                proposal_id: 0,
                call_weight_bound: ruling.get_dispatch_info().call_weight,
            }
            .into();
            assert!(
                weight(&execute).all_lte(max),
                "{ruling:?}: {:?}",
                weight(&execute)
            );
        }
    }

    /// The Provider Agent mirrors these two windows
    /// (`agent-chain/src/payout.rs`) and pins the same file.
    #[test]
    fn escrow_windows_are_those_the_agent_mirrors() {
        let vector: serde_json::Value =
            serde_json::from_str(include_str!("../../../sdk/vectors/escrow-windows.json")).unwrap();
        assert_eq!(vector["dispute_window_blocks"], EscrowDisputeWindow::get());
        assert_eq!(vector["dispute_lapse_blocks"], EscrowDisputeLapse::get());
    }

    /// ADR-029 Amendment 1: the Provider Agent does not send `release_payout`
    /// for less than 8 units, on the premise that the call costs no more.
    #[test]
    fn release_payout_fee_stays_within_the_agents_minimum_amount() {
        use frame_support::dispatch::GetDispatchInfo;

        sp_io::TestExternalities::default().execute_with(|| {
            let call = RuntimeCall::Escrow(pallet_escrow::Call::release_payout { lease_id: 1 });
            let info = call.get_dispatch_info();
            // Longer than the signed extrinsic, so the bound is conservative.
            let len = 200;
            let fee = pallet_transaction_payment::Pallet::<Runtime>::compute_fee(len, &info, 0);
            assert!(fee <= 8, "release_payout costs {fee}");
        });
    }

    /// Amendment 2 test 9: `settle_provider_reward` pays its fee --
    /// `Pays::Yes`, with no refund on success. The call's dispatch returns
    /// the post-dispatch info the executive derives from its return shape
    /// (a plain `DispatchResult` == `Pays::Yes`; no `PostDispatchInfo`
    /// duty refund exists on this path), and the fee machinery then
    /// charges and BURNS it exactly as it does for every other non-duty
    /// call (ADR-046 §1). The recipe mirrors the runtime's existing
    /// fee-burn test.
    #[test]
    fn settle_provider_reward_pays_its_fee_and_the_fee_is_burned() {
        use frame_support::dispatch::{DispatchInfo, Pays};
        use polkadot_sdk::sp_runtime::traits::Dispatchable;

        let (mut ext, fixture) = settle_eligible_lease();
        ext.execute_with(|| {
            System::set_block_number(11 + EscrowDisputeWindow::get());
            let call =
                RuntimeCall::Rewards(pallet_openinfra_rewards::Call::settle_provider_reward {
                    lease_id: fixture.lease_id,
                });
            let info = DispatchInfo::default();
            let len = call.encode().len();
            let tip = 5u64;

            let fee_ext = pallet_transaction_payment::ChargeTransactionPayment::<Runtime>::from(tip);
            let (_validity, val, origin) = fee_ext
                .validate(
                    RuntimeOrigin::signed(fixture.third_party.clone()),
                    &call,
                    &info,
                    len,
                    (),
                    &TxBaseImplication(&call),
                    TransactionSource::External,
                )
                .expect("a funded signer validates");
            let free_before = Balances::free_balance(&fixture.third_party);
            let issuance_before = Balances::total_issuance();
            let pre = fee_ext
                .prepare(val, &origin, &call, &info, len)
                .expect("prepare withdraws for a funded signer");

            // The real dispatch: the post-dispatch info is what the
            // executive would carry -- Pays::Yes is Amendment 2 §3's
            // "Normal fee", asserted, not assumed.
            let post_info = call
                .dispatch(RuntimeOrigin::signed(fixture.third_party.clone()))
                .unwrap_or_else(|e| panic!("the settle dispatch must succeed: {e:?}"));
            assert_eq!(
                post_info.pays_fee,
                Pays::Yes,
                "settle_provider_reward is a paid call, not a refunded duty"
            );

            let actual = pallet_transaction_payment::Pallet::<Runtime>::compute_actual_fee(
                len as u32,
                &info,
                &post_info,
                tip,
            );
            assert!(
                actual > tip,
                "the inclusion fee must be positive (the floor)"
            );
            let withdrawn = free_before.saturating_sub(Balances::free_balance(&fixture.third_party));
            assert_eq!(withdrawn, actual, "the caller pays exactly the computed fee");
            match pre {
                pallet_transaction_payment::Pre::Charge {
                    tip,
                    who,
                    liquidity_info,
                } => {
                    <pallet_transaction_payment::FungibleAdapter<
                        Balances,
                        (),
                    > as pallet_transaction_payment::OnChargeTransaction<Runtime>>::correct_and_deposit_fee(
                        &who, &info, &post_info, actual, tip, liquidity_info,
                    )
                    .expect("the post-dispatch correction completes");
                }
                pallet_transaction_payment::Pre::NoCharge { .. } => {
                    panic!("a signed origin must take the Charge path")
                }
            }
            // BURNED: issuance decreased by exactly the actual fee --
            // ADR-046 §1, and no duty refund undid any of it.
            assert_eq!(
                Balances::total_issuance(),
                issuance_before.saturating_sub(actual),
                "the fee is burned (ADR-046 §1)"
            );
        });
    }

    // --- ADR-045 §4 (issue #229 slice 2): bounded mailbox delivery -------

    /// The two locators at the bound -- the max-shape `delivery`
    /// argument (two 128-byte mailbox locators, ADR-045 §4). Deterministic
    /// content: the chain stores opaque bounded bytes.
    fn delivery_two_locators() -> pallet_scheduling::BoundedDelivery {
        frame_support::BoundedVec::try_from(vec![
            [0xA1u8; pallet_scheduling::MAX_DELIVERY_LOCATOR_LEN],
            [0xB2u8; pallet_scheduling::MAX_DELIVERY_LOCATOR_LEN],
        ])
        .expect("two locators at the bound")
    }

    /// ADR-045 §4 end to end on the REAL ledger (the #291/#272 idiom):
    /// schedule_workload's `delivery` argument is stored per lease in
    /// DeliveryLocators (max shape: two 128-byte locators), the
    /// WorkloadScheduled event carries it, and EVERY terminal arm of the
    /// #252 hook removes it -- Active -> Completed, Disputed ->
    /// Completed (and NOT at the non-terminal Active -> Disputed step),
    /// Active -> Expired -- plus the consumer-signed request_completion
    /// (ADR-045 §5, the same terminal arm). The empty (custodial v1)
    /// argument writes NOTHING: the v1 path's storage footprint is
    /// byte-identical to before the argument existed, and terminalizing
    /// such a lease is uniformly inert.
    #[test]
    fn delivery_locators_are_stored_per_lease_and_removed_at_terminalization() {
        use frame_support::{assert_ok, BoundedVec};
        use polkadot_sdk::sp_runtime::BuildStorage;
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let provider = interface::AccountId::from([3_u8; 32]);
        let caller = interface::AccountId::from([1_u8; 32]);
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![(provider.clone(), 1_000_000), (caller.clone(), 1_000_000)],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);

            // The same setup as on_chain_scheduling_end_to_end.
            assert_ok!(
                pallet_provider_registry::Pallet::<Runtime>::register_provider(
                    RuntimeOrigin::signed(provider.clone()),
                    [3_u8; 32]
                )
            );
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::bond_stake(
                RuntimeOrigin::signed(provider.clone()),
                1_000
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::set_status(
                governance_origin(),
                provider.clone(),
                pallet_provider_registry::ProviderStatus::Verified
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::activate(
                RuntimeOrigin::signed(provider.clone())
            ));
            assert_ok!(pallet_resource_market::Pallet::<Runtime>::announce_offer(
                RuntimeOrigin::signed(provider.clone()),
                4_000, // cpu millicores
                4_096, // ram mb
                512,   // storage gb
                BoundedVec::try_from(vec![1_u8]).unwrap()
            ));
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::set_on_chain_scheduling(
                    governance_origin(),
                    true
                )
            );

            let delivery = delivery_two_locators();
            let sched = |seed: u8| {
                assert_ok!(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                    RuntimeOrigin::signed(caller.clone()),
                    [seed; 32],
                    pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                    pallet_scheduling::BoundedRequirements {
                        cpu_millicores: 1_000,
                        ram_mb: 100,
                        storage_gb: 10,
                        gpu_count: 0,
                    },
                    pallet_scheduling::BoundedConstraints {
                        required_zone: BoundedVec::default(),
                        min_reputation_bps: 0,
                        requires_vm: false,
                    },
                    100,
                    pallet_scheduling::SPEC_VERSION_V1,
                    delivery.clone(),
                ));
                pallet_scheduling::ScheduledWorkloads::<Runtime>::get([seed; 32])
                    .expect("the decision is recorded")
                    .lease_id
            };

            // Lease 1: the locators are stored per lease, atomically with
            // the decision, and the event carries them.
            let lease_1 = sched(0xD2);
            assert_eq!(
                pallet_scheduling::DeliveryLocators::<Runtime>::get(lease_1),
                Some(delivery.clone()),
                "the max-shape delivery is stored per lease"
            );
            assert!(
                System::events().iter().any(|e| matches!(
                    &e.event,
                    RuntimeEvent::Scheduling(pallet_scheduling::Event::WorkloadScheduled {
                        lease_id,
                        delivery: d,
                        ..
                    }) if *lease_id == lease_1 && d == &delivery
                )),
                "the WorkloadScheduled event carries the delivery"
            );

            // Lease 2: the empty (custodial v1) argument writes NOTHING.
            let lease_2 = {
                assert_ok!(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                    RuntimeOrigin::signed(caller.clone()),
                    [0xD3; 32],
                    pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                    pallet_scheduling::BoundedRequirements {
                        cpu_millicores: 1_000,
                        ram_mb: 100,
                        storage_gb: 10,
                        gpu_count: 0,
                    },
                    pallet_scheduling::BoundedConstraints {
                        required_zone: BoundedVec::default(),
                        min_reputation_bps: 0,
                        requires_vm: false,
                    },
                    100,
                    pallet_scheduling::SPEC_VERSION_V1,
                    pallet_scheduling::BoundedDelivery::default(),
                ));
                pallet_scheduling::ScheduledWorkloads::<Runtime>::get([0xD3; 32])
                    .expect("the decision is recorded")
                    .lease_id
            };
            assert_eq!(
                pallet_scheduling::DeliveryLocators::<Runtime>::get(lease_2),
                None,
                "the empty delivery argument is the v1 shape: no entry, no write"
            );

            // Arm 1 -- Active -> Completed removes the locators.
            assert_ok!(drive_lease(
                lease_1,
                pallet_openinfra_lease::LeaseState::Active
            ));
            System::set_block_number(10);
            // lease_2 starts now, while its term is still running (a provider
            // cannot activate a lease at or after its `end`, ADR-045 Amendment 2).
            assert_ok!(drive_lease(
                lease_2,
                pallet_openinfra_lease::LeaseState::Active
            ));
            assert_ok!(drive_lease(
                lease_1,
                pallet_openinfra_lease::LeaseState::Completed
            ));
            assert_eq!(
                pallet_scheduling::DeliveryLocators::<Runtime>::get(lease_1),
                None,
                "Active -> Completed removed the delivery locators (ADR-045 §4)"
            );

            // Arm 2 -- Disputed -> Completed: NOT removed at the
            // non-terminal Active -> Disputed step, removed at the exit.
            let lease_3 = sched(0xD4);
            assert_ok!(drive_lease(
                lease_3,
                pallet_openinfra_lease::LeaseState::Active
            ));
            assert_ok!(drive_lease(
                lease_3,
                pallet_openinfra_lease::LeaseState::Disputed
            ));
            assert_eq!(
                pallet_scheduling::DeliveryLocators::<Runtime>::get(lease_3),
                Some(delivery.clone()),
                "Active -> Disputed is not terminal: the locators stay"
            );
            System::set_block_number(20);
            assert_ok!(drive_lease(
                lease_3,
                pallet_openinfra_lease::LeaseState::Completed
            ));
            assert_eq!(
                pallet_scheduling::DeliveryLocators::<Runtime>::get(lease_3),
                None,
                "Disputed -> Completed removed the delivery locators"
            );

            // Arm 3 -- Active -> Expired removes the locators.
            let lease_4 = sched(0xD5);
            assert_ok!(drive_lease(
                lease_4,
                pallet_openinfra_lease::LeaseState::Active
            ));
            let end = pallet_openinfra_lease::Leases::<Runtime>::get(lease_4)
                .expect("the fourth lease exists")
                .end;
            System::set_block_number(end);
            assert_ok!(drive_lease(
                lease_4,
                pallet_openinfra_lease::LeaseState::Expired
            ));
            assert_eq!(
                pallet_scheduling::DeliveryLocators::<Runtime>::get(lease_4),
                None,
                "Active -> Expired removed the delivery locators"
            );

            // ADR-045 §5's consumer-signed stop: the same terminal arm,
            // the same removal. request_completion is Active-only
            // (ADR-045 §5's strict transition), so activate first.
            let lease_5 = sched(0xD6);
            assert_ok!(drive_lease(
                lease_5,
                pallet_openinfra_lease::LeaseState::Active
            ));
            assert_ok!(
                pallet_openinfra_lease::Pallet::<Runtime>::request_completion(
                    RuntimeOrigin::signed(caller.clone()),
                    lease_5
                )
            );
            assert_eq!(
                pallet_scheduling::DeliveryLocators::<Runtime>::get(lease_5),
                None,
                "request_completion removed the delivery locators"
            );

            // The empty-delivery (custodial v1) lease terminalizes
            // uniformly inert: the hook's third effect is an idempotent
            // no-op where there are no locators.
            System::set_block_number(130);
            assert_ok!(drive_lease(
                lease_2,
                pallet_openinfra_lease::LeaseState::Completed
            ));
            assert_eq!(
                pallet_scheduling::DeliveryLocators::<Runtime>::get(lease_2),
                None,
                "the empty-delivery lease is inert through terminalization"
            );

            // ADR-045 Amendment 7: a cancel closes the funded escrow and ends
            // the term at once.
            let cancelled = sched(0xF3);
            let fund = |lease_id| {
                pallet_escrow::Pallet::<Runtime>::fund_escrow(
                    RuntimeOrigin::signed(caller.clone()),
                    lease_id,
                    provider.clone(),
                    MinEscrowAmount::get(),
                    pallet_escrow::PriceSchedule {
                        cpu_core_second: 1,
                        ram_mb_second: 0,
                        storage_gb_second: 0,
                        network_mb: 0,
                    },
                    1,
                    pallet_escrow::UsageLimits {
                        cpu_millicores: 1_000,
                        ram_mb: 100,
                        storage_gb: 10,
                        network_mb_per_second: 1,
                    },
                )
            };
            let funds = || {
                (
                    Balances::free_balance(&caller),
                    Balances::reserved_balance(&caller),
                )
            };
            assert_ok!(fund(cancelled));
            let (free, reserved) = funds();
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::cancel_unstarted_lease(
                    RuntimeOrigin::signed(caller.clone()),
                    cancelled
                )
            );
            // Nothing of this lease stays locked: the escrow is released, and
            // an early cancel costs the base deposit.
            let (free_after, reserved_after) = funds();
            assert!(reserved_after < reserved - MinEscrowAmount::get());
            assert_eq!(
                free_after + reserved_after,
                free + reserved - SchedulingDeposit::get()
            );
            assert_eq!(
                pallet_escrow::Escrows::<Runtime>::get(cancelled)
                    .expect("the escrow stays on record")
                    .state,
                pallet_escrow::EscrowState::Refunded
            );
            frame_support::assert_noop!(
                pallet_openinfra_lease::Pallet::<Runtime>::activate_lease(
                    RuntimeOrigin::signed(provider.clone()),
                    cancelled
                ),
                pallet_openinfra_lease::Error::<Runtime>::LeaseEnded
            );
            let unfunded = sched(0xF4);
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::cancel_unstarted_lease(
                    RuntimeOrigin::signed(caller.clone()),
                    unfunded
                )
            );
            frame_support::assert_noop!(fund(unfunded), pallet_escrow::Error::<Runtime>::LeaseOver);
        });
    }

    /// ADR-065 §1 on the real runtime: pallet-mesh reads the lease and its
    /// locators through the bridge, and both ends of a lease -- a terminal
    /// state and `abandon_unstarted_lease` -- take it out of its network and
    /// give the deposit back.
    #[test]
    fn mesh_membership_follows_the_lease() {
        use frame_support::{assert_noop, assert_ok, traits::fungible::InspectHold, BoundedVec};
        use polkadot_sdk::sp_runtime::BuildStorage;
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let provider = interface::AccountId::from([3_u8; 32]);
        let tenant = interface::AccountId::from([1_u8; 32]);
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![(provider.clone(), 1_000_000), (tenant.clone(), 1_000_000)],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);
            assert_ok!(
                pallet_provider_registry::Pallet::<Runtime>::register_provider(
                    RuntimeOrigin::signed(provider.clone()),
                    [3_u8; 32]
                )
            );
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::bond_stake(
                RuntimeOrigin::signed(provider.clone()),
                1_000
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::set_status(
                governance_origin(),
                provider.clone(),
                pallet_provider_registry::ProviderStatus::Verified
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::activate(
                RuntimeOrigin::signed(provider.clone())
            ));
            assert_ok!(pallet_resource_market::Pallet::<Runtime>::announce_offer(
                RuntimeOrigin::signed(provider.clone()),
                4_000,
                4_096,
                512,
                BoundedVec::try_from(vec![1_u8]).unwrap()
            ));
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::set_on_chain_scheduling(
                    governance_origin(),
                    true
                )
            );
            let sched = |seed: u8| {
                assert_ok!(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                    RuntimeOrigin::signed(tenant.clone()),
                    [seed; 32],
                    pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                    pallet_scheduling::BoundedRequirements {
                        cpu_millicores: 1_000,
                        ram_mb: 100,
                        storage_gb: 10,
                        gpu_count: 0,
                    },
                    pallet_scheduling::BoundedConstraints {
                        required_zone: BoundedVec::default(),
                        min_reputation_bps: 0,
                        requires_vm: false,
                    },
                    100,
                    pallet_scheduling::SPEC_VERSION_V1,
                    delivery_two_locators(),
                ));
                pallet_scheduling::ScheduledWorkloads::<Runtime>::get([seed; 32])
                    .expect("the decision is recorded")
                    .lease_id
            };
            let (completed, abandoned, cancelled) = (sched(0xF1), sched(0xF2), sched(0xF3));
            let tag = [7_u8; 32];
            let held = || {
                Balances::balance_on_hold(
                    &RuntimeHoldReason::Mesh(pallet_mesh::HoldReason::MeshMembership),
                    &tenant,
                )
            };
            for (key, lease_id) in [(9_u8, completed), (10, abandoned), (11, cancelled)] {
                assert_ok!(Mesh::join_network(
                    RuntimeOrigin::signed(tenant.clone()),
                    lease_id,
                    tag
                ));
                assert_ok!(Mesh::publish_mesh_key(
                    RuntimeOrigin::signed(provider.clone()),
                    lease_id,
                    [key; 32]
                ));
            }
            assert_eq!(held(), 3 * MeshMembershipDeposit::get());

            // Terminal state.
            assert_ok!(Lease::activate_lease(
                RuntimeOrigin::signed(provider.clone()),
                completed
            ));
            assert_ok!(Lease::request_completion(
                RuntimeOrigin::signed(tenant.clone()),
                completed
            ));
            assert!(pallet_mesh::Memberships::<Runtime>::get(completed).is_none());
            assert_eq!(held(), 2 * MeshMembershipDeposit::get());
            assert_noop!(
                Mesh::join_network(RuntimeOrigin::signed(tenant.clone()), completed, tag),
                pallet_mesh::Error::<Runtime>::LeaseNotLive
            );

            // A cancelled lease leaves too.
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::cancel_unstarted_lease(
                    RuntimeOrigin::signed(tenant.clone()),
                    cancelled
                )
            );
            assert!(pallet_mesh::Memberships::<Runtime>::get(cancelled).is_none());
            assert_eq!(held(), MeshMembershipDeposit::get());

            // Abandonment: the lease stays `Created`, but its term ended.
            let now = System::block_number();
            System::set_block_number(now.saturating_add(DeploymentTimeout::get()));
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::abandon_unstarted_lease(
                    RuntimeOrigin::signed(tenant.clone()),
                    abandoned
                )
            );
            assert!(pallet_mesh::Memberships::<Runtime>::get(abandoned).is_none());
            assert_noop!(
                Mesh::join_network(RuntimeOrigin::signed(tenant.clone()), abandoned, tag),
                pallet_mesh::Error::<Runtime>::LeaseNotLive
            );
            assert!(!pallet_mesh::Networks::<Runtime>::contains_key(
                &tenant, tag
            ));
            assert_eq!(held(), 0);
        });
    }

    /// ADR-045 §4's removal covers BOTH ends of a workload's on-chain
    /// life: a refused scheduling attempt commits nothing (atomicity --
    /// the locators ride the same dispatch as the decision), and
    /// abandon_unstarted_lease -- the scheduling-side end, the only end
    /// an un-started lease ever gets (Created has no terminal arm) --
    /// removes them together with the scheduling record.
    #[test]
    fn delivery_locators_follow_the_workload_through_refusal_and_abandonment() {
        use frame_support::{assert_noop, assert_ok, BoundedVec};
        use polkadot_sdk::sp_runtime::BuildStorage;
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let provider = interface::AccountId::from([3_u8; 32]);
        let caller = interface::AccountId::from([1_u8; 32]);
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![(provider.clone(), 1_000_000), (caller.clone(), 1_000_000)],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);

            // The refusal: NO candidates at all -- schedule_workload with
            // a delivery argument fails closed (NoEligibleProvider) and
            // commits nothing: no locator, no record, no reservation.
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::set_on_chain_scheduling(
                    governance_origin(),
                    true
                )
            );
            assert_noop!(
                outcome(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                    RuntimeOrigin::signed(caller.clone()),
                    [0xE1; 32],
                    pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                    pallet_scheduling::BoundedRequirements {
                        cpu_millicores: 1_000,
                        ram_mb: 100,
                        storage_gb: 10,
                        gpu_count: 0,
                    },
                    pallet_scheduling::BoundedConstraints {
                        required_zone: BoundedVec::default(),
                        min_reputation_bps: 0,
                        requires_vm: false,
                    },
                    100,
                    pallet_scheduling::SPEC_VERSION_V1,
                    delivery_two_locators(),
                )),
                pallet_scheduling::Error::<Runtime>::NoEligibleProvider
            );
            assert!(
                pallet_scheduling::DeliveryLocators::<Runtime>::iter()
                    .next()
                    .is_none(),
                "a refused decision committed no locator"
            );

            // The abandonment: a real scheduled lease with locators,
            // unconfirmed, past the deployment window.
            assert_ok!(
                pallet_provider_registry::Pallet::<Runtime>::register_provider(
                    RuntimeOrigin::signed(provider.clone()),
                    [3_u8; 32]
                )
            );
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::bond_stake(
                RuntimeOrigin::signed(provider.clone()),
                1_000
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::set_status(
                governance_origin(),
                provider.clone(),
                pallet_provider_registry::ProviderStatus::Verified
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::activate(
                RuntimeOrigin::signed(provider.clone())
            ));
            assert_ok!(pallet_resource_market::Pallet::<Runtime>::announce_offer(
                RuntimeOrigin::signed(provider.clone()),
                4_000,
                4_096,
                512,
                BoundedVec::try_from(vec![1_u8]).unwrap()
            ));
            assert_ok!(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                RuntimeOrigin::signed(caller.clone()),
                [0xE2; 32],
                pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                pallet_scheduling::BoundedRequirements {
                    cpu_millicores: 1_000,
                    ram_mb: 100,
                    storage_gb: 10,
                    gpu_count: 0,
                },
                pallet_scheduling::BoundedConstraints {
                    required_zone: BoundedVec::default(),
                    min_reputation_bps: 0,
                    requires_vm: false,
                },
                // Longer than DeploymentTimeout: the term is still running
                // when the lease is abandoned.
                10_000,
                pallet_scheduling::SPEC_VERSION_V1,
                delivery_two_locators(),
            ));
            let lease_id = pallet_scheduling::ScheduledWorkloads::<Runtime>::get([0xE2; 32])
                .expect("the decision is recorded")
                .lease_id;
            assert!(
                pallet_scheduling::DeliveryLocators::<Runtime>::get(lease_id).is_some(),
                "the scheduled lease holds its locators"
            );
            // A lease that has not been activated cannot be confirmed.
            assert_noop!(
                pallet_scheduling::Pallet::<Runtime>::confirm_deployed_by_provider(
                    RuntimeOrigin::signed(provider.clone()),
                    lease_id
                ),
                pallet_scheduling::Error::<Runtime>::LeaseNotStarted
            );
            let now = System::block_number();
            System::set_block_number(now.saturating_add(DeploymentTimeout::get()));
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::abandon_unstarted_lease(
                    RuntimeOrigin::signed(caller.clone()),
                    lease_id
                )
            );
            assert!(
                pallet_scheduling::ScheduledLeases::<Runtime>::get(lease_id).is_none(),
                "the scheduling record is gone"
            );
            assert_eq!(
                pallet_scheduling::DeliveryLocators::<Runtime>::get(lease_id),
                None,
                "abandonment removed the delivery locators with the record"
            );
            // ADR-045 Amendment 2: after abandonment there is no lease left
            // to activate.
            assert_noop!(
                pallet_openinfra_lease::Pallet::<Runtime>::activate_lease(
                    RuntimeOrigin::signed(provider.clone()),
                    lease_id
                ),
                pallet_openinfra_lease::Error::<Runtime>::LeaseEnded
            );
        });
    }

    // --- ADR-045 (issue #229 slice 1): tenant on-chain identity -----------

    /// The canonical signing payload of a signed extrinsic, the same
    /// formula the Go bridge's `signCall` and agent-chain's
    /// `extrinsic_signing_payload` implement (all three verified against
    /// each other): `call ++ extra ++ spec_version(u32 LE) ++
    /// transaction_version(u32 LE) ++ genesis ++ era_implicit`,
    /// blake2_256-hashed when longer than 256 bytes. Since ADR-046/#230
    /// the era is MORTAL: `era_implicit` is CheckMortality's implicit --
    /// the hash of the era's birth block -- and for an era anchored at
    /// `anchor` the birth block IS `anchor` for every validation block in
    /// [anchor, anchor+64), so the client signs the anchor's own hash
    /// (an Immortal era's birth block was 0, so the pre-#230 payload
    /// ended in the genesis hash twice). `extra` is
    /// `[mortal era (2 bytes), compact(nonce), compact(tip)]` -- the
    /// other eight TxExtension elements encode to zero bytes.
    fn signing_payload_for(
        call: &RuntimeCall,
        genesis: &[u8; 32],
        anchor: u64,
        anchor_hash: &[u8; 32],
    ) -> Vec<u8> {
        let mut payload = call.encode();
        payload.extend_from_slice(&sp_runtime::generic::Era::mortal(64, anchor).encode());
        payload.extend_from_slice(&[0u8, 0u8]); // nonce 0, tip 0
        payload.extend_from_slice(&VERSION.spec_version.to_le_bytes());
        payload.extend_from_slice(&VERSION.transaction_version.to_le_bytes());
        payload.extend_from_slice(genesis);
        payload.extend_from_slice(anchor_hash);
        if payload.len() > 256 {
            payload = sp_io::hashing::blake2_256(&payload).to_vec();
        }
        payload
    }

    /// Assemble the extrinsic wire format around an already-computed
    /// signature: `compact(len) ++ [0x80 | 4, MultiAddress::Id(account),
    /// MultiSignature variant, signature(64), extra, call]` -- the exact
    /// layout agent-chain's `build_signed_extrinsic` pins (its golden
    /// fixture verifies the bytes against the Go bridge's output). The
    /// era is MORTAL, anchored at `anchor` (ADR-046/#230 -- the runtime
    /// refuses Immortal).
    fn assemble_extrinsic(
        account: &[u8; 32],
        sig_type: u8,
        signature: &[u8],
        call: &RuntimeCall,
        anchor: u64,
    ) -> Vec<u8> {
        let mut body = vec![0x80u8 | 4]; // signed, extrinsic format version 4
        body.push(0x00); // MultiAddress::Id
        body.extend_from_slice(account);
        body.push(sig_type);
        body.extend_from_slice(signature);
        body.extend_from_slice(&sp_runtime::generic::Era::mortal(64, anchor).encode());
        body.extend_from_slice(&[0u8, 0u8]); // nonce 0, tip 0
        body.extend_from_slice(&call.encode());
        let mut extrinsic = codec::Compact(body.len() as u32).encode();
        extrinsic.extend_from_slice(&body);
        extrinsic
    }

    /// How a placement ended, without the weight it used.
    fn outcome(
        result: frame_support::dispatch::DispatchResultWithPostInfo,
    ) -> frame_support::dispatch::DispatchResult {
        result.map(|_| ()).map_err(|refused| refused.error)
    }

    /// Build a tenant's `schedule_workload` call -- the shape a tenant
    /// client (or the future wallet relay) signs.
    fn tenant_schedule_call(hash: [u8; 32], spec_version: u8) -> RuntimeCall {
        RuntimeCall::Scheduling(pallet_scheduling::Call::schedule_workload {
            workload_id_hash: hash,
            profile: pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
            requirements: pallet_scheduling::BoundedRequirements {
                cpu_millicores: 1_000,
                ram_mb: 100,
                storage_gb: 10,
                gpu_count: 0,
            },
            constraints: pallet_scheduling::BoundedConstraints {
                required_zone: frame_support::BoundedVec::default(),
                min_reputation_bps: 0,
                requires_vm: false,
            },
            duration: 100,
            spec_version,
            delivery: pallet_scheduling::BoundedDelivery::default(),
        })
    }

    /// The full provider stack the v2 tests need: registered, bonded,
    /// Active, offer announced, scheduling flag on. `with_key` publishes
    /// the provider's encryption key (ADR-045 §3) -- the v2 eligibility
    /// fact.
    fn setup_provider(with_key: bool) -> interface::AccountId {
        use frame_support::assert_ok;
        let provider = interface::AccountId::from([3_u8; 32]);
        assert_ok!(
            pallet_provider_registry::Pallet::<Runtime>::register_provider(
                RuntimeOrigin::signed(provider.clone()),
                [3_u8; 32]
            )
        );
        assert_ok!(pallet_provider_registry::Pallet::<Runtime>::bond_stake(
            RuntimeOrigin::signed(provider.clone()),
            1_000
        ));
        assert_ok!(pallet_provider_registry::Pallet::<Runtime>::set_status(
            governance_origin(),
            provider.clone(),
            pallet_provider_registry::ProviderStatus::Verified
        ));
        assert_ok!(pallet_provider_registry::Pallet::<Runtime>::activate(
            RuntimeOrigin::signed(provider.clone())
        ));
        assert_ok!(pallet_resource_market::Pallet::<Runtime>::announce_offer(
            RuntimeOrigin::signed(provider.clone()),
            4_000,
            4_096,
            512,
            frame_support::BoundedVec::try_from(vec![1_u8]).unwrap()
        ));
        if with_key {
            assert_ok!(
                pallet_provider_registry::Pallet::<Runtime>::set_encryption_key(
                    RuntimeOrigin::signed(provider.clone()),
                    alloc::boxed::Box::new([0x07_u8; pallet_provider_registry::ENCRYPTION_KEY_LEN])
                )
            );
        }
        provider
    }

    /// ADR-045's Tests required #1, end to end through the runtime's own
    /// extrinsic machinery: a tenant wallet (Ed25519 AND Sr25519 -- the
    /// two schemes ADR-014's wallet login accepts and ADR-045 §1 names)
    /// signs `schedule_workload` itself, and the runtime records the
    /// wallet-derived account as the lease's `consumer`. No mock in the
    /// path: the signature is verified by the runtime's MultiSignature
    /// layer inside `Executive::apply_extrinsic`, and the account is the
    /// raw public key exactly as the chain derives it. The v2 commitment
    /// rides along: both submissions are tenant-signed (v2) workloads,
    /// so the provider's encryption key (published below) is what makes
    /// them schedulable at all.
    #[test]
    fn a_tenant_wallet_signed_schedule_workload_becomes_the_lease_consumer() {
        use codec::Decode;
        use frame_support::assert_ok;
        use polkadot_sdk::sp_runtime::BuildStorage;
        use sp_core::crypto::Pair as _;

        // The two tenant wallets, derived BEFORE the genesis storage: the
        // SDK's consumer model makes CheckNonce refuse an account with no
        // provider refcount ("nonce storage not paid for",
        // InvalidTransaction::Payment), and pallet-balances' genesis is
        // what creates that refcount (inc_providers per funded account) --
        // so every signing account is funded in the genesis below, exactly
        // as the real chain funds the accounts that sign extrinsics.
        let ed_pair = sp_core::ed25519::Pair::from_seed(&[0xE1_u8; 32]);
        let ed_public: [u8; 32] = ed_pair.public().into();
        let ed_account = interface::AccountId::from(ed_public);
        let sr_pair = sp_core::sr25519::Pair::from_seed(&[0x51_u8; 32]);
        let sr_public: [u8; 32] = sr_pair.public().into();
        let sr_account = interface::AccountId::from(sr_public);

        // The genesis implicit both CheckGenesis and CheckEra read:
        // block_hash(0). Planted in storage (a fresh TestExternalities
        // has no block 0 recorded) and signed over.
        let genesis: [u8; 32] = [0xAA; 32];
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let provider_account = interface::AccountId::from([3_u8; 32]);
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![
                (provider_account, 1_000_000),
                (ed_account.clone(), 1_000_000),
                (sr_account.clone(), 1_000_000),
            ],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);
            // The genesis implicit, typed explicitly: `insert`'s value
            // parameter is generic over `EncodeLike<Value>`, so a bare
            // `genesis.into()` has no inferable target (E0283).
            let genesis_hash: <Runtime as frame_system::Config>::Hash = genesis.into();
            frame_system::BlockHash::<Runtime>::insert(0, genesis_hash);

            // ADR-046/#230: the mortal era, anchored at block 1 (the
            // block the extrinsics are applied at): valid for inclusion
            // at [1, 65), and the signature payload binds the birth
            // block's hash -- planted in storage like the genesis
            // implicit above.
            let anchor: u64 = 1;
            let anchor_hash: [u8; 32] = [0xDD; 32];
            let anchor_hash_typed: <Runtime as frame_system::Config>::Hash = anchor_hash.into();
            frame_system::BlockHash::<Runtime>::insert(1u32, anchor_hash_typed);

            let provider = setup_provider(true);
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::set_on_chain_scheduling(
                    governance_origin(),
                    true
                )
            );

            // --- The Ed25519 tenant -------------------------------------
            let ed_call = tenant_schedule_call([0xC1_u8; 32], pallet_scheduling::SPEC_VERSION_V2);
            let ed_payload = signing_payload_for(&ed_call, &genesis, anchor, &anchor_hash);
            let ed_sig: [u8; 64] = ed_pair.sign(&ed_payload).into();
            let ed_bytes = assemble_extrinsic(&ed_public, 0x00, &ed_sig, &ed_call, anchor);
            let ed_xt =
                <Block as frame::traits::Block>::Extrinsic::decode(&mut ed_bytes.as_slice())
                    .expect("the assembled extrinsic decodes");
            assert_ok!(RuntimeExecutive::apply_extrinsic(ed_xt));

            // --- The Sr25519 tenant -------------------------------------
            let sr_call = tenant_schedule_call([0xC2_u8; 32], pallet_scheduling::SPEC_VERSION_V2);
            let sr_payload = signing_payload_for(&sr_call, &genesis, anchor, &anchor_hash);
            let sr_sig: [u8; 64] = sr_pair.sign(&sr_payload).into();
            let sr_bytes = assemble_extrinsic(&sr_public, 0x01, &sr_sig, &sr_call, anchor);
            let sr_xt =
                <Block as frame::traits::Block>::Extrinsic::decode(&mut sr_bytes.as_slice())
                    .expect("the assembled extrinsic decodes");
            assert_ok!(RuntimeExecutive::apply_extrinsic(sr_xt));

            // --- The identity fact: each wallet IS its lease's consumer --
            let ed_lease_id = pallet_scheduling::ScheduledWorkloads::<Runtime>::get([0xC1_u8; 32])
                .expect("the Ed25519 tenant's decision committed")
                .lease_id;
            let ed_lease = pallet_openinfra_lease::Leases::<Runtime>::get(ed_lease_id)
                .expect("the lease exists");
            assert_eq!(ed_lease.consumer, ed_account);
            assert_eq!(ed_lease.provider, provider);
            assert_eq!(ed_lease.resource_hash, [0xC1_u8; 32]);

            let sr_lease_id = pallet_scheduling::ScheduledWorkloads::<Runtime>::get([0xC2_u8; 32])
                .expect("the Sr25519 tenant's decision committed")
                .lease_id;
            let sr_lease = pallet_openinfra_lease::Leases::<Runtime>::get(sr_lease_id)
                .expect("the lease exists");
            assert_eq!(sr_lease.consumer, sr_account);
            assert_eq!(sr_lease.resource_hash, [0xC2_u8; 32]);

            // A tampered signature is refused by the runtime's own
            // verification (BadProof): flip one bit of the Ed25519
            // signature and re-apply.
            let mut bad_sig = ed_sig;
            bad_sig[0] ^= 0x01;
            let bad_bytes = assemble_extrinsic(&ed_public, 0x00, &bad_sig, &ed_call, anchor);
            let bad_xt =
                <Block as frame::traits::Block>::Extrinsic::decode(&mut bad_bytes.as_slice())
                    .expect("the assembled extrinsic decodes");
            let err = RuntimeExecutive::apply_extrinsic(bad_xt)
                .expect_err("a tampered signature must be refused");
            assert!(
                format!("{err:?}").contains("BadProof"),
                "the refusal must name the signature check, got {err:?}"
            );

            // ADR-049 test 10: a secp256k1 account cannot sign, although
            // its signature is a correct one over this very payload.
            let ec_pair = sp_core::ecdsa::Pair::from_seed(&[0xEC_u8; 32]);
            let ec_public: [u8; 32] = sp_io::hashing::blake2_256(ec_pair.public().as_ref());
            let ec_payload = signing_payload_for(&ed_call, &genesis, anchor, &anchor_hash);
            let ec_sig = ec_pair.sign(&ec_payload);
            assert!(sp_runtime::traits::Verify::verify(
                &sp_runtime::MultiSignature::from(ec_sig),
                &ec_payload[..],
                &interface::AccountId::from(ec_public),
            ));
            let ec_bytes = assemble_extrinsic(&ec_public, 0x02, ec_sig.as_ref(), &ed_call, anchor);
            let ec_xt =
                <Block as frame::traits::Block>::Extrinsic::decode(&mut ec_bytes.as_slice())
                    .expect("the wire format is unchanged");
            let err = RuntimeExecutive::apply_extrinsic(ec_xt)
                .expect_err("a secp256k1 signature must be refused");
            assert!(format!("{err:?}").contains("BadProof"), "got {err:?}");
        });
    }

    /// ADR-045 §3's eligibility on the REAL ledger: a provider without
    /// an encryption key is not selected for a tenant-signed (v2)
    /// workload (NoEligibleProvider, nothing committed), the same
    /// provider IS selected once it publishes its key via the real
    /// set_encryption_key extrinsic, and the custodial v1 path was
    /// schedulable on it all along (the key-free v1 submission below).
    #[test]
    fn v2_scheduling_requires_the_provider_encryption_key_on_the_real_ledger() {
        use frame_support::{assert_noop, assert_ok};
        use polkadot_sdk::sp_runtime::BuildStorage;
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let provider_account = interface::AccountId::from([3_u8; 32]);
        let tenant = interface::AccountId::from([1_u8; 32]);
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![(provider_account, 1_000_000), (tenant.clone(), 1_000_000)],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);
            // Key-less provider: registered, bonded, Active, offer -- but
            // no set_encryption_key.
            let provider = setup_provider(false);
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::set_on_chain_scheduling(
                    governance_origin(),
                    true
                )
            );

            // The v2 refusal: NoEligibleProvider, nothing committed.
            assert_noop!(
                outcome(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                    RuntimeOrigin::signed(tenant.clone()),
                    [0xD1_u8; 32],
                    pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                    pallet_scheduling::BoundedRequirements {
                        cpu_millicores: 1_000,
                        ram_mb: 100,
                        storage_gb: 10,
                        gpu_count: 0,
                    },
                    pallet_scheduling::BoundedConstraints {
                        required_zone: frame_support::BoundedVec::default(),
                        min_reputation_bps: 0,
                        requires_vm: false,
                    },
                    100,
                    pallet_scheduling::SPEC_VERSION_V2,
                    pallet_scheduling::BoundedDelivery::default(),
                )),
                pallet_scheduling::Error::<Runtime>::NoEligibleProvider
            );
            assert!(pallet_scheduling::ScheduledWorkloads::<Runtime>::get([0xD1_u8; 32]).is_none());
            assert_eq!(
                pallet_resource_market::Committed::<Runtime>::get(&provider),
                pallet_resource_market::CapacityCommitment::default(),
                "the refused v2 submission committed nothing"
            );

            // The custodial v1 path is unaffected: the same key-less
            // provider serves a v1 submission.
            assert_ok!(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                RuntimeOrigin::signed(tenant.clone()),
                [0xD2_u8; 32],
                pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                pallet_scheduling::BoundedRequirements {
                    cpu_millicores: 1_000,
                    ram_mb: 100,
                    storage_gb: 10,
                    gpu_count: 0,
                },
                pallet_scheduling::BoundedConstraints {
                    required_zone: frame_support::BoundedVec::default(),
                    min_reputation_bps: 0,
                    requires_vm: false,
                },
                100,
                pallet_scheduling::SPEC_VERSION_V1,
                pallet_scheduling::BoundedDelivery::default(),
            ));

            // The provider publishes its key (the real extrinsic), and a
            // SECOND v2 workload is now schedulable on it.
            assert_ok!(
                pallet_provider_registry::Pallet::<Runtime>::set_encryption_key(
                    RuntimeOrigin::signed(provider.clone()),
                    alloc::boxed::Box::new([0x07_u8; pallet_provider_registry::ENCRYPTION_KEY_LEN])
                )
            );
            assert_eq!(
                pallet_provider_registry::EncryptionKeys::<Runtime>::get(&provider),
                Some([0x07_u8; pallet_provider_registry::ENCRYPTION_KEY_LEN]),
                "the published key is stored verbatim"
            );
            assert_ok!(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                RuntimeOrigin::signed(tenant),
                [0xD3_u8; 32],
                pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                pallet_scheduling::BoundedRequirements {
                    cpu_millicores: 1_000,
                    ram_mb: 100,
                    storage_gb: 10,
                    gpu_count: 0,
                },
                pallet_scheduling::BoundedConstraints {
                    required_zone: frame_support::BoundedVec::default(),
                    min_reputation_bps: 0,
                    requires_vm: false,
                },
                100,
                pallet_scheduling::SPEC_VERSION_V2,
                pallet_scheduling::BoundedDelivery::default(),
            ));
            let lease_id = pallet_scheduling::ScheduledWorkloads::<Runtime>::get([0xD3_u8; 32])
                .expect("the v2 decision committed")
                .lease_id;
            assert_eq!(
                pallet_scheduling::ScheduledLeases::<Runtime>::get(lease_id)
                    .expect("the record exists")
                    .provider,
                provider
            );
        });
    }

    /// ADR-045 §5's stop on the REAL ledger: the tenant completes its own
    /// Active lease -- the #252 hook releases the committed capacity and
    /// records the terminal block through the REAL bridges -- and nobody
    /// else can (NotTheConsumer, including the provider itself).
    #[test]
    fn the_tenant_stops_its_own_lease_on_the_real_ledger() {
        use frame_support::{assert_noop, assert_ok};
        use polkadot_sdk::sp_runtime::BuildStorage;
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let provider_account = interface::AccountId::from([3_u8; 32]);
        let tenant = interface::AccountId::from([1_u8; 32]);
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![(provider_account, 1_000_000), (tenant.clone(), 1_000_000)],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);
            let provider = setup_provider(false);
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::set_on_chain_scheduling(
                    governance_origin(),
                    true
                )
            );

            // The tenant's v1 submission (the stop authority is the
            // consumer -- the v2/v1 choice does not touch it).
            let hash = [0xE0_u8; 32];
            assert_ok!(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                RuntimeOrigin::signed(tenant.clone()),
                hash,
                pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                pallet_scheduling::BoundedRequirements {
                    cpu_millicores: 1_000,
                    ram_mb: 100,
                    storage_gb: 10,
                    gpu_count: 0,
                },
                pallet_scheduling::BoundedConstraints {
                    required_zone: frame_support::BoundedVec::default(),
                    min_reputation_bps: 0,
                    requires_vm: false,
                },
                100,
                pallet_scheduling::SPEC_VERSION_V1,
                pallet_scheduling::BoundedDelivery::default(),
            ));
            let lease_id = pallet_scheduling::ScheduledWorkloads::<Runtime>::get(hash)
                .unwrap()
                .lease_id;
            assert_eq!(
                pallet_openinfra_lease::Leases::<Runtime>::get(lease_id)
                    .unwrap()
                    .consumer,
                tenant,
                "the signer IS the consumer (ADR-045 §1)"
            );

            // Active (the root-gated custodial lever -- the state a
            // running workload is in).
            assert_ok!(drive_lease(
                lease_id,
                pallet_openinfra_lease::LeaseState::Active
            ));
            assert_eq!(
                pallet_resource_market::Committed::<Runtime>::get(&provider),
                pallet_resource_market::CapacityCommitment {
                    cpu: 1_000,
                    ram: 100,
                    storage: 10
                },
                "the capacity is committed while the lease runs"
            );

            // The provider cannot stop it; neither can a stranger.
            assert_noop!(
                pallet_openinfra_lease::Pallet::<Runtime>::request_completion(
                    RuntimeOrigin::signed(provider.clone()),
                    lease_id
                ),
                pallet_openinfra_lease::Error::<Runtime>::NotTheConsumer
            );
            assert_noop!(
                pallet_openinfra_lease::Pallet::<Runtime>::request_completion(
                    RuntimeOrigin::signed(interface::AccountId::from([9_u8; 32])),
                    lease_id
                ),
                pallet_openinfra_lease::Error::<Runtime>::NotTheConsumer
            );

            // The tenant stops its own workload: Completed, capacity
            // released, terminal block recorded -- the #252 hook through
            // the REAL bridges, the same effects the root path has.
            System::set_block_number(42);
            assert_ok!(
                pallet_openinfra_lease::Pallet::<Runtime>::request_completion(
                    RuntimeOrigin::signed(tenant),
                    lease_id
                )
            );
            assert_eq!(
                pallet_openinfra_lease::Leases::<Runtime>::get(lease_id)
                    .unwrap()
                    .state,
                pallet_openinfra_lease::LeaseState::Completed
            );
            assert_eq!(
                pallet_resource_market::Committed::<Runtime>::get(&provider),
                pallet_resource_market::CapacityCommitment::default(),
                "the hook released the committed capacity"
            );
            assert_eq!(
                pallet_scheduling::TerminalLeaseBlocks::<Runtime>::get(lease_id),
                Some(42),
                "the hook recorded the terminal block (ADR-047 §4)"
            );
        });
    }

    /// ADR-038 §3's weight is MEASURED (issue #253), not derived: the
    /// constants come from the frame_benchmarking suite's CI run (the
    /// `Blockchain / Benchmarks` job, run 48224883320, 2026-12-09 -- the
    /// provenance is named at SchedulingWeightInfo). This test pins the
    /// measured formula: a reversion to the derivation (#250's interim) or
    /// to a flat stub fails here. The O(N) shape is the suite's own
    /// `Linear<1, 1024>` component -- the fitted formula IS
    /// `base + N x per_candidate` -- and its validity range is
    /// [1, MaxSchedulableProviders]: the suite's `MAX_CANDIDATES` tracks
    /// that bound, and if the bound ever grows the suite must be re-run
    /// with the higher ceiling (the wiring comment names the coupling).
    #[test]
    fn scheduling_weight_is_the_measured_benchmark_formula() {
        use pallet_openinfra_lease::WeightInfo as _;
        use pallet_scheduling::WeightInfo;
        const BASE_REF: u64 = 138_637_000;
        const PER_CAND_REF: u64 = 46_684_921;
        const BASE_READS: u64 = 11;
        const PER_CAND_READS: u64 = 6;
        const BASE_WRITES: u64 = 13;
        const BASE_PROOF: u64 = 4_015;
        const PER_CAND_PROOF: u64 = 3_358;
        let n = u64::from(MaxSchedulableProviders::get());
        let db = <Runtime as frame_system::Config>::DbWeight::get();
        // The exact measured formula, evaluated at the runtime's bound --
        // the canonical generated-weights shape (measured ref_time +
        // proof, DbWeight-priced reads/writes).
        let expected = Weight::from_parts(BASE_REF, BASE_PROOF)
            .saturating_add(Weight::from_parts(PER_CAND_REF, PER_CAND_PROOF).saturating_mul(n))
            .saturating_add(db.reads(BASE_READS + PER_CAND_READS * n))
            .saturating_add(db.writes(BASE_WRITES));
        assert_eq!(
            SchedulingWeightInfo::schedule_workload(MaxSchedulableProviders::get()),
            expected,
            "the measured formula, evaluated at MaxSchedulableProviders"
        );
        let sched = SchedulingWeightInfo::schedule_workload(MaxSchedulableProviders::get());
        // The O(N) scan term is present and dominates: not the flat ()
        // stub's 10_000 ref_time, and the scan outweighs the O(1)
        // extrinsics at the bound.
        assert!(sched.ref_time() > 10_000, "not the flat () stub");
        for w in [
            SchedulingWeightInfo::abandon_unstarted_lease(),
            SchedulingWeightInfo::confirm_deployed(),
            SchedulingWeightInfo::set_on_chain_scheduling(),
            SchedulingWeightInfo::confirm_deployed_by_provider(),
        ] {
            assert!(w.ref_time() > 0, "O(1) extrinsics must not be zero");
            assert!(
                sched.ref_time() > w.ref_time(),
                "the O(N) scan outweighs the O(1) extrinsics"
            );
        }
        // Issue #253 item 2 (PR #272 review O-2): the lease terminal-path
        // weight is measured + wired (non-zero).
        assert!(
            LeaseWeightInfo::request_completion().ref_time() > 0,
            "the terminal-path lease calls carry the terminal-path weight"
        );
    }

    #[test]
    fn development_genesis_builds() {
        assert!(genesis_config_presets::development_config_genesis().is_object());
    }

    /// Issue #240 (review fix): the Go validator daemon reads
    /// pallet-network-validator's RoundLength from runtime metadata
    /// (blockchainbridge.NetworkValidatorRoundLength). It negotiates via
    /// the `Metadata_metadata_versions` runtime API and parses the
    /// highest of metadata v16/v15/v14 it is offered; this repo's runtime
    /// (polkadot-sdk 2606.0.0 -> sp-metadata-ir) serves exactly
    /// [14, 15, 16]. This test pins that contract from the runtime side:
    /// a frame-metadata bump that changes the served version set fails
    /// here, loudly, instead of leaving the daemon to silently fall back
    /// to DefaultRoundLengthBlocks on every start.
    ///
    /// Setting METADATA_DUMP_DIR also dumps the served blobs -- the
    /// reference fixtures under control-plane/internal/blockchainbridge/
    /// testdata/, whose README documents the regeneration procedure.
    #[test]
    fn runtime_serves_the_metadata_versions_the_daemon_reader_parses() {
        use std::ops::Deref;
        let versions = Runtime::metadata_versions();
        assert_eq!(versions, vec![14, 15, 16]);
        for version in [14_u32, 15, 16] {
            let opaque = Runtime::metadata_at_version(version)
                .unwrap_or_else(|| panic!("metadata_at_version({version}) must serve the version metadata_versions() advertises"));
            let Ok(out_dir) = std::env::var("METADATA_DUMP_DIR") else {
                continue;
            };
            std::fs::create_dir_all(&out_dir).unwrap();
            // sp_core::OpaqueMetadata's field is private; Deref reaches
            // the encoded prefixed blob (magic + version byte + payload).
            let blob: Vec<u8> = opaque.deref().clone();
            std::fs::write(format!("{out_dir}/metadata-v{version}.bin"), blob).unwrap();
        }
    }

    /// ADR-047 §1 (issue #240): the runtime half of the daemon/runtime
    /// round agreement. `RoundLength` is wired to 100 -- the value the Go
    /// daemon's `DefaultRoundLengthBlocks` has always used -- and
    /// `current_round()` is exactly `block_number / RoundLength` at and
    /// across every round boundary. The Go half of this agreement is
    /// `TestRoundAgreesWithRuntimeAtEveryBoundary` in
    /// `control-plane/internal/networkvalidator/round_test.go`; both pin
    /// the same boundary blocks against the same formula, which is what
    /// lets the daemon derive a round off-chain that the runtime will
    /// accept on-chain.
    #[test]
    fn network_validator_rounds_are_block_number_divided_by_round_length() {
        use polkadot_sdk::sp_runtime::BuildStorage;
        let storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();

        // The constant the daemon falls back to (and reads back from
        // metadata) must stay 100: a change here is a protocol change to
        // the round cadence, not a tuning knob. (::get() -- the
        // parameter_types struct itself implements neither PartialEq nor
        // Debug.)
        assert_eq!(ValidatorRoundLength::get(), 100);

        ext.execute_with(|| {
            for (block, want_round) in [
                (0_u32, 0_u64),
                (1, 0),
                (99, 0),
                (100, 1),
                (101, 1),
                (199, 1),
                (200, 2),
                (12_345, 123),
                (1_000_000, 10_000),
            ] {
                System::set_block_number(block);
                assert_eq!(
                    NetworkValidator::current_round().expect("RoundLength is nonzero"),
                    want_round,
                    "block {block} should be round {want_round}"
                );
            }
        });
    }

    /// ADR-047 §2 (issue #231): the RoundSeed hook on the real runtime
    /// wiring -- pallet-network-validator's on_initialize stores
    /// parent_hash at each round's first block (RoundLength = 100, the
    /// ValidatorRoundLength constant), writes nothing at non-boundary
    /// blocks, and prunes one seed per round once ROUND_CLOSE_WINDOW_
    /// ROUNDS past the round's end.
    #[test]
    fn round_seed_hook_stores_and_prunes_under_the_real_runtime_wiring() {
        use frame_support::traits::Hooks as _;
        use polkadot_sdk::sp_runtime::BuildStorage;
        let storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();

        fn ph(b: u8) -> <Runtime as frame_system::Config>::Hash {
            [b; 32].into()
        }

        ext.execute_with(|| {
            // Round 1's first block (100): the seed is the parent hash.
            System::set_block_number(100);
            frame_system::Pallet::<Runtime>::set_parent_hash(ph(0xAA));
            NetworkValidator::on_initialize(100_u32);
            assert_eq!(
                pallet_network_validator::RoundSeed::<Runtime>::get(1),
                Some(ph(0xAA))
            );

            // Mid-round (150): no write, existing seed untouched.
            System::set_block_number(150);
            frame_system::Pallet::<Runtime>::set_parent_hash(ph(0xBB));
            NetworkValidator::on_initialize(150_u32);
            assert_eq!(
                pallet_network_validator::RoundSeed::<Runtime>::get(1),
                Some(ph(0xAA))
            );
            assert!(pallet_network_validator::RoundSeed::<Runtime>::get(2).is_none());

            // Round 2's first block (200): a second seed, first intact.
            System::set_block_number(200);
            frame_system::Pallet::<Runtime>::set_parent_hash(ph(0xCC));
            NetworkValidator::on_initialize(200_u32);
            assert_eq!(
                pallet_network_validator::RoundSeed::<Runtime>::get(2),
                Some(ph(0xCC))
            );
            assert_eq!(
                pallet_network_validator::RoundSeed::<Runtime>::get(1),
                Some(ph(0xAA))
            );

            // The first blocks of rounds 3 to 7. At round 7 round 1's seed
            // is past its lifetime (7 - 1 = 6 > ROUND_CLOSE_WINDOW_ROUNDS +
            // SEED_EXTRA_ROUNDS = 5): pruned. Rounds 2..=7 survive.
            for (block, byte) in [
                (300_u32, 0xDD_u8),
                (400, 0xEE),
                (500, 0xFF),
                (600, 0x11),
                (700, 0x22),
            ] {
                System::set_block_number(block);
                frame_system::Pallet::<Runtime>::set_parent_hash(ph(byte));
                NetworkValidator::on_initialize(block);
            }
            assert!(pallet_network_validator::RoundSeed::<Runtime>::get(1).is_none());
            assert_eq!(
                pallet_network_validator::RoundSeed::<Runtime>::get(2),
                Some(ph(0xCC))
            );
            assert_eq!(
                pallet_network_validator::RoundSeed::<Runtime>::get(5),
                Some(ph(0xFF))
            );
        });
    }

    /// ADR-047 §2 (issue #231), runtime level: committee()'s draw folds
    /// the round's seed in over the real 32-byte AccountId and Hash
    /// types -- the seeded committee matches blake2_256((provider,
    /// round, nth, seed)) computed independently from raw bytes, and an
    /// unseeded round keeps the pre-§2 draw (ADR-047 §7 step 2).
    #[test]
    fn committee_folds_the_round_seed_under_the_real_runtime_wiring() {
        use frame_support::{assert_ok, traits::Hooks as _};
        use polkadot_sdk::sp_runtime::BuildStorage;

        // Independent mirror of the draw over ADR-047 §2's exact formula,
        // from raw SCALE bytes: AccountId32 (32 raw bytes) ++ round
        // (u64 LE) ++ nth (u32 LE) ++ the 32 raw seed bytes (when the
        // round has one), blake2_256 of that, first 8 bytes
        // little-endian as an index into the remaining candidates, drawn
        // without replacement.
        fn expected_committee(
            provider: &interface::AccountId,
            round: u64,
            set: &[interface::AccountId],
            seed: Option<[u8; 32]>,
        ) -> Vec<interface::AccountId> {
            let mut candidates: Vec<interface::AccountId> =
                set.iter().filter(|c| *c != provider).cloned().collect();
            let wanted = (ValidatorTargetCommitteeSize::get() as usize).min(candidates.len());
            let mut committee = Vec::new();
            for nth in 0..wanted {
                let mut input = Vec::new();
                input.extend_from_slice(provider.as_ref());
                input.extend_from_slice(&round.to_le_bytes());
                input.extend_from_slice(&(nth as u32).to_le_bytes());
                if let Some(seed) = seed {
                    input.extend_from_slice(&seed);
                }
                let digest = sp_io::hashing::blake2_256(&input);
                let mut raw = [0u8; 8];
                raw.copy_from_slice(&digest[..8]);
                let index = (u64::from_le_bytes(raw) % candidates.len() as u64) as usize;
                committee.push(candidates.remove(index));
            }
            committee
        }

        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let provider = interface::AccountId::from([1_u8; 32]);
        let validators: Vec<interface::AccountId> = (10..17u8)
            .map(|a| interface::AccountId::from([a; 32]))
            .collect();
        let mut balances = vec![(provider.clone(), 1_000_000)];
        balances.extend(validators.iter().cloned().map(|v| (v, 100_000)));
        pallet_balances::GenesisConfig::<Runtime> {
            balances,
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();

        ext.execute_with(|| {
            System::set_block_number(1);
            for validator in &validators {
                assert_ok!(NetworkValidator::register_validator(
                    RuntimeOrigin::signed(validator.clone()),
                    MinValidatorStake::get(),
                ));
            }

            // Unseeded round: the pre-§2 draw (the round in progress
            // when the mechanism's upgrade lands keeps its committee).
            let unseeded = NetworkValidator::committee(&provider, 3);
            assert_eq!(
                unseeded,
                expected_committee(&provider, 3, &validators, None)
            );

            // Round 3's first block: the hook plants the seed; the
            // committee is now the seeded draw -- and differs from what
            // anyone could have computed before the round started.
            System::set_block_number(300);
            frame_system::Pallet::<Runtime>::set_parent_hash([0x11; 32].into());
            NetworkValidator::on_initialize(300_u32);
            let seeded = NetworkValidator::committee(&provider, 3);
            assert_eq!(
                seeded,
                expected_committee(&provider, 3, &validators, Some([0x11; 32]))
            );
            assert_ne!(seeded, unseeded);
        });
    }

    /// The cross-language reference vectors (owner review, PR #308):
    /// the committee bytes the Go validator daemon's mirror
    /// (control-plane/internal/blockchainbridge/committee.go) must
    /// produce for the same inputs, captured from the REAL pallet with
    /// 32-byte AccountIds. The scenario inputs mirror committee_test's
    /// two golden scenarios exactly, so the nil-seed assertions double
    /// as the non-regression proof: nil reproduces the vectors captured
    /// from the pallet BEFORE the seed existed (the pre-§2 draw). The
    /// seed is the byte sequence 0x00..0x1F -- non-uniform, so a wrong
    /// field order or endianness in any language's encoder changes the
    /// result.
    ///
    /// Scenario 1 is the discriminating vector (6 candidates, 5 seats:
    /// the seeded draw differs from the unseeded one). Scenario 2's
    /// committee is set-forced (the provider is excluded from the
    /// candidates, leaving 2 candidates for 2 seats -- seeded and
    /// unseeded draws hold the same members); its role is the
    /// provider-present-in-candidates exclusion branch.
    #[test]
    fn round_seed_committee_reference_vectors() {
        use frame_support::assert_ok;
        use polkadot_sdk::sp_runtime::BuildStorage;

        // The reference seed: bytes 0x00..0x1F, in order.
        let seed_bytes: [u8; 32] = std::array::from_fn(|i| i as u8);
        let fill = |b: u8| interface::AccountId::from([b; 32]);

        // Scenario 1: provider 0xAA*32, round 42, candidates
        // 0x01..0x06*32 (six candidates, five seats).
        {
            let mut storage = frame_system::GenesisConfig::<Runtime>::default()
                .build_storage()
                .unwrap();
            let provider = fill(0xAA);
            let validators: Vec<interface::AccountId> = (1..=6u8).map(fill).collect();
            let mut balances = vec![(provider.clone(), 1_000_000)];
            balances.extend(validators.iter().cloned().map(|v| (v, 100_000)));
            pallet_balances::GenesisConfig::<Runtime> {
                balances,
                ..Default::default()
            }
            .assimilate_storage(&mut storage)
            .unwrap();
            let mut ext: sp_io::TestExternalities = storage.into();
            ext.execute_with(|| {
                System::set_block_number(1);
                for validator in &validators {
                    assert_ok!(NetworkValidator::register_validator(
                        RuntimeOrigin::signed(validator.clone()),
                        MinValidatorStake::get(),
                    ));
                }
                // nil seed: the pre-§2 draw -- the vector committee_test
                // has pinned since before the seed existed.
                assert_eq!(
                    NetworkValidator::committee(&provider, 42),
                    vec![fill(6), fill(3), fill(2), fill(1), fill(5)]
                );
                // Seeded: the vector the Go mirror must match.
                let seed_hash: <Runtime as frame_system::Config>::Hash = seed_bytes.into();
                pallet_network_validator::RoundSeed::<Runtime>::insert(42_u64, seed_hash);
                assert_eq!(
                    NetworkValidator::committee(&provider, 42),
                    vec![fill(1), fill(6), fill(5), fill(3), fill(4)]
                );
            });
        }

        // Scenario 2: provider 0x02*32 (itself a registered validator),
        // round 7, candidates 0x01..0x03*32.
        {
            let mut storage = frame_system::GenesisConfig::<Runtime>::default()
                .build_storage()
                .unwrap();
            let provider = fill(0x02);
            let validators: Vec<interface::AccountId> = (1..=3u8).map(fill).collect();
            // The provider IS one of the validators here -- fund it
            // once, not twice (duplicate genesis balances panic).
            let mut balances: Vec<(interface::AccountId, u64)> =
                validators.iter().cloned().map(|v| (v, 100_000)).collect();
            if !balances.iter().any(|(account, _)| *account == provider) {
                balances.push((provider.clone(), 1_000_000));
            }
            pallet_balances::GenesisConfig::<Runtime> {
                balances,
                ..Default::default()
            }
            .assimilate_storage(&mut storage)
            .unwrap();
            let mut ext: sp_io::TestExternalities = storage.into();
            ext.execute_with(|| {
                System::set_block_number(1);
                for validator in &validators {
                    assert_ok!(NetworkValidator::register_validator(
                        RuntimeOrigin::signed(validator.clone()),
                        MinValidatorStake::get(),
                    ));
                }
                // nil seed: the pre-§2 draw -- committee_test's second
                // old vector.
                assert_eq!(
                    NetworkValidator::committee(&provider, 7),
                    vec![fill(3), fill(1)]
                );
                // Seeded: set-forced (2 candidates, 2 seats) -- the
                // exclusion branch's vector.
                let seed_hash: <Runtime as frame_system::Config>::Hash = seed_bytes.into();
                pallet_network_validator::RoundSeed::<Runtime>::insert(7_u64, seed_hash);
                assert_eq!(
                    NetworkValidator::committee(&provider, 7),
                    vec![fill(3), fill(1)]
                );
            });
        }
    }

    /// Usage limits for the guard tests below; they never settle usage.
    fn guard_limits() -> pallet_escrow::UsageLimits {
        pallet_escrow::UsageLimits {
            cpu_millicores: 1_000,
            ram_mb: 1_000,
            storage_gb: 100,
            network_mb_per_second: 100,
        }
    }

    /// End-to-end reproduction of the reserve-balance contamination
    /// finding's exact attack shape, exercised against the real runtime
    /// wiring (not a pallet-level mock): register an account as a Network
    /// Validator, then attempt to fund an escrow as that same account, and
    /// the symmetric order. Both are rejected outright, with the specific
    /// new error and no state change -- the precondition the finding
    /// depends on (one AccountId holding both roles, both drawing on the
    /// same untagged `pallet_balances` reserved pool) can no longer be
    /// created through either pallet's real, wired-together entry point.
    #[test]
    fn escrow_payer_and_network_validator_roles_are_mutually_exclusive() {
        use frame_support::{assert_noop, assert_ok};
        use polkadot_sdk::sp_runtime::BuildStorage;

        let already_validator = interface::AccountId::from([1_u8; 32]);
        let already_payer = interface::AccountId::from([2_u8; 32]);
        let provider = interface::AccountId::from([3_u8; 32]);

        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![
                (already_validator.clone(), 1_000_000),
                (already_payer.clone(), 1_000_000),
            ],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();

        ext.execute_with(|| {
            System::set_block_number(1);

            // Satisfy fund_escrow's lease checks directly --
            // this test is about the validator/payer guard, not lease
            // creation's own provider-eligibility flow.
            let lease_id: pallet_escrow::LeaseId = 1;
            pallet_openinfra_lease::Leases::<Runtime>::insert(
                lease_id,
                pallet_openinfra_lease::Lease::<Runtime> {
                    provider: provider.clone(),
                    consumer: already_validator.clone(),
                    resource_hash: [0u8; 32],
                    start: 0,
                    end: 1_000,
                    state: pallet_openinfra_lease::LeaseState::Created,
                },
            );
            let price = pallet_escrow::PriceSchedule {
                cpu_core_second: 1,
                ram_mb_second: 1,
                storage_gb_second: 1,
                network_mb: 1,
            };

            // Direction 1: register as a Network Validator first, then
            // attempt to fund an escrow as the same account as payer.
            assert_ok!(NetworkValidator::register_validator(
                RuntimeOrigin::signed(already_validator.clone()),
                MinValidatorStake::get(),
            ));
            assert_noop!(
                Escrow::fund_escrow(
                    RuntimeOrigin::signed(already_validator.clone()),
                    lease_id,
                    provider.clone(),
                    MinEscrowAmount::get() + 100,
                    price,
                    1,
                    guard_limits(),
                ),
                pallet_escrow::Error::<Runtime>::PayerIsRegisteredValidator
            );
            assert!(pallet_escrow::Escrows::<Runtime>::get(lease_id).is_none());

            // Direction 2 (symmetric order): fund an escrow as payer
            // first, then attempt to register the same account as a
            // Network Validator while that escrow is still open.
            let other_lease_id: pallet_escrow::LeaseId = 2;
            pallet_openinfra_lease::Leases::<Runtime>::insert(
                other_lease_id,
                pallet_openinfra_lease::Lease::<Runtime> {
                    provider: provider.clone(),
                    consumer: already_payer.clone(),
                    resource_hash: [0u8; 32],
                    start: 0,
                    end: 1_000,
                    state: pallet_openinfra_lease::LeaseState::Created,
                },
            );
            assert_ok!(Escrow::fund_escrow(
                RuntimeOrigin::signed(already_payer.clone()),
                other_lease_id,
                provider.clone(),
                MinEscrowAmount::get() + 100,
                price,
                1,
                guard_limits(),
            ));
            assert_noop!(
                NetworkValidator::register_validator(
                    RuntimeOrigin::signed(already_payer.clone()),
                    MinValidatorStake::get(),
                ),
                pallet_network_validator::Error::<Runtime>::PayerHasOpenEscrow
            );
            assert!(pallet_network_validator::Validators::<Runtime>::get(&already_payer).is_none());
        });
    }

    /// ADR-036 §5: the third edge of the same reserve-balance contamination
    /// guard, exercised end to end against the real runtime wiring -- a
    /// bonded provider cannot also become a Network Validator or an escrow
    /// payer, and neither of those two can also bond as a provider. All
    /// three pairings are checked; every attempt leaves no partial state.
    #[test]
    fn bonded_provider_role_is_mutually_exclusive_with_the_other_two_roles() {
        use frame_support::{assert_noop, assert_ok};
        use polkadot_sdk::sp_runtime::BuildStorage;

        let already_bonded = interface::AccountId::from([4_u8; 32]);
        let already_validator = interface::AccountId::from([5_u8; 32]);
        let already_payer = interface::AccountId::from([6_u8; 32]);
        let provider = interface::AccountId::from([7_u8; 32]);

        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![
                (already_bonded.clone(), 1_000_000),
                (already_validator.clone(), 1_000_000),
                (already_payer.clone(), 1_000_000),
            ],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();

        ext.execute_with(|| {
            System::set_block_number(1);
            let price = pallet_escrow::PriceSchedule {
                cpu_core_second: 1,
                ram_mb_second: 1,
                storage_gb_second: 1,
                network_mb: 1,
            };

            // --- Direction 1: bond first, then attempt the other two roles.
            assert_ok!(ProviderRegistry::register_provider(
                RuntimeOrigin::signed(already_bonded.clone()),
                [4_u8; 32],
            ));
            assert_ok!(ProviderRegistry::bond_stake(
                RuntimeOrigin::signed(already_bonded.clone()),
                MinProviderStake::get(),
            ));
            assert_noop!(
                NetworkValidator::register_validator(
                    RuntimeOrigin::signed(already_bonded.clone()),
                    MinValidatorStake::get(),
                ),
                pallet_network_validator::Error::<Runtime>::CallerIsBondedProvider
            );
            assert!(
                pallet_network_validator::Validators::<Runtime>::get(&already_bonded).is_none()
            );

            let lease_id: pallet_escrow::LeaseId = 10;
            pallet_openinfra_lease::Leases::<Runtime>::insert(
                lease_id,
                pallet_openinfra_lease::Lease::<Runtime> {
                    provider: provider.clone(),
                    consumer: already_bonded.clone(),
                    resource_hash: [0u8; 32],
                    start: 0,
                    end: 1_000,
                    state: pallet_openinfra_lease::LeaseState::Created,
                },
            );
            assert_noop!(
                Escrow::fund_escrow(
                    RuntimeOrigin::signed(already_bonded.clone()),
                    lease_id,
                    provider.clone(),
                    MinEscrowAmount::get() + 100,
                    price,
                    1,
                    guard_limits(),
                ),
                pallet_escrow::Error::<Runtime>::PayerIsBondedProvider
            );
            assert!(pallet_escrow::Escrows::<Runtime>::get(lease_id).is_none());

            // --- Direction 2: register as a Network Validator first, then
            // attempt to bond as a provider.
            assert_ok!(ProviderRegistry::register_provider(
                RuntimeOrigin::signed(already_validator.clone()),
                [5_u8; 32],
            ));
            assert_ok!(NetworkValidator::register_validator(
                RuntimeOrigin::signed(already_validator.clone()),
                MinValidatorStake::get(),
            ));
            assert_noop!(
                ProviderRegistry::bond_stake(
                    RuntimeOrigin::signed(already_validator.clone()),
                    MinProviderStake::get(),
                ),
                pallet_provider_registry::Error::<Runtime>::CallerIsRegisteredValidator
            );
            assert!(
                pallet_provider_registry::ProviderBonds::<Runtime>::get(&already_validator)
                    .is_none()
            );

            // --- Direction 3: fund an escrow as payer first, then attempt
            // to bond as a provider while that escrow is still open.
            assert_ok!(ProviderRegistry::register_provider(
                RuntimeOrigin::signed(already_payer.clone()),
                [6_u8; 32],
            ));
            let other_lease_id: pallet_escrow::LeaseId = 11;
            pallet_openinfra_lease::Leases::<Runtime>::insert(
                other_lease_id,
                pallet_openinfra_lease::Lease::<Runtime> {
                    provider: provider.clone(),
                    consumer: already_payer.clone(),
                    resource_hash: [0u8; 32],
                    start: 0,
                    end: 1_000,
                    state: pallet_openinfra_lease::LeaseState::Created,
                },
            );
            assert_ok!(Escrow::fund_escrow(
                RuntimeOrigin::signed(already_payer.clone()),
                other_lease_id,
                provider.clone(),
                MinEscrowAmount::get() + 100,
                price,
                1,
                guard_limits(),
            ));
            assert_noop!(
                ProviderRegistry::bond_stake(
                    RuntimeOrigin::signed(already_payer.clone()),
                    MinProviderStake::get(),
                ),
                pallet_provider_registry::Error::<Runtime>::PayerHasOpenEscrow
            );
            assert!(
                pallet_provider_registry::ProviderBonds::<Runtime>::get(&already_payer).is_none()
            );
        });
    }

    #[test]
    fn bridge_call_indices_remain_stable_in_spec_version_three() {
        let provider = interface::AccountId::from([7_u8; 32]);
        let registration =
            RuntimeCall::ProviderRegistry(pallet_provider_registry::Call::set_status {
                provider,
                status: pallet_provider_registry::ProviderStatus::Verified,
            });
        assert_eq!(&registration.encode()[..2], &[10, 1]);

        // ADR-049 stage D: pallet-sudo's call type is the `SudoCall` newtype,
        // whose SCALE bytes must stay identical to `RuntimeCall`'s -- the
        // Control Plane bridge's `Sudo::sudo(call)` encoding does not move.
        assert_eq!(
            SudoCall(registration.clone()).encode(),
            registration.encode()
        );
        let sudo = RuntimeCall::Sudo(pallet_sudo::Call::sudo {
            call: alloc::boxed::Box::new(SudoCall(registration)),
        });
        assert_eq!(&sudo.encode()[..4], &[2, 0, 10, 1]);
    }

    /// ADR-046 §1 (issue #230) test 1 -- wire compatibility: the tip's
    /// encoding did NOT move. ChargeTransactionPayment carries one
    /// `Compact<Balance>` tip (Balance = u64) -- the same bytes ADR-032's
    /// ChargeTip encoded -- so the Go bridge's `signCall` and the Agent's
    /// codec keep producing the same `extra` tip bytes; the extension's
    /// identity (and with it transaction_version) is what changed, not
    /// the wire.
    #[test]
    fn charge_transaction_payment_keeps_chargetips_wire_format() {
        use codec::Encode;
        // Compact<u64>(50) = 50 << 2 = 0xC8 -- one byte, the ChargeTip
        // encoding verbatim.
        assert_eq!(
            pallet_transaction_payment::ChargeTransactionPayment::<Runtime>::from(50).encode(),
            vec![0xC8u8],
        );
        // Compact<u64>(64) = (64 << 2) | 1 = 0x0101 -- two-byte mode LE.
        assert_eq!(
            pallet_transaction_payment::ChargeTransactionPayment::<Runtime>::from(64).encode(),
            vec![0x01u8, 0x01u8],
        );
    }

    /// ADR-046 §7 (issue #230): a block-selection model under spam. The node's
    /// pool orders by the priority ChargeTransactionPayment reports, so this
    /// validates every candidate with the runtime's real extension, sorts by
    /// that priority, and takes one block's worth. A tipped tenant request
    /// is included while spam at tip 0 fills every other slot, for several
    /// blocks in a row. A spammer who outbids pays for it, so this asserts
    /// the zero-tip spam case only.
    #[test]
    fn a_tipped_tenant_request_is_included_under_zero_tip_spam() {
        use polkadot_sdk::sp_runtime::BuildStorage;

        const SPAMMERS: u8 = 200;
        const BLOCK_SLOTS: usize = 50;
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let funded: Vec<(interface::AccountId, u64)> = (1..=SPAMMERS + 1)
            .map(|i| (interface::AccountId::from([i; 32]), 10_000_000u64))
            .collect();
        pallet_balances::GenesisConfig::<Runtime> {
            balances: funded,
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);
            let info = frame_support::dispatch::DispatchInfo::default();
            let priority_of = |signer: u8, tip: u64| -> u64 {
                let call = RuntimeCall::ProviderRegistry(
                    pallet_provider_registry::Call::register_provider {
                        public_key: [signer; 32],
                    },
                );
                let (valid, _, _) =
                    pallet_transaction_payment::ChargeTransactionPayment::<Runtime>::from(tip)
                        .validate(
                            RuntimeOrigin::signed(interface::AccountId::from([signer; 32])),
                            &call,
                            &info,
                            0,
                            (),
                            &TxBaseImplication(&call),
                            TransactionSource::External,
                        )
                        .expect("a funded signer is valid at this tip");
                valid.priority
            };
            // Candidate pool: every spammer at tip 0, the tenant at tip 5.
            let mut pool: Vec<(u64, u8)> = (1..=SPAMMERS).map(|i| (priority_of(i, 0), i)).collect();
            let tenant = SPAMMERS + 1;
            let tenant_priority = priority_of(tenant, 5);
            pool.push((tenant_priority, tenant));
            assert!(
                pool.iter()
                    .filter(|(_, s)| *s != tenant)
                    .all(|(p, _)| *p < tenant_priority),
                "a zero-tip spammer must never outrank a tipped request of equal weight"
            );
            // One block: the highest priority first, as the pool selects.
            pool.sort_by_key(|a| std::cmp::Reverse(a.0));
            let block: Vec<u8> = pool.iter().take(BLOCK_SLOTS).map(|(_, s)| *s).collect();
            assert!(
                block.contains(&tenant),
                "the tenant's request must be in the block under zero-tip spam"
            );
        });
    }

    /// ADR-046 §1 test 3, first half: an UNFUNDED account's extrinsic is
    /// rejected at validation. The fixed 1-unit floor in WeightToFee
    /// (FeeWeightToFee's degree-0 term) is what makes this universal:
    /// every extrinsic's fee is at least 1, so `can_withdraw_fee` fails
    /// for a zero-balance signer -- no extrinsic is free, and the
    /// anti-spam gate (fees price block space) holds from unit one.
    /// ADR-046 §1 (issue #230): the signer side of the Control Plane's bridge
    /// flow. The dev genesis endows the bridge account (chain_spec.rs), and a
    /// funded signer goes through the same extension every signed call uses. It
    /// validates and pays exactly the computed fee, so the fee does not stop the
    /// bridge's calls. A funded account stands in for the bridge, as in the other
    /// fee tests.
    #[test]
    fn a_funded_bridge_signer_validates_and_pays_its_fee() {
        use polkadot_sdk::sp_runtime::BuildStorage;

        let bridge = interface::AccountId::from([4_u8; 32]);
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![(bridge.clone(), 1_000_000)],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);
            let call =
                RuntimeCall::ProviderRegistry(pallet_provider_registry::Call::register_provider {
                    public_key: [4_u8; 32],
                });
            let info = frame_support::dispatch::DispatchInfo::default();
            let fee_ext = pallet_transaction_payment::ChargeTransactionPayment::<Runtime>::from(0);
            let (_validity, val, origin) = fee_ext
                .validate(
                    RuntimeOrigin::signed(bridge.clone()),
                    &call,
                    &info,
                    0,
                    (),
                    &TxBaseImplication(&call),
                    TransactionSource::External,
                )
                .expect("a funded bridge signer validates");

            let expected = pallet_transaction_payment::Pallet::<Runtime>::compute_fee(0, &info, 0);
            assert!(expected > 0, "no signed call is free");

            let before = Balances::free_balance(&bridge);
            let _pre = fee_ext
                .prepare(val, &origin, &call, &info, 0)
                .expect("prepare withdraws for a funded bridge signer");
            assert_eq!(
                before.saturating_sub(Balances::free_balance(&bridge)),
                expected,
                "the bridge signer pays exactly the computed fee"
            );
        });
    }

    #[test]
    fn unfunded_account_is_rejected_at_validation() {
        use polkadot_sdk::sp_runtime::BuildStorage;
        use sp_runtime::transaction_validity::InvalidTransaction;

        let storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);
            // An account genesis never funded: no balance record at all.
            let account = interface::AccountId::from([9_u8; 32]);
            let call = RuntimeCall::ProviderRegistry(
                pallet_provider_registry::Call::register_provider {
                    public_key: [9_u8; 32],
                },
            );
            let info = frame_support::dispatch::DispatchInfo::default();
            let result = pallet_transaction_payment::ChargeTransactionPayment::<Runtime>::from(0)
                .validate(
                    RuntimeOrigin::signed(account),
                    &call,
                    &info,
                    0,
                    (),
                    &TxBaseImplication(&call),
                    TransactionSource::External,
                );
            match result {
                Err(polkadot_sdk::sp_runtime::transaction_validity::TransactionValidityError::Invalid(
                    InvalidTransaction::Payment,
                )) => {}
                other => panic!("an unfunded signer must be refused with Payment, got {other:?}"),
            }
        });
    }

    /// ADR-046 §1 test 3, second half: a funded account pays
    /// base + length + weight, and the fee (tip included) is BURNED --
    /// total issuance decreases by exactly the fee. The full money path
    /// is exercised: validate -> prepare (the withdrawal, into the
    /// pallet's TxPaymentCredit) -> correct_and_deposit_fee (the
    /// post-dispatch step the executive runs), with the runtime's real
    /// FungibleAdapter<Balances, ()> wiring -- `()`'s OnUnbalanced drops
    /// the imbalance, which is the burn (ADR-046 §1: fees go to no
    /// account).
    #[test]
    fn funded_account_pays_and_the_fee_is_burned() {
        use frame_support::dispatch::{Pays, PostDispatchInfo};
        use polkadot_sdk::sp_runtime::BuildStorage;

        let account = interface::AccountId::from([3_u8; 32]);
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![(account.clone(), 1_000_000)],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);

            let call = RuntimeCall::ProviderRegistry(
                pallet_provider_registry::Call::register_provider {
                    public_key: [3_u8; 32],
                },
            );
            let info = frame_support::dispatch::DispatchInfo::default();
            let len = 0usize;
            let tip = 5u64;

            let fee_ext = pallet_transaction_payment::ChargeTransactionPayment::<Runtime>::from(tip);
            let (_validity, val, origin) = fee_ext
                .validate(
                    RuntimeOrigin::signed(account.clone()),
                    &call,
                    &info,
                    len,
                    (),
                    &TxBaseImplication(&call),
                    TransactionSource::External,
                )
                .expect("a funded signer validates");

            // The fee the runtime's own formula predicts (base + length +
            // weight, constant multiplier): strictly positive thanks to
            // the fixed floor -- no extrinsic is free.
            let expected = pallet_transaction_payment::Pallet::<Runtime>::compute_fee(
                len as u32, &info, tip,
            );
            assert!(expected > tip, "the inclusion fee must be positive (the floor)");

            let free_before = Balances::free_balance(&account);
            let issuance_before = Balances::total_issuance();

            // prepare: the withdrawal (fee + tip) leaves the account into
            // the pallet's TxPaymentCredit (inclusion part) and the tip
            // credit (returned as the liquidity info).
            let pre = fee_ext
                .prepare(val, &origin, &call, &info, len)
                .expect("prepare withdraws for a funded signer");
            let withdrawn = free_before.saturating_sub(Balances::free_balance(&account));
            assert_eq!(withdrawn, expected, "the account pays exactly the computed fee");
            // The withdrawal does NOT burn yet -- the fee sits in
            // TxPaymentCredit until the post-dispatch step.
            assert_eq!(Balances::total_issuance(), issuance_before);

            // The executive's post-dispatch step: the actual weight equals
            // the declared weight (no post-info correction), Pays::Yes.
            let post_info = PostDispatchInfo {
                actual_weight: None,
                pays_fee: Pays::Yes,
            };
            let actual = pallet_transaction_payment::Pallet::<Runtime>::compute_actual_fee(
                len as u32,
                &info,
                &post_info,
                tip,
            );
            match pre {
                pallet_transaction_payment::Pre::Charge {
                    tip,
                    who,
                    liquidity_info,
                } => {
                    <pallet_transaction_payment::FungibleAdapter<
                        Balances,
                        (),
                    > as pallet_transaction_payment::OnChargeTransaction<Runtime>>::correct_and_deposit_fee(
                        &who, &info, &post_info, actual, tip, liquidity_info,
                    )
                    .expect("the post-dispatch correction completes");
                }
                pallet_transaction_payment::Pre::NoCharge { .. } => {
                    panic!("a signed origin must take the Charge path")
                }
            }

            // BURNED: issuance decreased by exactly the actual fee (tip
            // included) -- the imbalance was dropped, paid to nobody.
            assert_eq!(
                Balances::total_issuance(),
                issuance_before.saturating_sub(actual),
                "fees and tips are burned (ADR-046 §1): issuance decreases by the fee"
            );
            assert_eq!(Balances::free_balance(&account), free_before - withdrawn);
        });
    }

    /// ADR-046 §1 ("Priority keeps working") + ADR-032 §2's preserved
    /// behaviour: priority is derived from tip AND fee, a zero tip still
    /// beats the bare default (+1 tie-break), and a higher tip wins the
    /// pool's strict-greater-than displacement -- the resubmission
    /// mechanism ADR-032 exists for keeps working under the fee extension.
    #[test]
    fn priority_is_derived_from_tip_and_fee() {
        use frame_support::dispatch::DispatchInfo;
        let info = DispatchInfo::default();
        let zero = pallet_transaction_payment::ChargeTransactionPayment::<Runtime>::get_priority(
            &info, 0, 0, 1,
        );
        let tipped = pallet_transaction_payment::ChargeTransactionPayment::<Runtime>::get_priority(
            &info, 0, 10, 11,
        );
        assert!(
            zero > 0,
            "a zero-tip transaction still beats the bare default"
        );
        assert!(
            tipped > zero,
            "a higher tip wins the pool's strict-greater-than comparison"
        );
    }

    /// The #277 review note's replay bound, enforced at the runtime:
    /// CheckMortalEra refuses Immortal eras at the earliest pipeline
    /// point (implicit() -- so an Immortal extrinsic can never build a
    /// signing payload, and pre-#230 Immortal extrinsics die with this
    /// runtime), and binds a mortal era's signature to its birth block's
    /// hash -- the mechanism that makes the [H, H+64) window airtight.
    #[test]
    fn mortal_era_extension_refuses_immortal_and_binds_the_birth_block() {
        use polkadot_sdk::sp_runtime::BuildStorage;
        use sp_runtime::{
            generic::Era,
            transaction_validity::{InvalidTransaction, TransactionValidityError},
        };

        let storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(100);

            // Immortal: refused -- this runtime's first Custom code (1).
            let immortal = CheckMortalEra::<Runtime>(Era::Immortal, core::marker::PhantomData);
            assert!(matches!(
                immortal.implicit(),
                Err(TransactionValidityError::Invalid(
                    InvalidTransaction::Custom(1)
                ))
            ));

            // Mortal anchored at 100 (phase 36, window [100, 164)): the
            // implicit is the birth block's hash -- what the signature
            // payload binds.
            let hash = <Runtime as frame_system::Config>::Hash::from([0xccu8; 32]);
            frame_system::BlockHash::<Runtime>::insert(100u32, hash);
            let mortal = CheckMortalEra::<Runtime>(Era::mortal(64, 100), PhantomData);
            assert_eq!(mortal.implicit().expect("the birth block exists"), hash);

            // Inside the window (block 130): the birth is still 100.
            System::set_block_number(130);
            assert_eq!(mortal.implicit().expect("inside the window"), hash);

            // Outside it (block 164): the birth moved to 164 -- a hash
            // that was never signed binds a DIFFERENT value, so the
            // signature no longer verifies (BadProof at check time); with
            // the block pruned/absent the extension refuses even earlier
            // (AncientBirthBlock). Either way the extrinsic is dead --
            // the bounded replay window the note exists for.
            System::set_block_number(164);
            assert!(matches!(
                mortal.implicit(),
                Err(TransactionValidityError::Invalid(
                    InvalidTransaction::AncientBirthBlock
                ))
            ));
        });
    }

    /// ADR-046 §3/§4 (issue #230) on the REAL runtime wiring: the
    /// scheduling deposit is held under its dedicated reason at
    /// schedule_workload and released at BOTH scheduling-side ends
    /// (terminalization through the #252 hook, abandonment); the
    /// per-consumer pending bound refuses the 17th unconfirmed lease and
    /// leaves another account unaffected; an under-funded caller is
    /// refused (the hold is Exact).
    #[test]
    fn scheduling_deposit_and_pending_bound_on_the_real_wiring() {
        use frame_support::{assert_noop, assert_ok, traits::fungible::InspectHold, BoundedVec};
        use polkadot_sdk::sp_runtime::BuildStorage;

        let provider = interface::AccountId::from([3_u8; 32]);
        let caller = interface::AccountId::from([1_u8; 32]);
        let other = interface::AccountId::from([2_u8; 32]);
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![
                (provider.clone(), 1_000_000),
                (caller.clone(), 1_000_000),
                (other.clone(), 1_000_000),
                // The under-funded caller: above nothing, below the
                // 10-unit deposit floor + a fee's worth of headroom.
                (interface::AccountId::from([8_u8; 32]), 3),
            ],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);

            // The standard setup: register, bond, activate, announce (a
            // big offer so 16 leases fit), flag on.
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::register_provider(
                RuntimeOrigin::signed(provider.clone()),
                [3_u8; 32]
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::bond_stake(
                RuntimeOrigin::signed(provider.clone()),
                1_000
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::set_status(
                governance_origin(),
                provider.clone(),
                pallet_provider_registry::ProviderStatus::Verified
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::activate(RuntimeOrigin::signed(provider.clone())));
            assert_ok!(pallet_resource_market::Pallet::<Runtime>::announce_offer(
                RuntimeOrigin::signed(provider.clone()),
                100_000, // cpu millicores -- room for the 16-lease cap test
                4_096,
                512,
                BoundedVec::try_from(vec![1_u8]).unwrap()
            ));
            assert_ok!(pallet_scheduling::Pallet::<Runtime>::set_on_chain_scheduling(
                governance_origin(),
                true
            ));

            let schedule = |who: interface::AccountId, seed: u8| {
                outcome(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                    RuntimeOrigin::signed(who),
                    [seed; 32],
                    pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                    pallet_scheduling::BoundedRequirements {
                        cpu_millicores: 1_000,
                        ram_mb: 100,
                        storage_gb: 10,
                        gpu_count: 0,
                    },
                    pallet_scheduling::BoundedConstraints {
                        required_zone: BoundedVec::default(),
                        min_reputation_bps: 0,
                        requires_vm: false,
                    },
                    100,
                    pallet_scheduling::SPEC_VERSION_V1,
                    pallet_scheduling::BoundedDelivery::default(),
                ))
            };

            // --- the deposit: held at schedule, under its reason -------
            let free_before = Balances::free_balance(&caller);
            let hold_reason: RuntimeHoldReason =
                pallet_scheduling::HoldReason::SchedulingDeposit.into();
            assert_ok!(schedule(caller.clone(), 42));
            let lease_id = pallet_scheduling::ScheduledWorkloads::<Runtime>::get([42_u8; 32])
                .map(|w| w.lease_id)
                .expect("the decision is recorded");
            assert_eq!(
                pallet_scheduling::SchedulingDeposits::<Runtime>::get(lease_id),
                Some(SchedulingDeposit::get()),
                "the per-lease deposit amount is recorded"
            );
            assert_eq!(
                Balances::balance_on_hold(&hold_reason, &caller),
                SchedulingDeposit::get(),
                "the deposit is held under its dedicated reason"
            );
            assert_eq!(
                Balances::free_balance(&caller),
                free_before - SchedulingDeposit::get(),
                "the hold moved free balance"
            );
            // The pending set holds the lease.
            assert_eq!(
                pallet_scheduling::PendingLeases::<Runtime>::get(&caller).as_slice(),
                &[lease_id][..]
            );

            // --- the cap: 16 total, the 17th refused, another account
            // unaffected (ADR-046 §4 test 6) ---------------------------
            // (seed 42 already holds one slot; 15 more fill it.)
            for seed in 43..=57u8 {
                assert_ok!(schedule(caller.clone(), seed));
            }
            assert_eq!(
                pallet_scheduling::PendingLeases::<Runtime>::get(&caller).len(),
                16,
                "the bound is 16 unconfirmed leases"
            );
            assert_noop!(
                schedule(caller.clone(), 59),
                pallet_scheduling::Error::<Runtime>::TooManyPendingLeases
            );
            // Another funded account is unaffected by the first one's cap.
            assert_ok!(schedule(other.clone(), 60));
            assert_eq!(
                pallet_scheduling::PendingLeases::<Runtime>::get(&other).len(),
                1
            );

            // --- an under-funded caller is refused (Exact hold) --------
            let poor = interface::AccountId::from([8_u8; 32]);
            assert_noop!(
                schedule(poor, 61),
                pallet_scheduling::Error::<Runtime>::InsufficientDepositFunds
            );

            // --- confirmation frees the pending slot, NOT the deposit --
            // (the lease's state outlives the confirmation; ADR-046 §3's
            // release list is terminal/completed/abandoned).
            let confirmed_lease =
                pallet_scheduling::ScheduledWorkloads::<Runtime>::get([43_u8; 32])
                    .map(|w| w.lease_id)
                    .expect("recorded");
            assert_ok!(drive_lease(
                confirmed_lease,
                pallet_openinfra_lease::LeaseState::Active
            ));
            assert_ok!(pallet_scheduling::Pallet::<Runtime>::confirm_deployed_by_provider(
                RuntimeOrigin::signed(provider.clone()),
                confirmed_lease
            ));
            assert!(!pallet_scheduling::PendingLeases::<Runtime>::get(&caller)
                .contains(&confirmed_lease));
            assert_eq!(
                Balances::balance_on_hold(&hold_reason, &caller),
                SchedulingDeposit::get() * 16,
                "confirmation does not release deposits"
            );
            // The freed slot admits a new schedule.
            assert_ok!(schedule(caller.clone(), 62));

            // --- terminalization releases the deposit (the hook's fourth
            // effect) ----------------------------------------------------
            let terminal_lease =
                pallet_scheduling::ScheduledWorkloads::<Runtime>::get([44_u8; 32])
                    .map(|w| w.lease_id)
                    .expect("recorded");
            assert_ok!(drive_lease(terminal_lease, pallet_openinfra_lease::LeaseState::Active));
            let end = pallet_openinfra_lease::Leases::<Runtime>::get(terminal_lease)
                .expect("the lease exists")
                .end;
            System::set_block_number(end);
            assert_ok!(drive_lease(terminal_lease, pallet_openinfra_lease::LeaseState::Expired));
            assert_eq!(
                pallet_scheduling::SchedulingDeposits::<Runtime>::get(terminal_lease),
                None,
                "terminalization released the deposit record"
            );
            assert_eq!(
                Balances::balance_on_hold(&hold_reason, &caller),
                SchedulingDeposit::get() * 16,
                "one of the 17 held deposits came back"
            );

            // --- abandonment releases the deposit too ------------------
            let abandoned_lease =
                pallet_scheduling::ScheduledWorkloads::<Runtime>::get([45_u8; 32])
                    .map(|w| w.lease_id)
                    .expect("recorded");
            System::set_block_number(end + DeploymentTimeout::get() + 1);
            let abandoned = pallet_scheduling::Pallet::<Runtime>::abandon_unstarted_lease(
                RuntimeOrigin::signed(other.clone()),
                abandoned_lease,
            )
            .expect("the abandonment succeeds");
            assert_eq!(
                abandoned.pays_fee,
                frame_support::dispatch::Pays::No,
                "ADR-046 §2: the Phase B failure report (abandonment's release path) is a refunded duty on its first success"
            );
            assert_eq!(
                pallet_scheduling::SchedulingDeposits::<Runtime>::get(abandoned_lease),
                None,
                "abandonment released the deposit record"
            );
        });
    }

    /// ADR-046 §2 (issue #230) test 4, on the real wiring: the provider's
    /// FIRST confirmation is a duty -- refunded (`Pays::No` in the
    /// post-dispatch info); a replay of an already-recorded confirmation
    /// keeps its fee (the default post-dispatch info); a confirmation by
    /// the wrong account fails and keeps its fee.
    #[test]
    fn the_providers_first_confirmation_is_a_refunded_duty() {
        use frame_support::{assert_ok, BoundedVec};
        use polkadot_sdk::sp_runtime::BuildStorage;

        let provider = interface::AccountId::from([3_u8; 32]);
        let caller = interface::AccountId::from([1_u8; 32]);
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![(provider.clone(), 1_000_000), (caller.clone(), 1_000_000)],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);
            assert_ok!(
                pallet_provider_registry::Pallet::<Runtime>::register_provider(
                    RuntimeOrigin::signed(provider.clone()),
                    [3_u8; 32]
                )
            );
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::bond_stake(
                RuntimeOrigin::signed(provider.clone()),
                1_000
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::set_status(
                governance_origin(),
                provider.clone(),
                pallet_provider_registry::ProviderStatus::Verified
            ));
            assert_ok!(pallet_provider_registry::Pallet::<Runtime>::activate(
                RuntimeOrigin::signed(provider.clone())
            ));
            assert_ok!(pallet_resource_market::Pallet::<Runtime>::announce_offer(
                RuntimeOrigin::signed(provider.clone()),
                4_000,
                4_096,
                512,
                BoundedVec::try_from(vec![1_u8]).unwrap()
            ));
            assert_ok!(
                pallet_scheduling::Pallet::<Runtime>::set_on_chain_scheduling(
                    governance_origin(),
                    true
                )
            );
            assert_ok!(pallet_scheduling::Pallet::<Runtime>::schedule_workload(
                RuntimeOrigin::signed(caller.clone()),
                [42_u8; 32],
                pallet_scheduling::PROFILE_COMPUTE_INTENSIVE,
                pallet_scheduling::BoundedRequirements {
                    cpu_millicores: 1_000,
                    ram_mb: 100,
                    storage_gb: 10,
                    gpu_count: 0,
                },
                pallet_scheduling::BoundedConstraints {
                    required_zone: BoundedVec::default(),
                    min_reputation_bps: 0,
                    requires_vm: false,
                },
                100,
                pallet_scheduling::SPEC_VERSION_V1,
                pallet_scheduling::BoundedDelivery::default(),
            ));
            let lease_id = pallet_scheduling::ScheduledWorkloads::<Runtime>::get([42_u8; 32])
                .map(|w| w.lease_id)
                .expect("recorded");
            assert_ok!(drive_lease(
                lease_id,
                pallet_openinfra_lease::LeaseState::Active
            ));

            // The first confirmation: the duty refund.
            let first = pallet_scheduling::Pallet::<Runtime>::confirm_deployed_by_provider(
                RuntimeOrigin::signed(provider.clone()),
                lease_id,
            )
            .expect("the first confirmation succeeds");
            assert_eq!(
                first.pays_fee,
                frame_support::dispatch::Pays::No,
                "ADR-046 §2: the first confirmation is free for the provider"
            );

            // The replay: Ok, but it KEEPS its fee.
            let replay = pallet_scheduling::Pallet::<Runtime>::confirm_deployed_by_provider(
                RuntimeOrigin::signed(provider.clone()),
                lease_id,
            )
            .expect("the replay is an Ok no-op");
            assert_eq!(
                replay.pays_fee,
                frame_support::dispatch::Pays::Yes,
                "ADR-046 §2: a repeat keeps its fee"
            );

            // The wrong signer: refused, and the fee stays with the
            // failed attempt (the error path carries no refund).
            let wrong = pallet_scheduling::Pallet::<Runtime>::confirm_deployed_by_provider(
                RuntimeOrigin::signed(caller.clone()),
                lease_id + 1,
            );
            assert!(wrong.is_err());
        });
    }

    /// ADR-049 stage A (issue #333), end to end on the REAL runtime: the
    /// governance pallet sits at index 21 (appended -- no existing index
    /// moved) and its membership is the real `ActiveValidatorSet`. Four
    /// active validators propose, approve at exactly two thirds (3 of 4),
    /// wait out the real `ExecutionDelay` (refused with `TimelockActive`
    /// before it), and execute `ProviderRegistry::set_status(Verified)`.
    /// ADR-049 Amendment 3 (issue #337): that edge's `VerificationOrigin`
    /// accepts the governance origin, so the provider becomes `Verified`.
    #[test]
    fn governance_verifies_a_provider_on_the_real_runtime() {
        use frame_support::{assert_noop, assert_ok, BoundedVec};
        use polkadot_sdk::sp_runtime::BuildStorage;

        // Index 21, appended: every earlier index is where the bridge and
        // the Agent pin it.
        assert_eq!(
            <Governance as frame_support::traits::PalletInfoAccess>::index(),
            21
        );
        assert_eq!(
            <TransactionPayment as frame_support::traits::PalletInfoAccess>::index(),
            20
        );
        assert_eq!(
            <Scheduling as frame_support::traits::PalletInfoAccess>::index(),
            19
        );

        let storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);

            // Four bonded active validators, through the real storage.
            let validators: Vec<interface::AccountId> = (1u8..=4)
                .map(|i| interface::AccountId::from([i; 32]))
                .collect();
            for who in &validators {
                pallet_network_validator::Validators::<Runtime>::insert(
                    who,
                    pallet_network_validator::ValidatorRecord {
                        status: pallet_network_validator::ValidatorStatus::Active,
                        stake: MinValidatorStake::get(),
                        registered_at: 0,
                    },
                );
            }
            pallet_network_validator::ActiveValidatorSet::<Runtime>::put(
                BoundedVec::try_from(validators.clone()).unwrap(),
            );
            for who in &validators {
                pallet_governance::Members::<Runtime>::insert(who, 0);
            }

            // A registered provider whose status only `EnsureRoot` may move.
            let provider = interface::AccountId::from([9u8; 32]);
            assert_ok!(ProviderRegistry::register_provider(
                RuntimeOrigin::signed(provider.clone()),
                [9u8; 32],
            ));
            let status_before = pallet_provider_registry::Providers::<Runtime>::get(&provider)
                .expect("registered")
                .status;

            // A non-validator cannot propose.
            let call = RuntimeCall::ProviderRegistry(pallet_provider_registry::Call::set_status {
                provider: provider.clone(),
                status: pallet_provider_registry::ProviderStatus::Verified,
            });
            let proposed_index = [call.encode()[0], call.encode()[1]];
            assert_noop!(
                Governance::propose(
                    RuntimeOrigin::signed(interface::AccountId::from([77u8; 32])),
                    alloc::boxed::Box::new(call.clone()),
                ),
                pallet_governance::Error::<Runtime>::NotActiveValidator
            );

            assert_ok!(Governance::propose(
                RuntimeOrigin::signed(validators[0].clone()),
                alloc::boxed::Box::new(call),
            ));
            // 2 of 4 is below two thirds; the third approval is exactly 2/3 of 4
            // rounded up (3 * 3 = 9 >= 8) and starts the timelock.
            assert_ok!(Governance::vote(
                RuntimeOrigin::signed(validators[0].clone()),
                0,
                true
            ));
            assert_ok!(Governance::vote(
                RuntimeOrigin::signed(validators[1].clone()),
                0,
                true
            ));
            assert!(matches!(
                pallet_governance::Proposals::<Runtime>::get(0)
                    .unwrap()
                    .status,
                pallet_governance::ProposalStatus::Voting
            ));
            assert_ok!(Governance::vote(
                RuntimeOrigin::signed(validators[2].clone()),
                0,
                true
            ));
            let pallet_governance::ProposalStatus::Approved { executable_at, .. } =
                pallet_governance::Proposals::<Runtime>::get(0)
                    .unwrap()
                    .status
            else {
                panic!("three of four approvals must approve the proposal");
            };
            assert_eq!(executable_at, 1 + GovernanceExecutionDelay::get());

            // Before the timelock the proposal cannot run.
            System::set_block_number(executable_at - 1);
            assert_noop!(
                Governance::execute(
                    RuntimeOrigin::signed(interface::AccountId::from([77u8; 32])),
                    0,
                    Weight::MAX,
                ),
                pallet_governance::Error::<Runtime>::TimelockActive
            );
            System::set_block_number(executable_at);
            assert_ok!(Governance::execute(
                RuntimeOrigin::signed(interface::AccountId::from([77u8; 32])),
                0,
                Weight::MAX,
            ));

            // ADR-049 Amendment 3: the call ran with the governance origin
            // and VerificationOrigin accepted it.
            assert!(System::events().iter().any(|record| matches!(
                &record.event,
                RuntimeEvent::Governance(pallet_governance::Event::Executed { result: Ok(()), .. })
            )));
            assert_eq!(
                status_before,
                pallet_provider_registry::ProviderStatus::Registered
            );
            assert_eq!(
                pallet_provider_registry::Providers::<Runtime>::get(&provider)
                    .expect("registered")
                    .status,
                pallet_provider_registry::ProviderStatus::Verified,
                "the executed proposal verified the provider"
            );
            assert!(pallet_governance::Proposals::<Runtime>::get(0).is_none());

            // Amendment 7: its result stays readable.
            let ended = pallet_governance::EndedProposals::<Runtime>::get((true, 0))
                .expect("the executed proposal is archived");
            assert_eq!(ended.call_index, proposed_index);
            assert_eq!((ended.approvals, ended.rejections), (3, 0));
            assert_eq!((ended.created_at, ended.ended_at), (1, executable_at));
            assert_eq!(
                ended.outcome,
                pallet_governance::ProposalOutcome::Executed { as_root: false }
            );
        });
    }

    // --- ADR-049 stage B (issue #334): adjudication origins -> governance ---

    /// The governance origin as a runtime origin (what an executed proposal
    /// carries).
    fn governance_origin() -> RuntimeOrigin {
        RuntimeOrigin::from(pallet_governance::GovernanceOrigin::Governance)
    }

    /// Seeds `count` bonded active validators through the real storage and
    /// returns their accounts.
    fn seed_governance_validators(count: u8) -> Vec<interface::AccountId> {
        use frame_support::BoundedVec;
        let validators: Vec<interface::AccountId> = (101u8..101 + count)
            .map(|i| interface::AccountId::from([i; 32]))
            .collect();
        for who in &validators {
            pallet_network_validator::Validators::<Runtime>::insert(
                who,
                pallet_network_validator::ValidatorRecord {
                    status: pallet_network_validator::ValidatorStatus::Active,
                    stake: MinValidatorStake::get(),
                    registered_at: 0,
                },
            );
        }
        pallet_network_validator::ActiveValidatorSet::<Runtime>::put(
            BoundedVec::try_from(validators.clone()).unwrap(),
        );
        for who in &validators {
            pallet_governance::Members::<Runtime>::insert(who, 0);
        }
        validators
    }

    /// ADR-049 test 3, per origin: every migrated gate accepts the governance
    /// origin and refuses Root (what the sudo key dispatches with) and a plain
    /// signed account. `PauseOrigin` is the reverse and the one exception: the
    /// bounded emergency set that ADR-049 §8 leaves to Root. An origin wired in
    /// this runtime and missing here fails the test. Not seen here: a gate whose
    /// name does not end in `Origin`, one that a `derive_impl` default sets for
    /// an SDK pallet, or one wired in another file.
    #[test]
    fn every_wired_origin_refuses_root_except_the_emergency_pause() {
        use alloc::collections::BTreeSet;
        use frame_support::traits::EnsureOrigin;

        fn accepted<O: EnsureOrigin<RuntimeOrigin>>() -> [bool; 3] {
            [
                governance_origin(),
                RuntimeOrigin::root(),
                RuntimeOrigin::signed(interface::AccountId::from([1u8; 32])),
            ]
            .map(|origin| O::try_origin(origin).is_ok())
        }
        const GOVERNANCE: [bool; 3] = [true, false, false];
        const EMERGENCY: [bool; 3] = [false, true, false];

        macro_rules! matrix {
            ($($pallet:ident :: $origin:ident => $expected:expr,)*) => {{
                let mut listed = BTreeSet::new();
                $(
                    let name = concat!(stringify!($pallet), "::", stringify!($origin));
                    assert_eq!(
                        accepted::<<Runtime as $pallet::Config>::$origin>(),
                        $expected,
                        "{name}: accepts [governance, Root, signed]"
                    );
                    listed.insert(name.to_string());
                )*
                listed
            }};
        }
        let listed = sp_io::TestExternalities::default().execute_with(|| {
            matrix! {
                pallet_provider_registry::VerificationOrigin => GOVERNANCE,
                pallet_provider_registry::AdjudicationOrigin => GOVERNANCE,
                pallet_scheduling::SchedulingModeOrigin => GOVERNANCE,
                pallet_openinfra_lease::DisputeResolutionOrigin => GOVERNANCE,
                pallet_network_validator::SuspensionOrigin => GOVERNANCE,
                pallet_governance::AdmissionOrigin => GOVERNANCE,
                pallet_escrow::DisputeOrigin => GOVERNANCE,
                pallet_escrow::FeeGovernanceOrigin => GOVERNANCE,
                pallet_provider_slashing::SlashAppealOrigin => GOVERNANCE,
                pallet_gateway::UpdateOrigin => GOVERNANCE,
                pallet_authorities::AdminOrigin => GOVERNANCE,
                pallet_escrow::PauseOrigin => EMERGENCY,
            }
        });

        // What is wired, read from this file: the `type …Origin` lines of each
        // `impl <pallet>::Config for Runtime`.
        let source = include_str!("lib.rs");
        let (runtime, _) = source.split_once("\nmod tests {").expect("the tests");
        let mut pallet = "";
        let mut wired = BTreeSet::new();
        for line in runtime.lines() {
            if let Some(config) = line
                .strip_prefix("impl ")
                .and_then(|rest| rest.split_once("::Config for Runtime"))
            {
                pallet = config.0;
            }
            let Some((name, _)) = line
                .trim_start()
                .strip_prefix("type ")
                .and_then(|rest| rest.split_once(" ="))
            else {
                continue;
            };
            // The origin type itself, not a gate.
            if name.ends_with("Origin") && !["RuntimeOrigin", "CallOrigin"].contains(&name) {
                wired.insert(alloc::format!("{pallet}::{name}"));
            }
        }
        assert_eq!(
            wired, listed,
            "left: wired in the runtime, right: checked here"
        );
    }

    /// The other way to leave a call to the sudo key: a Root check written in a
    /// pallet, where no `…Origin` of the runtime shows it.
    #[test]
    fn no_pallet_of_ours_checks_for_root_itself() {
        let pallets = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../pallets");
        let mut read = 0;
        for pallet in std::fs::read_dir(pallets).expect("the pallets") {
            let sources = pallet.expect("a pallet").path().join("src");
            // Its suites dispatch as Root on purpose.
            if sources.ends_with("scheduling-benchmarks/src") {
                continue;
            }
            for file in std::fs::read_dir(sources).expect("its sources") {
                let path = file.expect("a source file").path();
                // Mocks and benchmarks wire Root on purpose.
                if ["tests.rs", "mock.rs", "benchmarking.rs"]
                    .iter()
                    .any(|name| path.ends_with(name))
                {
                    continue;
                }
                let source = std::fs::read_to_string(&path).expect("read");
                read += 1;
                for line in source.lines().map(str::trim) {
                    // A passed proposal runs the listed calls as Root.
                    let allowed = path.ends_with("governance/src/lib.rs")
                        && line
                            == "call.dispatch_bypass_filter(frame_system::RawOrigin::Root.into())";
                    if line.starts_with("//") || allowed {
                        continue;
                    }
                    let checks_root = line
                        .split(|c: char| !c.is_alphanumeric() && c != '_')
                        .filter(|word| *word != "as_root")
                        .any(|word| {
                            word.eq_ignore_ascii_case("root")
                                || word.ends_with("_root")
                                || word.contains("EnsureRoot")
                        });
                    assert!(!checks_root, "{}: {line}", path.display());
                }
            }
        }
        assert!(read >= 12, "only {read} pallet sources read");
    }

    /// Stage B's end-to-end criterion on the REAL ledger: a disputed
    /// lease's reward waits on the dispute; a escrow dispute resolved by an
    /// ADOPTED governance proposal (quorum + timelock, no sudo) unblocks
    /// `settle_provider_reward`, which pays the provider. A signed
    /// `resolve_dispute` outside governance is refused throughout.
    #[test]
    fn governance_resolved_dispute_unblocks_settle_provider_reward() {
        use frame_support::{assert_noop, assert_ok};
        let (mut ext, fixture) = settle_eligible_lease();
        ext.execute_with(|| {
            let validators = seed_governance_validators(3);
            let lease_id = fixture.lease_id;
            let tenant = interface::AccountId::from([1_u8; 32]);

            // The tenant disputes inside the window.
            System::set_block_number(30);
            assert_ok!(pallet_escrow::Pallet::<Runtime>::dispute_escrow(
                RuntimeOrigin::signed(tenant.clone()),
                lease_id,
                [0xd1; 32],
            ));

            // Past what would have been the window, the reward still waits:
            // the escrow is Disputed.
            System::set_block_number(400);
            assert_noop!(
                pallet_openinfra_rewards::Pallet::<Runtime>::settle_provider_reward(
                    RuntimeOrigin::signed(fixture.third_party.clone()),
                    lease_id,
                ),
                pallet_openinfra_rewards::Error::<Runtime>::EscrowNotSettledInProvidersFavour
            );

            // Neither a signed account (even a validator) nor a mere
            // proposer can resolve it.
            let outcome = pallet_escrow::DisputeOutcome::PayProvider(20);
            assert_noop!(
                pallet_escrow::Pallet::<Runtime>::resolve_dispute(
                    RuntimeOrigin::signed(validators[0].clone()),
                    lease_id,
                    outcome,
                ),
                sp_runtime::DispatchError::BadOrigin
            );

            // Governance: propose, 2 of 3 approve (exactly two thirds),
            // the timelock runs out, anyone executes.
            let call =
                RuntimeCall::Escrow(pallet_escrow::Call::resolve_dispute { lease_id, outcome });
            assert_ok!(Governance::propose(
                RuntimeOrigin::signed(validators[0].clone()),
                alloc::boxed::Box::new(call),
            ));
            assert_ok!(Governance::vote(
                RuntimeOrigin::signed(validators[0].clone()),
                0,
                true
            ));
            assert_ok!(Governance::vote(
                RuntimeOrigin::signed(validators[1].clone()),
                0,
                true
            ));
            let pallet_governance::ProposalStatus::Approved { executable_at, .. } =
                pallet_governance::Proposals::<Runtime>::get(0)
                    .unwrap()
                    .status
            else {
                panic!("two of three approvals must approve the proposal");
            };
            System::set_block_number(executable_at - 1);
            assert_noop!(
                Governance::execute(
                    RuntimeOrigin::signed(fixture.third_party.clone()),
                    0,
                    Weight::MAX
                ),
                pallet_governance::Error::<Runtime>::TimelockActive
            );
            System::set_block_number(executable_at);
            assert_ok!(Governance::execute(
                RuntimeOrigin::signed(fixture.third_party.clone()),
                0,
                Weight::MAX
            ));
            assert!(System::events().iter().any(|record| matches!(
                &record.event,
                RuntimeEvent::Governance(pallet_governance::Event::Executed { result: Ok(()), .. })
            )));

            // The resolution restarts the dispute window; once it closes,
            // the reward settles to the provider.
            System::set_block_number(executable_at + EscrowDisputeWindow::get() + 1);
            assert_ok!(
                pallet_openinfra_rewards::Pallet::<Runtime>::settle_provider_reward(
                    RuntimeOrigin::signed(fixture.third_party.clone()),
                    lease_id,
                )
            );
            assert!(
                pallet_openinfra_rewards::RewardBalances::<Runtime>::get(&fixture.provider) > 0,
                "the provider is paid once governance resolved the dispute"
            );
        });
    }

    /// ADR-049 stage C (issue #335) on the real runtime: a provider joins
    /// with the Control Plane's Verified step and then ACTIVATES ITSELF
    /// (bond-gated); punitive edges are refused to a plain signed account
    /// and pass the governance origin; reinstatement is bond-gated (#192).
    #[test]
    fn stage_c_provider_activates_itself_and_adjudication_goes_through_governance() {
        use frame_support::{assert_noop, assert_ok};
        use polkadot_sdk::sp_runtime::BuildStorage;

        let provider = interface::AccountId::from([3u8; 32]);
        let outsider = interface::AccountId::from([4u8; 32]);
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        pallet_balances::GenesisConfig::<Runtime> {
            balances: vec![(provider.clone(), 1_000_000), (outsider.clone(), 1_000_000)],
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);
            assert_ok!(ProviderRegistry::register_provider(
                RuntimeOrigin::signed(provider.clone()),
                [3u8; 32]
            ));
            // Registered -> Verified is a governance act.
            assert_ok!(ProviderRegistry::set_status(
                governance_origin(),
                provider.clone(),
                pallet_provider_registry::ProviderStatus::Verified
            ));
            // Unbonded: self-activation refused. Bonded: it works, signed by
            // the provider alone -- no CP, no root.
            assert_noop!(
                ProviderRegistry::activate(RuntimeOrigin::signed(provider.clone())),
                pallet_provider_registry::Error::<Runtime>::InsufficientBondForActive
            );
            assert_ok!(ProviderRegistry::bond_stake(
                RuntimeOrigin::signed(provider.clone()),
                MinProviderStake::get()
            ));
            assert_ok!(ProviderRegistry::activate(RuntimeOrigin::signed(
                provider.clone()
            )));

            // Suspension: a plain signed account (even the provider) is
            // refused; governance passes.
            for who in [&provider, &outsider] {
                assert_noop!(
                    ProviderRegistry::set_status(
                        RuntimeOrigin::signed(who.clone()),
                        provider.clone(),
                        pallet_provider_registry::ProviderStatus::Suspended
                    ),
                    sp_runtime::DispatchError::BadOrigin
                );
            }
            assert_ok!(ProviderRegistry::set_status(
                governance_origin(),
                provider.clone(),
                pallet_provider_registry::ProviderStatus::Suspended
            ));
            // Reinstatement is bond-gated (#192): slashed below the minimum
            // while suspended, governance cannot put the provider back.
            let (_slashed, _forced) =
                ProviderRegistry::slash_bond(&provider, MinProviderStake::get());
            assert_noop!(
                ProviderRegistry::set_status(
                    governance_origin(),
                    provider.clone(),
                    pallet_provider_registry::ProviderStatus::Active
                ),
                pallet_provider_registry::Error::<Runtime>::InsufficientBondForActive
            );

            // ADR-049 Amendment 3: governance IS what verifies a provider
            // (Registered -> Verified); the Control Plane's old root arm is
            // gone, and nobody -- root and governance included -- can make a
            // Verified provider Active through `set_status`.
            assert_ok!(ProviderRegistry::register_provider(
                RuntimeOrigin::signed(outsider.clone()),
                [4u8; 32]
            ));
            assert_noop!(
                ProviderRegistry::set_status(
                    RuntimeOrigin::signed(provider.clone()),
                    outsider.clone(),
                    pallet_provider_registry::ProviderStatus::Verified
                ),
                sp_runtime::DispatchError::BadOrigin
            );
            assert_ok!(ProviderRegistry::set_status(
                governance_origin(),
                outsider.clone(),
                pallet_provider_registry::ProviderStatus::Verified
            ));
            for origin in [RuntimeOrigin::root(), governance_origin()] {
                assert_noop!(
                    ProviderRegistry::set_status(
                        origin,
                        outsider.clone(),
                        pallet_provider_registry::ProviderStatus::Active
                    ),
                    pallet_provider_registry::Error::<Runtime>::ActivationIsSelfService
                );
            }
        });
    }

    // --- ADR-049 stage D (issue #336): upgrades and the sudo key ------------

    /// The sudo key dispatches the emergency set and nothing else -- wrapped
    /// (`Sudo::sudo`) or direct (`Sudo::set_key`).
    /// A governance proposal then authorises a runtime upgrade by HASH and
    /// rotates the sudo key, both as Root, after quorum and timelock; the
    /// upgrade is applied permissionlessly against the authorised hash.
    #[test]
    fn upgrades_and_sudo_key_rotation_go_through_governance_only() {
        use frame_support::{assert_noop, assert_ok};
        use polkadot_sdk::sp_runtime::BuildStorage;

        let sudo_key = interface::AccountId::from([9u8; 32]);
        let new_sudo_key = interface::AccountId::from([10u8; 32]);
        let provider = interface::AccountId::from([3u8; 32]);
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        pallet_sudo::GenesisConfig::<Runtime> {
            key: Some(sudo_key.clone()),
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);
            let wrap = |call: RuntimeCall| {
                RuntimeCall::Sudo(pallet_sudo::Call::sudo {
                    call: alloc::boxed::Box::new(SudoCall(call)),
                })
            };
            let sudo_origin = || RuntimeOrigin::signed(sudo_key.clone());
            let code = vec![0xc0u8, 0xde, 0x01];
            let code_hash = <Runtime as frame_system::Config>::Hashing::hash(&code);
            let sudo_result = |call: RuntimeCall| {
                use polkadot_sdk::sp_runtime::traits::Dispatchable;
                let outcome = wrap(call).dispatch(sudo_origin());
                // The bridge key pays no fee; the INNER result is what counts.
                assert!(outcome.is_ok());
                System::events()
                    .into_iter()
                    .rev()
                    .find_map(|record| match record.event {
                        RuntimeEvent::Sudo(pallet_sudo::Event::Sudid { sudo_result }) => {
                            Some(sudo_result)
                        }
                        _ => None,
                    })
                    .expect("Sudid was emitted")
            };

            // 1. The sudo key can stop the escrows in an emergency, and resume.
            for paused in [true, false] {
                assert_eq!(
                    sudo_result(RuntimeCall::Escrow(pallet_escrow::Call::set_paused {
                        paused
                    })),
                    Ok(())
                );
                assert_eq!(pallet_escrow::EscrowPaused::<Runtime>::get(), paused);
            }

            // 2. ... and is refused everything else. Upgrades and its own key:
            for call in [
                RuntimeCall::System(frame_system::Call::set_code { code: code.clone() }),
                RuntimeCall::System(frame_system::Call::set_code_without_checks {
                    code: code.clone(),
                }),
                RuntimeCall::System(frame_system::Call::authorize_upgrade { code_hash }),
                RuntimeCall::System(frame_system::Call::authorize_upgrade_without_checks {
                    code_hash,
                }),
                RuntimeCall::Sudo(pallet_sudo::Call::set_key {
                    new: new_sudo_key.clone().into(),
                }),
                RuntimeCall::System(frame_system::Call::set_storage {
                    items: vec![(b":code".to_vec(), code.clone())],
                }),
                RuntimeCall::System(frame_system::Call::kill_storage {
                    keys: vec![b":code".to_vec()],
                }),
                RuntimeCall::System(frame_system::Call::kill_prefix {
                    prefix: b":".to_vec(),
                    subkeys: 1,
                }),
                // ... and the ordinary root calls, wrapped once or twice.
                RuntimeCall::System(frame_system::Call::remark { remark: vec![] }),
                RuntimeCall::System(frame_system::Call::set_heap_pages { pages: 1 }),
                RuntimeCall::Grandpa(pallet_grandpa::Call::note_stalled {
                    delay: 1,
                    best_finalized_block_number: 1,
                }),
                RuntimeCall::Sudo(pallet_sudo::Call::sudo_unchecked_weight {
                    call: alloc::boxed::Box::new(SudoCall(RuntimeCall::System(
                        frame_system::Call::remark { remark: vec![] },
                    ))),
                    weight: Weight::zero(),
                }),
                RuntimeCall::ProviderRegistry(pallet_provider_registry::Call::set_status {
                    provider: provider.clone(),
                    status: pallet_provider_registry::ProviderStatus::Verified,
                }),
                RuntimeCall::Escrow(pallet_escrow::Call::set_treasury_account {
                    new_account: new_sudo_key.clone(),
                }),
                RuntimeCall::Sudo(pallet_sudo::Call::sudo {
                    call: alloc::boxed::Box::new(SudoCall(RuntimeCall::Escrow(
                        pallet_escrow::Call::set_paused { paused: true },
                    ))),
                }),
            ] {
                assert_eq!(
                    sudo_result(call),
                    Err(frame_system::Error::<Runtime>::CallFiltered.into())
                );
            }
            // No balances call at all. The list is checked against the
            // pallet's own, so a call added by an upgrade has to be listed.
            {
                use polkadot_sdk::frame_support::traits::{GetCallMetadata, GetCallName};
                let who: interface::AccountId = provider.clone();
                let dest = || polkadot_sdk::sp_runtime::MultiAddress::Id(new_sudo_key.clone());
                let source = || polkadot_sdk::sp_runtime::MultiAddress::Id(who.clone());
                let calls: Vec<pallet_balances::Call<Runtime>> = vec![
                    pallet_balances::Call::transfer_allow_death {
                        dest: dest(),
                        value: 1,
                    },
                    pallet_balances::Call::force_transfer {
                        source: source(),
                        dest: dest(),
                        value: 1,
                    },
                    pallet_balances::Call::transfer_keep_alive {
                        dest: dest(),
                        value: 1,
                    },
                    pallet_balances::Call::transfer_all {
                        dest: dest(),
                        keep_alive: true,
                    },
                    pallet_balances::Call::force_unreserve {
                        who: source(),
                        amount: 1,
                    },
                    pallet_balances::Call::upgrade_accounts {
                        who: vec![who.clone()],
                    },
                    pallet_balances::Call::force_set_balance {
                        who: dest(),
                        new_free: 1_000_000,
                    },
                    pallet_balances::Call::force_adjust_total_issuance {
                        direction: pallet_balances::AdjustmentDirection::Increase,
                        delta: 1,
                    },
                    pallet_balances::Call::burn {
                        value: 1,
                        keep_alive: true,
                    },
                ];
                let mut listed: Vec<&str> = calls
                    .iter()
                    .map(|call| RuntimeCall::Balances(call.clone()).get_call_metadata())
                    .map(|metadata| metadata.function_name)
                    .collect();
                let mut all = pallet_balances::Call::<Runtime>::get_call_names().to_vec();
                listed.sort_unstable();
                all.sort_unstable();
                assert_eq!(listed, all, "every balances call is listed");
                for call in calls {
                    let name = RuntimeCall::Balances(call.clone())
                        .get_call_metadata()
                        .function_name;
                    assert_eq!(
                        sudo_result(RuntimeCall::Balances(call)),
                        Err(frame_system::Error::<Runtime>::CallFiltered.into()),
                        "{name}"
                    );
                }
            }
            assert_eq!(pallet_sudo::Key::<Runtime>::get(), Some(sudo_key.clone()));
            assert!(System::authorized_upgrade().is_none());

            // ... and direct, by the base call filter.
            {
                use polkadot_sdk::sp_runtime::traits::Dispatchable;
                // The sudo key cannot act as another account either.
                assert_noop!(
                    RuntimeCall::Sudo(pallet_sudo::Call::sudo_as {
                        who: provider.clone().into(),
                        call: alloc::boxed::Box::new(SudoCall(RuntimeCall::System(
                            frame_system::Call::remark { remark: vec![] },
                        ))),
                    })
                    .dispatch(sudo_origin()),
                    frame_system::Error::<Runtime>::CallFiltered
                );
                assert_noop!(
                    RuntimeCall::Sudo(pallet_sudo::Call::set_key {
                        new: new_sudo_key.clone().into(),
                    })
                    .dispatch(sudo_origin()),
                    frame_system::Error::<Runtime>::CallFiltered
                );
            }

            // 3. Governance (3 validators, 2 approvals) authorises the upgrade
            // by hash and rotates the sudo key, as Root.
            let validators = seed_governance_validators(3);
            let authorize =
                RuntimeCall::System(frame_system::Call::authorize_upgrade_without_checks {
                    code_hash,
                });
            let rotate = RuntimeCall::Sudo(pallet_sudo::Call::set_key {
                new: new_sudo_key.clone().into(),
            });
            let pause = RuntimeCall::Escrow(pallet_escrow::Call::set_paused { paused: true });
            for call in [authorize, rotate, pause] {
                assert_ok!(Governance::propose(
                    RuntimeOrigin::signed(validators[0].clone()),
                    alloc::boxed::Box::new(call),
                ));
            }
            for id in [0u32, 1, 2] {
                assert_ok!(Governance::vote(
                    RuntimeOrigin::signed(validators[0].clone()),
                    id,
                    true
                ));
                assert_ok!(Governance::vote(
                    RuntimeOrigin::signed(validators[1].clone()),
                    id,
                    true
                ));
            }
            let executor = RuntimeOrigin::signed(interface::AccountId::from([77u8; 32]));
            // The timelock still applies.
            assert_noop!(
                Governance::execute(executor.clone(), 0, Weight::MAX),
                pallet_governance::Error::<Runtime>::TimelockActive
            );
            System::set_block_number(1 + GovernanceExecutionDelay::get());
            assert_ok!(Governance::execute(executor.clone(), 0, Weight::MAX));
            assert_ok!(Governance::execute(executor.clone(), 1, Weight::MAX));
            assert!(!pallet_escrow::EscrowPaused::<Runtime>::get());
            assert_ok!(Governance::execute(executor.clone(), 2, Weight::MAX));
            assert!(pallet_escrow::EscrowPaused::<Runtime>::get());
            let root_runs = System::events()
                .into_iter()
                .filter(|record| {
                    matches!(
                        &record.event,
                        RuntimeEvent::Governance(pallet_governance::Event::Executed {
                            as_root: true,
                            result: Ok(()),
                            ..
                        })
                    )
                })
                .count();
            assert_eq!(root_runs, 3, "all ran as Root and succeeded");

            // The sudo key rotated; the old one is no longer sudo.
            assert_eq!(
                pallet_sudo::Key::<Runtime>::get(),
                Some(new_sudo_key.clone())
            );
            {
                use polkadot_sdk::sp_runtime::traits::Dispatchable;
                assert_noop!(
                    RuntimeCall::Sudo(pallet_sudo::Call::sudo {
                        call: alloc::boxed::Box::new(SudoCall(RuntimeCall::System(
                            frame_system::Call::remark { remark: vec![] }
                        ))),
                    })
                    .dispatch(RuntimeOrigin::signed(sudo_key.clone())),
                    pallet_sudo::Error::<Runtime>::RequireSudo
                );
            }

            // 4. The authorised upgrade is applied permissionlessly -- but only
            // the exact authorised code.
            assert_noop!(
                System::apply_authorized_upgrade(
                    RuntimeOrigin::signed(interface::AccountId::from([78u8; 32])),
                    vec![0xba, 0xd0],
                ),
                frame_system::Error::<Runtime>::Unauthorized
            );
            // An upgrade landing in between drops open proposals, not what an
            // executed one authorised.
            assert_ok!(Governance::propose(
                RuntimeOrigin::signed(validators[0].clone()),
                alloc::boxed::Box::new(RuntimeCall::Escrow(pallet_escrow::Call::set_paused {
                    paused: false
                })),
            ));
            <Governance as frame_support::traits::Hooks<_>>::on_runtime_upgrade();
            System::set_block_number(System::block_number() + 1);
            assert_noop!(
                Governance::vote(RuntimeOrigin::signed(validators[0].clone()), 3, true),
                pallet_governance::Error::<Runtime>::RuntimeChanged
            );
            assert_ok!(System::apply_authorized_upgrade(
                RuntimeOrigin::signed(interface::AccountId::from([78u8; 32])),
                code,
            ));
        });
    }

    /// The two lists of calls that run as Root and the filter that applies the
    /// first one, each whole body word for word. Changing one takes an ADR, and
    /// then a change here.
    #[test]
    fn the_calls_that_run_as_root_are_pinned() {
        let source = include_str!("lib.rs");
        let body = |start: &str| {
            let (_, rest) = source.split_once(start).expect("the item");
            let (body, _) = rest.split_once("\n}\n").expect("its end");
            body.split_whitespace().collect::<String>()
        };
        assert_eq!(
            body("\nfn is_emergency_call("),
            "call:&RuntimeCall)->bool{\
             matches!(call,RuntimeCall::Escrow(pallet_escrow::Call::set_paused{..}))",
        );
        assert_eq!(
            body("::UnfilteredDispatchable for SudoCall {"),
            "typeRuntimeOrigin=RuntimeOrigin;\
             fndispatch_bypass_filter(self,origin:RuntimeOrigin,)\
             ->frame_support::dispatch::DispatchResultWithPostInfo{\
             if!is_emergency_call(&self.0){\
             returnErr(frame_system::Error::<Runtime>::CallFiltered.into());}\
             self.0.dispatch_bypass_filter(origin)}",
        );
        assert_eq!(
            body("::Contains<RuntimeCall> for GovernanceRootCalls {"),
            "fncontains(call:&RuntimeCall)->bool{matches!(call,\
             RuntimeCall::System(frame_system::Call::authorize_upgrade{..}\
             |frame_system::Call::authorize_upgrade_without_checks{..})\
             |RuntimeCall::Sudo(pallet_sudo::Call::set_key{..})\
             |RuntimeCall::Escrow(pallet_escrow::Call::set_paused{..}))}",
        );
    }

    // --- ADR-049 Amendment 6: key rotation --------------------------------

    /// Signs `call` with an Ed25519 pair (nonce 0, anchored at block 1) and
    /// applies it through the runtime's own extrinsic machinery.
    fn apply_signed(
        pair: &sp_core::ed25519::Pair,
        call: RuntimeCall,
    ) -> polkadot_sdk::sp_runtime::ApplyExtrinsicResult {
        use codec::Decode;
        use sp_core::crypto::Pair as _;

        let public: [u8; 32] = pair.public().into();
        let payload = signing_payload_for(&call, &[0xAA; 32], 1, &[0xDD; 32]);
        let signature: [u8; 64] = pair.sign(&payload).into();
        let bytes = assemble_extrinsic(&public, 0x00, &signature, &call, 1);
        let extrinsic = <Block as frame::traits::Block>::Extrinsic::decode(&mut bytes.as_slice())
            .expect("the assembled extrinsic decodes");
        RuntimeExecutive::apply_extrinsic(extrinsic)
    }

    fn key_pair(seed: u8) -> (sp_core::ed25519::Pair, interface::AccountId) {
        use sp_core::crypto::Pair as _;
        let pair = sp_core::ed25519::Pair::from_seed(&[seed; 32]);
        let account = interface::AccountId::from(<[u8; 32]>::from(pair.public()));
        (pair, account)
    }

    fn rotation_ext(funded: &[&interface::AccountId]) -> sp_io::TestExternalities {
        use polkadot_sdk::sp_runtime::BuildStorage;
        let mut storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        pallet_balances::GenesisConfig::<Runtime> {
            balances: funded
                .iter()
                .map(|who| ((*who).clone(), 1_000_000))
                .collect(),
            ..Default::default()
        }
        .assimilate_storage(&mut storage)
        .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            System::set_block_number(1);
            let genesis: <Runtime as frame_system::Config>::Hash = [0xAA; 32].into();
            frame_system::BlockHash::<Runtime>::insert(0, genesis);
            let anchor: <Runtime as frame_system::Config>::Hash = [0xDD; 32].into();
            frame_system::BlockHash::<Runtime>::insert(1u32, anchor);
        });
        ext
    }

    fn rotate_call(
        identity: &interface::AccountId,
        new: &sp_core::ed25519::Pair,
        new_key: &interface::AccountId,
    ) -> RuntimeCall {
        use sp_core::crypto::Pair as _;
        let deadline = System::block_number() + 10;
        let message = pallet_keys::Pallet::<Runtime>::rotation_message(identity, new_key, deadline);
        RuntimeCall::Keys(pallet_keys::Call::rotate {
            new_key: new_key.clone(),
            deadline,
            new_key_signature: pallet_keys::KeySignature::Ed25519(new.sign(&message).into()),
        })
    }

    fn act_as_call(identity: &interface::AccountId, call: RuntimeCall) -> RuntimeCall {
        RuntimeCall::Keys(pallet_keys::Call::act_as {
            identity: identity.clone(),
            call: alloc::boxed::Box::new(call),
        })
    }

    fn statement_key(of: &interface::AccountId) -> Option<[u8; 32]> {
        <ProviderKeyLookupBridge as pallet_escrow::ProviderKeyLookup<
            interface::AccountId,
        >>::public_key(of)
    }

    fn custom(
        code: u8,
    ) -> polkadot_sdk::sp_runtime::transaction_validity::TransactionValidityError {
        polkadot_sdk::sp_runtime::transaction_validity::InvalidTransaction::Custom(code).into()
    }

    /// A rotation takes effect for the very next extrinsic of the same block.
    #[test]
    fn after_a_rotation_only_the_new_key_acts_for_the_provider() {
        use frame_support::assert_ok;
        let (first, identity) = key_pair(0x61);
        let (second, second_key) = key_pair(0x62);
        let (third, third_key) = key_pair(0x63);
        rotation_ext(&[&identity]).execute_with(|| {
            let bytes = |who: &interface::AccountId| <[u8; 32]>::from(who.clone());
            assert_ok!(
                pallet_provider_registry::Pallet::<Runtime>::register_provider(
                    RuntimeOrigin::signed(identity.clone()),
                    bytes(&identity)
                )
            );
            let rotate = rotate_call(&identity, &second, &second_key);
            assert_ok!(apply_signed(&first, rotate).expect("valid"));

            assert_eq!(statement_key(&identity), Some(bytes(&second_key)));
            assert_eq!(
                pallet_provider_registry::ProviderByKey::<Runtime>::get(bytes(&second_key)),
                Some(identity.clone())
            );
            assert!(
                !pallet_provider_registry::ProviderByKey::<Runtime>::contains_key(bytes(&identity))
            );

            let remark = RuntimeCall::System(frame_system::Call::remark { remark: vec![] });
            assert_eq!(
                apply_signed(&first, remark.clone()),
                Err(custom(pallet_keys::ROTATED_IDENTITY))
            );
            assert_eq!(
                apply_signed(&second, remark),
                Err(custom(pallet_keys::PRESENT_KEY_CALL))
            );

            // A second rotation, through `act_as`, then the middle key is dead.
            let rotate = rotate_call(&identity, &third, &third_key);
            assert_ok!(apply_signed(&second, act_as_call(&identity, rotate)).expect("valid"));
            assert_eq!(statement_key(&identity), Some(bytes(&third_key)));
            assert_eq!(
                apply_signed(
                    &second,
                    act_as_call(&identity, rotate_call(&identity, &first, &identity))
                ),
                Err(custom(pallet_keys::RETIRED_KEY))
            );

            // The provider's own calls go through the present key.
            let bond = RuntimeCall::ProviderRegistry(pallet_provider_registry::Call::bond_stake {
                amount: 1_000,
            });
            assert_ok!(apply_signed(&third, act_as_call(&identity, bond)).expect("valid"));
        });
    }

    /// The deposit of a queue stays on the account that registered it, and that account gets it back when its present
    /// key removes the queue.
    #[test]
    fn a_customer_that_changed_its_key_gets_the_deposit_of_a_queue_back() {
        use frame_support::{assert_ok, traits::fungible::InspectHold};
        let (first, identity) = key_pair(0x61);
        let (second, second_key) = key_pair(0x62);
        rotation_ext(&[&identity]).execute_with(|| {
            let queue = |call| RuntimeCall::QueueRegistry(call);
            let id = [7_u8; 32];
            let held = |who: &interface::AccountId| {
                Balances::balance_on_hold(
                    &RuntimeHoldReason::QueueRegistry(
                        pallet_queue_registry::HoldReason::QueueRecord,
                    ),
                    who,
                )
            };
            assert_ok!(QueueRegistry::register(
                RuntimeOrigin::signed(identity.clone()),
                id,
                [1; 32]
            ));
            assert_eq!(held(&identity), QueueDeposit::get());
            assert_ok!(
                apply_signed(&first, rotate_call(&identity, &second, &second_key)).expect("valid")
            );

            let retire = queue(pallet_queue_registry::Call::retire { queue_id_hash: id });
            let remove = queue(pallet_queue_registry::Call::remove { queue_id_hash: id });
            // The key it left signs nothing any more, and gets nothing.
            assert_eq!(
                apply_signed(&first, remove.clone()),
                Err(custom(pallet_keys::ROTATED_IDENTITY))
            );
            assert_ok!(pallet_keys::Pallet::<Runtime>::act_as(
                RuntimeOrigin::signed(second_key.clone()),
                identity.clone(),
                alloc::boxed::Box::new(retire),
            ));
            let free = Balances::free_balance(&identity);
            assert_ok!(apply_signed(&second, act_as_call(&identity, remove)).expect("valid"));

            assert_eq!(held(&identity), 0);
            assert_eq!(
                Balances::free_balance(&identity),
                free + QueueDeposit::get()
            );
            assert_eq!(held(&second_key), 0);
            assert!(!pallet_queue_registry::Queues::<Runtime>::contains_key(
                &identity, id
            ));
        });
    }

    #[test]
    fn a_provider_that_registers_after_rotating_declares_its_present_key() {
        use frame_support::{assert_err, assert_ok};
        let (first, identity) = key_pair(0x61);
        let (second, second_key) = key_pair(0x62);
        let (third, third_key) = key_pair(0x63);
        rotation_ext(&[&identity]).execute_with(|| {
            let bytes = |who: &interface::AccountId| <[u8; 32]>::from(who.clone());
            let rotate = rotate_call(&identity, &second, &second_key);
            assert_ok!(apply_signed(&first, rotate).expect("valid"));

            // What the present key sends through `act_as`.
            let act = |call: RuntimeCall| {
                pallet_keys::Pallet::<Runtime>::act_as(
                    RuntimeOrigin::signed(second_key.clone()),
                    identity.clone(),
                    alloc::boxed::Box::new(call),
                )
                .map(|_| ())
                .map_err(|error| error.error)
            };
            let register = |key: &interface::AccountId| {
                RuntimeCall::ProviderRegistry(pallet_provider_registry::Call::register_provider {
                    public_key: bytes(key),
                })
            };
            assert_err!(
                act(register(&identity)),
                pallet_provider_registry::Error::<Runtime>::PublicKeyNotOwnAccount
            );
            assert_ok!(act(register(&second_key)));
            assert_eq!(statement_key(&identity), Some(bytes(&second_key)));

            // The next rotation replaces it.
            assert_ok!(act(rotate_call(&identity, &third, &third_key)));
            assert_eq!(statement_key(&identity), Some(bytes(&third_key)));
            assert!(
                !pallet_provider_registry::ProviderByKey::<Runtime>::contains_key(bytes(
                    &second_key
                ))
            );
        });
    }

    /// A provider registered before this step could declare another account's
    /// key. Once that account rotates, the key pays no statement.
    #[test]
    fn the_own_account_of_an_identity_that_rotated_is_no_statement_key() {
        use frame_support::assert_ok;
        let (_, provider) = key_pair(0x61);
        let (other_pair, other) = key_pair(0x62);
        let (next, next_key) = key_pair(0x63);
        rotation_ext(&[&provider, &other]).execute_with(|| {
            let bytes = |who: &interface::AccountId| <[u8; 32]>::from(who.clone());
            assert_ok!(
                pallet_provider_registry::Pallet::<Runtime>::register_provider(
                    RuntimeOrigin::signed(provider.clone()),
                    bytes(&provider)
                )
            );
            pallet_provider_registry::Providers::<Runtime>::mutate(&provider, |record| {
                record.as_mut().expect("registered").public_key = bytes(&other);
            });
            assert_eq!(statement_key(&provider), Some(bytes(&other)));

            let rotate = rotate_call(&other, &next, &next_key);
            assert_ok!(apply_signed(&other_pair, rotate).expect("valid"));
            assert_eq!(statement_key(&provider), None);
        });
    }

    #[test]
    fn nobody_registers_another_accounts_key() {
        let (_, account) = key_pair(0x61);
        let (_, other) = key_pair(0x62);
        rotation_ext(&[&account]).execute_with(|| {
            frame_support::assert_noop!(
                pallet_provider_registry::Pallet::<Runtime>::register_provider(
                    RuntimeOrigin::signed(account.clone()),
                    other.clone().into()
                ),
                pallet_provider_registry::Error::<Runtime>::PublicKeyNotOwnAccount
            );
        });
    }

    #[test]
    fn a_new_key_holds_nothing_and_the_sudo_key_is_neither_identity_nor_key() {
        use pallet_keys::IdentityRules;
        let (_, sudo) = key_pair(0x70);
        let (_, validator) = key_pair(0x71);
        let (_, fresh) = key_pair(0x72);
        rotation_ext(&[&sudo]).execute_with(|| {
            pallet_sudo::Key::<Runtime>::put(&sudo);
            pallet_governance::Members::<Runtime>::insert(&validator, 0);

            assert!(KeyRules::is_fresh(&fresh));
            assert!(!KeyRules::is_fresh(&validator));
            assert!(!KeyRules::is_fresh(&sudo));
            assert!(KeyRules::may_rotate(&validator));
            assert!(!KeyRules::may_rotate(&sudo));
        });
    }

    /// The extension is the only place that refuses a retired key. That holds
    /// while no call runs unsigned, only `act_as` and `sudo` dispatch for
    /// their signer, and the only signature checked inside a call reads the
    /// present key. A new pallet is classified here.
    #[test]
    fn nothing_but_the_extension_has_to_refuse_a_retired_key() {
        use polkadot_sdk::frame_support::traits::PalletsInfoAccess;
        let pallets: Vec<&str> = AllPalletsWithSystem::infos()
            .iter()
            .map(|info| info.name)
            .collect();
        assert_eq!(
            pallets,
            [
                "System",
                "Timestamp",
                "Sudo",
                "Balances",
                "Aura",
                "Grandpa",
                "ProviderRegistry",
                "ResourceMarket",
                "Lease",
                "Reputation",
                "Rewards",
                "Availability",
                "NetworkValidator",
                "Escrow",
                "ProviderSlashing",
                "Scheduling",
                "TransactionPayment",
                "Governance",
                "Mesh",
                "BucketStorage",
                "QueueRegistry",
                "Epoch",
                "Gateway",
                "Keys",
                "Authorities",
            ]
        );
        let sources = [
            (
                "authorities",
                include_str!("../../pallets/authorities/src/lib.rs"),
            ),
            (
                "availability",
                include_str!("../../pallets/availability/src/lib.rs"),
            ),
            ("escrow", include_str!("../../pallets/escrow/src/lib.rs")),
            (
                "governance",
                include_str!("../../pallets/governance/src/lib.rs"),
            ),
            ("keys", include_str!("../../pallets/keys/src/lib.rs")),
            ("lease", include_str!("../../pallets/lease/src/lib.rs")),
            ("mesh", include_str!("../../pallets/mesh/src/lib.rs")),
            ("gateway", include_str!("../../pallets/gateway/src/lib.rs")),
            ("storage", include_str!("../../pallets/storage/src/lib.rs")),
            ("epoch", include_str!("../../pallets/epoch/src/lib.rs")),
            (
                "queue-registry",
                include_str!("../../pallets/queue-registry/src/lib.rs"),
            ),
            (
                "network-validator",
                include_str!("../../pallets/network-validator/src/lib.rs"),
            ),
            (
                "provider-registry",
                include_str!("../../pallets/provider-registry/src/lib.rs"),
            ),
            (
                "provider-slashing",
                include_str!("../../pallets/provider-slashing/src/lib.rs"),
            ),
            (
                "reputation",
                include_str!("../../pallets/reputation/src/lib.rs"),
            ),
            (
                "resource-market",
                include_str!("../../pallets/resource-market/src/lib.rs"),
            ),
            ("rewards", include_str!("../../pallets/rewards/src/lib.rs")),
            (
                "scheduling",
                include_str!("../../pallets/scheduling/src/lib.rs"),
            ),
        ];
        for (name, source) in sources {
            for marker in ["validate_unsigned", "#[pallet::authorize", "ensure_none"] {
                assert!(!source.contains(marker), "{name} has {marker}");
            }
            let verifies = source.contains("_verify(") || source.contains(".verify(");
            // `authorities` checks the keys of a node, which are no accounts.
            assert_eq!(
                verifies,
                ["escrow", "keys", "authorities"].contains(&name),
                "{name}"
            );
        }
    }

    /// The record a tenant's tools read back. The same bytes are decoded by
    /// control-plane/pkg/tenantclient (`TestBucketRecordDecoding`).
    #[test]
    fn bucket_record_encoding_matches_the_tenant_client() {
        let account = |byte: u8| interface::AccountId::from([byte; 32]);
        let record = pallet_storage::pallet::BucketPointer::<Runtime> {
            sequence: 7,
            manifest_id: [3; 16],
            blob_id: [4; 32],
            holders: vec![account(5), account(6)]
                .try_into()
                .expect("two of three"),
            updated_at: 9,
            deposit: 10,
        };
        let mut expected = 7_u64.to_le_bytes().to_vec();
        expected.extend([3; 16]);
        expected.extend([4; 32]);
        expected.push(2 << 2);
        expected.extend([5; 32]);
        expected.extend([6; 32]);
        expected.extend(9_u32.to_le_bytes());
        expected.extend(10_u64.to_le_bytes());
        assert_eq!(record.encode(), expected);
    }

    /// ADR-074: the call encodings a client builds, and the holder rule read
    /// from the real provider registry.
    #[test]
    fn bucket_storage_call_encodings_and_holder_rule() {
        use pallet_provider_registry::pallet::{Provider, ProviderStatus};
        use pallet_storage::HolderSource;
        use polkadot_sdk::sp_runtime::BuildStorage;

        let account = |byte: u8| interface::AccountId::from([byte; 32]);
        let set = RuntimeCall::BucketStorage(pallet_storage::Call::set_manifest {
            bucket_id: [1; 32],
            sequence: 2,
            manifest_id: [3; 16],
            blob_id: [4; 32],
            holders: vec![account(5), account(6)]
                .try_into()
                .expect("two of three"),
        });
        let mut expected = vec![23_u8, 0];
        expected.extend([1; 32]);
        expected.extend(2_u64.to_le_bytes());
        expected.extend([3; 16]);
        expected.extend([4; 32]);
        expected.push(2 << 2);
        expected.extend([5; 32]);
        expected.extend([6; 32]);
        assert_eq!(set.encode(), expected);
        let remove =
            RuntimeCall::BucketStorage(pallet_storage::Call::remove_bucket { bucket_id: [1; 32] });
        let mut expected = vec![23_u8, 1];
        expected.extend([1; 32]);
        assert_eq!(remove.encode(), expected);

        let storage = frame_system::GenesisConfig::<Runtime>::default()
            .build_storage()
            .unwrap();
        let mut ext: sp_io::TestExternalities = storage.into();
        ext.execute_with(|| {
            assert!(!StorageHolderBridge::may_hold(&account(5)));
            for (status, allowed) in [
                (ProviderStatus::Registered, true),
                (ProviderStatus::Verified, true),
                (ProviderStatus::Active, true),
                (ProviderStatus::Suspended, false),
                (ProviderStatus::Removed, false),
            ] {
                pallet_provider_registry::Providers::<Runtime>::insert(
                    account(5),
                    Provider {
                        owner: account(5),
                        public_key: [5; 32],
                        status,
                    },
                );
                assert_eq!(StorageHolderBridge::may_hold(&account(5)), allowed);
            }
        });
    }

    /// ADR-073: off-chain encoders build queue-registry calls from the
    /// pallet's constants, so the runtime's indexes have to match them.
    #[test]
    fn queue_registry_call_indexes_match_the_pallet_constants() {
        use pallet_queue_registry::{
            CALL_REGISTER, CALL_REMOVE, CALL_RETIRE, CALL_UPDATE_COMMITMENT, RUNTIME_PALLET_INDEX,
        };

        for (call, index) in [
            (
                pallet_queue_registry::Call::register {
                    queue_id_hash: [1; 32],
                    commitment: [2; 32],
                },
                CALL_REGISTER,
            ),
            (
                pallet_queue_registry::Call::update_commitment {
                    queue_id_hash: [1; 32],
                    commitment: [2; 32],
                },
                CALL_UPDATE_COMMITMENT,
            ),
            (
                pallet_queue_registry::Call::retire {
                    queue_id_hash: [1; 32],
                },
                CALL_RETIRE,
            ),
            (
                pallet_queue_registry::Call::remove {
                    queue_id_hash: [1; 32],
                },
                CALL_REMOVE,
            ),
        ] {
            let encoded = RuntimeCall::QueueRegistry(call).encode();
            assert_eq!(&encoded[..2], &[RUNTIME_PALLET_INDEX, index]);
        }
    }

    mod authorities;
    mod duties;
    mod fees;
    mod review_fixes;
    #[cfg(not(feature = "fast-challenges"))]
    mod storage_challenges;
    mod threats;
    mod unstarted_leases;
}
