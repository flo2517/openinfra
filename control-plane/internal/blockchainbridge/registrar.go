package blockchainbridge

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/privatefile"
	"math/bits"
	"strconv"
	"sync"
	"time"

	"github.com/OneOfOne/xxhash"
	"golang.org/x/crypto/blake2b"
)

const (
	// supportedSpecVersion is 19, not 18, and supportedTransactionVersion
	// is 11, not 10: issue #231 slice 6/6 (ADR-047 §7 step 4) removes
	// pallet-rewards' root-gated calculate_reward (call_index 0, a hole the
	// surviving calls keep) and its RewardOrigin config and RewardCalculated
	// event. A call REMOVAL changes the chain's call vocabulary, so
	// transaction_version moves under #255's rule, and the bridge's exact-match
	// gate refuses a runtime whose vocabulary it does not speak. Before that:
	// issue #231 slice 3 took 18/10 -- the notes below. Before that: issue #231 (ADR-047 §4 + Amendment 1 + Amendment 2 --
	// settle_provider_reward, slice 3/6 of #231's plan) gives pallet-
	// rewards the permissionless settle_provider_reward (a NEW call
	// encoding joins the chain's call space, so transaction_version moves
	// under #255's rule) and pallet-escrow's EscrowRecord the
	// last_period_end_block field (a storage-layout change shipped with
	// the versioned MigrateEscrowPeriodBlock). STORAGE, CALLS, EVENTS,
	// ERRORS, CONFIG and WEIGHTS change -- full rationale in the
	// "spec_version 17 -> 18" paragraph below. Before that: issue #231
	// slice 2 (ADR-047 §3 -- remove root-issued challenges) took 17/9 --
	// full rationale in the "spec_version 16 -> 17" paragraph below.
	// Before that: issue #231 slice 1 (ADR-047 §2 -- RoundSeed, the
	// validator-challenge slice of Stage 1's last gate) gave pallet-
	// network-validator the per-round committee seed: the RoundSeed
	// storage map, the on_initialize hook that writes parent_hash at each
	// round's first block and prunes it after the closing window, and
	// committee()'s draw folding the seed in
	// (blake2_256((provider, round, nth, RoundSeed[round]))) so a
	// round's committee is unpredictable until that round starts.
	// STORAGE and LOGIC change (#255's rule); no call encoding changes,
	// so transaction_version stayed 8 -- full rationale in the
	// "spec_version 15 -> 16" paragraph below. Before that: issue #230
	// (ADR-046 -- transaction fees and anti-spam) took 15/8 --
	// full rationale in the "spec_version 14 -> 15"
	// paragraph below. Before that: issue #271 (escrow legacy quarantine
	// replacing the panic-gate) moves pre-#248 escrow records into a
	// quarantine map and adds one DisputeOrigin-gated release extrinsic --
	// full rationale in the "spec_version 13 -> 14" paragraph below.
	// Before that: issue #229 slice 2 (ADR-045 §4, the bounded mailbox
	// delivery argument) re-encoded schedule_workload (a new `delivery`
	// argument) and added the DeliveryLocators storage + the #252 hook's
	// third effect, renumbered at integration after #291 (#229 slice 1)
	// took 12/5 --
	// full rationale in the "spec_version 12 -> 13" paragraph below.
	// Before that: issue #229 slice 1 (ADR-045, tenant on-chain identity +
	// workload-spec delivery) added two extrinsics and re-encoded one,
	// renumbered at integration after #294 (#285) took 11 -- full
	// rationale in the "spec_version 11 -> 12" paragraph below. Before
	// that: issue #285 -- #275 changed runtime code (DbWeight =
	// RocksDbWeight + the measured WeightInfo) but landed under spec 10,
	// leaving two runtime WASMs sharing one spec_version, which
	// frame-system's can_set_code refuses to upgrade across -- full
	// rationale in the "spec_version 10 -> 11" paragraph below. Before
	// that: issue #252 (ADR-038 §4's release hook, ADR-047 §4's terminal
	// block) made pallet-lease's terminal transitions write the capacity
	// ledger and the terminal-block map -- full rationale in the
	// "spec_version 9 -> 10" paragraph below. Before that: issue #249's
	// pallet-escrow storage-version gate rides the spec 8 -> 9 bump (the
	// executive runs SingleBlockMigrations only when runtime_upgraded()
	// sees a version change) -- full rationale in the "spec_version 8 ->
	// 9" paragraph below. Before that: issue #240 (ADR-047 §1) made
	// pallet-network-validator's rounds runtime-defined (RoundLength
	// constant + the round-window enforcement in
	// submit_evidence/close_round) -- full rationale in the
	// "spec_version 7 -> 8" paragraph below. Before that: issue #255's
	// branch A1 (issue #228 Phase A) added pallet-scheduling's
	// confirm_deployed_by_provider extrinsic and the TerminalLeaseBlocks
	// storage -- full rationale in the "spec_version 6 -> 7" paragraph
	// below. Before that: issue #234 (PR #248, option A) changed
	// pallet-escrow's metering call encoding, EscrowRecord's storage
	// layout, and its signature-verification logic ("spec_version 5 -> 6"
	// paragraph). Before that: ADR-032 appended ChargeTip as the tenth
	// element of TxExtension (blockchain/runtime/src/lib.rs), which
	// changes every extrinsic's SCALE-decoded `extra` shape -- exactly
	// what transaction_version exists to signal, independent of any pallet
	// dispatch logic changing; spec_version is bumped alongside it,
	// matching this repo's established practice (#37's spec_version-only
	// bump for the manual-sealing -> Aura/GRANDPA move).
	//
	// Both history and precedent for why these constants are
	// hand-maintained copies of the runtime's real VERSION, not derived
	// from it: #37 (commit d9d8df6, "add local Aura GRANDPA testnet")
	// bumped spec_version from 2 to 3 for the move off manual sealing but
	// never updated this guard, so every on-chain registrar call
	// (EnsureActive, lease finalization, Network Validator registration)
	// unconditionally failed with "unsupported runtime version spec=3
	// transaction=1" against any post-#37 node -- caught only by actually
	// running the join -> deploy path end to end (issue #117), not by any
	// unit test: nothing here mocks a real spec_version.
	//
	// TestSupportedSpecVersionMatchesRuntime and
	// TestSupportedTransactionVersionMatchesRuntime (specversion_drift_test.go,
	// this package) read blockchain/runtime/src/lib.rs's real VERSION
	// literal and fail if either no longer matches its constant here, so a
	// future bump that forgets to update one of these two lines is caught
	// here instead of only surfacing in a live e2e run (issue #123's exact
	// failure mode -- transaction_version had no equivalent guard until
	// ADR-032, since it had never changed since genesis before this). Both
	// tests read a file outside the Go module, which go test's result
	// cache has no visibility into -- `make test-control-plane` and CI both
	// run with -count=1 for exactly this reason, so a stale cached PASS
	// can't hide a real drift. Running `go test ./...` directly (bypassing
	// both) does not get that guarantee. If you're changing one side,
	// check the other.
	//
	// spec_version 4 -> 5 (ADR-038 §4, issue #50 slice 1a): pallet-resource-market's
	// ResourceOffer schema change carries the codebase's first
	// OnRuntimeUpgrade migration, and the executive only runs migrations
	// when runtime_upgraded() sees a version change -- the bump is
	// load-bearing for the migration to run at all on existing chains.
	// transaction_version is unchanged (the new declare_offer_attributes
	// calls extend the call space, not the extrinsic `extra` shape).
	// runtimeExtrinsicVersion does NOT track spec_version (verified via
	// git history when this bump landed -- it tracks the extrinsic
	// encoding version, which did not change).
	//
	// spec_version 5 -> 6, transaction_version 2 -> 3 (issue #234, PR
	// #248, option A): pallet-escrow now verifies the Agent's shipped
	// off-chain signing layout, changing (a) the SCALE encoding of the
	// stream_settle/complete_and_payout calls (MeteringSummary gains a
	// workload_id BoundedVec, period endpoints widen to u64 Unix
	// seconds), (b) EscrowRecord's storage layout (last_period_end
	// u32 -> u64), and (c) the signature-verification logic. This
	// gate's exact-match exists precisely to refuse a runtime whose
	// encoding this bridge does not speak: without the bump, a bridge
	// built from #248 would pass the gate against an old-runtime node
	// and submit encodings the old runtime decodes with the old field
	// layout (and vice versa). runtimeExtrinsicVersion stays 4 -- the
	// extrinsic ENVELOPE (TxExtension/ChargeTip, signer/era/signature
	// layout) is unchanged; only the call argument encoding changed,
	// which is transaction_version's signal. The bump also sets the
	// version boundary issue #249's storage_version + migration work
	// hangs on.
	//
	// spec_version 6 -> 7, transaction_version 3 -> 4 (issue #255, branch
	// A1, issue #228 Phase A): pallet-scheduling gains
	// confirm_deployed_by_provider (ADR-044 §2's provider-signed
	// deployment confirmation, call_index 4) and the TerminalLeaseBlocks
	// storage (ADR-047 §4's terminal-block registration). #255's working
	// rule bumps spec_version whenever calls or storage change, and moves
	// transaction_version when the call encoding changes: the new
	// extrinsic adds a call encoding to the chain's call space, and this
	// gate's exact-match exists to refuse a runtime whose call vocabulary
	// this bridge does not speak -- the constants must move in lockstep
	// with blockchain/runtime/src/lib.rs (the drift tests catch a
	// one-sided bump). runtimeExtrinsicVersion stays 4 -- the extrinsic
	// ENVELOPE (TxExtension/ChargeTip, signer/era/signature layout) is
	// unchanged. Stacked on #263: merge after it; the numbers renumber at
	// integration if the merge order changes.
	//
	// spec_version 7 -> 8, transaction_version unchanged at 4 (issue
	// #240, ADR-047 §1): pallet-network-validator now defines rounds
	// itself -- a `RoundLength` runtime constant,
	// `current_round() = block_number / RoundLength`, and dispatch-time
	// enforcement that evidence/close_round only apply to the current
	// (or immediately previous) round and to ended rounds inside a
	// bounded closing window. Validation-only change: every extrinsic
	// keeps its exact SCALE call encoding (same pallet/call indices,
	// same argument shapes), so transaction_version stays 4 -- #255's
	// value from main, which this PR does not touch. The bump exists
	// because a daemon deriving rounds against an old runtime (where
	// `round` was an unenforced caller-supplied number -- the
	// round-grinding defect #240 fixes) must not pass this gate against
	// the new runtime, and vice versa: the gate's exact-match is the
	// mechanism that keeps a bridge and a chain speaking the same round
	// semantics, exactly as it did for #234's encoding change.
	//
	// spec_version 8 -> 9, transaction_version unchanged at 4 (issue
	// #249): pallet-escrow gains its first #[pallet::storage_version] (1 =
	// the post-#248 EscrowRecord layout) and the runtime registers
	// MigrateEscrowStorageVersion, a VersionedMigration<0, 1> GATE: over
	// clean (post-#248 or empty) state it stamps the version and rewrites
	// nothing; over ANY pre-#248 EscrowRecord it refuses the upgrade
	// (panics) instead of guessing a conversion, because #248 changed the
	// widened field's UNIT (block number -> Unix seconds) and a legacy
	// last_streamed_at=Some record decodes to silent garbage under the new
	// layout. The bump is load-bearing for the gate exactly as 4 -> 5 was
	// for #218's migration: the executive only runs SingleBlockMigrations
	// when runtime_upgraded() sees a version change. transaction_version
	// stays 4 (the gate adds no call-encoding change). Chains holding
	// pre-#248 escrow state must be reset or hand-migrated before
	// upgrading -- see blockchain/MIGRATION.md.
	//
	// spec_version 9 -> 10, transaction_version unchanged at 4 (issue
	// #252, ADR-038 §4 + ADR-047 §4): pallet-lease gains the
	// OnLeaseTerminal hook -- every transition into a terminal state
	// (Active -> Completed, Active -> Expired, Disputed -> Completed)
	// now releases the lease's committed capacity from
	// pallet-resource-market's ledger and records the transition's block
	// in pallet-scheduling's TerminalLeaseBlocks map. #255's working
	// rule bumps spec_version whenever calls or storage change; here it
	// is STORAGE BEHAVIOUR that changes -- no call is added or re-encoded
	// (update_lease_state -- retired in spec 26 -- kept its exact SCALE shape, pallet-lease's
	// transition table is untouched), so transaction_version stays 4.
	// This is the flag-on prerequisite for ADR-038 §8's
	// OnChainSchedulingEnabled (with issue #253's measured weights still
	// outstanding): without the hook, every completed or expired
	// on-chain lease leaked its committed capacity permanently. The bump
	// exists because a bridge built against spec 9 expects terminal
	// transitions to leak capacity and record no terminal block; this
	// gate's exact-match refuses that bridge against the new runtime,
	// and vice versa. No storage migration: no stored shape changed
	// (both maps already exist, they simply gain writers). Renumbered
	// from the 8 -> 9 this branch carried before #269 merged -- the
	// renumber this PR's body promised.
	//
	// spec_version 10 -> 11, transaction_version unchanged at 4 (issue
	// #285): #275 changed runtime CODE -- DbWeight = RocksDbWeight and
	// the measured WeightInfo for pallet-scheduling and pallet-lease --
	// but landed under spec 10, so main carried two different runtime
	// WASMs under one spec_version. frame-system's can_set_code refuses
	// any set_code whose spec_version does not strictly increase
	// (SpecVersionNeedsToIncrease), so a chain on the post-#272 runtime
	// could never upgrade to the post-#275 one: the owner's
	// OnChainSchedulingEnabled flag-on that #275 was meant to unblock
	// would have needed a fresh chain instead, and this gate (plus the
	// Agent's version gate) could not tell the two runtimes apart.
	// #255's rule, as restated in #285, bumps spec_version on EVERY
	// runtime code change -- calls, storage, weights, DbWeight,
	// constants or logic: two runtimes must never share a spec_version.
	// No call encoding changed, so transaction_version stays 4; no
	// stored shape changed, so no migration rides this bump.
	//
	// spec_version 11 -> 12, transaction_version 4 -> 5 (issue #229
	// slice 1, ADR-045 -- tenant on-chain identity + workload-spec
	// delivery, ADR-043 §5's Stage 1 gate): renumbered at integration
	// -- #294 (#285) took 11 first, and this bump SUPERSEDES it (12 >
	// 11, so set_code from either the spec-10 or the spec-11 runtime is
	// accepted; the owner's review on this PR, 2026-12-09, sets the
	// post-rebase target at main+1 = 12). Three call/storage changes
	// ride together. (a) pallet-provider-registry gains
	// set_encryption_key (call_index 6) + its EncryptionKeys map --
	// ADR-045 §3's dedicated hybrid X-Wing encryption key (ADR-050 §2
	// stage 0: never X25519-only); a SEPARATE map, so no stored record
	// changes shape (no migration). (b) pallet-lease gains
	// request_completion (call_index 2) -- ADR-045 §5's consumer-signed
	// stop. (c) pallet-scheduling's schedule_workload gains the trailing
	// spec_version: u8 argument (the declared commitment version selects
	// the eligibility rule -- v2 requires the chosen provider's
	// encryption key). #255's working rule bumps spec_version whenever
	// calls or storage change (all three do) AND transaction_version
	// when the call encoding changes: two NEW call encodings join the
	// chain's call space and one EXISTING call is re-encoded -- the
	// 3 -> 4 precedent (#255 branch A1) verbatim. runtimeExtrinsicVersion
	// stays 4 -- the extrinsic ENVELOPE (TxExtension/ChargeTip,
	// signer/era/signature layout) is unchanged; only call encodings
	// moved. The agent-chain build constants (EXPECTED_SPEC_VERSION /
	// EXPECTED_TRANSACTION_VERSION, issue #276's drift guard) are synced
	// to 12/5 in this same PR -- the owner's review directed the sync
	// (the drift test parses the runtime literal; a mismatch fails the
	// Provider Agent job, whose path guard now also fires on
	// blockchain/runtime/ changes).
	//
	// spec_version 12 -> 13, transaction_version 5 -> 6 (issue #229
	// slice 2, ADR-045 §4 -- the bounded mailbox delivery argument, the
	// on-chain half of #229's second slice): renumbered at integration
	// if another bump merges first (PR #295 -- the escrow legacy
	// quarantine -- carries the same 13/6 from spec 12/5; whichever
	// merges second takes main+1 and renumbers, the convention #291's
	// renumber note established). TWO pallet-scheduling changes ride
	// together. (a) schedule_workload gains the trailing `delivery`
	// argument -- up to two mailbox locators of 128 bytes each (ADR-045
	// §4), stored per lease and removed when the workload ends -- and
	// the WorkloadScheduled event carries it (bounded, public-endpoint
	// only, ADR-012 §3): ONE EXISTING call is re-encoded, the 4 -> 5 /
	// 5 -> 6 precedent verbatim; no NEW call index joins the call space
	// (the hook's locator removal is an internal effect, not an
	// extrinsic). (b) pallet-scheduling gains the DeliveryLocators
	// storage map -- a SEPARATE map, so no stored record changes shape
	// (no migration; the #248/#249 lesson) -- and pallet-lease's
	// OnLeaseTerminal hook gains its third effect (the locators die with
	// the lease at every terminal transition). #255's working rule bumps
	// spec_version whenever calls or storage change (both do) AND
	// transaction_version when the call encoding changes (it does).
	// runtimeExtrinsicVersion stays 4 -- the extrinsic ENVELOPE
	// (TxExtension/ChargeTip, signer/era/signature layout) is unchanged;
	// only the call argument encoding moved. The agent-chain build
	// constants (EXPECTED_SPEC_VERSION / EXPECTED_TRANSACTION_VERSION,
	// issue #276's drift guard) are synced to 13/6 in this same PR --
	// the drift test parses the runtime literal; a mismatch fails the
	// Provider Agent job.
	//
	// spec_version 13 -> 14, transaction_version 6 -> 7 (issue #271):
	// #269's EscrowLegacyLayoutGate PANICKED inside on_runtime_upgrade
	// over pre-#248 escrow state -- which does not refuse an upgrade, it
	// HALTS the chain (set_code at block N finalizes; SingleBlockMigrations
	// run at block N+1 under the new code; the panic makes N+1 invalid and
	// every retry re-panics -- block production stops, recovery needs an
	// off-chain revert or hard fork). #271 replaces the panic with a
	// quarantine: legacy-shaped Escrows entries move, as raw bytes, into
	// pallet-escrow's new LegacyQuarantine map and out of Escrows (every
	// settlement path fails EscrowNotFound -- nothing mis-settles, the
	// chain keeps producing blocks), pallet-escrow gains the
	// DisputeOrigin-gated release_quarantined_escrow extrinsic (call_index
	// 9), and the operator's refusal moved off-chain into the migration's
	// try-runtime pre_upgrade hook. The bump is load-bearing for the
	// migration (the executive only runs SingleBlockMigrations on a version
	// change), exactly as 8 -> 9 was for #249's gate. transaction_version
	// moves 6 -> 7 under #255's rule: the new release extrinsic adds a call
	// encoding to the chain's call space (the same reasoning that moved
	// 3 -> 4 for confirm_deployed_by_provider). runtimeExtrinsicVersion
	// stays 4 -- the extrinsic ENVELOPE (TxExtension/ChargeTip,
	// signer/era/signature layout) is unchanged. The numbers are 14/7,
	// not 13/6: #296 (ADR-045 slice 2) merged first (owner,
	// 2026-12-09), and this PR's own body carried the coordination
	// clause -- "whichever PR merges second renumbers to main+1 and
	// re-syncs the four constants".
	//
	// spec_version 14 -> 15, transaction_version 7 -> 8 (issue #230,
	// ADR-046 -- transaction fees and anti-spam, ADR-043 §5's Stage 1
	// gate for ADR-044 §7 / ADR-045 §7): renumbered at integration per
	// the owner's 2026-12-09 directive -- #295 (the escrow legacy
	// quarantine) landed the 13/6 -> 14/7 bump first, so this PR takes
	// main+1 = 15/8 (the convention #291's renumber note established).
	// FOUR changes ride together (#255's rule: a spec_version bump on
	// EVERY runtime code change). (a) pallet-transaction-payment is
	// WIRED: ChargeTransactionPayment replaces ADR-032's ChargeTip at the
	// same TxExtension position, and fees + tips are BURNED
	// (FungibleAdapter<Balances, ()> -- the imbalance is dropped; ADR-046
	// §1: "They go to no account"). transaction_version moves with it:
	// the tip's WIRE format is kept (one trailing Compact<Balance>,
	// Balance = u64 -- the same bytes), but the extension's IDENTITY
	// changes (it now charges), which is exactly what transaction_version
	// signals. (b) The era becomes MORTAL-only: CheckMortalEra refuses
	// Immortal (the #277 review note's replay bound -- once fees can reap
	// an account, an immortal extrinsic's replay window after a nonce
	// reset is no longer free); signCall now anchors a 64-block mortal
	// era at the verified finalized head and binds the signature payload
	// to that head's hash (the CheckMortality implicit) instead of the
	// genesis an Immortal era contributed -- the Agent's codec mirrors
	// both (cross-language vectors regenerated, pinned on BOTH sides).
	// (c) ADR-046 §3's deposits + §4's bound: schedule_workload holds
	// SchedulingDeposit under its own HoldReason (released at
	// terminalization/completion/abandonment), PendingLeases caps each
	// consumer at 16 unconfirmed leases, set_encryption_key holds
	// EncryptionKeyDeposit. (d) The §2 duty refunds (Pays::No on first
	// success): confirm_deployed_by_provider, abandon_unstarted_lease,
	// submit_heartbeat (windowed), submit_response, submit_proof,
	// submit_score. runtimeExtrinsicVersion stays 4 -- the extrinsic
	// ENVELOPE format (the TxExtension layout's version) did not change;
	// the era is a per-extrinsic VALUE the signer chooses. The
	// agent-chain build constants (EXPECTED_SPEC_VERSION /
	// EXPECTED_TRANSACTION_VERSION) are synced to 15/8 in this same PR;
	// the networkvalidator fake chain's values move with them.
	//
	// spec_version 15 -> 16, transaction_version stays 8 (issue #231,
	// ADR-047 §2 -- RoundSeed, slice 1/6 of #231's plan): pallet-network-
	// validator gains the per-round committee seed. (a) The RoundSeed
	// storage map (round -> parent_hash): written by the on_initialize
	// hook at each round's first block and pruned after the closing
	// window (ROUND_CLOSE_WINDOW_ROUNDS) -- one insert and one removal
	// per round, bounded at ROUND_CLOSE_WINDOW_ROUNDS + 1 entries.
	// (b) committee()'s draw folds the seed in:
	// blake2_256((provider, round, nth, RoundSeed[round])), so a round's
	// committee is unpredictable until that round starts (ADR-047 §2's
	// named residual: the Aura block author can nudge parent_hash
	// slightly; VRF/commit-reveal is the follow-up). Rounds with no
	// stored seed -- round 0 (its first block is genesis, never
	// executed) and the round in progress when the upgrade lands -- keep
	// the pre-§2 draw: ADR-047 §7 step 2's "committees change only for
	// rounds that start after the upgrade" made literal. #255's rule
	// bumps spec_version on EVERY runtime code change; here STORAGE (a
	// new map) and LOGIC (the hook + the draw) change. transaction_version
	// stays 8: no call is added, removed, or re-encoded -- the seed is an
	// internal on_initialize mechanism, and every extrinsic keeps its
	// exact SCALE call encoding. No OnRuntimeUpgrade migration: the new
	// map starts empty, no existing record changes shape. The
	// agent-chain build constants (EXPECTED_SPEC_VERSION /
	// EXPECTED_TRANSACTION_VERSION) are synced to 16/8 in this same PR;
	// the networkvalidator fake chain's values move with them.
	//
	// spec_version 16 -> 17, transaction_version 8 -> 9 (issue #231,
	// ADR-047 §3 -- remove root-issued challenges, slice 2/6 of #231's
	// plan): pallet-availability loses its root-issued challenge
	// mechanism -- the issue_challenge (call_index 1) and submit_response
	// (call_index 2) calls, the Challenge struct, the
	// Challenges/PendingChallenges/NextChallengeId storage, the two
	// challenge events, the seven challenge errors, and the
	// ChallengeOrigin/MaxPendingChallenges/MaxChallengeLifetime config
	// items are REMOVED; validator rounds (ADR-011) are the challenge
	// mechanism. No caller existed (re-verified at branch time: no Go,
	// Agent, proto, or e2e reference). Call indices 1/2 are a deliberate
	// HOLE -- submit_proof keeps call_index 3 and FRAME gives every call
	// variant an explicit codec index, so every surviving call's SCALE
	// encoding is byte-identical. transaction_version MOVES with this
	// bump (#255's rule: the call REMOVALS change the chain's call
	// encoding -- a client still speaking the old vocabulary can send
	// encodings this runtime no longer decodes), and this gate's
	// exact-match exists precisely to refuse a runtime whose call
	// vocabulary this bridge does not speak, so both constants move in
	// lockstep (the drift tests catch a one-sided bump). The runtime
	// registers MigrateValidatorChallenges, a VersionedMigration<0,1>
	// that clears the removed challenge storage by RAW KEY (no value
	// decode); the spec_version bump is load-bearing for it exactly as
	// 4 -> 5 was for #218's migration. runtimeExtrinsicVersion stays 4
	// -- the extrinsic ENVELOPE (TxExtension layout, signer/era/signature)
	// is unchanged. The agent-chain build constants (EXPECTED_SPEC_VERSION
	// / EXPECTED_TRANSACTION_VERSION) are synced to 17/9 in this same PR;
	// the networkvalidator fake chain's values move with them.
	//
	// spec_version 17 -> 18, transaction_version 9 -> 10 (issue #231,
	// ADR-047 §4 + Amendment 1 + Amendment 2 -- settle_provider_reward,
	// slice 3/6 of #231's plan): pallet-rewards gains the permissionless
	// settle_provider_reward (call_index 2) -- every reward input is read
	// from finalized state instead of asserted by the root caller, and the
	// points always go to the lease's provider, never to the caller
	// (Amendment 2 §1: « Permissionless, no Agent »). transaction_version
	// MOVES with this bump because the slice ADDS a call (Amendment 2's
	// dependency note left it conditional -- "stays as is, unless the
	// slice also changes a call"; verified at branch time: the call
	// existed nowhere, only §4's prose named it): a new call encoding
	// joins the chain's call space, the same #255-rule reasoning that
	// moved 3 -> 4 for confirm_deployed_by_provider's ADDITION, and this
	// gate's exact-match exists precisely to refuse a runtime whose call
	// vocabulary this bridge does not speak, so both constants move in
	// lockstep (the drift tests catch a one-sided bump). No EXISTING call
	// is re-encoded: settle_provider_reward is pallet-rewards' call_index
	// 2 (0/1 keep their indices), and runtimeExtrinsicVersion stays 4
	// -- the extrinsic ENVELOPE (TxExtension layout, signer/era/signature)
	// is unchanged. pallet-escrow's EscrowRecord gains the block-number
	// field last_period_end_block (Amendment 2 §2: settle_provider_reward's
	// streaming clip anchor; last_period_end keeps its Unix-seconds unit
	// and its overlap-check role, unchanged), written by
	// complete_and_payout and stream_settle -- a STORAGE-layout change,
	// shipped with the versioned MigrateEscrowPeriodBlock
	// (VersionedMigration<1,2>) behind pallet-escrow's declared storage
	// version 1 -> 2 (the #218/#271 discipline). This bridge's
	// decodeEscrowRecord reads the new field in lockstep -- it decodes the
	// record strictly, so a layout change is a loud error, not a silent
	// misread, and the exact-match spec gate means no spec-17 bridge ever
	// talks to a spec-18 chain (or vice versa). The agent-chain build
	// constants (EXPECTED_SPEC_VERSION / EXPECTED_TRANSACTION_VERSION) are
	// synced to 18/10 in this same PR; the networkvalidator fake chain's
	// values move with them.
	//
	// spec_version 18 -> 20, transaction_version 10 -> 12 (issue #333,
	// ADR-049 §1/§8 stage A -- the inert governance pallet; 19/11 is PR
	// #354's ADR-047 slice 6, this change is numbered on top of it):
	// pallet-governance joins the runtime at pallet index 21 (APPENDED, no
	// existing index moves) with propose/vote/execute/expire, so
	// transaction_version MOVES -- a new call encoding joins the chain's
	// call space, the same #255-rule reasoning as the 9 -> 10 paragraph
	// above. No EXISTING call is re-encoded and no existing origin changes:
	// the pallet is inert (nothing accepts its Governance origin yet), so
	// the bridge's sudo-wrapped calls behave exactly as before.
	// runtimeExtrinsicVersion stays 4. The agent-chain build constants
	// (EXPECTED_SPEC_VERSION / EXPECTED_TRANSACTION_VERSION) are synced to
	// 20/12 in this same PR; the networkvalidator fake chain's values move
	// with them.
	// spec_version 20 -> 21 (issue #334, ADR-049 stage B): five adjudication
	// origins become governance-OR-root; no call encoding changes, so
	// transaction_version stays 12 and the bridge's sudo-wrapped calls still
	// satisfy them (root stays for the rollback release).
	// spec_version 21 -> 22, transaction_version 12 -> 13 (issue #335, ADR-049
	// stage C): pallet-provider-registry gains the provider's self-service
	// `activate` (call_index 7, a NEW call encoding, so transaction_version
	// moves), set_status splits its origin per edge, and every edge into
	// Active is bond-gated (#192). (Superseded by spec 27: EnsureActive no
	// longer submits anything.)
	// spec_version 22 -> 23 (issue #336, ADR-049 stage D part 1): the sudo
	// key can no longer set_code / authorize_upgrade / set_key (refused by
	// the runtime's SudoCall guard); every other sudo-wrapped call, and the
	// Sudo::sudo encoding, are unchanged, so transaction_version stays 13.
	// spec_version 23 -> 24, transaction_version 13 -> 14 (issue #337, ADR-049
	// §2 slice 1): pallet-resource-market loses announce_offer_for,
	// remove_offer_for and declare_offer_attributes_for (call_index 2, 3, 5)
	// with AnnounceOrigin: the Agent publishes its own offer, so the bridge no
	// longer has these calls to encode.
	// spec_version 25 -> 26, transaction_version 15 -> 16 (issue #337, ADR-045
	// Amendment 2): pallet-lease loses the root-gated update_lease_state
	// (call_index 1, retired and never reused) and Config::LeaseOrigin, and
	// gains the signed activate_lease (3, the lease's provider),
	// expire_lease (4, anyone), dispute_lease (5, the consumer) and
	// resolve_lease_dispute (6, governance). The Control Plane no longer
	// signs Sudo for a lease: EnsureLeaseCreated submits create_lease,
	// WaitLeaseActive waits for the provider's own activation, and
	// EnsureLeaseCompleted signs request_completion as the (custodial)
	// consumer.
	// spec_version 26 -> 27, transaction_version stays 16 (issue #337, ADR-049
	// Amendment 3): pallet-provider-registry gains Config::VerificationOrigin
	// (governance-or-root) for Registered -> Verified, StatusOrigin is deleted,
	// and set_status(Verified -> Active) is refused for every origin (the
	// provider's own activate() is the only way to Active). No call is added,
	// removed or re-encoded, so transaction_version is unchanged. The Control
	// Plane's EnsureActive is READ-ONLY from here on: it signs no Sudo::sudo.
	// spec_version 28 -> 29, transaction_version 17 -> 18 (ADR-029 Amendment
	// 1): pallet-escrow's fund_escrow takes usage limits, MeteringSummary
	// gains final_statement and release_payout is added.
	// spec_version 31 -> 32, transaction_version 20 -> 21: cancel_unstarted_lease (ADR-045 Amendment 7).
	// spec_version 32 -> 33, transaction_version stays 21: finality-recovery build feature.
	// spec_version 33 -> 34, transaction_version 21 -> 22: pallet-keys (ADR-049 Amendment 6).
	// spec_version 34 -> 35, transaction_version stays 22: measured call weights.
	// spec_version 35 -> 36, transaction_version 22 -> 23: schedule_replica_group (ADR-038 Amendments 1 and 2).
	// spec_version 36 -> 37, transaction_version 23 -> 24: pallet-mesh (ADR-065); the bridge signs none of its calls.
	// spec_version 37 -> 38, transaction_version 24 -> 25: offers declare GPUs and both schedule
	// calls carry gpu_count (ADR-054); pallet-storage (ADR-074), pallet-queue-registry (ADR-073),
	// pallet-epoch (ADR-076) and pallet-gateway (ADR-069), of which the bridge signs no call.
	// spec_version 38 -> 39, transaction_version 25 -> 26: clear_round (ADR-047 Amendment 4) and the
	// gateway's update (ADR-069 Amendment 4). The bridge signs neither.
	// 39 -> 40: the signed bytes of a metering statement (ADR-029 Amendment 3), which the bridge never signs.
	// 40 -> 41: storage for ended governance proposals (ADR-049 Amendment 7). No call changes.
	// spec_version 41 -> 42, transaction_version 26 -> 27: submit_proof is removed (ADR-047 Amendment 6).
	// The bridge never signed it.
	// spec_version 42 -> 43: a validator's suspension follows its account (ADR-018 Amendment 1). No call changes.
	// spec_version 43 -> 44, transaction_version 27 -> 28: storage commitments and the validators' service
	// addresses (ADR-080). The bridge signs none of their calls.
	// spec_version 44 -> 45, transaction_version 28 -> 29: resolve_dispute takes the corrected score (ADR-018
	// Amendment 2), an ended lease says why (ADR-045 Amendment 10), and close_unstarted_lease (Amendment 11).
	// spec_version 45 -> 46: a ruling that upholds a dispute sets the provider's score (ADR-018 Amendment 3).
	// spec_version 46 -> 47: what a signed call costs (ADR-046 Amendment 3).
	// 47 -> 48: rules corrected after a review; no call changes (MIGRATION.md, "Spec 48").
	// 48 -> 49, transaction_version 29 -> 30: pallet-authorities (ADR-085); the bridge signs none of its calls.
	// 49 -> 50, transaction_version 30 -> 31: a deposit for each queue record and queue_registry.remove (ADR-073
	// Amendment 4); the bridge signs neither.
	supportedSpecVersion        = 50
	supportedTransactionVersion = 31
	runtimeExtrinsicVersion     = 4
	sudoPalletIndex             = 2
	sudoCallIndex               = 0
	providerRegistryPalletIndex = 10
	setStatusCallIndex          = 1
	leasePalletIndex            = 12
	createLeaseCallIndex        = 0
	// requestCompletionCallIndex is pallet-lease's consumer-signed
	// request_completion (Active -> Completed). call_index 1 is the retired
	// update_lease_state and is never reused (ADR-045 Amendment 2).
	requestCompletionCallIndex = 2
	// closeUnstartedLeaseCallIndex is pallet-lease's close_unstarted_lease
	// (ADR-045 Amendment 11).
	closeUnstartedLeaseCallIndex = 7
	leaseStateCreated            = 0
	leaseStateActive             = 1
	leaseStateCompleted          = 2
	leaseStateExpired            = 3
	leaseStateDisputed           = 4
	statusRegistered             = 0
	statusVerified               = 1
	statusActive                 = 2

	// minProviderStake mirrors the runtime's pallet-provider-registry
	// MinStake (= MinProviderStake, blockchain/runtime/src/lib.rs).
	// ADR-036 §1 gates the Verified -> Active edge on
	// ProviderBonds[provider].stake >= MinStake, and bonding is
	// deliberately SELF-SERVICE (the provider's own key signs
	// bond_stake; the bridge account must never front provider
	// collateral -- ADR-036 §1 "Why decoupled from registration").
	// EnsureActive reads the finalized bond before submitting the
	// Active transition so an unbonded provider fails loudly and
	// immediately with ErrActivationBondRequired instead of
	// submitting a set_status(Active) extrinsic the runtime can only
	// reject (InsufficientBondForActive) and then waiting for a
	// finality that can never arrive. This is a mirror, not a source
	// of truth: if the runtime's MinProviderStake ever changes, the
	// drift guard (issue #122's discipline, extended to spec_version)
	// must sync this constant -- a stale value here can only make the
	// check conservative (refuse a transition the runtime would allow)
	// or surface a stale number in the error message; the runtime's
	// own gate remains authoritative.
	minProviderStake = uint64(1_000)
)

// ErrActivationBondRequired reports that a provider cannot complete the
// Verified -> Active on-chain transition because ADR-036 §1's bond gate is
// not satisfied: the provider has no finalized ProviderBonds record, or its
// bonded stake is below minProviderStake. Bonding is self-service by design
// (the provider's own key signs bond_stake; the bridge never fronts the
// collateral), so this is an operator/agent-side prerequisite, not something
// a retry of the registration alone can fix. Callers should surface it as a
// distinct, actionable state rather than a generic registration failure --
// providerjoin maps it to a FailedPrecondition gRPC status, and the
// Reconciler records it as the outbox row's visible last_error.
var ErrActivationBondRequired = errors.New("provider activation requires an on-chain bond")

// ErrActivationSelfService reports that a provider is registered, verified and
// bonded, and only its OWN `activate()` (provider-registry call_index 7, signed
// by the Agent's key) can make it Active. ADR-049 stage C (issue #401) removed
// the Control Plane's sudo-wrapped set_status(Active): the bridge can no longer
// activate a provider by itself. Callers surface this as a waiting state, not a
// failure of the chain.
var ErrActivationSelfService = errors.New("provider activation requires the provider's own activate")

// ErrRegistrationSelfService reports that the provider has no finalized
// registration yet. ADR-049 stage D (issue #337) removed the sudo-wrapped
// register_provider_for: a provider registers itself with its own
// register_provider (call_index 0, signed by the Agent's key) before the
// Control Plane attests it Verified. Callers surface this as a waiting state.
var ErrRegistrationSelfService = errors.New("provider registration requires the provider's own register_provider")

// ErrVerificationGoverned reports that the provider is Registered and waits for
// the validators to verify it. ADR-049 Amendment 3 (issue #337): Registered ->
// Verified is a governance act -- set_status(provider, Verified) executed by an
// approved proposal, proposed by an active validator, voted by two thirds of the
// active validator set and executed after the timelock. The Control Plane signs
// no Sudo call and cannot verify a provider; callers surface this as a waiting
// state, not a failure of the chain.
var ErrVerificationGoverned = errors.New("provider verification requires a validator governance proposal")

// ErrLeaseTerminalState reports that a lease being waited on reached a
// state it can never leave towards Active (Completed, Expired or Disputed):
// waiting longer is pointless, so WaitLeaseActive fails at once with this
// distinct error instead of running its deadline out. Callers match it with
// errors.Is; the wrapped message names the lease and the state.
var ErrLeaseTerminalState = errors.New("lease reached a terminal or disputed state")

// ErrLeaseNumberTaken reports that the finalized lease under an id names
// another account as its consumer. The chain refuses a second lease under that
// id, so the caller needs another one.
var ErrLeaseNumberTaken = errors.New("the lease id is held by another account")

// ErrLeaseOfAnotherWorkload reports a lease of this account under the id with
// another resource hash than the workload's: it is not that workload's lease.
var ErrLeaseOfAnotherWorkload = errors.New("the lease under this id is another workload's")

// ErrLeaseAbsent reports that the lease is not in finalized storage at all.
var ErrLeaseAbsent = errors.New("the lease is not in finalized storage")

type Registrar struct {
	rpc        *RPCClient
	privateKey ed25519.PrivateKey
	account    [ed25519.PublicKeySize]byte
	// actsFor is the identity this key was rotated in for, set by
	// ResolveIdentity (keyrotation.go).
	actsFor *[ed25519.PublicKeySize]byte
	// expectGenesis is the only chain this Registrar signs for, set by ExpectGenesis.
	expectGenesis *[32]byte
	pollInterval  time.Duration
	mu            fairLock
	// inflight holds, per call key, the transaction this Registrar submitted that is not final yet
	// (CP-21, NL3). Guarded by mu.
	inflight map[string]inflightSubmission
	// replicaGroupsEnabled gates NEW replica-group submissions (ADR-038
	// Amendment 1/2). Off by default: the zero value refuses, and an existing
	// group is still returned on replay.
	replicaGroupsEnabled bool
	// composite is the optional ADR-050 composite identity used only for
	// event-log signing (eventsigning.go); extrinsics stay Ed25519.
	composite *compositesig.PrivateKey
}

// lock takes the account's FIFO lock, giving up with ctx.Err() if ctx ends
// first (see fairLock). It returns ErrRegistrarBusy when the line is full.
func (r *Registrar) lock(ctx context.Context) error {
	return r.mu.acquire(ctx)
}

type FinalizedLease struct {
	LeaseID              uint64
	Provider             [32]byte
	Consumer             [32]byte
	ResourceHash         [32]byte
	Start, End           uint32
	State                byte
	FinalizedBlockHash   []byte
	FinalizedBlockNumber uint64
}

// EnsureLeaseCompleted returns only after the lease is Completed in finalized
// storage. Repeating the call for an already completed lease is a no-op.
func (r *Registrar) EnsureLeaseCompleted(ctx context.Context, leaseID uint64, resourceHash [32]byte) (FinalizedLease, error) {
	if err := r.lock(ctx); err != nil {
		return FinalizedLease{}, err
	}
	// The lock covers the submission only: the finality wait below runs without it (CP-21).
	unlock := sync.OnceFunc(r.mu.Unlock)
	defer unlock()

	version, err := r.rpc.RuntimeVersion(ctx)
	if err != nil {
		return FinalizedLease{}, err
	}
	if version.SpecVersion != supportedSpecVersion || version.TransactionVersion != supportedTransactionVersion {
		return FinalizedLease{}, fmt.Errorf("unsupported runtime version spec=%d transaction=%d", version.SpecVersion, version.TransactionVersion)
	}

	lease, found, err := r.finalizedLease(ctx, leaseID)
	if err != nil {
		return FinalizedLease{}, err
	}
	if !found {
		return FinalizedLease{}, fmt.Errorf("lease %d does not exist in finalized storage: %w", leaseID, ErrLeaseAbsent)
	}
	if lease.Consumer != r.Account() {
		return FinalizedLease{}, fmt.Errorf("lease %d is not owned by the bridge account", leaseID)
	}
	if lease.ResourceHash != resourceHash {
		return FinalizedLease{}, fmt.Errorf("lease %d: %w", leaseID, ErrLeaseOfAnotherWorkload)
	}
	if lease.State == leaseStateCompleted {
		return lease, nil
	}
	// A consumer also ends a lease it disputes (ADR-029 Amendment 2).
	if lease.State == leaseStateCreated {
		// Never activated, so the chain cannot complete it yet. A stop treats this as
		// deferred closing work instead of a failed stop.
		return FinalizedLease{}, fmt.Errorf("%w: lease %d cannot transition from state %d to Completed", ErrLeaseNotActivated, leaseID, lease.State)
	}
	if lease.State != leaseStateActive && lease.State != leaseStateDisputed {
		return FinalizedLease{}, fmt.Errorf("lease %d cannot transition from state %d to Completed", leaseID, lease.State)
	}
	expected := lease

	genesisHex, err := r.rpc.BlockHash(ctx, 0)
	if err != nil {
		return FinalizedLease{}, err
	}
	genesis, err := fixedHash(genesisHex)
	if err != nil {
		return FinalizedLease{}, err
	}
	// ADR-045 Amendment 2: the bridge account IS the consumer of a custodial
	// lease, so it completes the lease with the consumer-signed
	// request_completion -- no Sudo wrapper on the lease path.
	call := []byte{leasePalletIndex, requestCompletionCallIndex}
	call = binary.LittleEndian.AppendUint64(call, leaseID)
	if _, err := r.submitOnce(ctx, "complete:"+strconv.FormatUint(leaseID, 10), call, version, genesis); err != nil {
		return FinalizedLease{}, err
	}
	unlock()

	for {
		lease, found, err = r.finalizedLease(ctx, leaseID)
		if err != nil {
			return FinalizedLease{}, err
		}
		if !found {
			return FinalizedLease{}, fmt.Errorf("lease %d disappeared from finalized storage", leaseID)
		}
		if !sameLeaseIdentity(lease, expected) {
			return FinalizedLease{}, fmt.Errorf("lease %d finalized data changed while completing", leaseID)
		}
		if lease.State == leaseStateCompleted {
			return lease, nil
		}
		if lease.State != leaseStateActive && lease.State != leaseStateDisputed {
			return FinalizedLease{}, fmt.Errorf("lease %d reached unexpected state %d while completing", leaseID, lease.State)
		}
		select {
		case <-ctx.Done():
			return FinalizedLease{}, ctx.Err()
		case <-time.After(r.pollInterval):
		}
	}
}

func sameLeaseIdentity(actual, expected FinalizedLease) bool {
	return actual.LeaseID == expected.LeaseID &&
		actual.Provider == expected.Provider &&
		actual.Consumer == expected.Consumer &&
		actual.ResourceHash == expected.ResourceHash &&
		actual.Start == expected.Start &&
		actual.End == expected.End
}

// EnsureLeaseCreated returns only after the exact lease exists in finalized
// storage, Created or already Active. It is idempotent: an existing lease
// that validates against the request is returned as found; otherwise the
// bridge account (the lease's consumer) submits create_lease, signed and not
// Sudo-wrapped, and the call waits for the lease to be finalized.
//
// ADR-045 Amendment 2: the Control Plane never moves a lease to Active -- the
// lease's provider does, with its own activate_lease once its container
// runs. WaitLeaseActive observes that.
func (r *Registrar) EnsureLeaseCreated(ctx context.Context, leaseID uint64, provider, resourceHash [32]byte, duration uint32) (FinalizedLease, error) {
	if duration == 0 || duration > 1_000_000 {
		return FinalizedLease{}, errors.New("lease duration must be between 1 and 1000000 blocks")
	}
	if err := r.lock(ctx); err != nil {
		return FinalizedLease{}, err
	}
	unlock := sync.OnceFunc(r.mu.Unlock)
	defer unlock()
	version, err := r.rpc.RuntimeVersion(ctx)
	if err != nil {
		return FinalizedLease{}, err
	}
	if version.SpecVersion != supportedSpecVersion || version.TransactionVersion != supportedTransactionVersion {
		return FinalizedLease{}, fmt.Errorf("unsupported runtime version spec=%d transaction=%d", version.SpecVersion, version.TransactionVersion)
	}
	genesisHex, err := r.rpc.BlockHash(ctx, 0)
	if err != nil {
		return FinalizedLease{}, err
	}
	genesis, err := fixedHash(genesisHex)
	if err != nil {
		return FinalizedLease{}, err
	}
	lease, found, err := r.finalizedLease(ctx, leaseID)
	if err != nil {
		return FinalizedLease{}, err
	}
	if found {
		if err := r.validateLease(lease, provider, resourceHash, duration); err != nil {
			return FinalizedLease{}, err
		}
		if lease.State == leaseStateCreated || lease.State == leaseStateActive {
			return lease, nil
		}
		return FinalizedLease{}, fmt.Errorf("%w: lease %d is in state %d", ErrLeaseTerminalState, leaseID, lease.State)
	}
	call := []byte{leasePalletIndex, createLeaseCallIndex}
	call = binary.LittleEndian.AppendUint64(call, leaseID)
	call = append(call, provider[:]...)
	call = append(call, resourceHash[:]...)
	call = binary.LittleEndian.AppendUint32(call, duration)
	if _, err := r.submitOnce(ctx, "create:"+strconv.FormatUint(leaseID, 10), call, version, genesis); err != nil {
		return FinalizedLease{}, err
	}
	unlock()
	for {
		lease, found, err = r.finalizedLease(ctx, leaseID)
		if err != nil {
			return FinalizedLease{}, err
		}
		if found {
			if err := r.validateLease(lease, provider, resourceHash, duration); err != nil {
				return FinalizedLease{}, err
			}
			if lease.State == leaseStateCreated || lease.State == leaseStateActive {
				return lease, nil
			}
			return FinalizedLease{}, fmt.Errorf("%w: lease %d is in state %d", ErrLeaseTerminalState, leaseID, lease.State)
		}
		select {
		case <-ctx.Done():
			return FinalizedLease{}, ctx.Err()
		case <-time.After(r.pollInterval):
		}
	}
}

// WaitLeaseActive polls finalized storage until the exact lease is Active and
// returns it (with the finalized block at which Active was observed). It
// submits nothing and holds no nonce: the transition is the provider's own
// activate_lease (ADR-045 Amendment 2), this only watches for it, bounded by
// ctx. A Completed, Expired or Disputed lease can never become Active, so it
// fails immediately with ErrLeaseTerminalState; running out ctx returns an
// error wrapping ctx.Err(). A lease that does not exist yet (or was released
// by abandon_unstarted_lease) is polled like a Created one until ctx ends.
func (r *Registrar) WaitLeaseActive(ctx context.Context, leaseID uint64, provider, resourceHash [32]byte, duration uint32) (FinalizedLease, error) {
	if duration == 0 || duration > 1_000_000 {
		return FinalizedLease{}, errors.New("lease duration must be between 1 and 1000000 blocks")
	}
	for {
		lease, found, err := r.finalizedLease(ctx, leaseID)
		if err != nil {
			if ctx.Err() != nil {
				return FinalizedLease{}, fmt.Errorf("lease %d not Active in finalized state: %w", leaseID, ctx.Err())
			}
			return FinalizedLease{}, err
		}
		if found {
			if err := r.validateLease(lease, provider, resourceHash, duration); err != nil {
				return FinalizedLease{}, err
			}
			switch lease.State {
			case leaseStateActive:
				return lease, nil
			case leaseStateCreated:
			default:
				return FinalizedLease{}, fmt.Errorf("%w: lease %d is in state %d", ErrLeaseTerminalState, leaseID, lease.State)
			}
		}
		select {
		case <-ctx.Done():
			return FinalizedLease{}, fmt.Errorf("lease %d not Active in finalized state: %w", leaseID, ctx.Err())
		case <-time.After(r.pollInterval):
		}
	}
}

func (r *Registrar) validateLease(lease FinalizedLease, provider, resourceHash [32]byte, duration uint32) error {
	// Only this account can create a lease that names it as the consumer, so
	// another consumer means the lease is not this Control Plane's.
	if lease.Consumer != r.Account() {
		return fmt.Errorf("lease %d: %w", lease.LeaseID, ErrLeaseNumberTaken)
	}
	if lease.Provider != provider || lease.ResourceHash != resourceHash || lease.End < lease.Start || lease.End-lease.Start != duration {
		return fmt.Errorf("lease %d finalized data does not match request", lease.LeaseID)
	}
	return nil
}

func (r *Registrar) finalizedLease(ctx context.Context, leaseID uint64) (FinalizedLease, bool, error) {
	head, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return FinalizedLease{}, false, err
	}
	return r.finalizedLeaseAt(ctx, head, leaseID)
}

// finalizedLeaseAt reads a lease at the given finalized head, so one caller can
// read several records at the same block.
func (r *Registrar) finalizedLeaseAt(ctx context.Context, head string, leaseID uint64) (FinalizedLease, bool, error) {
	value, found, err := r.rpc.Storage(ctx, leaseStorageKey(leaseID), head)
	if err != nil || !found {
		return FinalizedLease{}, found, err
	}
	if len(value) != 105 {
		return FinalizedLease{}, false, fmt.Errorf("lease %d storage has invalid length %d", leaseID, len(value))
	}
	var lease FinalizedLease
	lease.LeaseID = leaseID
	copy(lease.Provider[:], value[:32])
	copy(lease.Consumer[:], value[32:64])
	copy(lease.ResourceHash[:], value[64:96])
	lease.Start = binary.LittleEndian.Uint32(value[96:100])
	lease.End = binary.LittleEndian.Uint32(value[100:104])
	lease.State = value[104]
	header, err := r.rpc.HeaderAt(ctx, head)
	if err != nil {
		return FinalizedLease{}, false, err
	}
	lease.FinalizedBlockNumber, err = header.BlockNumber()
	if err != nil {
		return FinalizedLease{}, false, err
	}
	lease.FinalizedBlockHash, err = decodeHex(head)
	return lease, true, err
}

// submitSigned signs call and submits it. A confirmed 1014 ("Priority is too
// low", not 1012's "Temporarily banned") means another transaction took the
// slot: the pending nonce is read again and the call is signed at tip 0, up
// to maxNonceRetries times (CP-21, NL1). Any other
// error -- including 1012 -- returns immediately on the first attempt, so
// the caller's own bounded-retry loop (and #157's existing
// IsTemporarilyBanned -> MaxBackoff jump) is reached unchanged.
//
// ADR-046/#230: the mortal era is anchored ONCE per submitSigned, at the
// chain's finalized head (the same head the caller read the nonce from).
// The tip-bump retries reuse the anchor -- they happen within the same
// call, far inside the 64-block window; a caller-level retry is a fresh
// submitSigned and re-anchors. An extrinsic that outlives its window
// (the node was down for minutes) is refused by the runtime as a bad
// proof; the caller's own bounded-retry loop resubmits with a fresh
// anchor, which is exactly the mortal era's designed behavior.
func (r *Registrar) submitSigned(ctx context.Context, call []byte, nonce uint64, version RuntimeVersion, genesis [32]byte) ([32]byte, error) {
	anchor, err := r.finalizedEraAnchor(ctx)
	if err != nil {
		return [32]byte{}, err
	}
	return r.submitSignedAt(ctx, call, nonce, version, genesis, anchor, nil)
}

// inflightSubmission is a transaction this Registrar submitted and that is not final yet (CP-21, NL3).
// deadline is the block number from which the transaction's era has ended: it can no longer be
// included after that, so a call may be submitted again.
type inflightSubmission struct {
	hash     [32]byte
	nonce    uint64
	deadline uint64
}

// submitOnce submits call under key unless an earlier submission under key can still be included.
// A call whose key is in flight is joined: nothing is signed, and the caller waits for the first
// transaction's finality. An entry is dropped when its era has ended, when the account's finalized
// nonce has passed it (the transaction was included, or another took its nonce), or when the node
// refused it outright (NL5: a refused transaction does not exist, so nothing is joined). The caller
// holds r.mu, so two callers cannot both sign for one key. joined reports that an earlier transaction
// was joined.
func (r *Registrar) submitOnce(ctx context.Context, key string, call []byte, version RuntimeVersion, genesis [32]byte) (bool, error) {
	anchor, err := r.finalizedEraAnchor(ctx)
	if err != nil {
		return false, err
	}
	finalized, err := r.finalizedAccountNonce(ctx)
	if err != nil {
		return false, err
	}
	// Finished entries are removed here, so the map holds only what can still be included (NL6).
	for k, e := range r.inflight {
		if anchor.Number >= e.deadline || finalized > e.nonce {
			delete(r.inflight, k)
		}
	}
	if _, ok := r.inflight[key]; ok {
		return true, nil
	}
	if r.inflight == nil {
		r.inflight = make(map[string]inflightSubmission)
	}
	nonce, err := r.pendingAccountNonce(ctx)
	if err != nil {
		return false, err
	}
	deadline := anchor.Number + mortalEraPeriod
	// Recorded as soon as a transaction is signed, before it is sent: a send that is cut short may
	// still have reached the pool, and the next caller must then join it rather than sign another.
	record := func(hash [32]byte, sent uint64) {
		r.inflight[key] = inflightSubmission{hash: hash, nonce: sent, deadline: deadline}
	}
	if _, err := r.submitSignedAt(ctx, call, nonce, version, genesis, anchor, record); err != nil {
		// NL5: the node refused the transaction, so it is not in the pool and must not be joined.
		// A timeout or a lost connection keeps the record: the transaction may still be there.
		if isSubmitRejection(err) {
			delete(r.inflight, key)
		}
		return false, err
	}
	return false, nil
}

// submitSignedAt signs call for nonce against anchor and submits it. A confirmed 1014 ("Priority is
// too low", not 1012's "Temporarily banned") means another transaction took the slot: the pending
// nonce is read again and the call signed at tip 0, up to maxNonceRetries times (CP-21, NL1). record,
// when set, is told each signed transaction's hash before it is sent.
func (r *Registrar) submitSignedAt(ctx context.Context, call []byte, nonce uint64, version RuntimeVersion, genesis [32]byte, anchor EraAnchor, record func([32]byte, uint64)) ([32]byte, error) {
	for attempt := 0; ; attempt++ {
		extrinsic, hash, err := r.signCall(call, nonce, 0, version, genesis, anchor)
		if err != nil {
			return [32]byte{}, err
		}
		if record != nil {
			record(hash, nonce)
		}
		submitted, err := r.rpc.SubmitExtrinsic(ctx, "0x"+hex.EncodeToString(extrinsic))
		if err == nil {
			if submitted != "0x"+hex.EncodeToString(hash[:]) {
				return [32]byte{}, errors.New("Substrate returned an unexpected extrinsic hash")
			}
			return hash, nil
		}
		if !IsPriorityTooLow(err) || attempt >= maxNonceRetries {
			return [32]byte{}, err
		}
		select {
		case <-ctx.Done():
			return [32]byte{}, ctx.Err()
		case <-time.After(r.pollInterval):
		}
		nonce, err = r.pendingAccountNonce(ctx)
		if err != nil {
			return [32]byte{}, err
		}
	}
}

func NewRegistrarFromPKCS8File(rpc *RPCClient, path string) (*Registrar, error) {
	if rpc == nil {
		return nil, errors.New("Substrate RPC client is required")
	}
	encoded, err := privatefile.Read(path)
	if err != nil {
		return nil, fmt.Errorf("read Substrate signer key: %w", err)
	}
	block, _ := pem.Decode(encoded)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, errors.New("Substrate signer key must be a PKCS#8 PEM private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse Substrate signer key: %w", err)
	}
	privateKey, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, errors.New("Substrate signer key must use Ed25519")
	}
	registrar := &Registrar{rpc: rpc, privateKey: privateKey, pollInterval: 500 * time.Millisecond}
	copy(registrar.account[:], privateKey.Public().(ed25519.PublicKey))
	return registrar, nil
}

// EnsureActive is READ-ONLY (ADR-049 Amendment 3, issue #337): it signs and
// submits nothing -- no Sudo::sudo, no nonce, no extrinsic of any kind. It
// reads the provider's finalized state and reports where the provider stands in
// its own lifecycle:
//
//   - Active: returns the finalized head the state was read at (no extrinsic
//     hash: the Control Plane submitted nothing).
//   - no registration: ErrRegistrationSelfService (the provider's own
//     register_provider).
//   - Registered: ErrVerificationGoverned (the validators verify the provider
//     through a governance proposal; the Control Plane cannot).
//   - Verified, unbonded: ErrActivationBondRequired.
//   - Verified, bonded: ErrActivationSelfService (the provider's own activate).
//   - any other status: an unsupported-status error (Suspended/Removed are
//     adjudicated states the bridge never reinstates).
//
// The runtime-version gate is kept: it is a read, and a bridge that does not
// speak the chain's storage layout must not interpret its provider records.
func (r *Registrar) EnsureActive(ctx context.Context, provider [ed25519.PublicKeySize]byte) ([]byte, []byte, uint64, error) {
	if err := r.lock(ctx); err != nil {
		return nil, nil, 0, err
	}
	defer r.mu.Unlock()

	version, err := r.rpc.RuntimeVersion(ctx)
	if err != nil {
		return nil, nil, 0, err
	}
	if version.SpecVersion != supportedSpecVersion || version.TransactionVersion != supportedTransactionVersion {
		return nil, nil, 0, fmt.Errorf("unsupported runtime version spec=%d transaction=%d", version.SpecVersion, version.TransactionVersion)
	}

	status, found, headHash, headNumber, err := r.finalizedProvider(ctx, provider)
	if err != nil {
		return nil, nil, 0, err
	}
	if found && status == statusActive {
		return nil, headHash, headNumber, nil
	}
	if !found {
		return nil, nil, 0, fmt.Errorf("%w: provider %s has no finalized registration",
			ErrRegistrationSelfService, hex.EncodeToString(provider[:]))
	}
	switch status {
	case statusRegistered:
		return nil, nil, 0, fmt.Errorf("%w: provider %s is Registered; the validators must verify it (a governance proposal set_status(Verified), e.g. `controlplane-admin verify-provider` on a dev chain)",
			ErrVerificationGoverned, hex.EncodeToString(provider[:]))
	case statusVerified:
	default:
		// Suspended / Removed are adjudicated states: the bridge neither
		// reinstates nor re-registers.
		return nil, nil, 0, fmt.Errorf("provider has unsupported on-chain status %d", status)
	}

	bondStake, bondFound, err := r.finalizedProviderBond(ctx, provider)
	if err != nil {
		return nil, nil, 0, err
	}
	if bondFound && bondStake >= minProviderStake {
		return nil, nil, 0, fmt.Errorf("%w: provider %s is Verified and bonded; its own key must call activate (ADR-049 stage C, issue #401)",
			ErrActivationSelfService, hex.EncodeToString(provider[:]))
	}
	return nil, nil, 0, fmt.Errorf("%w: provider %s has bonded stake %d (bond record present: %t), need at least %d -- the provider must bond with its own key (bond_stake, ADR-036 §1 self-service), then activate with its own key",
		ErrActivationBondRequired, hex.EncodeToString(provider[:]), bondStake, bondFound, minProviderStake)
}

func (r *Registrar) finalizedAccountNonce(ctx context.Context) (uint64, error) {
	head, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return 0, err
	}
	value, found, err := r.rpc.Storage(ctx, accountStorageKey(r.account), head)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, nil
	}
	if len(value) < 4 {
		return 0, errors.New("system account storage is shorter than its nonce")
	}
	return uint64(binary.LittleEndian.Uint32(value[:4])), nil
}

func statusCall(provider [32]byte, status byte) []byte {
	call := []byte{providerRegistryPalletIndex, setStatusCallIndex}
	call = append(call, provider[:]...)
	return append(call, status)
}

// mortalEraPeriod is the mortal era's validity window, in blocks: the
// #277 review note's example ("for example 64 blocks"), carried by
// #230/ADR-046. An era anchored at block H is valid for inclusion at
// blocks [H, H+64) and dead afterwards -- the bounded replay window the
// note exists for: once fees can reap an account (free balance below
// the existential deposit) and a recreated account's nonce reset, an
// old extrinsic's replay window has expired long before. The runtime
// REFUSES Immortal eras outright (CheckMortalEra in the runtime's
// TxExtension), so every extrinsic this bridge signs must carry one.
const mortalEraPeriod = 64

// EraAnchor is the block an extrinsic's mortal era is anchored at: the
// VERIFIED FINALIZED HEAD at signing time (the #277 note's "anchored at
// the verified finalized head"). Both halves matter: the number sets the
// era's phase (the validity window's start), the hash is what the
// signature payload binds (the runtime's CheckMortality implicit is the
// hash of the era's birth block -- for an era anchored at H and a
// validation block in [H, H+64), the birth block IS H, so the client
// signs block_hash(H)).
type EraAnchor struct {
	Number uint64
	Hash   [32]byte
}

// finalizedEraAnchor reads the chain's finalized head -- hash AND number
// -- as the era anchor (delegates to FinalizedEraAnchor; kept as a method
// so the bridge's own call sites read unchanged).
func (r *Registrar) finalizedEraAnchor(ctx context.Context) (EraAnchor, error) {
	return FinalizedEraAnchor(ctx, r.rpc)
}

// FinalizedEraAnchor reads a chain's finalized head -- hash AND number --
// as the mortal-era anchor. The same head the nonce is read from
// (finalizedAccountNonce), so the era window and the nonce describe the
// same finalized state. Exported (owner directive 2026-12-09, pass 2):
// tenantclient's signer anchors its mortal eras at the SAME head with the
// SAME encoder -- the directive's "mirror exactly the bridge's path" is
// reuse of this function, not a second copy of the mechanism.
func FinalizedEraAnchor(ctx context.Context, rpc *RPCClient) (EraAnchor, error) {
	head, err := rpc.FinalizedHead(ctx)
	if err != nil {
		return EraAnchor{}, err
	}
	header, err := rpc.HeaderAt(ctx, head)
	if err != nil {
		return EraAnchor{}, err
	}
	number, err := header.BlockNumber()
	if err != nil {
		return EraAnchor{}, err
	}
	hash, err := fixedHash(head)
	if err != nil {
		return EraAnchor{}, err
	}
	return EraAnchor{Number: number, Hash: hash}, nil
}

// EncodeMortalEra SCALE-encodes Era::Mortal(mortalEraPeriod, anchor)
// byte-for-byte as sp-runtime does (sp-runtime-48's src/generic/era.rs --
// Era::mortal + Encode): period 64 is a power of two in [4, 65536], so
// Era::mortal's clamp is the identity; the quantize factor is
// max(period>>12, 1) = 1; the phase is anchor % 64; and the encoding is a
// little-endian u16
//
//	(period.trailing_zeros() - 1).clamp(1, 15) | (phase << 4)
//
// The runtime's decode (Era::decode) inverts exactly this, so the two
// stacks can never drift silently -- the cross-language golden vectors
// (agent-chain's codec.rs GO_* constants, regenerated from this very
// function) pin the bytes on both sides. Exported (owner directive
// 2026-12-09, pass 2): tenantclient's signer encodes its mortal eras with
// THIS function -- one encoder, no second copy to drift.
func EncodeMortalEra(anchor uint64) []byte {
	phase := anchor % mortalEraPeriod
	// (period.trailing_zeros() - 1).clamp(1, 15): for period 64 that is
	// 6 - 1 = 5, computed rather than hardcoded so a period change moves
	// it the same way the SDK's does.
	low := uint16(bits.TrailingZeros64(mortalEraPeriod) - 1)
	if low < 1 {
		low = 1
	}
	if low > 15 {
		low = 15
	}
	encoded := low | uint16(phase)<<4
	out := make([]byte, 2)
	binary.LittleEndian.PutUint16(out, encoded)
	return out
}

// signCall SCALE-encodes and signs call for nonce, appending tip as
// ChargeTransactionPayment's Compact<Balance> -- the tenth and last
// TxExtension element (ADR-046 §1, replacing ADR-032 Sec2/Sec3's
// ChargeTip at the same position; Balance = u64, so the tip's bytes are
// the ones ChargeTip encoded). Since #230/ADR-046 the era is MORTAL:
// extra is Era(2 bytes, Mortal period 64 anchored at the finalized head)
// ++ Compact(nonce) ++ Compact(tip), and the signing payload binds the
// anchor block's hash (the runtime's CheckMortality implicit) instead of
// the genesis hash an Immortal era contributed. The runtime refuses
// Immortal eras (CheckMortalEra), so this is the only shape the bridge
// produces.
func (r *Registrar) signCall(call []byte, nonce uint64, tip uint64, version RuntimeVersion, genesis [32]byte, anchor EraAnchor) ([]byte, [32]byte, error) {
	call = r.signedCall(call)
	extra := EncodeMortalEra(anchor.Number)
	extra = append(extra, compactUint(nonce)...)
	extra = append(extra, compactUint(tip)...)
	payload := append(append([]byte{}, call...), extra...)
	implicit := make([]byte, 8, 8+64)
	binary.LittleEndian.PutUint32(implicit[0:4], version.SpecVersion)
	binary.LittleEndian.PutUint32(implicit[4:8], version.TransactionVersion)
	implicit = append(implicit, genesis[:]...)
	// The CheckMortality implicit: the hash of the era's birth block. An
	// era anchored at `anchor` has birth == anchor for every validation
	// block in [anchor, anchor+64), so the client signs the anchor's own
	// hash -- an Immortal era's birth block was 0 (the genesis), which is
	// why the pre-#230 payload ended in genesis twice.
	implicit = append(implicit, anchor.Hash[:]...)
	payload = append(payload, implicit...)
	if len(payload) > 256 {
		digest := blake2b.Sum256(payload)
		payload = digest[:]
	}
	signature := ed25519.Sign(r.privateKey, payload)
	body := []byte{0x80 | runtimeExtrinsicVersion, 0}
	body = append(body, r.account[:]...)
	body = append(body, 0)
	body = append(body, signature...)
	body = append(body, extra...)
	body = append(body, call...)
	extrinsic := append(compactUint(uint64(len(body))), body...)
	return extrinsic, blake2b.Sum256(extrinsic), nil
}

func leaseStorageKey(leaseID uint64) string {
	encoded := make([]byte, 8)
	binary.LittleEndian.PutUint64(encoded, leaseID)
	key := append(twox128([]byte("Lease")), twox128([]byte("Leases"))...)
	digest, _ := blake2b.New(16, nil)
	_, _ = digest.Write(encoded)
	key = append(key, digest.Sum(nil)...)
	key = append(key, encoded...)
	return "0x" + hex.EncodeToString(key)
}

func (r *Registrar) finalizedProvider(ctx context.Context, provider [32]byte) (byte, bool, []byte, uint64, error) {
	head, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return 0, false, nil, 0, err
	}
	value, found, err := r.rpc.Storage(ctx, providerStorageKey(provider), head)
	if err != nil {
		return 0, false, nil, 0, err
	}
	header, err := r.rpc.HeaderAt(ctx, head)
	if err != nil {
		return 0, false, nil, 0, err
	}
	number, err := header.BlockNumber()
	if err != nil {
		return 0, false, nil, 0, err
	}
	headBytes, err := decodeHex(head)
	if err != nil {
		return 0, false, nil, 0, err
	}
	if !found {
		return 0, false, headBytes, number, nil
	}
	current, err := currentKeyFor(ctx, r.rpc, provider, value, head)
	if err != nil {
		return 0, false, nil, 0, err
	}
	record, err := decodeProviderRecord(provider, current, value)
	if err != nil {
		return 0, false, nil, 0, err
	}
	return record.Status, true, headBytes, number, nil
}

func providerStorageKey(provider [32]byte) string {
	return mapStorageKey("ProviderRegistry", "Providers", provider)
}

// finalizedProviderBond reads the provider's finalized
// pallet-provider-registry::ProviderBonds record and returns its bonded
// stake. BondRecord<Balance, BlockNumber> SCALE-encodes as the stake
// (u64 little-endian -- the runtime's balances Balance is u64) followed by
// the BondStatus enum (one discriminant byte: Active, or Exiting plus the
// available-at block number). ADR-036 §1's gate compares only the stake
// against MinStake regardless of the bond's status, so this parses only the
// stake and requires the 9-byte minimum shape.
func (r *Registrar) finalizedProviderBond(ctx context.Context, provider [32]byte) (uint64, bool, error) {
	head, err := r.rpc.FinalizedHead(ctx)
	if err != nil {
		return 0, false, err
	}
	value, found, err := r.rpc.Storage(ctx, providerBondStorageKey(provider), head)
	if err != nil || !found {
		return 0, found, err
	}
	if len(value) < 9 {
		return 0, false, fmt.Errorf("provider bond storage has an unexpected length %d", len(value))
	}
	return binary.LittleEndian.Uint64(value[:8]), true, nil
}

func providerBondStorageKey(provider [32]byte) string {
	return mapStorageKey("ProviderRegistry", "ProviderBonds", provider)
}

func accountStorageKey(account [32]byte) string {
	return mapStorageKey("System", "Account", account)
}

func mapStorageKey(pallet, item string, keyValue [32]byte) string {
	key := append(twox128([]byte(pallet)), twox128([]byte(item))...)
	// A nil key is always valid; the constructor can only reject invalid key sizes.
	digest, _ := blake2b.New(16, nil)
	_, _ = digest.Write(keyValue[:])
	key = append(key, digest.Sum(nil)...)
	key = append(key, keyValue[:]...)
	return "0x" + hex.EncodeToString(key)
}

func twox128(value []byte) []byte {
	result := make([]byte, 16)
	binary.LittleEndian.PutUint64(result[:8], xxhash.Checksum64S(value, 0))
	binary.LittleEndian.PutUint64(result[8:], xxhash.Checksum64S(value, 1))
	return result
}

func compactUint(value uint64) []byte {
	switch {
	case value < 1<<6:
		return []byte{byte(value << 2)}
	case value < 1<<14:
		encoded := uint16(value<<2) | 1
		return []byte{byte(encoded), byte(encoded >> 8)}
	case value < 1<<30:
		encoded := uint32(value<<2) | 2
		return []byte{byte(encoded), byte(encoded >> 8), byte(encoded >> 16), byte(encoded >> 24)}
	default:
		bytes := make([]byte, 8)
		binary.LittleEndian.PutUint64(bytes, value)
		length := 8
		for length > 4 && bytes[length-1] == 0 {
			length--
		}
		return append([]byte{byte((length-4)<<2) | 3}, bytes[:length]...)
	}
}

func fixedHash(value string) ([32]byte, error) {
	var result [32]byte
	decoded, err := decodeHex(value)
	if err != nil || len(decoded) != len(result) {
		return result, errors.New("expected a 32-byte hexadecimal hash")
	}
	copy(result[:], decoded)
	return result, nil
}

func equal32(left, right []byte) bool {
	if len(left) != 32 || len(right) != 32 {
		return false
	}
	var different byte
	for index := range left {
		different |= left[index] ^ right[index]
	}
	return different == 0
}

// ErrLeaseNotActivated: the lease exists on chain but was never activated (state
// Created), so it cannot be completed.
var ErrLeaseNotActivated = errors.New("lease was never activated on chain")

// LeaseIsActive reports whether the lease is Active in finalized storage.
func (r *Registrar) LeaseIsActive(ctx context.Context, leaseID uint64) (bool, error) {
	lease, found, err := r.finalizedLease(ctx, leaseID)
	if err != nil {
		return false, err
	}
	return found && lease.State == leaseStateActive, nil
}
