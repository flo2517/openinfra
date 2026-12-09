package blockchainbridge

import "context"

// pallet_balances lives at construct_runtime! pallet_index 3
// (blockchain/runtime/src/lib.rs); transfer_allow_death is call_index 0
// (pallet-balances's #[pallet::call_index(0)] pub fn
// transfer_allow_death -- confirmed directly against the pinned
// pallet-balances source, not assumed from convention).
const (
	balancesPalletIndex         = 3
	transferAllowDeathCallIndex = 0
)

// multiAddressIdTag is MultiAddress::Id's SCALE enum variant tag (0), the
// only MultiAddress variant this bridge ever constructs: a plain
// AccountId32 destination, no lookup indirection.
const multiAddressIdTag = 0

// FundAccount submits pallet_balances::transfer_allow_death, moving
// amount (in the runtime's u64 Balance unit -- AccountData<u64>, no
// floats per AGENTS.md) from this Registrar's own free balance to dest,
// signed directly by this Registrar's own account and never sudo-wrapped
// -- an ordinary balance transfer needs no elevated origin.
//
// This exists for deployments/scripts/bootstrap-network-validators.sh:
// pallet-network-validator's register_validator (see RegisterValidator's
// doc comment) reserves its stake out of the caller's own free balance,
// but a freshly generated Network Validator signing key starts with zero
// balance. The Control Plane's own bridge/sudo account is the only
// account endowed at genesis (blockchain/node/src/chain_spec.rs), so
// bootstrapping a new validator's stake runs this method with a
// Registrar built from that same bridge key, then a second, separate
// Registrar built from the validator's own key calls RegisterValidator --
// the same two-account split ADR-011 §2 requires everywhere else
// (validators never sign with, or share state with, the bridge account).
func (r *Registrar) FundAccount(ctx context.Context, dest [32]byte, amount uint64) error {
	return r.SubmitDirect(ctx, encodeTransferAllowDeathCall(dest, amount))
}

// devChainNames maps the two development specs' system_chain values (the
// chain spec NAME -- the only chain identity JSON-RPC exposes; the
// name<->id table is blockchain/node/src/chain_spec.rs, where both names
// are unique to their id) to their spec ids. These are the ONLY chains on
// which the Control Plane may move funds toward a provider: ADR-044
// Amendment 1 rule 5 ("No Control Plane code path ever transfers funds to
// a provider: that would be fronting collateral, which ADR-036 §1 forbids")
// places dev/E2E provider funding in deployments/scripts/fund-dev-providers.sh,
// "never in a Control Plane binary". The owner's 2026-12-09 task-2 directive
// ordered the join-time operational float (ADR-046 §2) INTO the join flow
// anyway; this gate is the reconciliation the review's B2 asked for: the
// binary's transfer stays confined to the two dev specs, the production
// path never moves funds, and the rule-5 tension is named in the PR body
// for the owner's merge-time decision (option 1 -- removing the join float
// in favour of the dev script -- remains available on request).
var devChainNames = map[string]string{
	"OpenInfra Development":   "openinfra-dev",
	"OpenInfra Local Testnet": "openinfra-local",
}

// JoinFloatPermitted answers the ADR-044 Amendment 1 rule-5 gate question
// for the join float: may the Control Plane transfer funds toward a
// provider on the chain it is connected to? Only the two dev specs answer
// yes (see devChainNames). FAIL-CLOSED: an error (chain unreachable,
// unknown spec name) is never a "yes" -- the caller skips the transfer and
// says so; an unverified chain is never funded.
func (r *Registrar) JoinFloatPermitted(ctx context.Context) (bool, error) {
	name, err := r.rpc.SystemChain(ctx)
	if err != nil {
		return false, err
	}
	_, permitted := devChainNames[name]
	return permitted, nil
}

// encodeTransferAllowDeathCall is split out from FundAccount so its exact
// byte layout can be unit tested without a live/mock RPC round trip,
// matching encodeSubmitEvidenceCall/encodeCloseRoundCall's existing
// pattern (networkvalidatorregistrar.go). Field order is dest
// (MultiAddress -- one tag byte plus 32 raw AccountId bytes for the Id
// variant this bridge always uses), then value as a SCALE-compact Balance
// (unlike this pallet's own fixed-width fields elsewhere in this
// package, pallet_balances declares its transfer amount
// #[pallet::compact], so compactUint -- already used for nonce/call
// length elsewhere in this package -- applies here too).
func encodeTransferAllowDeathCall(dest [32]byte, amount uint64) []byte {
	call := []byte{balancesPalletIndex, transferAllowDeathCallIndex, multiAddressIdTag}
	call = append(call, dest[:]...)
	call = append(call, compactUint(amount)...)
	return call
}
