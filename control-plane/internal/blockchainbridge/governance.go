package blockchainbridge

// ADR-049 Amendment 3 (issue #337): provider verification is a governance act.
// Registered -> Verified is `ProviderRegistry.set_status(provider, Verified)`
// run by an executed pallet-governance proposal: proposed by an active
// validator, approved by two thirds of the ActiveValidatorSet, executed after
// the timelock. This file is the validator-side client for that flow, used by
// `controlplane-admin verify-provider` (a DEV tool: on a real network the
// validators propose and vote with their own tooling).
//
// Every extrinsic here is signed by a VALIDATOR key -- never sudo-wrapped and
// never by the bridge key. The flow reads only FINALIZED storage and reports the
// provider's read-back status, never an assumed success.
//
// Encodings (pinned byte-for-byte by governance_test.go and cross-checked
// against blockchain/runtime/src/lib.rs and blockchain/pallets/governance):
//
// Only admitted validators propose and vote (ADR-049 Amendment 4, see
// governancemembers.go), and the two-thirds threshold counts them alone.
//
//	propose(call: Box<RuntimeCall>)        [21, 0] ++ <inner call bytes>
//	vote(proposal_id: u32, approve: bool)  [21, 1] ++ u32 LE ++ 0x00|0x01
//	execute(proposal_id: u32, call_weight_bound: Weight)
//	                                       [21, 2] ++ u32 LE ++ Compact(ref_time) ++ Compact(proof_size)
//
// Box<RuntimeCall> is a SCALE wrapper type: the inner call is encoded with no
// length prefix. Weight is { ref_time: Compact<u64>, proof_size: Compact<u64> }.

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"time"
)

const (
	// governancePalletIndex is pallet-governance's construct_runtime! index
	// (#[runtime::pallet_index(21)] pub type Governance, blockchain/runtime/src/lib.rs).
	governancePalletIndex = 21
	// pallet-governance's explicit call indices (blockchain/pallets/governance/src/lib.rs).
	governanceProposeCallIndex = 0
	governanceVoteCallIndex    = 1
	governanceExecuteCallIndex = 2
	governanceExpireCallIndex  = 3

	// governanceMinActiveValidators mirrors the runtime's
	// GovernanceMinActiveValidators (= ValidatorMinQuorum = 3): with fewer
	// admitted, active validators than this the pallet is inert (BelowBootstrapFloor). A mirror used only to fail early
	// with a readable message; the runtime stays authoritative.
	governanceMinActiveValidators = 3

	// maxProposalScan bounds how many of the newest proposal ids the idempotency
	// pre-check reads. Proposals holds only LIVE proposals (executed and
	// expired ones are removed), at most MaxActiveProposalsPerValidator per
	// proposer, so a window of this size covers any realistic dev chain.
	maxProposalScan = 256

	// assumedBlockTime is the runtime's block time (BLOCK_TIME_MS), used only to
	// decide that a timelock is hopeless to wait for (see
	// VerifyProviderOptions.MaxTimelockWait).
	assumedBlockTime = time.Duration(auraSlotSeconds) * time.Second
)

// GovernanceWeight is the SCALE `Weight` the execute call carries as its
// call_weight_bound.
type GovernanceWeight struct {
	RefTime   uint64
	ProofSize uint64
}

// DefaultExecuteWeightBound is the call_weight_bound the dev tool passes to
// `execute`. The runtime requires it to be >= the proposed call's declared
// weight (set_status is a flat 10_000 ps in this runtime) and charges the
// extrinsic for it before refunding down to the actual weight, so it is generous
// but small: ADR-046's fee is 1 unit per 1e9 ps of ref_time, i.e. a few units.
var DefaultExecuteWeightBound = GovernanceWeight{RefTime: 2_000_000_000, ProofSize: 262_144}

// adoptExecuteWeightBound is the bound for Authorities.adopt, which is weighed for the longest list there can be. Its
// signer holds about 20 units free, and pays for the places really written.
var adoptExecuteWeightBound = GovernanceWeight{RefTime: 20_000_000_000, ProofSize: 262_144}

// executeWeightBound is the bound that covers call. docs/adr/vectors/authority-calls.txt holds both, and a test of the
// runtime checks them against the weights of the calls.
func executeWeightBound(call []byte) GovernanceWeight {
	if len(call) >= 2 && call[0] == authoritiesPalletIndex && call[1] == adoptAuthoritiesCallIndex {
		return adoptExecuteWeightBound
	}
	return DefaultExecuteWeightBound
}

// encodeGovernanceProposeCall encodes Governance.propose(inner): the call index
// pair followed by the inner call's bytes (Box<RuntimeCall> is transparent).
func encodeGovernanceProposeCall(inner []byte) []byte {
	call := []byte{governancePalletIndex, governanceProposeCallIndex}
	return append(call, inner...)
}

// encodeGovernanceVoteCall encodes Governance.vote(proposal_id, approve): u32
// little-endian, then the SCALE bool (one byte).
func encodeGovernanceVoteCall(proposalID uint32, approve bool) []byte {
	call := []byte{governancePalletIndex, governanceVoteCallIndex}
	call = binary.LittleEndian.AppendUint32(call, proposalID)
	if approve {
		return append(call, 1)
	}
	return append(call, 0)
}

// encodeGovernanceExecuteCall encodes Governance.execute(proposal_id,
// call_weight_bound): u32 little-endian, then the Weight as two compact u64s.
func encodeGovernanceExecuteCall(proposalID uint32, bound GovernanceWeight) []byte {
	call := []byte{governancePalletIndex, governanceExecuteCallIndex}
	call = binary.LittleEndian.AppendUint32(call, proposalID)
	call = append(call, compactUint(bound.RefTime)...)
	return append(call, compactUint(bound.ProofSize)...)
}

// encodeGovernanceExpireCall encodes Governance.expire(proposal_id).
func encodeGovernanceExpireCall(proposalID uint32) []byte {
	call := []byte{governancePalletIndex, governanceExpireCallIndex}
	return binary.LittleEndian.AppendUint32(call, proposalID)
}

// EncodeVerifyProviderCall is the call a verification proposal carries:
// ProviderRegistry.set_status(provider, Verified).
func EncodeVerifyProviderCall(provider [32]byte) []byte {
	return statusCall(provider, statusVerified)
}

// governanceNextProposalIDStorageKey is Governance::NextProposalId, a
// StorageValue<u32> (ValueQuery: absent reads as 0).
func governanceNextProposalIDStorageKey() string {
	key := append(twox128([]byte("Governance")), twox128([]byte("NextProposalId"))...)
	return "0x" + hex.EncodeToString(key)
}

// governanceProposalStorageKey is Governance::Proposals[id], a Blake2_128Concat
// map keyed by the u32 id (SCALE: little-endian).
func governanceProposalStorageKey(id uint32) string {
	return MapStorageKey("Governance", "Proposals", binary.LittleEndian.AppendUint32(nil, id))
}

// GovernanceVote is one entry of a proposal's vote list.
type GovernanceVote struct {
	Voter   [32]byte
	Approve bool
}

// GovernanceProposal mirrors pallet_governance::Proposal at runtime spec 27
// (BlockNumber = u32, Hash = H256).
type GovernanceProposal struct {
	Proposer  [32]byte
	Call      []byte
	CallHash  [32]byte
	CreatedAt uint32
	// Approved is false while the proposal is still collecting votes
	// (ProposalStatus::Voting) and true once it is ProposalStatus::Approved.
	Approved     bool
	ExecutableAt uint32
	ExpiresAt    uint32
	Votes        []GovernanceVote
}

// HasVoted reports whether voter has a vote on the proposal.
func (p GovernanceProposal) HasVoted(voter [32]byte) bool {
	for _, vote := range p.Votes {
		if vote.Voter == voter {
			return true
		}
	}
	return false
}

// decodeGovernanceProposal decodes Proposal<AccountId, u32, H256, _, _>:
// proposer(32) ++ call(Compact len ++ bytes) ++ call_hash(32) ++ created_at(u32)
// ++ status(0 = Voting | 1 = Approved{executable_at u32, expires_at u32})
// ++ votes(Compact len ++ (AccountId, bool)*). It refuses trailing bytes, so a
// re-shaped record surfaces instead of decoding to garbage.
func decodeGovernanceProposal(data []byte) (GovernanceProposal, error) {
	var p GovernanceProposal
	offset := 0
	take := func(n int) ([]byte, error) {
		if n < 0 || len(data)-offset < n {
			return nil, errors.New("governance proposal record is truncated")
		}
		out := data[offset : offset+n]
		offset += n
		return out, nil
	}
	chunk, err := take(32)
	if err != nil {
		return p, err
	}
	copy(p.Proposer[:], chunk)

	callLen, used, err := decodeCompactUint(data[offset:])
	if err != nil {
		return p, fmt.Errorf("governance proposal call length: %w", err)
	}
	offset += used
	if callLen > uint64(len(data)) {
		return p, errors.New("governance proposal call length exceeds the record")
	}
	chunk, err = take(int(callLen))
	if err != nil {
		return p, err
	}
	p.Call = bytes.Clone(chunk)

	if chunk, err = take(32); err != nil {
		return p, err
	}
	copy(p.CallHash[:], chunk)
	if chunk, err = take(4); err != nil {
		return p, err
	}
	p.CreatedAt = binary.LittleEndian.Uint32(chunk)

	if chunk, err = take(1); err != nil {
		return p, err
	}
	switch chunk[0] {
	case 0: // Voting
	case 1: // Approved
		if chunk, err = take(8); err != nil {
			return p, err
		}
		p.Approved = true
		p.ExecutableAt = binary.LittleEndian.Uint32(chunk[:4])
		p.ExpiresAt = binary.LittleEndian.Uint32(chunk[4:])
	default:
		return p, fmt.Errorf("governance proposal has unknown status discriminant %d", chunk[0])
	}

	voteCount, used, err := decodeCompactUint(data[offset:])
	if err != nil {
		return p, fmt.Errorf("governance proposal vote count: %w", err)
	}
	offset += used
	if voteCount > uint64(len(data)) {
		return p, errors.New("governance proposal vote count exceeds the record")
	}
	for i := uint64(0); i < voteCount; i++ {
		var vote GovernanceVote
		if chunk, err = take(33); err != nil {
			return p, err
		}
		copy(vote.Voter[:], chunk[:32])
		switch chunk[32] {
		case 0:
		case 1:
			vote.Approve = true
		default:
			return p, fmt.Errorf("governance vote has a non-bool approve byte %d", chunk[32])
		}
		p.Votes = append(p.Votes, vote)
	}
	if offset != len(data) {
		return p, fmt.Errorf("governance proposal record has %d trailing bytes", len(data)-offset)
	}
	return p, nil
}

// ReadNextProposalID reads Governance::NextProposalId at blockHash.
func ReadNextProposalID(ctx context.Context, rpc *RPCClient, blockHash string) (uint32, error) {
	value, found, err := rpc.Storage(ctx, governanceNextProposalIDStorageKey(), blockHash)
	if err != nil {
		return 0, err
	}
	if !found {
		return 0, nil
	}
	if len(value) != 4 {
		return 0, fmt.Errorf("Governance.NextProposalId is %d bytes, want 4 (a u32)", len(value))
	}
	return binary.LittleEndian.Uint32(value), nil
}

// ReadGovernanceProposal reads Governance::Proposals[id] at blockHash; found is
// false for a proposal that does not (or no longer) exist.
func ReadGovernanceProposal(ctx context.Context, rpc *RPCClient, blockHash string, id uint32) (GovernanceProposal, bool, error) {
	value, found, err := rpc.Storage(ctx, governanceProposalStorageKey(id), blockHash)
	if err != nil || !found {
		return GovernanceProposal{}, false, err
	}
	proposal, err := decodeGovernanceProposal(value)
	if err != nil {
		return GovernanceProposal{}, false, fmt.Errorf("decode Governance.Proposals[%d]: %w", id, err)
	}
	return proposal, true, nil
}

// ErrNotDevChain is returned (before anything is signed) when the chain's spec
// name is not one of the two dev specs: verify-provider is a dev tool.
var ErrNotDevChain = errors.New("governance verification tooling refuses a chain that is not a dev chain spec")

// ErrProposalNotApproved reports that every supplied validator voted (or could
// vote) and the proposal still has not reached two thirds of its electorate.
var ErrProposalNotApproved = errors.New("the verification proposal was not approved")

// ErrProviderNotVerifiable reports a provider whose finalized status is neither
// Registered (verifiable) nor Verified/Active (already done).
var ErrProviderNotVerifiable = errors.New("the provider is not in a verifiable state")

// VerifyOutcome says how VerifyProvider ended.
type VerifyOutcome int

const (
	// VerifyOutcomeAlreadyVerified: the provider was already Verified; nothing was submitted.
	VerifyOutcomeAlreadyVerified VerifyOutcome = iota + 1
	// VerifyOutcomeAlreadyActive: the provider was already Active; nothing was submitted.
	VerifyOutcomeAlreadyActive
	// VerifyOutcomeVerified: the verification proposal was executed and the
	// provider reads back Verified from finalized storage.
	VerifyOutcomeVerified
)

// VerifyProviderResult is the verified read-back.
type VerifyProviderResult struct {
	Outcome    VerifyOutcome
	ProposalID uint32
	// Status is the provider's status byte at the finalized head named below.
	Status     byte
	Head       string
	HeadNumber uint64
}

// VerifyProviderOptions configures VerifyProvider. Zero durations/counts take
// the defaults noted on each field.
type VerifyProviderOptions struct {
	Provider [32]byte
	// Validators are the validator signers, in order: the first proposes and
	// every one votes (in order, until the proposal is approved). Each must be
	// an active validator admitted to governance. Each is a Registrar built from the validator's own key
	// (NewRegistrarFromPKCS8File): extrinsics are signed by it directly, never
	// sudo-wrapped.
	Validators []*Registrar
	// ExecuteWeightBound is the execute call's call_weight_bound
	// (default DefaultExecuteWeightBound).
	ExecuteWeightBound GovernanceWeight
	// PollInterval is how often finalized state is re-read (default 500ms).
	PollInterval time.Duration
	// StepTimeout bounds how long one submission is awaited before it is
	// resubmitted (default 30s). It must be well under the voting period, which
	// is 30 blocks (about 90s) in a fast-governance build. A transaction that
	// another one evicted is noticed sooner, from the account's finalized nonce.
	StepTimeout time.Duration
	// MaxSubmitAttempts bounds submissions per step (default 5).
	MaxSubmitAttempts int
	// RetryDelay is the pause after a failed submission (default 3s).
	RetryDelay time.Duration
	// MaxTimelockWait bounds the wait for the proposal's executable_at block
	// (default 10m). A timelock that cannot end in that time (at the runtime's 3 s
	// block) fails at once, naming the fast-governance dev build.
	MaxTimelockWait time.Duration
	// Progress, when set, receives one human-readable line per step.
	Progress func(format string, args ...any)
}

func (o *VerifyProviderOptions) applyDefaults() {
	if o.ExecuteWeightBound == (GovernanceWeight{}) {
		o.ExecuteWeightBound = DefaultExecuteWeightBound
	}
	if o.PollInterval <= 0 {
		o.PollInterval = 500 * time.Millisecond
	}
	if o.StepTimeout <= 0 {
		o.StepTimeout = 30 * time.Second
	}
	if o.MaxSubmitAttempts <= 0 {
		o.MaxSubmitAttempts = 5
	}
	if o.RetryDelay <= 0 {
		o.RetryDelay = 3 * time.Second
	}
	if o.MaxTimelockWait <= 0 {
		o.MaxTimelockWait = 10 * time.Minute
	}
}

func (o *VerifyProviderOptions) logf(format string, args ...any) {
	if o.Progress != nil {
		o.Progress(format, args...)
	}
}

// finalizedView is one consistent read of finalized state: a head is resolved
// once and every storage read of the view is served at that same head.
type finalizedView struct {
	rpc    *RPCClient
	head   string
	number uint64
}

func newFinalizedView(ctx context.Context, rpc *RPCClient) (finalizedView, error) {
	head, err := rpc.FinalizedHead(ctx)
	if err != nil {
		return finalizedView{}, err
	}
	header, err := rpc.HeaderAt(ctx, head)
	if err != nil {
		return finalizedView{}, err
	}
	number, err := header.BlockNumber()
	if err != nil {
		return finalizedView{}, err
	}
	return finalizedView{rpc: rpc, head: head, number: number}, nil
}

func (v finalizedView) providerStatus(ctx context.Context, provider [32]byte) (byte, bool, error) {
	value, found, err := v.rpc.Storage(ctx, providerStorageKey(provider), v.head)
	if err != nil || !found {
		return 0, false, err
	}
	current, err := currentKeyFor(ctx, v.rpc, provider, value, v.head)
	if err != nil {
		return 0, false, err
	}
	record, err := decodeProviderRecord(provider, current, value)
	if err != nil {
		return 0, false, err
	}
	return record.Status, true, nil
}

func (v finalizedView) proposal(ctx context.Context, id uint32) (GovernanceProposal, bool, error) {
	return ReadGovernanceProposal(ctx, v.rpc, v.head, id)
}

func (v finalizedView) nextProposalID(ctx context.Context) (uint32, error) {
	return ReadNextProposalID(ctx, v.rpc, v.head)
}

// errEffectMissing: the proposal was executed and its call changed nothing.
var errEffectMissing = errors.New("executed call had no effect")

// verifier carries one governance run.
type verifier struct {
	rpc  *RPCClient
	opts VerifyProviderOptions
	call []byte // the proposed call
	what string // names the call in progress lines and errors
	// landed reports whether the executed call's effect is in the view.
	landed func(context.Context, finalizedView) (bool, error)
	// admitted maps each supplied validator to the first proposal id it may
	// vote on.
	admitted map[[32]byte]uint32
}

// VerifyProvider drives the verification of a Registered provider through
// governance, with the supplied validator keys, and returns only after the
// provider reads back Verified from FINALIZED storage:
//
//  1. refuses any chain that is not a dev chain spec (before signing anything);
//  2. reads the provider's finalized status: Registered proceeds, Verified or
//     Active is a no-op, anything else is an error;
//  3. checks the governance electorate (>= 3 counted, every signer able to
//     vote, enough signers to reach two thirds) before submitting anything;
//  4. resumes an identical live proposal if one exists, else the first validator
//     submits Governance.propose(ProviderRegistry.set_status(provider, Verified))
//     and the new proposal id is read from finalized storage;
//  5. validators vote(id, true) in order until the proposal is Approved;
//  6. waits for the proposal's executable_at block on the finalized head (the
//     timelock), then submits execute(id, weight_bound);
//  7. waits for the proposal to be consumed and reports the provider's status
//     read back at one finalized head -- an executed proposal whose call failed
//     leaves the provider Registered and is an error, not a success.
//
// Idempotent (a rerun resumes or no-ops) and bounded: every wait honours ctx,
// StepTimeout and MaxSubmitAttempts.
func VerifyProvider(ctx context.Context, rpc *RPCClient, opts VerifyProviderOptions) (VerifyProviderResult, error) {
	opts.applyDefaults()
	if rpc == nil {
		return VerifyProviderResult{}, errors.New("a Substrate RPC client is required")
	}
	if len(opts.Validators) == 0 {
		return VerifyProviderResult{}, errors.New("at least one validator signing key is required")
	}
	seen := map[[32]byte]bool{}
	for _, validator := range opts.Validators {
		if validator == nil {
			return VerifyProviderResult{}, errors.New("a validator signer is nil")
		}
		if seen[validator.Account()] {
			return VerifyProviderResult{}, fmt.Errorf("validator key %x is supplied twice", validator.Account())
		}
		seen[validator.Account()] = true
	}

	chainName, err := rpc.SystemChain(ctx)
	if err != nil {
		return VerifyProviderResult{}, fmt.Errorf("read the chain spec name (system_chain): %w", err)
	}
	if !IsDevChainSpecName(chainName) {
		return VerifyProviderResult{}, fmt.Errorf("%w: the chain reports spec name %q (dev specs: openinfra-dev / openinfra-local); on a real network the validators propose and vote with their own tooling (ADR-049)", ErrNotDevChain, chainName)
	}

	var observed string
	v := &verifier{
		rpc:  rpc,
		opts: opts,
		call: EncodeVerifyProviderCall(opts.Provider),
		what: fmt.Sprintf("ProviderRegistry.set_status(%x, Verified)", opts.Provider),
		landed: func(ctx context.Context, view finalizedView) (bool, error) {
			status, found, err := view.providerStatus(ctx, opts.Provider)
			observed = fmt.Sprintf("provider %x still reads status %d (found=%t)", opts.Provider, status, found)
			return found && (status == statusVerified || status == statusActive), err
		},
	}

	view, err := newFinalizedView(ctx, rpc)
	if err != nil {
		return VerifyProviderResult{}, err
	}
	status, found, err := view.providerStatus(ctx, opts.Provider)
	if err != nil {
		return VerifyProviderResult{}, err
	}
	switch {
	case !found:
		return VerifyProviderResult{}, fmt.Errorf("%w: provider %x has no finalized registration (the provider's own register_provider comes first)", ErrProviderNotVerifiable, opts.Provider)
	case status == statusActive:
		opts.logf("provider %x is already Active -- nothing to do", opts.Provider)
		return VerifyProviderResult{Outcome: VerifyOutcomeAlreadyActive, Status: status, Head: view.head, HeadNumber: view.number}, nil
	case status == statusVerified:
		opts.logf("provider %x is already Verified -- nothing to do", opts.Provider)
		return VerifyProviderResult{Outcome: VerifyOutcomeAlreadyVerified, Status: status, Head: view.head, HeadNumber: view.number}, nil
	case status != statusRegistered:
		return VerifyProviderResult{}, fmt.Errorf("%w: provider %x has on-chain status %d (only Registered can be verified)", ErrProviderNotVerifiable, opts.Provider, status)
	}

	proposalID, evidence, err := v.run(ctx, view)
	if errors.Is(err, errEffectMissing) {
		return VerifyProviderResult{}, fmt.Errorf("%w: %s", err, observed)
	}
	if err != nil {
		return VerifyProviderResult{}, err
	}
	after, _, err := evidence.providerStatus(ctx, opts.Provider)
	if err != nil {
		return VerifyProviderResult{}, err
	}
	opts.logf("provider %x reads back status %d from finalized head %d", opts.Provider, after, evidence.number)
	return VerifyProviderResult{Outcome: VerifyOutcomeVerified, ProposalID: proposalID, Status: after, Head: evidence.head, HeadNumber: evidence.number}, nil
}

// run takes v.call through governance and returns the proposal's id and the
// finalized view in which its effect was read.
func (v *verifier) run(ctx context.Context, view finalizedView) (uint32, finalizedView, error) {
	required, err := v.checkValidators(ctx, view)
	if err != nil {
		return 0, finalizedView{}, err
	}
	proposalID, err := v.ensureProposal(ctx, view)
	if err != nil {
		return 0, finalizedView{}, err
	}
	executableAt, expiresAt, err := v.ensureApproved(ctx, proposalID, required)
	if err != nil {
		return 0, finalizedView{}, err
	}
	if err := v.waitTimelock(ctx, proposalID, executableAt, expiresAt); err != nil {
		return 0, finalizedView{}, err
	}
	evidence, err := v.execute(ctx, proposalID)
	return proposalID, evidence, err
}

// checkValidators reads the finalized ActiveValidatorSet and who in it was
// admitted to governance, and returns the number of approvals two thirds of
// those requires, failing before anything is signed when governance could not
// possibly approve with the supplied keys.
func (v *verifier) checkValidators(ctx context.Context, view finalizedView) (int, error) {
	active, err := v.rpc.ActiveNetworkValidators(ctx, view.head)
	if err != nil {
		return 0, fmt.Errorf("read NetworkValidator.ActiveValidatorSet: %w", err)
	}
	next, err := view.nextProposalID(ctx)
	if err != nil {
		return 0, err
	}
	isActive := make(map[[32]byte]bool, len(active))
	admitted := make(map[[32]byte]uint32, len(active))
	voters := 0
	for _, account := range active {
		isActive[account] = true
		first, found, err := v.rpc.GovernanceMembership(ctx, account, view.head)
		if err != nil {
			return 0, fmt.Errorf("read Governance.Members: %w", err)
		}
		if found && first <= next {
			admitted[account] = first
			voters++
		}
	}
	for _, validator := range v.opts.Validators {
		if !isActive[validator.Account()] {
			return 0, fmt.Errorf("validator key %x is not in the ActiveValidatorSet (register it first); an inactive validator can neither propose nor vote", validator.Account())
		}
		if _, ok := admitted[validator.Account()]; !ok {
			return 0, fmt.Errorf("validator key %x is not admitted to governance (ADR-049 Amendment 4): the sitting validators admit it with Governance.admit_validator, or it is listed at genesis", validator.Account())
		}
	}
	electorate := voters
	if voters < governanceMinActiveValidators {
		suspended, err := v.rpc.suspendedGovernanceMembers(ctx, next, view.head)
		if err != nil {
			return 0, err
		}
		electorate += suspended
	}
	if electorate < governanceMinActiveValidators {
		return 0, fmt.Errorf("%d of the %d active validators are admitted to governance; it is inert below %d (register the dev validators first: deployments/scripts/bootstrap-network-validators.sh)", voters, len(active), governanceMinActiveValidators)
	}
	if voters*3 < electorate*2 {
		return 0, fmt.Errorf("governance is halted: %d of the %d admitted validators can vote, fewer than two thirds", voters, electorate)
	}
	// approvals * 3 >= 2 * electorate  <=>  approvals >= ceil(2 * electorate / 3).
	required := (2*electorate + 2) / 3
	if len(v.opts.Validators) < required {
		return 0, fmt.Errorf("%d validator key(s) supplied but two thirds of the %d admitted validators is %d approvals: supply at least %d keys", len(v.opts.Validators), electorate, required, required)
	}
	v.admitted = admitted
	v.opts.logf("%d active validators, %d of an electorate of %d can vote; %d approvals required; %d validator keys supplied", len(active), voters, electorate, required, len(v.opts.Validators))
	return required, nil
}

// ensureProposal resumes an identical live proposal (idempotent rerun) or has
// the first validator propose, and returns the proposal's id read from finalized
// storage.
func (v *verifier) ensureProposal(ctx context.Context, view finalizedView) (uint32, error) {
	proposer := v.opts.Validators[0]
	next, err := view.nextProposalID(ctx)
	if err != nil {
		return 0, err
	}
	if id, ok, err := v.findProposal(ctx, view, 0, next, nil); err != nil {
		return 0, err
	} else if ok {
		v.opts.logf("resuming live proposal %d (%s is already proposed)", id, v.what)
		return id, nil
	}

	proposeCall := encodeGovernanceProposeCall(v.call)
	var proposalID uint32
	v.opts.logf("proposing Governance.propose(%s) as validator %x", v.what, proposer.Account())
	err = v.submitUntil(ctx, "propose", proposer, proposeCall, func(ctx context.Context) (bool, error) {
		now, err := newFinalizedView(ctx, v.rpc)
		if err != nil {
			return false, err
		}
		after, err := now.nextProposalID(ctx)
		if err != nil {
			return false, err
		}
		account := proposer.Account()
		id, ok, err := v.findProposal(ctx, now, next, after, &account)
		if err != nil {
			return false, err
		}
		if ok {
			proposalID = id
		}
		return ok, nil
	})
	if err != nil {
		return 0, err
	}
	v.opts.logf("proposal %d is in finalized storage", proposalID)
	return proposalID, nil
}

// findProposal looks for a live proposal in [from, to) (bounded to the newest
// maxProposalScan ids) carrying exactly the verification call; when proposer is
// non-nil it must also have been proposed by it.
func (v *verifier) findProposal(ctx context.Context, view finalizedView, from, to uint32, proposer *[32]byte) (uint32, bool, error) {
	if to-from > maxProposalScan && to > from {
		from = to - maxProposalScan
	}
	for id := to; id > from; id-- {
		candidate := id - 1
		proposal, found, err := view.proposal(ctx, candidate)
		if err != nil {
			return 0, false, err
		}
		if !found || !bytes.Equal(proposal.Call, v.call) {
			continue
		}
		if proposer != nil && proposal.Proposer != *proposer {
			continue
		}
		// An approved proposal whose execution window already closed can only
		// expire: it is not resumable.
		if proposal.Approved && uint64(view.number) >= uint64(proposal.ExpiresAt) {
			continue
		}
		return candidate, true, nil
	}
	return 0, false, nil
}

// ensureApproved votes (in order, one vote per validator) until the proposal
// is Approved in finalized storage, and returns its executable_at/expires_at.
func (v *verifier) ensureApproved(ctx context.Context, id uint32, required int) (uint32, uint32, error) {
	for _, voter := range v.opts.Validators {
		view, err := newFinalizedView(ctx, v.rpc)
		if err != nil {
			return 0, 0, err
		}
		proposal, found, err := view.proposal(ctx, id)
		if err != nil {
			return 0, 0, err
		}
		if !found {
			return 0, 0, fmt.Errorf("proposal %d disappeared before it was approved (executed by someone else, or expired)", id)
		}
		if proposal.Approved {
			v.opts.logf("proposal %d is Approved (executable at block %d)", id, proposal.ExecutableAt)
			return proposal.ExecutableAt, proposal.ExpiresAt, nil
		}
		account := voter.Account()
		// A validator admitted after a resumed proposal was created has no
		// vote on it.
		if proposal.HasVoted(account) || v.admitted[account] > id {
			continue
		}
		v.opts.logf("validator %x votes to approve proposal %d (%d of the %d required approvals so far)", account, id, countApprovals(proposal), required)
		err = v.submitUntil(ctx, fmt.Sprintf("vote on proposal %d", id), voter, encodeGovernanceVoteCall(id, true), func(ctx context.Context) (bool, error) {
			now, err := newFinalizedView(ctx, v.rpc)
			if err != nil {
				return false, err
			}
			current, found, err := now.proposal(ctx, id)
			if err != nil {
				return false, err
			}
			return !found || current.Approved || current.HasVoted(account), nil
		})
		if err != nil {
			// The vote never landed: the usual cause is a proposal whose voting
			// period closed (a resumed, stale proposal). expire() is
			// permissionless and only succeeds once a deadline has passed, so
			// best-effort clearing it lets the operator's rerun propose afresh.
			v.bestEffortExpire(ctx, voter, id)
			return 0, 0, err
		}
	}
	view, err := newFinalizedView(ctx, v.rpc)
	if err != nil {
		return 0, 0, err
	}
	proposal, found, err := view.proposal(ctx, id)
	if err != nil {
		return 0, 0, err
	}
	if !found {
		return 0, 0, fmt.Errorf("proposal %d disappeared before it was approved (executed by someone else, or expired)", id)
	}
	if !proposal.Approved {
		return 0, 0, fmt.Errorf("%w: proposal %d has %d approvals after all %d supplied validators voted, %d are required (two thirds of its electorate)", ErrProposalNotApproved, id, countApprovals(proposal), len(v.opts.Validators), required)
	}
	v.opts.logf("proposal %d is Approved (executable at block %d)", id, proposal.ExecutableAt)
	return proposal.ExecutableAt, proposal.ExpiresAt, nil
}

func countApprovals(p GovernanceProposal) int {
	count := 0
	for _, vote := range p.Votes {
		if vote.Approve {
			count++
		}
	}
	return count
}

func (v *verifier) bestEffortExpire(ctx context.Context, signer *Registrar, id uint32) {
	if ctx.Err() != nil {
		return
	}
	if err := signer.SubmitDirectPending(ctx, encodeGovernanceExpireCall(id)); err != nil {
		v.opts.logf("best-effort expire(%d) was not submitted: %v", id, err)
		return
	}
	v.opts.logf("submitted a best-effort expire(%d) (a no-op unless the proposal's deadline has passed); rerun to propose afresh", id)
}

// waitTimelock waits until the finalized head reaches executable_at (a finalized
// head >= executable_at implies any later block also is). It fails at once if
// the wait could not end within MaxTimelockWait, or if the execution window has
// already closed.
func (v *verifier) waitTimelock(ctx context.Context, id, executableAt, expiresAt uint32) error {
	view, err := newFinalizedView(ctx, v.rpc)
	if err != nil {
		return err
	}
	if view.number >= uint64(expiresAt) {
		return fmt.Errorf("proposal %d's execution window closed at block %d (finalized head %d): it can only expire; rerun to propose afresh", id, expiresAt, view.number)
	}
	if uint64(executableAt) > view.number {
		remaining := time.Duration(uint64(executableAt)-view.number) * assumedBlockTime
		if remaining > v.opts.MaxTimelockWait {
			return fmt.Errorf("proposal %d's timelock ends at block %d, %d blocks (~%s at 3 s) past the finalized head %d, beyond the %s wait bound: this chain's runtime was not built with the `fast-governance` feature (the local dev image is, deployments/docker-compose.yml blockchain-node build arg NODE_FEATURES)",
				id, executableAt, uint64(executableAt)-view.number, remaining.Round(time.Minute), view.number, v.opts.MaxTimelockWait)
		}
	}
	waitCtx, cancel := context.WithTimeout(ctx, v.opts.MaxTimelockWait)
	defer cancel()
	for {
		view, err := newFinalizedView(waitCtx, v.rpc)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("waiting for proposal %d's timelock: %w", id, err)
		}
		if view.number >= uint64(executableAt) {
			v.opts.logf("timelock over: finalized head %d >= executable_at %d", view.number, executableAt)
			return nil
		}
		select {
		case <-waitCtx.Done():
			return fmt.Errorf("proposal %d's timelock (block %d) did not end within %s (finalized head %d): %w", id, executableAt, v.opts.MaxTimelockWait, view.number, waitCtx.Err())
		case <-time.After(v.opts.PollInterval):
		}
	}
}

// execute submits execute(id, bound) and returns the finalized view in which
// the call's effect was read.
func (v *verifier) execute(ctx context.Context, id uint32) (finalizedView, error) {
	executor := v.opts.Validators[0]
	v.opts.logf("executing proposal %d (permissionless; signed by validator %x)", id, executor.Account())
	err := v.submitUntil(ctx, fmt.Sprintf("execute proposal %d", id), executor, encodeGovernanceExecuteCall(id, v.opts.ExecuteWeightBound), func(ctx context.Context) (bool, error) {
		view, err := newFinalizedView(ctx, v.rpc)
		if err != nil {
			return false, err
		}
		_, found, err := view.proposal(ctx, id)
		return !found, err
	})
	if err != nil {
		return finalizedView{}, err
	}
	// The proposal is consumed whatever the call's own result was: the state the
	// call changes, read at ONE finalized head, is the evidence.
	deadline := time.Now().Add(v.opts.StepTimeout)
	for {
		view, err := newFinalizedView(ctx, v.rpc)
		if err != nil {
			return finalizedView{}, err
		}
		ok, err := v.landed(ctx, view)
		if err != nil {
			return finalizedView{}, err
		}
		if ok {
			return view, nil
		}
		// The proposal is already gone at this or an earlier head, so an effect
		// that is still missing means the dispatched call failed (see the
		// Governance.Executed event's result) or the view lags by a block.
		if time.Now().After(deadline) {
			return finalizedView{}, fmt.Errorf("%w: proposal %d was executed but the effect of %s is not in finalized storage at head %d: the dispatched call failed (see the Governance.Executed event's result)", errEffectMissing, id, v.what, view.number)
		}
		select {
		case <-ctx.Done():
			return finalizedView{}, ctx.Err()
		case <-time.After(v.opts.PollInterval):
		}
	}
}

// GovernanceRun is one call to take through governance with the dev
// validators' keys.
type GovernanceRun struct {
	Validators []*Registrar
	Call       []byte
	// What names the call in progress lines and errors.
	What string
	// Landed reports whether the call's effect is in finalized storage at head.
	// Nil when the call's effect is not read back: the proposal being executed
	// is then all that is reported.
	Landed          func(ctx context.Context, head string) (bool, error)
	MaxTimelockWait time.Duration
	Progress        func(format string, args ...any)
}

// RunGovernanceCall proposes run.Call, votes it with the supplied validator
// keys, waits out the timelock and executes it (ADR-049 §1). Only for a dev
// chain: on a real network the validators use their own tooling. The caller
// checks the chain.
func RunGovernanceCall(ctx context.Context, rpc *RPCClient, run GovernanceRun) (uint32, error) {
	if rpc == nil {
		return 0, errors.New("a Substrate RPC client is required")
	}
	if len(run.Validators) == 0 {
		return 0, errors.New("at least one validator signing key is required")
	}
	opts := VerifyProviderOptions{Validators: run.Validators, MaxTimelockWait: run.MaxTimelockWait, Progress: run.Progress}
	opts.applyDefaults()
	v := &verifier{
		rpc:  rpc,
		opts: opts,
		call: run.Call,
		what: run.What,
		landed: func(ctx context.Context, view finalizedView) (bool, error) {
			if run.Landed == nil {
				return true, nil
			}
			return run.Landed(ctx, view.head)
		},
	}
	view, err := newFinalizedView(ctx, rpc)
	if err != nil {
		return 0, err
	}
	id, _, err := v.run(ctx, view)
	return id, err
}

// submitUntil submits call signed by signer and waits for done() to hold in
// FINALIZED storage, resubmitting (bounded) when the effect does not appear in
// StepTimeout or the submission is refused. done() is checked before every
// (re)submission, so an effect that landed late turns the next attempt into a
// no-op instead of a duplicate.
func (v *verifier) submitUntil(ctx context.Context, label string, signer *Registrar, call []byte, done func(context.Context) (bool, error)) error {
	var lastErr error
	for attempt := 1; attempt <= v.opts.MaxSubmitAttempts; attempt++ {
		if ok, err := done(ctx); err != nil {
			return fmt.Errorf("%s: read finalized state: %w", label, err)
		} else if ok {
			return nil
		}
		submission, err := signer.submitPending(ctx, call)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			lastErr = err
			v.opts.logf("%s: attempt %d/%d submission failed: %v", label, attempt, v.opts.MaxSubmitAttempts, err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(v.opts.RetryDelay):
			}
			continue
		}
		v.opts.logf("%s: submitted extrinsic 0x%x (nonce %d)", label, submission.hash, submission.nonce)
		waitCtx, cancel := context.WithTimeout(ctx, v.opts.StepTimeout)
		ok, err := v.awaitSubmission(waitCtx, label, signer, submission, done)
		cancel()
		if ok {
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var failed *dispatchFailure
		if errors.As(err, &failed) {
			// The same call would fail the same way again.
			return fmt.Errorf("%s: %w", label, err)
		}
		if err != nil {
			lastErr = err
		} else {
			lastErr = fmt.Errorf("the effect is not in finalized storage after %s", v.opts.StepTimeout)
		}
		v.opts.logf("%s: attempt %d/%d: %v", label, attempt, v.opts.MaxSubmitAttempts, lastErr)
	}
	return fmt.Errorf("%s: failed after %d submission attempts: %w", label, v.opts.MaxSubmitAttempts, lastErr)
}

// awaitSubmission polls until done holds, ctx ends, or the submission's fate is
// known to be a failure: included in a finalized block with a dispatch error
// (a *dispatchFailure), or never included although the account's finalized
// nonce has passed it (errEvicted). ok=false with a nil error means the wait
// timed out. Failing to read the chain for the fate is not an error: the wait
// goes on.
func (v *verifier) awaitSubmission(ctx context.Context, label string, signer *Registrar, submission pendingSubmission, done func(context.Context) (bool, error)) (bool, error) {
	next := submission.anchor + 1
	var included *inclusionBlock
	for {
		// The nonce is read before the block scan, so the scan covers the head
		// the nonce was read at.
		var used bool
		if included == nil {
			nonce, nonceErr := signer.finalizedAccountNonce(ctx)
			found, scanErr := signer.findFinalized(ctx, &next, submission.hash)
			if scanErr == nil {
				included = found
				used = found == nil && nonceErr == nil && nonce > submission.nonce
				if found != nil {
					v.opts.logf("%s: included in finalized block %d", label, found.number)
				}
			}
		}
		ok, err := done(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return false, nil
			}
			return false, err
		}
		if ok {
			return true, nil
		}
		if included != nil {
			failure, err := signer.dispatchFailureIn(ctx, *included)
			if err == nil && failure != nil {
				return false, failure
			}
		}
		if used {
			return false, errEvicted
		}
		select {
		case <-ctx.Done():
			return false, nil
		case <-time.After(v.opts.PollInterval):
		}
	}
}

// waitUntil polls done until it holds, ctx ends, or done errors with something
// other than a deadline; ok=false with a nil error means the wait timed out.
func (v *verifier) waitUntil(ctx context.Context, done func(context.Context) (bool, error)) (bool, error) {
	for {
		ok, err := done(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return false, nil
			}
			return false, err
		}
		if ok {
			return true, nil
		}
		select {
		case <-ctx.Done():
			return false, nil
		case <-time.After(v.opts.PollInterval):
		}
	}
}

// ParseValidatorSigners loads one Registrar per validator key file (PKCS#8 PEM
// Ed25519, the format cmd/networkvalidator's VALIDATOR_SIGNER_KEY_FILE and the
// dev validators under deployments/local/validators use).
func ParseValidatorSigners(rpc *RPCClient, keyFiles []string) ([]*Registrar, error) {
	signers := make([]*Registrar, 0, len(keyFiles))
	for _, path := range keyFiles {
		signer, err := NewRegistrarFromPKCS8File(rpc, path)
		if err != nil {
			return nil, fmt.Errorf("validator key %s: %w", path, err)
		}
		signers = append(signers, signer)
	}
	return signers, nil
}
