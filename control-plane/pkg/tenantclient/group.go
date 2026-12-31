package tenantclient

// The replica-group submission (ADR-038 Amendment 1 and 2, ADR-056 §1): one
// schedule_replica_group call places every replica, each replica gets its own
// lease, and each lease's spec is sealed and delivered as a single workload's
// is. The group's commitment is the tenant's own idempotency key. A group of
// one replica is valid.
//
// The chain does the placement, funding and resource commitment per lease,
// through the same code path as schedule_workload, so a replica's lease is
// funded and committed exactly as a single lease is.

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/hybridkem"
)

// MaxReplicasPerGroup is the on-chain bound on a group's replicas (ADR-038 Amendment 1).
const MaxReplicasPerGroup = blockchainbridge.MaxReplicasPerGroup

// MinGroupSpecVersion is the first runtime with schedule_replica_group
// (runtime lib.rs: spec 35 -> 36 added the call).
const MinGroupSpecVersion = 36

// groupCommitmentDomain separates the group commitment from a spec hash.
const groupCommitmentDomain = "openinfra-replica-group-v1\x00"

var (
	// ErrGroupCallUnavailable: the chain's runtime predates schedule_replica_group.
	ErrGroupCallUnavailable = errors.New("tenantclient: the chain's runtime has no schedule_replica_group call")
	// ErrGroupReplicas: a group names between one and MaxReplicasPerGroup replicas.
	ErrGroupReplicas = errors.New("tenantclient: a replica group takes between 1 and 8 replicas (ADR-038 Amendment 1)")
	// ErrGroupDuplicateSpec: two replicas have the same spec, so the same workload hash.
	ErrGroupDuplicateSpec = errors.New("tenantclient: two replicas have the same spec; give each a distinct salt or workload id")
	// ErrGroupSchedulingDisabled: the chain's on-chain scheduling switch is off, so
	// the call would fail inside the runtime.
	ErrGroupSchedulingDisabled = errors.New("tenantclient: on-chain scheduling is switched off on this chain (OnChainSchedulingEnabled is false); the group call would fail")
	// ErrGroupMismatch: the chain's group record does not name this request's replicas.
	ErrGroupMismatch = errors.New("tenantclient: the chain's group record does not match this request")
	// ErrLeaseEnded reports a replica whose lease has ended: nothing is delivered to it.
	ErrLeaseEnded = errors.New("tenantclient: the lease has ended")
	// ErrGroupOtherTerms reports a group record placed with other terms under
	// the same commitment (its request hash differs from this request's).
	ErrGroupOtherTerms = errors.New("tenantclient: this group was placed with other terms")
)

// GroupSubmitOptions is one replica group's inputs.
type GroupSubmitOptions struct {
	// Replicas holds one spec per replica (their workload ids must differ).
	Replicas []SpecInputs
	// Salts holds one 32-byte hiding salt per replica; generated when empty.
	Salts [][]byte
	// Params carries the shared scheduling arguments (profile, requirements,
	// constraints, duration). SpecHash is ignored; DeliveryLocators apply to
	// every replica.
	Params ScheduleParams
	// WaitTimeout / PollInterval bound the finalized-record wait.
	WaitTimeout  time.Duration
	PollInterval time.Duration
	// NoDeliver seals the envelopes but skips the PUTs.
	NoDeliver bool
	// HTTPClient is the mailbox PUT transport (the default client when nil).
	HTTPClient *http.Client
	// LocatorClients gives a locator its own client (an https mailbox verified against its certificate).
	LocatorClients map[string]*http.Client
}

// GroupReplica is one replica's outcome.
type GroupReplica struct {
	SpecBytes []byte
	SpecHash  [32]byte
	LeaseID   uint64
	Provider  [32]byte
	Envelope  []byte
	Signature []byte
	Locators  []LocatorResult
}

// GroupResult is a placed group: the commitment and one replica per lease.
type GroupResult struct {
	Commitment [32]byte
	Replicas   []GroupReplica
}

// DeliveryComplete reports whether every replica's every locator holds its envelope.
func (r GroupResult) DeliveryComplete() bool {
	for _, replica := range r.Replicas {
		for _, locator := range replica.Locators {
			if !locator.OK() {
				return false
			}
		}
	}
	return true
}

// GroupCommitment is the group's idempotency key: sha256 over a domain tag, the
// replica count and every replica's spec hash, in replica order. ADR-056 §1 names
// the commitment as "the hash of the signed group spec" but gives no formula;
// this is the formula this client uses, and it is the one to confirm.
func GroupCommitment(specHashes [][32]byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(groupCommitmentDomain))
	h.Write([]byte{byte(len(specHashes))})
	for _, hash := range specHashes {
		h.Write(hash[:])
	}
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// SubmitGroup places a replica group and delivers each replica's sealed spec.
// It checks the arguments before any RPC call, refuses clearly when the chain
// lacks the call, signs the call with the tenant's own key, and reports success
// only after the group record is finalized and each lease matches its spec.
// groupPlan is one group request built and checked before anything is signed.
type groupPlan struct {
	result      GroupResult
	specs       [][]byte
	hashes      [][32]byte
	call        []byte
	version     blockchainbridge.RuntimeVersion
	requestHash [32]byte
}

// planGroup builds the request: the replicas, the commitment and the call. It
// reads the chain (call, runtime version) but signs nothing.
func (c *Client) planGroup(ctx context.Context, opts GroupSubmitOptions) (groupPlan, error) {
	var result GroupResult
	n := len(opts.Replicas)
	if n < 1 || n > blockchainbridge.MaxReplicasPerGroup {
		return groupPlan{result: result}, ErrGroupReplicas
	}
	if len(opts.Salts) != 0 && len(opts.Salts) != n {
		return groupPlan{result: result}, fmt.Errorf("tenantclient: %d salts for %d replicas (give one per replica, or none)", len(opts.Salts), n)
	}
	if len(opts.Params.DeliveryLocators) == 0 {
		return groupPlan{result: result}, errors.New("tenantclient: at least one delivery locator is required (ADR-045 §4)")
	}
	if len(opts.Params.DeliveryLocators) > MaxDeliveryLocators {
		return groupPlan{result: result}, ErrTooManyLocators
	}
	for _, locator := range opts.Params.DeliveryLocators {
		if len(locator) > LocatorLen {
			return groupPlan{result: result}, ErrLocatorTooLong
		}
	}

	version, err := c.RuntimeVersion(ctx)
	if err != nil {
		return groupPlan{result: result}, err
	}

	specs := make([][]byte, n)
	hashes := make([][32]byte, n)
	seen := make(map[[32]byte]struct{}, n)
	for i := range opts.Replicas {
		if err := ValidateSpecLimits(opts.Replicas[i]); err != nil {
			return groupPlan{result: result}, fmt.Errorf("replica %d: %w", i, err)
		}
		salt := []byte(nil)
		if len(opts.Salts) != 0 {
			salt = opts.Salts[i]
		} else {
			salt = make([]byte, 32)
			if _, err := rand.Read(salt); err != nil {
				return groupPlan{result: result}, err
			}
		}
		spec, err := BuildSpecBytes(opts.Replicas[i], salt)
		if err != nil {
			return groupPlan{result: result}, fmt.Errorf("replica %d: %w", i, err)
		}
		hash, err := SpecHash(spec)
		if err != nil {
			return groupPlan{result: result}, err
		}
		if _, dup := seen[hash]; dup {
			return groupPlan{result: result}, ErrGroupDuplicateSpec
		}
		seen[hash] = struct{}{}
		specs[i], hashes[i] = spec, hash
	}
	result.Commitment = GroupCommitment(hashes)

	deliveries := make([][][]byte, n)
	for i := range deliveries {
		locators := make([][]byte, 0, len(opts.Params.DeliveryLocators))
		for _, locator := range opts.Params.DeliveryLocators {
			padded := make([]byte, LocatorLen)
			copy(padded, locator)
			locators = append(locators, padded)
		}
		deliveries[i] = locators
	}
	shared := blockchainbridge.ScheduleRequest{
		Profile:          opts.Params.Profile,
		CPUMillicores:    opts.Params.CPUMillicores,
		RAMMB:            opts.Params.RAMMB,
		StorageGB:        opts.Params.StorageGB,
		GPUCount:         opts.Params.GPUCount,
		RequiredZone:     opts.Params.Zone,
		MinReputationBps: opts.Params.MinReputationBps,
		RequiresVM:       opts.Params.RequiresVM,
		DurationBlocks:   opts.Params.DurationBlocks,
	}
	call, err := blockchainbridge.EncodeScheduleReplicaGroupCall(blockchainbridge.ReplicaGroupRequest{
		GroupCommitment:  result.Commitment,
		WorkloadIDHashes: hashes,
		Deliveries:       deliveries,
		Shared:           shared,
	}, blockchainbridge.SpecVersionTenantV2)
	if err != nil {
		return groupPlan{result: result}, err
	}

	return groupPlan{result: result, specs: specs, hashes: hashes, call: call, version: version,
		requestHash: blockchainbridge.ReplicaGroupRequestHash(call)}, nil
}

// SubmitGroup places a replica group: it signs and submits the call once, waits
// for the group record, then delivers each replica's sealed spec. A group that
// is already placed by this request is resumed: it is not signed again.
func SubmitGroup(ctx context.Context, c *Client, opts GroupSubmitOptions) (GroupResult, error) {
	plan, err := c.planGroup(ctx, opts)
	if err != nil {
		return plan.result, err
	}
	// A key rotated in for another account orders for that account (ADR-045 Amendment 12). The group is
	// planned again once the client acts for the account, so the plan is made for it.
	if err := c.ActForItsAccount(ctx); err != nil {
		return plan.result, err
	}
	if plan, err = c.planGroup(ctx, opts); err != nil {
		return plan.result, err
	}
	result, specs, hashes, call, version := plan.result, plan.specs, plan.hashes, plan.call, plan.version
	n := len(opts.Replicas)
	genesis, err := c.signingGenesis(ctx)
	if err != nil {
		return result, err
	}
	placed, err := c.groupRecordMatches(ctx, result.Commitment, plan.requestHash)
	if err != nil {
		return result, err
	}
	var submitted string
	var sinceBlock uint64
	if !placed {
		// Scheduling must be on to place anything; a placed group is resumed without it.
		if err := CheckGroupCall(ctx, c); err != nil {
			return result, err
		}
	}
	// The runtime version is checked on every path: a resume is still encoded and delivered against it.
	if err := c.EnsureVersion(ctx); err != nil {
		return result, err
	}
	if !placed {
		// RequiredGroupBalance is 0 for a size the chain has no fee for, so the balance check would pass
		// and the order would be signed: refuse the size here, before anything is signed.
		if n < 1 || n > len(groupFeesAtSigning) {
			return result, fmt.Errorf("a replica group needs 1 to %d replicas, got %d", len(groupFeesAtSigning), n)
		}
		if err := c.checkOrderBalance(ctx, RequiredGroupBalance(n, len(opts.Params.DeliveryLocators))); err != nil {
			return result, err
		}
		nonce, err := c.AccountNonce(ctx)
		if err != nil {
			return result, err
		}
		sinceBlock, err = blockchainbridge.FinalizedNumber(ctx, c.rpc)
		if err != nil {
			return result, fmt.Errorf("finalized block before submit: %w", err)
		}
		submitted, err = c.SignAndSubmit(ctx, call, nonce, version, genesis)
		if err != nil {
			return result, fmt.Errorf("submit schedule_replica_group: %w", err)
		}
	}

	timeout := opts.WaitTimeout
	if timeout <= 0 {
		timeout = 120 * time.Second
	}
	poll := opts.PollInterval
	if poll <= 0 {
		poll = time.Second
	}
	leases, err := c.waitForScheduledGroup(ctx, result.Commitment, plan.requestHash, hashes, timeout, poll)
	if errors.Is(err, ErrTimedOut) {
		// No record: the call was refused or never included. Say which, by the
		// pallet's error name when the block shows one.
		return result, fmt.Errorf("the group record did not appear: %s (the request was submitted; re-running with the SAME salts is the same request)",
			c.explainSubmission(ctx, submitted, sinceBlock))
	}
	if err != nil {
		return result, fmt.Errorf("wait for the group record: %w (the request was submitted; re-running with the SAME salts is the same request)", err)
	}

	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = http.DefaultClient
	}
	// Every replica is delivered even when one fails: a stopped delivery lets
	// the other leases lapse and their deposits with them. Failures are
	// collected and returned together.
	result.Replicas = make([]GroupReplica, n)
	var failures []error
	for i := range leases {
		replica, err := c.deliverGroupReplica(ctx, leases[i], specs[i], hashes[i], genesis,
			opts.Params.DeliveryLocators, opts.NoDeliver, httpClient, opts.LocatorClients)
		if err != nil {
			failures = append(failures, fmt.Errorf("replica %d (lease %d): %w", i, leases[i], err))
			result.Replicas[i] = GroupReplica{LeaseID: leases[i]}
			continue
		}
		result.Replicas[i] = replica
	}
	if len(failures) > 0 {
		return result, errors.Join(failures...)
	}
	return result, nil
}

// checkLeaseLive refuses a lease that has ended: a completed or expired lease,
// or one whose end the finalized head has passed. A delivery to it would come
// back accepted and would tell the tenant nothing is wrong.
func (c *Client) checkLeaseLive(ctx context.Context, leaseID uint64, lease FinalizedLease) error {
	const leaseStateExpired = 3
	if lease.State == LeaseStateCompleted || lease.State == leaseStateExpired {
		return fmt.Errorf("%w: lease %d is in state %d", ErrLeaseEnded, leaseID, lease.State)
	}
	head, err := blockchainbridge.FinalizedNumber(ctx, c.rpc)
	if err != nil {
		return fmt.Errorf("finalized block for lease %d: %w", leaseID, err)
	}
	if head >= uint64(lease.End) {
		return fmt.Errorf("%w: lease %d ended at block %d, the finalized head is %d", ErrLeaseEnded, leaseID, lease.End, head)
	}
	return nil
}

// explainSubmission reports how the submitted extrinsic fared on chain, from its
// first finalized block after sinceBlock: its pallet error by name when it
// failed, or why no outcome is known yet.
func (c *Client) explainSubmission(ctx context.Context, submitted string, sinceBlock uint64) string {
	raw, err := hex.DecodeString(strings.TrimPrefix(submitted, "0x"))
	if err != nil || len(raw) != 32 {
		return "the node returned an unreadable extrinsic hash " + submitted
	}
	var hash [32]byte
	copy(hash[:], raw)
	octx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	outcome := c.extrinsicOutcome
	if outcome == nil {
		outcome = func(ctx context.Context, hash [32]byte, since uint64) (string, error) {
			return blockchainbridge.ExtrinsicOutcome(ctx, c.rpc, hash, since)
		}
	}
	text, err := outcome(octx, hash, sinceBlock)
	if err != nil {
		return "no finalized outcome for the extrinsic (" + err.Error() + ")"
	}
	return "the extrinsic was " + text
}

// waitForScheduledGroup polls the group record at the finalized head until it
// appears, then checks that it names this request's replicas in order.
func (c *Client) waitForScheduledGroup(
	ctx context.Context,
	commitment [32]byte,
	requestHash [32]byte,
	hashes [][32]byte,
	timeout, poll time.Duration,
) ([]uint64, error) {
	deadline := time.Now().Add(timeout)
	for {
		head, err := c.rpc.FinalizedHead(ctx)
		if err != nil {
			return nil, err
		}
		value, found, err := c.rpc.Storage(ctx,
			blockchainbridge.ScheduledGroupStorageKey(c.Account(), commitment), head)
		if err != nil {
			return nil, err
		}
		if found {
			gotRequest, gotHashes, leases, err := blockchainbridge.DecodeScheduledGroup(value)
			if err != nil {
				return nil, err
			}
			if gotRequest != requestHash {
				// The same commitment was placed by another request (other
				// duration, zone or mailbox): this one was not placed.
				return nil, ErrGroupOtherTerms
			}
			if len(gotHashes) != len(hashes) || len(leases) != len(hashes) {
				return nil, ErrGroupMismatch
			}
			for i := range hashes {
				if gotHashes[i] != hashes[i] {
					return nil, ErrGroupMismatch
				}
			}
			return leases, nil
		}
		if time.Now().After(deadline) {
			return nil, ErrTimedOut
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(poll):
		}
	}
}

// deliverGroupReplica checks one replica's lease against its spec, seals the
// spec to the provider's key, signs it, and PUTs it to the locators (the same
// steps as a single lease in Submit).
func (c *Client) deliverGroupReplica(
	ctx context.Context,
	leaseID uint64,
	specBytes []byte,
	specHash [32]byte,
	genesis [32]byte,
	locators []string,
	noDeliver bool,
	httpClient *http.Client,
	locatorClients map[string]*http.Client,
) (GroupReplica, error) {
	replica := GroupReplica{SpecBytes: specBytes, SpecHash: specHash, LeaseID: leaseID}
	lease, found, err := c.Lease(ctx, leaseID)
	if err != nil {
		return replica, err
	}
	if !found {
		return replica, fmt.Errorf("lease %d does not exist at the finalized head", leaseID)
	}
	if err := c.checkLeaseLive(ctx, leaseID, lease); err != nil {
		return replica, err
	}
	if lease.Consumer != c.Account() {
		return replica, fmt.Errorf("%w: the lease names %x, this client's account is %x",
			ErrConsumerMismatch, lease.Consumer, c.Account())
	}
	if lease.ResourceHash != specHash {
		return replica, fmt.Errorf("%w: lease %d carries %x, this replica committed %x",
			ErrSpecHashMismatch, leaseID, lease.ResourceHash, specHash)
	}
	replica.Provider = lease.Provider

	encryptionKey, found, err := c.EncryptionKey(ctx, lease.Provider)
	if err != nil {
		return replica, err
	}
	if !found {
		return replica, fmt.Errorf("%w: provider %x (lease %d)", ErrNoEncryptionKey, lease.Provider, leaseID)
	}
	publicKey, err := hybridkem.NewPublicKey(encryptionKey)
	if err != nil {
		return replica, fmt.Errorf("the provider's published encryption key is malformed: %w", err)
	}
	info := hybridkem.EnvelopeInfo(genesis, leaseID)
	envelope, err := hybridkem.Seal(publicKey, info, specBytes)
	if err != nil {
		return replica, fmt.Errorf("seal the spec envelope: %w", err)
	}
	replica.Envelope = envelope
	replica.Signature = c.SignEnvelope(genesis, leaseID, envelope)
	if noDeliver {
		return replica, nil
	}
	for _, locator := range locators {
		outcome := LocatorResult{Locator: locator}
		client := httpClient
		if own := locatorClients[locator]; own != nil {
			client = own
		}
		outcome.StatusCode, outcome.Err = PutEnvelope(ctx, client, locator, leaseID, envelope, replica.Signature)
		replica.Locators = append(replica.Locators, outcome)
	}
	return replica, nil
}

// Scheduling deposit, as pallet-scheduling charges it per lease (runtime
// constants SchedulingDeposit = 10 and SchedulingDepositPerHundredBytes = 1, held
// per lease): a fixed part, plus one part per started 100 bytes of the lease's
// delivery argument (its compact count and 128 bytes per locator). A group pays it
// once per replica, through the same code as a single lease.
const (
	SchedulingDepositFixed           = 10
	SchedulingDepositPerHundredBytes = 1
)

// GroupDepositPerReplica is the deposit one replica's lease holds for locators locators.
func GroupDepositPerReplica(locators int) uint64 {
	deliveryBytes := 1 + LocatorLen*locators // compact(count) (one byte below 64) + 128 bytes each
	steps := uint64((deliveryBytes + 99) / 100)
	return SchedulingDepositFixed + SchedulingDepositPerHundredBytes*steps
}

// GroupSpecHashes returns each replica's v2 spec hash, in replica order, the same
// hashes SubmitGroup commits. It touches no chain, so the caller can show the
// commitment before it sends.
func GroupSpecHashes(replicas []SpecInputs, salts [][]byte) ([][32]byte, error) {
	if len(replicas) < 1 || len(replicas) > blockchainbridge.MaxReplicasPerGroup {
		return nil, ErrGroupReplicas
	}
	if len(salts) != len(replicas) {
		return nil, fmt.Errorf("tenantclient: %d salts for %d replicas", len(salts), len(replicas))
	}
	hashes := make([][32]byte, len(replicas))
	seen := make(map[[32]byte]struct{}, len(replicas))
	for i := range replicas {
		if err := ValidateSpecLimits(replicas[i]); err != nil {
			return nil, fmt.Errorf("replica %d: %w", i, err)
		}
		spec, err := BuildSpecBytes(replicas[i], salts[i])
		if err != nil {
			return nil, fmt.Errorf("replica %d: %w", i, err)
		}
		hash, err := SpecHash(spec)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[hash]; dup {
			return nil, ErrGroupDuplicateSpec
		}
		seen[hash] = struct{}{}
		hashes[i] = hash
	}
	return hashes, nil
}

// CheckGroupCall refuses clearly when the chain's runtime has no schedule_replica_group call.
func CheckGroupCall(ctx context.Context, c *Client) error {
	version, err := c.RuntimeVersion(ctx)
	if err != nil {
		return err
	}
	if version.SpecVersion < MinGroupSpecVersion {
		return fmt.Errorf("%w: the chain reports spec %d and the call arrived at spec %d",
			ErrGroupCallUnavailable, version.SpecVersion, MinGroupSpecVersion)
	}
	state, err := blockchainbridge.ReadOnChainSchedulingEnabled(ctx, c.RPC())
	if err != nil {
		return err
	}
	if !state.Enabled {
		return ErrGroupSchedulingDisabled
	}
	return nil
}

// GroupPlaced reports whether this exact request is already on chain under its
// commitment, so a retry can skip the deposit check and the signature and go on
// to delivery. A record under the same commitment with other terms is refused.
func (c *Client) GroupPlaced(ctx context.Context, opts GroupSubmitOptions) (bool, error) {
	plan, err := c.planGroup(ctx, opts)
	if err != nil {
		return false, err
	}
	return c.groupRecordMatches(ctx, plan.result.Commitment, plan.requestHash)
}

// groupRecordMatches reads the group record at the finalized head: found and
// placed with this request's hash is true; found with other terms is refused.
func (c *Client) groupRecordMatches(ctx context.Context, commitment, requestHash [32]byte) (bool, error) {
	head, err := c.rpc.FinalizedHead(ctx)
	if err != nil {
		return false, err
	}
	value, found, err := c.rpc.Storage(ctx, blockchainbridge.ScheduledGroupStorageKey(c.Account(), commitment), head)
	if err != nil || !found {
		return false, err
	}
	gotRequest, _, _, err := blockchainbridge.DecodeScheduledGroup(value)
	if err != nil {
		return false, err
	}
	if gotRequest != requestHash {
		return false, ErrGroupOtherTerms
	}
	return true, nil
}
