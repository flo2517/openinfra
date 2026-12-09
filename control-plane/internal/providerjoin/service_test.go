package providerjoin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/blockchainbridge"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type memoryRepository struct {
	byBeginID  map[string]Challenge
	byID       map[string]Challenge
	completion map[string]Completion
}

func (r *memoryRepository) ProviderIdentity(_ context.Context, providerID string) (ProviderIdentity, error) {
	for _, completion := range r.completion {
		if completion.ProviderID == providerID {
			return ProviderIdentity{PublicKey: completion.Challenge.PublicKey, Status: completion.Status}, nil
		}
	}
	return ProviderIdentity{}, ErrProviderNotFound
}

func (r *memoryRepository) ActivateProvider(_ context.Context, providerID string, _ ChainFinalization) (Completion, error) {
	for requestID, completion := range r.completion {
		if completion.ProviderID == providerID {
			completion.Status = sharedv1.NodeStatus_NODE_STATUS_ACTIVE
			r.completion[requestID] = completion
			return completion, nil
		}
	}
	return Completion{}, ErrProviderNotFound
}

type memoryRegistrar struct {
	err   error
	calls int
	// fundCalls/fundErr/fundDest/fundAmount track the ADR-046 §2 join-float
	// transfer (CompleteJoin calls FundAccount right after a registration
	// finalizes, behind the JoinFloatPermitted gate): fundErr injects a
	// transfer failure, the rest record what was sent.
	fundCalls  int
	fundErr    error
	fundDest   [ed25519.PublicKeySize]byte
	fundAmount uint64
	// gateCalls/gatePermitted/gateErr model the ADR-044 Amendment 1 rule-5
	// dev-spec gate JoinFloatPermitted: gatePermitted is what the chain
	// answers (tests that fund the float set it), gateErr injects the
	// fail-closed path (an unverifiable chain is never funded).
	gateCalls     int
	gatePermitted bool
	gateErr       error
}

func (r *memoryRegistrar) EnsureActive(_ context.Context, _ [ed25519.PublicKeySize]byte) ([]byte, []byte, uint64, error) {
	r.calls++
	return nil, nil, 1, r.err
}

func (r *memoryRegistrar) FundAccount(_ context.Context, dest [ed25519.PublicKeySize]byte, amount uint64) error {
	r.fundCalls++
	r.fundDest = dest
	r.fundAmount = amount
	return r.fundErr
}

func (r *memoryRegistrar) JoinFloatPermitted(context.Context) (bool, error) {
	r.gateCalls++
	return r.gatePermitted, r.gateErr
}

// memoryValidatorSource stubs blockchainbridge's LatestActiveNetworkValidators
// for the heartbeat-allowlist tests: either returns validators, or fails,
// never both, matching the real RPCClient's single-read behavior.
type memoryValidatorSource struct {
	validators [][32]byte
	err        error
	calls      int
}

func (s *memoryValidatorSource) LatestActiveNetworkValidators(context.Context) ([][32]byte, error) {
	s.calls++
	if s.err != nil {
		return nil, s.err
	}
	return s.validators, nil
}

type memoryHeartbeatStore struct {
	requests map[string][32]byte
	sequence map[string]uint64
}

func newMemoryHeartbeatStore() *memoryHeartbeatStore {
	return &memoryHeartbeatStore{requests: make(map[string][32]byte), sequence: make(map[string]uint64)}
}

func (s *memoryHeartbeatStore) Accept(_ context.Context, providerID, requestID string, sequence uint64, hash [sha256.Size]byte, _ []byte, _ time.Duration) error {
	if existing, ok := s.requests[requestID]; ok {
		if existing == hash {
			return nil
		}
		return ErrConflict
	}
	if sequence <= s.sequence[providerID] {
		return ErrHeartbeatReplay
	}
	s.requests[requestID] = hash
	s.sequence[providerID] = sequence
	return nil
}

func newMemoryRepository() *memoryRepository {
	return &memoryRepository{
		byBeginID:  make(map[string]Challenge),
		byID:       make(map[string]Challenge),
		completion: make(map[string]Completion),
	}
}

func (r *memoryRepository) CreateOrGetChallenge(_ context.Context, candidate Challenge) (Challenge, error) {
	if stored, ok := r.byBeginID[candidate.BeginRequestID]; ok {
		if stored.RequestHash != candidate.RequestHash {
			return Challenge{}, ErrConflict
		}
		return stored, nil
	}
	r.byBeginID[candidate.BeginRequestID] = candidate
	r.byID[candidate.ChallengeID] = candidate
	return candidate, nil
}

func (r *memoryRepository) GetChallenge(_ context.Context, id string) (Challenge, error) {
	challenge, ok := r.byID[id]
	if !ok {
		return Challenge{}, ErrChallengeNotFound
	}
	return challenge, nil
}

func (r *memoryRepository) CompleteJoin(_ context.Context, completion Completion) (Completion, error) {
	if stored, ok := r.completion[completion.RequestID]; ok {
		if stored.Challenge.ChallengeID != completion.Challenge.ChallengeID || stored.RequestHash != completion.RequestHash {
			return Completion{}, ErrConflict
		}
		return stored, nil
	}
	if !completion.RegisteredAt.Before(completion.Challenge.ExpiresAt) {
		return Completion{}, ErrChallengeExpired
	}
	r.completion[completion.RequestID] = completion
	return completion, nil
}

func TestJoinCompletesOnlyWithValidSignature(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	repository := newMemoryRepository()
	registrar := &memoryRegistrar{}
	service := NewService(repository, newMemoryHeartbeatStore(), registrar)
	service.now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

	begin, err := service.BeginJoin(context.Background(), &controlplanev1.BeginJoinRequest{
		RequestId:       uuid.NewString(),
		PublicKey:       publicKey,
		ProtocolVersion: "1",
		AgentVersion:    "0.1.0",
	})
	if err != nil {
		t.Fatalf("begin join: %v", err)
	}
	signature := ed25519.Sign(privateKey, append([]byte(joinDomain), begin.ChallengeNonce...))
	completeRequest := &controlplanev1.CompleteJoinRequest{
		RequestId:          uuid.NewString(),
		ChallengeId:        begin.ChallengeId,
		ChallengeSignature: signature,
		Capabilities:       &sharedv1.ResourceCapability{CpuTotal: 8, RamTotalMb: 16_384},
	}
	completed, err := service.CompleteJoin(context.Background(), completeRequest)
	if err != nil {
		t.Fatalf("complete join: %v", err)
	}
	if completed.Status != sharedv1.NodeStatus_NODE_STATUS_ACTIVE {
		t.Fatalf("status = %s, want ACTIVE", completed.Status)
	}
	if completed.ProviderId == "" {
		t.Fatal("provider ID is empty")
	}
	if registrar.calls != 1 {
		t.Fatalf("registrar calls = %d, want 1", registrar.calls)
	}

	retried, err := service.CompleteJoin(context.Background(), completeRequest)
	if err != nil {
		t.Fatalf("retry complete join: %v", err)
	}
	if retried.ProviderId != completed.ProviderId {
		t.Fatal("idempotent retry returned another provider")
	}
	if registrar.calls != 1 {
		t.Fatalf("idempotent retry resubmitted registration: calls = %d", registrar.calls)
	}
}

// ADR-046 §2 (issue #230, owner directive 2026-12-09): a finalized join
// funds the provider's operational float -- one transfer, from the
// registrar's (bridge) account to the provider's own account, for exactly
// joinFloatAmount. The transfer is non-idempotent on chain, so an idempotent
// join retry must NEVER send it twice.
func TestCompleteJoinFundsTheProvidersOperationalFloat(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	repository := newMemoryRepository()
	registrar := &memoryRegistrar{gatePermitted: true}
	service := NewService(repository, newMemoryHeartbeatStore(), registrar)
	service.now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

	begin, err := service.BeginJoin(context.Background(), &controlplanev1.BeginJoinRequest{
		RequestId:       uuid.NewString(),
		PublicKey:       publicKey,
		ProtocolVersion: "1",
		AgentVersion:    "0.1.0",
	})
	if err != nil {
		t.Fatalf("begin join: %v", err)
	}
	signature := ed25519.Sign(privateKey, append([]byte(joinDomain), begin.ChallengeNonce...))
	completeRequest := &controlplanev1.CompleteJoinRequest{
		RequestId:          uuid.NewString(),
		ChallengeId:        begin.ChallengeId,
		ChallengeSignature: signature,
		Capabilities:       &sharedv1.ResourceCapability{CpuTotal: 8, RamTotalMb: 16_384},
	}
	completed, err := service.CompleteJoin(context.Background(), completeRequest)
	if err != nil {
		t.Fatalf("complete join: %v", err)
	}
	if completed.Status != sharedv1.NodeStatus_NODE_STATUS_ACTIVE {
		t.Fatalf("status = %s, want ACTIVE", completed.Status)
	}
	if registrar.gateCalls != 1 {
		t.Fatalf("gate calls = %d, want exactly 1 (the dev-spec check precedes the transfer)", registrar.gateCalls)
	}
	if registrar.fundCalls != 1 {
		t.Fatalf("fund calls = %d, want exactly 1 (the join float)", registrar.fundCalls)
	}
	var wantDest [ed25519.PublicKeySize]byte
	copy(wantDest[:], publicKey)
	if registrar.fundDest != wantDest {
		t.Fatalf("funded account = %x, want the provider's own account %x", registrar.fundDest, wantDest)
	}
	if registrar.fundAmount != joinFloatAmount {
		t.Fatalf("funded amount = %d, want joinFloatAmount (%d)", registrar.fundAmount, joinFloatAmount)
	}

	// The idempotent retry finds the provider ACTIVE: the registration
	// branch (and with it the float transfer) is skipped entirely.
	retried, err := service.CompleteJoin(context.Background(), completeRequest)
	if err != nil {
		t.Fatalf("retry complete join: %v", err)
	}
	if retried.ProviderId != completed.ProviderId {
		t.Fatal("idempotent retry returned another provider")
	}
	if registrar.fundCalls != 1 {
		t.Fatalf("idempotent retry re-sent the float transfer: fund calls = %d", registrar.fundCalls)
	}
}

// The float transfer is best-effort BY DESIGN: registration already
// finalized and the provider is ACTIVE, so a failed transfer must not fail
// the join (that would desync the Agent from the repository). It is logged
// loudly instead, and the Agent's own below-threshold degraded report
// (ADR-046 §2) announces the consequence.
func TestCompleteJoinSucceedsWhenTheFloatTransferFails(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	registrar := &memoryRegistrar{gatePermitted: true, fundErr: errors.New("chain refused the transfer")}
	service := NewService(newMemoryRepository(), newMemoryHeartbeatStore(), registrar)
	service.now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

	begin, err := service.BeginJoin(context.Background(), &controlplanev1.BeginJoinRequest{
		RequestId:       uuid.NewString(),
		PublicKey:       publicKey,
		ProtocolVersion: "1",
		AgentVersion:    "0.1.0",
	})
	if err != nil {
		t.Fatalf("begin join: %v", err)
	}
	signature := ed25519.Sign(privateKey, append([]byte(joinDomain), begin.ChallengeNonce...))
	completed, err := service.CompleteJoin(context.Background(), &controlplanev1.CompleteJoinRequest{
		RequestId:          uuid.NewString(),
		ChallengeId:        begin.ChallengeId,
		ChallengeSignature: signature,
		Capabilities:       &sharedv1.ResourceCapability{CpuTotal: 8, RamTotalMb: 16_384},
	})
	if err != nil {
		t.Fatalf("complete join must succeed despite the failed float transfer: %v", err)
	}
	if completed.Status != sharedv1.NodeStatus_NODE_STATUS_ACTIVE {
		t.Fatalf("status = %s, want ACTIVE", completed.Status)
	}
	if registrar.fundCalls != 1 {
		t.Fatalf("fund calls = %d, want the one attempted transfer", registrar.fundCalls)
	}
}

// ADR-044 Amendment 1 rule 5 (review B2): on a chain that is NOT one of the
// two dev specs, the join float is skipped -- the Control Plane binary
// never moves funds toward a provider off the dev specs. The join itself
// completes normally (the float is an operational convenience, not a
// registration prerequisite).
func TestCompleteJoinSkipsTheFloatOnANonDevChain(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	registrar := &memoryRegistrar{gatePermitted: false}
	service := NewService(newMemoryRepository(), newMemoryHeartbeatStore(), registrar)
	service.now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

	begin, err := service.BeginJoin(context.Background(), &controlplanev1.BeginJoinRequest{
		RequestId:       uuid.NewString(),
		PublicKey:       publicKey,
		ProtocolVersion: "1",
		AgentVersion:    "0.1.0",
	})
	if err != nil {
		t.Fatalf("begin join: %v", err)
	}
	signature := ed25519.Sign(privateKey, append([]byte(joinDomain), begin.ChallengeNonce...))
	completed, err := service.CompleteJoin(context.Background(), &controlplanev1.CompleteJoinRequest{
		RequestId:          uuid.NewString(),
		ChallengeId:        begin.ChallengeId,
		ChallengeSignature: signature,
		Capabilities:       &sharedv1.ResourceCapability{CpuTotal: 8, RamTotalMb: 16_384},
	})
	if err != nil {
		t.Fatalf("complete join must succeed on a non-dev chain: %v", err)
	}
	if completed.Status != sharedv1.NodeStatus_NODE_STATUS_ACTIVE {
		t.Fatalf("status = %s, want ACTIVE", completed.Status)
	}
	if registrar.gateCalls != 1 {
		t.Fatalf("gate calls = %d, want exactly 1", registrar.gateCalls)
	}
	if registrar.fundCalls != 0 {
		t.Fatalf("fund calls = %d, want 0 (rule 5: no CP funds flow on non-dev chains)", registrar.fundCalls)
	}
}

// The gate is FAIL-CLOSED: when the chain spec cannot be verified (RPC
// error), the float is skipped and the join still completes -- an
// unverifiable chain is never funded, and registration must not be held
// hostage to the gate's own reachability.
func TestCompleteJoinSkipsTheFloatWhenTheGateCannotVerifyTheChain(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	registrar := &memoryRegistrar{gateErr: errors.New("system_chain: chain unreachable")}
	service := NewService(newMemoryRepository(), newMemoryHeartbeatStore(), registrar)
	service.now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

	begin, err := service.BeginJoin(context.Background(), &controlplanev1.BeginJoinRequest{
		RequestId:       uuid.NewString(),
		PublicKey:       publicKey,
		ProtocolVersion: "1",
		AgentVersion:    "0.1.0",
	})
	if err != nil {
		t.Fatalf("begin join: %v", err)
	}
	signature := ed25519.Sign(privateKey, append([]byte(joinDomain), begin.ChallengeNonce...))
	completed, err := service.CompleteJoin(context.Background(), &controlplanev1.CompleteJoinRequest{
		RequestId:          uuid.NewString(),
		ChallengeId:        begin.ChallengeId,
		ChallengeSignature: signature,
		Capabilities:       &sharedv1.ResourceCapability{CpuTotal: 8, RamTotalMb: 16_384},
	})
	if err != nil {
		t.Fatalf("complete join must succeed when the gate cannot verify: %v", err)
	}
	if completed.Status != sharedv1.NodeStatus_NODE_STATUS_ACTIVE {
		t.Fatalf("status = %s, want ACTIVE", completed.Status)
	}
	if registrar.fundCalls != 0 {
		t.Fatalf("fund calls = %d, want 0 (fail-closed: an unverifiable chain is never funded)", registrar.fundCalls)
	}
}

func TestCompleteJoinRejectsInvalidSignature(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	service := NewService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
	begin, err := service.BeginJoin(context.Background(), &controlplanev1.BeginJoinRequest{
		RequestId:       uuid.NewString(),
		PublicKey:       publicKey,
		ProtocolVersion: "1",
		AgentVersion:    "0.1.0",
	})
	if err != nil {
		t.Fatalf("begin join: %v", err)
	}
	_, err = service.CompleteJoin(context.Background(), &controlplanev1.CompleteJoinRequest{
		RequestId:          uuid.NewString(),
		ChallengeId:        begin.ChallengeId,
		ChallengeSignature: make([]byte, ed25519.SignatureSize),
		Capabilities: &sharedv1.ResourceCapability{
			CpuTotal:       1,
			CpuAvailable:   1,
			RamTotalMb:     1024,
			RamAvailableMb: 1024,
		},
	})
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("code = %s, want Unauthenticated", status.Code(err))
	}
}

// newSignedCompleteJoinRequest runs the BeginJoin half of a join and returns
// the correctly signed CompleteJoinRequest, so the CompleteJoin behavior
// tests below focus on the registration path instead of repeating the
// challenge/signature dance.
func newSignedCompleteJoinRequest(t *testing.T, service *Service) (*controlplanev1.CompleteJoinRequest, []byte) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	begin, err := service.BeginJoin(context.Background(), &controlplanev1.BeginJoinRequest{
		RequestId:       uuid.NewString(),
		PublicKey:       publicKey,
		ProtocolVersion: "1",
		AgentVersion:    "0.1.0",
	})
	if err != nil {
		t.Fatalf("begin join: %v", err)
	}
	signature := ed25519.Sign(privateKey, append([]byte(joinDomain), begin.ChallengeNonce...))
	return &controlplanev1.CompleteJoinRequest{
		RequestId:          uuid.NewString(),
		ChallengeId:        begin.ChallengeId,
		ChallengeSignature: signature,
		Capabilities:       &sharedv1.ResourceCapability{CpuTotal: 8, RamTotalMb: 16_384},
	}, publicKey
}

// TestCompleteJoinMapsBondRequiredToFailedPrecondition pins the dev-stack
// fix's user-visible contract: when the on-chain registration cannot proceed
// because ADR-036 §1's self-service bond is missing, CompleteJoin must
// answer with a distinct FailedPrecondition naming the bond -- not the
// generic Unavailable the Agent could only read as "the chain is slow" (the
// misdiagnosis that produced the "Timeout expired" crash loop). The
// provider row must still be persisted: registration is recorded, only
// activation is precondition-blocked, so a later bonded retry converges.
func TestCompleteJoinMapsBondRequiredToFailedPrecondition(t *testing.T) {
	repository := newMemoryRepository()
	registrar := &memoryRegistrar{err: fmt.Errorf("read finalized bond: %w", blockchainbridge.ErrActivationBondRequired)}
	service := NewService(repository, newMemoryHeartbeatStore(), registrar)
	service.now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
	request, _ := newSignedCompleteJoinRequest(t, service)

	_, err := service.CompleteJoin(context.Background(), request)
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("code = %s, want FailedPrecondition (err: %v)", status.Code(err), err)
	}
	if !strings.Contains(err.Error(), "bond") {
		t.Fatalf("error message %q does not name the bond prerequisite", err.Error())
	}
	if len(repository.completion) != 1 {
		t.Fatalf("completion rows = %d, want 1: the registration must be recorded even when activation is bond-blocked", len(repository.completion))
	}
}

// blockingRegistrar stalls until the request context is done, then returns
// ctx.Err() -- the shape of a registration waiting on a finality that never
// arrives (the dev-stack bug's inline half).
type blockingRegistrar struct {
	calls int
}

func (r *blockingRegistrar) EnsureActive(ctx context.Context, _ [ed25519.PublicKeySize]byte) ([]byte, []byte, uint64, error) {
	r.calls++
	<-ctx.Done()
	return nil, nil, 0, ctx.Err()
}

// FundAccount/JoinFloatPermitted satisfy the ProviderRegistrar interface
// (#298's join-float additions, review B1); this test never reaches them --
// EnsureActive stalls until the context is done, so CompleteJoin returns
// before the float branch. The stubs keep the merge ref compiling.
func (r *blockingRegistrar) FundAccount(context.Context, [ed25519.PublicKeySize]byte, uint64) error {
	return nil
}

func (r *blockingRegistrar) JoinFloatPermitted(context.Context) (bool, error) {
	return false, nil
}

// TestCompleteJoinReturnsWithinRequestBoundsWhenRegistrationStalls
// reproduces the owner's reported timeout at the service level: a stalled
// registration must not hang CompleteJoin past the request's own deadline --
// the handler's context reaches the registrar (the wait is cancellable), and
// every attempt after the first still reaches the registrar and leaves its
// trace instead of being silently swallowed (the mutex-parking failure mode
// this fix removes at the blockchainbridge layer).
func TestCompleteJoinReturnsWithinRequestBoundsWhenRegistrationStalls(t *testing.T) {
	repository := newMemoryRepository()
	registrar := &blockingRegistrar{}
	service := NewService(repository, newMemoryHeartbeatStore(), registrar)
	service.now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
	request, _ := newSignedCompleteJoinRequest(t, service)

	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := service.CompleteJoin(ctx, request)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected the stalled registration to fail the join")
	}
	if status.Code(err) != codes.Unavailable {
		t.Fatalf("code = %s, want Unavailable (err: %v)", status.Code(err), err)
	}
	if elapsed > 5*time.Second {
		t.Fatalf("CompleteJoin waited %v on a stalled registration -- the wait must be bounded by the request context", elapsed)
	}
	if registrar.calls != 1 {
		t.Fatalf("registrar calls = %d, want 1", registrar.calls)
	}

	// A later attempt (a new join after the Agent's restart) must reach the
	// registrar again and be recorded -- no attempt may vanish silently.
	second, _ := newSignedCompleteJoinRequest(t, service)
	ctx2, cancel2 := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel2()
	if _, err := service.CompleteJoin(ctx2, second); err == nil {
		t.Fatal("expected the second stalled attempt to fail as well")
	}
	if registrar.calls != 2 {
		t.Fatalf("registrar calls after retry = %d, want 2: a retried join must not be silently dropped", registrar.calls)
	}
	if len(repository.completion) != 2 {
		t.Fatalf("completion rows = %d, want 2: every attempt leaves persisted state", len(repository.completion))
	}
}

func TestBeginJoinValidatesAgentEndpoint(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	service := NewService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
	request := &controlplanev1.BeginJoinRequest{RequestId: uuid.NewString(), PublicKey: publicKey, ProtocolVersion: "1", AgentVersion: "0.1.0", AgentEndpoint: "http://provider-agent:50052"}
	_, err = service.BeginJoin(context.Background(), request)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code = %s, want InvalidArgument", status.Code(err))
	}
	request.AgentEndpoint = "https://provider-agent:50052"
	if _, err := service.BeginJoin(context.Background(), request); err != nil {
		t.Fatalf("valid endpoint rejected: %v", err)
	}
}

func TestHeartbeatAcceptsValidSignatureAndRejectsReplay(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	repository := newMemoryRepository()
	providerDigest := sha256.Sum256(publicKey)
	providerID := fmt.Sprintf("%x", providerDigest)
	repository.completion[uuid.NewString()] = Completion{ProviderID: providerID, Challenge: Challenge{PublicKey: publicKey}, Status: sharedv1.NodeStatus_NODE_STATUS_ACTIVE}
	service := NewService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	now := time.Unix(1_700_000_000, 0).UTC()
	service.now = func() time.Time { return now }
	payload := &controlplanev1.HeartbeatSigningPayload{
		RequestId: uuid.NewString(), ProviderId: providerID, Sequence: 1,
		ObservedAt:   timestamppb.New(now),
		Capabilities: &sharedv1.ResourceCapability{CpuTotal: 8, CpuAvailable: 6, RamTotalMb: 16_384, RamAvailableMb: 12_000},
	}
	payloadBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	request := &controlplanev1.ReportHeartbeatRequest{Payload: payload, Signature: ed25519.Sign(privateKey, append([]byte(heartbeatDomain), payloadBytes...))}
	response, err := service.ReportHeartbeat(context.Background(), request)
	if err != nil {
		t.Fatalf("report heartbeat: %v", err)
	}
	if response.Status != sharedv1.NodeStatus_NODE_STATUS_ACTIVE {
		t.Fatalf("status = %s, want ACTIVE", response.Status)
	}
	request.Payload.RequestId = uuid.NewString()
	payloadBytes, _ = proto.MarshalOptions{Deterministic: true}.Marshal(request.Payload)
	request.Signature = ed25519.Sign(privateKey, append([]byte(heartbeatDomain), payloadBytes...))
	_, err = service.ReportHeartbeat(context.Background(), request)
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("replay code = %s, want FailedPrecondition", status.Code(err))
	}
}

// heartbeatFixture builds a repository, identity, and signed request ready
// to submit via ReportHeartbeat, factored out of
// TestHeartbeatAcceptsValidSignatureAndRejectsReplay so the two
// validator-allowlist tests below don't have to duplicate its signing
// boilerplate.
func heartbeatFixture(t *testing.T) (*memoryRepository, *controlplanev1.ReportHeartbeatRequest, time.Time) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	repository := newMemoryRepository()
	providerDigest := sha256.Sum256(publicKey)
	providerID := fmt.Sprintf("%x", providerDigest)
	repository.completion[uuid.NewString()] = Completion{ProviderID: providerID, Challenge: Challenge{PublicKey: publicKey}, Status: sharedv1.NodeStatus_NODE_STATUS_ACTIVE}
	now := time.Unix(1_700_000_000, 0).UTC()
	payload := &controlplanev1.HeartbeatSigningPayload{
		RequestId: uuid.NewString(), ProviderId: providerID, Sequence: 1,
		ObservedAt:   timestamppb.New(now),
		Capabilities: &sharedv1.ResourceCapability{CpuTotal: 8, CpuAvailable: 6, RamTotalMb: 16_384, RamAvailableMb: 12_000},
	}
	payloadBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	request := &controlplanev1.ReportHeartbeatRequest{Payload: payload, Signature: ed25519.Sign(privateKey, append([]byte(heartbeatDomain), payloadBytes...))}
	return repository, request, now
}

// TestHeartbeatIncludesActiveValidatorSetWhenChainReadSucceeds is ADR-013
// §3's core wire contract: a successful chain read is forwarded verbatim
// as the raw 32-byte Ed25519 keys the Agent will allowlist for mTLS.
func TestHeartbeatIncludesActiveValidatorSetWhenChainReadSucceeds(t *testing.T) {
	repository, request, now := heartbeatFixture(t)
	validatorOne := [32]byte{1, 2, 3}
	validatorTwo := [32]byte{4, 5, 6}
	source := &memoryValidatorSource{validators: [][32]byte{validatorOne, validatorTwo}}
	service := NewService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return now }
	service.SetValidatorSource(source)

	response, err := service.ReportHeartbeat(context.Background(), request)
	if err != nil {
		t.Fatalf("report heartbeat: %v", err)
	}
	if response.Status != sharedv1.NodeStatus_NODE_STATUS_ACTIVE {
		t.Fatalf("status = %s, want ACTIVE", response.Status)
	}
	if len(response.ActiveValidators) != 2 {
		t.Fatalf("active_validators length = %d, want 2", len(response.ActiveValidators))
	}
	if !bytes.Equal(response.ActiveValidators[0], validatorOne[:]) || !bytes.Equal(response.ActiveValidators[1], validatorTwo[:]) {
		t.Fatalf("active_validators = %x, want [%x %x]", response.ActiveValidators, validatorOne, validatorTwo)
	}
	if source.calls != 1 {
		t.Fatalf("chain read calls = %d, want 1", source.calls)
	}
}

// TestHeartbeatSucceedsWithEmptyValidatorsWhenChainReadFails is the
// degraded-mode half of ADR-013 §3's contract: liveness (this RPC's core
// job) must not depend on the chain being reachable, so a chain read
// failure degrades to an empty allowlist rather than failing the whole
// heartbeat -- status/accepted_at/next_heartbeat_seconds are unaffected.
func TestHeartbeatSucceedsWithEmptyValidatorsWhenChainReadFails(t *testing.T) {
	repository, request, now := heartbeatFixture(t)
	source := &memoryValidatorSource{err: errors.New("substrate RPC unavailable")}
	service := NewService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return now }
	service.SetValidatorSource(source)

	response, err := service.ReportHeartbeat(context.Background(), request)
	if err != nil {
		t.Fatalf("report heartbeat: %v", err)
	}
	if response.Status != sharedv1.NodeStatus_NODE_STATUS_ACTIVE {
		t.Fatalf("status = %s, want ACTIVE", response.Status)
	}
	if response.NextHeartbeatSeconds == 0 {
		t.Fatal("next_heartbeat_seconds should still be populated on a degraded chain read")
	}
	if len(response.ActiveValidators) != 0 {
		t.Fatalf("active_validators = %x, want empty", response.ActiveValidators)
	}
	if source.calls != 1 {
		t.Fatalf("chain read calls = %d, want 1", source.calls)
	}
}

// TestHeartbeatSucceedsWithoutValidatorSourceConfigured covers the
// SetValidatorSource-never-called path (e.g. a chain client that failed to
// initialize at startup): heartbeats must keep working exactly as they did
// before this ADR-013 slice existed.
func TestHeartbeatSucceedsWithoutValidatorSourceConfigured(t *testing.T) {
	repository, request, now := heartbeatFixture(t)
	service := NewService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return now }

	response, err := service.ReportHeartbeat(context.Background(), request)
	if err != nil {
		t.Fatalf("report heartbeat: %v", err)
	}
	if response.Status != sharedv1.NodeStatus_NODE_STATUS_ACTIVE {
		t.Fatalf("status = %s, want ACTIVE", response.Status)
	}
	if response.ActiveValidators != nil {
		t.Fatalf("active_validators = %x, want nil", response.ActiveValidators)
	}
}

// --- ADR-028 §4: workload_status validation and reconciliation wiring ---

// memoryWorkloadReconciler records every call ReportHeartbeat makes to it,
// and can be configured to fail (exercising the same fail-open degraded
// mode ValidatorSource's tests above already cover for a different
// optional dependency).
type memoryWorkloadReconciler struct {
	err       error
	calls     int
	providers []string
	statuses  [][]*controlplanev1.WorkloadStatusSummary
}

func (r *memoryWorkloadReconciler) ReconcileWorkloadStatus(_ context.Context, providerID string, statuses []*controlplanev1.WorkloadStatusSummary) error {
	r.calls++
	r.providers = append(r.providers, providerID)
	r.statuses = append(r.statuses, statuses)
	return r.err
}

// workloadStatusHeartbeatFixture is heartbeatFixture plus the given
// workload_status entries, signed fresh (workload_status is part of the
// signed payload, so it must be set before signing -- unlike the
// ValidatorSource tests above, which only need to inspect the response).
func workloadStatusHeartbeatFixture(t *testing.T, statuses []*controlplanev1.WorkloadStatusSummary) (*memoryRepository, *controlplanev1.ReportHeartbeatRequest, time.Time) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	repository := newMemoryRepository()
	providerDigest := sha256.Sum256(publicKey)
	providerID := fmt.Sprintf("%x", providerDigest)
	repository.completion[uuid.NewString()] = Completion{ProviderID: providerID, Challenge: Challenge{PublicKey: publicKey}, Status: sharedv1.NodeStatus_NODE_STATUS_ACTIVE}
	now := time.Unix(1_700_000_000, 0).UTC()
	payload := &controlplanev1.HeartbeatSigningPayload{
		RequestId: uuid.NewString(), ProviderId: providerID, Sequence: 1,
		ObservedAt:     timestamppb.New(now),
		Capabilities:   &sharedv1.ResourceCapability{CpuTotal: 8, CpuAvailable: 6, RamTotalMb: 16_384, RamAvailableMb: 12_000},
		WorkloadStatus: statuses,
	}
	payloadBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	request := &controlplanev1.ReportHeartbeatRequest{Payload: payload, Signature: ed25519.Sign(privateKey, append([]byte(heartbeatDomain), payloadBytes...))}
	return repository, request, now
}

// TestHeartbeatReconcilesWorkloadStatusSynchronously proves ReportHeartbeat
// actually invokes the configured WorkloadReconciler with this heartbeat's
// provider_id and workload_status entries, and that the call completes
// (synchronously, per ADR-028 §4) before the response is returned -- the
// call having already landed by the time ReportHeartbeat returns is
// exactly what "reconciled ... before ReportHeartbeat returns its
// response" means operationally for this test.
func TestHeartbeatReconcilesWorkloadStatusSynchronously(t *testing.T) {
	statuses := []*controlplanev1.WorkloadStatusSummary{
		{WorkloadId: uuid.NewString(), Phase: controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_RUNNING, ContainerId: "container-1"},
	}
	repository, request, now := workloadStatusHeartbeatFixture(t, statuses)
	reconciler := &memoryWorkloadReconciler{}
	service := NewService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return now }
	service.SetWorkloadReconciler(reconciler)

	if _, err := service.ReportHeartbeat(context.Background(), request); err != nil {
		t.Fatalf("report heartbeat: %v", err)
	}
	if reconciler.calls != 1 {
		t.Fatalf("reconciler calls = %d, want 1", reconciler.calls)
	}
	if reconciler.providers[0] != request.Payload.ProviderId {
		t.Fatalf("reconciled provider = %s, want %s", reconciler.providers[0], request.Payload.ProviderId)
	}
	if len(reconciler.statuses[0]) != 1 || reconciler.statuses[0][0].ContainerId != "container-1" {
		t.Fatalf("reconciled statuses = %+v, want the one workload_status entry", reconciler.statuses[0])
	}
}

// TestHeartbeatSucceedsWhenWorkloadReconciliationFails is the degraded-mode
// half: a reconciler failure (e.g. a Postgres error) must not fail the
// heartbeat itself -- the same fail-open posture
// TestHeartbeatSucceedsWithEmptyValidatorsWhenChainReadFails already
// exercises for ValidatorSource.
func TestHeartbeatSucceedsWhenWorkloadReconciliationFails(t *testing.T) {
	statuses := []*controlplanev1.WorkloadStatusSummary{
		{WorkloadId: uuid.NewString(), Phase: controlplanev1.AgentWorkloadPhase_AGENT_WORKLOAD_PHASE_FAILED},
	}
	repository, request, now := workloadStatusHeartbeatFixture(t, statuses)
	reconciler := &memoryWorkloadReconciler{err: errors.New("workload persistence unavailable")}
	service := NewService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return now }
	service.SetWorkloadReconciler(reconciler)

	response, err := service.ReportHeartbeat(context.Background(), request)
	if err != nil {
		t.Fatalf("report heartbeat must succeed despite a reconciliation failure: %v", err)
	}
	if response.Status != sharedv1.NodeStatus_NODE_STATUS_ACTIVE {
		t.Fatalf("status = %s, want ACTIVE", response.Status)
	}
	if reconciler.calls != 1 {
		t.Fatalf("reconciler calls = %d, want 1 (attempted even though it fails)", reconciler.calls)
	}
}

// TestHeartbeatRejectsOversizedWorkloadStatus is the Control-Plane-side
// half of ADR-028 §4's bound: independent of whatever the Agent's own
// max_workloads enforces, a wildly out-of-proportion workload_status
// payload is rejected outright.
func TestHeartbeatRejectsOversizedWorkloadStatus(t *testing.T) {
	repository, request, now := heartbeatFixture(t)
	entries := make([]*controlplanev1.WorkloadStatusSummary, maxWorkloadStatusEntriesPerHeartbeat+1)
	for i := range entries {
		entries[i] = &controlplanev1.WorkloadStatusSummary{WorkloadId: uuid.NewString()}
	}
	request.Payload.WorkloadStatus = entries
	service := NewService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return now }

	_, err := service.ReportHeartbeat(context.Background(), request)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code = %s, want InvalidArgument", status.Code(err))
	}
}

// TestHeartbeatRejectsMalformedWorkloadStatusWorkloadID guards the same
// "malformed entry fails the whole heartbeat up front" contract
// validateWorkloadBandwidth already enforces for its own entries.
func TestHeartbeatRejectsMalformedWorkloadStatusWorkloadID(t *testing.T) {
	repository, request, now := heartbeatFixture(t)
	request.Payload.WorkloadStatus = []*controlplanev1.WorkloadStatusSummary{{WorkloadId: "not-a-uuid"}}
	service := NewService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return now }

	_, err := service.ReportHeartbeat(context.Background(), request)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code = %s, want InvalidArgument", status.Code(err))
	}
}
