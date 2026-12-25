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
	certificates          map[string]memoryCertificate
	providerRotations     map[string]uint64
	failRecordCertificate bool
	byBeginID             map[string]Challenge
	byID                  map[string]Challenge
	completion            map[string]Completion
	revoked               map[string]bool
	chainReads            map[string]int
	highestBlock          uint64
}

// memoryCertificate is one recorded serial: its provider and the counter it carries.
type memoryCertificate struct {
	providerID string
	rotations  uint64
}

func (r *memoryRepository) RecordCertificate(_ context.Context, serial, providerID string, rotations uint64, _ time.Time) error {
	if r.failRecordCertificate {
		return errors.New("certificate record store is down")
	}
	if r.certificates == nil {
		r.certificates = map[string]memoryCertificate{}
	}
	if _, exists := r.certificates[serial]; exists {
		return errors.New("certificate serial already recorded")
	}
	r.certificates[serial] = memoryCertificate{providerID: providerID, rotations: rotations}
	return nil
}

func (r *memoryRepository) CertificateRecord(_ context.Context, serial string) (string, uint64, bool, error) {
	record, found := r.certificates[serial]
	return record.providerID, record.rotations, found, nil
}

func (r *memoryRepository) ProviderRotations(_ context.Context, providerID string) (uint64, error) {
	return r.providerRotations[providerID], nil
}

func (r *memoryRepository) RenewCertificateRecord(ctx context.Context, providerID, currentSerial, newSerial string, expiresAt time.Time) error {
	current, rotations, found, _ := r.CertificateRecord(ctx, currentSerial)
	if !found || current != providerID {
		return ErrCertificateNotRecorded
	}
	present, _ := r.ProviderRotations(ctx, providerID)
	if rotations != present {
		return ErrCertificateStale
	}
	return r.RecordCertificate(ctx, newSerial, providerID, rotations, expiresAt)
}

func (r *memoryRepository) ChargeChainRead(_ context.Context, challengeID string, max int) (bool, error) {
	if r.chainReads == nil {
		r.chainReads = map[string]int{}
	}
	if r.chainReads[challengeID] >= max {
		return false, nil
	}
	r.chainReads[challengeID]++
	return true, nil
}

func (r *memoryRepository) HighestKeyBlock(context.Context) (uint64, error) {
	return r.highestBlock, nil
}

func (r *memoryRepository) ProviderIdentity(_ context.Context, providerID string) (ProviderIdentity, error) {
	for _, completion := range r.completion {
		if completion.ProviderID == providerID {
			return ProviderIdentity{PublicKey: completion.Challenge.PublicKey, CompositePublicKey: completion.Challenge.CompositePublicKey, Status: completion.Status}, nil
		}
	}
	return ProviderIdentity{}, ErrProviderNotFound
}

func (r *memoryRepository) JoinRecord(_ context.Context, providerID string) (JoinRecord, error) {
	for _, completion := range r.completion {
		if completion.ProviderID == providerID {
			return JoinRecord{Found: true, PublicKey: completion.Challenge.PublicKey, CompositePublicKey: completion.Challenge.CompositePublicKey, Status: completion.Status}, nil
		}
	}
	return JoinRecord{}, nil
}

func (r *memoryRepository) ActivateProvider(_ context.Context, providerID string, _ ChainFinalization) (Completion, error) {
	if r.revoked[providerID] {
		return Completion{}, ErrProviderRevoked
	}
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
	err        error
	calls      int
	identities [][ed25519.PublicKeySize]byte
}

func (r *memoryRegistrar) EnsureActive(_ context.Context, identity [ed25519.PublicKeySize]byte) ([]byte, []byte, uint64, error) {
	r.calls++
	r.identities = append(r.identities, identity)
	return nil, nil, 1, r.err
}

// memoryValidatorSource stubs blockchainbridge's LatestActiveValidatorKeys
// for the heartbeat-allowlist tests: either returns validators, or fails,
// never both, matching the real RPCClient's single-read behavior.
type memoryValidatorSource struct {
	validators [][32]byte
	err        error
	calls      int
}

func (s *memoryValidatorSource) LatestActiveValidatorKeys(context.Context) ([][32]byte, error) {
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
		byBeginID:         make(map[string]Challenge),
		byID:              make(map[string]Challenge),
		completion:        make(map[string]Completion),
		revoked:           make(map[string]bool),
		certificates:      make(map[string]memoryCertificate),
		providerRotations: make(map[string]uint64),
	}
}

func (r *memoryRepository) PruneExpiredChallenges(_ context.Context, now time.Time) error {
	for id, challenge := range r.byID {
		if challenge.ExpiresAt.Before(now) {
			delete(r.byID, id)
			delete(r.byBeginID, challenge.BeginRequestID)
		}
	}
	return nil
}

func (r *memoryRepository) DeleteChallenge(_ context.Context, challengeID string) (bool, error) {
	challenge, ok := r.byID[challengeID]
	if ok {
		delete(r.byID, challengeID)
		delete(r.byBeginID, challenge.BeginRequestID)
	}
	return ok, nil
}

func (r *memoryRepository) EvictOldestChallenges(_ context.Context, now time.Time, n int) error {
	for ; n > 0; n-- {
		var oldest *Challenge
		for id := range r.byID {
			c := r.byID[id]
			if c.ExpiresAt.Before(now) {
				continue
			}
			if oldest == nil || c.ExpiresAt.Before(oldest.ExpiresAt) {
				cc := c
				oldest = &cc
			}
		}
		if oldest == nil {
			return nil
		}
		delete(r.byID, oldest.ChallengeID)
		delete(r.byBeginID, oldest.BeginRequestID)
	}
	return nil
}

func (r *memoryRepository) CountPendingChallenges(_ context.Context, publicKey []byte, now time.Time) (int, int, error) {
	total, forKey := 0, 0
	for _, challenge := range r.byID {
		if challenge.ExpiresAt.Before(now) {
			continue
		}
		total++
		if bytes.Equal(challenge.PublicKey, publicKey) {
			forKey++
		}
	}
	return total, forKey, nil
}

func (r *memoryRepository) ChallengeByBeginRequest(_ context.Context, requestID string) (Challenge, bool, error) {
	challenge, ok := r.byBeginID[requestID]
	return challenge, ok, nil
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
	if r.revoked[completion.ProviderID] {
		return Completion{}, ErrProviderRevoked
	}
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
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), registrar)
	service.now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }

	begin, err := service.BeginJoin(context.Background(), &controlplanev1.BeginJoinRequest{
		RequestId:       uuid.NewString(),
		PublicKey:       publicKey,
		Account:         publicKey,
		JoinVersion:     2,
		ProtocolVersion: "1",
		AgentVersion:    "0.1.0",
	})
	if err != nil {
		t.Fatalf("begin join: %v", err)
	}
	signature := ed25519.Sign(privateKey, joinSigned(begin, publicKey, nil, "", joinTLSKey()))
	completeRequest := &controlplanev1.CompleteJoinRequest{
		RequestId:          uuid.NewString(),
		ChallengeId:        begin.ChallengeId,
		ChallengeSignature: signature,
		Capabilities:       &sharedv1.ResourceCapability{CpuTotal: 8, RamTotalMb: 16_384},
		TlsPublicKey:       joinTLSKey(),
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

func TestCompleteJoinRejectsInvalidSignature(t *testing.T) {
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	service := newJoinTestService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
	begin, err := service.BeginJoin(context.Background(), &controlplanev1.BeginJoinRequest{
		RequestId:       uuid.NewString(),
		PublicKey:       publicKey,
		Account:         publicKey,
		JoinVersion:     2,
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
		TlsPublicKey:       joinTLSKey(),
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
		Account:         publicKey,
		JoinVersion:     2,
		ProtocolVersion: "1",
		AgentVersion:    "0.1.0",
	})
	if err != nil {
		t.Fatalf("begin join: %v", err)
	}
	signature := ed25519.Sign(privateKey, joinSigned(begin, publicKey, nil, "", joinTLSKey()))
	return &controlplanev1.CompleteJoinRequest{
		RequestId:          uuid.NewString(),
		ChallengeId:        begin.ChallengeId,
		ChallengeSignature: signature,
		Capabilities:       &sharedv1.ResourceCapability{CpuTotal: 8, RamTotalMb: 16_384},
		TlsPublicKey:       joinTLSKey(),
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
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), registrar)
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
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), registrar)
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
	service := newJoinTestService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
	request := &controlplanev1.BeginJoinRequest{RequestId: uuid.NewString(), PublicKey: publicKey, Account: publicKey, JoinVersion: 2, ProtocolVersion: "1", AgentVersion: "0.1.0"}
	for _, endpoint := range []string{"http://provider-agent:50052", "https://provider-agent:0", "https://provider-agent:65536"} {
		request.AgentEndpoint = endpoint
		if _, err := service.BeginJoin(context.Background(), request); status.Code(err) != codes.InvalidArgument {
			t.Fatalf("%s: code = %s, want InvalidArgument", endpoint, status.Code(err))
		}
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
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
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
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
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
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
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
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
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
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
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
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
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
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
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
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return now }

	_, err := service.ReportHeartbeat(context.Background(), request)
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code = %s, want InvalidArgument", status.Code(err))
	}
}

// TestCompleteJoinMapsSelfServiceActivationToFailedPrecondition pins ADR-049
// stage C (issue #401): when the provider is Verified and bonded, only its OWN
// activate() can make it Active, so CompleteJoin answers FailedPrecondition
// naming "own activate" -- the signal agent-cli's join flow matches -- and NOT
// the word "bond", which would send the Agent down the bond branch instead.
func TestCompleteJoinMapsSelfServiceActivationToFailedPrecondition(t *testing.T) {
	repository := newMemoryRepository()
	registrar := &memoryRegistrar{err: fmt.Errorf("provider is bonded: %w", blockchainbridge.ErrActivationSelfService)}
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), registrar)
	service.now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
	request, _ := newSignedCompleteJoinRequest(t, service)

	_, err := service.CompleteJoin(context.Background(), request)
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("code = %s, want FailedPrecondition (err: %v)", status.Code(err), err)
	}
	message := strings.ToLower(status.Convert(err).Message())
	if !strings.Contains(message, "own activate") {
		t.Fatalf("error message %q does not name the provider's own activate", message)
	}
	if strings.Contains(message, "bond") {
		t.Fatalf("error message %q must not contain \"bond\": the Agent would take the bond branch", message)
	}
}

// TestCompleteJoinMapsGovernedVerificationToFailedPrecondition pins ADR-049
// Amendment 3 (issue #337): a Registered provider is verified by the validators
// through a governance proposal, not by the Control Plane. CompleteJoin answers
// FailedPrecondition (a waiting state, not Unavailable) with a message that tells
// the operator the validators must verify the provider -- and that matches none
// of the substrings the Agent uses to pick its next step ("bond", "own activate",
// "own register_provider"), so the Agent never takes a wrong branch on it.
func TestCompleteJoinMapsGovernedVerificationToFailedPrecondition(t *testing.T) {
	repository := newMemoryRepository()
	registrar := &memoryRegistrar{err: fmt.Errorf("provider is Registered: %w", blockchainbridge.ErrVerificationGoverned)}
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), registrar)
	service.now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
	request, _ := newSignedCompleteJoinRequest(t, service)

	_, err := service.CompleteJoin(context.Background(), request)
	if status.Code(err) != codes.FailedPrecondition {
		t.Fatalf("code = %s, want FailedPrecondition (err: %v)", status.Code(err), err)
	}
	message := strings.ToLower(status.Convert(err).Message())
	if !strings.Contains(message, "validators") || !strings.Contains(message, "verify") {
		t.Fatalf("error message %q does not tell the operator the validators must verify the provider", message)
	}
	for _, forbidden := range []string{"bond", "own activate", "own register_provider"} {
		if strings.Contains(message, forbidden) {
			t.Fatalf("error message %q must not contain %q: the Agent matches it to choose its next step", message, forbidden)
		}
	}
	if message != strings.ToLower(WaitingForValidatorVerificationMessage) {
		t.Fatalf("error message %q is not WaitingForValidatorVerificationMessage", message)
	}
}
