package providerjoin

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"testing"
	"time"

	"github.com/google/uuid"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

// rotatingRepository is the memory repository with a key in force the test controls: the account stays the
// provider's joined key, and the key in force is what the stored state currently says (ADR-045 Amendment 9 §1).
type rotatingRepository struct {
	*memoryRepository
	account    []byte
	keyInForce []byte
}

func (r *rotatingRepository) ProviderIdentity(ctx context.Context, providerID string) (ProviderIdentity, error) {
	identity, err := r.memoryRepository.ProviderIdentity(ctx, providerID)
	if err != nil {
		return ProviderIdentity{}, err
	}
	identity.Account = r.account
	identity.PublicKey = r.keyInForce
	return identity, nil
}

// chainRefresher models the one chain read a refused signature causes: the read stores the rotation the chain holds.
type chainRefresher struct {
	repository *rotatingRepository
	chainKey   []byte
	reads      int
}

func (c *chainRefresher) Refresh(_ context.Context, _ [32]byte) (bool, error) {
	c.reads++
	c.repository.keyInForce = c.chainKey
	return true, nil
}

func signedHeartbeat(private ed25519.PrivateKey, providerID string, sequence uint64, now time.Time) (*controlplanev1.ReportHeartbeatRequest, error) {
	payload := &controlplanev1.HeartbeatSigningPayload{
		RequestId: uuid.NewString(), ProviderId: providerID, Sequence: sequence,
		ObservedAt:   timestamppb.New(now),
		Capabilities: &sharedv1.ResourceCapability{CpuTotal: 8, CpuAvailable: 6, RamTotalMb: 16_384, RamAvailableMb: 12_000},
	}
	payloadBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(payload)
	if err != nil {
		return nil, err
	}
	return &controlplanev1.ReportHeartbeatRequest{Payload: payload, Signature: ed25519.Sign(private, append([]byte(heartbeatDomain), payloadBytes...))}, nil
}

// TestASignatureByTheReplacedKeyIsRefusedAfterARotation is RA39: the Control Plane stores the key in force, the chain
// rotates it, and the new key's heartbeat causes one chain read and is accepted. After that the replaced key is
// refused, even though the Control Plane still holds the provider's account.
func TestASignatureByTheReplacedKeyIsRefusedAfterARotation(t *testing.T) {
	oldPublic, oldPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	newPublic, newPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	base := newMemoryRepository()
	digest := sha256.Sum256(oldPublic)
	providerID := fmt.Sprintf("%x", digest)
	base.completion[uuid.NewString()] = Completion{ProviderID: providerID, Challenge: Challenge{PublicKey: oldPublic}, Status: sharedv1.NodeStatus_NODE_STATUS_ACTIVE}
	repository := &rotatingRepository{memoryRepository: base, account: oldPublic, keyInForce: oldPublic}
	refresher := &chainRefresher{repository: repository, chainKey: newPublic}
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.SetKeyRefresher(refresher)
	now := time.Unix(1_700_000_000, 0).UTC()
	service.now = func() time.Time { return now }

	fresh, err := signedHeartbeat(newPrivate, providerID, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ReportHeartbeat(context.Background(), fresh); err != nil {
		t.Fatalf("the new key's heartbeat after one chain read: %v", err)
	}
	if refresher.reads != 1 {
		t.Fatalf("chain reads for the new key = %d, want 1", refresher.reads)
	}

	replaced, err := signedHeartbeat(oldPrivate, providerID, 2, now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.ReportHeartbeat(context.Background(), replaced)
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("the replaced key's heartbeat code = %s, want Unauthenticated", status.Code(err))
	}
}

// TestASignatureByAKeyTheChainDoesNotHoldIsRefusedAfterOneRead: the chain holds the stored key, so the one read
// changes nothing and the signature is refused.
func TestASignatureByAKeyTheChainDoesNotHoldIsRefusedAfterOneRead(t *testing.T) {
	storedPublic, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, strangerPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	base := newMemoryRepository()
	digest := sha256.Sum256(storedPublic)
	providerID := fmt.Sprintf("%x", digest)
	base.completion[uuid.NewString()] = Completion{ProviderID: providerID, Challenge: Challenge{PublicKey: storedPublic}, Status: sharedv1.NodeStatus_NODE_STATUS_ACTIVE}
	repository := &rotatingRepository{memoryRepository: base, account: storedPublic, keyInForce: storedPublic}
	refresher := &chainRefresher{repository: repository, chainKey: storedPublic}
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.SetKeyRefresher(refresher)
	now := time.Unix(1_700_000_000, 0).UTC()
	service.now = func() time.Time { return now }

	request, err := signedHeartbeat(strangerPrivate, providerID, 1, now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = service.ReportHeartbeat(context.Background(), request)
	if status.Code(err) != codes.Unauthenticated {
		t.Fatalf("code = %s, want Unauthenticated", status.Code(err))
	}
	if refresher.reads != 1 {
		t.Fatalf("chain reads = %d, want exactly one before the refusal", refresher.reads)
	}
}
