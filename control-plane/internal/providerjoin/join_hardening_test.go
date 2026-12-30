package providerjoin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/clientaddr"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
)

func joinBegin(t *testing.T, service *Service, publicKey []byte, endpoint string) error {
	t.Helper()
	_, err := service.BeginJoin(context.Background(), &controlplanev1.BeginJoinRequest{
		RequestId:       uuid.NewString(),
		PublicKey:       publicKey,
		Account:         publicKey,
		JoinVersion:     2,
		ProtocolVersion: "1",
		AgentVersion:    "0.1.0",
		AgentEndpoint:   endpoint,
	})
	return err
}

func newFreshKey(t *testing.T) []byte {
	t.Helper()
	publicKey, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return publicKey
}

// an agent endpoint given as an address literal must be public.
func TestAgentEndpointRefusesInternalAddressLiterals(t *testing.T) {
	service := newJoinTestService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
	for _, endpoint := range []string{
		"https://10.0.0.5:443",
		"https://192.168.1.9:443",
		"https://172.16.4.1:443",
		"https://127.0.0.1:443",
		"https://0.0.0.0:443",
		"https://169.254.10.10:443",
		"https://100.64.1.2:443",
		"https://[fd00::1]:443",
		"https://[::1]:443",
	} {
		if err := joinBegin(t, service, newFreshKey(t), endpoint); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: want InvalidArgument, got %v", endpoint, err)
		}
	}
	for _, endpoint := range []string{"https://203.0.113.10:443", "https://[2001:db8::1]:443", "https://agent:50052"} {
		if err := joinBegin(t, service, newFreshKey(t), endpoint); err != nil {
			t.Errorf("%s: a public or named endpoint must be accepted: %v", endpoint, err)
		}
	}
}

// Open challenges expire: after the TTL, the same caller may begin again and the expired ones are
// deleted. The key itself is not limited: many callers may ask for one key.
func TestBeginJoinCapsOpenChallengesAndClearsExpired(t *testing.T) {
	repository := newMemoryRepository()
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	service.now = func() time.Time { return clock }

	key := newFreshKey(t)
	for i := 0; i < 3; i++ {
		if _, err := joinFrom(t, service, fmt.Sprintf("203.0.113.%d:4000", 40+i), nil, key, uuid.NewString()); err != nil {
			t.Fatalf("begin %d for one key from another address: %v", i+1, err)
		}
	}
	clock = clock.Add(defaultChallengeTTL + time.Second)
	if _, err := joinFrom(t, service, "203.0.113.40:4000", nil, key, uuid.NewString()); err != nil {
		t.Fatalf("after the open challenges expired: %v", err)
	}
	total, _, err := repository.CountPendingChallenges(context.Background(), key, clock)
	if err != nil || total != 1 {
		t.Fatalf("after pruning, want 1 open challenge, got total=%d err=%v", total, err)
	}
	if got := len(repository.byID); got != 1 {
		t.Fatalf("expired challenges must be deleted, %d remain", got)
	}
}

// a full table makes room instead of refusing. The newcomer is admitted and the table stays at
// its cap; the evicted challenges belong to the callers that hold the most.
func TestFullTableEvictsFromTheLargestCallerAndAdmitsANewcomer(t *testing.T) {
	repository := newMemoryRepository()
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC) }
	for i := 0; i < maxPendingChallenges/maxPendingChallengesPerSource; i++ {
		for j := 0; j < maxPendingChallengesPerSource; j++ {
			if _, err := joinFrom(t, service, fmt.Sprintf("203.0.113.%d:4000", i+1), nil, newFreshKey(t), uuid.NewString()); err != nil {
				t.Fatalf("filling the table: %v", err)
			}
		}
	}
	if _, err := joinFrom(t, service, "198.51.100.200:4000", nil, newFreshKey(t), uuid.NewString()); err != nil {
		t.Fatalf("a newcomer into a full table must be admitted: %v", err)
	}
	total, _, err := repository.CountPendingChallenges(context.Background(), nil, service.now())
	if err != nil || total != maxPendingChallenges {
		t.Fatalf("the table must stay at its cap: total=%d err=%v", total, err)
	}
}

// A flood from 64 addresses does not push out a real provider that holds one open challenge: the
// flood's largest caller loses its own challenges first. The provider begins, waits, and its
// challenge is still there to complete.
func TestFloodDoesNotEvictARealProviderWithOneChallenge(t *testing.T) {
	repository := newMemoryRepository()
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	clock := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	service.now = func() time.Time { return clock }

	realPublic, realPrivate, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	real, err := joinFrom(t, service, "198.51.100.50:4000", nil, realPublic, uuid.NewString())
	if err != nil {
		t.Fatalf("the provider begins: %v", err)
	}
	clock = clock.Add(2 * time.Second)
	for round := 0; round < 3; round++ {
		for i := 0; i < 64; i++ {
			for j := 0; j < maxPendingChallengesPerSource; j++ {
				_, _ = joinFrom(t, service, fmt.Sprintf("203.0.113.%d:4000", i+1), nil, newFreshKey(t), uuid.NewString())
			}
		}
	}
	// The provider completes its join with the challenge it began before the flood.
	signature := ed25519.Sign(realPrivate, joinSigned(real, realPublic, nil, "", joinTLSKey()))
	if _, err := service.CompleteJoin(context.Background(), &controlplanev1.CompleteJoinRequest{
		RequestId: uuid.NewString(), ChallengeId: real.ChallengeId, ChallengeSignature: signature, TlsPublicKey: joinTLSKey(),
		Capabilities: &sharedv1.ResourceCapability{CpuTotal: 8, RamTotalMb: 16_384},
	}); err != nil {
		t.Fatalf("the provider's join must complete after the flood: %v", err)
	}
}

// joinFrom begins a join as a caller at remote, with forwarded lines in the gRPC metadata.
func joinFrom(t *testing.T, service *Service, remote string, forwarded []string, publicKey []byte, requestID string) (*controlplanev1.BeginJoinResponse, error) {
	t.Helper()
	addr, err := net.ResolveTCPAddr("tcp", remote)
	if err != nil {
		t.Fatal(err)
	}
	ctx := peer.NewContext(context.Background(), &peer.Peer{Addr: addr})
	if len(forwarded) > 0 {
		ctx = metadata.NewIncomingContext(ctx, metadata.MD{"x-forwarded-for": forwarded})
	}
	return service.BeginJoin(ctx, &controlplanev1.BeginJoinRequest{
		RequestId: requestID, PublicKey: publicKey, Account: publicKey, JoinVersion: 2, ProtocolVersion: "1", AgentVersion: "0.1.0",
	})
}

// A caller address may hold at most maxPendingChallengesPerSource open challenges.
func TestBeginJoinCapsOpenChallengesPerSourceAddress(t *testing.T) {
	service := newJoinTestService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC) }
	for i := 0; i < maxPendingChallengesPerSource; i++ {
		if _, err := joinFrom(t, service, "203.0.113.7:4000", nil, newFreshKey(t), uuid.NewString()); err != nil {
			t.Fatalf("begin %d from one address: %v", i+1, err)
		}
	}
	if _, err := joinFrom(t, service, "203.0.113.7:4001", nil, newFreshKey(t), uuid.NewString()); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("one more from the same address: want ResourceExhausted, got %v", err)
	}
	if _, err := joinFrom(t, service, "203.0.113.8:4000", nil, newFreshKey(t), uuid.NewString()); err != nil {
		t.Fatalf("another address must still join: %v", err)
	}
}

// An IPv6 caller is counted by its /64: changing the low bits does not get a new allowance.
func TestBeginJoinCountsIPv6SourcesByPrefix(t *testing.T) {
	service := newJoinTestService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC) }
	for i := 0; i < maxPendingChallengesPerSource; i++ {
		remote := fmt.Sprintf("[2001:db8:1:2::%x]:4000", i+1)
		if _, err := joinFrom(t, service, remote, nil, newFreshKey(t), uuid.NewString()); err != nil {
			t.Fatalf("begin %d from one /64: %v", i+1, err)
		}
	}
	if _, err := joinFrom(t, service, "[2001:db8:1:2::ffff]:4000", nil, newFreshKey(t), uuid.NewString()); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("another address in the same /64: want ResourceExhausted, got %v", err)
	}
	if _, err := joinFrom(t, service, "[2001:db8:1:3::1]:4000", nil, newFreshKey(t), uuid.NewString()); err != nil {
		t.Fatalf("another /64 must still join: %v", err)
	}
}

// The forwarded address counts only behind a trusted proxy; a direct caller cannot pick its own.
func TestBeginJoinReadsTheSourceThroughTheTrustedProxyRule(t *testing.T) {
	trusted, err := clientaddr.Parse("10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	service := newJoinTestService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC) }
	service.SetTrustedProxies(trusted)
	for i := 0; i < maxPendingChallengesPerSource; i++ {
		if _, err := joinFrom(t, service, "10.0.0.1:4000", []string{"198.51.100.9"}, newFreshKey(t), uuid.NewString()); err != nil {
			t.Fatalf("begin %d behind the proxy: %v", i+1, err)
		}
	}
	if _, err := joinFrom(t, service, "10.0.0.1:4001", []string{"198.51.100.9"}, newFreshKey(t), uuid.NewString()); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("the forwarded client is capped: want ResourceExhausted, got %v", err)
	}
	// The same header from a caller that is not a trusted proxy is ignored: the caller is its own address.
	if _, err := joinFrom(t, service, "203.0.113.20:4000", []string{"198.51.100.9"}, newFreshKey(t), uuid.NewString()); err != nil {
		t.Fatalf("an untrusted caller's header must not count against the forwarded client: %v", err)
	}
}

// A repeat of a request that already has a challenge returns it even when the caps are full.
var replayRequestID = uuid.NewString()

// A repeat of a request that already has a challenge returns it even when the source's cap is full.
func TestBeginJoinReplayReturnsTheFirstAnswerWhenFull(t *testing.T) {
	service := newJoinTestService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC) }
	firstKey := newFreshKey(t)
	first, err := joinFrom(t, service, "203.0.113.30:4000", nil, firstKey, replayRequestID)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i < maxPendingChallengesPerSource; i++ {
		if _, err := joinFrom(t, service, "203.0.113.30:4000", nil, newFreshKey(t), uuid.NewString()); err != nil {
			t.Fatalf("filling the source's cap: %v", err)
		}
	}
	if _, err := joinFrom(t, service, "203.0.113.30:4000", nil, newFreshKey(t), uuid.NewString()); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("the source is full: want ResourceExhausted, got %v", err)
	}
	again, err := joinFrom(t, service, "203.0.113.30:4000", nil, firstKey, replayRequestID)
	if err != nil {
		t.Fatalf("a repeat of an earlier request must not be refused: %v", err)
	}
	if again.ChallengeId != first.ChallengeId || !bytes.Equal(again.ChallengeNonce, first.ChallengeNonce) {
		t.Fatal("a repeat must return the first challenge, not a new one")
	}
}

// Private agent endpoints are refused by default and accepted only when the dev stack allows them.
func TestInternalAgentEndpointIsAllowedOnlyWhenEnabled(t *testing.T) {
	service := newJoinTestService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
	if err := joinBegin(t, service, newFreshKey(t), "https://10.0.0.5:443"); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("default: a private endpoint must be refused, got %v", err)
	}
	service.SetAllowInternalAgentEndpoints(true)
	if err := joinBegin(t, service, newFreshKey(t), "https://10.0.0.5:443"); err != nil {
		t.Fatalf("enabled: a private endpoint must be accepted: %v", err)
	}
}

// A third party that knows a provider's public key cannot use up the provider's joins: its
// requests from another address do not count against the owner.
func TestThirdPartyBeginsDoNotBlockTheKeyOwner(t *testing.T) {
	service := newJoinTestService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC) }
	owner := newFreshKey(t)
	for i := 0; i < 5; i++ {
		if _, err := joinFrom(t, service, "203.0.113.9:4000", nil, owner, uuid.NewString()); err != nil && status.Code(err) != codes.ResourceExhausted {
			t.Fatalf("third-party begin %d: %v", i+1, err)
		}
	}
	if _, err := joinFrom(t, service, "198.51.100.7:4000", nil, owner, uuid.NewString()); err != nil {
		t.Fatalf("the owner must still be able to join from its own address: %v", err)
	}
}

// slowCountRepository widens the window between the caller's room check and the stored challenge:
// the count is slow, and the fake repository is not safe for concurrent use, so calls are serialized.
type slowCountRepository struct {
	*memoryRepository
	mu sync.Mutex
}

func (r *slowCountRepository) CountPendingChallenges(ctx context.Context, publicKey []byte, now time.Time) (int, int, error) {
	time.Sleep(5 * time.Millisecond)
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.memoryRepository.CountPendingChallenges(ctx, publicKey, now)
}

func (r *slowCountRepository) CreateOrGetChallenge(ctx context.Context, candidate Challenge) (Challenge, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.memoryRepository.CreateOrGetChallenge(ctx, candidate)
}

func (r *slowCountRepository) PruneExpiredChallenges(ctx context.Context, now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.memoryRepository.PruneExpiredChallenges(ctx, now)
}

func (r *slowCountRepository) ChallengeByBeginRequest(ctx context.Context, requestID string) (Challenge, bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.memoryRepository.ChallengeByBeginRequest(ctx, requestID)
}

func (r *slowCountRepository) DeleteChallenge(ctx context.Context, challengeID string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.memoryRepository.DeleteChallenge(ctx, challengeID)
}

func (r *slowCountRepository) EvictOldestChallenges(ctx context.Context, now time.Time, n int) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.memoryRepository.EvictOldestChallenges(ctx, now, n)
}

// Parallel begins from one address must not pass the per-source cap together: the slot is taken
// under the lock that checks the room, not after a slow count.
func TestParallelBeginsFromOneAddressRespectTheSourceCap(t *testing.T) {
	repo := &slowCountRepository{memoryRepository: newMemoryRepository()}
	service := newJoinTestService(repo, newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC) }
	const attempts = 80
	var wg sync.WaitGroup
	var mu sync.Mutex
	accepted := 0
	for i := 0; i < attempts; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := joinFrom(t, service, "203.0.113.9:4000", nil, newFreshKey(t), uuid.NewString())
			if err == nil {
				mu.Lock()
				accepted++
				mu.Unlock()
			} else if status.Code(err) != codes.ResourceExhausted {
				t.Errorf("begin %d: want success or ResourceExhausted, got %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	if accepted != maxPendingChallengesPerSource {
		t.Fatalf("accepted %d parallel begins from one address, want exactly %d", accepted, maxPendingChallengesPerSource)
	}
}

// JN6: a reservation that is not stored yet is never picked as an eviction victim, because its
// delete would find nothing and the begin would be stored untracked.
func TestUnstoredReservationIsNeverAnEvictionVictim(t *testing.T) {
	service := newJoinTestService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	if !service.reserveSource("203.0.113.20", "reserved-not-stored", now.Add(time.Minute), now) {
		t.Fatal("reservation refused on an empty source")
	}
	if _, id := service.pickVictim(now, ""); id != "" {
		t.Fatalf("an unstored reservation was picked as victim: %q", id)
	}
	service.markStored("203.0.113.20", "reserved-not-stored")
	if _, id := service.pickVictim(now, ""); id != "reserved-not-stored" {
		t.Fatalf("a stored reservation must be evictable, got %q", id)
	}
}
