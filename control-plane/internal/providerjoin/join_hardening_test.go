package providerjoin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/clientaddr"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
)

func joinBegin(t *testing.T, service *Service, publicKey []byte, endpoint string) error {
	t.Helper()
	_, err := service.BeginJoin(context.Background(), &controlplanev1.BeginJoinRequest{
		RequestId:       uuid.NewString(),
		PublicKey:       publicKey,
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
	service := NewService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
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
// deleted. The key itself is not limited (JN1): many callers may ask for one key.
func TestBeginJoinCapsOpenChallengesAndClearsExpired(t *testing.T) {
	repository := newMemoryRepository()
	service := NewService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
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

// The total cap refuses a new key when the table is full of open challenges.
func TestBeginJoinCapsOpenChallengesInTotal(t *testing.T) {
	repository := newMemoryRepository()
	service := NewService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC) }
	for i := 0; i < maxPendingChallenges; i++ {
		if err := joinBegin(t, service, newFreshKey(t), ""); err != nil {
			t.Fatalf("begin %d: %v", i+1, err)
		}
	}
	if err := joinBegin(t, service, newFreshKey(t), ""); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("a new key with the table full: want ResourceExhausted, got %v", err)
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
		RequestId: requestID, PublicKey: publicKey, ProtocolVersion: "1", AgentVersion: "0.1.0",
	})
}

// A caller address may hold at most maxPendingChallengesPerSource open challenges.
func TestBeginJoinCapsOpenChallengesPerSourceAddress(t *testing.T) {
	service := NewService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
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
	service := NewService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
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
	service := NewService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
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
	service := NewService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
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
	service := NewService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
	if err := joinBegin(t, service, newFreshKey(t), "https://10.0.0.5:443"); status.Code(err) != codes.InvalidArgument {
		t.Fatalf("default: a private endpoint must be refused, got %v", err)
	}
	service.SetAllowInternalAgentEndpoints(true)
	if err := joinBegin(t, service, newFreshKey(t), "https://10.0.0.5:443"); err != nil {
		t.Fatalf("enabled: a private endpoint must be accepted: %v", err)
	}
}

// A third party that knows a provider's public key cannot use up the provider's joins: its
// requests from another address do not count against the owner (JN1).
func TestThirdPartyBeginsDoNotBlockTheKeyOwner(t *testing.T) {
	service := NewService(newMemoryRepository(), newMemoryHeartbeatStore(), &memoryRegistrar{})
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
