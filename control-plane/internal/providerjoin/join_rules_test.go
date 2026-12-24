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
	"github.com/openinfra/network/internal/pki"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

// hookRegistrar runs a callback in the middle of a chain registration.
type hookRegistrar struct{ during func() }

func (r hookRegistrar) EnsureActive(context.Context, [ed25519.PublicKeySize]byte) ([]byte, []byte, uint64, error) {
	r.during()
	return nil, nil, 1, nil
}

type joinClock struct{ now time.Time }

func newCertificateJoinService(t *testing.T, registrar ProviderRegistrar) (*Service, *memoryRepository, *joinClock) {
	t.Helper()
	repository := newMemoryRepository()
	clock := &joinClock{now: time.Now().UTC()}
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), registrar)
	service.now = func() time.Time { return clock.now }
	service.SetCertificateAuthority(newFixtureCA(t))
	return service, repository, clock
}

func providerIDOf(publicKey []byte) string {
	return fmt.Sprintf("%x", sha256.Sum256(publicKey))
}

func TestCompleteJoinKeepsARevokedStatus(t *testing.T) {
	service, repository, _ := newCertificateJoinService(t, &memoryRegistrar{})
	sign, publicKey := newJoinSigner(t, service)
	request := sign(mustEd25519Public(t))
	repository.revoked[providerIDOf(publicKey)] = true

	response, err := service.CompleteJoin(context.Background(), request)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("code = %s (%v), want PermissionDenied", status.Code(err), err)
	}
	if response != nil {
		t.Fatal("a revoked provider got a response")
	}
}

func TestCompleteJoinKeepsARevocationMadeDuringRegistration(t *testing.T) {
	var revoke func()
	service, repository, _ := newCertificateJoinService(t, hookRegistrar{during: func() { revoke() }})
	sign, publicKey := newJoinSigner(t, service)
	request := sign(mustEd25519Public(t))
	revoke = func() { repository.revoked[providerIDOf(publicKey)] = true }

	response, err := service.CompleteJoin(context.Background(), request)
	if status.Code(err) != codes.PermissionDenied {
		t.Fatalf("code = %s (%v), want PermissionDenied", status.Code(err), err)
	}
	if response != nil {
		t.Fatal("a revoked provider got a response")
	}
}

func TestCompleteJoinRetryWithinTheChallengeReturnsACertificate(t *testing.T) {
	service, _, clock := newCertificateJoinService(t, &memoryRegistrar{})
	sign, _ := newJoinSigner(t, service)
	request := sign(mustEd25519Public(t))
	if _, err := service.CompleteJoin(context.Background(), request); err != nil {
		t.Fatalf("complete join: %v", err)
	}

	clock.now = clock.now.Add(defaultChallengeTTL - time.Second)
	retried, err := service.CompleteJoin(context.Background(), request)
	if err != nil {
		t.Fatalf("retry: %v", err)
	}
	if retried.CertificatePem == "" {
		t.Fatal("the retry of a lost response got no certificate")
	}
}

func TestCompleteJoinRetryAfterTheChallengeExpiredIssuesNoCertificate(t *testing.T) {
	service, _, clock := newCertificateJoinService(t, &memoryRegistrar{})
	sign, _ := newJoinSigner(t, service)
	request := sign(mustEd25519Public(t))
	if _, err := service.CompleteJoin(context.Background(), request); err != nil {
		t.Fatalf("complete join: %v", err)
	}

	for _, elapsed := range []time.Duration{defaultChallengeTTL, 30 * 24 * time.Hour} {
		start := clock.now
		clock.now = start.Add(elapsed)
		response, err := service.CompleteJoin(context.Background(), request)
		clock.now = start
		if status.Code(err) != codes.DeadlineExceeded || response != nil {
			t.Fatalf("after %s: code = %s (%v), want DeadlineExceeded and no response", elapsed, status.Code(err), err)
		}
	}
}

// The expiry applies to when the request arrived, not to when registration
// finished.
func TestCompleteJoinIssuesACertificateWhenRegistrationOutlastsTheChallenge(t *testing.T) {
	var advance func()
	service, _, clock := newCertificateJoinService(t, hookRegistrar{during: func() { advance() }})
	advance = func() { clock.now = clock.now.Add(2 * defaultChallengeTTL) }
	sign, _ := newJoinSigner(t, service)
	request := sign(mustEd25519Public(t))

	response, err := service.CompleteJoin(context.Background(), request)
	if err != nil {
		t.Fatalf("complete join: %v", err)
	}
	if response.CertificatePem == "" {
		t.Fatal("expected a certificate")
	}
}

func TestCompleteJoinRetryMustCarryTheSameTLSKey(t *testing.T) {
	for name, change := range map[string]struct{ first, second []byte }{
		"another key": {mustEd25519Public(t), mustEd25519Public(t)},
		"added key":   {nil, mustEd25519Public(t)},
		"removed key": {mustEd25519Public(t), nil},
	} {
		t.Run(name, func(t *testing.T) {
			service, _, _ := newCertificateJoinService(t, &memoryRegistrar{})
			sign, _ := newJoinSigner(t, service)
			request := sign(change.first)
			if _, err := service.CompleteJoin(context.Background(), request); err != nil {
				t.Fatalf("complete join: %v", err)
			}
			request = sign(change.second)
			response, err := service.CompleteJoin(context.Background(), request)
			if status.Code(err) != codes.AlreadyExists || response != nil {
				t.Fatalf("code = %s (%v), want AlreadyExists and no response", status.Code(err), err)
			}
		})
	}
}

// The TLS key is part of every complete request hash, an empty one included (formats §3): a retry with another TLS key is
// a different request.
func TestCompleteRequestHashAlwaysBindsTheTLSKey(t *testing.T) {
	request := &controlplanev1.CompleteJoinRequest{ChallengeId: "c", ChallengeSignature: []byte("s")}
	base := sha256.Sum256([]byte("c\x00s\x00caps"))
	want := sha256.Sum256(append([]byte(completeTLSKeyDomain), base[:]...))
	if got := completeRequestHash(request, []byte("caps")); got != want {
		t.Fatalf("hash = %x, want %x", got, want)
	}
}

func TestHeartbeatMustMatchTheCertificateIdentity(t *testing.T) {
	ca := newFixtureCA(t)
	_, otherKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherID := providerIDOf(otherKey.Public().(ed25519.PublicKey))

	for name, test := range map[string]struct {
		commonName func(sender string) string
		want       codes.Code
	}{
		"own certificate":                  {func(sender string) string { return sender }, codes.OK},
		"operator-provisioned certificate": {func(string) string { return "provider-agent-dev" }, codes.OK},
		"another provider's certificate":   {func(string) string { return otherID }, codes.Unauthenticated},
	} {
		t.Run(name, func(t *testing.T) {
			repository, request, now := heartbeatFixture(t)
			service := newJoinTestService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
			service.now = func() time.Time { return now }
			service.SetCertificateAuthority(ca)
			leaf, _ := issueTestLeaf(t, ca, test.commonName(request.Payload.ProviderId), time.Now().UTC(), pki.DefaultLeafTTL)

			_, err := service.ReportHeartbeat(leafPeerContext(leaf), proto.Clone(request).(*controlplanev1.ReportHeartbeatRequest))
			if status.Code(err) != test.want {
				t.Fatalf("code = %s (%v), want %s", status.Code(err), err, test.want)
			}
		})
	}
}

func TestReconcileOnceLeavesARevokedProviderInactive(t *testing.T) {
	repository, providerID, publicKey, _ := providerFixture(sharedv1.NodeStatus_NODE_STATUS_REVOKED)
	repository.revoked[providerID] = true
	repository.completion[uuid.NewString()] = Completion{
		ProviderID: providerID, Challenge: Challenge{PublicKey: publicKey}, Status: sharedv1.NodeStatus_NODE_STATUS_REVOKED,
	}
	store := newFakeChainStore()
	store.addReady(providerID, publicKey)
	NewReconciler(store, repository, &memoryRegistrar{}, ReconcilerConfig{}).ReconcileOnce(context.Background())

	identity, err := repository.ProviderIdentity(context.Background(), providerID)
	if err != nil {
		t.Fatal(err)
	}
	if identity.Status != sharedv1.NodeStatus_NODE_STATUS_REVOKED {
		t.Fatalf("status = %s, want REVOKED", identity.Status)
	}
}

// newJoinSigner begins one join for a fresh identity and returns a signer of its CompleteJoinRequest for any TLS key,
// with one request id, so a test can vary the TLS key of the same join.
func newJoinSigner(t *testing.T, service *Service) (func(tls []byte) *controlplanev1.CompleteJoinRequest, []byte) {
	t.Helper()
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	begin, err := service.BeginJoin(context.Background(), &controlplanev1.BeginJoinRequest{
		RequestId: uuid.NewString(), PublicKey: publicKey, Account: publicKey, JoinVersion: 2, ProtocolVersion: "1", AgentVersion: "0.1.0",
	})
	if err != nil {
		t.Fatalf("begin join: %v", err)
	}
	requestID := uuid.NewString()
	sign := func(tls []byte) *controlplanev1.CompleteJoinRequest {
		return &controlplanev1.CompleteJoinRequest{
			RequestId:          requestID,
			ChallengeId:        begin.ChallengeId,
			ChallengeSignature: ed25519.Sign(privateKey, joinSigned(begin, publicKey, nil, "", tls)),
			Capabilities:       &sharedv1.ResourceCapability{CpuTotal: 8, RamTotalMb: 16_384},
			TlsPublicKey:       tls,
		}
	}
	return sign, publicKey
}
