package providerjoin

// ADR-050 stage 1: the composite Ed25519 + ML-DSA-65 join challenge,
// dual-accept (legacy Ed25519-only joins are covered by service_test.go).

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/eventlog"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// agentKeys is an upgraded Agent identity: the Ed25519 key the provider id is
// derived from, plus the composite key built on top of it (same Ed25519 half).
type agentKeys struct {
	ed        ed25519.PrivateKey
	composite *compositesig.PrivateKey
}

func newAgentKeys(t *testing.T) agentKeys {
	t.Helper()
	seed := make([]byte, compositesig.SeedSize)
	if _, err := rand.Read(seed); err != nil {
		t.Fatal(err)
	}
	composite, err := compositesig.NewPrivateKey(compositesig.Composite65, seed)
	if err != nil {
		t.Fatal(err)
	}
	return agentKeys{ed: ed25519.NewKeyFromSeed(seed[:ed25519.SeedSize]), composite: composite}
}

func (k agentKeys) identity() []byte { return k.ed.Public().(ed25519.PublicKey) }

func compositeBegin(t *testing.T, service *Service, k agentKeys, compositePub []byte) (*controlplanev1.BeginJoinResponse, error) {
	t.Helper()
	begin, err := service.BeginJoin(context.Background(), &controlplanev1.BeginJoinRequest{
		RequestId:          uuid.NewString(),
		PublicKey:          k.identity(),
		Account:            k.identity(),
		JoinVersion:        2,
		ProtocolVersion:    "1",
		AgentVersion:       "0.1.0",
		CompositePublicKey: compositePub,
	})
	if err == nil {
		beginComposites.Store(begin.ChallengeId, compositePub)
	}
	return begin, err
}

func completeRequest(begin *controlplanev1.BeginJoinResponse, legacy, composite []byte) *controlplanev1.CompleteJoinRequest {
	return &controlplanev1.CompleteJoinRequest{
		RequestId:          uuid.NewString(),
		ChallengeId:        begin.ChallengeId,
		ChallengeSignature: legacy,
		CompositeSignature: composite,
		TlsPublicKey:       joinTLSKey(),
		Capabilities:       &sharedv1.ResourceCapability{CpuTotal: 8, RamTotalMb: 16_384},
	}
}

// signedBytes is the message a join of k signs: the composite key it announced at BeginJoin, no endpoint, no TLS key.
func signedBytes(k agentKeys, begin *controlplanev1.BeginJoinResponse) []byte {
	var compositePub []byte
	if stored, ok := beginComposites.Load(begin.ChallengeId); ok {
		compositePub, _ = stored.([]byte)
	}
	return joinSigned(begin, k.identity(), compositePub, "", joinTLSKey())
}

func newCompositeService() (*Service, *memoryRepository) {
	repository := newMemoryRepository()
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.now = func() time.Time { return time.Unix(1_700_000_000, 0).UTC() }
	return service, repository
}

func TestCompositeJoinCompletesAndRegistersTheCompositeKey(t *testing.T) {
	service, repository := newCompositeService()
	k := newAgentKeys(t)
	begin, err := compositeBegin(t, service, k, k.composite.PublicKey())
	if err != nil {
		t.Fatalf("begin join: %v", err)
	}
	msg := signedBytes(k, begin)
	compositeSig, err := k.composite.Sign(JoinCompositeContext, msg)
	if err != nil {
		t.Fatal(err)
	}
	request := completeRequest(begin, ed25519.Sign(k.ed, msg), compositeSig)
	completed, err := service.CompleteJoin(context.Background(), request)
	if err != nil {
		t.Fatalf("complete join: %v", err)
	}
	identity, err := repository.ProviderIdentity(context.Background(), completed.ProviderId)
	if err != nil {
		t.Fatal(err)
	}
	if string(identity.CompositePublicKey) != string(k.composite.PublicKey()) {
		t.Fatal("the composite public key was not registered with the provider")
	}
	if string(identity.PublicKey) != string(k.identity()) {
		t.Fatal("the Ed25519 identity must stay the provider key")
	}
	// The provider id is still derived from the Ed25519 identity only.
	if digest := sha256.Sum256(k.identity()); completed.ProviderId != hex.EncodeToString(digest[:]) {
		t.Fatal("provider id must stay sha256 of the Ed25519 identity key")
	}
	if retried, err := service.CompleteJoin(context.Background(), request); err != nil || retried.ProviderId != completed.ProviderId {
		t.Fatalf("idempotent retry: %v", err)
	}
}

func TestCompositeJoinRejectsEveryBrokenHalf(t *testing.T) {
	k := newAgentKeys(t)
	other := newAgentKeys(t)
	for name, tc := range map[string]struct {
		mutate func(legacy, composite []byte, msg []byte) ([]byte, []byte)
		want   codes.Code
	}{
		"composite signature missing": {
			func(l, _, _ []byte) ([]byte, []byte) { return l, nil },
			codes.InvalidArgument,
		},
		"corrupt ML-DSA half": {
			func(l, c, _ []byte) ([]byte, []byte) {
				c = append([]byte(nil), c...)
				c[ed25519.SignatureSize+7] ^= 1
				return l, c
			},
			codes.Unauthenticated,
		},
		"corrupt Ed25519 half of the composite": {
			func(l, c, _ []byte) ([]byte, []byte) {
				c = append([]byte(nil), c...)
				c[0] ^= 1
				return l, c
			},
			codes.Unauthenticated,
		},
		"legacy signature invalid": {
			func(_, c, _ []byte) ([]byte, []byte) { return make([]byte, ed25519.SignatureSize), c },
			codes.Unauthenticated,
		},
		"signed under another surface context": {
			func(l, _, m []byte) ([]byte, []byte) {
				c, _ := k.composite.Sign("openinfra/metering/v1", m)
				return l, c
			},
			codes.Unauthenticated,
		},
		"composite signature of another key": {
			func(l, _, m []byte) ([]byte, []byte) {
				c, _ := other.composite.Sign(JoinCompositeContext, m)
				return l, c
			},
			codes.Unauthenticated,
		},
		"stand-alone halves over the raw bytes": {
			func(l, _, m []byte) ([]byte, []byte) {
				return l, append(ed25519.Sign(k.ed, m), make([]byte, compositesig.Composite65.SignatureSize()-ed25519.SignatureSize)...)
			},
			codes.Unauthenticated,
		},
		"wrong composite signature length": {
			func(l, c, _ []byte) ([]byte, []byte) { return l, c[:100] },
			codes.InvalidArgument,
		},
	} {
		t.Run(name, func(t *testing.T) {
			service, _ := newCompositeService()
			begin, err := compositeBegin(t, service, k, k.composite.PublicKey())
			if err != nil {
				t.Fatal(err)
			}
			msg := signedBytes(k, begin)
			compositeSig, _ := k.composite.Sign(JoinCompositeContext, msg)
			legacy, composite := tc.mutate(ed25519.Sign(k.ed, msg), compositeSig, msg)
			_, err = service.CompleteJoin(context.Background(), completeRequest(begin, legacy, composite))
			if status.Code(err) != tc.want {
				t.Fatalf("code = %s (%v), want %s", status.Code(err), err, tc.want)
			}
		})
	}
}

// A composite signature without a composite key announced at BeginJoin is a
// malformed request, not a way to smuggle a key in at CompleteJoin.
func TestCompositeSignatureWithoutAnnouncedKeyIsRejected(t *testing.T) {
	service, _ := newCompositeService()
	k := newAgentKeys(t)
	begin, err := compositeBegin(t, service, k, nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := signedBytes(k, begin)
	compositeSig, _ := k.composite.Sign(JoinCompositeContext, msg)
	_, err = service.CompleteJoin(context.Background(), completeRequest(begin, ed25519.Sign(k.ed, msg), compositeSig))
	if status.Code(err) != codes.InvalidArgument {
		t.Fatalf("code = %s, want InvalidArgument", status.Code(err))
	}
}

func TestBeginJoinValidatesTheCompositePublicKey(t *testing.T) {
	service, _ := newCompositeService()
	k := newAgentKeys(t)
	other := newAgentKeys(t)
	k87, err := compositesig.NewPrivateKey(compositesig.Composite87, k.composite.Seed())
	if err != nil {
		t.Fatal(err)
	}
	for name, composite := range map[string][]byte{
		"truncated":                          k.composite.PublicKey()[:500],
		"ML-DSA-87 is not the Agent set":     k87.PublicKey(),
		"Ed25519 half is another identity":   other.composite.PublicKey(),
		"ed25519-sized, not a composite key": make([]byte, ed25519.PublicKeySize),
	} {
		if _, err := compositeBegin(t, service, k, composite); status.Code(err) != codes.InvalidArgument {
			t.Errorf("%s: code = %s, want InvalidArgument", name, status.Code(err))
		}
	}
}

// Legacy and composite begin requests hash differently, so an idempotent
// retry of BeginJoin cannot silently change whether a composite key is bound.
func TestBeginRequestHashBindsTheCompositeKey(t *testing.T) {
	k := newAgentKeys(t)
	base := &controlplanev1.BeginJoinRequest{PublicKey: k.identity(), Account: k.identity(), JoinVersion: 2, ProtocolVersion: "1", AgentVersion: "0.1.0"}
	legacy := beginRequestHash(base)
	withKey := &controlplanev1.BeginJoinRequest{PublicKey: k.identity(), Account: k.identity(), JoinVersion: 2, ProtocolVersion: "1", AgentVersion: "0.1.0", CompositePublicKey: k.composite.PublicKey()}
	if legacy == beginRequestHash(withKey) {
		t.Fatal("composite key is not bound by the begin request hash")
	}
}

// The context literal is shared with the Rust Agent and pinned by the
// "join-challenge" cross-language vector in compositesig.
func TestJoinCompositeContextLiteral(t *testing.T) {
	if JoinCompositeContext != "openinfra/join/v2" {
		t.Fatalf("JoinCompositeContext = %q; the Agent and the vectors use openinfra/join/v2", JoinCompositeContext)
	}
}

// ADR-050 stage 1: a composite event-log signature crosses the SubscribeEvents
// wire intact.
func TestEntryToEnvelopeCarriesTheCompositeSignature(t *testing.T) {
	entry := eventlog.Entry{CompositeSignature: []byte{1, 2, 3}}
	if got := entryToEnvelope(entry).GetCompositeSignature(); string(got) != string(entry.CompositeSignature) {
		t.Fatalf("composite signature = %v, want %v", got, entry.CompositeSignature)
	}
	if got := entryToEnvelope(eventlog.Entry{}).GetCompositeSignature(); len(got) != 0 {
		t.Fatalf("a legacy entry must carry no composite signature, got %d bytes", len(got))
	}
}
