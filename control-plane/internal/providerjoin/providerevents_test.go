package providerjoin

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/eventlog"
	"github.com/openinfra/network/internal/pki"
	controlplanev1 "github.com/openinfra/network/protocol/generated/go/controlplane/v1"
	sharedv1 "github.com/openinfra/network/protocol/generated/go/shared/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// identityRepository overrides only ProviderIdentity, so each test controls
// the registered key and status that SubmitProviderEvent checks against.
type identityRepository struct {
	*memoryRepository
	identity ProviderIdentity
	err      error
}

func (r identityRepository) ProviderIdentity(context.Context, string) (ProviderIdentity, error) {
	return r.identity, r.err
}

type recordingSink struct {
	calls    int
	provider string
	entry    eventlog.Entry
	expected [32]byte
	err      error
}

func (s *recordingSink) SubmitProviderSigned(_ context.Context, providerID string, entry eventlog.Entry, expected [32]byte) error {
	s.calls++
	s.provider = providerID
	s.entry = entry
	s.expected = expected
	return s.err
}

func validEnvelope(signer byte) *sharedv1.EventEnvelope {
	signerKey := bytes.Repeat([]byte{signer}, 32)
	return &sharedv1.EventEnvelope{
		EventId:         hex.EncodeToString(bytes.Repeat([]byte{0xee}, 32)),
		EventType:       "RUNNING",
		SubjectType:     string(eventlog.SubjectWorkloadLifecycle),
		SubjectId:       []byte("11111111-1111-1111-1111-111111111111"),
		Sequence:        2,
		PrevEventHash:   bytes.Repeat([]byte{0xab}, 32),
		Payload:         []byte(`{"state":"RUNNING"}`),
		PayloadHash:     bytes.Repeat([]byte{0xcd}, 32),
		ChainAnchor:     &sharedv1.ChainAnchor{LeaseId: 7, BlockHash: bytes.Repeat([]byte{0x11}, 32)},
		SignerPublicKey: signerKey,
		SignatureBytes:  bytes.Repeat([]byte{0x22}, 64),
	}
}

func activeIdentity(key byte) ProviderIdentity {
	return ProviderIdentity{PublicKey: bytes.Repeat([]byte{key}, 32), Status: sharedv1.NodeStatus_NODE_STATUS_ACTIVE}
}

// newProviderEventService wires a CA so the handler can resolve the caller's
// identity from its mTLS certificate. The returned context is authenticated as
// callerID, using a leaf issued by that CA.
func newProviderEventService(t *testing.T, identity ProviderIdentity, lookupErr error, sink ProviderEventSink) (*Service, *pki.CA) {
	t.Helper()
	ca := newFixtureCA(t)
	repository := identityRepository{memoryRepository: newMemoryRepository(), identity: identity, err: lookupErr}
	service := newJoinTestService(repository, newMemoryHeartbeatStore(), &memoryRegistrar{})
	service.SetCertificateAuthority(ca)
	if sink != nil {
		service.SetProviderEventSink(sink)
	}
	return service, ca
}

// authenticatedContext returns a context whose mTLS peer certificate is a
// leaf the CA issued to providerID, the same binding a real Agent presents.
func authenticatedContext(t *testing.T, ca *pki.CA, providerID string) context.Context {
	t.Helper()
	cert, _ := issueTestLeaf(t, ca, providerID, time.Now(), time.Hour)
	return leafPeerContext(cert)
}

func requireCode(t *testing.T, err error, want codes.Code) {
	t.Helper()
	if status.Code(err) != want {
		t.Fatalf("status code = %v (%v), want %v", status.Code(err), err, want)
	}
}

func TestSubmitProviderEventRequiresConfiguredSink(t *testing.T) {
	service, ca := newProviderEventService(t, activeIdentity(1), nil, nil)
	_, err := service.SubmitProviderEvent(authenticatedContext(t, ca, "p"), &controlplanev1.SubmitProviderEventRequest{ProviderId: "p", Envelope: validEnvelope(1)})
	requireCode(t, err, codes.Unavailable)
}

func TestSubmitProviderEventRequiresAuthenticatedCertificate(t *testing.T) {
	sink := &recordingSink{}
	service, _ := newProviderEventService(t, activeIdentity(1), nil, sink)
	// No peer certificate at all: the body's provider_id must not be enough.
	_, err := service.SubmitProviderEvent(context.Background(), &controlplanev1.SubmitProviderEventRequest{ProviderId: "provider-a", Envelope: validEnvelope(1)})
	requireCode(t, err, codes.Unauthenticated)
	if sink.calls != 0 {
		t.Fatalf("sink was called without a client certificate")
	}
}

func TestSubmitProviderEventRefusesBodyNamingAnotherProvider(t *testing.T) {
	sink := &recordingSink{}
	service, ca := newProviderEventService(t, activeIdentity(1), nil, sink)
	// The certificate is provider-a's. The body names provider-b, so refuse
	// even though provider-b is a real, active provider.
	ctx := authenticatedContext(t, ca, "provider-a")
	_, err := service.SubmitProviderEvent(ctx, &controlplanev1.SubmitProviderEventRequest{ProviderId: "provider-b", Envelope: validEnvelope(1)})
	requireCode(t, err, codes.Unauthenticated)
	if sink.calls != 0 {
		t.Fatalf("sink was called for a body that names a different provider")
	}
}

func TestSubmitProviderEventRequiresChainVerifiedCertificate(t *testing.T) {
	sink := &recordingSink{}
	service, _ := newProviderEventService(t, activeIdentity(1), nil, sink)
	// A self-signed certificate that the CA did not issue must not count.
	_, err := service.SubmitProviderEvent(leafPeerContext(selfSignedCertificate(t, "provider-a")), &controlplanev1.SubmitProviderEventRequest{ProviderId: "provider-a", Envelope: validEnvelope(1)})
	requireCode(t, err, codes.Unauthenticated)
	if sink.calls != 0 {
		t.Fatalf("sink was called for an unverified certificate")
	}
}

func TestSubmitProviderEventUsesRegisteredKeyNotEnvelopeKey(t *testing.T) {
	sink := &recordingSink{}
	service, ca := newProviderEventService(t, activeIdentity(1), nil, sink)
	// The envelope claims a different signer. The Control Plane must still
	// check against the registered key, so the sink gets the registry key.
	response, err := service.SubmitProviderEvent(authenticatedContext(t, ca, "provider-a"), &controlplanev1.SubmitProviderEventRequest{ProviderId: "provider-a", Envelope: validEnvelope(9)})
	if err != nil {
		t.Fatalf("SubmitProviderEvent() error = %v", err)
	}
	if sink.calls != 1 || sink.provider != "provider-a" {
		t.Fatalf("sink calls = %d provider = %q, want one call for provider-a", sink.calls, sink.provider)
	}
	if sink.expected != [32]byte(bytes.Repeat([]byte{1}, 32)) {
		t.Fatalf("expected signer = %x, want the registered key", sink.expected)
	}
	if sink.entry.SignerPublicKey != [32]byte(bytes.Repeat([]byte{9}, 32)) {
		t.Fatalf("entry signer not carried through to the sink for verification")
	}
	if response.GetEventId() != hex.EncodeToString(bytes.Repeat([]byte{0xee}, 32)) {
		t.Fatalf("event_id = %s", response.GetEventId())
	}
	if sink.entry.ChainAnchor == nil || sink.entry.ChainAnchor.LeaseID != 7 {
		t.Fatalf("chain anchor not carried through: %+v", sink.entry.ChainAnchor)
	}
}

func TestSubmitProviderEventRejectsUnknownOrInactiveProvider(t *testing.T) {
	sink := &recordingSink{}
	service, ca := newProviderEventService(t, ProviderIdentity{}, ErrProviderNotFound, sink)
	_, err := service.SubmitProviderEvent(authenticatedContext(t, ca, "missing"), &controlplanev1.SubmitProviderEventRequest{ProviderId: "missing", Envelope: validEnvelope(1)})
	requireCode(t, err, codes.NotFound)

	inactive := ProviderIdentity{PublicKey: bytes.Repeat([]byte{1}, 32), Status: sharedv1.NodeStatus_NODE_STATUS_PENDING}
	service, ca = newProviderEventService(t, inactive, nil, sink)
	_, err = service.SubmitProviderEvent(authenticatedContext(t, ca, "pending"), &controlplanev1.SubmitProviderEventRequest{ProviderId: "pending", Envelope: validEnvelope(1)})
	requireCode(t, err, codes.FailedPrecondition)
	if sink.calls != 0 {
		t.Fatalf("sink was called %d times for a provider that is not active", sink.calls)
	}
}

func TestSubmitProviderEventRejectsMalformedEnvelope(t *testing.T) {
	cases := map[string]func(*sharedv1.EventEnvelope){
		"bad event_id hex":    func(e *sharedv1.EventEnvelope) { e.EventId = "zz" },
		"short prev hash":     func(e *sharedv1.EventEnvelope) { e.PrevEventHash = []byte{1, 2} },
		"short signature":     func(e *sharedv1.EventEnvelope) { e.SignatureBytes = []byte{1} },
		"sequence zero":       func(e *sharedv1.EventEnvelope) { e.Sequence = 0 },
		"empty subject id":    func(e *sharedv1.EventEnvelope) { e.SubjectId = nil },
		"long subject id":     func(e *sharedv1.EventEnvelope) { e.SubjectId = bytes.Repeat([]byte("s"), 257) },
		"long event type":     func(e *sharedv1.EventEnvelope) { e.EventType = strings.Repeat("e", 65) },
		"short anchor block":  func(e *sharedv1.EventEnvelope) { e.ChainAnchor.BlockHash = []byte{1} },
		"short signer pubkey": func(e *sharedv1.EventEnvelope) { e.SignerPublicKey = []byte{1} },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			sink := &recordingSink{}
			service, ca := newProviderEventService(t, activeIdentity(1), nil, sink)
			envelope := validEnvelope(1)
			mutate(envelope)
			_, err := service.SubmitProviderEvent(authenticatedContext(t, ca, "p"), &controlplanev1.SubmitProviderEventRequest{ProviderId: "p", Envelope: envelope})
			requireCode(t, err, codes.InvalidArgument)
			if sink.calls != 0 {
				t.Fatalf("sink was called for a malformed envelope")
			}
		})
	}
}

func TestSubmitProviderEventMapsRejectionToFailedPrecondition(t *testing.T) {
	sink := &recordingSink{err: &eventlog.ErrRejected{Reason: errors.New("sequence is not the next expected value")}}
	service, ca := newProviderEventService(t, activeIdentity(1), nil, sink)
	_, err := service.SubmitProviderEvent(authenticatedContext(t, ca, "p"), &controlplanev1.SubmitProviderEventRequest{ProviderId: "p", Envelope: validEnvelope(1)})
	requireCode(t, err, codes.FailedPrecondition)
}

func TestSubmitProviderEventSurfacesStorageFailureAsInternal(t *testing.T) {
	sink := &recordingSink{err: errors.New("connection reset")}
	service, ca := newProviderEventService(t, activeIdentity(1), nil, sink)
	_, err := service.SubmitProviderEvent(authenticatedContext(t, ca, "p"), &controlplanev1.SubmitProviderEventRequest{ProviderId: "p", Envelope: validEnvelope(1)})
	requireCode(t, err, codes.Internal)
}

// selfSignedCertificate is a bootstrap-style certificate: the subject names
// providerID, but no CA signed it, so the handler must not trust it.
func selfSignedCertificate(t *testing.T, providerID string) *x509.Certificate {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: providerID},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, priv)
	if err != nil {
		t.Fatalf("create self-signed certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse self-signed certificate: %v", err)
	}
	return cert
}

// vectorEntry is the fixed entry the Go and Rust encoders both check
// (provider-agent/crates/agent-core/src/eventlog.rs). Changing any input
// here breaks the cross-language vector on purpose.
func vectorEntry(t *testing.T) eventlog.Entry {
	t.Helper()
	seed := bytes.Repeat([]byte{0x42}, ed25519.SeedSize)
	private := ed25519.NewKeyFromSeed(seed)
	signer := vectorSigner{private: private}
	anchor := &eventlog.ChainAnchor{LeaseID: 7, BlockHash: [32]byte(bytes.Repeat([]byte{0x11}, 32))}
	return eventlog.Sign(signer, eventlog.SubjectWorkloadLifecycle, []byte("11111111-1111-1111-1111-111111111111"), 2, [32]byte(bytes.Repeat([]byte{0xab}, 32)), "RUNNING", []byte(`{"state":"RUNNING"}`), anchor)
}

type vectorSigner struct{ private ed25519.PrivateKey }

func (s vectorSigner) PublicKey() [32]byte {
	var key [32]byte
	copy(key[:], s.private.Public().(ed25519.PublicKey))
	return key
}

func (s vectorSigner) Sign(payload []byte) [64]byte {
	var signature [64]byte
	copy(signature[:], ed25519.Sign(s.private, payload))
	return signature
}

// TestProviderSignedEntryRoundTripsThroughEnvelope checks that an entry
// signed the way an Agent signs it survives the wire form, and still
// verifies after decoding.
func TestProviderSignedEntryRoundTripsThroughEnvelope(t *testing.T) {
	entry := vectorEntry(t)
	if err := eventlog.VerifyEntry(entry); err != nil {
		t.Fatalf("freshly signed entry does not verify: %v", err)
	}
	decoded, err := envelopeToEntry(entryToEnvelope(entry))
	if err != nil {
		t.Fatalf("envelopeToEntry() error = %v", err)
	}
	if err := eventlog.VerifyEntry(decoded); err != nil {
		t.Fatalf("decoded entry does not verify: %v", err)
	}
	if decoded.EventID != entry.EventID || decoded.Signature != entry.Signature || decoded.SignerPublicKey != entry.SignerPublicKey {
		t.Fatalf("round trip changed identity fields")
	}
	if decoded.ChainAnchor == nil || *decoded.ChainAnchor != *entry.ChainAnchor {
		t.Fatalf("round trip changed chain anchor: %+v", decoded.ChainAnchor)
	}
	// Pinned cross-language vector. The Rust signer must reproduce these.
	const wantEventID = "ea40a1685c57337eed004edb91aece726f78714c595bd962f7cf68be47bb9be3"
	const wantSignature = "23ede6c70d7673ba6f1cb673e1dfbfd0b32514da41d05423f6f0710f5d3995917cbd4686d4c4f5e36f9ff40e4b4e6553fb6592bc543c752ac14dd54d8bbb0e05"
	if got := hex.EncodeToString(entry.EventID[:]); got != wantEventID {
		t.Fatalf("event_id = %s, want %s", got, wantEventID)
	}
	if got := hex.EncodeToString(entry.Signature[:]); got != wantSignature {
		t.Fatalf("signature = %s, want %s", got, wantSignature)
	}
}

func TestSubmitProviderEventMapsAnchorCheckOutageToUnavailable(t *testing.T) {
	sink := &recordingSink{err: eventlog.ErrAnchorCheckUnavailable}
	service, ca := newProviderEventService(t, activeIdentity(1), nil, sink)
	_, err := service.SubmitProviderEvent(authenticatedContext(t, ca, "p"), &controlplanev1.SubmitProviderEventRequest{ProviderId: "p", Envelope: validEnvelope(1)})
	requireCode(t, err, codes.Unavailable)
}

type fakeHeadSource struct {
	entry eventlog.Entry
	found bool
	err   error
	calls int
}

func (f *fakeHeadSource) LatestEntry(_ context.Context, _ eventlog.SubjectType, _ []byte) (eventlog.Entry, bool, error) {
	f.calls++
	return f.entry, f.found, f.err
}

func headRequest(providerID string, subjectID string) *controlplanev1.GetProviderSubjectHeadRequest {
	return &controlplanev1.GetProviderSubjectHeadRequest{
		ProviderId:  providerID,
		SubjectType: string(eventlog.SubjectProviderAttested),
		SubjectId:   []byte(subjectID),
	}
}

func TestGetProviderSubjectHeadRequiresAuthenticatedCertificate(t *testing.T) {
	service, _ := newProviderEventService(t, activeIdentity(1), nil, nil)
	service.SetProviderHeadSource(&fakeHeadSource{})
	_, err := service.GetProviderSubjectHead(context.Background(), headRequest("provider-a", "provider-a:w1"))
	requireCode(t, err, codes.Unauthenticated)
}

func TestGetProviderSubjectHeadRefusesAnotherProvidersChain(t *testing.T) {
	service, ca := newProviderEventService(t, activeIdentity(1), nil, nil)
	source := &fakeHeadSource{found: true}
	service.SetProviderHeadSource(source)
	_, err := service.GetProviderSubjectHead(authenticatedContext(t, ca, "provider-a"), headRequest("provider-a", "provider-b:w1"))
	requireCode(t, err, codes.PermissionDenied)
	if source.calls != 0 {
		t.Fatalf("the store was read %d times for another provider's chain, want 0", source.calls)
	}
}

func TestGetProviderSubjectHeadRefusesAnotherProviderNamedInTheBody(t *testing.T) {
	service, ca := newProviderEventService(t, activeIdentity(1), nil, nil)
	service.SetProviderHeadSource(&fakeHeadSource{found: true})
	_, err := service.GetProviderSubjectHead(authenticatedContext(t, ca, "provider-a"), headRequest("provider-b", "provider-b:w1"))
	requireCode(t, err, codes.Unauthenticated)
}

func TestGetProviderSubjectHeadRefusesOtherSubjectTypes(t *testing.T) {
	service, ca := newProviderEventService(t, activeIdentity(1), nil, nil)
	service.SetProviderHeadSource(&fakeHeadSource{found: true})
	request := headRequest("provider-a", "provider-a:w1")
	request.SubjectType = string(eventlog.SubjectWorkloadLifecycle)
	_, err := service.GetProviderSubjectHead(authenticatedContext(t, ca, "provider-a"), request)
	requireCode(t, err, codes.InvalidArgument)
}

func TestGetProviderSubjectHeadReturnsTheOwnStoredHead(t *testing.T) {
	service, ca := newProviderEventService(t, activeIdentity(1), nil, nil)
	stored := eventlog.Entry{
		EventID:     [32]byte{0x01},
		SubjectType: eventlog.SubjectProviderAttested,
		SubjectID:   []byte("provider-a:w1"),
		Sequence:    7,
		EventType:   "RUNNING",
		Payload:     []byte(`{"state":"RUNNING"}`),
	}
	service.SetProviderHeadSource(&fakeHeadSource{entry: stored, found: true})
	response, err := service.GetProviderSubjectHead(authenticatedContext(t, ca, "provider-a"), headRequest("provider-a", "provider-a:w1"))
	if err != nil {
		t.Fatalf("GetProviderSubjectHead() = %v", err)
	}
	if !response.GetFound() || response.GetEnvelope().GetSequence() != 7 {
		t.Fatalf("response = %+v, want the stored head at sequence 7", response)
	}
	if response.GetEnvelope().GetEventId() != hex.EncodeToString(stored.EventID[:]) {
		t.Fatalf("event id = %s, want the stored event id", response.GetEnvelope().GetEventId())
	}
}

func TestGetProviderSubjectHeadAnswersNotFoundForAnEmptyChain(t *testing.T) {
	service, ca := newProviderEventService(t, activeIdentity(1), nil, nil)
	service.SetProviderHeadSource(&fakeHeadSource{found: false})
	response, err := service.GetProviderSubjectHead(authenticatedContext(t, ca, "provider-a"), headRequest("provider-a", "provider-a:w1"))
	if err != nil {
		t.Fatalf("GetProviderSubjectHead() = %v", err)
	}
	if response.GetFound() || response.GetEnvelope() != nil {
		t.Fatalf("response = %+v, want not found and no envelope", response)
	}
}

func TestGetProviderSubjectHeadRequiresTheSource(t *testing.T) {
	service, ca := newProviderEventService(t, activeIdentity(1), nil, nil)
	_, err := service.GetProviderSubjectHead(authenticatedContext(t, ca, "provider-a"), headRequest("provider-a", "provider-a:w1"))
	requireCode(t, err, codes.Unavailable)
}
