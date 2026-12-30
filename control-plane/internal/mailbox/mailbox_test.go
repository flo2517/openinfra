package mailbox

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	schnorrkel "github.com/ChainSafe/go-schnorrkel"
)

// --- the test consumer: a fixed Ed25519 wallet key ---------------------------
//
// The signature helpers below build the wire shape INDEPENDENTLY of
// internal/envelopesig (the formula is written out here, byte for byte from
// ADR-045 Amendment 1's table): the mailbox tests then exercise the whole
// verification path (mailbox -> envelopesig.Verify -> walletlogin.
// VerifySignature) against a second implementation of the message, so a
// wrong argument order or a drifted digest in the production path fails a
// test instead of verifying against itself. envelopesig's own tests pin the
// formula against the committed external vector.

var testSeed = [32]byte{
	0x74, 0x65, 0x6e, 0x61, 0x6e, 0x74, 0x2d, 0x73, // "tenant-s"
	0x65, 0x64, 0x2d, 0x66, 0x6f, 0x72, 0x2d, 0x74, // "ed-for-t"
	0x65, 0x73, 0x74, 0x2d, 0x6b, 0x65, 0x79, 0x2d, // "est-key-"
	0x30, 0x30, 0x30, 0x30, 0x2d, 0x64, 0x6f, 0x2d, // "0000-do-" (test data only, never a real wallet)
}

func testKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(testSeed[:])
}

func testConsumerAccount() [32]byte {
	var account [32]byte
	copy(account[:], testKey().Public().(ed25519.PublicKey))
	return account
}

// testGenesis is the fake chain's genesis hash.
var testGenesis = [32]byte{
	0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
	0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
	0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
	0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa, 0xaa,
}

// consumerSignature builds the Amendment 1 wire signature (scheme tag 0 ++
// 64 bytes) over sha256("openinfra-envelope-signature-v1\0" || genesis ||
// lease_id LE u64 || sha256(envelope)) -- the formula written out from the
// ADR, deliberately not calling internal/envelopesig (see above).
func consumerSignature(key ed25519.PrivateKey, genesis [32]byte, leaseID uint64, envelope []byte) []byte {
	inner := sha256.Sum256(envelope)
	h := sha256.New()
	h.Write([]byte("openinfra-envelope-signature-v1\x00"))
	h.Write(genesis[:])
	h.Write(binary.LittleEndian.AppendUint64(nil, leaseID))
	h.Write(inner[:])
	signature := ed25519.Sign(key, h.Sum(nil))
	wire := make([]byte, 0, 65)
	wire = append(wire, 0) // MultiSignature::Ed25519
	return append(wire, signature...)
}

// sr25519ConsumerSignature is the Sr25519 counterpart (scheme tag 1):
// Substrate's standard signing context over the same digest -- the
// construction walletlogin's sr25519.go verifies against (the mailbox
// verifies through it).
func sr25519ConsumerSignature(secret *schnorrkel.SecretKey, genesis [32]byte, leaseID uint64, envelope []byte) []byte {
	inner := sha256.Sum256(envelope)
	h := sha256.New()
	h.Write([]byte("openinfra-envelope-signature-v1\x00"))
	h.Write(genesis[:])
	h.Write(binary.LittleEndian.AppendUint64(nil, leaseID))
	h.Write(inner[:])
	transcript := schnorrkel.NewSigningContext([]byte("substrate"), h.Sum(nil))
	signature, err := secret.Sign(transcript)
	if err != nil {
		panic(err)
	}
	encoded := signature.Encode()
	wire := make([]byte, 0, 65)
	wire = append(wire, 1) // MultiSignature::Sr25519
	return append(wire, encoded[:]...)
}

// --- the fake chain validator ------------------------------------------------

// fakeValidator is the ChainValidator double: scripted per-lease facts.
type fakeValidator struct {
	mu         sync.Mutex
	states     map[uint64]byte
	ends       map[uint64]uint32
	consumers  map[uint64][32]byte
	exists     map[uint64]bool
	confirmed  map[uint64]bool
	failReads  bool
	stateReads int
	genesis    [32]byte
	head       uint64
	// keysInForce is the key that signs for an account after a change of key (ADR-045 Amendment 12); an
	// account absent from it signs for itself.
	keysInForce map[[32]byte][32]byte
	// keyReadFails scripts a failed read of the key in force, with the lease read still good.
	keyReadFails bool
}

func (v *fakeValidator) setKeyInForce(account, key [32]byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.keysInForce == nil {
		v.keysInForce = map[[32]byte][32]byte{}
	}
	v.keysInForce[account] = key
}

func (v *fakeValidator) LeaseSigner(ctx context.Context, leaseID uint64) (LeaseFacts, bool, [32]byte, error) {
	if v.keyReadFails {
		return LeaseFacts{}, false, [32]byte{}, ErrChainUnavailable
	}
	facts, exists, err := v.Lease(ctx, leaseID)
	if err != nil || !exists {
		return facts, exists, [32]byte{}, err
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	key, ok := v.keysInForce[facts.Consumer]
	if !ok {
		key = facts.Consumer
	}
	return facts, exists, key, nil
}

// FinalizedBlock returns the scripted finalized head (the test moves it with setHead).
func (v *fakeValidator) FinalizedBlock(context.Context) (uint64, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.failReads {
		return 0, ErrChainUnavailable
	}
	return v.head, nil
}

func (v *fakeValidator) setHead(h uint64) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.head = h
}

func newFakeValidator() *fakeValidator {
	return &fakeValidator{
		states:    map[uint64]byte{},
		ends:      map[uint64]uint32{},
		consumers: map[uint64][32]byte{},
		exists:    map[uint64]bool{},
		confirmed: map[uint64]bool{},
		genesis:   testGenesis,
	}
}

// withLease scripts a lease whose consumer is the default test consumer.
// setEnd scripts a lease's end block (bytes 100..104 of its record on chain).
func (v *fakeValidator) setEnd(leaseID uint64, end uint32) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.ends[leaseID] = end
}

func (v *fakeValidator) withLease(leaseID uint64, state byte, confirmed bool) {
	v.withLeaseAndConsumer(leaseID, state, confirmed, testConsumerAccount())
}

// withLeaseAndConsumer scripts a lease with an explicit consumer (the
// non-consumer signature tests name a different one).
func (v *fakeValidator) withLeaseAndConsumer(leaseID uint64, state byte, confirmed bool, consumer [32]byte) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.exists[leaseID] = true
	v.states[leaseID] = state
	v.consumers[leaseID] = consumer
	v.confirmed[leaseID] = confirmed
	v.ends[leaseID] = ^uint32(0)
}

// withEnd scripts the lease's end block (the lease is past it from that block on).
func (v *fakeValidator) withEnd(leaseID uint64, end uint32) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.ends[leaseID] = end
}

func (v *fakeValidator) Lease(_ context.Context, leaseID uint64) (LeaseFacts, bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.stateReads++
	if v.failReads {
		return LeaseFacts{}, false, ErrChainUnavailable
	}
	state, ok := v.states[leaseID]
	return LeaseFacts{State: state, Consumer: v.consumers[leaseID], End: v.ends[leaseID]}, v.exists[leaseID] && ok, nil
}

func (v *fakeValidator) Confirmed(_ context.Context, leaseID uint64) (bool, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.failReads {
		return false, ErrChainUnavailable
	}
	return v.confirmed[leaseID], nil
}

func (v *fakeValidator) Genesis(context.Context) ([32]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.failReads {
		return [32]byte{}, ErrChainUnavailable
	}
	return v.genesis, nil
}

type recordingLogger struct {
	mu    sync.Mutex
	warns []string
	infos []string
}

func (l *recordingLogger) Warn(msg string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.warns = append(l.warns, msg)
}

func (l *recordingLogger) Info(msg string, args ...any) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.infos = append(l.infos, msg)
}

func testServer(t *testing.T) (*Server, *fakeValidator, *Store, *recordingLogger) {
	t.Helper()
	store := NewStore(16)
	validator := newFakeValidator()
	log := &recordingLogger{}
	server := NewServer(store, validator, log)
	for _, configure := range []func(int, int) error{server.ConfigureLayers, server.ConfigureLogGrants} {
		if err := configure(defaultLayersLeases, defaultLayersPerConsumer); err != nil {
			t.Fatal(err)
		}
	}
	return server, validator, store, log
}

// put is the signed PUT: the default test consumer signs the body for the
// lease (the acceptance path's happy input). Tests that exercise a refusal
// name their own signature (putWithSignature) or send none (putUnsigned).
func put(server *Server, leaseID uint64, body []byte) *httptest.ResponseRecorder {
	return putWithSignature(server, leaseID, body, consumerSignature(testKey(), testGenesis, leaseID, body))
}

func putWithSignature(server *Server, leaseID uint64, body, signature []byte) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodPut, fmt.Sprintf("/envelopes/%d", leaseID), strings.NewReader(string(body)))
	if signature != nil {
		request.Header.Set(SignatureHeader, hex.EncodeToString(signature))
	}
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	return recorder
}

// putUnsigned sends the PUT with no signature header at all.
func putUnsigned(server *Server, leaseID uint64, body []byte) *httptest.ResponseRecorder {
	return putWithSignature(server, leaseID, body, nil)
}

func get(server *Server, leaseID uint64) *httptest.ResponseRecorder {
	request := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/envelopes/%d", leaseID), nil)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	return recorder
}

func validEnvelope() []byte {
	// The smallest well-formed shape: enc(1120) + tag(16). The content is
	// opaque to the mailbox (it never opens it) -- the bytes are the point.
	body := make([]byte, MinEnvelopeBytes)
	for i := range body {
		body[i] = byte(i % 251)
	}
	return body
}

// --- ADR-045 Amendment 1's tests (the eight, then the adversarial rows) ------

func TestPutWithoutSignatureIsRefused(t *testing.T) {
	// Amendment test 1: PutEnvelope without a signature is refused (the
	// squatting gap's door: first-write-wins from anyone became
	// consumer-signed only).
	server, validator, store, _ := testServer(t)
	validator.withLease(42, LeaseStateCreated, false)

	recorder := putUnsigned(server, 42, validEnvelope())
	if recorder.Code != http.StatusBadRequest {
		t.Fatalf("unsigned put: got %d, want 400", recorder.Code)
	}
	if !strings.Contains(recorder.Body.String(), ErrMissingSignature.Error()) {
		t.Fatalf("the refusal must name the missing signature, got %q", recorder.Body.String())
	}
	if store.Len() != 0 {
		t.Fatal("an unsigned PUT must not be held")
	}

	// A malformed signature is refused the same way (not hex, wrong length):
	// every shape error is a named 400, never a guess.
	envelope := validEnvelope()
	for name, header := range map[string]string{
		"not hex":            "zz" + strings.Repeat("00", 65),
		"64 bytes (no tag)":  hex.EncodeToString(make([]byte, 64)),
		"66 bytes":           hex.EncodeToString(make([]byte, 66)),
		"empty header":       "",
		"unknown scheme 2":   hex.EncodeToString(append([]byte{2}, make([]byte, 64)...)),
		"unknown scheme 200": hex.EncodeToString(append([]byte{200}, make([]byte, 64)...)),
	} {
		request := httptest.NewRequest(http.MethodPut, "/envelopes/42", strings.NewReader(string(envelope)))
		if header != "" {
			request.Header.Set(SignatureHeader, header)
		}
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, request)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d, want 400", name, recorder.Code)
		}
	}
	if store.Len() != 0 {
		t.Fatal("a malformed signature must not be held")
	}
}

func TestPutSignedByNonConsumerIsRefused(t *testing.T) {
	// Amendment test 2: a signature by a NON-consumer is refused. The lease
	// names testConsumerAccount; the PUT is signed by a different key.
	server, validator, store, _ := testServer(t)
	validator.withLease(42, LeaseStateActive, false)

	var otherSeed [32]byte
	otherSeed[0] = 0x99
	otherSignature := consumerSignature(ed25519.NewKeyFromSeed(otherSeed[:]), testGenesis, 42, validEnvelope())
	if recorder := putWithSignature(server, 42, validEnvelope(), otherSignature); recorder.Code != http.StatusForbidden {
		t.Fatalf("non-consumer signature: got %d, want 403", recorder.Code)
	}
	if store.Len() != 0 {
		t.Fatal("a non-consumer's PUT must not be held")
	}
}

func TestPutWithValidConsumerSignatureIsAccepted(t *testing.T) {
	// Amendment test 3: a valid consumer signature is accepted -- BOTH
	// schemes the runtime's MultiSignature carries (Ed25519 and Sr25519,
	// the two ADR-014's wallet login accepts).
	t.Run("Ed25519", func(t *testing.T) {
		server, validator, store, _ := testServer(t)
		validator.withLease(42, LeaseStateCreated, false)
		envelope := validEnvelope()
		if recorder := put(server, 42, envelope); recorder.Code != http.StatusOK {
			t.Fatalf("ed25519 consumer signature: got %d, want 200", recorder.Code)
		}
		if held, ok := store.Get(42); !ok || string(held) != string(envelope) {
			t.Fatal("the envelope must be held verbatim")
		}
	})
	t.Run("Sr25519", func(t *testing.T) {
		server, validator, store, _ := testServer(t)
		secretKey, publicKey, err := schnorrkel.GenerateKeypair()
		if err != nil {
			t.Fatal(err)
		}
		validator.withLeaseAndConsumer(43, LeaseStateActive, false, publicKey.Encode())
		envelope := validEnvelope()
		signature := sr25519ConsumerSignature(secretKey, testGenesis, 43, envelope)
		if recorder := putWithSignature(server, 43, envelope, signature); recorder.Code != http.StatusOK {
			t.Fatalf("sr25519 consumer signature: got %d, want 200", recorder.Code)
		}
		if held, ok := store.Get(43); !ok || string(held) != string(envelope) {
			t.Fatal("the envelope must be held verbatim")
		}
	})
}

func TestPutSignatureOverAnotherLeaseOrGenesisIsRefused(t *testing.T) {
	// Amendment test 4: a signature over another lease_id or another genesis
	// is refused (the message's replay bindings).
	server, validator, store, _ := testServer(t)
	validator.withLease(42, LeaseStateCreated, false)
	validator.withLease(43, LeaseStateCreated, false)
	envelope := validEnvelope()

	// Signed for lease 43, PUT to lease 42: refused.
	wrongLease := consumerSignature(testKey(), testGenesis, 43, envelope)
	if recorder := putWithSignature(server, 42, envelope, wrongLease); recorder.Code != http.StatusForbidden {
		t.Fatalf("signature over another lease_id: got %d, want 403", recorder.Code)
	}
	// Signed over another genesis: refused (cross-chain replay).
	otherGenesis := testGenesis
	otherGenesis[0] ^= 0xff
	wrongGenesis := consumerSignature(testKey(), otherGenesis, 42, envelope)
	if recorder := putWithSignature(server, 42, envelope, wrongGenesis); recorder.Code != http.StatusForbidden {
		t.Fatalf("signature over another genesis: got %d, want 403", recorder.Code)
	}
	if store.Len() != 0 {
		t.Fatal("neither replay must be held")
	}

	// The adversarial u64 row: a lease_id ABOVE u32 verifies correctly --
	// the message's lease field is the chain's LE u64, and a
	// u32-truncating implementation would collide these two leases.
	bigLease := uint64(1) << 33 // 0x2_0000_0000
	validator.withLease(bigLease, LeaseStateCreated, false)
	bigSignature := consumerSignature(testKey(), testGenesis, bigLease, envelope)
	if recorder := putWithSignature(server, bigLease, envelope, bigSignature); recorder.Code != http.StatusOK {
		t.Fatalf("lease id above u32 (LE u64): got %d, want 200", recorder.Code)
	}
	// ... and the signature for bigLease does NOT verify at lease 42 (the
	// two would collide under a u32 field).
	if recorder := putWithSignature(server, 42, envelope, bigSignature); recorder.Code != http.StatusForbidden {
		t.Fatalf("a >u32 lease's signature at another lease: got %d, want 403", recorder.Code)
	}
}

func TestPutTamperedEnvelopeIsRefused(t *testing.T) {
	// Amendment test 5: a tampered envelope (the stored bytes != the signed
	// hash) is refused. The signature covers sha256(envelope): one flipped
	// byte in transit invalidates it.
	server, validator, store, _ := testServer(t)
	validator.withLease(42, LeaseStateCreated, false)
	envelope := validEnvelope()
	signature := consumerSignature(testKey(), testGenesis, 42, envelope)

	tampered := append([]byte{}, envelope...)
	tampered[len(tampered)/2] ^= 0x01
	if recorder := putWithSignature(server, 42, tampered, signature); recorder.Code != http.StatusForbidden {
		t.Fatalf("tampered envelope: got %d, want 403", recorder.Code)
	}
	if store.Len() != 0 {
		t.Fatal("a tampered envelope must not be held")
	}
	// The untampered bytes still verify (the refusal above was the tamper,
	// not the signature).
	if recorder := putWithSignature(server, 42, envelope, signature); recorder.Code != http.StatusOK {
		t.Fatalf("the signed envelope itself: got %d, want 200", recorder.Code)
	}
}

func TestOneSigningManyLocators(t *testing.T) {
	// Amendment test 6: the same signed PUT re-sent to a SECOND mailbox is
	// accepted (one signing, many locators -- by design: the message binds
	// genesis + lease_id + envelope hash, none of which is the locator).
	// Re-PUT to an already-FILLED mailbox is still refused (the per-mailbox
	// first-write-wins stands).
	serverA, validatorA, storeA, _ := testServer(t)
	serverB, validatorB, storeB, _ := testServer(t)
	validatorA.withLease(42, LeaseStateActive, false)
	validatorB.withLease(42, LeaseStateActive, false)

	envelope := validEnvelope()
	signature := consumerSignature(testKey(), testGenesis, 42, envelope)

	if recorder := putWithSignature(serverA, 42, envelope, signature); recorder.Code != http.StatusOK {
		t.Fatalf("first mailbox: got %d, want 200", recorder.Code)
	}
	if recorder := putWithSignature(serverB, 42, envelope, signature); recorder.Code != http.StatusOK {
		t.Fatalf("second mailbox (the same signature): got %d, want 200", recorder.Code)
	}
	if heldA, ok := storeA.Get(42); !ok || string(heldA) != string(envelope) {
		t.Fatal("mailbox A must hold the envelope")
	}
	if heldB, ok := storeB.Get(42); !ok || string(heldB) != string(envelope) {
		t.Fatal("mailbox B must hold the same envelope")
	}
	// Re-PUT to the filled mailbox A: still refused (409).
	if recorder := putWithSignature(serverA, 42, envelope, signature); recorder.Code != http.StatusConflict {
		t.Fatalf("re-put to a filled mailbox: got %d, want 409", recorder.Code)
	}
}

func TestPutSignatureAtTheSizeBound(t *testing.T) {
	// The adversarial bound row: an envelope AT the 256 KiB bound verifies
	// and is held (the signed message stays bounded -- it covers the
	// envelope's hash, not its bytes).
	server, validator, store, _ := testServer(t)
	validator.withLease(42, LeaseStateCreated, false)
	envelope := make([]byte, MaxEnvelopeBytes)
	for i := range envelope {
		envelope[i] = byte(i % 251)
	}
	signature := consumerSignature(testKey(), testGenesis, 42, envelope)
	if recorder := putWithSignature(server, 42, envelope, signature); recorder.Code != http.StatusOK {
		t.Fatalf("envelope at the bound: got %d, want 200", recorder.Code)
	}
	if held, ok := store.Get(42); !ok || len(held) != MaxEnvelopeBytes {
		t.Fatal("the at-bound envelope must be held")
	}
}

func TestPutWithWrongSchemeBytesIsRefused(t *testing.T) {
	// The adversarial cross-scheme row: a genuine Sr25519 signature wearing
	// the Ed25519 tag (and the reverse) must not verify -- the tag selects
	// the verification semantics, and each scheme's bytes are meaningless
	// under the other.
	server, validator, store, _ := testServer(t)
	envelope := validEnvelope()

	secretKey, publicKey, err := schnorrkel.GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	// The lease's consumer is the Sr25519 account; the PUT carries its
	// genuine Sr25519 signature but tagged Ed25519.
	validator.withLeaseAndConsumer(42, LeaseStateActive, false, publicKey.Encode())
	srSignature := sr25519ConsumerSignature(secretKey, testGenesis, 42, envelope)
	crossScheme := append([]byte{0}, srSignature[1:]...) // tag 0, Sr25519 bytes
	if recorder := putWithSignature(server, 42, envelope, crossScheme); recorder.Code != http.StatusForbidden {
		t.Fatalf("Sr25519 bytes under the Ed25519 tag: got %d, want 403", recorder.Code)
	}
	// The reverse: a genuine Ed25519 signature tagged Sr25519, verified
	// against the Sr25519-shaped account.
	edSignature := consumerSignature(testKey(), testGenesis, 42, envelope)
	crossScheme = append([]byte{1}, edSignature[1:]...)
	if recorder := putWithSignature(server, 42, envelope, crossScheme); recorder.Code != http.StatusForbidden {
		t.Fatalf("Ed25519 bytes under the Sr25519 tag: got %d, want 403", recorder.Code)
	}
	if store.Len() != 0 {
		t.Fatal("a cross-scheme signature must not be held")
	}
}

func TestPutGenesisUnavailableRefuses(t *testing.T) {
	// Fail closed on the signature's own chain input: a mailbox that cannot
	// read its chain's genesis cannot verify any signature, so every Put is
	// refused (503) -- never accepted unverified.
	server, validator, store, _ := testServer(t)
	validator.withLease(42, LeaseStateCreated, false)
	validator.failReads = true
	if recorder := put(server, 42, validEnvelope()); recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("genesis unavailable: got %d, want 503", recorder.Code)
	}
	if store.Len() != 0 {
		t.Fatal("an unverifiable signature must not be accepted (fail closed)")
	}
}

// --- the pre-amendment acceptance rules (now all signed) ---------------------

func TestPutAcceptanceRules(t *testing.T) {
	server, validator, store, _ := testServer(t)
	envelope := validEnvelope()

	// An unknown lease: 404, nothing held (the signature parses; the lease
	// does not exist -- the refusal is the lease's).
	if recorder := put(server, 42, envelope); recorder.Code != http.StatusNotFound {
		t.Fatalf("unknown lease: got %d, want 404", recorder.Code)
	}
	if store.Len() != 0 {
		t.Fatal("nothing may be held for an unknown lease")
	}

	// A live (Created) unconfirmed lease: accepted.
	validator.withLease(42, LeaseStateCreated, false)
	if recorder := put(server, 42, envelope); recorder.Code != http.StatusOK {
		t.Fatalf("live lease: got %d, want 200", recorder.Code)
	}
	if held, ok := store.Get(42); !ok || len(held) != len(envelope) {
		t.Fatal("the envelope must be held verbatim")
	}

	// A second Put for the same lease: 409 (already held).
	if recorder := put(server, 42, envelope); recorder.Code != http.StatusConflict {
		t.Fatalf("second put: got %d, want 409", recorder.Code)
	}

	// A terminal lease: 409.
	validator.withLease(43, LeaseStateCompleted, false)
	if recorder := put(server, 43, envelope); recorder.Code != http.StatusConflict {
		t.Fatalf("terminal lease: got %d, want 409", recorder.Code)
	}
	validator.withLease(44, LeaseStateExpired, false)
	if recorder := put(server, 44, envelope); recorder.Code != http.StatusConflict {
		t.Fatalf("expired lease: got %d, want 409", recorder.Code)
	}

	// A confirmed lease: 409.
	validator.withLease(45, LeaseStateActive, true)
	if recorder := put(server, 45, envelope); recorder.Code != http.StatusConflict {
		t.Fatalf("confirmed lease: got %d, want 409", recorder.Code)
	}

	// An Active (non-terminal, unconfirmed) lease: accepted.
	validator.withLease(46, LeaseStateActive, false)
	if recorder := put(server, 46, envelope); recorder.Code != http.StatusOK {
		t.Fatalf("active lease: got %d, want 200", recorder.Code)
	}
}

func TestPutSizeBounds(t *testing.T) {
	server, validator, store, _ := testServer(t)
	validator.withLease(42, LeaseStateCreated, false)

	// Above the 256 KiB bound: 413, nothing held.
	oversized := make([]byte, MaxEnvelopeBytes+1)
	if recorder := put(server, 42, oversized); recorder.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized: got %d, want 413", recorder.Code)
	}
	if store.Len() != 0 {
		t.Fatal("an oversized envelope must not be held")
	}

	// Below the smallest well-formed size: 400.
	if recorder := put(server, 42, make([]byte, MinEnvelopeBytes-1)); recorder.Code != http.StatusBadRequest {
		t.Fatalf("undersized: got %d, want 400", recorder.Code)
	}

	// Exactly at the bound: accepted.
	if recorder := put(server, 42, make([]byte, MaxEnvelopeBytes)); recorder.Code != http.StatusOK {
		t.Fatalf("at the bound: got %d, want 200", recorder.Code)
	}
}

func TestPutChainUnavailableRefuses(t *testing.T) {
	server, validator, store, _ := testServer(t)
	validator.withLease(42, LeaseStateCreated, false)
	validator.failReads = true
	if recorder := put(server, 42, validEnvelope()); recorder.Code != http.StatusServiceUnavailable {
		t.Fatalf("chain unavailable: got %d, want 503", recorder.Code)
	}
	if store.Len() != 0 {
		t.Fatal("an unverifiable lease must not be accepted (fail closed)")
	}
}

func TestGetServesHoldsAndDeletesAtConfirmationOrTerminal(t *testing.T) {
	server, validator, store, _ := testServer(t)
	envelope := validEnvelope()
	validator.withLease(42, LeaseStateActive, false)
	if recorder := put(server, 42, envelope); recorder.Code != http.StatusOK {
		t.Fatalf("put: got %d", recorder.Code)
	}

	// Nothing held for another lease: 404.
	if recorder := get(server, 99); recorder.Code != http.StatusNotFound {
		t.Fatalf("unheld: got %d, want 404", recorder.Code)
	}

	// The held envelope: 200, verbatim.
	recorder := get(server, 42)
	if recorder.Code != http.StatusOK {
		t.Fatalf("held: got %d, want 200", recorder.Code)
	}
	if recorder.Body.String() != string(envelope) {
		t.Fatal("the served envelope must be byte-verbatim")
	}

	// Confirmed: deleted + 410.
	validator.confirmed[42] = true
	if recorder := get(server, 42); recorder.Code != http.StatusGone {
		t.Fatalf("confirmed: got %d, want 410", recorder.Code)
	}
	if store.Len() != 0 {
		t.Fatal("a confirmed lease's envelope must be deleted")
	}

	// Terminal at Put-time is refused; a lease that BECOMES terminal while
	// held is deleted on the next Get.
	validator.withLease(43, LeaseStateActive, false)
	if recorder := put(server, 43, envelope); recorder.Code != http.StatusOK {
		t.Fatalf("put 43: got %d", recorder.Code)
	}
	validator.states[43] = LeaseStateExpired
	if recorder := get(server, 43); recorder.Code != http.StatusGone {
		t.Fatalf("terminal: got %d, want 410", recorder.Code)
	}

	// A vanished lease (abandoned): deleted + 410.
	validator.withLease(44, LeaseStateActive, false)
	if recorder := put(server, 44, envelope); recorder.Code != http.StatusOK {
		t.Fatalf("put 44: got %d", recorder.Code)
	}
	delete(validator.exists, 44)
	delete(validator.states, 44)
	if recorder := get(server, 44); recorder.Code != http.StatusGone {
		t.Fatalf("vanished: got %d, want 410", recorder.Code)
	}
}

func TestGetChainFailureStillServes(t *testing.T) {
	// The deletion is best-effort by design (ADR-045 §6): a chain read that
	// cannot complete must not withhold the envelope (the Agent verifies it
	// regardless; withholding is the failure mode the timeout covers).
	server, validator, store, log := testServer(t)
	envelope := validEnvelope()
	validator.withLease(42, LeaseStateActive, false)
	if recorder := put(server, 42, envelope); recorder.Code != http.StatusOK {
		t.Fatalf("put: got %d", recorder.Code)
	}
	validator.failReads = true
	recorder := get(server, 42)
	if recorder.Code != http.StatusOK {
		t.Fatalf("chain failure on get: got %d, want 200 (serve anyway)", recorder.Code)
	}
	if recorder.Body.String() != string(envelope) {
		t.Fatal("the envelope must be served verbatim on a chain failure")
	}
	if len(log.warns) == 0 {
		t.Fatal("the chain failure must be logged, never silent")
	}
	if store.Len() != 1 {
		t.Fatal("the envelope stays held when the deletion check cannot run")
	}
}

func TestSweepDeletesConfirmedAndTerminal(t *testing.T) {
	server, validator, store, _ := testServer(t)
	envelope := validEnvelope()
	for _, leaseID := range []uint64{42, 43, 44} {
		validator.withLease(leaseID, LeaseStateActive, false)
		if recorder := put(server, leaseID, envelope); recorder.Code != http.StatusOK {
			t.Fatalf("put %d: got %d", leaseID, recorder.Code)
		}
	}
	validator.confirmed[42] = true
	validator.states[43] = LeaseStateCompleted
	// 44 stays live: it must survive the sweep.

	deleted := server.SweepOnce(context.Background())
	if deleted != 2 {
		t.Fatalf("sweep deleted %d, want 2", deleted)
	}
	if store.Len() != 1 {
		t.Fatalf("the live lease's envelope must survive; held = %d", store.Len())
	}
	if _, ok := store.Get(44); !ok {
		t.Fatal("lease 44 must still be held")
	}
}

func TestStoreBounds(t *testing.T) {
	store := NewStore(2)
	if err := store.Put(1, validEnvelope()); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(2, validEnvelope()); err != nil {
		t.Fatal(err)
	}
	if err := store.Put(3, validEnvelope()); !errors.Is(err, ErrStoreFull) {
		t.Fatalf("third lease: got %v, want ErrStoreFull", err)
	}
	if err := store.Put(1, validEnvelope()); !errors.Is(err, ErrAlreadyHeld) {
		t.Fatalf("re-put: got %v, want ErrAlreadyHeld", err)
	}
	store.Delete(2)
	if err := store.Put(3, validEnvelope()); err != nil {
		t.Fatalf("after a delete the bound frees: %v", err)
	}
}

func TestMethodAndPathHandling(t *testing.T) {
	server, _, _, _ := testServer(t)

	// DELETE is refused (the surface is exactly the two operations).
	request := httptest.NewRequest(http.MethodDelete, "/envelopes/42", nil)
	recorder := httptest.NewRecorder()
	server.Handler().ServeHTTP(recorder, request)
	if recorder.Code != http.StatusMethodNotAllowed {
		t.Fatalf("delete: got %d, want 405", recorder.Code)
	}

	// A malformed lease id: 400.
	for _, path := range []string{"/envelopes/", "/envelopes/abc", "/envelopes/1/2", "/envelopes/-1"} {
		request := httptest.NewRequest(http.MethodGet, path, nil)
		recorder := httptest.NewRecorder()
		server.Handler().ServeHTTP(recorder, request)
		if recorder.Code != http.StatusBadRequest {
			t.Fatalf("%s: got %d, want 400", path, recorder.Code)
		}
	}
}
