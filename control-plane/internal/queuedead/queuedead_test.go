package queuedead

import (
	"bytes"
	"crypto/sha256"
	"testing"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueentry"
)

type fixture struct {
	producer *compositesig.PrivateKey
	pin      Pin
	original queueentry.Entry
	sealed   Sealed
	consumer [32]byte
	srcOwner [32]byte
	srcID    []byte
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	producer, err := compositesig.GenerateKey(compositesig.Composite65)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{producer: producer, consumer: [32]byte{3}, srcOwner: [32]byte{4}, srcID: []byte("orders")}
	pub := producer.PublicKey()
	f.original = queueentry.Entry{
		QueueID:        f.srcID,
		ProducerKey:    compositesig.ShortID(pub),
		Sequence:       7,
		Group:          []byte("g"),
		PayloadHash:    [32]byte{9},
		CiphertextHash: sha256.Sum256([]byte("sealed payload")),
		Deadline:       500,
	}
	core, err := queueentry.CoreBytes(f.original)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := producer.Sign(ProducerContext, core)
	if err != nil {
		t.Fatal(err)
	}
	f.sealed = Sealed{Original: f.original, ProducerSignature: sig, ProducerKey: pub,
		Ciphertext: []byte("sealed payload"), SourceOwner: f.srcOwner, SourceQueueID: f.srcID, SourcePolicy: 2}
	f.pin = Pin{ProducerKey: pub, SourceOwner: f.srcOwner, SourceQueueID: f.srcID, SourcePolicy: 2}
	return f
}

func TestQueueIDIsDerivedAndStable(t *testing.T) {
	f := newFixture(t)
	a := QueueID(f.consumer, f.srcOwner, f.srcID)
	b := QueueID(f.consumer, f.srcOwner, f.srcID)
	if !bytes.Equal(a, b) {
		t.Fatal("the dead-letter id must be the same every time it is computed")
	}
	if len(a) != 32 {
		t.Fatalf("id length %d", len(a))
	}
}

func TestTwoConsumersOfOneSourceGetTwoIDs(t *testing.T) {
	f := newFixture(t)
	other := [32]byte{5}
	if bytes.Equal(QueueID(f.consumer, f.srcOwner, f.srcID), QueueID(other, f.srcOwner, f.srcID)) {
		t.Fatal("two consumers of one source must get different ids (QG10)")
	}
}

func TestForwardRoundTripVerifies(t *testing.T) {
	f := newFixture(t)
	enc, err := f.sealed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	got, err := VerifyForward(enc, f.pin)
	if err != nil {
		t.Fatalf("a good forward must verify: %v", err)
	}
	if got.Original.Sequence != 7 || got.Original.Deadline != 500 {
		t.Fatalf("the original entry must come back unchanged: %+v", got.Original)
	}
}

func TestWrongProducerSignatureIsRefused(t *testing.T) {
	f := newFixture(t)
	f.sealed.ProducerSignature = append([]byte(nil), f.sealed.ProducerSignature...)
	f.sealed.ProducerSignature[len(f.sealed.ProducerSignature)-1] ^= 1
	enc, err := f.sealed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyForward(enc, f.pin); err == nil {
		t.Fatal("a forward whose original signature does not verify must be refused")
	}
}

func TestAChangedOriginalIsRefused(t *testing.T) {
	f := newFixture(t)
	f.sealed.Original.Sequence = 8 // the signature was made over sequence 7
	enc, err := f.sealed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyForward(enc, f.pin); err == nil {
		t.Fatal("an original changed after signing must be refused")
	}
}

func TestEachPinnedFieldIsChecked(t *testing.T) {
	f := newFixture(t)
	enc, err := f.sealed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	other, _ := compositesig.GenerateKey(compositesig.Composite65)
	cases := map[string]Pin{
		"producer key":   {ProducerKey: other.PublicKey(), SourceOwner: f.srcOwner, SourceQueueID: f.srcID, SourcePolicy: 2},
		"source owner":   {ProducerKey: f.pin.ProducerKey, SourceOwner: [32]byte{6}, SourceQueueID: f.srcID, SourcePolicy: 2},
		"source queue":   {ProducerKey: f.pin.ProducerKey, SourceOwner: f.srcOwner, SourceQueueID: []byte("other"), SourcePolicy: 2},
		"policy version": {ProducerKey: f.pin.ProducerKey, SourceOwner: f.srcOwner, SourceQueueID: f.srcID, SourcePolicy: 3},
	}
	for name, pin := range cases {
		if _, err := VerifyForward(enc, pin); err == nil {
			t.Fatalf("a forward against another pinned %s must be refused", name)
		}
	}
}

func TestOuterEntryCommitsToTheSealedBody(t *testing.T) {
	f := newFixture(t)
	enc, err := f.sealed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dlq := QueueID(f.consumer, f.srcOwner, f.srcID)
	outer := Outer(f.consumer, dlq, 1, [32]byte{}, 900, f.original, enc)
	if err := CheckOuter(outer, enc, f.consumer); err != nil {
		t.Fatalf("the outer entry must commit to its own body: %v", err)
	}
	tampered := append([]byte(nil), enc...)
	tampered[len(tampered)-1] ^= 1
	if err := CheckOuter(outer, tampered, f.consumer); err == nil {
		t.Fatal("a changed sealed body must not match the outer entry")
	}
}

// A retry resends the saved bytes: the same body gives the same outer hash.
// A body sealed again (another sequence) gives another hash, which the
// dead-letter queue refuses as a fork (QG11).
func TestRetryIsIdentical(t *testing.T) {
	f := newFixture(t)
	enc1, _ := f.sealed.Encode()
	enc2, _ := f.sealed.Encode()
	dlq := QueueID(f.consumer, f.srcOwner, f.srcID)
	o1 := Outer(f.consumer, dlq, 1, [32]byte{}, 900, f.original, enc1)
	o2 := Outer(f.consumer, dlq, 1, [32]byte{}, 900, f.original, enc2)
	h1, _ := queueentry.EntryHash(o1)
	h2, _ := queueentry.EntryHash(o2)
	if h1 != h2 {
		t.Fatal("a resent body must give the same entry hash")
	}
	o3 := Outer(f.consumer, dlq, 2, [32]byte{}, 900, f.original, enc1)
	h3, _ := queueentry.EntryHash(o3)
	if h3 == h1 {
		t.Fatal("a body sealed again with another sequence must give another hash")
	}
}

func TestDecodeRefusesTruncatedAndTrailingBytes(t *testing.T) {
	f := newFixture(t)
	enc, _ := f.sealed.Encode()
	if _, err := Decode(enc[:len(enc)-1]); err == nil {
		t.Fatal("a truncated body must be refused")
	}
	if _, err := Decode(append(append([]byte(nil), enc...), 0)); err == nil {
		t.Fatal("trailing bytes must be refused")
	}
}

// The limit is MaxSealedBytes exactly: a body at the limit encodes, one byte
// more does not.
func TestSizeLimit(t *testing.T) {
	f := newFixture(t)
	f.sealed.Ciphertext = nil
	base, err := f.sealed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	room := MaxSealedBytes - len(base)
	f.sealed.Ciphertext = make([]byte, room)
	if _, err := f.sealed.Encode(); err != nil {
		t.Fatalf("a body at the limit must encode: %v", err)
	}
	f.sealed.Ciphertext = make([]byte, room+1)
	if _, err := f.sealed.Encode(); err == nil {
		t.Fatal("a body one byte over the limit must be refused")
	}
}

// QG16: a forwarder that changes the ciphertext but keeps the original's hash is refused.
func TestForwardedCiphertextMustMatchTheOriginalHash(t *testing.T) {
	f := newFixture(t)
	f.sealed.Ciphertext = []byte("another payload")
	enc, err := f.sealed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyForward(enc, f.pin); err == nil {
		t.Fatal("a ciphertext that does not match the original's hash must be refused")
	}
}

// QG17: the outer entry must be the consumer's own, in its dead-letter queue for this source,
// with the original's payload hash and group.
func TestOuterEntryIsCheckedAgainstTheForward(t *testing.T) {
	f := newFixture(t)
	enc, err := f.sealed.Encode()
	if err != nil {
		t.Fatal(err)
	}
	dlq := QueueID(f.consumer, f.srcOwner, f.srcID)
	good := Outer(f.consumer, dlq, 1, [32]byte{}, 900, f.original, enc)
	if err := CheckOuter(good, enc, f.consumer); err != nil {
		t.Fatalf("a correct outer entry must pass: %v", err)
	}
	cases := map[string]func(e *queueentry.Entry){
		"another queue":   func(e *queueentry.Entry) { e.QueueID = QueueID(f.consumer, [32]byte{5}, f.srcID) },
		"another signer":  func(e *queueentry.Entry) { e.ProducerKey = [32]byte{6} },
		"another payload": func(e *queueentry.Entry) { e.PayloadHash = [32]byte{7} },
		"another group":   func(e *queueentry.Entry) { e.Group = []byte("other") },
	}
	for name, mut := range cases {
		bad := good
		bad.QueueID = append([]byte(nil), good.QueueID...)
		bad.Group = append([]byte(nil), good.Group...)
		mut(&bad)
		// the hash still commits to the body, so only the field checks can refuse it
		if err := CheckOuter(bad, enc, f.consumer); err == nil {
			t.Fatalf("an outer entry with %s must be refused", name)
		}
	}
}
