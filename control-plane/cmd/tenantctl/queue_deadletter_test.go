package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuepayload"
)

// sealedWorld returns an entry whose body opens with the returned consumer key,
// signed by p at sequence seq, so the redelivery path can really open it.
func sealedWorld(t *testing.T, p *compositesig.PrivateKey, seq uint64, plaintext []byte) (storedEntry, *hybridkem.PrivateKey) {
	t.Helper()
	pk, sk, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	ct, ph, err := queuepayload.Seal(pk, []byte("orders"), p.ShortID(), seq, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	e := queueentry.Entry{
		QueueID: []byte("orders"), ProducerKey: p.ShortID(), Sequence: seq,
		Group: []byte("g"), PayloadHash: ph, CiphertextHash: sha256.Sum256(ct), Deadline: 1000,
	}
	core, err := queueentry.CoreBytes(e)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := p.Sign("openinfra-queue-entry-v1", core)
	if err != nil {
		t.Fatal(err)
	}
	return storedEntry{e: e, sig: sig, ct: ct}, sk
}

// printedOrder1 is the base64 plaintext of "order #1" as the consumer prints it.
const printedOrder1 = "b3JkZXIgIzE="

// deadLetterFixture: three replicas hold the sealed entry 1, and the consumer's
// record shows it opened once (the first handover). maxReceives is the policy's limit.
type deadLetterFixture struct {
	w       *quorumWorld
	rec     consumerRecord
	recPath string
	pol     recoverPolicy
	src     quorumSource
	sk      *hybridkem.PrivateKey
	pinned  []byte
	p       *compositesig.PrivateKey
}

func newDeadLetterFixture(t *testing.T, maxReceives int) *deadLetterFixture {
	t.Helper()
	p := quorumProducer(t)
	x, sk := sealedWorld(t, p, 1, []byte("order #1"))
	w := newQuorumWorld(t, p, []storedEntry{x}, []storedEntry{x}, []storedEntry{x})
	eh, err := queueentry.EntryHash(x.e)
	if err != nil {
		t.Fatal(err)
	}
	producer := p.ShortID()
	f := &deadLetterFixture{
		w: w, p: p, sk: sk, pinned: p.PublicKey(),
		recPath: consumerRecordPath(w.flags.wallet, []byte("orders")),
		rec: consumerRecord{QueueID: hex.EncodeToString([]byte("orders")), ProducerKey: hex.EncodeToString(producer[:]),
			Delivered: &consumerEntry{Sequence: 1, EntryHash: hex.EncodeToString(eh[:])}, Attempts: 1, AttemptSeq: 1},
		src: quorumSource{timeout: 10 * time.Second},
	}
	ids := make([][32]byte, 0, len(w.replicas))
	for _, r := range w.replicas {
		ids = append(ids, r.provider)
		f.src.addresses = append(f.src.addresses, replicaRef{providerHex: r.providerHex, provider: r.provider, addr: r.addr})
	}
	f.pol = recoverPolicy{replicas: ids, quorum: 2, maxReceives: maxReceives}
	if err := saveConsumerRecord(f.recPath, f.rec); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *deadLetterFixture) handle(out io.Writer) error {
	return handleOpened(out, &f.w.flags, []byte("orders"), f.p.ShortID(), f.recPath, &f.rec,
		f.w.replicas, f.pol, f.src, f.sk, f.pinned)
}

func (f *deadLetterFixture) reload(t *testing.T) consumerRecord {
	t.Helper()
	r, err := loadConsumerRecord(f.recPath, []byte("orders"), f.p.ShortID())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

// A consumer that keeps crashing after each handover is dead-lettered at the
// policy's max_receives, and the chain moves on without the entry being processed.
func TestThreeCrashesThenDeadLetter(t *testing.T) {
	f := newDeadLetterFixture(t, 3)
	for crash := 1; crash <= 2; crash++ { // handovers 2 and 3: the app crashes each time
		var out bytes.Buffer
		if err := f.handle(&out); err != nil {
			t.Fatalf("handover %d: %v", crash+1, err)
		}
		if !strings.Contains(out.String(), printedOrder1) {
			t.Fatalf("handover %d must hand the entry over again, got %q", crash+1, out.String())
		}
	}
	if f.rec.Attempts != 3 {
		t.Fatalf("three handovers must count three, got %d", f.rec.Attempts)
	}
	var out bytes.Buffer
	if err := f.handle(&out); err != nil {
		t.Fatalf("dead-letter: %v", err)
	}
	if !strings.Contains(out.String(), "dead-lettered: sequence 1") || strings.Contains(out.String(), printedOrder1) {
		t.Fatalf("at max_receives the entry must be dead-lettered and not printed, got %q", out.String())
	}
	saved := f.reload(t)
	if saved.AckedSequence != 1 || saved.Delivered != nil || len(saved.Dead) != 1 || saved.Dead[0] != 1 {
		t.Fatalf("record after dead-letter = %+v", saved)
	}
	if len(saved.Owed) != 0 {
		t.Fatalf("all three replicas accepted the dead-letter; none may be owed, got %+v", saved.Owed)
	}
}

// The count is saved before the handover, so a crash between the count and the
// print still counts. The next run counts again.
func TestCountIsSavedBeforeTheHandover(t *testing.T) {
	f := newDeadLetterFixture(t, 5)
	if err := f.handle(&bytes.Buffer{}); err != nil { // handover 2 succeeds
		t.Fatal(err)
	}
	if err := f.handle(failingWriter{}); err == nil { // handover 3: print fails
		t.Fatal("a failed print must return an error")
	}
	if got := f.reload(t).Attempts; got != 3 {
		t.Fatalf("the count must be saved before the print, got %d", got)
	}
	var out bytes.Buffer
	if err := f.handle(&out); err != nil || !strings.Contains(out.String(), printedOrder1) {
		t.Fatalf("the next run hands it over again: %v %q", err, out.String())
	}
	if got := f.reload(t).Attempts; got != 4 {
		t.Fatalf("the next handover counts again, got %d", got)
	}
}

// Two crashes, then an ordinary ack: the entry is acknowledged, not dead-lettered.
func TestOrdinaryAckAfterTwoCrashes(t *testing.T) {
	f := newDeadLetterFixture(t, 5)
	for i := 0; i < 2; i++ {
		if err := f.handle(&bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	}
	if f.rec.Attempts != 3 {
		t.Fatalf("setup: want 3 handovers, got %d", f.rec.Attempts)
	}
	ack := ackFrom(f.w.flags, []byte("orders"), f.p.ShortID())
	if err := finishAck(f.recPath, &f.rec, f.w.replicas, 2, 10*time.Second, ack, false); err != nil {
		t.Fatalf("an ordinary ack after two crashes must succeed: %v", err)
	}
	saved := f.reload(t)
	if saved.AckedSequence != 1 || len(saved.Dead) != 0 || saved.Attempts != 0 {
		t.Fatalf("record after the ack = %+v", saved)
	}
}

// Regression for the automatic ack: a read after a crash must never acknowledge
// an opened entry. It hands the entry over again from the record.
func TestReadNeverAcksAnOpenedEntry(t *testing.T) {
	f := newDeadLetterFixture(t, 5)
	prev := recoverPolicyLoader
	recoverPolicyLoader = func(string, string, string, []byte) (recoverPolicy, error) { return f.pol, nil }
	defer func() { recoverPolicyLoader = prev }()
	var out bytes.Buffer
	err := receiveQuorum(&out, &f.w.flags, []byte("orders"), f.w.req, f.src, f.sk, f.pinned)
	if err != nil {
		t.Fatalf("a read after a crash must hand the entry over again: %v", err)
	}
	if !strings.Contains(out.String(), printedOrder1) {
		t.Fatalf("the entry must be printed again, got %q", out.String())
	}
	saved := f.reload(t)
	if saved.AckedSequence != 0 || saved.Delivered == nil || saved.Attempts != 2 {
		t.Fatalf("the read must not ack the opened entry, record = %+v", saved)
	}
}

// failingWriter refuses every write, to simulate a print that fails after the count.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("print failed") }

// The owner's consumer reads its dead letters back, opened with its own keys,
// after the entry was dead-lettered. The read changes nothing.
func TestDeadLettersReadBackOpened(t *testing.T) {
	f := newDeadLetterFixture(t, 3)
	for i := 0; i < 2; i++ {
		if err := f.handle(&bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	}
	if err := f.handle(&bytes.Buffer{}); err != nil { // third call dead-letters
		t.Fatal(err)
	}
	producer := f.p.ShortID()
	var out bytes.Buffer
	if err := readDeadLetters(&out, &f.w.flags, []byte("orders"), producer, f.sk, f.pinned, f.src.addresses); err != nil {
		t.Fatalf("read dead letters: %v", err)
	}
	if !strings.Contains(out.String(), printedOrder1) || !strings.Contains(out.String(), `"sequence":1`) {
		t.Fatalf("the dead letter must read back opened, got %q", out.String())
	}
	if saved := f.reload(t); saved.AckedSequence != 1 || len(saved.Dead) != 1 {
		t.Fatalf("reading dead letters must change nothing, record = %+v", saved)
	}
}
