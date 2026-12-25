package queuestore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/openinfra/network/internal/queueentry"
)

// repairFixture is a five-replica set, one provider per replica, and a body for sequence 7.
type repairFixture struct {
	genesis   [32]byte
	queueID   []byte
	producer  [32]byte
	challenge [32]byte
	keys      [5]ed25519.PrivateKey
	provs     [5][32]byte
	set       []ReplicaRef
	entry     queueentry.Entry
	ct        []byte
	sig       []byte
	head      uint64
}

func newRepairFixture(t *testing.T) repairFixture {
	t.Helper()
	var f repairFixture
	rand.Read(f.genesis[:])
	f.queueID = []byte("queue-repair")
	rand.Read(f.producer[:])
	rand.Read(f.challenge[:])
	f.head = 1000
	for i := range f.keys {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		f.keys[i] = priv
		copy(f.provs[i][:], pub)
		f.set = append(f.set, ReplicaRef{Key: f.provs[i], Provider: f.provs[i]})
	}
	f.ct = []byte("sealed body")
	f.entry = queueentry.Entry{QueueID: f.queueID, ProducerKey: f.producer, Sequence: 7, Deadline: 5000}
	f.entry.CiphertextHash = sha256.Sum256(f.ct)
	f.sig = []byte("producer signature (checked by the stub)")
	return f
}

// answer makes replica i's signed answer for the fixture's challenge.
func (f repairFixture) answer(t *testing.T, i int, entryHash [32]byte, height uint64) RepairAnswer {
	t.Helper()
	msg := RepairAnswerMessage(f.genesis, f.provs[i], f.queueID, f.challenge, entryHash, 7, height)
	return RepairAnswer{Key: f.provs[i], Provider: f.provs[i], EntryHash: entryHash, Height: height,
		Signature: ed25519.Sign(f.keys[i], msg)}
}

func (f repairFixture) entryHash(t *testing.T) [32]byte {
	t.Helper()
	h, err := queueentry.EntryHash(f.entry)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func (f repairFixture) check(self int, answers []RepairAnswer) RepairCheck {
	return RepairCheck{
		Genesis: f.genesis, Self: f.provs[self], QueueID: f.queueID, Producer: f.producer,
		Challenge: f.challenge, Sequence: 7, Head: f.head, ReplicaSet: f.set, W: 3,
		Answers: answers, Entry: f.entry, Signature: f.sig, Ciphertext: f.ct,
		VerifyBody: func(queueentry.Entry, []byte, []byte) error { return nil },
	}
}

func TestRepairAcceptsWAgreeingAnswersFromOtherProviders(t *testing.T) {
	f := newRepairFixture(t)
	h := f.entryHash(t)
	// Replica 0 is behind; 1, 2 and 3 answer.
	answers := []RepairAnswer{f.answer(t, 1, h, 990), f.answer(t, 2, h, 995), f.answer(t, 3, h, 1000)}
	got, err := CheckRepairEntry(f.check(0, answers))
	if err != nil {
		t.Fatalf("CheckRepairEntry: %v", err)
	}
	if got.EntryHash != h || len(got.Providers) != 3 {
		t.Fatalf("accepted hash %x with %d providers, want %x and 3", got.EntryHash, len(got.Providers), h)
	}
}

func TestRepairDoesNotCountItsOwnAnswer(t *testing.T) {
	f := newRepairFixture(t)
	h := f.entryHash(t)
	answers := []RepairAnswer{f.answer(t, 0, h, 1000), f.answer(t, 1, h, 1000), f.answer(t, 2, h, 1000)}
	if _, err := CheckRepairEntry(f.check(0, answers)); err == nil {
		t.Fatal("two peers and the replica's own answer were accepted as W=3")
	}
}

func TestRepairNeedsWDistinctProviders(t *testing.T) {
	f := newRepairFixture(t)
	h := f.entryHash(t)
	// Two answers from replica 1 counted once: only two providers, so not W.
	answers := []RepairAnswer{f.answer(t, 1, h, 1000), f.answer(t, 1, h, 1000), f.answer(t, 2, h, 1000)}
	if _, err := CheckRepairEntry(f.check(0, answers)); err == nil {
		t.Fatal("two distinct providers were accepted as W=3")
	}
}

func TestRepairRejectsDisagreeingAnswers(t *testing.T) {
	f := newRepairFixture(t)
	h := f.entryHash(t)
	var other [32]byte
	rand.Read(other[:])
	answers := []RepairAnswer{f.answer(t, 1, h, 1000), f.answer(t, 2, h, 1000), f.answer(t, 3, other, 1000)}
	if _, err := CheckRepairEntry(f.check(0, answers)); err == nil {
		t.Fatal("an answer for another hash counted toward the agreed entry")
	}
}

func TestRepairRejectsAnswerOutsideTheWindow(t *testing.T) {
	f := newRepairFixture(t)
	h := f.entryHash(t)
	stale := f.answer(t, 1, h, f.head-RepairWindowBlocks-1)
	answers := []RepairAnswer{stale, f.answer(t, 2, h, 1000), f.answer(t, 3, h, 1000)}
	if _, err := CheckRepairEntry(f.check(0, answers)); err == nil {
		t.Fatal("stale answer accepted")
	}
	c := f.check(0, nil)
	if err := checkAnswer(c, membersOf(c), stale); !errors.Is(err, ErrRepairWindow) {
		t.Fatalf("stale answer error = %v, want ErrRepairWindow", err)
	}
	// Exactly at the window edge still counts.
	edge := f.answer(t, 1, h, f.head-RepairWindowBlocks)
	if _, err := CheckRepairEntry(f.check(0, []RepairAnswer{edge, f.answer(t, 2, h, 1000), f.answer(t, 3, h, 1000)})); err != nil {
		t.Fatalf("answer at the window edge refused: %v", err)
	}
	// QG86: an answer up to RepairAheadBlocks above the head counts; one further above does not.
	ahead := f.answer(t, 1, h, f.head+RepairAheadBlocks)
	if _, err := CheckRepairEntry(f.check(0, []RepairAnswer{ahead, f.answer(t, 2, h, 1000), f.answer(t, 3, h, 1000)})); err != nil {
		t.Fatalf("answer %d blocks ahead refused: %v", RepairAheadBlocks, err)
	}
	future := f.answer(t, 1, h, f.head+RepairAheadBlocks+1)
	if _, err := CheckRepairEntry(f.check(0, []RepairAnswer{future, f.answer(t, 2, h, 1000), f.answer(t, 3, h, 1000)})); err == nil {
		t.Fatal("answer more than RepairAheadBlocks above the head was accepted")
	}
}

func TestRepairRejectsAnswerReplayedFromAnotherChallenge(t *testing.T) {
	f := newRepairFixture(t)
	h := f.entryHash(t)
	old := f.answer(t, 1, h, 1000) // made for f.challenge
	f.challenge[0] ^= 0xff         // this repair uses a new challenge
	answers := []RepairAnswer{old, f.answer(t, 2, h, 1000), f.answer(t, 3, h, 1000)}
	if _, err := CheckRepairEntry(f.check(0, answers)); err == nil {
		t.Fatal("an answer made for an earlier challenge was replayed into this repair")
	}
}

func TestRepairRejectsAnswerFromAKeyOutsideTheSet(t *testing.T) {
	f := newRepairFixture(t)
	h := f.entryHash(t)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var outsider [32]byte
	copy(outsider[:], pub)
	msg := RepairAnswerMessage(f.genesis, outsider, f.queueID, f.challenge, h, 7, 1000)
	bad := RepairAnswer{Key: outsider, Provider: outsider, EntryHash: h, Height: 1000, Signature: ed25519.Sign(priv, msg)}
	answers := []RepairAnswer{bad, f.answer(t, 2, h, 1000), f.answer(t, 3, h, 1000)}
	if _, err := CheckRepairEntry(f.check(0, answers)); err == nil {
		t.Fatal("an answer from a key outside the replica set was counted")
	}
}

func TestRepairRejectsBodyThatDoesNotMatchTheAgreedHash(t *testing.T) {
	f := newRepairFixture(t)
	h := f.entryHash(t)
	answers := []RepairAnswer{f.answer(t, 1, h, 1000), f.answer(t, 2, h, 1000), f.answer(t, 3, h, 1000)}
	c := f.check(0, answers)
	c.Entry.PayloadHash[0] ^= 1 // a peer lies about the body
	if _, err := CheckRepairEntry(c); err == nil {
		t.Fatal("a body that does not hash to the agreed entry was accepted")
	}
}

func TestRepairRejectsBodyWhoseCiphertextDoesNotMatch(t *testing.T) {
	f := newRepairFixture(t)
	h := f.entryHash(t)
	answers := []RepairAnswer{f.answer(t, 1, h, 1000), f.answer(t, 2, h, 1000), f.answer(t, 3, h, 1000)}
	c := f.check(0, answers)
	c.Ciphertext = []byte("other bytes")
	if _, err := CheckRepairEntry(c); err == nil {
		t.Fatal("a body with the wrong ciphertext was accepted")
	}
}

func TestRepairRejectsBodyWithAFailingProducerSignature(t *testing.T) {
	f := newRepairFixture(t)
	h := f.entryHash(t)
	answers := []RepairAnswer{f.answer(t, 1, h, 1000), f.answer(t, 2, h, 1000), f.answer(t, 3, h, 1000)}
	c := f.check(0, answers)
	c.VerifyBody = func(queueentry.Entry, []byte, []byte) error { return errors.New("bad") }
	if _, err := CheckRepairEntry(c); err == nil {
		t.Fatal("a body whose producer signature fails was accepted")
	}
}

func TestRepairRefusesAHoleOrAnotherQueue(t *testing.T) {
	f := newRepairFixture(t)
	h := f.entryHash(t)
	answers := []RepairAnswer{f.answer(t, 1, h, 1000), f.answer(t, 2, h, 1000), f.answer(t, 3, h, 1000)}
	c := f.check(0, answers)
	c.Sequence = 8 // the body is 7
	if _, err := CheckRepairEntry(c); err == nil {
		t.Fatal("a body for another sequence was accepted")
	}
	c = f.check(0, answers)
	c.QueueID = []byte("another")
	if _, err := CheckRepairEntry(c); err == nil {
		t.Fatal("a body for another queue was accepted")
	}
}

func TestChallengeIsUsedOnce(t *testing.T) {
	b := NewChallengeBook()
	c, err := b.Issue()
	if err != nil {
		t.Fatal(err)
	}
	if !b.Redeem(c) {
		t.Fatal("an issued challenge did not redeem")
	}
	if b.Redeem(c) {
		t.Fatal("a challenge redeemed twice")
	}
	var never [32]byte
	if b.Redeem(never) {
		t.Fatal("a challenge never issued redeemed")
	}
	d, _ := b.Issue()
	if bytes.Equal(c[:], d[:]) {
		t.Fatal("two challenges are equal")
	}
}

func TestRepairAnswerMessageBindsTheSequenceAndHeight(t *testing.T) {
	var g, p, c, h [32]byte
	base := RepairAnswerMessage(g, p, []byte("q"), c, h, 7, 100)
	if bytes.Equal(base, RepairAnswerMessage(g, p, []byte("q"), c, h, 8, 100)) {
		t.Fatal("sequence is not bound")
	}
	if bytes.Equal(base, RepairAnswerMessage(g, p, []byte("q"), c, h, 7, 101)) {
		t.Fatal("height is not bound")
	}
}

func membersOf(c RepairCheck) map[[32]byte]map[[32]byte]bool {
	m := map[[32]byte]map[[32]byte]bool{}
	for _, r := range c.ReplicaSet {
		if m[r.Key] == nil {
			m[r.Key] = map[[32]byte]bool{}
		}
		m[r.Key][r.Provider] = true
	}
	return m
}

// QG80: a lying replica's valid answer for another hash must not block the honest quorum.
func TestRepairLyingAnswerDoesNotBlockTheQuorum(t *testing.T) {
	f := newRepairFixture(t)
	h := f.entryHash(t)
	var other [32]byte
	rand.Read(other[:])
	answers := []RepairAnswer{f.answer(t, 4, other, 1000), f.answer(t, 1, h, 1000), f.answer(t, 2, h, 1000), f.answer(t, 3, h, 1000)}
	if _, err := CheckRepairEntry(f.check(0, answers)); err != nil {
		t.Fatalf("honest quorum blocked by a lying answer: %v", err)
	}
}

// QG81: two providers that list the same node key make one vote, not two.
func TestRepairCountsOneVotePerNodeKey(t *testing.T) {
	f := newRepairFixture(t)
	h := f.entryHash(t)
	// Node key of replica 1 is also listed under provider 4.
	f.set = append(f.set, ReplicaRef{Key: f.provs[1], Provider: f.provs[4]})
	a := f.answer(t, 1, h, 1000)
	b := a
	b.Provider = f.provs[4]
	msg := RepairAnswerMessage(f.genesis, b.Provider, f.queueID, f.challenge, h, 7, 1000)
	b.Signature = ed25519.Sign(f.keys[1], msg)
	answers := []RepairAnswer{a, b, f.answer(t, 2, h, 1000)}
	if _, err := CheckRepairEntry(f.check(0, answers)); err == nil {
		t.Fatal("one node key counted as two votes")
	}
}
