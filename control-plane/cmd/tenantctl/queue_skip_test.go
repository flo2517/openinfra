package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queueconsume"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuepayload"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// sealedFor is a signed entry sealed to pk that continues the chain at prev, and its entry hash.
func sealedFor(t *testing.T, p *compositesig.PrivateKey, pk *hybridkem.PublicKey, seq uint64, prev [32]byte, text string) (storedEntry, [32]byte) {
	t.Helper()
	ct, ph, err := queuepayload.Seal(pk, []byte("orders"), p.ShortID(), seq, []byte(text))
	if err != nil {
		t.Fatal(err)
	}
	e := queueentry.Entry{QueueID: []byte("orders"), ProducerKey: p.ShortID(), Sequence: seq, PrevEntryHash: prev,
		Group: []byte("g"), PayloadHash: ph, CiphertextHash: sha256.Sum256(ct), Deadline: 1000}
	core, err := queueentry.CoreBytes(e)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := p.Sign(queueProducerContext, core)
	if err != nil {
		t.Fatal(err)
	}
	h, err := queueentry.EntryHash(e)
	if err != nil {
		t.Fatal(err)
	}
	return storedEntry{e: e, sig: sig, ct: ct}, h
}

// skipWorld is five replicas (quorum 3) that hold message 1, sealed to another reader, and message 2, sealed to this one.
type skipWorld struct {
	w          *quorumWorld
	p          *compositesig.PrivateKey
	mine, them *hybridkem.PrivateKey
	hash       [2][32]byte
	src        quorumSource
	recPath    string
}

func newSkipWorld(t *testing.T) *skipWorld {
	t.Helper()
	p := quorumProducer(t)
	myPub, mine, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	theirPub, them, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	one, h1 := sealedFor(t, p, theirPub, 1, [32]byte{}, "for another reader")
	two, h2 := sealedFor(t, p, myPub, 2, h1, "for this reader")
	held := []storedEntry{one, two}
	s := &skipWorld{p: p, mine: mine, them: them, hash: [2][32]byte{h1, h2}, src: quorumSource{timeout: 10 * time.Second},
		w: newQuorumWorld(t, p, held, held, held, held, held)}
	s.recPath = consumerRecordPath(s.w.flags.wallet, []byte("orders"))
	pol := recoverPolicy{quorum: 3, maxReceives: 3}
	for _, r := range s.w.replicas {
		pol.replicas = append(pol.replicas, r.provider)
		s.src.addresses = append(s.src.addresses, r)
	}
	prev := recoverPolicyLoader
	recoverPolicyLoader = func(string, string, string, []byte) (recoverPolicy, error) { return pol, nil }
	t.Cleanup(func() { recoverPolicyLoader = prev })
	return s
}

func (s *skipWorld) receive(sk *hybridkem.PrivateKey) (string, error) {
	var out bytes.Buffer
	req := &queuev1.ReceiveRequest{QueueId: []byte("orders"), ProducerKey: producerShortID(s.p)}
	err := receiveQuorum(&out, &s.w.flags, []byte("orders"), req, s.src, sk, s.p.PublicKey())
	return out.String(), err
}

func (s *skipWorld) skip(seq uint64, hash [32]byte, sk *hybridkem.PrivateKey) error {
	return skipUnopened(&bytes.Buffer{}, &s.w.flags, []byte("orders"), s.p.ShortID(), seq, hash, sk, s.p.PublicKey(), s.src)
}

func (s *skipWorld) record(t *testing.T) consumerRecord {
	t.Helper()
	rec, err := loadConsumerRecord(s.recPath, []byte("orders"), s.p.ShortID())
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func wantRefusal(t *testing.T, err error, text string) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), text) {
		t.Fatalf("want a refusal with %q, got %v", text, err)
	}
}

// The whole way out: the very first message of a new reader is for another key, the read names the skip, the skip
// settles it as a dead letter, and the next message is received.
func TestSkipThenTheNextMessageIsReceived(t *testing.T) {
	s := newSkipWorld(t)
	_, err := s.receive(s.mine)
	wantRefusal(t, err, fmt.Sprintf("queue ack --skip-unopened --sequence 1 --entry-hash %x", s.hash[0]))
	wantRefusal(t, err, "--consumer-private-file is the key this message was sealed to")
	if err := s.skip(1, s.hash[0], s.mine); err != nil {
		t.Fatal(err)
	}
	rec := s.record(t)
	if rec.AckedSequence != 1 || rec.AckedEntryHash != hex.EncodeToString(s.hash[0][:]) || rec.Delivered != nil ||
		len(rec.Dead) != 1 || rec.Dead[0] != 1 || !rec.Quorum {
		t.Fatalf("the record must be one dead letter further, got %+v", rec)
	}
	wantRefusal(t, s.skip(1, s.hash[0], s.mine), "is not the next")
	out, err := s.receive(s.mine)
	if err != nil || !strings.Contains(out, `"sequence":2`) {
		t.Fatalf("message 2 must be received after the skip, got %q, %v", out, err)
	}
	wantRefusal(t, s.skip(2, s.hash[1], s.mine), "is open for this consumer")
}

// A message that opens, one that is not the next, and another hash are refused, and the record does not change.
func TestSkipRefusesWhatMayNotBeSkipped(t *testing.T) {
	s := newSkipWorld(t)
	wantRefusal(t, s.skip(1, s.hash[0], s.them), "opens with this key")
	wantRefusal(t, s.skip(2, s.hash[1], s.mine), "is not the next entry")
	wantRefusal(t, s.skip(1, [32]byte{0xEE}, s.mine), "not the hash given")
	if rec := s.record(t); rec.AckedSequence != 0 || rec.Delivered != nil || len(rec.Dead) != 0 {
		t.Fatalf("a refused skip must change nothing, got %+v", rec)
	}
}

// Replicas that agree on the header but return a wrong body or signature cannot make a message look unreadable:
// nothing may be skipped, and the read does not name the skip.
func TestLyingRepliesAreNeverAReasonToSkip(t *testing.T) {
	s := newSkipWorld(t)
	producer := s.p.ShortID()
	lies := map[string]func(*queuev1.ReceiveResponse){
		"does not match the entry's ciphertext_hash": func(r *queuev1.ReceiveResponse) { r.Ciphertext = []byte("not the body") },
		"signature does not verify":                  func(r *queuev1.ReceiveResponse) { r.Signature[len(r.Signature)-1] ^= 1 },
	}
	for want, lie := range lies {
		for _, sk := range []*hybridkem.PrivateKey{s.them, s.mine} { // readable, and really unreadable
			d, resps := s.w.read(1, 3, 10*time.Second)
			if d.Verdict != queueconsume.Deliver {
				t.Fatalf("want an agreed entry, got %v (%s)", d.Verdict, d.Detail)
			}
			for _, r := range resps {
				lie(r)
			}
			err := checkSkippable(d, resps, []byte("orders"), producer, 1, s.hash[0], s.p.PublicKey(), sk)
			wantRefusal(t, err, want)
			rec := consumerRecord{}
			err = refuseUnopened(rec, d, resps, []byte("orders"), producer, s.p.PublicKey(), sk)
			wantRefusal(t, err, want)
			if strings.Contains(err.Error(), "--skip-unopened") {
				t.Fatalf("the read must not name the skip, got %v", err)
			}
		}
	}
	// One honest replica among the agreeing ones is enough to know: the message opens, so it is not skipped.
	d, resps := s.w.read(1, 3, 10*time.Second)
	for _, r := range resps[:4] {
		r.Ciphertext = []byte("not the body")
	}
	wantRefusal(t, checkSkippable(d, resps, []byte("orders"), producer, 1, s.hash[0], s.p.PublicKey(), s.them), "opens with this key")
}

// A wrong --producer-pub-file is the caller's mistake, not an unreadable message.
func TestSkipRefusesAnotherProducerKey(t *testing.T) {
	s := newSkipWorld(t)
	d, resps := s.w.read(1, 3, 10*time.Second)
	err := checkSkippable(d, resps, []byte("orders"), s.p.ShortID(), 1, s.hash[0], quorumProducer(t).PublicKey(), s.mine)
	wantRefusal(t, err, "is not the producer asked for")
}

// Replicas that disagree are never skipped, whatever hash is named.
func TestSkipRefusesAReplicaDisagreement(t *testing.T) {
	p := quorumProducer(t)
	x := signedEntry(t, p, 1, 5, []byte("first version"))
	y := signedEntry(t, p, 1, 6, []byte("second version"))
	z := signedEntry(t, p, 1, 7, []byte("third version"))
	w := newQuorumWorld(t, p, []storedEntry{x}, []storedEntry{y}, []storedEntry{z})
	d, resps := w.read(1, 2, 10*time.Second)
	err := checkSkippable(d, resps, []byte("orders"), p.ShortID(), 1, [32]byte{}, p.PublicKey(), nil)
	wantRefusal(t, err, "never skipped")
}

// An entry that does not continue the acknowledged chain is a fork: it is refused, not skipped.
func TestSkipRefusesAnEntryOffTheChain(t *testing.T) {
	s := newSkipWorld(t)
	producer := s.p.ShortID()
	rec := consumerRecord{QueueID: hex.EncodeToString([]byte("orders")), ProducerKey: hex.EncodeToString(producer[:]),
		AckedSequence: 1, AckedEntryHash: strings.Repeat("ab", 32), Quorum: true}
	if err := saveConsumerRecord(s.recPath, rec); err != nil {
		t.Fatal(err)
	}
	// The replicas move to message 2 for this consumer once message 1 is settled there.
	for _, r := range s.w.replicas {
		if err := ackFrom(s.w.flags, []byte("orders"), producer)(r, 1, s.hash[0], false); err != nil {
			t.Fatal(err)
		}
	}
	wantRefusal(t, s.skip(2, s.hash[1], s.them), "does not continue the acknowledged chain")
	_, err := s.receive(s.them)
	wantRefusal(t, err, "does not continue the acknowledged chain")
	if got := s.record(t); got.AckedSequence != 1 || got.Delivered != nil {
		t.Fatalf("a refused skip must change nothing, got %+v", got)
	}
}

// A skip that reaches fewer replicas than the quorum stays marked as never opened: it cannot be acknowledged as
// processed, and the next receive, or the same skip, finishes it.
func TestSkipBelowAQuorumIsFinishedLater(t *testing.T) {
	for _, again := range []string{"receive", "skip"} {
		s := newSkipWorld(t)
		producer := s.p.ShortID()
		rec := s.record(t)
		if err := rec.acceptDelivery(1, s.hash[0], [32]byte{}); err != nil {
			t.Fatal(err)
		}
		rec.Delivered.Unopened = true
		one := func(r replicaRef, seq uint64, h [32]byte, dead bool) error {
			if r.addr != s.w.replicas[0].addr {
				return errors.New("away")
			}
			return ackFrom(s.w.flags, []byte("orders"), producer)(r, seq, h, dead)
		}
		wantRefusal(t, settleSkip(&bytes.Buffer{}, s.recPath, &rec, s.w.replicas, 3, s.src, one), "below the write quorum")
		if got := s.record(t); got.AckedSequence != 0 || got.Delivered == nil || !got.Delivered.Unopened {
			t.Fatalf("the record must keep the unfinished skip, got %+v", got)
		}
		wantRefusal(t, ackQuorum(&bytes.Buffer{}, &s.w.flags, []byte("orders"), producer, 1, s.src), "never opened")
		wantRefusal(t, runQueueAck([]string{"--wallet", s.w.flags.wallet, "--genesis-hex", s.w.flags.genesisHex, "--lease-id", "7",
			"--agent", s.w.replicas[0].addr, "--provider-hex", s.w.replicas[0].providerHex, "--queue-id", "orders",
			"--producer-hex", hex.EncodeToString(producer[:]), "--sequence", "1"}, &bytes.Buffer{}), "never opened")
		var err error
		if again == "receive" {
			_, err = s.receive(s.mine)
		} else {
			err = s.skip(1, s.hash[0], s.mine)
		}
		if err != nil {
			t.Fatalf("%s must finish the skip: %v", again, err)
		}
		if got := s.record(t); got.AckedSequence != 1 || got.Delivered != nil || len(got.Dead) != 1 {
			t.Fatalf("%s must leave one dead letter, got %+v", again, got)
		}
		if out, err := s.receive(s.mine); err != nil || !strings.Contains(out, `"sequence":2`) {
			t.Fatalf("message 2 must follow, got %q, %v", out, err)
		}
	}
}

// A reader with no record starts at the sequence a quorum agrees on (QG269), so a skip of its first message
// is allowed only there: the quorum must put the start at that sequence, and never at another one.
func TestFreshReaderSkipsOnlyAtTheQuorumsStart(t *testing.T) {
	resp := func(seq uint64) *queuev1.ReceiveResponse { return &queuev1.ReceiveResponse{Sequence: seq} }
	agreeOn2 := []*queuev1.ReceiveResponse{resp(2), resp(2), nil}

	rec := consumerRecord{}
	if err := checkFreshStart(&rec, agreeOn2, 2, 2); err != nil {
		t.Fatalf("a quorum that starts at 2 must allow a skip of 2: %v", err)
	}
	if rec.AckedSequence != 1 || rec.StartedAt != 2 || !rec.Quorum {
		t.Fatalf("the record must start at 2 with the quorum flag, got acked %d started %d quorum %v",
			rec.AckedSequence, rec.StartedAt, rec.Quorum)
	}

	rec = consumerRecord{}
	if err := checkFreshStart(&rec, agreeOn2, 2, 3); err == nil {
		t.Fatal("a skip of 3 must be refused when the quorum starts at 2")
	}
	if err := checkFreshStart(&consumerRecord{}, []*queuev1.ReceiveResponse{resp(2), nil, nil}, 2, 2); err == nil {
		t.Fatal("one answer is below the quorum: no start may be taken")
	}
	if err := checkFreshStart(&consumerRecord{}, []*queuev1.ReceiveResponse{resp(5), resp(5), nil}, 2, 1); err == nil {
		t.Fatal("sequence 1 must be refused when the quorum says the queue starts later")
	}
}
