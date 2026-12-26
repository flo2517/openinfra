package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuepayload"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// sealedEntries seals one entry per sequence with one consumer key, so one
// reader opens all of them. Each body is "order #<sequence>". The sequences
// must be contiguous and ascending: each entry names the one before it.
func sealedEntries(t *testing.T, p *compositesig.PrivateKey, seqs ...uint64) (map[uint64]storedEntry, *hybridkem.PrivateKey) {
	t.Helper()
	pk, sk, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	out := map[uint64]storedEntry{}
	var prev [32]byte
	for _, seq := range seqs {
		ct, ph, err := queuepayload.Seal(pk, []byte("orders"), p.ShortID(), seq, []byte(fmt.Sprintf("order #%d", seq)))
		if err != nil {
			t.Fatal(err)
		}
		e := queueentry.Entry{
			QueueID: []byte("orders"), ProducerKey: p.ShortID(), Sequence: seq,
			Group: []byte("g"), PayloadHash: ph, CiphertextHash: sha256.Sum256(ct), Deadline: 1000,
			PrevEntryHash: prev,
		}
		core, err := queueentry.CoreBytes(e)
		if err != nil {
			t.Fatal(err)
		}
		sig, err := p.Sign("openinfra-queue-entry-v1", core)
		if err != nil {
			t.Fatal(err)
		}
		eh, err := queueentry.EntryHash(e)
		if err != nil {
			t.Fatal(err)
		}
		prev = eh
		out[seq] = storedEntry{e: e, sig: sig, ct: ct}
	}
	return out, sk
}

// pick takes the entries at the given sequences, in order, from a sealed set.
func pick(e map[uint64]storedEntry, seqs ...uint64) []storedEntry {
	var out []storedEntry
	for _, s := range seqs {
		out = append(out, e[s])
	}
	return out
}

// freedReplica is a replica that holds held (contiguous from its first
// sequence) and has freed the sequences in freed: it answers its first
// sequence the reader has not acknowledged.
type freedReplica struct {
	held  []storedEntry
	freed []uint64
}

// newFreedWorld is newQuorumWorld with a freed list per replica.
func newFreedWorld(t *testing.T, p *compositesig.PrivateKey, replicas ...freedReplica) *quorumWorld {
	t.Helper()
	seed := bytes.Repeat([]byte{7}, 32)
	var consumer [32]byte
	copy(consumer[:], ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))
	genesis := [32]byte{1, 2, 3}
	wallet := filepath.Join(t.TempDir(), "wallet.seed")
	if err := os.WriteFile(wallet, seed, 0o600); err != nil {
		t.Fatal(err)
	}
	w := &quorumWorld{producer: p}
	for i, r := range replicas {
		var provider [32]byte
		provider[0] = byte(0xB0 + i)
		addr := startEntryNode(t, consumer, genesis, provider, p, r.held, r.freed...)
		w.replicas = append(w.replicas, replicaRef{providerHex: hex.EncodeToString(provider[:]), provider: provider, addr: addr})
	}
	w.flags = queueFlags{wallet: wallet, genesisHex: hex.EncodeToString(genesis[:]), leaseID: 7,
		queueID: "orders", ttl: 5 * time.Minute}
	w.req = &queuev1.ReceiveRequest{QueueId: []byte("orders"), VisibilityBlocks: 0, MaxReceives: 3,
		ProducerKey: producerShortID(p)}
	return w
}

// readerStart is one reader over the world's replicas, with the policy stubbed
// to a write quorum of 3.
type readerStart struct {
	w       *quorumWorld
	sk      *hybridkem.PrivateKey
	pinned  []byte
	src     quorumSource
	pol     recoverPolicy
	recPath string
}

func newReaderStart(t *testing.T, w *quorumWorld, p *compositesig.PrivateKey, sk *hybridkem.PrivateKey) *readerStart {
	t.Helper()
	s := &readerStart{w: w, sk: sk, pinned: p.PublicKey(), src: quorumSource{timeout: 10 * time.Second},
		recPath: consumerRecordPath(w.flags.wallet, []byte("orders"))}
	ids := make([][32]byte, 0, len(w.replicas))
	for _, r := range w.replicas {
		ids = append(ids, r.provider)
		s.src.addresses = append(s.src.addresses, replicaRef{providerHex: r.providerHex, provider: r.provider, addr: r.addr})
	}
	s.pol = recoverPolicy{replicas: ids, quorum: 3, maxReceives: 3}
	return s
}

// read runs one read and returns what was printed on the output, what was
// printed as the reader-start notice, and the error.
func (s *readerStart) read(t *testing.T) (string, string, error) {
	t.Helper()
	prevLoader := recoverPolicyLoader
	recoverPolicyLoader = func(string, string, string, []byte) (recoverPolicy, error) { return s.pol, nil }
	defer func() { recoverPolicyLoader = prevLoader }()
	prevNotice := readNoticeWriter
	var notice bytes.Buffer
	readNoticeWriter = &notice
	defer func() { readNoticeWriter = prevNotice }()
	var out bytes.Buffer
	err := receiveQuorum(&out, &s.w.flags, []byte("orders"), s.w.req, s.src, s.sk, s.pinned)
	return out.String(), notice.String(), err
}

func openedText(seq uint64) string {
	return base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf("order #%d", seq)))
}

// Entries 1 to 4 are freed on three replicas, one replica is behind at 1, and
// one holds nothing. The quorum's third-highest answer is 5, so the reader
// starts at 5, says so on the notice output, and opens entry 5.
func TestFreshReaderStartsAtTheQuorumSequenceWithANotice(t *testing.T) {
	p := quorumProducer(t)
	e, sk := sealedEntries(t, p, 1, 2, 3, 4, 5)
	freedHere := freedReplica{held: pick(e, 1, 2, 3, 4, 5), freed: []uint64{1, 2, 3, 4}}
	w := newFreedWorld(t, p, freedHere, freedHere, freedHere,
		freedReplica{held: pick(e, 1, 2, 3, 4, 5)}, freedReplica{})
	s := newReaderStart(t, w, p, sk)
	out, notice, err := s.read(t)
	if err != nil {
		t.Fatalf("a fresh reader must start at the quorum's sequence: %v", err)
	}
	if !strings.Contains(notice, "starts at sequence 5") {
		t.Fatalf("the start must be stated on the notice output, got %q", notice)
	}
	if !strings.Contains(out, openedText(5)) || strings.Contains(out, openedText(1)) {
		t.Fatalf("the reader must print entry 5 only, got %q", out)
	}
	saved, err := loadConsumerRecord(s.recPath, []byte("orders"), p.ShortID())
	if err != nil {
		t.Fatal(err)
	}
	if saved.StartedAt != 5 || saved.Delivered == nil || saved.Delivered.Sequence != 5 {
		t.Fatalf("record after the start = %+v", saved)
	}
}

// One replica claims entry 9 (it freed 1 to 8) while the other four hold
// entry 1. The claim alone cannot move the start: the reader reads entry 1,
// with no notice.
func TestALyingReplicaClaimingAHigherSequenceDoesNotMoveTheStart(t *testing.T) {
	p := quorumProducer(t)
	e, sk := sealedEntries(t, p, 1, 2, 3, 4, 5, 6, 7, 8, 9)
	honest := freedReplica{held: pick(e, 1)}
	w := newFreedWorld(t, p, honest, honest, honest, honest,
		freedReplica{held: pick(e, 1, 2, 3, 4, 5, 6, 7, 8, 9), freed: []uint64{1, 2, 3, 4, 5, 6, 7, 8}})
	s := newReaderStart(t, w, p, sk)
	out, notice, err := s.read(t)
	if err != nil {
		t.Fatalf("four replicas agree on entry 1: %v", err)
	}
	if notice != "" {
		t.Fatalf("no entry was freed for this reader, so there is no notice, got %q", notice)
	}
	if !strings.Contains(out, openedText(1)) {
		t.Fatalf("the reader must print entry 1, got %q", out)
	}
	saved, err := loadConsumerRecord(s.recPath, []byte("orders"), p.ShortID())
	if err != nil {
		t.Fatal(err)
	}
	if saved.StartedAt != 0 || saved.Delivered == nil || saved.Delivered.Sequence != 1 {
		t.Fatalf("record after the read = %+v", saved)
	}
}

// A reader that already has a record and finds a gap is refused, never started
// at the gap, and prints nothing.
func TestAReaderWithARecordThatFindsAGapIsRefused(t *testing.T) {
	p := quorumProducer(t)
	e, sk := sealedEntries(t, p, 1, 2, 3, 4, 5)
	freedHere := freedReplica{held: pick(e, 1, 2, 3, 4, 5), freed: []uint64{1, 2, 3, 4}}
	w := newFreedWorld(t, p, freedHere, freedHere, freedHere,
		freedReplica{held: pick(e, 1, 2, 3, 4, 5)}, freedReplica{})
	s := newReaderStart(t, w, p, sk)
	producer := p.ShortID()
	if err := saveConsumerRecord(s.recPath, consumerRecord{QueueID: hex.EncodeToString([]byte("orders")),
		ProducerKey: hex.EncodeToString(producer[:])}); err != nil {
		t.Fatal(err)
	}
	out, notice, err := s.read(t)
	if err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("a reader with a record must refuse the gap, got out %q err %v", out, err)
	}
	if notice != "" || out != "" {
		t.Fatalf("nothing may be printed for the gap, got out %q notice %q", out, notice)
	}
	saved, err := loadConsumerRecord(s.recPath, []byte("orders"), producer)
	if err != nil {
		t.Fatal(err)
	}
	if saved.StartedAt != 0 || saved.Delivered != nil || saved.AckedSequence != 0 {
		t.Fatalf("the record must not move, got %+v", saved)
	}
}

// Nothing is freed: four replicas hold entry 1, so the reader reads it with no notice.
func TestNothingFreedPrintsNoNotice(t *testing.T) {
	p := quorumProducer(t)
	e, sk := sealedEntries(t, p, 1)
	honest := freedReplica{held: pick(e, 1)}
	w := newFreedWorld(t, p, honest, honest, honest, honest, freedReplica{})
	s := newReaderStart(t, w, p, sk)
	out, notice, err := s.read(t)
	if err != nil {
		t.Fatalf("a read with nothing freed must deliver: %v", err)
	}
	if notice != "" || !strings.Contains(out, openedText(1)) {
		t.Fatalf("out %q, notice %q", out, notice)
	}
}

// Two replicas say the entries before 5 are gone: that is not a quorum, so the
// reader does not start anywhere and creates no record.
func TestTwoAnswersAreNotAQuorumToStart(t *testing.T) {
	p := quorumProducer(t)
	e, sk := sealedEntries(t, p, 1, 2, 3, 4, 5)
	freedHere := freedReplica{held: pick(e, 1, 2, 3, 4, 5), freed: []uint64{1, 2, 3, 4}}
	w := newFreedWorld(t, p, freedHere, freedHere, freedReplica{}, freedReplica{}, freedReplica{})
	s := newReaderStart(t, w, p, sk)
	out, notice, err := s.read(t)
	if err == nil {
		t.Fatalf("two answers must not start a reader, got out %q", out)
	}
	if notice != "" {
		t.Fatalf("no notice without a start, got %q", notice)
	}
	if _, statErr := os.Stat(s.recPath); !os.IsNotExist(statErr) {
		t.Fatalf("no record may be created, stat err %v", statErr)
	}
}

// ack acknowledges one sequence through the quorum path.
func (s *readerStart) ack(t *testing.T, seq uint64) {
	t.Helper()
	prev := recoverPolicyLoader
	recoverPolicyLoader = func(string, string, string, []byte) (recoverPolicy, error) { return s.pol, nil }
	defer func() { recoverPolicyLoader = prev }()
	var out bytes.Buffer
	if err := ackQuorum(&out, &s.w.flags, []byte("orders"), [32]byte(s.w.req.ProducerKey), seq, s.src); err != nil {
		t.Fatalf("ack %d: %v", seq, err)
	}
}

// A reader that lost its record looks new: nothing was freed, and the replicas
// skip the entries it acknowledged itself. It goes on after them, and the notice
// names the missing record, so it does not only say that entries were freed.
func TestAReaderThatLostItsRecordIsToldSo(t *testing.T) {
	p := quorumProducer(t)
	e, sk := sealedEntries(t, p, 1, 2, 3)
	all := freedReplica{held: pick(e, 1, 2, 3)}
	s := newReaderStart(t, newFreedWorld(t, p, all, all, all, all, all), p, sk)
	for seq := uint64(1); seq <= 2; seq++ {
		if _, notice, err := s.read(t); err != nil || notice != "" {
			t.Fatalf("read %d: notice %q err %v", seq, notice, err)
		}
		s.ack(t, seq)
	}
	if err := os.Remove(s.recPath); err != nil {
		t.Fatal(err)
	}
	out, notice, err := s.read(t)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, openedText(3)) {
		t.Fatalf("the reader must go on at entry 3, got %q", out)
	}
	for _, want := range []string{s.recPath, "starts at sequence 3", "record is LOST"} {
		if !strings.Contains(notice, want) {
			t.Fatalf("the notice must contain %q, got %q", want, notice)
		}
	}
}

// After its start the reader goes on through the usual chain check, with one
// replica still behind and one missing, and the notice is not repeated.
func TestAStartedReaderReadsTheNextEntryWithNoSecondNotice(t *testing.T) {
	p := quorumProducer(t)
	e, sk := sealedEntries(t, p, 1, 2, 3, 4, 5, 6)
	freedHere := freedReplica{held: pick(e, 1, 2, 3, 4, 5, 6), freed: []uint64{1, 2, 3, 4}}
	s := newReaderStart(t, newFreedWorld(t, p, freedHere, freedHere, freedHere,
		freedReplica{held: pick(e, 1, 2, 3, 4, 5, 6)}, freedReplica{}), p, sk)
	if _, _, err := s.read(t); err != nil {
		t.Fatal(err)
	}
	s.ack(t, 5)
	out, notice, err := s.read(t)
	if err != nil || notice != "" || !strings.Contains(out, openedText(6)) {
		t.Fatalf("out %q notice %q err %v", out, notice, err)
	}
}

// The entries before 3 are freed on a quorum, and entry 3 is sealed to an earlier reader. The new reader is told how to
// skip it, can skip only that one, is told where it starts, and then receives entry 4.
func TestFreshReaderSkipsItsUnreadableFirstMessageAfterFreedOnes(t *testing.T) {
	p := quorumProducer(t)
	earlierPub, _, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	myPub, mine, err := hybridkem.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	var all []storedEntry
	hashes := map[uint64][32]byte{}
	var prev [32]byte
	for seq := uint64(1); seq <= 4; seq++ {
		pk := earlierPub
		if seq == 4 {
			pk = myPub
		}
		e, h := sealedFor(t, p, pk, seq, prev, fmt.Sprintf("order #%d", seq))
		all, hashes[seq], prev = append(all, e), h, h
	}
	freed := freedReplica{held: all, freed: []uint64{1, 2}}
	// One replica is behind and one claims a later start: neither moves it.
	w := newFreedWorld(t, p, freed, freed, freed, freedReplica{held: all}, freedReplica{held: all, freed: []uint64{1, 2, 3}})
	s := newReaderStart(t, w, p, mine)
	out, notice, err := s.read(t)
	want := fmt.Sprintf("--skip-unopened --sequence 3 --entry-hash %x", hashes[3])
	if err == nil || !strings.Contains(err.Error(), want) || out != "" || notice != "" {
		t.Fatalf("the read must name the skip of entry 3 and print nothing, got %q, %q, %v", out, notice, err)
	}
	skip := func(seq uint64) (string, error) {
		prevLoader, prevNotice := recoverPolicyLoader, readNoticeWriter
		var said bytes.Buffer
		recoverPolicyLoader = func(string, string, string, []byte) (recoverPolicy, error) { return s.pol, nil }
		readNoticeWriter = &said
		defer func() { recoverPolicyLoader, readNoticeWriter = prevLoader, prevNotice }()
		err := skipUnopened(&bytes.Buffer{}, &w.flags, []byte("orders"), p.ShortID(), seq, hashes[seq], mine, p.PublicKey(), s.src)
		return said.String(), err
	}
	for _, seq := range []uint64{1, 2, 4} {
		if said, err := skip(seq); err == nil || !strings.Contains(err.Error(), "expected 3") || said != "" {
			t.Fatalf("only entry 3 may be skipped, got %q, %v for %d", said, err, seq)
		}
	}
	if !recordIsNew(s.recPath) {
		t.Fatal("a refused skip must leave no record")
	}
	said, err := skip(3)
	if err != nil || !strings.Contains(said, "starts at sequence 3") {
		t.Fatalf("the skip of entry 3 must pass and state the start, got %q, %v", said, err)
	}
	out, notice, err = s.read(t)
	if err != nil || !strings.Contains(out, openedText(4)) || notice != "" {
		t.Fatalf("entry 4 must follow, got %q, %q, %v", out, notice, err)
	}
	rec, err := loadConsumerRecord(s.recPath, []byte("orders"), p.ShortID())
	if err != nil || rec.StartedAt != 3 || rec.AckedSequence != 3 || len(rec.Dead) != 1 || rec.Delivered == nil || rec.Delivered.Sequence != 4 {
		t.Fatalf("record after the skip and the read = %+v, %v", rec, err)
	}
}
