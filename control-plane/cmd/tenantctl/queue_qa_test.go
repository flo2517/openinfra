package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueconsume"
	"github.com/openinfra/network/internal/queueentry"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// QA1, probe A: reads that deliver but never reach the record leave no trace on
// the replicas. Four reads in a row, none acked, all deliver the same entry.
// Before the fix the third read dead-lettered it and the fourth was refused.
func TestQA1ReadsThatDeliverButNeverAckLeaveNoTrace(t *testing.T) {
	p := quorumProducer(t)
	x := signedEntry(t, p, 1, 5, []byte("read four times, acked once"))
	w := newQuorumWorld(t, p, []storedEntry{x}, []storedEntry{x}, []storedEntry{x})
	for i := 1; i <= 4; i++ {
		d, _ := w.read(1, 2, 10*time.Second)
		if d.Verdict != queueconsume.Deliver || d.Agree != 3 {
			t.Fatalf("read %d: %v agree %d (%s); a read must not use up the entry", i, d.Verdict, d.Agree, d.Detail)
		}
	}
}

// QA1, probe B: a replica that answers late three times is not dead-lettered
// by its misses. Once it answers fast, all three agree again.
func TestQA1ALateReplicaIsNotDeadLettered(t *testing.T) {
	p := quorumProducer(t)
	x := signedEntry(t, p, 1, 5, []byte("late three times"))
	w := newQuorumWorld(t, p, []storedEntry{x}, []storedEntry{x}, []storedEntry{x})
	late := w.replicas[1].providerHex
	for i := 0; i < 3; i++ {
		call := func(r replicaRef) (*queuev1.ReceiveResponse, error) {
			if r.providerHex == late {
				time.Sleep(2 * time.Second)
			}
			return receiveFrom(w.flags, w.req)(r)
		}
		quorumReceive(w.replicas, 1, 2, []byte("orders"), p.ShortID(), 300*time.Millisecond, call)
	}
	d, _ := w.read(1, 2, 10*time.Second)
	if d.Verdict != queueconsume.Deliver || d.Agree != 3 || len(d.Missing) != 0 {
		t.Fatalf("after the late reads all three must agree: %v agree %d missing %v (%s)", d.Verdict, d.Agree, d.Missing, d.Detail)
	}
}

// QA2: the first agreeing replica has the right header and a wrong body. The read
// must open from the next agreeing replica, not block on the first. The body
// check is the ciphertext hash in the header, which openReceived also verifies.
func TestQA2OpensFromTheNextAgreeingReplicaWhenABodyIsWrong(t *testing.T) {
	p := quorumProducer(t)
	ct := []byte("the real body")
	x := signedEntry(t, p, 1, 5, ct)
	w := newQuorumWorld(t, p, []storedEntry{x}, []storedEntry{x}, []storedEntry{x})
	// Replica 0 answers with the right header and a body that does not match it.
	call := func(r replicaRef) (*queuev1.ReceiveResponse, error) {
		resp, err := receiveFrom(w.flags, w.req)(r)
		if err == nil && r.providerHex == w.replicas[0].providerHex {
			resp.Ciphertext = []byte("tampered body")
		}
		return resp, err
	}
	d, resps := quorumReceive(w.replicas, 1, 2, []byte("orders"), p.ShortID(), 10*time.Second, call)
	if d.Verdict != queueconsume.Deliver {
		t.Fatalf("setup: %v %s", d.Verdict, d.Detail)
	}
	idx := agreeingWith(resps, []byte("orders"), p.ShortID(), d.Chosen)
	opens := func(r *queuev1.ReceiveResponse) error {
		if sha256.Sum256(r.Ciphertext) != [32]byte(r.CiphertextHash) {
			return errors.New("body does not match its hash")
		}
		return nil
	}
	i := firstOpenable(resps, idx, opens)
	if i < 0 || i == 0 {
		t.Fatalf("the read must open from a replica whose body verifies, got index %d (agreeing %v)", i, idx)
	}
	if !bytes.Equal(resps[i].Ciphertext, ct) {
		t.Fatal("the opened body must be the real one")
	}
}

// QA3: a replica that holds a different entry at the sequence being acked is not
// acked, even though it reports that sequence. The owed debt for it stays.
func TestQA3AckChecksTheEntryHashNotOnlyTheSequence(t *testing.T) {
	p := quorumProducer(t)
	e1 := signedEntry(t, p, 1, 5, []byte("first"))
	chain := chainOf(t, p, 2)
	_ = e1
	// The honest second entry, and a forged one at the same sequence with the same predecessor.
	honest := chain[1]
	forged := forgedAt(t, p, 2, chain[0], []byte("forged"))
	w := newQuorumWorld(t, p,
		[]storedEntry{chain[0], honest}, []storedEntry{chain[0], honest}, []storedEntry{chain[0], forged})
	w.producer = p
	first, _ := w.read(1, 2, 10*time.Second)
	if first.Verdict != queueconsume.Deliver {
		t.Fatalf("setup: read 1: %v %s", first.Verdict, first.Detail)
	}
	recPath := filepath.Join(t.TempDir(), "rec.consumer")
	hash1, _ := queueentry.EntryHash(chain[0].e)
	rec := consumerRecord{QueueID: hex.EncodeToString([]byte("orders")), ProducerKey: hex.EncodeToString(producerShortIDBytes(p)),
		Delivered: &consumerEntry{Sequence: 1, EntryHash: hex.EncodeToString(hash1[:])}}
	ack := ackFrom(w.flags, []byte("orders"), p.ShortID())
	if err := finishAck(recPath, &rec, w.replicas, 2, 10*time.Second, ack, false); err != nil {
		t.Fatalf("ack 1: %v", err)
	}
	second, _ := w.read(2, 2, 10*time.Second)
	if second.Verdict != queueconsume.Deliver {
		t.Fatalf("setup: read 2 must deliver from the honest pair: %v %s", second.Verdict, second.Detail)
	}
	hash2, _ := queueentry.EntryHash(honest.e)
	rec.Delivered = &consumerEntry{Sequence: 2, EntryHash: hex.EncodeToString(hash2[:])}
	if err := finishAck(recPath, &rec, w.replicas, 2, 10*time.Second, ack, false); err != nil {
		t.Fatalf("ack 2 at a quorum of the honest replicas: %v", err)
	}
	if len(rec.Owed) != 1 || rec.Owed[0].Replica != w.replicas[2].providerHex || rec.Owed[0].Sequence != 2 {
		t.Fatalf("the replica with the forged entry must be owed, not acked: owed %+v", rec.Owed)
	}
}

// forgedAt is a signed entry at the given sequence with the same predecessor as
// prev but a different body: a second message at one sequence.
func forgedAt(t *testing.T, p *compositesig.PrivateKey, seq uint64, prev storedEntry, ct []byte) storedEntry {
	t.Helper()
	ph, err := queueentry.EntryHash(prev.e)
	if err != nil {
		t.Fatal(err)
	}
	e := queueentry.Entry{
		QueueID: []byte("orders"), ProducerKey: p.ShortID(), Sequence: seq,
		PrevEntryHash: ph, Group: []byte("g"), PayloadHash: [32]byte{9},
		CiphertextHash: sha256.Sum256(ct), Deadline: 1000,
	}
	core, err := queueentry.CoreBytes(e)
	if err != nil {
		t.Fatal(err)
	}
	sig, err := p.Sign("openinfra-queue-entry-v1", core)
	if err != nil {
		t.Fatal(err)
	}
	return storedEntry{e: e, sig: sig, ct: ct}
}
