package main

import (
	"testing"
	"time"

	"github.com/openinfra/network/internal/queueconsume"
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
