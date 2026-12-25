package main

import (
	"strings"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queueconsume"
)

// An agreed entry that does not open with this key may be skipped when the caller names its hash.
func TestSkipAcceptsAnAgreedEntryThatDoesNotOpen(t *testing.T) {
	p := quorumProducer(t)
	x := signedEntry(t, p, 1, 5, []byte("sealed to another reader"))
	w := newQuorumWorld(t, p, []storedEntry{x}, []storedEntry{x}, nil)
	d, resps := w.read(1, 2, 10*time.Second)
	if d.Verdict != queueconsume.Deliver {
		t.Fatalf("want an agreed entry, got %v (%s)", d.Verdict, d.Detail)
	}
	h, err := receivedEntryHash(resps[d.Chosen], []byte("orders"), p.ShortID())
	if err != nil {
		t.Fatal(err)
	}
	if err := checkSkippable(d, resps, []byte("orders"), p.ShortID(), 1, h, nil, nil); err != nil {
		t.Fatalf("an agreed, unopenable entry must be skippable: %v", err)
	}
}

// A wrong hash is refused, even for an agreed unopenable entry.
func TestSkipRefusesAWrongHash(t *testing.T) {
	p := quorumProducer(t)
	x := signedEntry(t, p, 1, 5, []byte("sealed to another reader"))
	w := newQuorumWorld(t, p, []storedEntry{x}, []storedEntry{x}, nil)
	d, resps := w.read(1, 2, 10*time.Second)
	if d.Verdict != queueconsume.Deliver {
		t.Fatalf("want an agreed entry, got %v (%s)", d.Verdict, d.Detail)
	}
	var wrong [32]byte
	wrong[0] = 0xEE
	err := checkSkippable(d, resps, []byte("orders"), p.ShortID(), 1, wrong, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "not the hash given") {
		t.Fatalf("a wrong hash must be refused by name, got %v", err)
	}
}

// Replicas that disagree are never skipped, whatever hash is named.
func TestSkipRefusesAReplicaDisagreement(t *testing.T) {
	p := quorumProducer(t)
	x := signedEntry(t, p, 1, 5, []byte("first version"))
	y := signedEntry(t, p, 1, 6, []byte("second version"))
	z := signedEntry(t, p, 1, 7, []byte("third version"))
	w := newQuorumWorld(t, p, []storedEntry{x}, []storedEntry{y}, []storedEntry{z})
	d, resps := w.read(1, 2, 10*time.Second)
	if d.Verdict == queueconsume.Deliver {
		t.Fatal("three different entries must not reach a quorum")
	}
	var zero [32]byte
	err := checkSkippable(d, resps, []byte("orders"), p.ShortID(), 1, zero, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "never skipped") {
		t.Fatalf("a disagreement must be refused as never skipped, got %v", err)
	}
}
