package main

import (
	"strings"
	"testing"
)

// ADR-060 Amendment 7: a refused receive names the sequence to settle and the
// call that settles it, so a consumer is never stuck without knowing why.
func TestRefusedReceiveNamesTheSettleCall(t *testing.T) {
	rec := consumerRecord{Delivered: &consumerEntry{Sequence: 3, EntryHash: strings.Repeat("ab", 32)}}
	var next [32]byte
	err := rec.acceptDelivery(4, next, [32]byte{})
	if err == nil {
		t.Fatal("a receive over an opened sequence must be refused")
	}
	for _, want := range []string{"sequence 3", "--dead-letter", "queue ack"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("the refusal must contain %q, got: %v", want, err)
		}
	}
}

// The client's dead-letter settle moves the record past the sequence and keeps it
// listed as dead; the next receive then continues the chain at sequence 4.
func TestDeadLetterSettleAdvancesTheRecord(t *testing.T) {
	rec := consumerRecord{AckedSequence: 2, Delivered: &consumerEntry{Sequence: 3, EntryHash: strings.Repeat("cd", 32)}}
	if err := rec.deadLetter(3); err != nil {
		t.Fatal(err)
	}
	if rec.Delivered != nil || rec.AckedSequence != 3 {
		t.Fatalf("the record must move past sequence 3: %+v", rec)
	}
	if len(rec.Dead) != 1 || rec.Dead[0] != 3 {
		t.Fatalf("sequence 3 must be listed as dead: %v", rec.Dead)
	}
	// The next entry chains from the dead-lettered one, whose hash the record keeps.
	var prev, next [32]byte
	for i := range prev {
		prev[i] = 0xcd
	}
	if err := rec.acceptDelivery(4, next, prev); err != nil {
		t.Fatalf("after the settle, sequence 4 must be accepted: %v", err)
	}
}
