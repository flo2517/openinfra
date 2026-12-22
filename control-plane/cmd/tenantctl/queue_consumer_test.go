package main

import (
	"path/filepath"
	"strings"
	"testing"
)

func hash32(b byte) [32]byte { return [32]byte{b} }

// The record accepts the chain in order, refuses replay, gaps, forks and an ack
// with nothing opened, and keeps its state across a save and load.
func TestConsumerRecordFollowsTheChain(t *testing.T) {
	queue := []byte("orders")
	producer := hash32(9)
	var rec consumerRecord
	rec, err := loadConsumerRecord(filepath.Join(t.TempDir(), "none.consumer"), queue, producer)
	if err != nil {
		t.Fatal(err)
	}
	// The first entry names the zero hash as its predecessor.
	if err := rec.acceptDelivery(1, hash32(1), [32]byte{}); err != nil {
		t.Fatalf("first entry: %v", err)
	}
	// Redelivery of the opened entry is allowed.
	if err := rec.acceptDelivery(1, hash32(1), [32]byte{}); err != nil {
		t.Fatalf("redelivery of the opened entry: %v", err)
	}
	// Another entry at the same sequence while one is opened is refused.
	if err := rec.acceptDelivery(1, hash32(7), [32]byte{}); err == nil {
		t.Fatal("a different entry at the opened sequence must be refused")
	}
	if err := rec.acknowledge(1); err != nil {
		t.Fatal(err)
	}
	// Replay of acknowledged entry 1.
	if err := rec.acceptDelivery(1, hash32(1), [32]byte{}); err == nil || !strings.Contains(err.Error(), "replayed") {
		t.Fatalf("replay must be refused, got %v", err)
	}
	// Entry 3 after 1 is a skip: withholding.
	if err := rec.acceptDelivery(3, hash32(3), hash32(2)); err == nil || !strings.Contains(err.Error(), "withholding") {
		t.Fatalf("a skipped sequence must be refused, got %v", err)
	}
	// Entry 2 must name entry 1 as its predecessor.
	if err := rec.acceptDelivery(2, hash32(2), hash32(5)); err == nil || !strings.Contains(err.Error(), "does not continue") {
		t.Fatalf("a fork at sequence 2 must be refused, got %v", err)
	}
	if err := rec.acceptDelivery(2, hash32(2), hash32(1)); err != nil {
		t.Fatalf("the correct successor: %v", err)
	}
	// Saving and loading keeps the opened entry: an ack still works after a restart.
	path := filepath.Join(t.TempDir(), "orders.consumer")
	if err := saveConsumerRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	back, err := loadConsumerRecord(path, queue, producer)
	if err != nil {
		t.Fatal(err)
	}
	if err := back.acknowledge(2); err != nil {
		t.Fatalf("ack after restart: %v", err)
	}
	if back.AckedSequence != 2 {
		t.Fatalf("acked = %d", back.AckedSequence)
	}
}

// Acknowledging a sequence that was not opened is refused.
func TestAckNeedsAnOpenedSequence(t *testing.T) {
	var rec consumerRecord
	if err := rec.acknowledge(1); err == nil {
		t.Fatal("ack with nothing opened must be refused")
	}
	if err := rec.acceptDelivery(1, hash32(1), [32]byte{}); err != nil {
		t.Fatal(err)
	}
	if err := rec.acknowledge(2); err == nil {
		t.Fatal("ack of a sequence other than the opened one must be refused")
	}
}

// A record that names another queue or producer is refused on load.
func TestConsumerRecordRefusesAnotherChain(t *testing.T) {
	path := filepath.Join(t.TempDir(), "orders.consumer")
	rec, _ := loadConsumerRecord(path, []byte("orders"), hash32(9))
	if err := saveConsumerRecord(path, rec); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConsumerRecord(path, []byte("other"), hash32(9)); err == nil {
		t.Fatalf("another queue's record must be refused, got %v", err)
	}
}
