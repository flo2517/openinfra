package main

import "testing"

// ADR-060 Amendment 5: a quorum settle that is refused below the write quorum
// must not move the consumer to quorum mode. The saved record keeps the flag off.
func TestRefusedQuorumSettleDoesNotSetTheFlag(t *testing.T) {
	p := quorumProducer(t)
	a := newAckWorld(t, p, 1, 3) // one holder: below a quorum of 2
	a.receiveOn(t, 0)
	if err := a.ack(t, &a.rec, 2, nil); err == nil {
		t.Fatal("below a quorum the settle must be refused")
	}
	stored, err := loadConsumerRecord(a.recPath, []byte("orders"), p.ShortID())
	if err != nil {
		t.Fatal(err)
	}
	if stored.Quorum {
		t.Fatal("a refused quorum settle must not set the quorum flag")
	}
}

// A quorum settle that succeeds sets the flag, saved with the record, and a
// later record keeps it: nothing clears it.
func TestSuccessfulQuorumSettleSetsTheFlagAndItStays(t *testing.T) {
	p := quorumProducer(t)
	a := newAckWorld(t, p, 3, 3)
	a.receiveOn(t, 0, 1, 2)
	if err := a.ack(t, &a.rec, 2, nil); err != nil {
		t.Fatalf("a settle at a quorum must succeed: %v", err)
	}
	stored, err := loadConsumerRecord(a.recPath, []byte("orders"), p.ShortID())
	if err != nil {
		t.Fatal(err)
	}
	if !stored.Quorum {
		t.Fatal("a successful quorum settle must set the quorum flag")
	}
	if err := markQuorum(a.recPath, []byte("orders"), p.ShortID()); err != nil {
		t.Fatal(err)
	}
	again, err := loadConsumerRecord(a.recPath, []byte("orders"), p.ShortID())
	if err != nil || !again.Quorum {
		t.Fatalf("the flag must stay set: %+v %v", again, err)
	}
}
