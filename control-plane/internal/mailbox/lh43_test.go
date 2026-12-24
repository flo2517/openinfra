package mailbox

import (
	"net/http"
	"testing"
)

// LH43: the end-block rule (a lease is over at its end block, with no grace margin) for the
// secret-update, snapshot-order and peer-record stores, as for the LH41 stores.

func TestAnActiveLeaseEndsAtItsEndBlockForSecretUpdates(t *testing.T) {
	server, validator, _, _ := testServer(t)
	h := server.Handler()
	validator.withLease(5, LeaseStateActive, true)
	validator.setEnd(5, 100)
	validator.setHead(99)
	putTestSecret(t, h, 5)
	server.SweepOnce(t.Context())
	if rec := getSecret(h, 5, secretTestSID()); rec.Code != http.StatusOK {
		t.Fatalf("the update was dropped before the end block: GET = %d", rec.Code)
	}
	validator.setHead(100)
	server.SweepOnce(t.Context())
	if rec := getSecret(h, 5, secretTestSID()); rec.Code != http.StatusNotFound {
		t.Fatalf("the update of a lease past its end block was kept: GET = %d", rec.Code)
	}
	body := validEnvelope()
	if rec := putSecret(h, 5, secretTestSID(), 2, body, consumerSecretSig(5, secretTestSID(), 2, body)); rec.Code != http.StatusConflict {
		t.Fatalf("secret PUT past the end block = %d, want 409", rec.Code)
	}
}

func TestAnActiveLeaseEndsAtItsEndBlockForSnapshotOrders(t *testing.T) {
	server, validator, _, _ := snapshotServer(t)
	h := server.Handler()
	validator.withLease(7, LeaseStateActive, false)
	validator.setEnd(7, 100)
	validator.setHead(99)
	body := validEnvelope()
	if rec := putSnapshotOrderReq(h, 7, 1, body, consumerOrderSig(7, 1, body)); rec.Code != http.StatusOK {
		t.Fatalf("PUT before the end block = %d", rec.Code)
	}
	server.SweepOnce(t.Context())
	if _, ok := server.orders.Get(7, 1); !ok {
		t.Fatal("the order was dropped before the end block")
	}
	validator.setHead(100)
	server.SweepOnce(t.Context())
	if _, ok := server.orders.Get(7, 1); ok {
		t.Fatal("orders of a lease past its end block were kept")
	}
	next := validEnvelope()
	if rec := putSnapshotOrderReq(h, 7, 2, next, consumerOrderSig(7, 2, next)); rec.Code != http.StatusConflict {
		t.Fatalf("snapshot order PUT past the end block = %d, want 409", rec.Code)
	}
}

func TestAnActiveLeaseEndsAtItsEndBlockForPeerRecords(t *testing.T) {
	m := newMesh(t)
	facts := m.chain.leases[1]
	facts.End = 500
	m.chain.leases[1] = facts
	m.chain.leases[2] = LeaseFacts{State: LeaseStateActive, Provider: m.chain.leases[2].Provider, End: 500}
	m.chain.finalized = 499
	m.expect("PUT before the end block", m.put(2, 1, m.record(1, 2, 1)), http.StatusOK)
	m.server.SweepOnce(t.Context())
	if got := m.server.peers.list(2); len(got) == 0 {
		t.Fatal("the peer record was dropped before the end block")
	}
	m.chain.finalized = 500
	m.server.SweepOnce(t.Context())
	if got := m.server.peers.list(2); len(got) != 0 {
		t.Fatal("peer records of a lease past its end block were kept")
	}
}
