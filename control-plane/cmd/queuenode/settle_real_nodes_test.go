package main

import (
	"context"
	"testing"

	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuenode"
)

// A settle round over the five real nodes with the real client: three nodes hold the consumer's ack.
func TestFiveSettleRoundOverTheRealPeerClient(t *testing.T) {
	env, store, r, _ := repairSetup(t, 3)
	pk := producerShortOf(env)
	var real []queuenode.RepairPeer
	for _, nd := range env.nodes[1:] {
		p, err := queuenode.DialGRPCPeer(nd.addr, nd.provider, env.callerKey, env.genesis)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
		real = append(real, p)
	}
	r.Peers = real
	if _, err := r.Repair(context.Background(), env.queueID[:], pk, 1, 3); err != nil {
		t.Fatal(err)
	}
	consumer := [32]byte{0xc0}
	st, err := store.Get(env.queueID[:], pk, 1)
	if err != nil {
		t.Fatal(err)
	}
	h, _ := queueentry.EntryHash(st.Entry)
	for _, nd := range env.nodes[1:4] {
		if err := nd.store.AckVerified(env.queueID[:], pk, consumer, 1, h); err != nil {
			t.Fatal(err)
		}
	}
	for _, p := range real {
		_, err := p.(queuenode.SettledPeer).Settled(context.Background(), queuenode.SettledQuery{QueueID: env.queueID[:], Producer: pk, From: 1, Count: 3, ReplicaSet: r.ReplicaSet})
		t.Logf("without certificate: %v", err)
	}
	n, err := r.SettleRound(context.Background(), env.queueID[:], pk, 1, 3, [][32]byte{consumer})
	if err != nil || n != 1 {
		t.Fatalf("three nodes hold the ack: wrote %d, err %v, want 1", n, err)
	}
}
