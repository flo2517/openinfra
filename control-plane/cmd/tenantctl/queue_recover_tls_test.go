package main

import (
	"errors"
	"strings"
	"testing"

	"google.golang.org/grpc/credentials"

	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// QG178: recover's question to a replica off loopback is never asked in plaintext.
func TestQueryReplicaRefusesPlaintextOffLoopbackWithoutADialer(t *testing.T) {
	_, err := queryReplica("192.0.2.2:1", [32]byte{}, nil, &queuev1.HeldEntryRequest{})
	if err == nil || !strings.Contains(err.Error(), "without TLS") {
		t.Fatalf("an off-loopback question without a dialer must be refused before any connection, got %v", err)
	}
}

// With a dialer, the question goes through its credentials for that replica's provider, and nothing is sent when
// the dialer refuses the certificate.
func TestQueryReplicaUsesTheDialerOffLoopback(t *testing.T) {
	var gotAddr string
	var gotProvider [32]byte
	calls := 0
	dial := replicaDial(func(addr string, provider [32]byte) (credentials.TransportCredentials, error) {
		calls++
		gotAddr, gotProvider = addr, provider
		return nil, errors.New("certificate not valid for this replica")
	})
	var provider [32]byte
	provider[0] = 7
	_, err := queryReplica("192.0.2.2:1", provider, dial, &queuev1.HeldEntryRequest{})
	if err == nil || !strings.Contains(err.Error(), "certificate not valid") {
		t.Fatalf("the dialer's refusal must reach the caller, got %v", err)
	}
	if calls != 1 || gotAddr != "192.0.2.2:1" || gotProvider != provider {
		t.Fatalf("the dialer must be asked once for this replica and provider: calls=%d addr=%s", calls, gotAddr)
	}
}
