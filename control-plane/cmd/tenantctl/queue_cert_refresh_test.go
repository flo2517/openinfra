package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/openinfra/network/internal/queuequorum"
	"github.com/openinfra/network/internal/queuereplica"
)

// A replica's newer certificate is taken only when it passes the start's check; anything else keeps the file's
// (QG134).
func TestRefreshTakesANewerCertificateOnlyWhenItChecks(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	_, provKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var provider, genesis, nodeKey [32]byte
	copy(provider[:], provKey.Public().(ed25519.PublicKey))
	genesis[0] = 7
	nodeKey[0] = 1
	signed := func(notAfter time.Time, key ed25519.PrivateKey) queuereplica.Certificate {
		c := queuereplica.Certificate{Genesis: genesis, Provider: provider, NodeKey: nodeKey, Purpose: queuereplica.Purpose,
			IssuedAt: uint64(now.Add(-time.Minute).Unix()), NotAfter: uint64(notAfter.Unix())}
		copy(c.Signature[:], ed25519.Sign(key, queuereplica.Message(c)))
		return c
	}
	fileCert := signed(now.Add(2*time.Hour), provKey)
	newer := signed(now.Add(48*time.Hour), provKey)
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	forged := signed(now.Add(48*time.Hour), otherKey)
	keyOf := func(ok bool) func(context.Context, [32]byte) ([32]byte, error) {
		return func(context.Context, [32]byte) ([32]byte, error) {
			if !ok {
				return [32]byte{}, errors.New("no head")
			}
			return provider, nil
		}
	}
	run := func(fetched queuereplica.Certificate, fetchErr error, keyOK bool) replicaRoute {
		routes := []replicaRoute{{entry: queuequorum.ReplicaEntry{Provider: provider, Key: fileCert.NodeKey, Cert: fileCert}, url: "10.0.0.1:7000"}}
		fetch := func(context.Context, string, [32]byte) (queuereplica.Certificate, error) { return fetched, fetchErr }
		var out bytes.Buffer
		refreshReplicaCertificates(context.Background(), routes, genesis, fetch, keyOf(keyOK), now, &out)
		return routes[0]
	}

	if got := run(newer, nil, true); got.entry.Cert.NotAfter != newer.NotAfter {
		t.Fatal("a newer certificate that checks was not taken")
	}
	if got := run(forged, nil, true); got.entry.Cert.NotAfter != fileCert.NotAfter {
		t.Fatal("a newer certificate signed by another key was taken")
	}
	if got := run(newer, errors.New("unreachable"), true); got.entry.Cert.NotAfter != fileCert.NotAfter {
		t.Fatal("an unreachable node changed the file's certificate")
	}
	if got := run(newer, nil, false); got.entry.Cert.NotAfter != fileCert.NotAfter {
		t.Fatal("a certificate was taken without the present key")
	}
	older := signed(now.Add(time.Hour), provKey)
	if got := run(older, nil, true); got.entry.Cert.NotAfter != fileCert.NotAfter {
		t.Fatal("an older certificate replaced the file's")
	}
}
