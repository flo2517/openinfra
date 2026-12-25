package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/openinfra/network/internal/queuereplica"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// replicaCertTimeout bounds one certificate read from a replica.
const replicaCertTimeout = 10 * time.Second

// replicaCertFetch asks one replica for its current certificate.
type replicaCertFetch func(ctx context.Context, addr string, provider [32]byte) (queuereplica.Certificate, error)

// refreshReplicaCertificates takes each replica's current certificate from the node (QG134). The file a tenant
// holds goes stale at the renewal, after seven days at most, so the send would find every replica unavailable.
// A certificate the node serves is taken when it passes the start's check under the provider's present key and
// ends later than the file's. A replica that cannot answer keeps its file's certificate: the resolver checks it
// as before, and the send goes on with the replicas that pass.
func refreshReplicaCertificates(ctx context.Context, routes []replicaRoute, genesis [32]byte, fetch replicaCertFetch,
	presentKey func(ctx context.Context, provider [32]byte) ([32]byte, error), now time.Time, out io.Writer) {
	for i := range routes {
		r := &routes[i]
		name := fmt.Sprintf("%x", r.entry.Provider[:4])
		c, err := fetch(ctx, r.url, r.entry.Provider)
		if err != nil {
			fmt.Fprintf(out, "replica %s: the node's certificate could not be read (%v); the file's is used\n", name, err)
			continue
		}
		if c.NotAfter <= r.entry.Cert.NotAfter {
			continue
		}
		key, err := presentKey(ctx, r.entry.Provider)
		if err != nil {
			fmt.Fprintf(out, "replica %s: the present key could not be read (%v); the file's certificate is used\n", name, err)
			continue
		}
		if err := queuereplica.Verify(c, genesis, r.entry.Provider, key, now); err != nil {
			fmt.Fprintf(out, "replica %s: the node's newer certificate is refused (%v); the file's is used\n", name, err)
			continue
		}
		r.entry.Cert = c
		r.entry.Key = c.NodeKey
		fmt.Fprintf(out, "replica %s: the node's certificate is newer and checked; valid until %d\n", name, c.NotAfter)
	}
}

// certificateFromResponse reads a ReplicaCertificate answer with its field sizes checked.
func certificateFromResponse(resp *queuev1.ReplicaCertificateResponse) (queuereplica.Certificate, error) {
	var c queuereplica.Certificate
	if resp == nil || len(resp.Genesis) != 32 || len(resp.Provider) != 32 || len(resp.NodeKey) != 32 || len(resp.Signature) != 64 {
		return c, errors.New("the node's certificate answer is malformed")
	}
	copy(c.Genesis[:], resp.Genesis)
	copy(c.Provider[:], resp.Provider)
	copy(c.NodeKey[:], resp.NodeKey)
	copy(c.Signature[:], resp.Signature)
	c.Purpose = resp.Purpose
	c.IssuedAt = resp.IssuedAt
	c.NotAfter = resp.NotAfter
	return c, nil
}
