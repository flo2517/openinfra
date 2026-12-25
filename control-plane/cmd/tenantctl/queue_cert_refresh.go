package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/openinfra/network/internal/queuereplica"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// replicaCertTimeout bounds one certificate read from a replica.
const replicaCertTimeout = 10 * time.Second

// replicaCertFetch asks one replica for its current certificate.
type replicaCertFetch func(ctx context.Context, addr string, provider [32]byte) (queuereplica.Certificate, error)

// refreshReplicaCertificates takes each replica's current certificate from the node. The file a tenant
// holds goes stale at the renewal, after seven days at most, so the send would find every replica unavailable.
// The node's certificate is what the node serves now, so it is taken whenever it passes the start's check under
// the provider's present key, whichever of the two ends later: after a key rotation the file's certificate can
// end later and no longer verify. The reads run at once, so one dead replica does not delay the others
// . A replica that cannot answer, or whose certificate does not pass, keeps its file's certificate: the
// resolver checks it as before, and the send goes on with the replicas that pass.
func refreshReplicaCertificates(ctx context.Context, routes []replicaRoute, genesis [32]byte, fetch replicaCertFetch,
	presentKey func(ctx context.Context, provider [32]byte) ([32]byte, error), now time.Time, out io.Writer) {
	type reply struct {
		c   queuereplica.Certificate
		err error
	}
	replies := make([]reply, len(routes))
	var wg sync.WaitGroup
	for i := range routes {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			c, err := fetch(ctx, routes[i].url, routes[i].entry.Provider)
			replies[i] = reply{c: c, err: err}
		}(i)
	}
	wg.Wait()
	for i := range routes {
		r := &routes[i]
		name := fmt.Sprintf("%x", r.entry.Provider[:4])
		if replies[i].err != nil {
			fmt.Fprintf(out, "replica %s: the node's certificate could not be read (%v)%s; the file's is used\n", name, replies[i].err, proxyHint(replies[i].err))
			continue
		}
		c := replies[i].c
		key, err := presentKey(ctx, r.entry.Provider)
		if err != nil {
			fmt.Fprintf(out, "replica %s: the present key could not be read (%v); the file's certificate is used\n", name, err)
			continue
		}
		if err := queuereplica.Verify(c, genesis, r.entry.Provider, key, now); err != nil {
			fmt.Fprintf(out, "replica %s: the node's certificate is refused (%v); the file's is used\n", name, err)
			continue
		}
		r.entry.Cert = c
		r.entry.Key = c.NodeKey
		fmt.Fprintf(out, "replica %s: the node's certificate is checked and taken; valid until %d\n", name, c.NotAfter)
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

// proxyHint names the proxy when a replica's TLS handshake may have been cut through one. A certificate our own check
// refused also reads as a failed handshake, so an error that says it was refused or did not verify gets no hint.
func proxyHint(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	if !strings.Contains(msg, "authentication handshake failed") {
		return ""
	}
	if strings.Contains(msg, "refused") || strings.Contains(msg, "verify") || strings.Contains(msg, "queuetls:") {
		return ""
	}
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"} {
		if os.Getenv(k) != "" {
			return " (the dial goes through the proxy in " + k + "; if that proxy opens TLS, it must pass the replica's through)"
		}
	}
	return ""
}
