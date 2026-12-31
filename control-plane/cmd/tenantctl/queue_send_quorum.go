package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/blockchainbridge"
	"github.com/openinfra/network/internal/callerauth"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuequorum"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/internal/queuereplica"
	"github.com/openinfra/network/internal/queuetls"
	"github.com/openinfra/network/pkg/tenantclient"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// maxClockSkew bounds the gap between this machine's clock and the finalized block's time (QG63).
const maxClockSkew = 5 * time.Minute

// replicasFile is the replica list the owner or tenant supplies for a replicated send:
// one entry per provider of the bundle's replica set, in any order.
type replicasFile struct {
	Replicas []replicaFileEntry `json:"replicas"`
}

type replicaFileEntry struct {
	Provider    string          `json:"provider"`    // 64 hex characters: the provider's account
	URL         string          `json:"url"`         // host:port of the replica's queue service
	LeaseID     uint64          `json:"lease_id"`    // the lease the queue's owner holds on this replica's provider
	Certificate json.RawMessage `json:"certificate"` // the replica certificate, as the Agent wrote it
}

// replicaRoute keeps what a send needs per provider beyond the resolver's entry.
type replicaRoute struct {
	entry queuequorum.ReplicaEntry
	url   string
	lease uint64
}

// loadReplicasFile reads the replica list. Every error names the entry and the reason,
// and nothing is sent before all entries pass (the resolver checks the set itself).
func loadReplicasFile(path string) ([]replicaRoute, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read --replicas-file: %w", err)
	}
	var f replicasFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("--replicas-file is not valid JSON: %w", err)
	}
	if len(f.Replicas) != queuequorum.SignedReplicas {
		return nil, fmt.Errorf("--replicas-file has %d entries, the profile needs %d", len(f.Replicas), queuequorum.SignedReplicas)
	}
	out := make([]replicaRoute, 0, len(f.Replicas))
	seen := map[[32]byte]bool{}
	for i, e := range f.Replicas {
		provider, err := queueHex32(fmt.Sprintf("replica %d provider", i), e.Provider)
		if err != nil {
			return nil, err
		}
		if seen[provider] {
			return nil, fmt.Errorf("replica %d (%s): the provider is listed twice", i, e.Provider[:8])
		}
		seen[provider] = true
		if err := checkReplicaURL(e.URL); err != nil {
			return nil, fmt.Errorf("replica %d (%s): %w", i, e.Provider[:8], err)
		}
		if e.LeaseID == 0 {
			return nil, fmt.Errorf("replica %d (%s): lease_id is required: the node accepts only the lease of its own provider", i, e.Provider[:8])
		}
		cert, err := queuereplica.ParseCertificate(e.Certificate)
		if err != nil {
			return nil, fmt.Errorf("replica %d (%s): certificate: %w", i, e.Provider[:8], err)
		}
		if cert.Provider != provider {
			return nil, fmt.Errorf("replica %d (%s): the certificate names another provider", i, e.Provider[:8])
		}
		out = append(out, replicaRoute{
			entry: queuequorum.ReplicaEntry{Provider: provider, Key: cert.NodeKey, Cert: cert, URL: e.URL},
			url:   e.URL,
			lease: e.LeaseID,
		})
	}
	return out, nil
}

// checkReplicaURL accepts host:port only. A loopback host may use plaintext (dev); any other
// host must use TLS, which the dial below always requests.
func checkReplicaURL(u string) error {
	if _, _, err := net.SplitHostPort(u); err != nil {
		return fmt.Errorf("url must be host:port: %w", err)
	}
	return nil
}

// replicaCredentials is TLS 1.3 for every host except loopback, which may be plaintext for dev (ADR-084
// Amendment 3). The replica's certificate is checked against the provider the client dialed, the queue's
// replica set and the provider's present key; a producer presents no certificate of its own.
func replicaCredentials(addr string, e queuetls.Expect) (credentials.TransportCredentials, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return insecure.NewCredentials(), nil
	}
	return queuetls.NewCredentials(nil, e, 0), nil
}

// callerAuthInterceptor signs each replica call with the tenant's wallet key, bound to the
// replica's provider account and the lease, as callQueue does for --agent.
func callerAuthInterceptor(sign func(method string, body []byte) (map[string]string, error)) grpc.UnaryClientInterceptor {
	return func(ctx context.Context, method string, req, reply any, cc *grpc.ClientConn, invoker grpc.UnaryInvoker, opts ...grpc.CallOption) error {
		msg, ok := req.(proto.Message)
		if !ok {
			return errors.New("replica call: request is not a protobuf message")
		}
		body, err := proto.Marshal(msg)
		if err != nil {
			return err
		}
		headers, err := sign(method, body)
		if err != nil {
			return err
		}
		pairs := make([]string, 0, 2*len(headers))
		for k, v := range headers {
			pairs = append(pairs, k, v)
		}
		return invoker(metadata.AppendToOutgoingContext(ctx, pairs...), method, req, reply, cc, opts...)
	}
}

// quorumSendSetup is what a replicated send needs once the chain and the bundle are read.
type quorumSendSetup struct {
	producer *queuequorum.SignedProducer
	conns    []*grpc.ClientConn
}

func (q *quorumSendSetup) close() {
	// Let the calls still running after the quorum finish before the process exits (QG66). Nothing to
	// drain when openQuorumSend failed before it built the producer (QG74).
	if q.producer != nil {
		q.producer.Drain(maxQueueTimeout)
	}
	for _, c := range q.conns {
		_ = c.Close()
	}
}

// checkSendBundle refuses a bundle that is not the version the finalized chain holds for its queue.
func checkSendBundle(bundle *queueregistry.Bundle, held queueregistry.Record) error {
	switch {
	case !held.Found:
		return errors.New("the queue is not registered on the finalized chain")
	case held.Retired:
		return errors.New("the queue is retired on the finalized chain")
	case bundle.Version != held.Version:
		return fmt.Errorf("the bundle is version %d, the chain's record is version %d: refusing; use the bundle and the replicas file the queue's owner made for the chain's version", bundle.Version, held.Version)
	}
	if err := bundle.VerifyRecorded(held.Commitment, held.Version); err != nil {
		return fmt.Errorf("--bundle-file: %w", err)
	}
	return nil
}

// openQuorumSend resolves the replica list against the finalized registry, checks the chain
// clock, opens the pins and dials every replica. It sends nothing. Five replicas must be
// listed, each entry is checked, and fewer than W usable replicas refuses here.
func openQuorumSend(ctx context.Context, bundle *queueregistry.Bundle, routes []replicaRoute,
	chainURL string, trust bool, pinsDir string, st producerState, firstSend bool,
	walletPath string, acceptGenesis bool, edSeed []byte, genesis [32]byte, ttl time.Duration, now func() time.Time) (*quorumSendSetup, error) {
	if err := checkStoredGenesis(walletPath, genesis, acceptGenesis); err != nil {
		return nil, err
	}
	if len(routes) == 0 {
		return nil, errors.New("the replica list is empty")
	}
	key := ed25519.NewKeyFromSeed(edSeed)
	// The account and the key in force are read from the finalized chain below, before anything is sent.
	var signAccount, signInForce [32]byte
	sign := func(provider [32]byte, lease uint64, method string, body []byte) (map[string]string, error) {
		return callerauth.SignedHeadersFor(key, signAccount, signInForce, genesis, provider, method, lease, ttl, now(), callerauth.GRPCFrame(body))
	}
	leaseOf := map[[32]byte]uint64{}
	for _, r := range routes {
		leaseOf[r.entry.Provider] = r.lease
	}
	endpoints, err := tenantclient.ParseEndpoints(chainURL)
	if err != nil {
		return nil, err
	}
	if err := checkChainTrust(endpoints, trust, os.Stderr); err != nil {
		return nil, err
	}
	if len(endpoints) > 1 {
		// The chain reads go to the first endpoint only (QG69): say so, rather than imply a failover.
		fmt.Fprintf(os.Stderr, "warning: %d chain endpoints given; the reads use the first one only\n", len(endpoints))
	}
	rpc, err := blockchainbridge.NewRPCClient(endpoints[0], &http.Client{Timeout: 10 * time.Second})
	if err != nil {
		return nil, err
	}
	if err := checkRPCGenesis(queueregistry.NewHTTPRPC(endpoints[0]), genesis); err != nil {
		return nil, err
	}
	reg, err := blockchainbridge.NewReadOnlyRegistrar(rpc)
	if err != nil {
		return nil, err
	}
	reader := queuequorum.RegistrarReader{R: reg}
	signCtx, cancelSign := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancelSign()
	signHead, err := reg.ReadHead(signCtx)
	if err != nil {
		return nil, fmt.Errorf("the chain cannot be read; not sending: %w", err)
	}
	var walletPub [32]byte
	copy(walletPub[:], key.Public().(ed25519.PublicKey))
	if signAccount, signInForce, err = signingAccount(signCtx, reg, signHead, walletPub); err != nil {
		return nil, err
	}

	owner := bundle.Policy.Owner
	// The bundle is checked against the version the finalized chain holds, before its replica list is used. The key
	// that signed it may have been replaced since: the owner need not sign it again (ADR-045 Amendment 12).
	held, err := reader.Read(signCtx, nil, owner, tenantclient.QueueIDHash(owner, bundle.QueueID))
	if err != nil {
		return nil, fmt.Errorf("the queue cannot be read on the finalized chain; not sending: %w", err)
	}
	if err := checkSendBundle(bundle, held.Record); err != nil {
		return nil, err
	}
	policyHash, err := tenantclient.PolicyHash(bundle.Policy)
	if err != nil {
		return nil, err
	}
	commitment := tenantclient.QueueCommitment(bundle.QueueID, owner, bundle.ReplicaSet, policyHash)
	// The replicas' current certificates come from the nodes before the resolver checks the list.
	presentKeyAt := func(ctx context.Context, p [32]byte) ([32]byte, error) {
		head, err := reader.R.ReadHead(ctx)
		if err != nil {
			return [32]byte{}, err
		}
		return reader.R.PresentKeyAt(ctx, head, p)
	}
	fetch := func(ctx context.Context, addr string, provider [32]byte) (queuereplica.Certificate, error) {
		p := provider
		creds, err := replicaCredentials(addr, queuetls.Expect{
			Genesis: genesis, ReplicaSet: bundle.Replicas, Provider: &p,
			PresentKey: func(x [32]byte) ([32]byte, error) { return presentKeyAt(ctx, x) },
			Now:        now,
		})
		if err != nil {
			return queuereplica.Certificate{}, err
		}
		conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds), nodeWords())
		if err != nil {
			return queuereplica.Certificate{}, err
		}
		defer func() { _ = conn.Close() }()
		cctx, cancel := context.WithTimeout(ctx, replicaCertTimeout)
		defer cancel()
		resp, err := queuev1.NewQueueServiceClient(conn).ReplicaCertificate(cctx, &queuev1.ReplicaCertificateRequest{})
		if err != nil {
			return queuereplica.Certificate{}, err
		}
		return certificateFromResponse(resp)
	}
	refreshReplicaCertificates(ctx, routes, genesis, fetch, presentKeyAt, now(), os.Stderr)
	entries := make([]queuequorum.ReplicaEntry, 0, len(routes))
	urls := map[[32]byte]string{}
	for _, r := range routes {
		entries = append(entries, r.entry)
		urls[r.entry.Provider] = r.url
	}
	resolved, err := queuequorum.ResolveReplicas(ctx, genesis, bundle.QueueID, bundle.Policy, entries, reader, now(), queuequorum.SignedW)
	if err != nil {
		return nil, err
	}
	if bundle.Version != resolved.Snapshot.Record.Version {
		return nil, fmt.Errorf("the bundle is version %d, the chain's record is version %d: refusing; use the bundle and the replicas file the queue's owner made for the chain's version", bundle.Version, resolved.Snapshot.Record.Version)
	}
	if d := now().Sub(resolved.Snapshot.BlockTime); d > maxClockSkew || d < -maxClockSkew {
		return nil, fmt.Errorf("the producer's clock is %s away from the finalized block's time: refusing to run", d)
	}

	pins, err := openSendPins(pinsDir, genesis, bundle.QueueID, bundle.Version, st, firstSend)
	if err != nil {
		return nil, err
	}
	if st.Sequence > 0 && !pins.HasVersion() {
		for _, r := range resolved.Replicas {
			if old, ok := pins.Lookup(st.queueVersion(), r.Provider); ok && r.Unavailable == nil && old != r.Key {
				fmt.Fprintf(os.Stderr, "warning: provider %x stays in the queue's list, but its node has another key than at version %d: it was set up again, and may have lost what it held\n", r.Provider, st.queueVersion())
			}
		}
	}

	setup := &quorumSendSetup{}
	replicas := make([]queuequorum.SignedReplica, 0, len(resolved.Replicas))
	for _, r := range resolved.Replicas {
		addr := urls[r.Provider]
		if r.Unavailable != nil {
			r.Client = nil
			replicas = append(replicas, r)
			continue
		}
		provider := r.Provider
		creds, err := replicaCredentials(addr, queuetls.Expect{
			Genesis: genesis, ReplicaSet: bundle.Replicas, Provider: &provider,
			PresentKey: func(p [32]byte) ([32]byte, error) { return presentKeyAt(ctx, p) },
			Now:        now,
		})
		if err != nil {
			setup.close()
			return nil, err
		}
		conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds), nodeWords(),
			grpc.WithUnaryInterceptor(callerAuthInterceptor(func(method string, body []byte) (map[string]string, error) {
				return sign(r.Provider, leaseOf[r.Provider], method, body)
			})))
		if err != nil {
			setup.close()
			return nil, err
		}
		setup.conns = append(setup.conns, conn)
		r.Client = queuev1.NewQueueServiceClient(conn)
		replicas = append(replicas, r)
	}
	producer, err := queuequorum.NewSignedProducer(true, genesis, bundle.QueueID, owner, commitment, bundle.Version,
		replicas, queuequorum.SignedW, pins, reader)
	if err != nil {
		setup.close()
		return nil, err
	}
	setup.producer = producer
	return setup, nil
}

// quorumTransport turns the pending AppendRequest into a quorum append. A quorum (W of R)
// confirmed is a success, even with a replica that answered a different entry at this sequence
// (QG65): that replica is named in a warning. Without a quorum the send fails and stays pending.
func quorumTransport(p *queuequorum.SignedProducer, out io.Writer) func(context.Context, *queuev1.AppendRequest) (string, error) {
	return func(ctx context.Context, req *queuev1.AppendRequest) (string, error) {
		e, err := entryFromRequest(req)
		if err != nil {
			return "", err
		}
		res, err := p.Append(ctx, e, req.CompositePublicKey, req.ProducerSignature, req.Ciphertext)
		if err != nil {
			return "", err
		}
		// QG75: wait for the calls still running, for at most one replica's timeout, so the
		// summary says what each replica did, not what it had not yet done.
		wait := p.Timeout
		if wait == 0 {
			wait = queuequorum.DefaultReplicaTimeout
		}
		p.Settle(&res, wait)
		for _, name := range res.Forked {
			fmt.Fprintf(out, "warning: replica %s answered a different entry at this sequence (a fork); the quorum of %d stored the entry\n", name, len(res.Acked))
		}
		// QG75: say how many confirmed, and which did not, with the reason. Those replicas stay
		// behind until they are repaired, so the operator must see it.
		acked := map[string]bool{}
		for _, n := range res.Acked {
			acked[n] = true
		}
		pending := map[string]bool{}
		for _, n := range res.Pending {
			pending[n] = true
		}
		var missing []string
		for _, r := range p.Replicas {
			if acked[r.Name] {
				continue
			}
			reason := "no answer"
			if pending[r.Name] {
				reason = "no answer within the replica timeout, not counted"
			}
			if err, ok := res.Failed[r.Name]; ok && err != nil {
				reason = replicaReason(err)
			}
			missing = append(missing, fmt.Sprintf("%s (%s)", r.Name, reason))
		}
		fmt.Fprintf(out, "confirmed by %d of %d\n", len(res.Acked), len(p.Replicas))
		if len(missing) > 0 {
			fmt.Fprintf(out, "not confirmed: %s\n", strings.Join(missing, ", "))
		}
		return "stored", nil
	}
}

// checkRPCGenesis compares the chain's own genesis block hash with the one the command was given
// (QG69), as the other signing commands do.
func checkRPCGenesis(rpc queueregistry.RPC, want [32]byte) error {
	raw, err := rpc.Call("chain_getBlockHash", 0)
	if err != nil {
		return fmt.Errorf("read the chain's genesis: %w", err)
	}
	var hash string
	if err := json.Unmarshal(raw, &hash); err != nil {
		return fmt.Errorf("read the chain's genesis: %w", err)
	}
	got, err := hex.DecodeString(strings.TrimPrefix(hash, "0x"))
	if err != nil || len(got) != 32 {
		return errors.New("read the chain's genesis: not a 32-byte hash")
	}
	if !bytes.Equal(got, want[:]) {
		return fmt.Errorf("the node reports genesis %x, but --genesis-hex is %x: refusing to send", got, want)
	}
	return nil
}

func entryFromRequest(req *queuev1.AppendRequest) (queueentry.Entry, error) {
	var e queueentry.Entry
	if len(req.ProducerKey) != 32 || len(req.PrevEntryHash) != 32 || len(req.PayloadHash) != 32 || len(req.CiphertextHash) != 32 {
		return e, errors.New("pending request: a hash field has the wrong length")
	}
	e.QueueID = req.QueueId
	copy(e.ProducerKey[:], req.ProducerKey)
	e.Sequence = req.Sequence
	copy(e.PrevEntryHash[:], req.PrevEntryHash)
	e.Group = req.Group
	copy(e.PayloadHash[:], req.PayloadHash)
	copy(e.CiphertextHash[:], req.CiphertextHash)
	e.Deadline = req.Deadline
	return e, nil
}

// readBundleFile reads the owner's signed setup bundle (queue setup output).
func readBundleFile(path string) (*queueregistry.Bundle, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read --bundle-file: %w", err)
	}
	return queueregistry.ParseBundle(raw)
}

// runQueueCheckReplicas implements `tenantctl queue check-replicas --replicas-file <file>
// --genesis-hex <hex> [--present-keys-file <file>]`: it reads the replica list, checks each line's
// form, and checks each certificate's genesis, dates and signature (QG76). It needs no chain and no
// network. The signature is checked under the provider's present key when --present-keys-file names
// it (a JSON object: provider hex to present key hex, read from the chain); without the file the
// account key is used, which is right only for a provider that has not rotated (QG73). A bad line
// is named with the reason, as the send names it.
func runQueueCheckReplicas(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("queue check-replicas", flag.ContinueOnError)
	replicasPath := fs.String("replicas-file", "", "the queue's replica list (required)")
	genesisHex := fs.String("genesis-hex", "", "the chain's genesis hash, 32 bytes of hex (required)")
	presentPath := fs.String("present-keys-file", "", "JSON object: provider hex to its present key hex, as the chain holds them (for rotated providers)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *replicasPath == "" || *genesisHex == "" {
		return errors.New("usage: tenantctl queue check-replicas --replicas-file <file> --genesis-hex <hex>")
	}
	genesis, err := queueHex32("--genesis-hex", *genesisHex)
	if err != nil {
		return err
	}
	routes, err := loadReplicasFile(*replicasPath)
	if err != nil {
		return err
	}
	present := map[string]string{}
	if *presentPath != "" {
		raw, err := os.ReadFile(*presentPath)
		if err != nil {
			return fmt.Errorf("read --present-keys-file: %w", err)
		}
		if err := json.Unmarshal(raw, &present); err != nil {
			return fmt.Errorf("--present-keys-file is not a JSON object of hex keys: %w", err)
		}
	}
	now := time.Now()
	for i, r := range routes {
		// QG78: say which key the certificate was checked under. Without a present key for this
		// provider the check uses its account key, which is wrong for a rotated provider.
		key := r.entry.Provider
		keySource := "account key (no present key given for this provider)"
		if pk, ok := present[hex.EncodeToString(r.entry.Provider[:])]; ok {
			k, err := queueHex32("present key", pk)
			if err != nil {
				return fmt.Errorf("replica %d: %w", i, err)
			}
			key = k
			keySource = "present key from --present-keys-file"
		}
		if err := queuereplica.Verify(r.entry.Cert, genesis, r.entry.Provider, key, now); err != nil {
			hint := ""
			if keySource != "present key from --present-keys-file" {
				hint = "; it was checked under the account key. A provider that has rotated its key must be listed in --present-keys-file (provider hex to present key hex)"
			}
			return fmt.Errorf("replica %d (%s): certificate under the %s: %w%s", i, hex.EncodeToString(r.entry.Provider[:4]), keySource, err, hint)
		}
		fmt.Fprintf(out, "replica %d: provider %s at %s, lease %d: ok, certificate checked under the %s\n", i, hex.EncodeToString(r.entry.Provider[:]), r.url, r.lease, keySource)
	}
	fmt.Fprintf(out, "replicas: %d ok (form, genesis, dates and signature checked)\n", len(routes))
	return nil
}

// fullReplicaReason is what the send says for a replica whose queue is full. It is not a failure of the node: the
// space comes back after acknowledgement and retention (ADR-060 Amendment 8).
const fullReplicaReason = "queue full on this replica: space comes back after the messages are acknowledged and retention has passed"

// replicaReason is what the send says for one replica's error. A full queue is not a failure of the node.
func replicaReason(err error) string {
	if status.Code(err) == codes.ResourceExhausted {
		return fullReplicaReason
	}
	return err.Error() + proxyHint(err)
}
