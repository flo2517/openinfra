package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/queuequery"
	"github.com/openinfra/network/internal/queuerecovery"
	"github.com/openinfra/network/internal/queueregistry"
	"github.com/openinfra/network/pkg/tenantclient"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// replicaList is the repeatable --replica flag: "provider-hex@host:port".
type replicaList []replicaRef

type replicaRef struct {
	providerHex string
	provider    [32]byte
	addr        string
	// lease is the lease the queue's owner holds on this replica's provider, from --replicas-file. Zero means the
	// read or ack uses the one --lease-id.
	lease uint64
}

func (r *replicaList) String() string { return fmt.Sprint(len(*r)) }

func (r *replicaList) Set(v string) error {
	ref, err := parseReplicaRef(v)
	if err != nil {
		return err
	}
	host, _, err := net.SplitHostPort(ref.addr)
	if err != nil {
		return fmt.Errorf("--replica: %w", err)
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return errors.New("--replica must be a loopback address: the tenant path has no TLS yet")
	}
	*r = append(*r, ref)
	return nil
}

// remoteReplicaList takes replica addresses that need not be on loopback: recover dials those over TLS, checked
// against the finalized chain (setReplicaDial), so the loopback-only rule does not apply to it.
type remoteReplicaList replicaList

func (r *remoteReplicaList) String() string { return fmt.Sprint(len(*r)) }

func (r *remoteReplicaList) Set(v string) error {
	ref, err := parseReplicaRef(v)
	if err != nil {
		return err
	}
	*r = append(*r, ref)
	return nil
}

// parseReplicaRef reads provider-hex@host:port.
func parseReplicaRef(v string) (replicaRef, error) {
	at := strings.LastIndex(v, "@")
	if at < 0 {
		return replicaRef{}, errors.New("--replica must be provider-hex@host:port")
	}
	var ref replicaRef
	ref.providerHex = strings.ToLower(v[:at])
	b, err := hex.DecodeString(ref.providerHex)
	if err != nil || len(b) != 32 {
		return replicaRef{}, errors.New("--replica: the provider must be 32 bytes of hex")
	}
	copy(ref.provider[:], b)
	ref.addr = v[at+1:]
	if _, _, err := net.SplitHostPort(ref.addr); err != nil {
		return replicaRef{}, fmt.Errorf("--replica: %w", err)
	}
	return ref, nil
}

// anyRemote reports whether a replica address is off loopback, which needs the TLS dialer.
func anyRemote(refs []replicaRef) bool {
	for _, r := range refs {
		host, _, err := net.SplitHostPort(r.addr)
		if err != nil {
			return true
		}
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			return true
		}
	}
	return false
}

// defaultRecoverTTL is the lifetime of each signed query. It must leave room
// under the node's 300-second maximum for clock difference (QR-low): at 5
// minutes one second of skew refused every query.
const defaultRecoverTTL = 120 * time.Second

// recoverPolicy is the replica set and write quorum the recovery uses. They
// come from the owner's bundle, after the finalized chain has confirmed it
// (QR1). No flag sets them.
type recoverPolicy struct {
	replicas [][32]byte
	quorum   int
	// maxReceives is the policy's receive limit (ADR-060 §7). Zero means the default of 5.
	maxReceives int
}

// recoverPolicyLoader reads the policy. Production checks the bundle against
// the finalized chain; tests replace it.
var recoverPolicyLoader = chainRecoverPolicy

func chainRecoverPolicy(bundlePath, chainURL, pallet string, queueID []byte) (recoverPolicy, error) {
	// The endpoint is checked before the bundle is read or any node is dialled: the queue rule refuses a remote one.
	endpoints, err := tenantclient.ParseEndpoints(chainURL)
	if err != nil {
		return recoverPolicy{}, fmt.Errorf("--chain-rpc: %w", err)
	}
	if err := checkChainTrust(endpoints, false, os.Stderr); err != nil {
		return recoverPolicy{}, err
	}
	raw, err := os.ReadFile(bundlePath)
	if err != nil {
		return recoverPolicy{}, err
	}
	b, err := queueregistry.ParseBundle(raw)
	if err != nil {
		return recoverPolicy{}, err
	}
	if string(b.QueueID) != string(queueID) {
		return recoverPolicy{}, errors.New("the bundle is for another queue")
	}
	reader := queueregistry.NewChainReader(queueregistry.NewHTTPRPC(chainURL), pallet)
	if _, err := queueregistry.NewStore().Install(reader, b); err != nil {
		return recoverPolicy{}, err
	}
	if len(b.Replicas) == 0 {
		return recoverPolicy{}, errors.New("the bundle carries no replica list")
	}
	return recoverPolicy{replicas: b.Replicas, quorum: int(b.Policy.WriteQuorum), maxReceives: int(b.Policy.MaxReceives)}, nil
}

// bindReplicas gives each replica of the policy its address from the flags.
// The policy's list must have no duplicates, every policy replica needs exactly
// one address, and no address may name a provider outside the policy.
// replicaLease is the lease a replica is asked with: its own lease from --replicas-file, else the
// lease the flags name.
func replicaLease(r replicaRef, flagged uint64) uint64 {
	if r.lease != 0 {
		return r.lease
	}
	return flagged
}

func bindReplicas(policy [][32]byte, flagged replicaList) ([]replicaRef, error) {
	inPolicy := map[[32]byte]bool{}
	for _, id := range policy {
		if inPolicy[id] {
			return nil, fmt.Errorf("the policy's replica list names %x twice", id[:4])
		}
		inPolicy[id] = true
	}
	addr := map[[32]byte]string{}
	for _, r := range flagged {
		if !inPolicy[r.provider] {
			return nil, fmt.Errorf("--replica %s is not a replica of the policy", r.providerHex)
		}
		if _, dup := addr[r.provider]; dup {
			return nil, fmt.Errorf("--replica %s is given twice", r.providerHex)
		}
		addr[r.provider] = r.addr
	}
	out := make([]replicaRef, 0, len(policy))
	for _, id := range policy {
		a, ok := addr[id]
		if !ok {
			return nil, fmt.Errorf("the policy replica %x has no --replica address", id[:4])
		}
		out = append(out, replicaRef{providerHex: hex.EncodeToString(id[:]), provider: id, addr: a})
	}
	return out, nil
}

// queryReplica asks one replica what it holds (ADR-060 Amendment 4).
// queryReplica asks one replica what it holds. Off loopback the question goes over TLS, checked by the dialer as the
// resend's calls are; without a dialer an address off loopback is refused, never asked in plaintext (QG178).
func queryReplica(addr string, provider [32]byte, dial replicaDial, q *queuev1.HeldEntryRequest) (*queuev1.HeldEntryResponse, error) {
	var creds credentials.TransportCredentials = insecure.NewCredentials()
	if dial != nil {
		c, err := dial(addr, provider)
		if err != nil {
			return nil, err
		}
		creds = c
	} else if anyRemote([]replicaRef{{addr: addr}}) {
		return nil, errors.New("refusing to ask a replica off loopback without TLS: no --chain-rpc, so no certificate check")
	}
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(creds), nodeWords())
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var resp queuev1.HeldEntryResponse
	if err := conn.Invoke(ctx, queueFullMethodPrefix+"HeldEntry", q, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// runQueueRecover settles a pending send against the replicas it went to.
// It asks each replica what it holds, decides with queuerecovery.Decide, and
// acts on the verdict: sent clears the pending state; resend sends the same
// bytes to the replicas that answered nothing (at most twice); abandon keeps
// the bytes in the state. Any other verdict changes nothing and is an error.
func runQueueRecover(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("queue recover", flag.ContinueOnError)
	walletPath := fs.String("wallet", "", "the producer's wallet")
	queueIDHex := fs.String("queue-id-hex", "", "the queue id as hex")
	genesisHex := fs.String("genesis-hex", "", "chain genesis hash, 32 bytes hex")
	acceptGenesis := fs.Bool("accept-genesis", false, "re-pin this wallet to --genesis-hex (only when you mean to use that network)")
	leaseID := fs.Uint64("lease-id", 0, "the lease the producer's sends use on each replica")
	bundlePath := fs.String("bundle", "", "the owner's setup bundle: its replica list and quorum are used")
	chainURL := fs.String("chain-rpc", "", "the chain's JSON-RPC URL, to confirm the bundle at the finalized head")
	pallet := fs.String("pallet", queueregistry.DefaultPallet, "the queue-registry pallet's name in the runtime")
	ttl := fs.Duration("ttl", defaultRecoverTTL, "how long each signed request may live (at most 300 seconds)")
	var addresses remoteReplicaList
	fs.Var(&addresses, "replica", "the address of a replica of the policy: provider-hex@host:port (one per replica; no quorum or list here)")
	replicasPath := fs.String("replicas-file", "", "the queue's replicas, each with its own lease (as for send); use instead of --replica and --lease-id")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *walletPath == "" || *queueIDHex == "" || *genesisHex == "" || (*leaseID == 0 && *replicasPath == "") || *bundlePath == "" || *chainURL == "" {
		return errors.New("missing required flags: --wallet, --queue-id-hex, --genesis-hex, --lease-id (or --replicas-file), --bundle and --chain-rpc")
	}
	if *replicasPath != "" && len(addresses) > 0 {
		return errors.New("use either --replicas-file or --replica, not both")
	}
	queueID, err := hex.DecodeString(*queueIDHex)
	if err != nil || len(queueID) == 0 {
		return errors.New("--queue-id-hex must be hex")
	}
	genesis, err := queueHex32("--genesis-hex", *genesisHex)
	if err != nil {
		return err
	}
	if err := checkStoredGenesis(*walletPath, genesis, *acceptGenesis); err != nil {
		return err
	}
	pol, err := recoverPolicyLoader(*bundlePath, *chainURL, *pallet, queueID)
	if err != nil {
		return fmt.Errorf("refusing: the replica set and quorum are not confirmed by the finalized chain: %w", err)
	}
	if pol.quorum < 1 || pol.quorum > len(pol.replicas) {
		return fmt.Errorf("refusing: the policy's write quorum %d must satisfy 1 <= W <= %d", pol.quorum, len(pol.replicas))
	}
	var replicas []replicaRef
	if *replicasPath != "" {
		routes, err := loadReplicasFile(*replicasPath)
		if err != nil {
			return fmt.Errorf("refusing: %w", err)
		}
		replicas, err = bindRoutes(pol.replicas, routes)
		if err != nil {
			return fmt.Errorf("refusing: %w", err)
		}
	} else {
		replicas, err = bindReplicas(pol.replicas, replicaList(addresses))
		if err != nil {
			return fmt.Errorf("refusing: %w", err)
		}
	}
	var dial replicaDial
	if anyRemote(replicas) {
		if dial, err = newReplicaDial(*chainURL, genesis, pol.replicas); err != nil {
			return fmt.Errorf("refusing: %w", err)
		}
	}
	quorum := pol.quorum
	statePath := *walletPath + ".queue-" + hex.EncodeToString(queueID) + ".state"
	release, err := acquireSendLock(statePath)
	if err != nil {
		return err
	}
	defer release()
	st, err := loadProducerState(statePath)
	if err != nil {
		return err
	}
	if st.Pending == nil {
		fmt.Fprintln(out, "nothing is pending")
		return nil
	}
	raw, err := base64.StdEncoding.DecodeString(st.Pending.Request)
	if err != nil {
		return fmt.Errorf("pending request: %w", err)
	}
	var pending queuev1.AppendRequest
	if err := proto.Unmarshal(raw, &pending); err != nil {
		return fmt.Errorf("pending request: %w", err)
	}
	digestRaw, err := hex.DecodeString(st.Pending.EntryHash)
	if err != nil || len(digestRaw) != 32 {
		return errors.New("pending state: bad entry_hash")
	}
	var pendingDigest [32]byte
	copy(pendingDigest[:], digestRaw)

	ck, err := loadWalletComposite(*walletPath)
	if err != nil {
		return err
	}
	producer := ck.ShortID()
	if st.ProducerKey != hex.EncodeToString(producer[:]) {
		return errors.New("the pending state belongs to another producer; refusing")
	}
	byName := map[string]replicaRef{}
	for _, r := range replicas {
		byName[r.providerHex] = r
	}

	var d queuerecovery.Decision
	for round := 0; round < 2; round++ {
		answers := make([]queuerecovery.Answer, 0, len(replicas))
		for _, r := range replicas {
			q := &queuev1.HeldEntryRequest{
				QueueId: queueID, ProducerKey: producer[:], Sequence: st.Pending.Sequence,
				Genesis: genesis[:], Provider: r.provider[:], ValidUntil: uint64(time.Now().Add(*ttl).Unix()),
				CompositePublicKey: ck.PublicKey(),
			}
			if q.ValidUntil-uint64(time.Now().Unix()) > queuequery.MaxLifetimeSeconds {
				return errors.New("--ttl must not exceed 300 seconds")
			}
			sig, err := ck.Sign(queuequery.Context, queuequery.Core(q))
			if err != nil {
				return err
			}
			q.QuerySignature = sig
			resp, err := queryReplica(r.addr, r.provider, dial, q)
			if err != nil {
				fmt.Fprintf(out, "replica %s: no answer: %v\n", r.providerHex, err)
				answers = append(answers, queuerecovery.Answer{Replica: r.providerHex, Err: err})
				continue
			}
			fmt.Fprintf(out, "replica %s: held=%v at height %d\n", r.providerHex, resp.Held, resp.FinalizedHeight)
			a := queuerecovery.Answer{Replica: r.providerHex, FinalizedHeight: resp.FinalizedHeight}
			if resp.Held {
				if len(resp.EntryDigest) != 32 {
					return fmt.Errorf("replica %s answered a digest of the wrong length", r.providerHex)
				}
				a.Held = true
				copy(a.Digest[:], resp.EntryDigest)
			}
			answers = append(answers, a)
		}
		d = queuerecovery.Decide(pendingDigest, pending.Deadline, quorum, len(replicas), answers)
		switch d.Verdict {
		case queuerecovery.Sent:
			st.Sequence = st.Pending.Sequence
			st.PrevEntryHash = st.Pending.EntryHash
			st.Pending = nil
			if err := saveProducerState(statePath, st); err != nil {
				return fmt.Errorf("sent, but the local state is not saved: %w", err)
			}
			fmt.Fprintf(out, "sent: sequence %d %s\n", st.Sequence, d.Detail)
			return nil
		case queuerecovery.Abandon:
			// QR2: abandon stays off until a consumer reads a write quorum and
			// reconciles it (ADR-060 Amendment 4). One replica's silence does
			// not prove that no node holds the entry, so nothing changes here.
			return fmt.Errorf("sequence %d: abandon is switched off (ADR-060 Amendment 4): %s; the state is unchanged", st.Pending.Sequence, d.Detail)
		case queuerecovery.Resend:
			for _, name := range d.Nothing {
				r := byName[name]
				lease := replicaLease(r, *leaseID)
				f := &queueFlags{wallet: *walletPath, agent: r.addr, genesisHex: *genesisHex, acceptGenesis: *acceptGenesis, providerHex: r.providerHex,
					leaseID: lease, queueID: *queueIDHex, producerHex: hex.EncodeToString(producer[:]), ttl: *ttl, dial: dial, signChainURL: *chainURL}
				var resp queuev1.AppendResponse
				if err := callQueue(f, "Append", &pending, &resp); err != nil {
					fmt.Fprintf(out, "resend to %s: %v\n", name, err)
					continue
				}
				fmt.Fprintf(out, "resend to %s: %s\n", name, resp.Result)
			}
			continue
		default:
			return fmt.Errorf("sequence %d is pending and not cleared: %s: %s; the state is unchanged", st.Pending.Sequence, d.Verdict, d.Detail)
		}
	}
	return fmt.Errorf("sequence %d is still pending after two rounds: %s; the state is unchanged", st.Pending.Sequence, d.Detail)
}
