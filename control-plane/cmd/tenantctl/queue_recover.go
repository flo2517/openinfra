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
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"

	"github.com/openinfra/network/internal/queuequery"
	"github.com/openinfra/network/internal/queuerecovery"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// replicaList is the repeatable --replica flag: "provider-hex@host:port".
type replicaList []replicaRef

type replicaRef struct {
	providerHex string
	provider    [32]byte
	addr        string
}

func (r *replicaList) String() string { return fmt.Sprint(len(*r)) }

func (r *replicaList) Set(v string) error {
	at := strings.LastIndex(v, "@")
	if at < 0 {
		return errors.New("--replica must be provider-hex@host:port")
	}
	var ref replicaRef
	ref.providerHex = strings.ToLower(v[:at])
	b, err := hex.DecodeString(ref.providerHex)
	if err != nil || len(b) != 32 {
		return errors.New("--replica: the provider must be 32 bytes of hex")
	}
	copy(ref.provider[:], b)
	ref.addr = v[at+1:]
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

// queryReplica asks one replica what it holds (ADR-060 Amendment 4).
func queryReplica(addr string, q *queuev1.HeldEntryRequest) (*queuev1.HeldEntryResponse, error) {
	conn, err := grpc.NewClient(addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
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
	leaseID := fs.Uint64("lease-id", 0, "the lease the producer's sends use on each replica")
	writeQuorum := fs.Int("write-quorum", 0, "the policy's write quorum W")
	ttl := fs.Duration("ttl", 5*time.Minute, "how long each signed request may live")
	var replicas replicaList
	fs.Var(&replicas, "replica", "a replica: provider-hex@host:port (repeat for each replica of the policy)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *walletPath == "" || *queueIDHex == "" || *genesisHex == "" || *leaseID == 0 || *writeQuorum < 1 || len(replicas) == 0 {
		return errors.New("missing required flags: --wallet, --queue-id-hex, --genesis-hex, --lease-id, --write-quorum and at least one --replica")
	}
	if *writeQuorum > len(replicas) {
		return errors.New("--write-quorum cannot exceed the number of --replica flags")
	}
	queueID, err := hex.DecodeString(*queueIDHex)
	if err != nil || len(queueID) == 0 {
		return errors.New("--queue-id-hex must be hex")
	}
	genesis, err := queueHex32("--genesis-hex", *genesisHex)
	if err != nil {
		return err
	}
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
			resp, err := queryReplica(r.addr, q)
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
		d = queuerecovery.Decide(pendingDigest, pending.Deadline, *writeQuorum, len(replicas), answers)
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
			seq := st.Pending.Sequence
			st.Abandoned = append(st.Abandoned, *st.Pending)
			st.Pending = nil
			if err := saveProducerState(statePath, st); err != nil {
				return err
			}
			fmt.Fprintf(out, "abandoned sequence %d; its bytes are kept in the state: %s\n", seq, d.Detail)
			return nil
		case queuerecovery.Resend:
			for _, name := range d.Nothing {
				r := byName[name]
				f := &queueFlags{wallet: *walletPath, agent: r.addr, genesisHex: *genesisHex, providerHex: r.providerHex,
					leaseID: *leaseID, queueID: *queueIDHex, producerHex: hex.EncodeToString(producer[:]), ttl: *ttl}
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
