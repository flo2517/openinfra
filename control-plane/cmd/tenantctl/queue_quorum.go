package main

import (
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queueconsume"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// defaultReplicaTimeout bounds the wait for each replica in a quorum read, so
// one slow replica cannot stall the consumer (ADR-060 Amendment 5).
const defaultReplicaTimeout = 10 * time.Second

var errNoAnswer = errors.New("no answer in time")

// quorumSource is where a quorum read gets its replicas: the owner's bundle,
// confirmed on chain (the same policy source as recovery), and addresses.
type quorumSource struct {
	bundlePath string
	chainURL   string
	pallet     string
	addresses  replicaList
	timeout    time.Duration
}

// quorumReceive asks every replica for the next message and decides with
// queueconsume.Decide. replies[i] and responses[i] belong to replicas[i]. A
// replica that does not answer within the timeout counts as no answer, and
// the read goes on without it.
func quorumReceive(replicas []replicaRef, expected uint64, quorum int, queueID []byte, producer [32]byte,
	timeout time.Duration, call func(replicaRef) (*queuev1.ReceiveResponse, error)) (queueconsume.Result, []*queuev1.ReceiveResponse) {
	type got struct {
		i    int
		resp *queuev1.ReceiveResponse
		err  error
	}
	ch := make(chan got, len(replicas))
	for i, r := range replicas {
		go func(i int, r replicaRef) {
			resp, err := call(r)
			ch <- got{i, resp, err}
		}(i, r)
	}
	replies := make([]queueconsume.Reply, len(replicas))
	responses := make([]*queuev1.ReceiveResponse, len(replicas))
	for i, r := range replicas {
		replies[i] = queueconsume.Reply{Replica: r.providerHex, Err: errNoAnswer}
	}
	deadline := time.After(timeout)
	for n := 0; n < len(replicas); n++ {
		select {
		case g := <-ch:
			if g.err != nil {
				replies[g.i].Err = g.err
				continue
			}
			eh, err := receivedEntryHash(g.resp, queueID, producer)
			if err != nil {
				replies[g.i].Err = err
				continue
			}
			responses[g.i] = g.resp
			replies[g.i] = queueconsume.Reply{Replica: replicas[g.i].providerHex, Sequence: g.resp.Sequence, EntryHash: eh}
		case <-deadline:
			n = len(replicas) // stop waiting: the rest are no answer
		}
	}
	return queueconsume.Decide(expected, quorum, len(replicas), replies), responses
}

// receiveFrom is the call that asks one replica for the next message with the
// given flags.
func receiveFrom(f queueFlags, req *queuev1.ReceiveRequest) func(replicaRef) (*queuev1.ReceiveResponse, error) {
	return func(r replicaRef) (*queuev1.ReceiveResponse, error) {
		fr := f
		fr.agent = r.addr
		fr.providerHex = r.providerHex
		var resp queuev1.ReceiveResponse
		if err := callQueue(&fr, "Receive", req, &resp); err != nil {
			return nil, err
		}
		return &resp, nil
	}
}

// ackFrom is the call that acknowledges one sequence on one replica. A replica
// that missed the read has no lease on the sequence, so its ack is refused; it
// then takes the lease by receiving its next message, which must be this
// sequence, and the ack is sent again. A replica that holds other messages
// first answers with a different sequence, and that is an error.
func ackFrom(f queueFlags, queueBytes []byte, producer [32]byte) func(replicaRef, uint64) error {
	return func(r replicaRef, seq uint64) error {
		fr := f
		fr.agent = r.addr
		fr.providerHex = r.providerHex
		ack := &queuev1.AckRequest{QueueId: queueBytes, ProducerKey: producer[:], Sequence: seq}
		var ackResp queuev1.AckResponse
		err := callQueue(&fr, "Ack", ack, &ackResp)
		if err == nil || !strings.Contains(err.Error(), "ack without a lease") {
			return err
		}
		recv := &queuev1.ReceiveRequest{QueueId: queueBytes, ProducerKey: producer[:], VisibilityBlocks: 10, MaxReceives: 3}
		var got queuev1.ReceiveResponse
		if rerr := callQueue(&fr, "Receive", recv, &got); rerr != nil {
			return err
		}
		if got.Sequence != seq {
			return fmt.Errorf("replica %s: its next message is %d, not %d; it cannot take the lease yet", r.providerHex, got.Sequence, seq)
		}
		return callQueue(&fr, "Ack", ack, &ackResp)
	}
}

// finishAck settles the consumer's acknowledgements with the replicas. It first
// retries every owed ack, then, if an opened entry is not yet acknowledged,
// sends its ack to every replica. The entry is acknowledged in the record only
// once a write quorum accepted it; replicas that did not accept are owed. Below
// a quorum the entry stays opened, so the next run finishes it and nothing moves
// past it. Every change is saved before the function returns.
func finishAck(recPath string, rec *consumerRecord, replicas []replicaRef, quorum int, timeout time.Duration,
	ack func(replicaRef, uint64) error) error {
	rec.Quorum = true
	byName := map[string]replicaRef{}
	for _, r := range replicas {
		byName[r.providerHex] = r
	}
	var still []owedAck
	for _, o := range rec.Owed {
		r, ok := byName[o.Replica]
		if !ok {
			return fmt.Errorf("replica %s owes the ack of sequence %d and has no --replica address", o.Replica, o.Sequence)
		}
		if err := ack(r, o.Sequence); err != nil {
			still = append(still, o)
		}
	}
	rec.Owed = still

	if rec.Delivered == nil {
		return saveConsumerRecord(recPath, *rec)
	}
	seq := rec.Delivered.Sequence
	accepted := map[string]bool{}
	type res struct {
		name string
		err  error
	}
	ch := make(chan res, len(replicas))
	for _, r := range replicas {
		go func(r replicaRef) { ch <- res{r.providerHex, ack(r, seq)} }(r)
	}
	deadline := time.After(timeout)
	for n := 0; n < len(replicas); n++ {
		select {
		case g := <-ch:
			if g.err == nil {
				accepted[g.name] = true
			}
		case <-deadline:
			n = len(replicas)
		}
	}
	if len(accepted) < quorum {
		if err := saveConsumerRecord(recPath, *rec); err != nil {
			return err
		}
		return fmt.Errorf("sequence %d is opened and acknowledged by %d of %d replicas; below the write quorum of %d; it stays opened, and the next run finishes it",
			seq, len(accepted), len(replicas), quorum)
	}
	if err := rec.acknowledge(seq); err != nil {
		return err
	}
	for _, r := range replicas {
		if !accepted[r.providerHex] {
			rec.Owed = append(rec.Owed, owedAck{Sequence: seq, Replica: r.providerHex})
		}
	}
	return saveConsumerRecord(recPath, *rec)
}

// receiveQuorum runs the quorum read for the consumer. It delivers only on a
// write quorum, records nothing and acks nothing otherwise.
func receiveQuorum(out io.Writer, f *queueFlags, queueBytes []byte, req *queuev1.ReceiveRequest, src quorumSource,
	sk *hybridkem.PrivateKey, pinned []byte) error {
	producer := [32]byte(req.ProducerKey)
	pol, err := recoverPolicyLoader(src.bundlePath, src.chainURL, src.pallet, queueBytes)
	if err != nil {
		return fmt.Errorf("refusing: the replica set and quorum are not confirmed by the finalized chain: %w", err)
	}
	replicas, err := bindReplicas(pol.replicas, src.addresses)
	if err != nil {
		return fmt.Errorf("refusing: %w", err)
	}
	recPath := consumerRecordPath(f.wallet, queueBytes)
	rec, err := loadConsumerRecord(recPath, queueBytes, producer)
	if err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	// Owed acks and an opened entry come first: a replica that has acked a
	// sequence no longer returns it, so the read cannot finish it.
	if err := finishAck(recPath, &rec, replicas, pol.quorum, src.timeout, ackFrom(*f, queueBytes, producer)); err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	expected := rec.AckedSequence + 1
	// A read takes no lease and counts no receive (Amendment 5, QA1): visibility
	// zero is a peek on the node. The lease is taken at the ack.
	req.VisibilityBlocks = 0
	d, responses := quorumReceive(replicas, expected, pol.quorum, queueBytes, producer, src.timeout,
		receiveFrom(*f, req))
	switch d.Verdict {
	case queueconsume.Deliver:
		return recordAndOpen(out, recPath, queueBytes, producer, responses[d.Chosen], pinned, sk)
	case queueconsume.NotDelivered:
		return fmt.Errorf("not delivered: %s; replicas that disagree: %v; nothing is recorded or acknowledged", d.Detail, d.Disagree)
	default:
		return fmt.Errorf("refused: %s", d.Detail)
	}
}

// ackQuorum is the quorum form of queue ack: it acknowledges the opened sequence
// at every replica of the confirmed policy, and settles owed acks first.
func ackQuorum(out io.Writer, f *queueFlags, queueBytes []byte, producer [32]byte, sequence uint64, src quorumSource) error {
	pol, err := recoverPolicyLoader(src.bundlePath, src.chainURL, src.pallet, queueBytes)
	if err != nil {
		return fmt.Errorf("refusing: the replica set and quorum are not confirmed by the finalized chain: %w", err)
	}
	replicas, err := bindReplicas(pol.replicas, src.addresses)
	if err != nil {
		return fmt.Errorf("refusing: %w", err)
	}
	recPath := consumerRecordPath(f.wallet, queueBytes)
	rec, err := loadConsumerRecord(recPath, queueBytes, producer)
	if err != nil {
		return err
	}
	if rec.Delivered == nil || rec.Delivered.Sequence != sequence {
		return fmt.Errorf("sequence %d was not opened by this consumer; open it with --consumer-private-file and --producer-pub-file first", sequence)
	}
	if err := finishAck(recPath, &rec, replicas, pol.quorum, src.timeout, ackFrom(*f, queueBytes, producer)); err != nil {
		return err
	}
	fmt.Fprintf(out, "acknowledged sequence %d; owed acks: %d\n", sequence, len(rec.Owed))
	return nil
}
