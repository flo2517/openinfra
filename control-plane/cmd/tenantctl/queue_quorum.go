package main

import (
	"errors"
	"fmt"
	"io"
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
	expected := rec.AckedSequence + 1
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
