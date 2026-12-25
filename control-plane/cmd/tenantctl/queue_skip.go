package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queueconsume"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// checkSkippable decides whether the next sequence may be settled as unreadable
// with this consumer's key. It passes only when a quorum agrees on the sequence
// and the entry hash the caller names, and no agreeing replica opens with the
// key. A disagreement between replicas is never skippable.
func checkSkippable(d queueconsume.Result, responses []*queuev1.ReceiveResponse, queueBytes []byte, producer [32]byte,
	sequence uint64, entryHash [32]byte, pinned []byte, sk *hybridkem.PrivateKey) error {
	if d.Verdict != queueconsume.Deliver {
		return fmt.Errorf("refused: the replicas do not agree on sequence %d (%s); a disagreement is never skipped", sequence, d.Detail)
	}
	resp := responses[d.Chosen]
	if resp.Sequence != sequence {
		return fmt.Errorf("refused: the agreed entry is sequence %d, not %d", resp.Sequence, sequence)
	}
	got, err := receivedEntryHash(resp, queueBytes, producer)
	if err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	if got != entryHash {
		return fmt.Errorf("refused: the replicas agree on sequence %d with entry hash %x, not the hash given", sequence, got)
	}
	if i := firstOpenable(responses, agreeingWith(responses, queueBytes, producer, d.Chosen), func(r *queuev1.ReceiveResponse) error {
		_, err := openReceived(r, queueBytes, producer, pinned, sk)
		return err
	}); i >= 0 {
		return fmt.Errorf("refused: sequence %d opens with this key; receive it instead of skipping it", sequence)
	}
	return nil
}

// skipUnopened settles the next sequence as a dead letter for this consumer,
// when checkSkippable passes. Only the next entry can be skipped, and only
// once: nothing else is changed. The entry is never opened.
func skipUnopened(out io.Writer, f *queueFlags, queueBytes []byte, producer [32]byte, sequence uint64,
	entryHash [32]byte, sk *hybridkem.PrivateKey, pinned []byte, src quorumSource) error {
	pol, err := recoverPolicyLoader(src.bundlePath, src.chainURL, src.pallet, queueBytes)
	if err != nil {
		return fmt.Errorf("refusing: the replica set and quorum are not confirmed by the finalized chain: %w", err)
	}
	if err := setReplicaDial(f, src, pol.replicas); err != nil {
		return fmt.Errorf("refusing: %w", err)
	}
	replicas, err := src.replicasFor(pol.replicas, f.dial != nil)
	if err != nil {
		return fmt.Errorf("refusing: %w", err)
	}
	recPath := consumerRecordPath(f.wallet, queueBytes)
	rec, err := loadConsumerRecord(recPath, queueBytes, producer)
	if err != nil {
		return err
	}
	if !rec.Quorum {
		return errors.New("read this queue through its policy first (queue receive): a skip is a quorum settle")
	}
	if rec.Delivered != nil {
		return errors.New("an entry is open for this consumer: acknowledge or dead-letter it first")
	}
	if rec.AckedSequence+1 != sequence {
		return fmt.Errorf("sequence %d is not the next entry for this consumer (expected %d); only the next entry can be skipped", sequence, rec.AckedSequence+1)
	}
	if err := finishOwed(recPath, &rec, replicas, ackFrom(*f, queueBytes, producer)); err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	req := &queuev1.ReceiveRequest{QueueId: queueBytes, ProducerKey: producer[:], VisibilityBlocks: 0}
	d, responses := quorumReceive(replicas, sequence, pol.quorum, queueBytes, producer, src.timeout,
		receiveFrom(*f, req))
	if err := checkSkippable(d, responses, queueBytes, producer, sequence, entryHash, pinned, sk); err != nil {
		return err
	}
	rec.Delivered = &consumerEntry{Sequence: sequence, EntryHash: hex.EncodeToString(entryHash[:])}
	if err := finishAck(recPath, &rec, replicas, pol.quorum, src.timeout, ackFrom(*f, queueBytes, producer), true); err != nil {
		return err
	}
	fmt.Fprintf(out, "skipped sequence %d as unreadable with this key; it is now a dead letter for this consumer\n", sequence)
	return nil
}
