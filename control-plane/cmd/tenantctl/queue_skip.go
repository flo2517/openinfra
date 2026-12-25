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
// and the entry hash the caller names, and one agreeing replica returns the real
// entry (the body the entry names, signed by the pinned producer) and that entry
// does not open. The hash and the signature fix the body, so one checked answer
// is enough, and an answer that does not check is never a reason to skip: it may
// be a replica that hides a readable message. A disagreement is never skippable.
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
	var cause error
	for _, i := range agreeingWith(responses, queueBytes, producer, d.Chosen) {
		if err := verifyReceived(responses[i], queueBytes, producer, pinned); err != nil {
			cause = err
			continue
		}
		if _, err := openReceived(responses[i], queueBytes, producer, pinned, sk); err == nil {
			return fmt.Errorf("refused: sequence %d opens with this key; receive it instead of skipping it", sequence)
		}
		return nil
	}
	return fmt.Errorf("refused: no agreeing replica returns the real entry of sequence %d (%w), so it is not known to be unreadable and cannot be skipped; check --producer-pub-file, and try again when more replicas answer", sequence, cause)
}

// refuseUnopened is the answer of a read whose agreed entry did not open. It
// names the skip only for an entry that checkSkippable and the record accept.
func refuseUnopened(rec consumerRecord, d queueconsume.Result, responses []*queuev1.ReceiveResponse, queueBytes []byte,
	producer [32]byte, pinned []byte, sk *hybridkem.PrivateKey) error {
	resp := responses[d.Chosen]
	h, err := receivedEntryHash(resp, queueBytes, producer)
	if err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	if err := checkSkippable(d, responses, queueBytes, producer, resp.Sequence, h, pinned, sk); err != nil {
		return err
	}
	if err := rec.acceptDelivery(resp.Sequence, h, [32]byte(resp.PrevEntryHash)); err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	return fmt.Errorf("refused: sequence %d (entry hash %x) is signed by the producer but does not open with this key. "+
		"First check that --consumer-private-file is the key this message was sealed to: an earlier key of yours may still open it. "+
		"If it was sealed to another reader, give it up for good with: queue ack --skip-unopened --sequence %d --entry-hash %x "+
		"and the same --bundle, --chain-rpc, --consumer-private-file and --producer-pub-file", resp.Sequence, h, resp.Sequence, h)
}

// errSkipNotFinished refuses a plain ack of an entry that is being skipped: it was never opened, so it cannot be
// acknowledged as processed.
func errSkipNotFinished(sequence uint64) error {
	return fmt.Errorf("sequence %d was never opened: its skip has not reached a write quorum yet; run queue receive with --bundle, which finishes it", sequence)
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
	if err := requireRecordAfterRotation(f.wallet, recPath, f.firstRead, rotatedOnChainCheck(f)); err != nil {
		return err
	}
	fresh := recordIsNew(recPath)
	rec, err := loadConsumerRecord(recPath, queueBytes, producer)
	if err != nil {
		return err
	}
	ack := ackFrom(*f, queueBytes, producer)
	if e := rec.Delivered; e != nil && e.Unopened && e.Sequence == sequence && e.EntryHash == hex.EncodeToString(entryHash[:]) {
		// The same skip again, after one that did not reach a quorum: it was checked then.
		return settleSkip(out, recPath, &rec, replicas, pol.quorum, src, ack)
	}
	if rec.Delivered != nil {
		return errors.New("an entry is open for this consumer: acknowledge or dead-letter it first")
	}
	// A reader with no record starts where the quorum agrees; its record says nothing before that.
	if !fresh && rec.AckedSequence+1 != sequence {
		return fmt.Errorf("sequence %d is not the next entry for this consumer (expected %d); only the next entry can be skipped", sequence, rec.AckedSequence+1)
	}
	if err := finishOwed(recPath, &rec, replicas, ack); err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	req := &queuev1.ReceiveRequest{QueueId: queueBytes, ProducerKey: producer[:], VisibilityBlocks: 0}
	if fresh {
		// The start is what the quorum agrees on, read at the first sequence, before any skip of a later one.
		_, startResponses := quorumReceive(replicas, 1, pol.quorum, queueBytes, producer, src.timeout,
			receiveFrom(*f, req))
		if err := checkFreshStart(&rec, startResponses, pol.quorum, sequence); err != nil {
			return err
		}
	}
	d, responses := quorumReceive(replicas, sequence, pol.quorum, queueBytes, producer, src.timeout,
		receiveFrom(*f, req))
	if err := checkSkippable(d, responses, queueBytes, producer, sequence, entryHash, pinned, sk); err != nil {
		return err
	}
	// The entry must continue the acknowledged chain, as an opened one must. Its previous hash is part of the agreed
	// entry hash, so any agreeing answer gives it.
	if err := rec.acceptDelivery(sequence, entryHash, [32]byte(responses[d.Chosen].PrevEntryHash)); err != nil {
		return fmt.Errorf("refused: %w", err)
	}
	rec.Delivered.Unopened = true
	// Saved before the first replica is asked, so a crash cannot leave a replica settled and the record silent about it.
	if err := saveConsumerRecord(recPath, rec); err != nil {
		return fmt.Errorf("record the skip; nothing was sent: %w", err)
	}
	if fresh && rec.StartedAt > 0 {
		// The record names the start from now on, so no later read prints this notice: it is due here.
		fmt.Fprint(readNoticeWriter, startNotice(recPath, producer, rec.StartedAt))
	}
	return settleSkip(out, recPath, &rec, replicas, pol.quorum, src, ack)
}

// settleSkip dead-letters the entry the record marks as unopened. Below a write quorum the record keeps the mark, and
// the next receive or the same skip finishes it.
func settleSkip(out io.Writer, recPath string, rec *consumerRecord, replicas []replicaRef, quorum int, src quorumSource,
	ack func(replicaRef, uint64, [32]byte, bool) error) error {
	sequence := rec.Delivered.Sequence
	if err := finishAck(recPath, rec, replicas, quorum, src.timeout, ack, true); err != nil {
		return err
	}
	fmt.Fprintf(out, "skipped sequence %d as unreadable with this key; it is now a dead letter for this consumer\n", sequence)
	return nil
}

// checkFreshStart lets a reader with no record start at the sequence a quorum
// agrees on, and nowhere else. The responses are the read at sequence 1.
// Without a quorum-agreed start the reader starts at 1, as a first read does.
// Otherwise the skipped sequence must be that start. Then the record starts
// there, as a reader's first read does.
func checkFreshStart(rec *consumerRecord, responses []*queuev1.ReceiveResponse, quorum int, sequence uint64) error {
	expect := uint64(1)
	if n, ok := startSequence(responses, quorum); ok {
		expect = n
	}
	if sequence != expect {
		return fmt.Errorf("sequence %d is not the next entry for this consumer (expected %d); only the next entry can be skipped", sequence, expect)
	}
	if sequence > 1 {
		if err := rec.startAt(sequence); err != nil {
			return fmt.Errorf("refused: %w", err)
		}
	}
	rec.Quorum = true
	return nil
}
