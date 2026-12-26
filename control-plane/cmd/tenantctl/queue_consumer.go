package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"

	"github.com/openinfra/network/internal/queueentry"
	queuev1 "github.com/openinfra/network/protocol/generated/go/queue/v1"
)

// consumerRecord is what one consumer has verified and acknowledged of one
// producer's chain (ADR-060 Amendment 3, the next step it named). A received
// entry is accepted only when it continues the chain from the last
// acknowledged entry. Opening it records a delivery; acknowledging the same
// sequence makes that delivery the new last entry. A node that replays,
// reorders, skips or forks the chain is refused by the record, though not
// prevented: nothing here can be proven against a lying node.
type consumerRecord struct {
	QueueID        string `json:"queue_id"`
	ProducerKey    string `json:"producer_key"`
	AckedSequence  uint64 `json:"acked_sequence"`
	AckedEntryHash string `json:"acked_entry_hash"`
	// StartedAt is the first sequence this reader took when it had no record and
	// the replicas no longer offered the entries before it: they were freed
	// (ADR-084 Amendment 5), or this account settled them before its record was
	// lost. Zero for a reader that
	// started at the queue's first entry.
	StartedAt uint64         `json:"started_at,omitempty"`
	Delivered *consumerEntry `json:"delivered,omitempty"`
	// Owed lists replicas that have not yet accepted an ack this consumer
	// reached a quorum on. The next run retries them before it reads (Amendment 5).
	Owed []owedAck `json:"owed,omitempty"`
	// Quorum is set once this consumer has read or acked this queue through
	// its policy. From then on the single-node ack refuses (Amendment 5).
	Quorum bool `json:"quorum,omitempty"`
	// Attempts counts the handovers of the opened entry AttemptSeq. It is saved
	// before each handover, so a crash after the count still counts (ADR-060
	// Amendment 5, dead letters). At the policy's max_receives the entry is
	// dead-lettered instead of handed over again.
	Attempts   uint32 `json:"attempts,omitempty"`
	AttemptSeq uint64 `json:"attempt_seq,omitempty"`
	// Dead lists the sequences this consumer dead-lettered: not processed, and
	// the chain moved past them.
	Dead []uint64 `json:"dead,omitempty"`
}

// defaultMaxReceives is ADR-060 §7's default when a policy leaves it at zero.
const defaultMaxReceives = 5

// owedAck is one replica that owes the ack of a sequence the consumer has acknowledged at a quorum.
type owedAck struct {
	Sequence  uint64 `json:"sequence"`
	Replica   string `json:"replica"`
	EntryHash string `json:"entry_hash,omitempty"`
	Dead      bool   `json:"dead,omitempty"`
}

type consumerEntry struct {
	Sequence  uint64 `json:"sequence"`
	EntryHash string `json:"entry_hash"`
	// Unopened marks an entry that does not open with this consumer's key and that the consumer asked to skip. It was
	// never handed over, so it can only be settled as a dead letter, never acknowledged as processed.
	Unopened bool `json:"unopened,omitempty"`
}

// holdsNothing reports a record that names only its queue and producer: nothing acknowledged, nothing delivered, nothing
// owed, no quorum flag (QG243).
func (r consumerRecord) holdsNothing() bool {
	c := r
	c.QueueID, c.ProducerKey, c.Owed = "", "", nil
	return reflect.DeepEqual(c, consumerRecord{})
}

// requireRecordAfterRotation refuses a read or an ack with a keystore that a rotation made when that keystore has no
// read record: a new record would forget what was acknowledged and the quorum. The refusal names the missing file.
// The rotation marker beside the keystore is the first answer; when it is missing (a keystore copied without it), the
// chain's answer is asked, before any node is (QG245). --first-read says this queue has never been read by this
// account, with any earlier key (QG243, QG246).
func requireRecordAfterRotation(walletPath, recPath string, firstRead bool, rotatedOnChain func() (bool, error)) error {
	if firstRead {
		return nil
	}
	_, err := os.Stat(recPath)
	if err == nil {
		return nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	marker, err := readRotationMarker(walletPath)
	if err != nil {
		return err
	}
	rotated := marker != nil
	if !rotated && rotatedOnChain != nil {
		if rotated, err = rotatedOnChain(); err != nil {
			return fmt.Errorf("refused: cannot tell whether this keystore came from a rotation, so the read record cannot be checked: %w", err)
		}
	}
	if !rotated {
		return nil
	}
	return fmt.Errorf("refused: there is no read record for this queue at %s, and this keystore came from a rotation. Move the record from the old keystore (keys rotate names it), or pass --first-read if this queue has never been read by this account, with any earlier key", recPath)
}

// consumerRecordPath names the record beside the wallet, per queue, as the
// send state is named.
func consumerRecordPath(wallet string, queueID []byte) string {
	return wallet + ".queue-" + hex.EncodeToString(queueID) + ".consumer"
}

// loadConsumerRecord reads the record, or starts a new chain when none exists.
// A record that names other bytes is refused.
func loadConsumerRecord(path string, queueID []byte, producer [32]byte) (consumerRecord, error) {
	rec := consumerRecord{QueueID: hex.EncodeToString(queueID), ProducerKey: hex.EncodeToString(producer[:])}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return rec, nil
	}
	if err != nil {
		return rec, fmt.Errorf("read the consumer record: %w", err)
	}
	if err := json.Unmarshal(raw, &rec); err != nil {
		return rec, fmt.Errorf("consumer record does not parse: %w", err)
	}
	if rec.QueueID != hex.EncodeToString(queueID) || rec.ProducerKey != hex.EncodeToString(producer[:]) {
		return rec, errors.New("the consumer record belongs to another queue or producer; refusing")
	}
	return rec, nil
}

// saveConsumerRecord writes the record atomically, like the send state.
func saveConsumerRecord(path string, rec consumerRecord) error {
	blob, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return err
	}
	return writeStateAtomic(path, blob)
}

// lastEntryHash is the hash the next entry must name as its predecessor.
func (r consumerRecord) lastEntryHash() ([32]byte, error) {
	var h [32]byte
	if r.AckedEntryHash == "" {
		return h, nil
	}
	b, err := hex.DecodeString(r.AckedEntryHash)
	if err != nil || len(b) != 32 {
		return h, errors.New("consumer record: bad acked_entry_hash")
	}
	copy(h[:], b)
	return h, nil
}

// acceptDelivery checks a verified entry against the record and records it as
// delivered. The same entry delivered again is allowed (the consumer may open
// it again before it acks). Anything else must be the next entry.
func (r *consumerRecord) acceptDelivery(seq uint64, entryHash, prev [32]byte) error {
	if r.Delivered != nil {
		if seq == r.Delivered.Sequence && r.Delivered.EntryHash == hex.EncodeToString(entryHash[:]) {
			return nil
		}
		return fmt.Errorf("sequence %d is opened and not settled; the node returned sequence %d. Settle sequence %d first: `queue ack --sequence %d` if it was acknowledged, or `queue ack --dead-letter --sequence %d` if it reached max receives (ADR-060 Amendment 7)",
			r.Delivered.Sequence, seq, r.Delivered.Sequence, r.Delivered.Sequence, r.Delivered.Sequence)
	}
	if seq <= r.AckedSequence {
		return fmt.Errorf("sequence %d was already acknowledged (last is %d): a replayed entry is refused", seq, r.AckedSequence)
	}
	if seq != r.AckedSequence+1 {
		return fmt.Errorf("sequence %d skips from %d: the node is withholding entries; refused", seq, r.AckedSequence)
	}
	last, err := r.lastEntryHash()
	if err != nil {
		return err
	}
	// A reader that started here has no acknowledged entry before it to check against.
	if !(r.StartedAt != 0 && r.AckedSequence+1 == r.StartedAt) && !bytes.Equal(prev[:], last[:]) {
		return fmt.Errorf("sequence %d does not continue the acknowledged chain: refused", seq)
	}
	r.Delivered = &consumerEntry{Sequence: seq, EntryHash: hex.EncodeToString(entryHash[:])}
	r.AttemptSeq = seq
	r.Attempts = 1
	return nil
}

// acknowledge makes the opened entry the new last entry. Only the sequence
// that was opened can be acknowledged.
func (r *consumerRecord) acknowledge(seq uint64) error {
	if r.Delivered == nil || r.Delivered.Sequence != seq {
		return fmt.Errorf("sequence %d was not opened by this consumer; open it with the keys before acknowledging", seq)
	}
	r.AckedSequence = seq
	r.AckedEntryHash = r.Delivered.EntryHash
	r.Delivered = nil
	r.Attempts = 0
	return nil
}

// deadLetter moves the chain past the opened sequence without processing it.
// The entry hash is kept, so the next entry still continues the chain.
func (r *consumerRecord) deadLetter(seq uint64) error {
	if r.Delivered == nil || r.Delivered.Sequence != seq {
		return fmt.Errorf("sequence %d was not opened by this consumer; nothing to dead-letter", seq)
	}
	r.AckedSequence = seq
	r.AckedEntryHash = r.Delivered.EntryHash
	r.Delivered = nil
	r.Attempts = 0
	r.Dead = append(r.Dead, seq)
	return nil
}

// receivedEntryHash rebuilds the entry hash of a received answer, from the same
// fields openReceived checks the signature over.
func receivedEntryHash(resp *queuev1.ReceiveResponse, queueID []byte, producer [32]byte) ([32]byte, error) {
	if len(resp.PayloadHash) != 32 || len(resp.PrevEntryHash) != 32 || len(resp.CiphertextHash) != 32 {
		return [32]byte{}, errors.New("the answer lacks a 32-byte entry field")
	}
	e := queueentry.Entry{
		QueueID: queueID, ProducerKey: producer, Sequence: resp.Sequence,
		PrevEntryHash: [32]byte(resp.PrevEntryHash), Group: resp.Group,
		PayloadHash: [32]byte(resp.PayloadHash), CiphertextHash: [32]byte(resp.CiphertextHash),
		Deadline: resp.Deadline,
	}
	return queueentry.EntryHash(e)
}

// startAt makes a reader with no record begin at sequence start: the first
// sequence a quorum of replicas offers it. No ack of an entry before it is
// recorded here, so none can be checked, and the record names the start.
func (r *consumerRecord) startAt(start uint64) error {
	if start < 2 || r.AckedSequence != 0 || r.Delivered != nil || r.StartedAt != 0 || r.Quorum || len(r.Owed) != 0 {
		return errors.New("a reader that already has a record cannot start at a later sequence: refused")
	}
	r.AckedSequence = start - 1
	r.StartedAt = start
	return nil
}
