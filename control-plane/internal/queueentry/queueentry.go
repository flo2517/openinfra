// Package queueentry is ADR-060 Stage Q0: the canonical byte encoding,
// message identity and per-producer chain check for tenant queue entries.
//
// It is a pure library. It stores nothing, opens no socket, reads no
// clock and touches no chain state, so it can run without the Control
// Plane, a queue node or a Portal (ADR-043 §1). Queue storage, replication
// and consumer leases need the storage gate (ADR-012 §6) and the replication
// gate (ADR-060 Out of scope) first; they are not part of this package.
//
// The encoding is hand-rolled, not a protobuf marshal, for the reason
// internal/eventlog/eventlog.go already documents: Go and Rust must agree
// byte for byte without depending on two protobuf libraries producing
// identical output. The committed vectors in
// provider-agent/crates/agent-core/testdata/queue-entry-vectors.json are
// checked by this package's tests and by the Rust mirror
// (agent-core::queue_entry), so drift in either language fails a test.
package queueentry

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// EntryDomain separates entry hashes from every other SHA-256 in the
	// system (the same discipline as eventlog's domain string).
	EntryDomain = "openinfra-queue-entry-v1\x00"
	// MessageIDDomain separates message ids from entry hashes.
	MessageIDDomain = "openinfra-queue-message-id-v1\x00"

	// MaxQueueIDBytes bounds a queue identifier. Stage Q0 choice; ADR-060
	// does not fix a length.
	MaxQueueIDBytes = 64
	// MaxGroupBytes bounds a FIFO message group name. Stage Q0 choice.
	MaxGroupBytes = 64
)

// Entry is ADR-060 §2's QueueEntry without its transport-only fields.
// Ciphertext itself is not hashed here; CiphertextHash commits to it so the
// producer signature covers the sealed bytes a consumer will open.
// Signature and the ciphertext body live outside this package.
type Entry struct {
	QueueID        []byte
	ProducerKey    [32]byte
	Sequence       uint64
	PrevEntryHash  [32]byte
	Group          []byte
	PayloadHash    [32]byte
	CiphertextHash [32]byte
	// Deadline is a finalized block number (ADR-060 §2: block-based
	// deadlines). It is never a wall-clock time.
	Deadline uint64
}

// Validate enforces the structural rules that need no state.
func (e Entry) Validate() error {
	if len(e.QueueID) == 0 || len(e.QueueID) > MaxQueueIDBytes {
		return fmt.Errorf("queue_id must be 1..%d bytes, got %d", MaxQueueIDBytes, len(e.QueueID))
	}
	if len(e.Group) > MaxGroupBytes {
		return fmt.Errorf("group must be at most %d bytes, got %d", MaxGroupBytes, len(e.Group))
	}
	if e.Sequence == 0 {
		return errors.New("sequence starts at 1")
	}
	if e.Sequence == 1 && e.PrevEntryHash != ([32]byte{}) {
		return errors.New("prev_entry_hash must be zero for sequence 1")
	}
	return nil
}

// CoreBytes is the exact encoding the producer signs and EntryHash hashes:
//
//	EntryDomain
//	  ++ be_u32(len(queue_id)) ++ queue_id
//	  ++ producer_key (32)
//	  ++ be_u64(sequence)
//	  ++ prev_entry_hash (32)
//	  ++ be_u32(len(group)) ++ group
//	  ++ payload_hash (32)
//	  ++ ciphertext_hash (32)
//	  ++ be_u64(deadline)
func CoreBytes(e Entry) ([]byte, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(EntryDomain)+4+len(e.QueueID)+32+8+32+4+len(e.Group)+32+32+8)
	out = append(out, EntryDomain...)
	out = appendU32Prefixed(out, e.QueueID)
	out = append(out, e.ProducerKey[:]...)
	out = appendU64(out, e.Sequence)
	out = append(out, e.PrevEntryHash[:]...)
	out = appendU32Prefixed(out, e.Group)
	out = append(out, e.PayloadHash[:]...)
	out = append(out, e.CiphertextHash[:]...)
	out = appendU64(out, e.Deadline)
	return out, nil
}

// EntryHash is sha256(CoreBytes). The next entry of the same producer
// stores it as prev_entry_hash.
func EntryHash(e Entry) ([32]byte, error) {
	b, err := CoreBytes(e)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(b), nil
}

// MessageIDBytes is the preimage of ADR-060 §2's deterministic message id:
//
//	MessageIDDomain ++ be_u32(len(queue_id)) ++ queue_id
//	  ++ producer_key ++ be_u64(sequence) ++ payload_hash
//
// It leaves out the ciphertext and deadline, so two replicas that received
// the same plaintext message compute the same id without coordinating.
func MessageIDBytes(queueID []byte, producerKey [32]byte, sequence uint64, payloadHash [32]byte) []byte {
	out := make([]byte, 0, len(MessageIDDomain)+4+len(queueID)+32+8+32)
	out = append(out, MessageIDDomain...)
	out = appendU32Prefixed(out, queueID)
	out = append(out, producerKey[:]...)
	out = appendU64(out, sequence)
	out = append(out, payloadHash[:]...)
	return out
}

// MessageID is sha256(MessageIDBytes).
func MessageID(queueID []byte, producerKey [32]byte, sequence uint64, payloadHash [32]byte) [32]byte {
	return sha256.Sum256(MessageIDBytes(queueID, producerKey, sequence, payloadHash))
}

// VerifyProducerChain checks one producer's run of entries on one queue:
// the same queue_id and producer_key throughout, sequence 1, 2, 3, ... with
// no gap, and each prev_entry_hash equal to the hash of the entry before.
// A replica that holds a gap or a reordered run fails here (ADR-060 T11).
// It does not check signatures; the producer signature is verified where
// the entry arrives.
func VerifyProducerChain(entries []Entry) error {
	var prev *Entry
	var prevHash [32]byte
	for i := range entries {
		e := entries[i]
		if err := e.Validate(); err != nil {
			return fmt.Errorf("entry %d: %w", i, err)
		}
		if prev == nil && e.Sequence != 1 {
			return fmt.Errorf("entry %d: a complete run starts at sequence 1, got %d", i, e.Sequence)
		}
		if prev != nil {
			if !bytes.Equal(e.QueueID, prev.QueueID) || e.ProducerKey != prev.ProducerKey {
				return fmt.Errorf("entry %d: queue or producer differs from the run", i)
			}
			if e.Sequence != prev.Sequence+1 {
				return fmt.Errorf("entry %d: sequence %d follows %d (gap or reorder)", i, e.Sequence, prev.Sequence)
			}
			if e.PrevEntryHash != prevHash {
				return fmt.Errorf("entry %d: prev_entry_hash does not match entry %d", i, prev.Sequence)
			}
		}
		h, err := EntryHash(e)
		if err != nil {
			return fmt.Errorf("entry %d: %w", i, err)
		}
		prev = &entries[i]
		prevHash = h
	}
	return nil
}

func appendU32Prefixed(dst, value []byte) []byte {
	dst = appendU32(dst, uint32(len(value)))
	return append(dst, value...)
}

func appendU32(dst []byte, value uint32) []byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], value)
	return append(dst, buf[:]...)
}

func appendU64(dst []byte, value uint64) []byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], value)
	return append(dst, buf[:]...)
}
