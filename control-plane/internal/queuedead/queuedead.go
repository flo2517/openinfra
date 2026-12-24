// Package queuedead builds and checks forwarded dead letters (ADR-060
// Amendment 6). A consumer whose message reached max_receives forwards it to a
// dead-letter queue it owns. The forward is an ordinary entry of the consumer's
// own chain; its sealed body carries the original entry unchanged, with the
// producer's signature and key, so the reader checks the original signature
// itself. Nothing here is wired into a node or a command yet: it is off by
// default and has no call sites.
package queuedead

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/openinfra/network/internal/compositesig"
	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/pkg/tenantclient"
	"golang.org/x/crypto/blake2b"
)

const (
	// NonceDomain derives the dead-letter queue's nonce from its source
	// (ADR-060 Amendment 6, QG14). The nonce is derived, not random, so the
	// consumer finds the same id again after losing its record.
	NonceDomain = "openinfra/queue-dead/v1"
	// SealedDomain prefixes the sealed body's encoding.
	SealedDomain = "openinfra-queue-dead-forward-v1\x00"
	// ProducerContext is the context the original producer signed with
	// (queueentry, ADR-060 §2).
	ProducerContext = "openinfra-queue-entry-v1"
	// MaxSealedBytes is the largest sealed body a forward may carry. The
	// outer entry adds the consumer's composite key, its signature and the
	// seal, so the limit is the entry's 256 KiB less 16 KiB (ADR-060
	// Amendment 6, QG6). The first code PR fixes the exact number with a test
	// at the limit.
	MaxSealedBytes = 256*1024 - 16*1024
)

// NonceFor is the dead-letter nonce of a source: blake2b-256(NonceDomain ||
// source_owner || be_u32(len(source_queue_id)) || source_queue_id).
func NonceFor(sourceOwner [32]byte, sourceQueueID []byte) [32]byte {
	buf := []byte(NonceDomain)
	buf = append(buf, sourceOwner[:]...)
	buf = appendU32Prefixed(buf, sourceQueueID)
	return blake2b.Sum256(buf)
}

// QueueID is the dead-letter queue's id: the queue id of ADR-073 Amendment 3
// with owner = the consumer and nonce = NonceFor(source). Two consumers of one
// source get two ids, since the consumer is in the outer hash.
func QueueID(consumer [32]byte, sourceOwner [32]byte, sourceQueueID []byte) []byte {
	nonce := NonceFor(sourceOwner, sourceQueueID)
	id := tenantclient.QueueIDFromNonce(consumer, nonce)
	return id[:]
}

// Sealed is the body a forward carries: the original entry unchanged, its
// producer signature and composite key, its ciphertext, and the source it came
// from.
type Sealed struct {
	Original          queueentry.Entry
	ProducerSignature []byte
	ProducerKey       []byte // the producer's composite public key
	Ciphertext        []byte
	SourceOwner       [32]byte
	SourceQueueID     []byte
	SourcePolicy      uint32 // the source policy version the original was admitted under
}

// Encode is the sealed body's bytes: SealedDomain, then each field in order,
// with every variable field length-prefixed by be_u32.
func (s Sealed) Encode() ([]byte, error) {
	core, err := queueentry.CoreBytes(s.Original)
	if err != nil {
		return nil, fmt.Errorf("original entry: %w", err)
	}
	out := []byte(SealedDomain)
	out = appendU32Prefixed(out, core)
	out = appendU32Prefixed(out, s.ProducerSignature)
	out = appendU32Prefixed(out, s.ProducerKey)
	out = appendU32Prefixed(out, s.Ciphertext)
	out = append(out, s.SourceOwner[:]...)
	out = appendU32Prefixed(out, s.SourceQueueID)
	out = appendU32(out, s.SourcePolicy)
	if len(out) > MaxSealedBytes {
		return nil, fmt.Errorf("sealed body is %d bytes, over the %d-byte limit", len(out), MaxSealedBytes)
	}
	return out, nil
}

// Hash is sha256 of the encoded sealed body; the outer entry's ciphertext_hash.
func Hash(encoded []byte) [32]byte { return sha256.Sum256(encoded) }

// Outer builds the consumer's outer entry for a forward. PayloadHash keeps the
// original's, so the message identity is the same; CiphertextHash commits to
// the encoded sealed body.
func Outer(consumerKey [32]byte, dlqQueueID []byte, sequence uint64, prev [32]byte, deadline uint64,
	original queueentry.Entry, encoded []byte) queueentry.Entry {
	return queueentry.Entry{
		QueueID:        append([]byte(nil), dlqQueueID...),
		ProducerKey:    consumerKey,
		Sequence:       sequence,
		PrevEntryHash:  prev,
		Group:          append([]byte(nil), original.Group...),
		PayloadHash:    original.PayloadHash,
		CiphertextHash: Hash(encoded),
		Deadline:       deadline,
	}
}

// Pin is what the reader already trusts about the source: the producer's
// composite key (pinned from the source's commitment) and the source identity.
type Pin struct {
	ProducerKey   []byte
	SourceOwner   [32]byte
	SourceQueueID []byte
	SourcePolicy  uint32
}

// VerifyForward checks an encoded sealed body against the reader's pin: the
// producer key and source identity match, the original's queue id and
// producer account are the source's, and the producer's signature over the
// original entry verifies. It never relies on the forwarder's word.
func VerifyForward(encoded []byte, pin Pin) (*Sealed, error) {
	s, err := Decode(encoded)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(s.ProducerKey, pin.ProducerKey) {
		return nil, errors.New("forward: producer key is not the pinned key of the source")
	}
	if s.SourceOwner != pin.SourceOwner || !bytes.Equal(s.SourceQueueID, pin.SourceQueueID) {
		return nil, errors.New("forward: source queue is not the pinned source")
	}
	if s.SourcePolicy != pin.SourcePolicy {
		return nil, errors.New("forward: source policy version is not the pinned version")
	}
	if !bytes.Equal(s.Original.QueueID, pin.SourceQueueID) {
		return nil, errors.New("forward: the original entry names another queue")
	}
	if s.Original.ProducerKey != compositesig.ShortID(pin.ProducerKey) {
		return nil, errors.New("forward: the original entry names another producer")
	}
	core, err := queueentry.CoreBytes(s.Original)
	if err != nil {
		return nil, err
	}
	if err := compositesig.Verify(pin.ProducerKey, ProducerContext, core, s.ProducerSignature); err != nil {
		return nil, fmt.Errorf("forward: original producer signature: %w", err)
	}
	// QG16: the producer's signature covers the hash only, so the ciphertext itself must be
	// checked against the hash the original commits to, as openReceived does for a normal entry.
	if Hash(s.Ciphertext) != s.Original.CiphertextHash {
		return nil, errors.New("forward: ciphertext does not match the original's ciphertext hash")
	}
	return s, nil
}

// CheckOuter verifies that the outer entry commits to the encoded sealed body and says
// what it should: it is the consumer's own entry, in the dead-letter queue of the
// consumer and the body's source (QG17), with the original's payload hash and group.
// consumer is the consumer's present signing key, not its account: after a key rotation
// the outer entry is signed by the key the consumer holds now.
func CheckOuter(outer queueentry.Entry, encoded []byte, consumer [32]byte) error {
	if outer.CiphertextHash != Hash(encoded) {
		return errors.New("outer entry does not commit to the sealed body")
	}
	s, err := Decode(encoded)
	if err != nil {
		return err
	}
	if !bytes.Equal(outer.QueueID, QueueID(consumer, s.SourceOwner, s.SourceQueueID)) {
		return errors.New("outer entry is not in the dead-letter queue of this consumer and source")
	}
	if outer.ProducerKey != consumer {
		return errors.New("outer entry is not signed by the consumer")
	}
	if outer.PayloadHash != s.Original.PayloadHash {
		return errors.New("outer entry does not carry the original's payload hash")
	}
	if !bytes.Equal(outer.Group, s.Original.Group) {
		return errors.New("outer entry does not carry the original's group")
	}
	return nil
}

// Decode parses a sealed body encoded by Encode.
func Decode(encoded []byte) (*Sealed, error) {
	if !bytes.HasPrefix(encoded, []byte(SealedDomain)) {
		return nil, errors.New("sealed body: wrong domain")
	}
	r := &reader{b: encoded[len(SealedDomain):]}
	core := r.prefixed()
	s := &Sealed{}
	s.ProducerSignature = r.prefixed()
	s.ProducerKey = r.prefixed()
	s.Ciphertext = r.prefixed()
	r.fixed(s.SourceOwner[:])
	s.SourceQueueID = r.prefixed()
	s.SourcePolicy = r.u32()
	if r.err != nil {
		return nil, r.err
	}
	if len(r.b) != 0 {
		return nil, errors.New("sealed body: trailing bytes")
	}
	ent, err := parseCore(core)
	if err != nil {
		return nil, err
	}
	s.Original = ent
	return s, nil
}

// parseCore reads a CoreBytes encoding back into an Entry.
func parseCore(core []byte) (queueentry.Entry, error) {
	var e queueentry.Entry
	if !bytes.HasPrefix(core, []byte(queueentry.EntryDomain)) {
		return e, errors.New("original entry: wrong domain")
	}
	r := &reader{b: core[len(queueentry.EntryDomain):]}
	e.QueueID = r.prefixed()
	r.fixed(e.ProducerKey[:])
	e.Sequence = r.u64()
	r.fixed(e.PrevEntryHash[:])
	e.Group = r.prefixed()
	r.fixed(e.PayloadHash[:])
	r.fixed(e.CiphertextHash[:])
	e.Deadline = r.u64()
	if r.err != nil {
		return e, r.err
	}
	if len(r.b) != 0 {
		return e, errors.New("original entry: trailing bytes")
	}
	return e, e.Validate()
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || len(r.b) < n {
		r.err = errors.New("truncated encoding")
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) fixed(dst []byte) { copy(dst, r.take(len(dst))) }

func (r *reader) u32() uint32 {
	b := r.take(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (r *reader) u64() uint64 {
	b := r.take(8)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

func (r *reader) prefixed() []byte {
	n := r.u32()
	if r.err != nil {
		return nil
	}
	b := r.take(int(n))
	if b == nil {
		return []byte{}
	}
	return append([]byte(nil), b...)
}

func appendU32(dst []byte, v uint32) []byte {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], v)
	return append(dst, buf[:]...)
}

func appendU32Prefixed(dst, v []byte) []byte {
	dst = appendU32(dst, uint32(len(v)))
	return append(dst, v...)
}
