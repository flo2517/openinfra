// Package queuepayload seals queue payloads for a consumer (ADR-060 §Entry,
// "Plaintext is never seen by a queue node").
//
// The payload is sealed with X-Wing HPKE (internal/hybridkem) to the consumer's
// published hybrid key. Its HPKE info is bound to the queue and the message id,
// with its own context label, so a sealed payload cannot be moved to another
// queue or message.
//
// payload_hash commits to the plaintext (ADR-012 §3). A plain hash of a
// low-entropy message could be guessed by anyone who sees the entry, so the
// hash includes a fresh 32-byte salt. The salt travels inside the sealed body,
// not in the entry, so only the consumer can check the commitment.
package queuepayload

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/openinfra/network/internal/hybridkem"
	"github.com/openinfra/network/internal/queueentry"
)

const (
	// HashDomain labels payload_hash.
	HashDomain = "openinfra-queue-payload-v1\x00"
	// SealDomain labels the HPKE info. It differs from HashDomain and from the
	// workload envelope's label, so no two uses share a context.
	SealDomain = "openinfra-queue-seal-v1\x00"
	// SaltSize is the size of the per-message salt.
	SaltSize = 32
	// MaxPlaintextBytes bounds one payload. The node's message limit is 1 MiB
	// and the sealed body adds the salt and the HPKE overhead.
	MaxPlaintextBytes = 512 << 10
)

// Hash is payload_hash = sha256(HashDomain || salt || plaintext).
func Hash(salt, plaintext []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(HashDomain))
	h.Write(salt)
	h.Write(plaintext)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// Info is the HPKE info for one message: SealDomain || u32le(len(queue_id)) ||
// queue_id || message_id.
func Info(queueID []byte, messageID [32]byte) []byte {
	buf := []byte(SealDomain)
	buf = binary.LittleEndian.AppendUint32(buf, uint32(len(queueID)))
	buf = append(buf, queueID...)
	return append(buf, messageID[:]...)
}

// Seal produces the payload hash and the sealed body for one message. The
// message id depends on the hash, so the caller passes the producer key and
// sequence in, and gets back what goes into the entry.
func Seal(consumer *hybridkem.PublicKey, queueID []byte, producer [32]byte, sequence uint64, plaintext []byte) (ciphertext []byte, payloadHash [32]byte, err error) {
	if len(plaintext) == 0 {
		return nil, payloadHash, errors.New("queuepayload: empty payload")
	}
	if len(plaintext) > MaxPlaintextBytes {
		return nil, payloadHash, fmt.Errorf("queuepayload: payload is %d bytes, the limit is %d", len(plaintext), MaxPlaintextBytes)
	}
	salt := make([]byte, SaltSize)
	if _, err := rand.Read(salt); err != nil {
		return nil, payloadHash, err
	}
	payloadHash = Hash(salt, plaintext)
	messageID := queueentry.MessageID(queueID, producer, sequence, payloadHash)
	body := append(salt, plaintext...)
	ciphertext, err = hybridkem.Seal(consumer, Info(queueID, messageID), body)
	if err != nil {
		return nil, payloadHash, err
	}
	return ciphertext, payloadHash, nil
}

// Open is the consumer's side: it opens the body with the consumer's private
// key, then checks it against the entry's payload_hash. It returns the
// plaintext.
func Open(sk *hybridkem.PrivateKey, queueID []byte, producer [32]byte, sequence uint64, payloadHash [32]byte, ciphertext []byte) ([]byte, error) {
	messageID := queueentry.MessageID(queueID, producer, sequence, payloadHash)
	body, err := hybridkem.Open(sk, Info(queueID, messageID), ciphertext)
	if err != nil {
		return nil, err
	}
	if len(body) < SaltSize {
		return nil, errors.New("queuepayload: sealed body is too short")
	}
	salt, plaintext := body[:SaltSize], body[SaltSize:]
	if Hash(salt, plaintext) != payloadHash {
		return nil, errors.New("queuepayload: payload does not match payload_hash")
	}
	return bytes.Clone(plaintext), nil
}
