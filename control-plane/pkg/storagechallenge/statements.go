package storagechallenge

import (
	"crypto/sha256"
	"encoding/binary"
)

// The bytes each side signs or hashes (ADR-080 §5). Every field has a fixed
// length and integers are little-endian.

// ChallengeStatement is what a validator signs of the challenge it sends.
func ChallengeStatement(c Challenge, round, timeUnix uint64) []byte {
	out := []byte("openinfra-storage-validator-challenge-v1")
	out = append(out, c.Genesis[:]...)
	out = binary.LittleEndian.AppendUint64(out, round)
	for _, part := range []Hash{c.Node, c.Validator, c.Nonce} {
		out = append(out, part[:]...)
	}
	return binary.LittleEndian.AppendUint64(out, timeUnix)
}

// AnswerStatement is what a node signs: the signed challenge it answers, and
// leaves, the SHA-256 of the leaves it sent in the order of the samples.
func AnswerStatement(challenge, validatorSignature []byte, leaves Hash) []byte {
	signed := sha256.Sum256(append(append([]byte{}, challenge...), validatorSignature...))
	out := []byte("openinfra-storage-node-answer-v1")
	out = append(out, signed[:]...)
	return append(out, leaves[:]...)
}

// PayloadHash is what a submission carries: it covers the signed challenge and,
// if the node answered, the signed answer.
func PayloadHash(challenge, validatorSignature, answer, nodeSignature []byte) Hash {
	h := sha256.New()
	for _, part := range [][]byte{challenge, validatorSignature, answer, nodeSignature} {
		h.Write(part)
	}
	return Hash(h.Sum(nil))
}

// TLSStatement is what binds a validator's TLS key to its account.
func TLSStatement(genesis, validator, tlsKey Hash, expiresUnix uint64) []byte {
	out := []byte("openinfra-validator-tls-v1")
	for _, part := range []Hash{genesis, validator, tlsKey} {
		out = append(out, part[:]...)
	}
	return binary.LittleEndian.AppendUint64(out, expiresUnix)
}
