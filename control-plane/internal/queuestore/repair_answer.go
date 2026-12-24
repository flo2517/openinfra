package queuestore

import (
	"crypto/ed25519"
	"encoding/binary"
)

// repairDomain separates a repair answer from a send confirmation (ADR-084 Amendment 2), so a
// signature made for one can never be read as the other.
const repairDomain = "openinfra-queue-repair-answer-v1\x00"

// RepairAnswerMessage is what a healthy replica signs to say it holds entry sequence with
// entryHash, for one repair challenge (QG56). It binds the chain (genesis), the provider account
// (QG47), the queue, the challenge the behind replica issued (so an answer cannot be replayed into
// another repair), the sequence and hash, and the finalized height the answer was made at.
func RepairAnswerMessage(genesis, provider [32]byte, queueID []byte, challenge, entryHash [32]byte, sequence, height uint64) []byte {
	msg := make([]byte, 0, len(repairDomain)+32+32+4+len(queueID)+32+32+8+8)
	msg = append(msg, repairDomain...)
	msg = append(msg, genesis[:]...)
	msg = append(msg, provider[:]...)
	msg = binary.BigEndian.AppendUint32(msg, uint32(len(queueID)))
	msg = append(msg, queueID...)
	msg = append(msg, challenge[:]...)
	msg = append(msg, entryHash[:]...)
	msg = binary.BigEndian.AppendUint64(msg, sequence)
	msg = binary.BigEndian.AppendUint64(msg, height)
	return msg
}

// VerifyRepairAnswer checks one repair answer under the replica's node key. The caller checks the
// key is the provider's present key at its own finalized head and that height is in its window.
func VerifyRepairAnswer(nodeKey ed25519.PublicKey, sig []byte, genesis, provider [32]byte, queueID []byte, challenge, entryHash [32]byte, sequence, height uint64) bool {
	if len(nodeKey) != ed25519.PublicKeySize || len(sig) != ed25519.SignatureSize {
		return false
	}
	return ed25519.Verify(nodeKey, RepairAnswerMessage(genesis, provider, queueID, challenge, entryHash, sequence, height), sig)
}
