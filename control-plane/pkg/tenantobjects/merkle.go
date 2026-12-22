package tenantobjects

import (
	"crypto/sha256"
	"math/bits"
)

// LeafSize is the size of every leaf of a blob but the last. A sealed chunk is
// exactly one leaf.
const LeafSize = 1 << 20

// Hash is a SHA-256 output: a leaf hash, a node hash or a blob id.
type Hash = [32]byte

// LeafHash is RFC 6962's leaf hash.
func LeafHash(leaf []byte) Hash {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(leaf)
	return Hash(h.Sum(nil))
}

func nodeHash(left, right Hash) Hash {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	return Hash(h.Sum(nil))
}

// root is the tree hash of RFC 6962 §2.1. ok is false for no leaves: an empty
// blob has no id.
func root(leaves []Hash) (id Hash, ok bool) {
	switch len(leaves) {
	case 0:
		return Hash{}, false
	case 1:
		return leaves[0], true
	}
	// The largest power of two below the number of leaves.
	k := 1 << (bits.Len(uint(len(leaves)-1)) - 1)
	left, _ := root(leaves[:k])
	right, _ := root(leaves[k:])
	return nodeHash(left, right), true
}

// verifyPath checks that leaf is leaf index of the count-leaf tree named id
// (RFC 9162 §2.1.3.2). count comes from the tenant's index, never from a node.
func verifyPath(id Hash, leaf []byte, index, count uint64, path []Hash) bool {
	if index >= count {
		return false
	}
	position, last := index, count-1
	hash := LeafHash(leaf)
	for _, sibling := range path {
		if last == 0 {
			return false
		}
		if position&1 == 1 || position == last {
			hash = nodeHash(sibling, hash)
			for position&1 == 0 && position != 0 {
				position >>= 1
				last >>= 1
			}
		} else {
			hash = nodeHash(hash, sibling)
		}
		position >>= 1
		last >>= 1
	}
	return last == 0 && hash == id
}
