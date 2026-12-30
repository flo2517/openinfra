// Package merkletree is the Merkle tree of RFC 6962 §2.1 over SHA-256: leaf
// prefix 0x00, node prefix 0x01. It names blobs (ADR-068) and, over smaller
// leaves, is their challenge tree (ADR-080).
package merkletree

import (
	"crypto/sha256"
	"math/bits"
)

// Hash is a SHA-256 output.
type Hash = [32]byte

// Leaf is the leaf hash.
func Leaf(data []byte) Hash {
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(data)
	return Hash(h.Sum(nil))
}

func node(left, right Hash) Hash {
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	return Hash(h.Sum(nil))
}

// Split is the largest power of two smaller than n, where a tree of n leaves
// divides. n is at least 2.
func Split(n int) int { return 1 << (bits.Len(uint(n-1)) - 1) }

// Root is the tree hash of the leaf hashes. ok is false for none.
func Root(leaves []Hash) (root Hash, ok bool) {
	switch len(leaves) {
	case 0:
		return Hash{}, false
	case 1:
		return leaves[0], true
	}
	k := Split(len(leaves))
	left, _ := Root(leaves[:k])
	right, _ := Root(leaves[k:])
	return node(left, right), true
}

// Path is the inclusion path of leaf index, from the leaf up (§2.1.1). ok is
// false if the index is out of range.
func Path(leaves []Hash, index int) (path []Hash, ok bool) {
	if index < 0 || index >= len(leaves) {
		return nil, false
	}
	if len(leaves) == 1 {
		return []Hash{}, true
	}
	k := Split(len(leaves))
	var sibling Hash
	if index < k {
		path, _ = Path(leaves[:k], index)
		sibling, _ = Root(leaves[k:])
	} else {
		path, _ = Path(leaves[k:], index-k)
		sibling, _ = Root(leaves[:k])
	}
	return append(path, sibling), true
}

// RootFromPath is the root of the count-leaf tree in which data is leaf index
// and path its inclusion path (RFC 9162 §2.1.3.2). ok is false for a path that
// is not the shape of that place in such a tree. count must come from whoever
// checks, or from something the root commits to.
func RootFromPath(data []byte, index, count uint64, path []Hash) (root Hash, ok bool) {
	if index >= count {
		return Hash{}, false
	}
	position, last := index, count-1
	hash := Leaf(data)
	for _, sibling := range path {
		if last == 0 {
			return Hash{}, false
		}
		if position&1 == 1 || position == last {
			hash = node(sibling, hash)
			for position&1 == 0 && position != 0 {
				position >>= 1
				last >>= 1
			}
		} else {
			hash = node(hash, sibling)
		}
		position >>= 1
		last >>= 1
	}
	return hash, last == 0
}
