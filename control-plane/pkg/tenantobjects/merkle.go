package tenantobjects

import "github.com/openinfra/network/internal/merkletree"

// LeafSize is the size of every leaf of a blob but the last. A sealed chunk is
// exactly one leaf.
const LeafSize = 1 << 20

// Hash is a SHA-256 output: a leaf hash, a node hash or a blob id.
type Hash = merkletree.Hash

// LeafHash is RFC 6962's leaf hash.
func LeafHash(leaf []byte) Hash { return merkletree.Leaf(leaf) }

// root is the tree hash of RFC 6962 §2.1. ok is false for no leaves: an empty
// blob has no id.
func root(leaves []Hash) (id Hash, ok bool) { return merkletree.Root(leaves) }

// verifyPath checks that leaf is leaf index of the count-leaf tree named id.
// count comes from the tenant's index, never from a node.
func verifyPath(id Hash, leaf []byte, index, count uint64, path []Hash) bool {
	got, ok := merkletree.RootFromPath(leaf, index, count, path)
	return ok && got == id
}
