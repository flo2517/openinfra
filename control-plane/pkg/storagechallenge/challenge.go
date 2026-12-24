// Package storagechallenge is the arithmetic of ADR-080: the challenge tree of
// a blob, the commitment tree of one tenant's blobs on one node, the choice of
// the leaves a validator asks for, and the check of an answer. The Agent's
// agent-storage crate computes the same; sdk/vectors/storage-challenge.json
// pins both.
//
// Encodings. The challenge tree of a blob is the RFC 6962 tree over its bytes
// cut into LeafSize leaves. A commitment tree has one entry per blob, sorted by
// blob id, divided as RFC 6962 divides, and every subtree is summed up by its
// hash and the number of challenge leaves under it (integers little-endian):
//
//	entry = SHA-256("openinfra-storage-commitment-entry-v1" || challenge root || leaves u64)
//	node  = SHA-256("openinfra-storage-commitment-node-v1" || left || left leaves u64 || right || right leaves u64)
//	leaf j = u64(SHA-256("openinfra-storage-challenge-v1" || genesis || round seed
//	         || node || validator || nonce || j u32)[0:8]) mod leaves of commitment (j mod commitments)
package storagechallenge

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"time"

	"github.com/openinfra/network/internal/merkletree"

	"golang.org/x/crypto/blake2b"
)

const (
	// LeafSize is the size of every leaf of a challenge tree but the last.
	LeafSize = 4 << 10
	// MinSamples is the fewest leaves one validator asks for, and
	// SamplesEach the fewest it asks of each commitment.
	MinSamples  = 200
	SamplesEach = 13
	// MaxCommitments is the most commitments a node holds at once.
	MaxCommitments = 256
	// A node has deadlinePerMiB for each leavesPerMiB leaves asked.
	deadlinePerMiB = 10 * time.Second
	leavesPerMiB   = (1 << 20) / LeafSize
	// maxDepth bounds a commitment path.
	maxDepth = 64
)

// Hash is a SHA-256 output.
type Hash = merkletree.Hash

// Blob is the challenge tree of one blob.
type Blob struct {
	ID     Hash
	leaves []Hash
}

// NewBlob is the tree of the sealed bytes of the blob named id.
func NewBlob(id Hash, data []byte) (Blob, error) {
	return BlobFromLeaves(id, LeafHashes(data))
}

// LeafHashes are the challenge leaves of the bytes that come next in a blob.
// Every call but a blob's last must pass a multiple of LeafSize.
func LeafHashes(data []byte) []Hash {
	var leaves []Hash
	for leaf := range slices.Chunk(data, LeafSize) {
		leaves = append(leaves, merkletree.Leaf(leaf))
	}
	return leaves
}

// BlobFromLeaves is the tree of the blob named id, from all its challenge
// leaves in order.
func BlobFromLeaves(id Hash, leaves []Hash) (Blob, error) {
	if len(leaves) == 0 {
		return Blob{}, errors.New("storagechallenge: an empty blob")
	}
	return Blob{ID: id, leaves: leaves}, nil
}

// Root is the blob's challenge root.
func (b Blob) Root() Hash {
	root, _ := merkletree.Root(b.leaves)
	return root
}

// Leaves is the number of challenge leaves.
func (b Blob) Leaves() uint64 { return uint64(len(b.leaves)) }

// Commitment is what the chain records: the sum of a commitment tree.
type Commitment struct {
	Root   Hash
	Leaves uint64
}

// Step is one sibling on the way from an entry to the commitment root.
type Step struct {
	Hash   Hash
	Leaves uint64
	// Left says the sibling is on the left.
	Left bool
}

// Tree is the commitment tree of one tenant's blobs on one node.
type Tree struct {
	blobs   []Blob
	entries []Commitment
}

// NewTree sorts the blobs by id. A blob listed twice is refused.
func NewTree(blobs []Blob) (Tree, error) {
	if len(blobs) == 0 {
		return Tree{}, errors.New("storagechallenge: a commitment to nothing")
	}
	sorted := slices.Clone(blobs)
	slices.SortFunc(sorted, func(a, b Blob) int { return bytes.Compare(a.ID[:], b.ID[:]) })
	entries := make([]Commitment, len(sorted))
	for i, blob := range sorted {
		if len(blob.leaves) == 0 || i > 0 && blob.ID == sorted[i-1].ID {
			return Tree{}, errors.New("storagechallenge: an empty or repeated blob")
		}
		entries[i] = entry(blob.Root(), blob.Leaves())
	}
	return Tree{sorted, entries}, nil
}

// Commitment is the sum of the whole tree.
func (t Tree) Commitment() Commitment { return sum(t.entries) }

func sum(entries []Commitment) Commitment {
	if len(entries) == 1 {
		return entries[0]
	}
	k := merkletree.Split(len(entries))
	return join(sum(entries[:k]), sum(entries[k:]))
}

func entry(root Hash, leaves uint64) Commitment {
	h := sha256.New()
	h.Write([]byte("openinfra-storage-commitment-entry-v1"))
	h.Write(root[:])
	h.Write(binary.LittleEndian.AppendUint64(nil, leaves))
	return Commitment{Hash(h.Sum(nil)), leaves}
}

func join(left, right Commitment) Commitment {
	h := sha256.New()
	h.Write([]byte("openinfra-storage-commitment-node-v1"))
	for _, side := range []Commitment{left, right} {
		h.Write(side.Root[:])
		h.Write(binary.LittleEndian.AppendUint64(nil, side.Leaves))
	}
	return Commitment{Hash(h.Sum(nil)), left.Leaves + right.Leaves}
}

// Answer proves one leaf of a commitment.
type Answer struct {
	Leaf []byte
	// BlobPath leads from the leaf to its blob's challenge root, and BlobLeaves
	// is the number of leaves of that blob.
	BlobPath   []Hash
	BlobLeaves uint64
	// Path leads from the blob's entry to the commitment root.
	Path []Step
}

// Locate is the blob that holds leaf index of the commitment, counted across the
// blobs in order, and the leaf's place in it.
func (t Tree) Locate(index uint64) (blob Blob, local uint64, ok bool) {
	for _, blob := range t.blobs {
		if index < blob.Leaves() {
			return blob, index, true
		}
		index -= blob.Leaves()
	}
	return Blob{}, 0, false
}

// Prove is the answer for leaf index. data is the leaf's bytes, which the
// caller reads from the blob Locate names.
func (t Tree) Prove(index uint64, data []byte) (Answer, bool) {
	blobs, entries := t.blobs, t.entries
	var path []Step
	for len(blobs) > 1 {
		k := merkletree.Split(len(blobs))
		left, right := sum(entries[:k]), sum(entries[k:])
		if index < left.Leaves {
			path = append(path, Step{right.Root, right.Leaves, false})
			blobs, entries = blobs[:k], entries[:k]
		} else {
			path = append(path, Step{left.Root, left.Leaves, true})
			index -= left.Leaves
			blobs, entries = blobs[k:], entries[k:]
		}
	}
	siblings, ok := merkletree.Path(blobs[0].leaves, int(min(index, blobs[0].Leaves())))
	if !ok {
		return Answer{}, false
	}
	slices.Reverse(path)
	return Answer{Leaf: data, BlobPath: siblings, BlobLeaves: blobs[0].Leaves(), Path: path}, true
}

// Verify checks that the answer holds leaf index of the commitment c.
func (c Commitment) Verify(index uint64, a Answer) bool {
	if a.BlobLeaves == 0 || len(a.Path) > maxDepth || len(a.BlobPath) > maxDepth {
		return false
	}
	// The counts on the way up say where the entry begins. The root commits to
	// every one of them, and to the side of each.
	var before uint64
	total := a.BlobLeaves
	for _, step := range a.Path {
		if step.Leaves == 0 || total > c.Leaves || step.Leaves > c.Leaves-total {
			return false
		}
		total += step.Leaves
		if step.Left {
			before += step.Leaves
		}
	}
	if total != c.Leaves || index < before || index-before >= a.BlobLeaves {
		return false
	}
	local := index - before
	if len(a.Leaf) == 0 || len(a.Leaf) > LeafSize || local < a.BlobLeaves-1 && len(a.Leaf) != LeafSize {
		return false
	}
	root, ok := merkletree.RootFromPath(a.Leaf, local, a.BlobLeaves, a.BlobPath)
	if !ok {
		return false
	}
	at := entry(root, a.BlobLeaves)
	for _, step := range a.Path {
		sibling := Commitment{step.Hash, step.Leaves}
		if step.Left {
			at = join(sibling, at)
		} else {
			at = join(at, sibling)
		}
	}
	return at == c
}

// Challenge is what one validator asks of one node in one round.
type Challenge struct {
	// Genesis and Seed come from the chain: the seed is the round's.
	Genesis, Seed Hash
	// Node and Validator are account ids.
	Node, Validator Hash
	// Nonce is the validator's own, fresh and random.
	Nonce Hash
}

// Sample is one leaf asked for.
type Sample struct {
	// Commitment is a position in the list given to Samples.
	Commitment int
	Leaf       uint64
}

// Samples are the leaves asked for. commitments are the node's in force, ordered
// by tenant account id. Every one is sampled.
func (c Challenge) Samples(commitments []Commitment) ([]Sample, error) {
	if len(commitments) == 0 || len(commitments) > MaxCommitments {
		return nil, errors.New("storagechallenge: no commitment, or too many")
	}
	samples := make([]Sample, max(MinSamples, SamplesEach*len(commitments)))
	for j := range samples {
		at := j % len(commitments)
		if commitments[at].Leaves == 0 {
			return nil, errors.New("storagechallenge: an empty commitment")
		}
		h := sha256.New()
		h.Write([]byte("openinfra-storage-challenge-v1"))
		for _, part := range []Hash{c.Genesis, c.Seed, c.Node, c.Validator, c.Nonce} {
			h.Write(part[:])
		}
		h.Write(binary.LittleEndian.AppendUint32(nil, uint32(j)))
		samples[j] = Sample{at, binary.LittleEndian.Uint64(h.Sum(nil)[:8]) % commitments[at].Leaves}
	}
	return samples, nil
}

// Deadline is how long a node has to answer n samples: 10 seconds for each MiB
// of leaves asked, a part counting whole.
func Deadline(n int) time.Duration {
	return deadlinePerMiB * time.Duration((n+leavesPerMiB-1)/leavesPerMiB)
}

// A window is WindowRounds rounds, and a node with a commitment is challenged
// in one window out of ChallengeOneIn, on average (ADR-080 §3). Both are
// pallet-storage's.
const (
	WindowRounds   = 3
	ChallengeOneIn = 12
)

// drawLabel is the 27 bytes the pallet hashes first.
const drawLabel = "openinfra-storage-window-v1"

// Drawn reports whether node is challenged in window, from the seed of the
// window's first round. It is pallet-storage's is_drawn.
func Drawn(node Hash, window uint64, seed Hash) bool {
	input := append([]byte(drawLabel), node[:]...)
	input = binary.LittleEndian.AppendUint64(input, window)
	digest := blake2b.Sum256(append(input, seed[:]...))
	return binary.LittleEndian.Uint64(digest[:8])%ChallengeOneIn == 0
}
