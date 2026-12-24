package tenantobjects

// Each holder has its own ciphertext of an object (ADR-080 §1), so that one
// operator under three accounts cannot keep one copy for all three. A copy is
// sealed like an object, under a key derived from the object's data key and the
// copy's random identifier, so the same plaintext and identifier always give the
// same bytes. An object put before this has one ciphertext on every holder, and
// is still read.

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"

	"github.com/openinfra/network/internal/tenantsecrets"
)

// copyRef is one holder's own ciphertext.
type copyRef struct {
	ID     []byte `json:"copy_id"`
	BlobID []byte `json:"blob_id"`
}

// perHolder reports an object whose holders each have their own ciphertext.
func (e entry) perHolder() bool { return len(e.Copies) > 0 }

// wellFormed reports an entry whose identifiers can be used.
func (e entry) wellFormed() bool {
	if len(e.ObjectID) != tenantsecrets.ObjectIDSize || e.Size > MaxObjectSize {
		return false
	}
	if !e.perHolder() {
		return len(e.BlobID) == len(Hash{})
	}
	return len(e.BlobID) == 0 && len(e.Copies) == len(e.Holders) && !slices.ContainsFunc(e.Copies, func(c copyRef) bool {
		return len(c.ID) != tenantsecrets.ObjectCopyIDSize || len(c.BlobID) != len(Hash{})
	})
}

// blobID is what holder i of a well-formed entry has.
func (e entry) blobID(i int) Hash {
	if e.perHolder() {
		return Hash(e.Copies[i].BlobID)
	}
	return Hash(e.BlobID)
}

// version tells this content of a name from any other.
func (e entry) version() []byte {
	if e.perHolder() {
		return e.ObjectID
	}
	return e.BlobID
}

// copyKey is the key of what holder i has, given the object's data key. The
// caller zeroes it.
func (e entry) copyKey(key tenantsecrets.DEK, i int) (tenantsecrets.DEK, error) {
	if !e.perHolder() {
		return key, nil
	}
	return tenantsecrets.CopyKey(key, [tenantsecrets.ObjectCopyIDSize]byte(e.Copies[i].ID))
}

// held is one blob of an entry and the holders that have it.
type held struct {
	blob  []byte
	nodes []string
}

// blobs lists what the holders of an entry have: one blob on all of them, or one
// each.
func (e entry) blobs() []held {
	if !e.perHolder() {
		return []held{{e.BlobID, e.Holders}}
	}
	out := make([]held, 0, len(e.Copies))
	for i, c := range e.Copies {
		if i < len(e.Holders) {
			out = append(out, held{c.BlobID, []string{e.Holders[i]}})
		}
	}
	return out
}

// release records as leftovers everything an entry's holders have.
func (i *index) release(e entry) {
	for _, h := range e.blobs() {
		i.setLeftover(h.blob, h.nodes)
	}
}

// supersede keeps what a replaced entry's holders have until the next
// publication.
func (i *index) supersede(name string, e entry) {
	for _, h := range e.blobs() {
		i.Superseded = append(i.Superseded, supersededBlob{Name: name, BlobID: h.blob, Nodes: h.nodes})
	}
}

// reseal writes to sink the copy under to of the ciphertext under from that
// source holds, one chunk at a time, so that no plaintext reaches the disk, and
// returns the blob id of what it wrote.
func reseal(sink io.Writer, source io.ReaderAt, size uint64, objectID [tenantsecrets.ObjectIDSize]byte,
	from, to tenantsecrets.DEK) (Hash, error) {
	opening, aad, err := chunkAEAD(from, objectID)
	if err != nil {
		return Hash{}, err
	}
	sealing, _, err := chunkAEAD(to, objectID)
	if err != nil {
		return Hash{}, err
	}
	total := blobSize(size)
	count := (total + LeafSize - 1) / LeafSize
	leaves := make([]Hash, 0, count)
	buffer := make([]byte, LeafSize)
	for index := uint64(0); index < count; index++ {
		chunk := buffer[:min(uint64(LeafSize), total-index*LeafSize)]
		if _, err := source.ReadAt(chunk, int64(index*LeafSize)); err != nil { //nolint:gosec // within a blob
			return Hash{}, fmt.Errorf("tenantobjects: read a copy: %w", err)
		}
		plain, err := openChunk(opening, aad, chunk, index, count)
		if err != nil {
			return Hash{}, err
		}
		sealed := sealing.Seal(nil, chunkNonce(index, index == count-1), plain, aad)
		clear(plain)
		leaves = append(leaves, LeafHash(sealed))
		if _, err := sink.Write(sealed); err != nil {
			return Hash{}, fmt.Errorf("tenantobjects: write a copy: %w", err)
		}
	}
	id, ok := root(leaves)
	if !ok {
		return Hash{}, errors.New("tenantobjects: an empty blob")
	}
	return id, nil
}

// newCopy seals a fresh copy of the ciphertext under from that source holds
// into a temporary file in dir. key is the object's data key.
func newCopy(dir string, source io.ReaderAt, size uint64, objectID [tenantsecrets.ObjectIDSize]byte,
	from, key tenantsecrets.DEK) (*sealed, copyRef, error) {
	var id [tenantsecrets.ObjectCopyIDSize]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, copyRef{}, fmt.Errorf("tenantobjects: %w", err)
	}
	blob, err := copyOf(dir, source, size, objectID, from, key, id)
	if err != nil {
		return nil, copyRef{}, err
	}
	return blob, copyRef{ID: id[:], BlobID: blob.id[:]}, nil
}

// copyOf seals the copy named id into a temporary file in dir.
func copyOf(dir string, source io.ReaderAt, size uint64, objectID [tenantsecrets.ObjectIDSize]byte,
	from, key tenantsecrets.DEK, id [tenantsecrets.ObjectCopyIDSize]byte) (*sealed, error) {
	to, err := tenantsecrets.CopyKey(key, id)
	if err != nil {
		return nil, err
	}
	defer to.Zero()
	file, err := os.CreateTemp(dir, ".blob-*")
	if err != nil {
		return nil, fmt.Errorf("tenantobjects: temporary file: %w", err)
	}
	blob := &sealed{file: file, size: blobSize(size)}
	if blob.id, err = reseal(file, source, size, objectID, from, to); err != nil {
		blob.close()
		return nil, err
	}
	return blob, nil
}
