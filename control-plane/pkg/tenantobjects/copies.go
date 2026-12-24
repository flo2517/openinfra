package tenantobjects

// Each holder has its own ciphertext of an object (ADR-080 §1), so that one
// operator under three accounts cannot keep one copy for all three. A copy is
// sealed like an object, under a key derived from the object's data key and the
// copy's random identifier, so the same plaintext and identifier always give the
// same bytes. An object put before this has one ciphertext on every holder, and
// is still read.

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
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
func reseal(sink io.Writer, source io.ReaderAt, size uint64, fromID [tenantsecrets.ObjectIDSize]byte,
	from tenantsecrets.DEK, toID [tenantsecrets.ObjectIDSize]byte, to tenantsecrets.DEK) (Hash, error) {
	opening, openingAAD, err := chunkAEAD(from, fromID)
	if err != nil {
		return Hash{}, err
	}
	sealing, aad, err := chunkAEAD(to, toID)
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
		plain, err := openChunk(opening, openingAAD, chunk, index, count)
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

// replicateCopies puts a copy of its own of the ciphertext under key that
// source holds on Replicas of nodes, on distinct accounts, trying others when
// one fails. With fewer than WriteQuorum copies it deletes what it wrote and
// fails. Each copy is left among the leftovers of loaded before it is sent: the
// caller takes them out once an entry names them.
func (s *Store) replicateCopies(ctx context.Context, loaded *index, source *sealed, size uint64,
	objectID [tenantsecrets.ObjectIDSize]byte, key tenantsecrets.DEK, nodes []NodeAddress,
) (holders []string, copies []copyRef, failed []NodeFailure, err error) {
	// A random order spreads objects over more than three nodes.
	order := slices.Clone(nodes)
	mathrand.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
	var attempted []held
	taken := map[[32]byte]bool{}
	for _, address := range order {
		if len(holders) == Replicas {
			break
		}
		if taken[address.Account] {
			continue
		}
		blob, ref, err := newCopy(filepath.Dir(s.indexPath), source.file, size, objectID, key, key)
		if err != nil {
			return nil, nil, failed, err
		}
		holder := address.String()
		// Written down before it is sent: if this command dies, `prune` can
		// still name what it left on the node.
		loaded.setLeftover(ref.BlobID, []string{holder})
		if err := s.save(loaded); err != nil {
			blob.close()
			return nil, nil, failed, err
		}
		attempted = append(attempted, held{ref.BlobID, []string{holder}})
		err = s.upload(ctx, address, blob)
		blob.close()
		if err != nil {
			failed = append(failed, NodeFailure{Node: holder, Err: err})
			continue
		}
		taken[address.Account] = true
		holders, copies = append(holders, holder), append(copies, ref)
	}
	if len(holders) >= WriteQuorum {
		// A node that did not take its copy is not asked about it again.
		for _, a := range attempted {
			if !slices.Contains(holders, a.nodes[0]) {
				loaded.setLeftover(a.blob, nil)
			}
		}
		return holders, copies, failed, nil
	}
	// A failed upload may still have landed: ask every node tried.
	var left []NodeFailure
	for _, a := range attempted {
		unconfirmed := s.deleteBlob(ctx, a.nodes, Hash(a.blob))
		loaded.setLeftover(a.blob, nodesOf(unconfirmed))
		for _, f := range unconfirmed {
			if slices.Contains(holders, f.Node) {
				left = append(left, f)
			}
		}
	}
	saveErr := s.save(loaded)
	quorum := fmt.Errorf("%w: %d of %d: %w", ErrQuorum, len(holders), Replicas, failures(failed))
	if len(left) > 0 {
		quorum = fmt.Errorf("%w; a copy could not be deleted: %w", quorum, failures(left))
	}
	return nil, nil, failed, errors.Join(quorum, saveErr)
}

// ErrHasCopies is an object whose holders already have a ciphertext each.
var ErrHasCopies = errors.New("tenantobjects: each holder already has its own ciphertext")

// Reencrypt gives each holder of an object put with one ciphertext a ciphertext
// of its own, on Replicas of nodes, and deletes the old blob from its holders.
// It writes no plaintext to disk. A published manifest may name the old blob,
// which then stays until the next publication.
func (s *Store) Reencrypt(ctx context.Context, name string, nodes []NodeAddress) (PutResult, error) {
	var result PutResult
	if s.root == nil || s.dialer == nil {
		return result, errors.New("tenantobjects: re-encrypting needs the secrets root and the storage key")
	}
	if distinctAccounts(nodes) < Replicas {
		return result, ErrNodes
	}
	unlock, err := lockIndex(s.indexPath)
	if err != nil {
		return result, err
	}
	defer unlock()
	loaded, err := s.load()
	if err != nil {
		return result, err
	}
	previous, ok := loaded.Objects[name]
	if !ok {
		return result, ErrNoSuchObject
	}
	if !previous.wellFormed() {
		return result, fmt.Errorf("tenantobjects: the index entry of %q is damaged", name)
	}
	if err := checkEntry(s.root, name, previous); err != nil {
		return result, err
	}
	if previous.perHolder() {
		return result, ErrHasCopies
	}
	objectID := [tenantsecrets.ObjectIDSize]byte(previous.ObjectID)
	key, err := s.root.UnwrapObjectKey(objectID, previous.WrappedKey)
	if err != nil {
		return result, err
	}
	defer key.Zero()

	file, err := os.CreateTemp(filepath.Dir(s.indexPath), ".blob-*")
	if err != nil {
		return result, fmt.Errorf("tenantobjects: temporary file: %w", err)
	}
	source := &sealed{file: file, id: Hash(previous.BlobID), size: blobSize(previous.Size)}
	defer source.close()
	var unread []NodeFailure
	read := false
	for _, holder := range previous.Holders {
		address, err := ParseNodeAddress(holder)
		if err == nil {
			err = s.fetch(ctx, address, source)
		}
		if err == nil {
			read = true
			break
		}
		unread = append(unread, NodeFailure{Node: holder, Err: err})
	}
	if !read {
		return result, fmt.Errorf("%w: %w", ErrUnavailable, failures(unread))
	}

	// A new id and data key: whoever was given the old key keeps nothing that
	// opens the new copies.
	var next entry
	next.Size, next.Modified = previous.Size, previous.Modified
	var newID [tenantsecrets.ObjectIDSize]byte
	if _, err := rand.Read(newID[:]); err != nil {
		return result, fmt.Errorf("tenantobjects: %w", err)
	}
	newKey, err := tenantsecrets.NewDEK()
	if err != nil {
		return result, err
	}
	defer newKey.Zero()
	next.ObjectID = newID[:]
	if next.WrappedKey, err = s.root.WrapObjectKey(newID, newKey); err != nil {
		return result, err
	}
	sealedAgain, err := os.CreateTemp(filepath.Dir(s.indexPath), ".blob-*")
	if err != nil {
		return result, fmt.Errorf("tenantobjects: temporary file: %w", err)
	}
	resealed := &sealed{file: sealedAgain, size: source.size}
	defer resealed.close()
	if resealed.id, err = reseal(sealedAgain, source.file, previous.Size, objectID, key, newID, newKey); err != nil {
		return result, err
	}
	holders, copies, failed, err := s.replicateCopies(ctx, &loaded, resealed, previous.Size, newID, newKey, nodes)
	result.Failures = append(unread, failed...)
	if err != nil {
		return result, err
	}
	next.Holders, next.Copies = holders, copies
	result.Holders = holders
	result.Stale, err = s.replace(ctx, &loaded, name, next, &previous)
	if err != nil {
		return PutResult{Failures: result.Failures}, err
	}
	return result, nil
}

// replace writes next under name, whose holders were just sent their copies,
// and disposes of what previous, if set, had. It returns the holders of
// previous that did not confirm a deletion. The index is locked by the caller.
func (s *Store) replace(ctx context.Context, loaded *index, name string, next entry, previous *entry) ([]NodeFailure, error) {
	drop := func() {
		for _, h := range next.blobs() {
			s.deleteBlob(ctx, h.nodes, Hash(h.blob))
		}
	}
	if err := tagEntry(s.root, name, &next); err != nil {
		drop()
		return nil, err
	}
	loaded.Objects[name] = next
	for _, h := range next.blobs() {
		loaded.setLeftover(h.blob, nil)
	}
	replaced := previous != nil && previous.wellFormed()
	// A published manifest may name the replaced blobs, so they stay until the
	// next publication.
	keep := replaced && loaded.Bucket != nil
	switch {
	case keep:
		loaded.supersede(name, *previous)
	case replaced:
		loaded.release(*previous)
	}
	if err := s.save(loaded); err != nil {
		drop()
		return nil, err
	}
	if replaced && !keep {
		return s.erase(ctx, loaded, *previous), nil
	}
	return nil, nil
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
	if blob.id, err = reseal(file, source, size, objectID, from, objectID, to); err != nil {
		blob.close()
		return nil, err
	}
	return blob, nil
}
