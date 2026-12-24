package tenantobjects

// Publishing a bucket (ADR-074): the index is sealed into a manifest that only
// the secrets root opens, stored on the nodes like any blob, and named by a
// pointer on chain whose sequence only moves forward.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode/utf8"

	"google.golang.org/protobuf/proto"

	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"

	"github.com/openinfra/network/internal/tenantsecrets"
)

const (
	manifestVersion = 1
	// A manifest with an entry that lists copies carries the next one.
	copiesManifestVersion = 2
	// manifestLengthSize prefixes a manifest with its length, since its blob is
	// padded like any other.
	manifestLengthSize = 8
)

var (
	ErrNoSuchBucket = errors.New("tenantobjects: the chain records no bucket of this name for this account")
	ErrStaleIndex   = errors.New("tenantobjects: the bucket was published from elsewhere since; `pull` first")
	ErrRollback     = errors.New("tenantobjects: the chain shows an older or different publication than this index has seen")
	ErrUnpublished  = errors.New("tenantobjects: the index has changes that were not published")
	ErrOtherBucket  = errors.New("tenantobjects: this index publishes another bucket")
	ErrNotPublished = errors.New("tenantobjects: this index publishes no bucket")
)

// Pointer is what the chain records about one bucket.
type Pointer struct {
	Sequence   uint64
	ManifestID [tenantsecrets.ObjectIDSize]byte
	BlobID     Hash
	// Holders are provider accounts; no address is on chain.
	Holders [][32]byte
}

// ChainReader reads the finalized pointers.
type ChainReader interface {
	Pointer(ctx context.Context, account, bucketID [32]byte) (Pointer, bool, error)
	Pointers(ctx context.Context, account [32]byte) (map[[32]byte]Pointer, error)
}

// Chain also writes them, as one account.
type Chain interface {
	ChainReader
	// Account is the account whose wallet signs.
	Account() [32]byte
	// SetManifest returns once the finalized chain records pointer.
	SetManifest(ctx context.Context, bucketID [32]byte, pointer Pointer) error
	// RemoveBucket returns once the finalized chain has no record.
	RemoveBucket(ctx context.Context, bucketID [32]byte) error
}

// manifestRef is a sealed manifest on nodes.
type manifestRef struct {
	ManifestID []byte   `json:"manifest_id"`
	BlobID     []byte   `json:"blob_id"`
	Nodes      []string `json:"nodes"`
}

// pendingPublication is a manifest whose pointer was submitted and not yet
// seen. The extrinsic may still be included, so its blob is kept until the
// chain's sequence has passed it.
type pendingPublication struct {
	manifestRef
	Sequence uint64 `json:"sequence"`
	Digest   []byte `json:"digest"`
}

// publishedBucket is what an index remembers of its publications. The highest
// sequence seen is what makes a rollback visible.
type publishedBucket struct {
	Name     string               `json:"name"`
	Account  []byte               `json:"account"`
	Sequence uint64               `json:"sequence"`
	Digest   []byte               `json:"digest,omitempty"`
	Manifest *manifestRef         `json:"manifest,omitempty"`
	Pending  []pendingPublication `json:"pending,omitempty"`
}

// supersededBlob is a replaced object of a published bucket, kept until the
// next publication because the published manifest may name it.
type supersededBlob struct {
	Name   string   `json:"name"`
	BlobID []byte   `json:"blob_id"`
	Nodes  []string `json:"nodes"`
}

// digestOf says whether two states of an index would publish the same list.
func digestOf(objects map[string]entry) []byte {
	names := make([]string, 0, len(objects))
	for name := range objects {
		names = append(names, name)
	}
	sort.Strings(names)
	hash := sha256.New()
	put := func(field []byte) {
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(field))) //nolint:gosec // bounded by the index file
		_, _ = hash.Write(length[:])
		_, _ = hash.Write(field)
	}
	for _, name := range names {
		e := objects[name]
		put(entryMessage(name, e))
		for _, holder := range e.Holders {
			put([]byte(holder))
		}
		put(nil)
	}
	return hash.Sum(nil)
}

// BucketStatus is where an index stands with its publications.
type BucketStatus struct {
	// Published is false for an index that was never published.
	Published bool
	Name      string
	Sequence  uint64
	// Unpublished reports changes the published manifest does not have.
	Unpublished bool
	// Digest is of the objects the index names now.
	Digest []byte
}

// Status reads the index alone; it does not ask the chain.
func (s *Store) Status() (BucketStatus, error) {
	loaded, err := s.load()
	if err != nil || loaded.Bucket == nil {
		return BucketStatus{}, err
	}
	return BucketStatus{
		Published:   loaded.Bucket.Sequence > 0,
		Name:        loaded.Bucket.Name,
		Sequence:    loaded.Bucket.Sequence,
		Unpublished: !bytes.Equal(loaded.Bucket.Digest, digestOf(loaded.Objects)),
		Digest:      digestOf(loaded.Objects),
	}, nil
}

func checkBucketName(name string) error {
	if name == "" || len(name) > maxNameBytes || !utf8.ValidString(name) {
		return fmt.Errorf("tenantobjects: a bucket name is 1 to %d bytes of UTF-8", maxNameBytes)
	}
	return nil
}

func (i *index) sameBucket(name string, account [32]byte) error {
	if i.Bucket == nil || (i.Bucket.Name == name && bytes.Equal(i.Bucket.Account, account[:])) {
		return nil
	}
	return fmt.Errorf("%w: %q of account %x", ErrOtherBucket, i.Bucket.Name, i.Bucket.Account)
}

// adopt makes a pending publication the current one.
func (i *index) adopt(accepted pendingPublication) {
	if previous := i.Bucket.Manifest; previous != nil {
		i.setLeftover(previous.BlobID, previous.Nodes)
	}
	i.Bucket.Sequence, i.Bucket.Digest = accepted.Sequence, accepted.Digest
	i.Bucket.Manifest = &accepted.manifestRef
	// A submission for a sequence the chain has passed can no longer succeed.
	i.Bucket.Pending = slices.DeleteFunc(i.Bucket.Pending, func(p pendingPublication) bool {
		if p.Sequence > accepted.Sequence {
			return false
		}
		if !bytes.Equal(p.BlobID, accepted.BlobID) {
			i.setLeftover(p.BlobID, p.Nodes)
		}
		return true
	})
}

// reconcile compares the index with the chain's pointer, adopting a
// publication of this index that was submitted and not seen to succeed.
func (i *index) reconcile(pointer Pointer, found bool) error {
	var local, remote uint64
	if i.Bucket != nil {
		local = i.Bucket.Sequence
	}
	if found {
		remote = pointer.Sequence
	}
	switch {
	case remote > local:
		if i.Bucket != nil {
			for _, p := range i.Bucket.Pending {
				if p.Sequence == remote && bytes.Equal(p.ManifestID, pointer.ManifestID[:]) {
					i.adopt(p)
					return nil
				}
			}
		}
		return fmt.Errorf("%w (chain %d, index %d)", ErrStaleIndex, remote, local)
	case remote < local:
		return fmt.Errorf("%w (chain %d, index %d)", ErrRollback, remote, local)
	case remote > 0 && (i.Bucket.Manifest == nil || !bytes.Equal(i.Bucket.Manifest.ManifestID, pointer.ManifestID[:])):
		return fmt.Errorf("%w (another manifest at sequence %d)", ErrRollback, remote)
	}
	return nil
}

func (s *Store) sealManifest(manifest *storagev1.BucketManifest, bucketID [32]byte,
	manifestID [tenantsecrets.ObjectIDSize]byte) (*sealed, error) {
	encoded, err := proto.Marshal(manifest)
	if err != nil {
		return nil, fmt.Errorf("tenantobjects: encode the manifest: %w", err)
	}
	defer clear(encoded)
	payload := binary.BigEndian.AppendUint64(nil, uint64(len(encoded)))
	payload = append(payload, encoded...)
	defer clear(payload)

	key, err := s.root.ManifestKey(bucketID, manifestID)
	if err != nil {
		return nil, err
	}
	defer key.Zero()
	file, err := os.CreateTemp(filepath.Dir(s.indexPath), ".blob-*")
	if err != nil {
		return nil, fmt.Errorf("tenantobjects: temporary file: %w", err)
	}
	blob := &sealed{file: file}
	size, leaves, err := sealObject(file, bytes.NewReader(payload), key, manifestID)
	if err != nil {
		blob.close()
		return nil, err
	}
	id, ok := root(leaves)
	if !ok {
		blob.close()
		return nil, errors.New("tenantobjects: an empty blob")
	}
	blob.id, blob.size = id, blobSize(size)
	return blob, nil
}

// PublishResult reports a publication.
type PublishResult struct {
	Sequence uint64
	Objects  int
	// Holders are the nodes that hold the manifest.
	Holders  []string
	Failures []NodeFailure
	// Stale are nodes that did not confirm the deletion of what this
	// publication replaced; `prune` asks them again.
	Stale []NodeFailure
}

// Publish seals the index as the next manifest of the bucket named name, puts
// it on the nodes and records it on chain.
func (s *Store) Publish(ctx context.Context, chain Chain, name string, nodes []NodeAddress) (PublishResult, error) {
	return s.publish(ctx, chain, name, nodes, nil)
}

// publish is Publish that, with expected, refuses with errIndexChanged unless
// the objects the index names still have that digest, checked under its lock.
func (s *Store) publish(ctx context.Context, chain Chain, name string, nodes []NodeAddress,
	expected []byte) (PublishResult, error) {
	var result PublishResult
	if s.root == nil || s.dialer == nil {
		return result, errors.New("tenantobjects: publish needs the secrets root and the storage key")
	}
	if err := checkBucketName(name); err != nil {
		return result, err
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
	if expected != nil && !bytes.Equal(expected, digestOf(loaded.Objects)) {
		return result, errIndexChanged
	}
	account := chain.Account()
	if err := loaded.sameBucket(name, account); err != nil {
		return result, err
	}
	bucketID, err := s.root.BucketID(name)
	if err != nil {
		return result, err
	}
	pointer, found, err := chain.Pointer(ctx, account, bucketID)
	if err != nil {
		return result, err
	}
	if err := loaded.reconcile(pointer, found); err != nil {
		return result, err
	}
	sequence := pointer.Sequence + 1
	if !found {
		sequence = 1
	}

	manifest := &storagev1.BucketManifest{
		Version: manifestVersion, BucketName: name, BucketId: bucketID[:], Sequence: sequence,
	}
	for objectName, e := range loaded.Objects {
		if err := checkEntry(s.root, objectName, e); err != nil {
			return result, err
		}
		listed := &storagev1.BucketManifestEntry{
			Name: objectName, ObjectId: e.ObjectID, BlobId: e.BlobID, WrappedKey: e.WrappedKey,
			SizeBytes: e.Size, ModifiedUnix: e.Modified, Holders: e.Holders,
		}
		for _, c := range e.Copies {
			listed.Copies = append(listed.Copies, &storagev1.ObjectCopy{CopyId: c.ID, BlobId: c.BlobID})
			manifest.Version = copiesManifestVersion
		}
		manifest.Entries = append(manifest.Entries, listed)
	}
	slices.SortFunc(manifest.Entries, func(a, b *storagev1.BucketManifestEntry) int {
		return bytes.Compare([]byte(a.Name), []byte(b.Name))
	})
	manifest.Recorded = recordedHolders(manifest.Entries, loaded.RecordDates)
	var manifestID [tenantsecrets.ObjectIDSize]byte
	if _, err := rand.Read(manifestID[:]); err != nil {
		return result, fmt.Errorf("tenantobjects: %w", err)
	}
	blob, err := s.sealManifest(manifest, bucketID, manifestID)
	if err != nil {
		return result, err
	}
	defer blob.close()

	holders, failed, err := s.replicate(ctx, &loaded, blob, nodes)
	result.Failures = failed
	if err != nil {
		return result, err
	}
	accounts := make([][32]byte, len(holders))
	for i, holder := range holders {
		address, err := ParseNodeAddress(holder)
		if err != nil {
			return result, err
		}
		accounts[i] = address.Account
	}

	// Written down before the chain is asked: whatever happens next, the
	// index can tell whether this publication succeeded.
	if loaded.Bucket == nil {
		loaded.Bucket = &publishedBucket{Name: name, Account: slices.Clone(account[:])}
	}
	pending := pendingPublication{
		manifestRef: manifestRef{ManifestID: manifestID[:], BlobID: blob.id[:], Nodes: holders},
		Sequence:    sequence,
		Digest:      digestOf(loaded.Objects),
	}
	loaded.Bucket.Pending = append(loaded.Bucket.Pending, pending)
	loaded.setLeftover(blob.id[:], nil)
	if err := s.save(&loaded); err != nil {
		return result, err
	}
	err = chain.SetManifest(ctx, bucketID, Pointer{
		Sequence: sequence, ManifestID: manifestID, BlobID: blob.id, Holders: accounts,
	})
	if err != nil {
		return result, fmt.Errorf("tenantobjects: the publication was not seen on chain (running `publish` again is safe): %w", err)
	}

	loaded.adopt(pending)
	// The new manifest names none of the replaced objects.
	for _, old := range loaded.Superseded {
		loaded.setLeftover(old.BlobID, old.Nodes)
	}
	loaded.Superseded = nil
	result.Sequence, result.Objects, result.Holders = sequence, len(loaded.Objects), holders
	if err := s.save(&loaded); err != nil {
		return result, err
	}
	_, result.Stale = s.pruneLocked(ctx, &loaded)
	return result, s.save(&loaded)
}

// fetchManifest reads the manifest a pointer names from whichever of its
// holders answers, and checks that it is the one the pointer means. It returns
// the addresses of the holders that are known.
func (s *Store) fetchManifest(ctx context.Context, bucketID [32]byte, pointer Pointer,
	nodes []NodeAddress) (*storagev1.BucketManifest, []string, error) {
	var holders []NodeAddress
	for _, address := range nodes {
		if slices.Contains(pointer.Holders, address.Account) {
			holders = append(holders, address)
		}
	}
	if len(holders) == 0 {
		accounts := ""
		for _, account := range pointer.Holders {
			accounts += fmt.Sprintf(" %x", account)
		}
		return nil, nil, fmt.Errorf("%w: give the address of a node of one of the accounts%s", ErrUnavailable, accounts)
	}
	key, err := s.root.ManifestKey(bucketID, pointer.ManifestID)
	if err != nil {
		return nil, nil, err
	}
	defer key.Zero()
	aead, aad, err := chunkAEAD(key, pointer.ManifestID)
	if err != nil {
		return nil, nil, err
	}

	var failed []NodeFailure
	for _, address := range holders {
		var payload bytes.Buffer
		err := func() error {
			ctx, cancel := context.WithTimeout(ctx, s.bound(blobSize(MaxObjectSize)))
			defer cancel()
			n, err := s.dialer.dial(ctx, address)
			if err != nil {
				return err
			}
			defer n.close()
			return n.get(ctx, pointer.BlobID, anyBlobSize, func(index, count uint64, leaf []byte) error {
				plain, err := openChunk(aead, aad, leaf, index, count)
				if err != nil {
					return err
				}
				defer clear(plain)
				payload.Write(plain)
				return nil
			})
		}()
		if err != nil {
			failed = append(failed, NodeFailure{Node: address.String(), Err: err})
			continue
		}
		// The blob id and the data key fix these bytes, so another holder
		// would answer the same: what follows is not retried.
		manifest, err := decodeManifest(payload.Bytes(), bucketID, pointer.Sequence)
		if err != nil {
			return nil, nil, err
		}
		known := make([]string, len(holders))
		for i, holder := range holders {
			known[i] = holder.String()
		}
		return manifest, known, nil
	}
	return nil, nil, fmt.Errorf("%w: the manifest: %w", ErrUnavailable, failures(failed))
}

func decodeManifest(payload []byte, bucketID [32]byte, sequence uint64) (*storagev1.BucketManifest, error) {
	if len(payload) < manifestLengthSize {
		return nil, ErrCorrupt
	}
	length := binary.BigEndian.Uint64(payload[:manifestLengthSize])
	if length > uint64(len(payload)-manifestLengthSize) {
		return nil, ErrCorrupt
	}
	manifest := &storagev1.BucketManifest{}
	if err := proto.Unmarshal(payload[manifestLengthSize:manifestLengthSize+int(length)], manifest); err != nil {
		return nil, ErrCorrupt
	}
	if manifest.Version != manifestVersion && manifest.Version != copiesManifestVersion {
		return nil, fmt.Errorf("tenantobjects: the manifest has version %d, this client reads %d",
			manifest.Version, copiesManifestVersion)
	}
	// The pointer must mean this very publication: an older manifest of this
	// bucket, or one of another bucket, opens under its own key but not as
	// this one.
	if !bytes.Equal(manifest.BucketId, bucketID[:]) || manifest.Sequence != sequence {
		return nil, fmt.Errorf("%w (the manifest is sequence %d, the pointer %d)", ErrRollback, manifest.Sequence, sequence)
	}
	seen := map[string]bool{}
	for _, e := range manifest.Entries {
		if e.Name == "" || len(e.Name) > maxNameBytes || seen[e.Name] || !listedEntry(e).wellFormed() ||
			(len(e.Copies) > 0 && manifest.Version != copiesManifestVersion) {
			return nil, ErrCorrupt
		}
		seen[e.Name] = true
	}
	return manifest, nil
}

// listedEntry is the index entry a manifest's entry stands for, without a tag.
func listedEntry(m *storagev1.BucketManifestEntry) entry {
	e := entry{
		ObjectID: m.ObjectId, BlobID: m.BlobId, WrappedKey: m.WrappedKey,
		Size: m.SizeBytes, Holders: m.Holders, Modified: m.ModifiedUnix,
	}
	for _, c := range m.Copies {
		e.Copies = append(e.Copies, copyRef{ID: c.CopyId, BlobID: c.BlobId})
	}
	return e
}

// PullResult reports what a pull brought.
type PullResult struct {
	Sequence uint64
	Objects  int
}

// Pull replaces the index with the published bucket. It refuses to drop
// unpublished changes unless discard is set. nodes gives the addresses of the
// providers that hold the manifest.
func (s *Store) Pull(ctx context.Context, chain ChainReader, account [32]byte, name string,
	nodes []NodeAddress, discard bool) (PullResult, error) {
	var result PullResult
	if s.root == nil || s.dialer == nil {
		return result, errors.New("tenantobjects: pull needs the secrets root and the storage key")
	}
	if err := checkBucketName(name); err != nil {
		return result, err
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
	if err := loaded.sameBucket(name, account); err != nil {
		return result, err
	}
	bucketID, err := s.root.BucketID(name)
	if err != nil {
		return result, err
	}
	pointer, found, err := chain.Pointer(ctx, account, bucketID)
	if err != nil {
		return result, err
	}
	if !found {
		return result, ErrNoSuchBucket
	}
	// Being behind is why one pulls; being ahead of the chain is not.
	if err := loaded.reconcile(pointer, found); errors.Is(err, ErrRollback) {
		return result, err
	}
	dirty := len(loaded.Objects) > 0 &&
		(loaded.Bucket == nil || !bytes.Equal(loaded.Bucket.Digest, digestOf(loaded.Objects)))
	if dirty && !discard {
		return result, ErrUnpublished
	}

	manifest, holders, err := s.fetchManifest(ctx, bucketID, pointer, nodes)
	if err != nil {
		return result, err
	}
	objects := make(map[string]entry, len(manifest.Entries))
	named := map[string]bool{}
	for _, m := range manifest.Entries {
		e := listedEntry(m)
		if err := tagEntry(s.root, m.Name, &e); err != nil {
			return result, err
		}
		objects[m.Name] = e
		for _, h := range e.blobs() {
			named[string(h.blob)] = true
		}
	}
	// What is being discarded stays nameable, so that `prune` can delete it.
	if discard {
		for _, e := range loaded.Objects {
			for _, h := range e.blobs() {
				if !named[string(h.blob)] {
					loaded.setLeftover(h.blob, h.nodes)
				}
			}
		}
	}
	for _, old := range loaded.Superseded {
		if !named[string(old.BlobID)] {
			loaded.setLeftover(old.BlobID, old.Nodes)
		}
	}
	for _, l := range slices.Clone(loaded.Leftovers) {
		if named[string(l.BlobID)] {
			loaded.setLeftover(l.BlobID, nil)
		}
	}
	loaded.Superseded = nil
	loaded.Objects = objects
	// The dates of the addresses it names that came from records.
	for _, recorded := range manifest.Recorded {
		if loaded.RecordDates == nil {
			loaded.RecordDates = map[string]uint64{}
		}
		loaded.RecordDates[recorded.Holder] = max(loaded.RecordDates[recorded.Holder], recorded.SignedAt)
		s.dialer.guard(recorded.Holder)
	}
	// This index's own submissions: one whose sequence the chain has passed is
	// dead and its manifest can go; a later one can still be included.
	var pending []pendingPublication
	if loaded.Bucket != nil {
		for _, p := range loaded.Bucket.Pending {
			switch {
			case p.Sequence > pointer.Sequence:
				pending = append(pending, p)
			case !bytes.Equal(p.BlobID, pointer.BlobID[:]):
				loaded.setLeftover(p.BlobID, p.Nodes)
			}
		}
	}
	loaded.Bucket = &publishedBucket{
		Pending: pending,
		Name:    name, Account: slices.Clone(account[:]), Sequence: pointer.Sequence, Digest: digestOf(objects),
		Manifest: &manifestRef{ManifestID: pointer.ManifestID[:], BlobID: pointer.BlobID[:], Nodes: holders},
	}
	result.Sequence, result.Objects = pointer.Sequence, len(objects)
	return result, s.save(&loaded)
}

// Bucket is one published bucket of an account.
type Bucket struct {
	// ID is what the chain names it by.
	ID       [32]byte
	Name     string
	Sequence uint64
	Objects  int
	// Err is why the name could not be read; Name is then empty.
	Err error
}

// Buckets lists what an account has published, reading each manifest to learn
// its name.
func (s *Store) Buckets(ctx context.Context, chain ChainReader, account [32]byte, nodes []NodeAddress) ([]Bucket, error) {
	if s.root == nil || s.dialer == nil {
		return nil, errors.New("tenantobjects: listing buckets needs the secrets root and the storage key")
	}
	pointers, err := chain.Pointers(ctx, account)
	if err != nil {
		return nil, err
	}
	buckets := make([]Bucket, 0, len(pointers))
	for id, pointer := range pointers {
		bucket := Bucket{ID: id, Sequence: pointer.Sequence}
		manifest, _, err := s.fetchManifest(ctx, id, pointer, nodes)
		switch {
		case err != nil:
			bucket.Err = err
		default:
			bucket.Name, bucket.Objects = manifest.BucketName, len(manifest.Entries)
			if want, idErr := s.root.BucketID(bucket.Name); idErr != nil || want != id {
				bucket.Name, bucket.Err = "", ErrCorrupt
			}
		}
		buckets = append(buckets, bucket)
	}
	sort.Slice(buckets, func(i, j int) bool {
		if buckets[i].Name != buckets[j].Name {
			return buckets[i].Name < buckets[j].Name
		}
		return bytes.Compare(buckets[i].ID[:], buckets[j].ID[:]) < 0
	})
	return buckets, nil
}

// Unpublish removes the bucket's record from the chain, which releases its
// deposit, and deletes the manifests. The objects and the index stay.
func (s *Store) Unpublish(ctx context.Context, chain Chain) ([]NodeFailure, error) {
	if s.root == nil || s.dialer == nil {
		return nil, errors.New("tenantobjects: unpublish needs the secrets root and the storage key")
	}
	unlock, err := lockIndex(s.indexPath)
	if err != nil {
		return nil, err
	}
	defer unlock()
	loaded, err := s.load()
	if err != nil {
		return nil, err
	}
	if loaded.Bucket == nil {
		return nil, ErrNotPublished
	}
	account := chain.Account()
	if !bytes.Equal(loaded.Bucket.Account, account[:]) {
		return nil, fmt.Errorf("%w: it was published by account %x", ErrOtherBucket, loaded.Bucket.Account)
	}
	bucketID, err := s.root.BucketID(loaded.Bucket.Name)
	if err != nil {
		return nil, err
	}
	_, found, err := chain.Pointer(ctx, account, bucketID)
	if err != nil {
		return nil, err
	}
	if found {
		if err := chain.RemoveBucket(ctx, bucketID); err != nil {
			return nil, err
		}
	}
	if manifest := loaded.Bucket.Manifest; manifest != nil {
		loaded.setLeftover(manifest.BlobID, manifest.Nodes)
	}
	for _, p := range loaded.Bucket.Pending {
		loaded.setLeftover(p.BlobID, p.Nodes)
	}
	for _, old := range loaded.Superseded {
		loaded.setLeftover(old.BlobID, old.Nodes)
	}
	loaded.Bucket, loaded.Superseded = nil, nil
	if err := s.save(&loaded); err != nil {
		return nil, err
	}
	_, failed := s.pruneLocked(ctx, &loaded)
	return failed, s.save(&loaded)
}

// recordedHolders lists the holders of entries that have a record date, once
// each and in order.
func recordedHolders(entries []*storagev1.BucketManifestEntry, dates map[string]uint64) []*storagev1.RecordedHolder {
	seen := map[string]bool{}
	var recorded []*storagev1.RecordedHolder
	for _, e := range entries {
		for _, holder := range e.Holders {
			if date, ok := dates[holder]; ok && !seen[holder] {
				seen[holder] = true
				recorded = append(recorded, &storagev1.RecordedHolder{Holder: holder, SignedAt: date})
			}
		}
	}
	slices.SortFunc(recorded, func(a, b *storagev1.RecordedHolder) int { return strings.Compare(a.Holder, b.Holder) })
	return recorded
}
