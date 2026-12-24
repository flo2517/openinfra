package tenantobjects

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"
	"unicode/utf8"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openinfra/network/internal/tenantsecrets"
)

// ADR-068 §6: every object goes to Replicas nodes of distinct accounts, and a
// put succeeds once WriteQuorum of them hold it.
const (
	Replicas    = 3
	WriteQuorum = 2

	maxNameBytes = 1024
)

var (
	ErrNoSuchObject = errors.New("tenantobjects: no object of this name is in the index")
	ErrObjectExists = errors.New("tenantobjects: an object of this name exists")
	ErrQuorum       = errors.New("tenantobjects: not enough nodes hold the object")
	ErrUnavailable  = errors.New("tenantobjects: no holder can serve the object")
	ErrNodes        = fmt.Errorf("tenantobjects: at least %d nodes of distinct provider accounts are needed", Replicas)
)

// Config is what the tenant brings.
type Config struct {
	// IndexPath is the local index file. It may be empty for Buckets, which
	// reads none; everything else refuses.
	IndexPath string
	// Root wraps the data keys (ADR-051 §2). It is needed by Put and Get.
	Root *tenantsecrets.Root
	// Key is the storage client key the node operators list. It is needed by
	// every operation that talks to a node, and so is Keys.
	Key  ed25519.PrivateKey
	Keys KeyResolver
	// Timeout bounds the exchange of one blob with one node. Zero: 10 minutes
	// plus 10 seconds per MiB of the blob, so that a slow link can finish.
	Timeout time.Duration
	// Locator, when set, is asked where a holder that does not answer is now
	// (ADR-068 Amendment 3). Unset, addresses stay as they are.
	Locator Locator
	// AllowPrivateAddresses lets an address taken from a storage record be a
	// private or loopback one: a development setting.
	AllowPrivateAddresses bool
}

// Store is the tenant's view of its objects.
type Store struct {
	indexPath string
	root      *tenantsecrets.Root
	dialer    *dialer
	timeout   time.Duration
	locator   Locator

	// unanswered are the addresses from records that did not answer, and until
	// when (a time.Time) they are not tried again.
	unanswered *sync.Map
}

// Open prepares the operations the given configuration allows.
func Open(config Config) (*Store, error) {
	store := &Store{indexPath: config.IndexPath, root: config.Root, timeout: config.Timeout, locator: config.Locator,
		unanswered: &sync.Map{}}
	if config.Key != nil {
		if config.Keys == nil {
			return nil, errors.New("tenantobjects: a node key resolver is required to talk to nodes")
		}
		certificate, err := clientCertificate(config.Key)
		if err != nil {
			return nil, err
		}
		store.dialer = &dialer{certificate: certificate, keys: config.Keys, allowPrivate: config.AllowPrivateAddresses}
	}
	return store, nil
}

// Object is one entry of the index.
type Object struct {
	Name    string
	Size    uint64
	Holders []string
	// BlobID names the ciphertext on the nodes.
	BlobID []byte
	// Modified is when the object was put; zero if unknown.
	Modified time.Time
}

func describe(name string, e entry) Object {
	object := Object{Name: name, Size: e.Size, Holders: slices.Clone(e.Holders), BlobID: slices.Clone(e.BlobID)}
	if e.Modified != 0 {
		object.Modified = time.Unix(e.Modified, 0).UTC()
	}
	return object
}

// Stat returns one object of the index.
func (s *Store) Stat(name string) (Object, error) {
	e, _, err := s.entry(name)
	if err != nil {
		return Object{}, err
	}
	return describe(name, e), nil
}

// NodeFailure is what went wrong with one node.
type NodeFailure struct {
	Node string
	Err  error
}

func (f NodeFailure) Error() string { return f.Node + ": " + f.Err.Error() }

func (f NodeFailure) Unwrap() error { return f.Err }

func failures(all []NodeFailure) error {
	errs := make([]error, len(all))
	for i, failure := range all {
		errs[i] = failure
	}
	return errors.Join(errs...)
}

// List returns the objects of the index, by name.
func (s *Store) List() ([]Object, error) {
	loaded, err := s.load()
	if err != nil {
		return nil, err
	}
	objects := make([]Object, 0, len(loaded.Objects))
	for name, e := range loaded.Objects {
		if err := checkEntry(s.root, name, e); err != nil {
			return nil, err
		}
		objects = append(objects, describe(name, e))
	}
	sort.Slice(objects, func(i, j int) bool { return objects[i].Name < objects[j].Name })
	return objects, nil
}

func distinctAccounts(nodes []NodeAddress) int {
	seen := map[[32]byte]bool{}
	for _, address := range nodes {
		seen[address.Account] = true
	}
	return len(seen)
}

// bound is the time one node gets to exchange a blob of size bytes.
func (s *Store) bound(size uint64) time.Duration {
	if s.timeout > 0 {
		return s.timeout
	}
	return 10*time.Minute + time.Duration(size/LeafSize)*10*time.Second
}

// sealed is an object encrypted into a temporary file, ready to upload.
type sealed struct {
	file *os.File
	id   Hash
	size uint64
}

func (s *sealed) close() {
	name := s.file.Name()
	_ = s.file.Close()
	_ = os.Remove(name)
}

func (s *Store) upload(ctx context.Context, address NodeAddress, blob *sealed) error {
	ctx, cancel := context.WithTimeout(ctx, s.bound(blob.size))
	defer cancel()
	n, err := s.dialer.dial(ctx, address)
	if err != nil {
		return err
	}
	defer n.close()
	return n.put(ctx, blob.id, io.NewSectionReader(blob.file, 0, int64(blob.size)), blob.size)
}

func (s *Store) deleteFrom(ctx context.Context, holder string, id Hash) error {
	address, err := ParseNodeAddress(holder)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	n, err := s.dialer.dial(ctx, address)
	if err != nil {
		return err
	}
	defer n.close()
	return n.delete(ctx, id)
}

// deleteBlob asks each holder to delete and returns those that did not
// confirm. It runs even if ctx is done, within its own bound.
func (s *Store) deleteBlob(ctx context.Context, holders []string, id Hash) []NodeFailure {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
	defer cancel()
	var failed []NodeFailure
	for _, holder := range holders {
		if err := s.deleteFrom(ctx, holder, id); err != nil {
			failed = append(failed, NodeFailure{Node: holder, Err: err})
		}
	}
	return failed
}

// PutResult reports where an object went.
type PutResult struct {
	Holders []string
	// Failures are the nodes that were tried and did not take the blob.
	Failures []NodeFailure
	// Stale are the holders of a replaced object that did not confirm its
	// deletion.
	Stale []NodeFailure
}

// replicate uploads blob to Replicas of nodes, on distinct accounts, trying
// others when one fails. With fewer than WriteQuorum copies it deletes what it
// wrote and fails. The blob is left among the leftovers of loaded: the caller
// takes it out once something names it.
func (s *Store) replicate(ctx context.Context, loaded *index, blob *sealed,
	nodes []NodeAddress) (holders []string, failed []NodeFailure, err error) {
	// A random order spreads objects over more than three nodes.
	order := slices.Clone(nodes)
	mathrand.Shuffle(len(order), func(i, j int) { order[i], order[j] = order[j], order[i] })
	// Written down before anything is sent: if this command dies, `prune` can
	// still name what it left on the nodes.
	candidates := make([]string, len(order))
	for i, address := range order {
		candidates[i] = address.String()
	}
	loaded.setLeftover(blob.id[:], candidates)
	if err := s.save(loaded); err != nil {
		return nil, nil, err
	}
	var attempted []string
	held := map[[32]byte]bool{}
	for _, address := range order {
		if len(holders) == Replicas {
			break
		}
		if held[address.Account] {
			continue
		}
		attempted = append(attempted, address.String())
		if err := s.upload(ctx, address, blob); err != nil {
			failed = append(failed, NodeFailure{Node: address.String(), Err: err})
			continue
		}
		held[address.Account] = true
		holders = append(holders, address.String())
	}
	if len(holders) >= WriteQuorum {
		return holders, failed, nil
	}
	// A failed upload may still have landed: ask every node tried.
	unconfirmed := s.deleteBlob(ctx, attempted, blob.id)
	loaded.setLeftover(blob.id[:], nodesOf(unconfirmed))
	saveErr := s.save(loaded)
	left := slices.DeleteFunc(unconfirmed, func(f NodeFailure) bool { return !slices.Contains(holders, f.Node) })
	quorum := fmt.Errorf("%w: %d of %d: %w", ErrQuorum, len(holders), Replicas, failures(failed))
	if len(left) > 0 {
		quorum = fmt.Errorf("%w; a copy could not be deleted: %w", quorum, failures(left))
	}
	return nil, failed, errors.Join(quorum, saveErr)
}

// Put encrypts source and stores it under name on Replicas of the given nodes,
// trying others when one fails. It succeeds with WriteQuorum copies; with
// fewer it deletes what it wrote and fails. An existing name is refused unless
// replace is set.
func (s *Store) Put(ctx context.Context, name string, source io.Reader, nodes []NodeAddress, replace bool) (PutResult, error) {
	var result PutResult
	if s.root == nil || s.dialer == nil {
		return result, errors.New("tenantobjects: put needs the secrets root and the storage key")
	}
	if name == "" || len(name) > maxNameBytes || !utf8.ValidString(name) {
		return result, fmt.Errorf("tenantobjects: a name is 1 to %d bytes of UTF-8", maxNameBytes)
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
	previous, exists := loaded.Objects[name]
	if exists && !replace {
		return result, ErrObjectExists
	}

	// Every put has a fresh id and key, so equal plaintexts give unrelated
	// blobs (ADR-055 §3).
	var objectID [tenantsecrets.ObjectIDSize]byte
	if _, err := rand.Read(objectID[:]); err != nil {
		return result, fmt.Errorf("tenantobjects: %w", err)
	}
	key, err := tenantsecrets.NewDEK()
	if err != nil {
		return result, err
	}
	defer key.Zero()
	wrapped, err := s.root.WrapObjectKey(objectID, key)
	if err != nil {
		return result, err
	}

	// The temporary file holds ciphertext only. It is beside the index so that
	// a large object never lands in a memory-backed temporary directory.
	file, err := os.CreateTemp(filepath.Dir(s.indexPath), ".blob-*")
	if err != nil {
		return result, fmt.Errorf("tenantobjects: temporary file: %w", err)
	}
	blob := &sealed{file: file}
	defer blob.close()
	size, leaves, err := sealObject(file, source, key, objectID)
	if err != nil {
		return result, err
	}
	id, ok := root(leaves)
	if !ok {
		return result, errors.New("tenantobjects: an empty blob")
	}
	blob.id, blob.size = id, blobSize(size)

	holders, failed, err := s.replicate(ctx, &loaded, blob, nodes)
	result.Failures = failed
	if err != nil {
		return result, err
	}
	result.Holders = holders

	stored := entry{
		ObjectID: objectID[:], BlobID: id[:], WrappedKey: wrapped, Size: size, Holders: result.Holders,
		Modified: time.Now().Unix(),
	}
	if err := tagEntry(s.root, name, &stored); err != nil {
		s.deleteBlob(ctx, result.Holders, id)
		return PutResult{Failures: result.Failures}, err
	}
	loaded.Objects[name] = stored
	loaded.setLeftover(id[:], nil)
	replaced := exists && len(previous.BlobID) == len(Hash{})
	// A published manifest may name the replaced blob, so it stays until the
	// next publication.
	keep := replaced && loaded.Bucket != nil
	switch {
	case keep:
		loaded.Superseded = append(loaded.Superseded,
			supersededBlob{Name: name, BlobID: previous.BlobID, Nodes: previous.Holders})
	case replaced:
		loaded.setLeftover(previous.BlobID, previous.Holders)
	}
	if err := s.save(&loaded); err != nil {
		s.deleteBlob(ctx, result.Holders, id)
		return PutResult{Failures: result.Failures}, err
	}
	if replaced && !keep {
		result.Stale = s.deleteBlob(ctx, previous.Holders, Hash(previous.BlobID))
		s.settle(&loaded, previous.BlobID, result.Stale)
	}
	return result, nil
}

func (s *Store) entry(name string) (entry, Hash, error) {
	loaded, err := s.load()
	if err != nil {
		return entry{}, Hash{}, err
	}
	e, ok := loaded.Objects[name]
	if !ok {
		return entry{}, Hash{}, ErrNoSuchObject
	}
	if len(e.BlobID) != len(Hash{}) || len(e.ObjectID) != tenantsecrets.ObjectIDSize || e.Size > MaxObjectSize {
		return entry{}, Hash{}, fmt.Errorf("tenantobjects: the index entry of %q is damaged", name)
	}
	if err := checkEntry(s.root, name, e); err != nil {
		return entry{}, Hash{}, err
	}
	return e, Hash(e.BlobID), nil
}

// download writes the verified plaintext of one holder's copy to sink.
func (s *Store) download(ctx context.Context, holder string, e entry, id Hash, key tenantsecrets.DEK, sink io.Writer) error {
	address, err := ParseNodeAddress(holder)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, s.bound(blobSize(e.Size)))
	defer cancel()
	n, err := s.dialer.dial(ctx, address)
	if err != nil {
		return err
	}
	defer n.close()
	aead, aad, err := chunkAEAD(key, [tenantsecrets.ObjectIDSize]byte(e.ObjectID))
	if err != nil {
		return err
	}
	remaining := e.Size
	return n.get(ctx, id, blobSize(e.Size), func(index, count uint64, leaf []byte) error {
		plain, err := openChunk(aead, aad, leaf, index, count)
		if err != nil {
			return err
		}
		defer clear(plain)
		// What follows the true size is padding.
		take := min(remaining, uint64(len(plain)))
		remaining -= take
		_, err = sink.Write(plain[:take])
		return err
	})
}

// Get writes the object to the file at destination, which appears only once it
// is complete and verified. It tries each holder in turn and returns what the
// ones before the successful one did wrong.
func (s *Store) Get(ctx context.Context, name, destination string) ([]NodeFailure, error) {
	if s.root == nil || s.dialer == nil {
		return nil, errors.New("tenantobjects: get needs the secrets root and the storage key")
	}
	e, id, err := s.entry(name)
	if err != nil {
		return nil, err
	}
	key, err := s.root.UnwrapObjectKey([tenantsecrets.ObjectIDSize]byte(e.ObjectID), e.WrappedKey)
	if err != nil {
		return nil, err
	}
	defer key.Zero()

	var failed []NodeFailure
	for _, holder := range e.Holders {
		temporary, err := os.CreateTemp(filepath.Dir(destination), ".download-*")
		if err != nil {
			return failed, fmt.Errorf("tenantobjects: create the output: %w", err)
		}
		err = s.download(ctx, holder, e, id, key, temporary)
		if closeErr := temporary.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
		if err == nil {
			err = os.Rename(temporary.Name(), destination)
			if err != nil {
				_ = os.Remove(temporary.Name())
				return failed, fmt.Errorf("tenantobjects: write the output: %w", err)
			}
			return failed, nil
		}
		_ = os.Remove(temporary.Name())
		failed = append(failed, NodeFailure{Node: holder, Err: err})
	}
	return failed, fmt.Errorf("%w: %w", ErrUnavailable, failures(failed))
}

// Remove erases an object: it first drops the index entry, which destroys the
// only copy of the wrapped key, then asks the holders to delete. It returns the
// holders that did not confirm; their ciphertext can no longer be opened.
func (s *Store) Remove(ctx context.Context, name string) ([]NodeFailure, error) {
	if s.dialer == nil || s.root == nil {
		return nil, errors.New("tenantobjects: remove needs the storage key and the secrets root")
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
	e, ok := loaded.Objects[name]
	if !ok {
		return nil, ErrNoSuchObject
	}
	delete(loaded.Objects, name)
	damaged := len(e.BlobID) != len(Hash{})
	if !damaged {
		loaded.setLeftover(e.BlobID, e.Holders)
	}
	// Erasure covers the replaced versions kept for a publication.
	var older []supersededBlob
	loaded.Superseded = slices.DeleteFunc(loaded.Superseded, func(old supersededBlob) bool {
		if old.Name != name {
			return false
		}
		older = append(older, old)
		loaded.setLeftover(old.BlobID, old.Nodes)
		return true
	})
	if err := s.save(&loaded); err != nil {
		return nil, err
	}
	if damaged {
		return nil, fmt.Errorf("tenantobjects: the key of %q is destroyed, but its blob id was damaged", name)
	}
	failed := s.deleteBlob(ctx, e.Holders, Hash(e.BlobID))
	s.settle(&loaded, e.BlobID, failed)
	for _, old := range older {
		if len(old.BlobID) == len(Hash{}) {
			left := s.deleteBlob(ctx, old.Nodes, Hash(old.BlobID))
			s.settle(&loaded, old.BlobID, left)
			failed = append(failed, left...)
		}
	}
	return failed, nil
}

func nodesOf(failed []NodeFailure) []string {
	nodes := make([]string, len(failed))
	for i, failure := range failed {
		nodes[i] = failure.Node
	}
	return nodes
}

// settle keeps as leftovers of blob only the nodes that did not confirm its
// deletion. If the index cannot be written, the older, longer list stays, and
// deleting a blob twice is harmless.
func (s *Store) settle(loaded *index, blob []byte, failed []NodeFailure) {
	loaded.setLeftover(blob, nodesOf(failed))
	_ = s.save(loaded)
}

// load reads the index and, with the secrets root at hand, checks that the
// root wrote it.
func (s *Store) load() (index, error) {
	loaded, err := loadIndex(s.indexPath)
	if err != nil {
		return loaded, err
	}
	if err := checkIndex(s.root, s.indexPath, loaded); err != nil {
		return loaded, err
	}
	// Every dial of an address that came from a record follows its rules.
	if s.dialer != nil {
		for holder := range loaded.RecordDates {
			s.dialer.guard(holder)
		}
	}
	return loaded, nil
}

// save authenticates the index and writes it. Every write needs the root: an
// index written without it would be refused by the next read.
func (s *Store) save(i *index) error {
	i.Sequence++
	// Set before the tag, which covers it.
	i.Version = indexVersion
	if i.Bucket != nil {
		i.Version = publishedIndexVersion
	}
	i.dropUnusedDates()
	if len(i.RecordDates) > 0 {
		i.Version = datedIndexVersion
	}
	message, err := indexMessage(s.indexPath, *i)
	if err != nil {
		return err
	}
	if i.Tag, err = s.root.ObjectIndexTag(message); err != nil {
		return err
	}
	return i.save(s.indexPath)
}

// SealReport is everything an index that is not authenticated names, for its
// owner to check before vouching for it.
type SealReport struct {
	Objects []Object
	// Leftovers are blobs `prune` would ask the listed nodes to delete.
	Leftovers []SealLeftover
}

// SealLeftover is one blob no object names and the nodes that may hold it.
type SealLeftover struct {
	BlobID []byte
	Nodes  []string
}

// ErrNotSealed means Seal was not confirmed and changed nothing.
var ErrNotSealed = errors.New("tenantobjects: the index was left as it is")

// Seal authenticates an index written before indexes were, once confirm has
// accepted what it names, and returns the number of its objects. It changes
// nothing in an index the root already vouches for, and refuses one whose tag
// does not verify.
func (s *Store) Seal(confirm func(SealReport) bool) (int, error) {
	if s.root == nil {
		return 0, errors.New("tenantobjects: seal needs the secrets root")
	}
	unlock, err := lockIndex(s.indexPath)
	if err != nil {
		return 0, err
	}
	defer unlock()
	loaded, err := loadIndex(s.indexPath)
	if err != nil {
		return 0, err
	}
	if len(loaded.Tag) != 0 || loaded.namesNothing() {
		return len(loaded.Objects), checkIndex(s.root, s.indexPath, loaded)
	}
	// Publications came after tags: no earlier version wrote such an index
	// without one, and vouching for it would vouch for what it says was seen.
	if loaded.Bucket != nil || len(loaded.Superseded) != 0 {
		return 0, fmt.Errorf("%w: %s records a publication but has no tag; `pull` into a new file instead",
			ErrIndex, s.indexPath)
	}
	var report SealReport
	for name, e := range loaded.Objects {
		if len(e.Tag) != 0 {
			if err := checkEntry(s.root, name, e); err != nil {
				return 0, err
			}
		} else {
			// A key that does not open under this root is not this tenant's.
			// One that does proves nothing: anyone can wrap a key to the root.
			if len(e.ObjectID) != tenantsecrets.ObjectIDSize {
				return 0, fmt.Errorf("tenantobjects: the index entry of %q is damaged", name)
			}
			key, err := s.root.UnwrapObjectKey([tenantsecrets.ObjectIDSize]byte(e.ObjectID), e.WrappedKey)
			if err != nil {
				return 0, fmt.Errorf("tenantobjects: the key of %q does not open under this root: %w", name, err)
			}
			key.Zero()
		}
		report.Objects = append(report.Objects, describe(name, e))
	}
	sort.Slice(report.Objects, func(i, j int) bool { return report.Objects[i].Name < report.Objects[j].Name })
	for _, l := range loaded.Leftovers {
		report.Leftovers = append(report.Leftovers, SealLeftover{slices.Clone(l.BlobID), slices.Clone(l.Nodes)})
	}
	if confirm == nil || !confirm(report) {
		return 0, ErrNotSealed
	}
	for name, e := range loaded.Objects {
		if err := tagEntry(s.root, name, &e); err != nil {
			return 0, err
		}
		loaded.Objects[name] = e
	}
	return len(loaded.Objects), s.save(&loaded)
}

// PruneResult is what a prune left.
type PruneResult struct {
	// Cleared counts the leftover blobs no node holds any more.
	Cleared int
	// Failures are the nodes that still did not confirm.
	Failures []NodeFailure
}

// Prune asks again for every deletion that was not confirmed.
func (s *Store) Prune(ctx context.Context) (PruneResult, error) {
	var result PruneResult
	// What it deletes is named by the index, which the root must vouch for.
	if s.dialer == nil || s.root == nil {
		return result, errors.New("tenantobjects: prune needs the storage key and the secrets root")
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
	result.Cleared, result.Failures = s.pruneLocked(ctx, &loaded)
	return result, s.save(&loaded)
}

// pruneLocked asks for the deletion of every leftover, under the index lock.
// The caller saves the index.
func (s *Store) pruneLocked(ctx context.Context, loaded *index) (cleared int, failed []NodeFailure) {
	// Never a blob that an object or a publication still names.
	named := map[string]bool{}
	for _, e := range loaded.Objects {
		named[string(e.BlobID)] = true
	}
	for _, old := range loaded.Superseded {
		named[string(old.BlobID)] = true
	}
	if b := loaded.Bucket; b != nil {
		if b.Manifest != nil {
			named[string(b.Manifest.BlobID)] = true
		}
		for _, p := range b.Pending {
			named[string(p.BlobID)] = true
		}
	}
	for _, l := range slices.Clone(loaded.Leftovers) {
		if named[string(l.BlobID)] || len(l.BlobID) != len(Hash{}) {
			loaded.setLeftover(l.BlobID, nil)
			continue
		}
		left := s.deleteBlob(ctx, l.Nodes, Hash(l.BlobID))
		loaded.setLeftover(l.BlobID, nodesOf(left))
		if len(left) == 0 {
			cleared++
		}
		failed = append(failed, left...)
	}
	return cleared, failed
}

// AuditResult is one holder's answer to a challenge. A nil Err means it proved
// the leaf it was asked for, and nothing more.
type AuditResult struct {
	Node string
	Err  error
}

func (s *Store) challenge(ctx context.Context, holder string, id Hash, size uint64) error {
	address, err := ParseNodeAddress(holder)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	n, err := s.dialer.dial(ctx, address)
	if err != nil {
		return err
	}
	defer n.close()
	count := (blobSize(size) + LeafSize - 1) / LeafSize
	return n.challenge(ctx, id, mathrand.Uint64N(count), count)
}

// Audit challenges every holder for one random leaf (ADR-068 §7). A node that
// lost a share of the leaves is caught with that probability each time.
func (s *Store) Audit(ctx context.Context, name string) ([]AuditResult, error) {
	if s.dialer == nil {
		return nil, errors.New("tenantobjects: audit needs the storage key")
	}
	e, id, err := s.entry(name)
	if err != nil {
		return nil, err
	}
	results := make([]AuditResult, len(e.Holders))
	for i, holder := range e.Holders {
		results[i] = AuditResult{Node: holder, Err: s.challenge(ctx, holder, id, e.Size)}
	}
	return results, nil
}

// RepairResult reports the state after a repair.
type RepairResult struct {
	// Good are the holders whose whole copy was read and verified, or written.
	Good     []string
	Failures []NodeFailure
	// Written are the holders a copy was sent to and accepted by.
	Written []string
	// Moved are the holders found at a new address and recorded there.
	Moved []Move
	// Before and After are the digests of the objects the index names, around
	// the repair's own write: what Publication compares. Nil if it wrote none.
	Before, After []byte
}

// indexWait is how long a repair waits, once its copies are made, for another
// command to let go of the index.
const indexWait = 15 * time.Minute

// Repair reads every holder's copy in full, rewrites the damaged or missing
// ones and, if fewer than Replicas are good, copies the blob to other nodes of
// distinct accounts from candidates. It moves ciphertext: it opens nothing.
//
// The index is locked only to record the result, so that a node that drips a
// copy does not stop put, rm or the gateway. An object removed or replaced
// meanwhile is ErrNoSuchObject, and the new copies are left for `prune`.
//
// A holder that could not be repaired stays in the index, so that Remove still
// asks it to delete.
func (s *Store) Repair(ctx context.Context, name string, candidates []NodeAddress) (RepairResult, error) {
	return s.repair(ctx, name, candidates, nil)
}

// repair is Repair that sends nothing to the accounts in aside.
func (s *Store) repair(ctx context.Context, name string, candidates []NodeAddress,
	aside map[[32]byte]bool) (RepairResult, error) {
	var result RepairResult
	if s.dialer == nil || s.root == nil {
		return result, errors.New("tenantobjects: repair needs the storage key and the secrets root")
	}
	e, id, err := s.entry(name)
	if err != nil {
		return result, err
	}

	if err := os.MkdirAll(filepath.Dir(s.indexPath), 0o700); err != nil {
		return result, fmt.Errorf("tenantobjects: create the index directory: %w", err)
	}
	file, err := os.CreateTemp(filepath.Dir(s.indexPath), ".blob-*")
	if err != nil {
		return result, fmt.Errorf("tenantobjects: temporary file: %w", err)
	}
	blob := &sealed{file: file, id: id, size: blobSize(e.Size)}
	defer blob.close()

	good := map[[32]byte]bool{}
	have := false
	var broken []NodeAddress
	for _, holder := range e.Holders {
		address, err := ParseNodeAddress(holder)
		if err != nil {
			return result, err
		}
		err = s.fetch(ctx, address, blob)
		if silent(err) && s.locator != nil {
			// A node that moved looks lost: ask where its account is now.
			move, followErr := s.follow(ctx, name, id, e.Size, holder)
			switch {
			case followErr != nil:
				result.Failures = append(result.Failures, NodeFailure{Node: holder, Err: followErr})
			case move != nil:
				result.Moved = append(result.Moved, *move)
				holder = move.To
				if address, err = ParseNodeAddress(holder); err == nil {
					err = s.fetch(ctx, address, blob)
				}
			}
		}
		if err != nil {
			result.Failures = append(result.Failures, NodeFailure{Node: holder, Err: err})
			broken = append(broken, address)
			continue
		}
		have = true
		// A node set aside may be read from, but is not one of the copies.
		if !aside[address.Account] {
			good[address.Account] = true
		}
		result.Good = append(result.Good, holder)
	}
	if !have {
		return result, fmt.Errorf("%w: %w", ErrUnavailable, failures(result.Failures))
	}

	// Damaged holders first: rewriting them needs no new node.
	for _, address := range append(broken, candidates...) {
		if len(good) >= Replicas {
			break
		}
		if good[address.Account] || aside[address.Account] {
			continue
		}
		if err := s.upload(ctx, address, blob); err != nil {
			if !slices.Contains(e.Holders, address.String()) {
				result.Failures = append(result.Failures, NodeFailure{Node: address.String(), Err: err})
			}
			continue
		}
		good[address.Account] = true
		result.Good = append(result.Good, address.String())
		result.Written = append(result.Written, address.String())
	}

	unlock, err := waitForIndex(ctx, s.indexPath, indexWait)
	if err != nil {
		return result, err
	}
	defer unlock()
	loaded, err := s.load()
	if err != nil {
		return result, err
	}
	current, ok := loaded.Objects[name]
	if !ok || !bytes.Equal(current.BlobID, e.BlobID) {
		if len(result.Written) > 0 {
			nodes := slices.Clone(result.Written)
			for _, l := range loaded.Leftovers {
				if bytes.Equal(l.BlobID, e.BlobID) {
					nodes = append(nodes, l.Nodes...)
				}
			}
			slices.Sort(nodes)
			loaded.setLeftover(e.BlobID, slices.Compact(nodes))
			if err := s.save(&loaded); err != nil {
				return result, err
			}
		}
		return result, ErrNoSuchObject
	}
	// The entry must still be the root's before it is written again.
	if err := checkEntry(s.root, name, current); err != nil {
		return result, err
	}
	result.Before = digestOf(loaded.Objects)
	for _, holder := range result.Written {
		if !slices.Contains(current.Holders, holder) {
			current.Holders = append(current.Holders, holder)
		}
	}
	loaded.Objects[name] = current
	result.After = digestOf(loaded.Objects)
	if err := s.save(&loaded); err != nil {
		return result, err
	}
	if len(good) < Replicas {
		return result, fmt.Errorf("%w: %d of %d after repair", ErrQuorum, len(good), Replicas)
	}
	return result, nil
}

// fetch writes a verified copy of the blob from one node into blob's file.
// Every copy that passes is the same bytes, so a later one may overwrite it.
func (s *Store) fetch(ctx context.Context, address NodeAddress, blob *sealed) error {
	ctx, cancel := context.WithTimeout(ctx, s.bound(blob.size))
	defer cancel()
	n, err := s.dialer.dial(ctx, address)
	if err != nil {
		return err
	}
	defer n.close()
	err = n.get(ctx, blob.id, blob.size, func(index, _ uint64, leaf []byte) error {
		_, err := blob.file.WriteAt(leaf, int64(index)*LeafSize)
		return err
	})
	// A node reports damage it found itself as DataLoss.
	if status.Code(err) == codes.DataLoss {
		return fmt.Errorf("%w: %v", ErrCorrupt, err)
	}
	return err
}
