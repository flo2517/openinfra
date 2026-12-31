package mailbox

// The snapshot return route (ADR-057 Amendment 8): the sealed manifest a snapshot's pass returns to
// the tenant, held per lease. The mailbox keeps the last three records of a lease by order
// sequence, and drops a lease's records 201,600 finalized blocks after its end.
//
// What the mailbox checks is an entry filter, not the tenant's evidence. It checks the record's
// layout, that the record names this chain and this lease, and the Ed25519 half of the record's
// composite signature under the lease's provider key as it is present now. The tenant checks both
// halves, and the manifest's own signature decides whether a snapshot is valid (Amendment 8,
// rule 6). The mailbox does not open the sealed bytes and does not learn the snapshot's size.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/openinfra/network/internal/compositesig"
)

const (
	snapshotReturnsPathBase = "/snapshot-returns/"
	// snapshotReturnFormatVersion is the record format; a decoder refuses any other version.
	snapshotReturnFormatVersion = 1
	// snapshotReturnFixedLen is the fixed part of a record, before the composite signature:
	// version 2, genesis 32, lease 8, snapshot 32, sequence 8, sealed hash 32, bucket 4, storage 1,
	// blob id 32, blob size 8, provider key id 32.
	snapshotReturnFixedLen      = 191
	snapshotReturnStorageInline = 0
	snapshotReturnStorageBlob   = 1
	// snapshotReturnNonceLen and snapshotReturnTagLen frame an inline sealed manifest.
	snapshotReturnNonceLen = 12
	snapshotReturnTagLen   = 16
	// snapshotReturnContext is the composite context the record is signed under, and
	// snapshotReturnDomain prefixes the digest the signature covers.
	snapshotReturnContext = "openinfra-snapshot-manifest-return-v1"
	snapshotReturnDomain  = "openinfra-snapshot-manifest-return-v1\x00"

	// SnapshotReturnRetentionBlocks is seven days at the 3-second block time (Amendment 8, rule 5).
	SnapshotReturnRetentionBlocks = 201600
	// SnapshotReturnsPerLease is how many records a lease keeps (Amendment 8, rule 4).
	SnapshotReturnsPerLease = 3

	// DefaultSnapshotReturnBytesPerProvider is how many record bytes one provider may hold in all,
	// and DefaultSnapshotReturnBytesTotal how many the whole route may hold. Both sit inside the
	// mailbox's shared byte budget.
	DefaultSnapshotReturnBytesPerProvider = 16 << 20
	DefaultSnapshotReturnBytesTotal       = 128 << 20

	// DefaultSnapshotReturnLeasesPerProvider is how many leases one provider may hold places for at
	// once, unless the operator sets another number. The shared byte budget is the real limit; this
	// stops one provider from taking every place in the store.
	DefaultSnapshotReturnLeasesPerProvider = 256
	// MaxSnapshotReturnBytes bounds one entry while it streams. A record whose sealed manifest is
	// larger than this is not accepted inline; the blob path is not wired.
	MaxSnapshotReturnBytes = 1 << 20
	// MaxSnapshotReturnBytesPerLease bounds what one lease's held records may use.
	MaxSnapshotReturnBytesPerLease = 4 << 20
	// DefaultMaxSnapshotReturnLeases is the number of leases the route holds records for.
	DefaultMaxSnapshotReturnLeases = 4096
)

// snapshotReturnBuckets are the sealed plaintext sizes a record may name (Amendment 8, padding).
var snapshotReturnBuckets = []uint32{
	4 << 10, 16 << 10, 64 << 10, 256 << 10, 1 << 20, 4 << 20, 16 << 20, 64 << 20,
}

var (
	ErrReturnMalformed      = errors.New("mailbox: the return record is malformed")
	ErrReturnSignature      = errors.New("mailbox: the return record's signature does not verify under the lease's provider key")
	ErrReturnExpired        = errors.New("mailbox: the lease's return window has closed")
	ErrReturnLeaseEnd       = errors.New("mailbox: the lease's end block is not known")
	ErrReturnSequenceReused = errors.New("mailbox: the sequence is not above the newest return the lease holds")
	ErrReturnStoreFull      = errors.New("mailbox: the return store is full")
	ErrReturnLeaseBytes     = errors.New("mailbox: the return would exceed the lease's byte budget")
	ErrReturnProviderLeases = errors.New("mailbox: the provider already holds its share of return leases")
	ErrReturnNotStarted     = errors.New("mailbox: the lease has not started; a return for it is refused")
	ErrReturnProviderBytes  = errors.New("mailbox: the provider's return records would exceed its byte share")
	ErrReturnStoreBytes     = errors.New("mailbox: the return records would exceed the route's byte total")
)

// snapshotReturn is a decoded record: its fixed bytes, its signature and, when inline, its sealed bytes.
type snapshotReturn struct {
	genesis    [32]byte
	lease      uint64
	sequence   uint64
	fixed      []byte
	signature  []byte
	bucket     uint32
	storage    byte
	blobSize   uint64
	sealedSize int
}

func bucketListed(bucket uint32) bool {
	for _, b := range snapshotReturnBuckets {
		if b == bucket {
			return true
		}
	}
	return false
}

// decodeSnapshotReturn reads a mailbox entry: the fixed fields, the Composite65 signature, and the
// sealed bytes when the record is inline. It refuses an unknown version, a bucket that is not
// listed, blob fields on an inline record, and a sealed tail of the wrong size. It does not check
// the signature.
func decodeSnapshotReturn(body []byte) (snapshotReturn, error) {
	sigLen := compositesig.Composite65.SignatureSize()
	if len(body) < snapshotReturnFixedLen+sigLen {
		return snapshotReturn{}, ErrReturnMalformed
	}
	fixed := body[:snapshotReturnFixedLen]
	if binary.LittleEndian.Uint16(fixed[0:2]) != snapshotReturnFormatVersion {
		return snapshotReturn{}, ErrReturnMalformed
	}
	var r snapshotReturn
	r.fixed = fixed
	copy(r.genesis[:], fixed[2:34])
	r.lease = binary.LittleEndian.Uint64(fixed[34:42])
	r.sequence = binary.LittleEndian.Uint64(fixed[74:82])
	r.bucket = binary.LittleEndian.Uint32(fixed[114:118])
	r.storage = fixed[118]
	var blobID [32]byte
	copy(blobID[:], fixed[119:151])
	r.blobSize = binary.LittleEndian.Uint64(fixed[151:159])
	if !bucketListed(r.bucket) {
		return snapshotReturn{}, ErrReturnMalformed
	}
	r.signature = body[snapshotReturnFixedLen : snapshotReturnFixedLen+sigLen]
	rest := body[snapshotReturnFixedLen+sigLen:]
	switch r.storage {
	case snapshotReturnStorageInline:
		if blobID != ([32]byte{}) || r.blobSize != 0 {
			return snapshotReturn{}, ErrReturnMalformed
		}
		if len(rest) != snapshotReturnNonceLen+int(r.bucket)+snapshotReturnTagLen {
			return snapshotReturn{}, ErrReturnMalformed
		}
		r.sealedSize = len(rest)
	case snapshotReturnStorageBlob:
		if len(rest) != 0 {
			return snapshotReturn{}, ErrReturnMalformed
		}
		if r.blobSize != uint64(snapshotReturnNonceLen+int(r.bucket)+snapshotReturnTagLen) {
			return snapshotReturn{}, ErrReturnMalformed
		}
	default:
		return snapshotReturn{}, ErrReturnMalformed
	}
	return r, nil
}

// verifyEd25519Half checks the Ed25519 half of the record's composite signature under the lease's
// provider key as it is present now. The mailbox has no ML-DSA key on chain to check the other half.
func (r snapshotReturn) verifyEd25519Half(present [32]byte) error {
	digest := sha256.Sum256(append([]byte(snapshotReturnDomain), r.fixed...))
	if err := compositesig.VerifyEd25519Half(present[:], compositesig.Composite65, snapshotReturnContext, digest[:], r.signature); err != nil {
		return ErrReturnSignature
	}
	return nil
}

// snapshotReturnEntry is one held record.
type snapshotReturnEntry struct {
	sequence uint64
	raw      []byte
}

// snapshotReturnLease holds one lease's records: at most SnapshotReturnsPerLease, by sequence.
type snapshotReturnLease struct {
	provider [32]byte
	entries  []snapshotReturnEntry
	highest  uint64
	bytes    int
	end      uint64
}

// SnapshotReturnStore holds return records for at most maxLeases leases, and at most
// maxPerProvider of them for any one provider.
type SnapshotReturnStore struct {
	mu             sync.Mutex
	leases         map[uint64]*snapshotReturnLease
	maxLeases      int
	maxPerProvider int
	// maxBytesPerProvider and maxBytesTotal bound the record bytes one provider may hold, and the
	// bytes the whole store may hold.
	maxBytesPerProvider int
	maxBytesTotal       int
}

// NewSnapshotReturnStore builds an empty store.
func NewSnapshotReturnStore(maxLeases int) *SnapshotReturnStore {
	return &SnapshotReturnStore{
		leases:              make(map[uint64]*snapshotReturnLease),
		maxLeases:           maxLeases,
		maxPerProvider:      DefaultSnapshotReturnLeasesPerProvider,
		maxBytesPerProvider: DefaultSnapshotReturnBytesPerProvider,
		maxBytesTotal:       DefaultSnapshotReturnBytesTotal,
	}
}

// Put holds raw at (lease, sequence) for a lease of provider whose end block is end, read at the
// finalized head. Expired leases are swept before anything else, so a lease past its window never
// holds a place against a new one. The same bytes sent again at a held sequence are answered as
// stored (nil), because a lost answer looks the same to the sender. Any other record whose
// sequence is not above the newest one the lease holds is refused. A lease past its retention
// window loses its records and refuses new ones.
func (s *SnapshotReturnStore) Put(lease, sequence uint64, raw []byte, provider [32]byte, end, head uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if end == 0 {
		return ErrReturnLeaseEnd
	}
	s.sweepLocked(head)
	if head >= end+SnapshotReturnRetentionBlocks {
		delete(s.leases, lease)
		return ErrReturnExpired
	}
	l, ok := s.leases[lease]
	if ok {
		for i, e := range l.entries {
			if e.sequence == sequence {
				if bytes.Equal(e.raw, raw) {
					return nil
				}
				return replaceHeld(l, i, raw)
			}
		}
	}
	highest := uint64(0)
	if ok {
		highest = l.highest
	}
	if sequence == 0 || sequence <= highest {
		return ErrReturnSequenceReused
	}
	// Every refusal is decided before the lease is created, so a refused first record takes no place.
	held := 0
	if ok {
		held = l.bytes
	}
	if held+len(raw) > MaxSnapshotReturnBytesPerLease {
		return ErrReturnLeaseBytes
	}
	if s.bytesLocked()+len(raw) > s.maxBytesTotal {
		return ErrReturnStoreBytes
	}
	if s.providerBytesLocked(provider)+len(raw) > s.maxBytesPerProvider {
		return ErrReturnProviderBytes
	}
	if !ok {
		if s.providerLeasesLocked(provider) >= s.maxPerProvider {
			return ErrReturnProviderLeases
		}
		if len(s.leases) >= s.maxLeases {
			return ErrReturnStoreFull
		}
		l = &snapshotReturnLease{provider: provider, end: end}
		s.leases[lease] = l
	}
	l.entries = append(l.entries, snapshotReturnEntry{sequence: sequence, raw: append([]byte(nil), raw...)})
	l.bytes += len(raw)
	l.highest = sequence
	for len(l.entries) > SnapshotReturnsPerLease {
		l.bytes -= len(l.entries[0].raw)
		l.entries = l.entries[1:]
	}
	return nil
}

// replaceHeld swaps the held record at entry i for raw when raw is the same record under the
// provider's present key (see sameRecordAfterRotation). The caller has checked raw's Ed25519 half
// under that key. The lease's highest sequence does not change, and the bytes are counted once.
func replaceHeld(l *snapshotReturnLease, i int, raw []byte) error {
	if !sameRecordAfterRotation(l.entries[i].raw, raw) {
		return ErrReturnSequenceReused
	}
	delta := len(raw) - len(l.entries[i].raw)
	if l.bytes+delta > MaxSnapshotReturnBytesPerLease {
		return ErrReturnLeaseBytes
	}
	l.entries[i].raw = append([]byte(nil), raw...)
	l.bytes += delta
	return nil
}

// sameRecordAfterRotation reports whether raw is the held record signed again under a different key: the
// fixed fields before the key id are equal, the key ids differ, and the sealed tails are equal. Both must
// decode, so a record the mailbox cannot read is never replaced. The mailbox checks only the Ed25519 half of
// a signature, so the key id is what tells a rotation apart from other bytes: a record under the same key id
// with other bytes is never a replacement.
func sameRecordAfterRotation(held, raw []byte) bool {
	a, err := decodeSnapshotReturn(held)
	if err != nil {
		return false
	}
	b, err := decodeSnapshotReturn(raw)
	if err != nil {
		return false
	}
	keyIDAt := snapshotReturnFixedLen - 32
	if !bytes.Equal(a.fixed[:keyIDAt], b.fixed[:keyIDAt]) {
		return false
	}
	if bytes.Equal(a.fixed[keyIDAt:], b.fixed[keyIDAt:]) {
		return false
	}
	sealedAt := snapshotReturnFixedLen + compositesig.Composite65.SignatureSize()
	return bytes.Equal(held[sealedAt:], raw[sealedAt:])
}

// Get returns the held record at (lease, sequence), if the lease holds it.
func (s *SnapshotReturnStore) Get(lease, sequence uint64) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, ok := s.leases[lease]
	if !ok {
		return nil, false
	}
	for _, e := range l.entries {
		if e.sequence == sequence {
			return append([]byte(nil), e.raw...), true
		}
	}
	return nil, false
}

// SweepAt drops the records of every lease whose retention window has closed at head, and
// returns how many leases it dropped.
func (s *SnapshotReturnStore) SweepAt(head uint64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sweepLocked(head)
}

// sweepLocked is SweepAt with the lock held.
func (s *SnapshotReturnStore) sweepLocked(head uint64) int {
	dropped := 0
	for id, l := range s.leases {
		if head >= l.end+SnapshotReturnRetentionBlocks {
			delete(s.leases, id)
			dropped++
		}
	}
	return dropped
}

// providerLeasesLocked counts the leases a provider holds places for (lock held).
func (s *SnapshotReturnStore) providerLeasesLocked(provider [32]byte) int {
	n := 0
	for _, l := range s.leases {
		if l.provider == provider {
			n++
		}
	}
	return n
}

// Bytes is the size of the records the store holds, for the mailbox's shared byte budget.
func (s *SnapshotReturnStore) Bytes() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.bytesLocked()
}

// bytesLocked is what the whole store holds (lock held).
func (s *SnapshotReturnStore) bytesLocked() int {
	total := 0
	for _, l := range s.leases {
		total += l.bytes
	}
	return total
}

// providerBytesLocked is what one provider's leases hold (lock held).
func (s *SnapshotReturnStore) providerBytesLocked(provider [32]byte) int {
	total := 0
	for _, l := range s.leases {
		if l.provider == provider {
			total += l.bytes
		}
	}
	return total
}

// sweepSnapshotReturns is the background sweep's share: it drops the leases whose window has
// closed at the finalized head, without waiting for a read to come.
func (s *Server) sweepSnapshotReturns(ctx context.Context, chain ChainValidator) int {
	if s.returns == nil {
		return 0
	}
	head, err := chain.FinalizedBlock(ctx)
	if err != nil {
		s.log.Warn("sweep: finalized head unavailable; snapshot returns kept until the next sweep", "err", err)
		return 0
	}
	return s.returns.store.SweepAt(head)
}

// ConfigureSnapshotReturnLeasesPerProvider sets how many leases one provider may hold places for at
// once. It is an operator setting: call it after EnableSnapshotReturns. The value must be at least 1
// and no more than a quarter of the store's lease bound, so one provider at its limit always leaves
// most of the places for the others.
func (s *Server) ConfigureSnapshotReturnLeasesPerProvider(n int) error {
	if s.returns == nil {
		return errors.New("mailbox: the snapshot return route is not on")
	}
	store := s.returns.store
	limit := store.maxLeases / 4
	if n < 1 || n > limit {
		return fmt.Errorf("mailbox: leases per provider must be between 1 and %d (a quarter of the store's %d-lease bound)", limit, store.maxLeases)
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.maxPerProvider = n
	return nil
}

// snapshotReturnRoute is the route's state: the chain reads it uses and its store.
type snapshotReturnRoute struct {
	mesh    MeshValidator
	genesis [32]byte
	store   *SnapshotReturnStore
}

// EnableSnapshotReturns turns the return route on. mesh gives the finalized facts of a lease and the
// present key of its provider; genesis is the chain's genesis hash. Off by default: until it is
// enabled the path answers 404 and nothing is stored.
func (s *Server) EnableSnapshotReturns(mesh MeshValidator, genesis [32]byte, maxLeases int) {
	s.returns = &snapshotReturnRoute{mesh: mesh, genesis: genesis, store: NewSnapshotReturnStore(maxLeases)}
}

func (s *Server) snapshotReturnsHandler(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, snapshotReturnsPathBase)
	if strings.Contains(rest, "/") {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			writeError(w, http.StatusMethodNotAllowed, "mailbox supports GET on a snapshot return only")
			return
		}
		s.getSnapshotReturn(w, r, rest)
		return
	}
	if r.Method != http.MethodPut {
		w.Header().Set("Allow", "PUT")
		writeError(w, http.StatusMethodNotAllowed, "mailbox supports PUT on snapshot returns only")
		return
	}
	s.putSnapshotReturn(w, r, rest)
}

// putSnapshotReturn: the shape checks first, then the finalized facts of the lease, the genesis, and
// the Ed25519 half of the record's signature under the lease's provider key as it is present now.
func (s *Server) putSnapshotReturn(w http.ResponseWriter, r *http.Request, rest string) {
	leaseID, err := parseDecimal(rest)
	if err != nil {
		writeError(w, http.StatusBadRequest, "mailbox: lease_id must be a decimal number")
		return
	}
	body, err := readBoundedBody(r, MaxSnapshotReturnBytes)
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	rec, err := decodeSnapshotReturn(body)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if rec.lease != leaseID {
		writeError(w, http.StatusBadRequest, "mailbox: the record names another lease than the path")
		return
	}
	// The genesis is a constant of the route: a record for another chain is refused before any read.
	if rec.genesis != s.returns.genesis {
		writeError(w, http.StatusForbidden, "mailbox: the record names another chain")
		return
	}
	ctx, proven, ok := s.provePut(w, r, leaseID)
	if !ok {
		return
	}
	head, err := s.returns.mesh.AtHead(ctx)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "mailbox: the finalized chain is unavailable; refusing")
		return
	}
	facts, exists, err := head.Lease(ctx, leaseID)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "mailbox: the finalized chain is unavailable; refusing")
		return
	}
	if !exists {
		writeError(w, http.StatusNotFound, "mailbox: no finalized lease with this id")
		return
	}
	if facts.State == LeaseStateCreated {
		writeError(w, http.StatusConflict, ErrReturnNotStarted.Error())
		return
	}
	present, err := head.PresentKey(ctx, facts.Provider)
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "mailbox: the provider's present key is unavailable; refusing")
		return
	}
	if err := rec.verifyEd25519Half(present); err != nil {
		writeError(w, http.StatusForbidden, err.Error())
		return
	}
	proven()
	err = s.admit(len(body), func() error {
		return s.returns.store.Put(leaseID, rec.sequence, body, facts.Provider, uint64(facts.End), head.FinalizedBlock())
	})
	switch err {
	case nil:
		w.WriteHeader(http.StatusOK)
	case ErrByteBudget:
		writeError(w, http.StatusServiceUnavailable, err.Error())
	case ErrReturnExpired:
		writeError(w, http.StatusGone, err.Error())
	case ErrReturnSequenceReused, ErrReturnLeaseEnd:
		writeError(w, http.StatusConflict, err.Error())
	case ErrReturnLeaseBytes, ErrReturnProviderLeases, ErrReturnProviderBytes:
		writeError(w, http.StatusTooManyRequests, err.Error())
	default:
		writeError(w, http.StatusInsufficientStorage, err.Error())
	}
}

// getSnapshotReturn serves GET /snapshot-returns/{lease}/{sequence}: the held entry, or 404.
func (s *Server) getSnapshotReturn(w http.ResponseWriter, r *http.Request, rest string) {
	parts := strings.Split(rest, "/")
	if len(parts) != 2 {
		writeError(w, http.StatusBadRequest, "mailbox: path must be /snapshot-returns/{lease_id}/{sequence}")
		return
	}
	leaseID, err := parseDecimal(parts[0])
	if err != nil {
		writeError(w, http.StatusBadRequest, "mailbox: lease_id must be a decimal number")
		return
	}
	sequence, err := parseDecimal(parts[1])
	if err != nil {
		writeError(w, http.StatusBadRequest, "mailbox: sequence must be a decimal number")
		return
	}
	// The store is asked first: a lease it does not hold costs no chain read.
	raw, ok := s.returns.store.Get(leaseID, sequence)
	if !ok {
		writeError(w, http.StatusNotFound, "mailbox holds no snapshot return at this lease and sequence")
		return
	}
	// A held entry may have passed its window. The cached finalized head sweeps the store, then the entry is
	// read again, so an ended window is still refused.
	finalized, err := s.validator.FinalizedBlock(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "mailbox: the finalized chain is unavailable; refusing")
		return
	}
	s.returns.store.SweepAt(finalized)
	raw, ok = s.returns.store.Get(leaseID, sequence)
	if !ok {
		writeError(w, http.StatusNotFound, "mailbox holds no snapshot return at this lease and sequence")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}
