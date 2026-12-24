package gateway

// The own-domain declaration intake (ADR-082 Amendment 1, ADR-069 section 8). It is
// a separate handler from the version 1 intake, which is unchanged. A name entry can
// be held by one kind only, and both kinds are decided through the same name table.
//
// Order at intake, each step before the next: the size limit, the exact decode, the
// composite signature under the declaration context, the lease check on the finalized
// head (the account's present key, read at that head, must be the declaration's
// Ed25519 half: DN30), the revision floor, the CNAME refusal at the full name, the
// record check, the hand-over check of an old holder (DN23, DN26), and then the name
// table. The network lookups come only after the signature and the lease check.
//
// The customer is identified by the lease's account, never by a key, so a rotation of
// the key does not change whose name it is (DN30). Nothing on chain links the ML-DSA
// half to the account (ADR-050 stage 2); the record hash vouches for the whole key.
//
// The handler is off unless the gateway enables it (OwnIntakeConfig.Enabled). It opens a
// name only when the record check agrees, and nothing wires that check yet (its pinned
// resolvers are slice 3), so while it is off a valid declaration is accepted and opens
// nothing.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"

	"github.com/openinfra/network/internal/ownname"
)

// MaxOwnDeclarationLifetime is the longest a declaration may run, in blocks (ADR-069
// section 8, DN28). A longer expiry is refused.
const MaxOwnDeclarationLifetime = 28800

// maxOwnRevisions bounds the revision floor (DN31). A new (lease, name) past the bound is
// refused with 503; known pairs are never dropped.
const maxOwnRevisions = 4096

// maxOwnDeclarationBody bounds a version 2 declaration: about 5.5 KB sealed.
const maxOwnDeclarationBody = 8 << 10

// OwnRecordCheck runs the record check of ADR-082 Amendment 1 for one name and one
// record hash. It returns AgreedPresent only when at least two resolvers agree.
type OwnRecordCheck func(ctx context.Context, recordName string, want [32]byte) ownname.Outcome

// OwnCNAMECheck reports whether name is a CNAME at this resolver. answered is false
// when the lookup did not answer, which refuses nothing and is retried later.
type OwnCNAMECheck func(ctx context.Context, name string) (cname bool, answered bool)

// OwnPresentKey returns the key that signs for account at the finalized head in ctx
// (ADR-049 Amendment 6). It is an error, never a guess, when it cannot be read.
type OwnPresentKey func(ctx context.Context, account [32]byte) ([32]byte, error)

// OwnIntakeConfig is everything the own-domain intake needs. Enabled is the switch;
// it is off by default, so a zero config serves nothing.
type OwnIntakeConfig struct {
	Enabled     bool
	Gateway     [32]byte // this gateway's account (field 8)
	OwnGenesis  [32]byte // this chain's genesis hash (field 6)
	Leases      LeaseReader
	Head        HeadReader
	PresentKey  OwnPresentKey  // nil: nothing is accepted (fail closed)
	RecordCheck OwnRecordCheck // nil: nothing is opened
	CNAMECheck  OwnCNAMECheck  // nil: nothing is opened
	Table       *ownname.Table
	// StatePath is the revision floor's file (DN27). Empty keeps it in memory only.
	StatePath string
}

// OwnIntake serves POST /v2/ingress for own-domain declarations.
type OwnIntake struct {
	cfg     OwnIntakeConfig
	handler http.Handler

	mu        sync.Mutex
	revisions map[string]ownRev // highest revision applied per (lease, full name)
	highest   uint64            // highest finalized block number decided at
}

// ownRev is the revision floor of one (lease, name): the revision, and the digest of the
// declaration it was taken with. The same revision with other content is refused (DN28).
type ownRev struct {
	Revision uint64 `json:"revision"`
	Hash     string `json:"hash"`   // the digest of the declaration the revision was taken with
	Lease    uint64 `json:"lease"`  // the lease the pair belongs to (DN32: cleared when it ends)
	Record   string `json:"record"` // the record hash h, kept across a restart (DN32)
}

// maxOwnPairsPerLease bounds the (lease, name) pairs one lease may hold in the floor (DN32).
const maxOwnPairsPerLease = 10

// ErrOwnIntakeConfig is returned for a config missing a dependency the intake needs.
var ErrOwnIntakeConfig = errors.New("own-domain intake needs a lease reader, a head reader and a name table")

// NewOwnIntake returns the own-domain intake. When cfg is not enabled the handler
// answers 404 for every request. A revision file that cannot be read is set aside, and
// the intake starts with an empty floor without stopping (DN27).
func NewOwnIntake(cfg OwnIntakeConfig) (*OwnIntake, error) {
	if cfg.Leases == nil || cfg.Head == nil || cfg.Table == nil {
		return nil, ErrOwnIntakeConfig
	}
	in := &OwnIntake{cfg: cfg, revisions: map[string]ownRev{}}
	if cfg.StatePath != "" {
		in.loadRevisions()
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v2/ingress", in.serve)
	in.handler = mux
	return in, nil
}

// LeaseEnded closes every own-domain name that the lease serves, in the same step. It must
// be called only when the finalized chain says the lease is over, or its pin or statement
// is lost (DN29). A route that is merely dropped does not end a lease's names.
func (in *OwnIntake) LeaseEnded(lease uint64) int {
	in.mu.Lock()
	for k, r := range in.revisions {
		if r.Lease == lease {
			delete(in.revisions, k)
		}
	}
	in.saveRevisionsLocked()
	in.mu.Unlock()
	return in.cfg.Table.LeaseDown(lease, "the lease ended on the finalized chain")
}

// Handler returns the HTTP handler. A disabled intake answers 404 for every request.
func (in *OwnIntake) Handler() http.Handler {
	if !in.cfg.Enabled {
		return http.NotFoundHandler()
	}
	return in.handler
}

func (in *OwnIntake) serve(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxOwnDeclarationBody))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	d, err := ownname.Decode(body)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// The signature is checked before any state or network read.
	if err := d.Verify(); err != nil {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if err := ownname.ValidateFullName(d.FullName); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), intakeReqTimeout)
	defer cancel()
	hash, number, err := in.cfg.Head(ctx)
	if err != nil || !in.advance(number) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx = WithFinalizedHead(ctx, hash)
	account, code := in.leaseCheck(ctx, d, number)
	if code != 0 {
		w.WriteHeader(code)
		return
	}
	h, err := d.RecordHashOf(in.cfg.OwnGenesis)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	digest, err := declarationDigest(d)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// DN28: an expired declaration withdraws its name when it is newer than the floor.
	if d.Expiry <= number {
		in.withdraw(d, account, h, digest)
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if code := in.revisionCheck(d, digest); code != 0 {
		w.WriteHeader(code)
		return
	}
	// CNAME refusal at the full name (ADR-082 Amendment 1): a new declaration for a name
	// that is a CNAME is refused. A lookup that did not answer is retried.
	if in.cfg.CNAMECheck == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	cname, answered := in.cfg.CNAMECheck(ctx, d.FullName)
	switch {
	case !answered:
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	case cname:
		w.WriteHeader(http.StatusConflict)
		return
	}
	// The record check: the record string for h must be agreed present by two resolvers.
	if in.cfg.RecordCheck == nil || in.cfg.RecordCheck(ctx, "_openinfra."+d.FullName, h) != ownname.AgreedPresent {
		w.WriteHeader(http.StatusAccepted) // accepted, nothing opened yet
		return
	}
	// DN23 and DN26: a name held by another account is free only when the old record is
	// agreed absent. Anything else (an unknown answer included) keeps the holder.
	if code := in.handOver(ctx, d, account); code != 0 {
		w.WriteHeader(code)
		return
	}
	if err := in.open(d, account, h); err != nil {
		switch {
		case errors.Is(err, ownname.ErrTableFull), errors.Is(err, ownname.ErrLeaseFull):
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusConflict)
		}
		return
	}
	in.recordRevision(d, digest, hex.EncodeToString(h[:]))
	w.WriteHeader(http.StatusNoContent)
}

// leaseCheck returns the lease's account and zero, or a status code to refuse with. The
// declaration's Ed25519 half must be the account's present key at the finalized head
// (DN30); the record hash vouches for the rest of the key.
func (in *OwnIntake) leaseCheck(ctx context.Context, d ownname.Declaration, number uint64) ([32]byte, int) {
	if d.Genesis != in.cfg.OwnGenesis || d.Gateway != in.cfg.Gateway {
		return [32]byte{}, http.StatusConflict
	}
	facts, found, err := in.cfg.Leases.LeaseFacts(ctx, d.Lease)
	switch {
	case err != nil:
		return [32]byte{}, http.StatusServiceUnavailable
	case !found, !facts.Active:
		return [32]byte{}, http.StatusConflict
	case d.Expiry > number+MaxOwnDeclarationLifetime:
		return [32]byte{}, http.StatusConflict
	case in.cfg.PresentKey == nil:
		return [32]byte{}, http.StatusServiceUnavailable
	}
	present, err := in.cfg.PresentKey(ctx, facts.Consumer)
	switch {
	case err != nil:
		return [32]byte{}, http.StatusServiceUnavailable
	case !bytes.Equal(d.Key[:32], present[:]):
		return [32]byte{}, http.StatusConflict
	}
	return facts.Consumer, 0
}

// revKey names one (lease, full name) pair in the revision floor.
// declarationDigest is the SHA-256 of the sealed declaration: the content, not only the record.
func declarationDigest(d ownname.Declaration) (string, error) {
	sealed, err := d.Encode()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(sealed)
	return hex.EncodeToString(sum[:]), nil
}

func revKey(lease uint64, name string) string {
	return strconv.FormatUint(lease, 10) + "|" + name
}

// revisionCheck refuses a revision below the floor, and an equal revision with another
// record (DN28). A new pair past the bound is refused without touching the others (DN31).
func (in *OwnIntake) revisionCheck(d ownname.Declaration, digest string) int {
	in.mu.Lock()
	defer in.mu.Unlock()
	cur, ok := in.revisions[revKey(d.Lease, d.FullName)]
	perLease := 0
	for _, r := range in.revisions {
		if r.Lease == d.Lease {
			perLease++
		}
	}
	switch {
	case !ok && len(in.revisions) >= maxOwnRevisions:
		return http.StatusServiceUnavailable
	case !ok && perLease >= maxOwnPairsPerLease:
		return http.StatusServiceUnavailable
	case ok && d.Revision < cur.Revision:
		return http.StatusConflict
	case ok && d.Revision == cur.Revision && cur.Hash != digest:
		return http.StatusConflict
	}
	return 0
}

// withdraw is an expired declaration newer than the floor (DN28): it records the revision
// and closes the name, if this account holds it through this lease.
func (in *OwnIntake) withdraw(d ownname.Declaration, account [32]byte, h [32]byte, digest string) {
	acc, rec := hex.EncodeToString(account[:]), hex.EncodeToString(h[:])
	in.mu.Lock()
	cur, known := in.revisions[revKey(d.Lease, d.FullName)]
	in.mu.Unlock()
	// DN32: a withdrawal writes only about a pair that is already known with this record.
	// DN33: it removes this lease from the name and no other lease.
	knownSame := known && cur.Record == rec
	if !knownSame && !in.cfg.Table.HoldsThrough(d.FullName, acc, rec, d.Lease) {
		return
	}
	if in.revisionCheck(d, digest) != 0 {
		return
	}
	in.cfg.Table.RemoveLease(d.FullName, d.Lease)
	in.recordRevision(d, digest, rec)
}

// handOver closes an old holder only on an agreed absence of its record (DN23, DN26). When
// another account holds the name and its record still agrees, the new declaration is refused.
func (in *OwnIntake) handOver(ctx context.Context, d ownname.Declaration, account [32]byte) int {
	tenant, decl, held := in.cfg.Table.Holder(d.FullName)
	if !held || tenant == hex.EncodeToString(account[:]) {
		return 0
	}
	raw, err := hex.DecodeString(decl)
	if err != nil || len(raw) != 32 {
		return http.StatusConflict
	}
	var oldH [32]byte
	copy(oldH[:], raw)
	switch in.cfg.RecordCheck(ctx, "_openinfra."+d.FullName, oldH) {
	case ownname.AgreedAbsent:
		in.cfg.Table.CloseName(d.FullName)
		return 0
	default:
		return http.StatusConflict
	}
}

// recordRevision raises the floor for a pair. It never lowers it (DN34): the highest
// revision stays under the lock, whatever order two requests arrive in.
func (in *OwnIntake) recordRevision(d ownname.Declaration, digest, record string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	k := revKey(d.Lease, d.FullName)
	if cur, ok := in.revisions[k]; ok && cur.Revision > d.Revision {
		return
	}
	in.revisions[k] = ownRev{Revision: d.Revision, Hash: digest, Lease: d.Lease, Record: record}
	in.saveRevisionsLocked()
}

func (in *OwnIntake) open(d ownname.Declaration, account [32]byte, h [32]byte) error {
	return in.cfg.Table.Open(d.FullName, ownname.Entry{
		Tenant:      hex.EncodeToString(account[:]),
		Lease:       d.Lease,
		Declaration: hex.EncodeToString(h[:]),
	})
}

// advance records number as the head in use if it is not below the highest one seen.
func (in *OwnIntake) advance(number uint64) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	if number < in.highest {
		return false
	}
	in.highest = number
	return true
}

// saveRevisionsLocked writes the floor atomically. Callers hold in.mu. A failed write is
// not fatal: the floor is then only in memory until the next write.
func (in *OwnIntake) saveRevisionsLocked() {
	if in.cfg.StatePath == "" {
		return
	}
	b, err := json.Marshal(in.revisions)
	if err != nil {
		log.Printf("gateway: own-domain floor not saved: %v", err)
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(in.cfg.StatePath), ".ownrev-*")
	if err != nil {
		log.Printf("gateway: own-domain floor not saved: %v", err)
		return
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		log.Printf("gateway: own-domain floor not saved: %v", err)
		_ = tmp.Close()
		return
	}
	if err := writeAndSync(tmp, b); err != nil {
		log.Printf("gateway: own-domain floor not saved: %v", err)
		return
	}
	if err := os.Rename(tmp.Name(), in.cfg.StatePath); err != nil {
		log.Printf("gateway: own-domain floor not saved: %v", err)
	}
}

func writeAndSync(f *os.File, b []byte) error {
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// loadRevisions reads the floor. A file that cannot be read is set aside (renamed), and
// the floor starts empty (DN27): the gateway does not stop.
func (in *OwnIntake) loadRevisions() {
	b, err := os.ReadFile(in.cfg.StatePath)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		// A read error (EMFILE, EIO) is not a malformed file: nothing is set aside, and the
		// floor is not loaded. The gateway starts, and the error is visible in the log.
		log.Printf("gateway: own-domain floor not read: %v", err)
		return
	}
	var revs map[string]ownRev
	if err := json.NewDecoder(bytes.NewReader(b)).Decode(&revs); err != nil {
		log.Printf("gateway: own-domain floor is malformed, set aside: %v", err)
		_ = os.Rename(in.cfg.StatePath, in.cfg.StatePath+".unreadable")
		return
	}
	if revs != nil {
		in.revisions = revs
	}
}
