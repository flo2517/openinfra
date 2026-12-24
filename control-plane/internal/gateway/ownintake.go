package gateway

// The own-domain declaration intake (ADR-082 Amendment 1, ADR-069 section 8). It is
// a separate handler from the version 1 intake, which is unchanged. Both kinds of
// route are decided here or there, and a name entry can be held by one kind only:
// the name table refuses a name that a lease route serves, and the reverse.
//
// Order at intake, each step before the next: the size limit, the exact decode, the
// composite signature under the declaration context, the lease check on the finalized
// head, the CNAME refusal at the full name, the record check, and then the name
// table. The network lookups come only after the signature and the lease check, so
// an unknown sender cannot make the gateway do lookups.
//
// The handler is off unless the gateway enables it (OwnIntakeConfig.Enabled). A
// declaration is put in the table only when the record check agrees that the
// declaration's record string is present. Nothing wires a record check yet (its
// pinned resolvers are slice 3), so while it is off a valid declaration is accepted
// and opens nothing.

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"sync"

	"github.com/openinfra/network/internal/ownname"
)

// OwnRecordCheck runs the record check of ADR-082 Amendment 1 for one name and one
// record hash. It returns AgreedPresent only when at least two resolvers agree.
type OwnRecordCheck func(ctx context.Context, recordName string, want [32]byte) ownname.Outcome

// OwnCNAMECheck reports whether name is a CNAME at this resolver. answered is false
// when the lookup did not answer, which refuses nothing and is retried later.
type OwnCNAMECheck func(ctx context.Context, name string) (cname bool, answered bool)

// OwnIntakeConfig is everything the own-domain intake needs. Enabled is the switch;
// it is off by default, so a zero config serves nothing.
type OwnIntakeConfig struct {
	Enabled     bool
	Gateway     [32]byte // this gateway's account (field 8)
	OwnGenesis  [32]byte // this chain's genesis hash (field 6)
	Leases      LeaseReader
	Head        HeadReader
	RecordCheck OwnRecordCheck // nil: nothing is opened (see the package note)
	CNAMECheck  OwnCNAMECheck  // nil: the CNAME refusal cannot run, so nothing is opened
	Table       *ownname.Table
}

// OwnIntake serves POST /v2/ingress for own-domain declarations.
type OwnIntake struct {
	cfg     OwnIntakeConfig
	handler http.Handler

	mu        sync.Mutex
	revisions map[ownKey]uint64 // highest revision applied per (lease, full name)
	highest   uint64            // highest finalized block number decided at
}

type ownKey struct {
	lease uint64
	name  string
}

// ErrOwnIntakeConfig is returned for a config missing a dependency the intake needs.
var ErrOwnIntakeConfig = errors.New("own-domain intake needs a lease reader, a head reader and a name table")

// NewOwnIntake returns the own-domain intake. When cfg is not enabled the handler
// answers 404 for every request.
func NewOwnIntake(cfg OwnIntakeConfig) (*OwnIntake, error) {
	if cfg.Leases == nil || cfg.Head == nil || cfg.Table == nil {
		return nil, ErrOwnIntakeConfig
	}
	in := &OwnIntake{cfg: cfg, revisions: map[ownKey]uint64{}}
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v2/ingress", in.serve)
	in.handler = mux
	return in, nil
}

// LeaseEnded closes every own-domain name that the lease serves, in the same step. The
// route builder calls it when the lease's route is dropped (WithLeaseEnd), so a name
// never outlives its lease. It returns the number of names closed.
func (in *OwnIntake) LeaseEnded(lease uint64) int {
	return in.cfg.Table.LeaseDown(lease, "the lease's route was dropped")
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
	if code := in.leaseCheck(ctx, d, number); code != 0 {
		w.WriteHeader(code)
		return
	}
	h, err := d.RecordHashOf(in.cfg.OwnGenesis)
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if code := in.revisionCheck(d); code != 0 {
		w.WriteHeader(code)
		return
	}
	// CNAME refusal at the full name (ADR-082 Amendment 1): a new declaration for a
	// name that is a CNAME is refused. A lookup that did not answer is retried.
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
	// DN23: a name held by another tenant is free only when its own record is gone. The
	// old entry's record is checked in this same round; if it still agrees, the new
	// declaration is refused. Otherwise the old entry closes and the new one opens.
	if code := in.handOver(ctx, d); code != 0 {
		w.WriteHeader(code)
		return
	}
	if err := in.open(d, h); err != nil {
		switch {
		case errors.Is(err, ownname.ErrTableFull):
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			w.WriteHeader(http.StatusConflict)
		}
		return
	}
	in.recordRevision(d)
	w.WriteHeader(http.StatusNoContent)
}

// leaseCheck returns a status code for a declaration whose lease does not agree with
// the finalized state, or zero when it agrees.
func (in *OwnIntake) leaseCheck(ctx context.Context, d ownname.Declaration, number uint64) int {
	if d.Genesis != in.cfg.OwnGenesis || d.Gateway != in.cfg.Gateway {
		return http.StatusConflict
	}
	if d.Expiry <= number {
		return http.StatusConflict
	}
	facts, found, err := in.cfg.Leases.LeaseFacts(ctx, d.Lease)
	switch {
	case err != nil:
		return http.StatusServiceUnavailable
	case !found, !facts.Active:
		return http.StatusConflict
	case len(d.Key) < 32 || [32]byte(d.Key[:32]) != facts.Consumer:
		return http.StatusConflict
	case len(facts.CompositeKey) != ownname.CompositeKeyLen || !bytes.Equal(d.Key, facts.CompositeKey):
		// Verify alone proves only that some key signed; the key must be the lease's current one.
		return http.StatusConflict
	}
	return 0
}

// handOver runs the record check of the entry that holds the name, when another tenant
// holds it, and closes that entry when its record is gone. It returns a status code to
// refuse with, or zero.
func (in *OwnIntake) handOver(ctx context.Context, d ownname.Declaration) int {
	tenant, decl, held := in.cfg.Table.Holder(d.FullName)
	if !held || tenant == hex.EncodeToString(d.Key[:32]) {
		return 0
	}
	raw, err := hex.DecodeString(decl)
	if err != nil || len(raw) != 32 {
		return http.StatusConflict
	}
	var oldH [32]byte
	copy(oldH[:], raw)
	// DN26: only an agreed absence closes the old holder. Unknown (a DNS failure, or fewer
	// than two resolvers answering) keeps the holder, so a plain failure cannot take a name.
	switch in.cfg.RecordCheck(ctx, "_openinfra."+d.FullName, oldH) {
	case ownname.AgreedAbsent:
		in.cfg.Table.CloseName(d.FullName)
		return 0
	default:
		return http.StatusConflict
	}
}

// revisionCheck refuses a revision below the highest one applied for (lease, name).
func (in *OwnIntake) revisionCheck(d ownname.Declaration) int {
	in.mu.Lock()
	defer in.mu.Unlock()
	if cur, ok := in.revisions[ownKey{d.Lease, d.FullName}]; ok && d.Revision < cur {
		return http.StatusConflict
	}
	return 0
}

func (in *OwnIntake) recordRevision(d ownname.Declaration) {
	in.mu.Lock()
	defer in.mu.Unlock()
	k := ownKey{d.Lease, d.FullName}
	if cur, ok := in.revisions[k]; !ok || d.Revision > cur {
		in.revisions[k] = d.Revision
	}
}

func (in *OwnIntake) open(d ownname.Declaration, h [32]byte) error {
	return in.cfg.Table.Open(d.FullName, ownname.Entry{
		Tenant:      hex.EncodeToString(d.Key[:32]),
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

// maxOwnDeclarationBody bounds a version 2 declaration: about 5.5 KB sealed.
const maxOwnDeclarationBody = 8 << 10
