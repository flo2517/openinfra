package gateway

// The own-domain declaration intake (ADR-082 Amendment 1, ADR-069 section 8). It is a
// separate handler from the version 1 intake, which is unchanged. A name entry can be
// held by one kind only, and both kinds are decided through the same name table.
//
// Order at intake, each step before the next: the size limit, the exact decode, the
// composite signature under the declaration context, the lease check on the finalized
// head (the account's present key, read at that head, must be the declaration's Ed25519
// half: DN30), the expiry and the revision floor, the bounds on what is pending (DN31),
// the CNAME refusal at the full name, one record lookup that judges the new record and
// the old holder's record on the same answers (DN26), and then one atomic table step.
//
// After the intake, Sweep rechecks every recorded declaration each interval (DN27): it
// alone opens and closes names from the record check, through the same DecideName rules
// (the one-hour grace of ADR-082 Amendment 1 included). The declarations and the revision
// floor are kept on disk together, so a restart checks each name again before serving it.
//
// The customer is identified by the lease's account, never by a key, so a rotation does
// not change whose name it is (DN30). Nothing on chain links the ML-DSA half to the
// account (ADR-050 stage 2); the record hash vouches for the whole key.
//
// The handler is off unless the gateway enables it (OwnIntakeConfig.Enabled). Nothing
// wires the record check yet (its pinned resolvers are slice 3), so while it is off a valid
// declaration is accepted and opens nothing.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/openinfra/network/internal/ownname"
)

// MaxOwnDeclarationLifetime is the longest a declaration may run, in blocks (ADR-069
// section 8, DN28). A longer expiry is refused.
const MaxOwnDeclarationLifetime = 28800

// Bounds on what the intake holds (DN31). A new entry past a bound is refused with 503;
// entries already held are never dropped.
const (
	maxOwnRevisions = 4096
	// maxOwnDecls and maxOwnDeclsPerAccount bound the leases the own-domain gateway serves:
	// one refresh serves at most maxOwnDecls leases, so the gateway never accepts more than it can read.
	maxOwnDecls           = 256
	maxOwnDeclsPerAccount = 16
	// maxOwnDeclsPerName bounds the leases that may declare one name at once (DN31: bounds of
	// the declarations kept per name and per lease, which the status read shows).
	maxOwnDeclsPerName = 4
)

// SweepInterval is how often every recorded declaration is checked again (DN27).
const SweepInterval = 5 * time.Minute

// maxOwnDeclarationBody bounds a version 2 declaration: about 5.5 KB sealed.
const maxOwnDeclarationBody = 8 << 10

// OwnRecordCheck judges the record hashes wants for one record name on one set of
// answers. outcomes[i] is the outcome for wants[i]; AgreedPresent needs two resolvers.
type OwnRecordCheck func(ctx context.Context, recordName string, wants [][32]byte) []ownname.Outcome

// OwnCNAMECheck reports whether name is a CNAME at this resolver. answered is false
// when the lookup did not answer, which refuses nothing and is retried later.
type OwnCNAMECheck func(ctx context.Context, name string) (cname bool, answered bool)

// OwnPresentKey returns the key that signs for account at the finalized head in ctx
// (ADR-049 Amendment 6). It is an error, never a guess, when it cannot be read.
type OwnPresentKey func(ctx context.Context, account [32]byte) ([32]byte, error)

// OwnIntakeConfig is everything the own-domain intake needs. Enabled is the switch;
// it is off by default, so a zero config serves nothing.
type OwnIntakeConfig struct {
	Enabled bool
	// PairEnabled turns on the pair request (POST /v2/pair). Off: the route answers 404 and a name
	// opens by its version 2 declaration alone, as before.
	PairEnabled bool
	// GroupConsumer is the account of the group this gateway serves; a pair for its lease is refused.
	GroupConsumer [32]byte
	Gateway       [32]byte // this gateway's account (field 8)
	OwnGenesis    [32]byte // this chain's genesis hash (field 6)
	Leases        LeaseReader
	Head          HeadReader
	PresentKey    OwnPresentKey // nil: nothing is accepted (fail closed)
	// Served says whether the gateway routes a lease now (the own-domain gateway's live set).
	// Nil means the status does not know, and an open name is reported as open.
	Served      func(lease uint64) bool
	RecordCheck OwnRecordCheck // nil: nothing is opened
	CNAMECheck  OwnCNAMECheck  // nil: nothing is opened
	Table       *ownname.Table
	// LeaseOver, when set, is called once the sweep gets a clear answer that a lease has
	// ended. Wire it to RouteBuilder.LeaseOver so the route drops too. Nil closes the
	// lease's names only.
	LeaseOver func(lease uint64)
	// LeasePort reads the container port C the lease's signed endpoint record declares
	// (ADR-069 Amendment 5 §4). The declaration's port must equal it. found false: the
	// record is not there yet, so the name waits. Nil: nothing is opened.
	LeasePort OwnLeasePort
	// StatePath keeps the declarations and the revision floor (DN27). Empty keeps them in
	// memory only.
	StatePath string
	// Now is the clock for the record rules; nil uses time.Now.
	Now func() time.Time
}

// OwnLeasePort reads a lease's declared container port from its signed endpoint record.
type OwnLeasePort func(ctx context.Context, lease uint64) (port uint16, found bool, err error)

// OwnIntake serves POST /v2/ingress for own-domain declarations.
type OwnIntake struct {
	cfg     OwnIntakeConfig
	handler http.Handler

	// verified holds the names checked in this run: a name restored from the saved state
	// is not served until a check in this run has agreed on it.
	verified map[string]bool

	mu       sync.Mutex
	lookups  map[string][]time.Time // DN31: lookup starts per account, the last minute
	inflight chan struct{}          // DN31: lookups running now

	// reads bounds the requests that read the chain.
	reads readBudget
	// decideMu serializes the decision: the count of pairs, the open or replace of the name,
	// and the record of the floor happen as one step (DN35). Network lookups run outside it.
	decideMu sync.Mutex

	// headCache is the finalized head read last, reused for a short time by the pair route, so a
	// flood of signed pairs does not make one chain read each.
	headCache     pairHead
	pairLogSeen   map[logKey]time.Time // one line per lease and verb a minute, bounded
	pairLogWindow time.Time            // start of the current minute of refusal lines
	pairLogLines  int                  // refusal lines written in that minute
	// saveOff is set when the state file could not be read: a later save would overwrite the
	// good file, so saves stop until the next start (DN34).
	saveOff   bool
	revisions map[string]ownRev   // highest revision applied per (lease, full name)
	decls     map[string]ownDecl  // the recorded declaration per full name
	v1        map[uint64]ownV1Rec // the version 1 declaration per lease (pair mode)
	highest   uint64              // highest finalized block number decided at
}

// ownRev is the revision floor of one (lease, name): the revision, and the digest of the
// declaration it was taken with. The same revision with other content is refused (DN28).
type ownRev struct {
	Revision uint64 `json:"revision"`
	Digest   string `json:"digest"`  // the digest of the declaration the revision was taken with
	Lease    uint64 `json:"lease"`   // the lease the pair belongs to (DN32: cleared when it ends)
	Record   string `json:"record"`  // the record hash h, kept across a restart (DN32)
	Account  string `json:"account"` // the account the pair belongs to (the per-account bound)
	Port     uint16 `json:"port"`    // the declared container port; an own route opens only on it
	// Key is the key that signed it, hex. A floor a replaced key left does not refuse the key in force.
	// It is empty in a floor written before the key was kept, which then holds for every key.
	Key string `json:"key,omitempty"`
}

// holdsFor says whether the floor holds for a declaration signed by d's key.
func (r ownRev) holdsFor(d ownname.Declaration) bool {
	return r.Key == "" || r.Key == hex.EncodeToString(d.Key[:32])
}

// maxOwnPairsPerAccount bounds the pairs one account may hold in the floor.
const maxOwnPairsPerAccount = 64

// maxOwnPairsPerLease bounds the (lease, name) pairs one lease may hold in the floor (DN32).
const maxOwnPairsPerLease = 10

// ownDecl is one recorded declaration: what a sweep needs to check the name again.
type ownDecl struct {
	Name    string            `json:"name"`
	Lease   uint64            `json:"lease"`
	Account string            `json:"account"` // hex: the lease's account (the customer)
	Key     string            `json:"key"`     // hex: the Ed25519 half of the declared key
	H       string            `json:"h"`       // hex: the record hash (DN19)
	Expiry  uint64            `json:"expiry"`
	State   ownname.NameState `json:"state"`
	// KeyChanged is when the present key first stopped matching the declared key (DN40),
	// in unix seconds; zero when it matches.
	KeyChanged int64 `json:"key_changed,omitempty"`
}

// dkey is the key of one declaration: one entry per name and lease (DN36). Two leases may
// serve one name; each entry is checked and closed on its own.
func dkey(name string, lease uint64) string { return name + "\x00" + strconv.FormatUint(lease, 10) }

// hasEntryLocked reports whether any entry of name is still recorded. The caller holds mu.
func (in *OwnIntake) hasEntryLocked(name string) bool {
	for _, d := range in.decls {
		if d.Name == name {
			return true
		}
	}
	return false
}

// KeyChangeGrace is how long a name already open stays served after its account's present
// key changes, while its lease runs (DN40): the customer can sign again with the new key.
const KeyChangeGrace = 24 * time.Hour

// maxLookupsPerAccountMinute bounds the DNS lookups one account can start in a minute (DN31).
const maxLookupsPerAccountMinute = 6

// maxLookupsInFlight bounds the DNS lookups running at once (DN31).
const maxLookupsInFlight = 8

// sweepParallel bounds the entries the periodic check looks up at once (DN39).
const sweepParallel = 4

// lookupTimeout bounds one record lookup of the periodic check (DN39).
const lookupTimeout = 10 * time.Second

// ownStateFile is what is kept on disk: the floor and the declarations, together.
type ownStateFile struct {
	Revisions map[string]ownRev   `json:"revisions"`
	Decls     map[string]ownDecl  `json:"decls"`
	V1        map[uint64]ownV1Rec `json:"v1,omitempty"`
}

// ErrOwnIntakeConfig is returned for a config missing a dependency the intake needs.
var ErrOwnIntakeConfig = errors.New("own-domain intake needs a lease reader, a head reader and a name table")

// NewOwnIntake returns the own-domain intake. When cfg is not enabled the handler answers
// 404 for every request. A state file that cannot be read is set aside, and the intake
// starts empty without stopping (DN27).
func NewOwnIntake(cfg OwnIntakeConfig) (*OwnIntake, error) {
	if cfg.Leases == nil || cfg.Head == nil || cfg.Table == nil {
		return nil, ErrOwnIntakeConfig
	}
	// The pair needs the group's account: without it a lease of the group could carry an own name.
	if cfg.PairEnabled && cfg.GroupConsumer == ([32]byte{}) {
		return nil, ErrOwnIntakeConfig
	}
	in := &OwnIntake{cfg: cfg, revisions: map[string]ownRev{}, decls: map[string]ownDecl{},
		lookups: map[string][]time.Time{}, inflight: make(chan struct{}, maxLookupsInFlight)}
	in.v1 = map[uint64]ownV1Rec{}
	if cfg.StatePath != "" {
		in.load()
	}
	in.restore()
	in.reads.seed(in.v1, in.now())
	mux := http.NewServeMux()
	mux.HandleFunc("POST /v2/ingress", in.serve)
	mux.HandleFunc("POST /v2/status", in.status)
	if cfg.PairEnabled {
		mux.HandleFunc("POST /v2/pair", in.servePair)
	}
	in.handler = mux
	return in, nil
}

// LeaseEnded closes every own-domain name that the lease serves, in the same step. It must
// be called only when the finalized chain says the lease is over, or its pin or statement
// is lost (DN29). A route that is merely dropped does not end a lease's names.
func (in *OwnIntake) LeaseEnded(lease uint64) int {
	in.decideMu.Lock()
	defer in.decideMu.Unlock()
	in.mu.Lock()
	var gone []string
	for key, d := range in.decls {
		if d.Lease == lease {
			delete(in.decls, key)
			gone = append(gone, d.Name)
		}
	}
	for k, r := range in.revisions {
		if r.Lease == lease {
			delete(in.revisions, k) // DN32: an ended lease keeps no pairs
		}
	}
	delete(in.v1, lease) // an ended lease keeps no version 1 record either
	in.saveLocked()
	in.mu.Unlock()
	// DN36: the other leases of a name keep it. A name with no entry left is closed here, so it is
	// never served without its checks.
	in.mu.Lock()
	var closeNow []string
	for _, name := range gone {
		if !in.hasEntryLocked(name) {
			closeNow = append(closeNow, name)
		}
	}
	in.mu.Unlock()
	for _, name := range closeNow {
		in.cfg.Table.CloseName(name)
	}
	return in.cfg.Table.LeaseDown(lease, "the lease ended on the finalized chain")
}

// sameHolderState reports whether two holder states are the same.
func sameHolderState(a, b ownname.HolderState) bool {
	if a.Held != b.Held || a.Tenant != b.Tenant || len(a.Decls) != len(b.Decls) {
		return false
	}
	for i := range a.Decls {
		if a.Decls[i] != b.Decls[i] {
			return false
		}
	}
	return true
}

// restore opens again every name that was routed when the state was last saved (DN38): after a
// restart the table is empty, and without this the first to post would take a name that the
// loaded entry still holds.
func (in *OwnIntake) restore() {
	in.mu.Lock()
	defer in.mu.Unlock()
	for _, d := range in.decls {
		if d.State.Routed != "" && d.State.Routed == d.H {
			_ = in.cfg.Table.Open(d.Name, ownname.Entry{Tenant: d.Account, Lease: d.Lease, Declaration: d.H})
		}
	}
}

// takeLookup starts one DNS lookup for an account (DN31): at most maxLookupsPerAccountMinute
// in a minute per account, and at most maxLookupsInFlight at once. The caller releases the slot.
func (in *OwnIntake) takeLookup(account string) int {
	now := in.now()
	in.mu.Lock()
	recent := in.lookups[account][:0]
	for _, t := range in.lookups[account] {
		if now.Sub(t) < time.Minute {
			recent = append(recent, t)
		}
	}
	if len(recent) >= maxLookupsPerAccountMinute {
		in.lookups[account] = recent
		in.mu.Unlock()
		return http.StatusTooManyRequests
	}
	in.lookups[account] = append(recent, now)
	in.mu.Unlock()
	select {
	case in.inflight <- struct{}{}:
		return 0
	default:
		return http.StatusServiceUnavailable
	}
}

func (in *OwnIntake) releaseLookup() { <-in.inflight }

// Handler returns the HTTP handler. A disabled intake answers 404 for every request.
// Serve answers the own-domain intake on a loopback listener, with the same timeouts as the
// intake and a stop when ctx ends . A listener that is not loopback is refused.
func (in *OwnIntake) Serve(ctx context.Context, ln net.Listener) error {
	tcp, ok := ln.Addr().(*net.TCPAddr)
	if !ok || !tcp.IP.IsLoopback() {
		_ = ln.Close()
		return ErrIntakeNotLoopback
	}
	srv := &http.Server{
		Handler:           in.Handler(),
		ReadHeaderTimeout: intakeReadTimeout,
		ReadTimeout:       intakeReadTimeout,
		WriteTimeout:      intakeReqTimeout,
		IdleTimeout:       intakeIdleTimeout,
	}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	// One request a connection: an idle connection would keep a place that others wait for.
	srv.SetKeepAlivesEnabled(false)
	err := srv.Serve(limitConnections(ln, intakeMaxConns))
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func (in *OwnIntake) Handler() http.Handler {
	if !in.cfg.Enabled {
		return http.NotFoundHandler()
	}
	return in.handler
}

func (in *OwnIntake) now() time.Time {
	if in.cfg.Now != nil {
		return in.cfg.Now()
	}
	return time.Now()
}

func (in *OwnIntake) serve(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxOwnDeclarationBody))
	if err != nil {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	in.serveBody(w, r, body, nil)
}

// serveBody decides one version 2 declaration that is already read. v1Ok says that the same
// request carried a version 1 declaration for the lease, checked by the pair handler.
func (in *OwnIntake) serveBody(w http.ResponseWriter, r *http.Request, body []byte, pair *pairV1) {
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
	// The pair handler has taken this request from the same key's budget already.
	if pair == nil {
		if code := in.reads.take(d.Key, in.now()); code != 0 {
			w.WriteHeader(code)
			return
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), intakeReqTimeout)
	defer cancel()
	hash, number, err := in.cfg.Head(ctx)
	if err != nil || !in.advance(number) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if in.cfg.PairEnabled && pair == nil && d.Expiry > number && !in.holdsV1InForce(d.Lease, number, d.Port) {
		// Pair mode: a name opens only while a version 1 declaration in force, on this port, is held
		// for its lease. A withdrawal (an expiry at or below the head) needs none.
		w.WriteHeader(http.StatusAccepted)
		return
	}
	ctx = WithFinalizedHead(ctx, hash)
	account, code, why := in.leaseCheck(ctx, d, number)
	if code != 0 {
		if code == http.StatusConflict {
			in.logRefusal("own-domain declaration", d.Lease, why)
		}
		w.WriteHeader(code)
		return
	}
	in.reads.proved(d.Key, in.now())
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
		// The answer says what happened, so the tool keeps its entry unless the name is closed or was not held.
		switch in.withdraw(d, account, h, digest) {
		case withdrawClosed:
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte("withdrawn\n"))
		case withdrawRefused:
			w.WriteHeader(http.StatusConflict)
			_, _ = w.Write([]byte("the revision is below the name's floor: run again with a later revision\n"))
		default:
			w.WriteHeader(http.StatusAccepted)
			_, _ = w.Write([]byte("nothing held\n"))
		}
		return
	}
	if code, msg := in.portCheck(ctx, d); code != 0 {
		w.WriteHeader(code)
		if msg != "" {
			_, _ = w.Write([]byte(msg + "\n"))
		}
		return
	}
	if code := in.revisionCheck(d, digest, hex.EncodeToString(account[:])); code != 0 {
		if code == http.StatusConflict {
			in.logRefusal("own-domain declaration", d.Lease, "the revision is below the name's floor, or equal with another digest")
		}
		w.WriteHeader(code)
		return
	}
	if code := in.boundsCheck(d, account); code != 0 {
		w.WriteHeader(code)
		return
	}
	// CNAME refusal at the full name (ADR-082 Amendment 1). A lookup that did not answer is retried.
	if in.cfg.CNAMECheck == nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if in.cfg.RecordCheck == nil {
		w.WriteHeader(http.StatusAccepted) // no record check is wired: accepted, nothing opened
		return
	}
	accountHex := hex.EncodeToString(account[:])
	// DN31: every lookup this request makes, the CNAME round and the record round, takes one
	// slot of the account's budget, so replaying a valid declaration cannot make lookups without end.
	if code := in.takeLookup(accountHex); code != 0 {
		w.WriteHeader(code)
		return
	}
	cname, answered := in.cfg.CNAMECheck(ctx, d.FullName)
	if !answered || cname {
		in.releaseLookup()
		if !answered {
			w.WriteHeader(http.StatusServiceUnavailable)
		} else {
			in.logRefusal("own-domain declaration", d.Lease, "the name has a CNAME")
			w.WriteHeader(http.StatusConflict)
		}
		return
	}
	// One lookup judges the new record and, when another account holds the name, the old
	// record on the same answers (DN26).
	state := in.cfg.Table.StateOf(d.FullName)
	wants := [][32]byte{h}
	otherHolder := state.Held && state.Tenant != accountHex
	if otherHolder {
		// DN41: a move must see every record the old account holds to be absent.
		for _, dec := range state.Decls {
			raw, err := hex.DecodeString(dec)
			if err != nil || len(raw) != 32 {
				in.releaseLookup()
				in.logRefusal("own-domain declaration", d.Lease, "a stored declaration of the name is unreadable")
				w.WriteHeader(http.StatusConflict)
				return
			}
			var oldH [32]byte
			copy(oldH[:], raw)
			wants = append(wants, oldH)
		}
	}
	outs := in.cfg.RecordCheck(ctx, "_openinfra."+d.FullName, wants)
	in.releaseLookup()
	if len(outs) != len(wants) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if outs[0] != ownname.AgreedPresent {
		in.logWait("own-domain declaration", d.Lease, "the name's record is not on the resolvers yet")
		w.WriteHeader(http.StatusAccepted) // accepted, nothing opened yet
		_, _ = w.Write([]byte("waiting: the name's record is not on the resolvers yet; publish the string, then run again\n"))
		return
	}
	if otherHolder {
		for _, o := range outs[1:] {
			if o != ownname.AgreedAbsent {
				in.logRefusal("own-domain declaration", d.Lease, "an old record still agrees: the name is not free")
				w.WriteHeader(http.StatusConflict) // an old record still agrees: the name is not free
				return
			}
		}
	}
	in.decideMu.Lock()
	defer in.decideMu.Unlock()
	// The holder may have moved while the lookups ran: the check above is then void, and the
	// request is retried rather than decided on stale state (DN26, DN35).
	if now := in.cfg.Table.StateOf(d.FullName); !sameHolderState(now, state) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if code := in.revisionCheck(d, digest, accountHex); code != 0 {
		if code == http.StatusConflict {
			in.logRefusal("own-domain declaration", d.Lease, "the revision is below the name's floor, or equal with another digest")
		}
		w.WriteHeader(code)
		return
	}
	if code := in.boundsCheck(d, account); code != 0 {
		w.WriteHeader(code)
		return
	}
	// The checks under the decision lock use the highest head known, not the head this request
	// read: a head that moved during the lookups must not let a name run past its end.
	in.mu.Lock()
	head := in.highest
	in.mu.Unlock()
	if head < number {
		head = number
	}
	if d.Expiry <= head {
		w.WriteHeader(http.StatusAccepted) // the name's end has passed the head: not served
		return
	}
	if in.cfg.PairEnabled && pair == nil && !in.holdsV1InForce(d.Lease, head, d.Port) {
		// A version 2 alone is checked again under the decision lock: a version 1 withdrawal that
		// arrived since the check above must not leave a name open.
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if pair != nil {
		// The version 1 floor is checked again here, under the decision lock, so a pair that
		// started earlier cannot overtake a newer one.
		if code, reason := in.v1Fits(pair.d, pair.digest); code != 0 {
			in.logPairRefusal(d.Lease, reason)
			w.WriteHeader(code)
			return
		}
	}
	entry := ownname.Entry{Tenant: accountHex, Lease: d.Lease, Declaration: hex.EncodeToString(h[:])}
	switch {
	case state.Held && !otherHolder:
		// The same account: a renewal, a second lease, or a new record beside the old one. Never cuts (DN41).
		err = in.cfg.Table.Open(d.FullName, entry)
	case state.Held:
		// A move: the new account's proof replaces every record of the old one (DN41).
		err = in.cfg.Table.Replace(d.FullName, state, entry)
	default:
		err = in.cfg.Table.Replace(d.FullName, ownname.HolderState{}, entry)
	}
	if err == nil {
		in.markVerified(d.FullName, d.Lease)
		if pair != nil {
			in.putV1(pair.d, pair.digest)
		}
	}
	if err == nil && otherHolder {
		// DN44, DN45: a move drops every entry of the old account for this name, so none of its
		// records is checked, saved or restored after this point.
		in.mu.Lock()
		for k, dd := range in.decls {
			if dd.Name == d.FullName && dd.Account != accountHex {
				delete(in.decls, k)
			}
		}
		in.saveLocked()
		in.mu.Unlock()
	}
	if err != nil {
		switch {
		case errors.Is(err, ownname.ErrTableFull), errors.Is(err, ownname.ErrLeaseFull), errors.Is(err, ownname.ErrRecordLimit):
			w.WriteHeader(http.StatusServiceUnavailable)
		default:
			in.logRefusal("own-domain declaration", d.Lease, "the name table refused the declaration: "+err.Error())
			w.WriteHeader(http.StatusConflict)
		}
		return
	}
	in.record(d, account, h, digest, in.now())
	w.WriteHeader(http.StatusNoContent)
}

// portCheck compares the declared port with the container port of the lease's signed record.
// A record that is not there yet makes the name wait (202, nothing opened). A version 1 record
// has no container port and refuses the name, as does a different port.
func (in *OwnIntake) portCheck(ctx context.Context, d ownname.Declaration) (int, string) {
	if in.cfg.LeasePort == nil {
		return http.StatusAccepted, "" // nothing is opened without a port source
	}
	port, found, err := in.cfg.LeasePort(ctx, d.Lease)
	switch {
	case err != nil:
		return http.StatusServiceUnavailable, ""
	case !found:
		in.logWait("own-domain declaration", d.Lease, "its endpoint record is not verifiable yet, so the name waits")
		return http.StatusAccepted, "waiting: the lease's endpoint record is not verifiable yet; the Agent publishes it, then run again"
	case port == 0:
		return http.StatusUnprocessableEntity, "the lease record declares no container port (version 1)"
	case port != d.Port:
		return http.StatusUnprocessableEntity, "the declared port differs from the lease record's container port"
	}
	return 0, ""
}

// leaseCheck returns the lease's account and zero, or a status code to refuse with. The
// declaration's Ed25519 half must be the account's present key at the finalized head (DN30).
func (in *OwnIntake) leaseCheck(ctx context.Context, d ownname.Declaration, number uint64) ([32]byte, int, string) {
	if d.Genesis != in.cfg.OwnGenesis || d.Gateway != in.cfg.Gateway {
		return [32]byte{}, http.StatusConflict, "the declaration is for another chain or gateway"
	}
	facts, found, err := in.cfg.Leases.LeaseFacts(ctx, d.Lease)
	switch {
	case err != nil:
		return [32]byte{}, http.StatusServiceUnavailable, ""
	case !found:
		return [32]byte{}, http.StatusConflict, "the lease is not in the finalized state the gateway reads"
	case !facts.Active:
		return [32]byte{}, http.StatusConflict, "the lease is not active at the gateway's finalized head"
	case d.Expiry > number+MaxOwnDeclarationLifetime:
		return [32]byte{}, http.StatusConflict, "the expiry is further ahead than the lifetime allows"
	case in.cfg.PresentKey == nil:
		return [32]byte{}, http.StatusServiceUnavailable, ""
	}
	present, err := in.cfg.PresentKey(ctx, facts.Consumer)
	switch {
	case err != nil:
		return [32]byte{}, http.StatusServiceUnavailable, ""
	case !bytes.Equal(d.Key[:32], present[:]):
		return [32]byte{}, http.StatusConflict, "the declared key is not the account's present key"
	}
	return facts.Consumer, 0, ""
}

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

// revisionCheck refuses a revision below the floor, and an equal revision with other
// content (DN28). A new pair past the bound is refused (DN31).
func (in *OwnIntake) revisionCheck(d ownname.Declaration, digest, account string) int {
	in.mu.Lock()
	defer in.mu.Unlock()
	cur, ok := in.revisions[revKey(d.Lease, d.FullName)]
	perLease, perAccount := 0, 0
	for _, r := range in.revisions {
		if r.Lease == d.Lease {
			perLease++
		}
		if r.Account == account {
			perAccount++
		}
	}
	switch {
	case !ok && len(in.revisions) >= maxOwnRevisions:
		return http.StatusServiceUnavailable
	case !ok && perLease >= maxOwnPairsPerLease:
		return http.StatusServiceUnavailable
	case !ok && perAccount >= maxOwnPairsPerAccount:
		return http.StatusServiceUnavailable
	case ok && cur.holdsFor(d) && d.Revision < cur.Revision:
		return http.StatusConflict
	case ok && cur.holdsFor(d) && d.Revision == cur.Revision && cur.Digest != digest:
		return http.StatusConflict
	}
	return 0
}

// sameOwnDecl says whether two recorded declarations of one lease are the same one: the record
// hash and the expiry (a renewal keeps the hash of its record, so the hash alone is not enough).
func sameOwnDecl(a, b ownDecl) bool {
	return a.H == b.H && a.Expiry == b.Expiry
}

// markVerified records that a check in this run agreed on the name on a lease.
func (in *OwnIntake) markVerified(name string, lease uint64) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if in.verified == nil {
		in.verified = map[string]bool{}
	}
	in.verified[dkey(name, lease)] = true
}

// Verified reports whether a check in this run agreed on the name on the lease.
func (in *OwnIntake) Verified(name string, lease uint64) bool {
	in.mu.Lock()
	defer in.mu.Unlock()
	return in.verified[dkey(name, lease)]
}

// boundsCheck refuses a new declaration past the pending bounds (DN31): in total and per account.
// A refusal is 429 with the bound named in the log: the caller is told the limit is reached, not
// that the service is down, so a customer over its share can see why.
func (in *OwnIntake) boundsCheck(d ownname.Declaration, account [32]byte) int {
	in.mu.Lock()
	defer in.mu.Unlock()
	if _, ok := in.decls[dkey(d.FullName, d.Lease)]; ok {
		return 0
	}
	if len(in.decls) >= maxOwnDecls {
		log.Printf("gateway: own-domain declaration refused: the gateway holds its maximum of %d names", maxOwnDecls)
		return http.StatusTooManyRequests
	}
	mine := 0
	acc := hex.EncodeToString(account[:])
	for _, x := range in.decls {
		if x.Account == acc {
			mine++
		}
	}
	if mine >= maxOwnDeclsPerAccount {
		log.Printf("gateway: own-domain declaration refused: this account holds its share of %d names", maxOwnDeclsPerAccount)
		return http.StatusTooManyRequests
	}
	// DN31: at most maxOwnDeclsPerName leases per name and ownname.MaxNamesPerLease names per lease.
	// The name bound counts this account's own entries only; another account's closed or
	// pending entries for the same name must not stop a move.
	perName, perLease := 0, 0
	for _, x := range in.decls {
		if x.Name == d.FullName && x.Account == acc {
			perName++
		}
		if x.Lease == d.Lease {
			perLease++
		}
	}
	if perName >= maxOwnDeclsPerName || perLease >= ownname.MaxNamesPerLease {
		log.Printf("gateway: own-domain declaration refused on lease %d: its name or lease bound is reached", d.Lease)
		return http.StatusTooManyRequests
	}
	return 0
}

// withdrawal is the outcome of an expired declaration.
type withdrawal int

const (
	// withdrawNothing: no declaration of this account holds the name through this lease.
	withdrawNothing withdrawal = iota
	// withdrawClosed: the name is closed for this lease and the revision is recorded.
	withdrawClosed
	// withdrawRefused: the revision is below the name's floor (or equal with another digest), so nothing
	// is closed. A later revision is needed.
	withdrawRefused
)

// withdraw is an expired declaration newer than the floor (DN28): it records the revision,
// forgets the declaration and closes the name, if this account holds it through this lease. It says
// what happened, so the caller can answer the tool: a withdrawal that was refused must not look done.
func (in *OwnIntake) withdraw(d ownname.Declaration, account [32]byte, h [32]byte, digest string) withdrawal {
	acc, rec := hex.EncodeToString(account[:]), hex.EncodeToString(h[:])
	in.mu.Lock()
	cur, known := in.revisions[revKey(d.Lease, d.FullName)]
	kept, keptHere := in.decls[dkey(d.FullName, d.Lease)]
	in.mu.Unlock()
	// DN32: a withdrawal writes only about a pair that is already known with this record,
	// or a name this account holds through this lease. DN33: it removes this lease from the
	// name and no other lease.
	knownSame := known && cur.Record == rec
	// The stored declaration of this name and lease, of this account, counts too: after a restart the
	// table is empty until the names are checked again, and the record may then hash differently.
	keptSame := keptHere && kept.Account == acc
	// DN47: the record may have been declared with the old key; the lease's account still holds it.
	if !knownSame && !keptSame && !in.cfg.Table.HoldsLease(d.FullName, acc, d.Lease) {
		return withdrawNothing
	}
	in.decideMu.Lock()
	defer in.decideMu.Unlock()
	if in.revisionCheck(d, digest, acc) != 0 {
		return withdrawRefused
	}
	in.cfg.Table.RemoveLease(d.FullName, d.Lease)
	in.mu.Lock()
	delete(in.decls, dkey(d.FullName, d.Lease)) // only this lease's entry: another lease keeps the name (DN36)
	in.mu.Unlock()
	in.recordFloor(d, digest, rec, acc)
	return withdrawClosed
}

// record keeps the revision floor and the declaration, and saves both. The name was just
// opened on an agreed present record, so its state starts routed on h.
func (in *OwnIntake) record(d ownname.Declaration, account [32]byte, h [32]byte, digest string, now time.Time) {
	in.mu.Lock()
	defer in.mu.Unlock()
	in.revisions[revKey(d.Lease, d.FullName)] = ownRev{Revision: d.Revision, Digest: digest, Lease: d.Lease, Record: hex.EncodeToString(h[:]), Account: hex.EncodeToString(account[:]), Port: d.Port, Key: hex.EncodeToString(d.Key[:32])}
	next := ownname.DecideName(ownname.NameState{}, now, []ownname.Decl{{ID: hex.EncodeToString(h[:]), Outcome: ownname.AgreedPresent}})
	in.decls[dkey(d.FullName, d.Lease)] = ownDecl{
		Name:    d.FullName,
		Lease:   d.Lease,
		Account: hex.EncodeToString(account[:]),
		Key:     hex.EncodeToString(d.Key[:32]),
		H:       hex.EncodeToString(h[:]),
		Expiry:  d.Expiry,
		State:   next,
	}
	in.saveLocked()
}

// recordFloor raises the floor for a pair and saves it. It never lowers it (DN34): the
// highest revision stays under the lock, whatever order two requests arrive in.
func (in *OwnIntake) recordFloor(d ownname.Declaration, digest, record, account string) {
	in.mu.Lock()
	defer in.mu.Unlock()
	k := revKey(d.Lease, d.FullName)
	if cur, ok := in.revisions[k]; ok && cur.holdsFor(d) && cur.Revision > d.Revision {
		return
	}
	in.revisions[k] = ownRev{Revision: d.Revision, Digest: digest, Lease: d.Lease, Record: record, Account: account, Key: hex.EncodeToString(d.Key[:32])}
	in.saveLocked()
}

// Sweep checks every recorded declaration again (DN27). It alone opens and closes names
// from the record check, through DecideName, so the one-hour grace holds across restarts.
// A lookup that did not answer changes nothing.
func (in *OwnIntake) Sweep(ctx context.Context) {
	hash, number, err := in.cfg.Head(ctx)
	if err != nil || !in.advance(number) {
		return
	}
	ctx = WithFinalizedHead(ctx, hash)
	in.mu.Lock()
	keys := make([]string, 0, len(in.decls))
	leases := map[uint64]bool{}
	for k, d := range in.decls {
		keys = append(keys, k)
		leases[d.Lease] = true
	}
	// A version 1 record with no name left is checked too, so its lease's end frees it.
	for l := range in.v1 {
		leases[l] = true
	}
	in.mu.Unlock()
	sort.Strings(keys)
	// A lease the finalized chain clearly says is over ends its names and its route. An
	// unreadable or unknown lease closes nothing here.
	ids := make([]uint64, 0, len(leases))
	for l := range leases {
		ids = append(ids, l)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	for _, lease := range ids {
		facts, found, err := in.cfg.Leases.LeaseFacts(ctx, lease)
		if err != nil || !found || !facts.Over {
			continue
		}
		if in.cfg.LeaseOver != nil {
			in.cfg.LeaseOver(lease)
		} else {
			in.LeaseEnded(lease)
		}
	}
	// DN39: entries are checked a few at a time, so one slow resolver does not hold the others.
	var wg sync.WaitGroup
	slots := make(chan struct{}, sweepParallel)
	for _, k := range keys {
		wg.Add(1)
		slots <- struct{}{}
		go func(k string) {
			defer wg.Done()
			defer func() { <-slots }()
			in.sweepOne(ctx, k, number)
		}(k)
	}
	wg.Wait()
}

func (in *OwnIntake) sweepOne(ctx context.Context, key string, number uint64) {
	in.mu.Lock()
	d, ok := in.decls[key]
	in.mu.Unlock()
	if !ok {
		return
	}
	name := d.Name
	end := func() {
		// DN37: end only the entry that was read, under the decision lock, so a withdrawal or
		// hand-over that came in during the lookup is not undone. DN36: only this lease's entry
		// goes; the name is closed only when no entry of it is left.
		in.decideMu.Lock()
		defer in.decideMu.Unlock()
		in.mu.Lock()
		cur, ok := in.decls[key]
		if !ok || !sameOwnDecl(cur, d) {
			in.mu.Unlock()
			return
		}
		delete(in.decls, key)
		in.saveLocked()
		in.mu.Unlock()
		// Only this record of this lease goes; the name's other records keep serving (DN41).
		in.cfg.Table.RemoveEntry(name, d.H, d.Lease)
	}
	if d.Expiry <= number {
		end()
		return
	}
	facts, found, err := in.cfg.Leases.LeaseFacts(ctx, d.Lease)
	if err != nil {
		return // unknown: nothing changes
	}
	if !found || !facts.Active || hex.EncodeToString(facts.Consumer[:]) != d.Account {
		end()
		return
	}
	if in.cfg.PresentKey == nil {
		return
	}
	present, err := in.cfg.PresentKey(ctx, facts.Consumer)
	if err != nil {
		return
	}
	if hex.EncodeToString(present[:]) != d.Key {
		// DN30 and DN40: the declared key is no longer the account's present key. The name stays
		// served for KeyChangeGrace from the first sight of the change, while the lease runs.
		now := in.now().Unix()
		since := now
		in.mu.Lock()
		if cur, ok := in.decls[key]; ok && cur.H == d.H {
			if cur.KeyChanged == 0 {
				cur.KeyChanged = now
				in.decls[key] = cur
				in.saveLocked()
			}
			since = cur.KeyChanged
		}
		in.mu.Unlock()
		if now-since >= int64(KeyChangeGrace.Seconds()) {
			end()
			return
		}
		// DN46: during the grace the name keeps its record check: an absent string still closes it.
	} else {
		in.mu.Lock()
		if cur, ok := in.decls[key]; ok && cur.H == d.H && cur.KeyChanged != 0 {
			cur.KeyChanged = 0
			in.decls[key] = cur
			in.saveLocked()
		}
		in.mu.Unlock()
	}
	raw, err := hex.DecodeString(d.H)
	if err != nil || len(raw) != 32 {
		end()
		return
	}
	var h [32]byte
	copy(h[:], raw)
	if in.cfg.RecordCheck == nil {
		return // DN39: nothing is checked, so nothing changes; a nil call would stop the process
	}
	lctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	outs := in.cfg.RecordCheck(lctx, "_openinfra."+name, [][32]byte{h})
	cancel()
	if len(outs) != 1 {
		return
	}
	in.decideMu.Lock()
	defer in.decideMu.Unlock()
	in.mu.Lock()
	cur, still := in.decls[key]
	in.mu.Unlock()
	if !still {
		return // the lease ended while the lookup ran: nothing is opened (DN29)
	}
	if !sameOwnDecl(cur, d) {
		return // DN37: a newer declaration of this lease replaced the one looked up; its own sweep decides
	}
	next := ownname.DecideName(cur.State, in.now(), []ownname.Decl{{ID: d.H, Outcome: outs[0]}})
	switch next.Routed {
	case "":
		in.cfg.Table.RemoveEntry(name, d.H, d.Lease) // this record alone (DN41)
	case d.H:
		_ = in.cfg.Table.Open(name, ownname.Entry{Tenant: d.Account, Lease: d.Lease, Declaration: d.H})
		// Only an agreed record verifies the name; an unknown or absent check keeps it
		// routed through the grace alone, and it is not verified by this run.
		if outs[0] == ownname.AgreedPresent {
			in.markVerified(name, d.Lease)
		}
	}
	in.mu.Lock()
	if cur, ok := in.decls[key]; ok && cur.H == d.H {
		cur.State = next
		in.decls[key] = cur
		in.saveLocked()
	}
	in.mu.Unlock()
}

// Run sweeps every SweepInterval until ctx ends.
func (in *OwnIntake) Run(ctx context.Context) {
	t := time.NewTicker(SweepInterval)
	defer t.Stop()
	in.Sweep(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			in.Sweep(ctx)
		}
	}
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

// saveLocked writes the state atomically. Callers hold in.mu. A failed write is not fatal:
// the state is then only in memory until the next write.
func (in *OwnIntake) saveLocked() {
	if in.cfg.StatePath == "" || in.saveOff {
		return
	}
	b, err := json.Marshal(ownStateFile{Revisions: in.revisions, Decls: in.decls, V1: in.v1})
	if err != nil {
		log.Printf("gateway: own-domain state not saved: %v", err)
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(in.cfg.StatePath), ".ownstate-*")
	if err != nil {
		log.Printf("gateway: own-domain state not saved: %v", err)
		return
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		log.Printf("gateway: own-domain state not saved: %v", err)
		_ = tmp.Close()
		return
	}
	if err := writeAndSync(tmp, b); err != nil {
		log.Printf("gateway: own-domain state not saved: %v", err)
		return
	}
	if err := os.Rename(tmp.Name(), in.cfg.StatePath); err != nil {
		log.Printf("gateway: own-domain state not saved: %v", err)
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

// load reads the state. A file that cannot be read is set aside (renamed) and the intake
// starts empty (DN27): the gateway does not stop. Names come back only after a sweep has
// checked their records again.
func (in *OwnIntake) load() {
	b, err := os.ReadFile(in.cfg.StatePath)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		// A read error (EMFILE, EIO) is not a malformed file: nothing is set aside, and saves
		// stop, so the next save cannot overwrite the file that was not read (DN34).
		log.Printf("gateway: own-domain state not read, saves are off until the next start: %v", err)
		in.saveOff = true
		return
	}
	var st ownStateFile
	if err := json.NewDecoder(bytes.NewReader(b)).Decode(&st); err != nil {
		log.Printf("gateway: own-domain state is malformed, set aside: %v", err)
		_ = os.Rename(in.cfg.StatePath, in.cfg.StatePath+".unreadable")
		return
	}
	if st.Revisions != nil {
		in.revisions = st.Revisions
	}
	if st.V1 != nil {
		in.v1 = st.V1
	}
	if st.Decls != nil {
		// A state saved before one entry per lease is keyed by name: each entry is re-keyed (DN36).
		in.decls = make(map[string]ownDecl, len(st.Decls))
		for k, d := range st.Decls {
			if d.Name == "" {
				d.Name = k
			}
			if !strings.Contains(k, "\x00") {
				k = dkey(d.Name, d.Lease)
			}
			in.decls[k] = d
		}
	}
}

// OwnDeclaration returns the declaration digest and the declared container port of an open
// name on a lease. The own-domain route opens with these: the opening names the digest of the
// declaration the tenant signed, and the port must be the lease record's container port.
// The expiry is the block at which the declaration ends: the route is closed from that block.
func (in *OwnIntake) OwnDeclaration(name string, lease uint64) (digest [32]byte, port uint16, expiry uint64, ok bool) {
	in.mu.Lock()
	defer in.mu.Unlock()
	dc, ok := in.decls[dkey(name, lease)]
	if !ok {
		return [32]byte{}, 0, 0, false
	}
	if !in.verified[dkey(name, lease)] {
		return [32]byte{}, 0, 0, false // restored from the saved state, not checked in this run
	}
	r, ok := in.revisions[revKey(lease, name)]
	if !ok {
		return [32]byte{}, 0, 0, false
	}
	raw, err := hex.DecodeString(r.Digest)
	if err != nil || len(raw) != 32 {
		return [32]byte{}, 0, 0, false
	}
	copy(digest[:], raw)
	if in.cfg.PairEnabled {
		// Pair mode: the opening names the version 1 digest held for the lease, and the name ends
		// with the earlier of its two declarations.
		v1, held := in.v1[lease]
		if !held {
			return [32]byte{}, 0, 0, false
		}
		vr, err := hex.DecodeString(v1.Digest)
		if err != nil || len(vr) != 32 {
			return [32]byte{}, 0, 0, false
		}
		copy(digest[:], vr)
		expiry := dc.Expiry
		if v1.Expiry < expiry {
			expiry = v1.Expiry
		}
		return digest, r.Port, expiry, true
	}
	return digest, r.Port, dc.Expiry, true
}

// OwnAccount returns the customer whose declaration put a name on a lease.
func (in *OwnIntake) OwnAccount(name string, lease uint64) ([32]byte, bool) {
	in.mu.Lock()
	defer in.mu.Unlock()
	raw, err := hex.DecodeString(in.decls[dkey(name, lease)].Account)
	if err != nil || len(raw) != 32 {
		return [32]byte{}, false
	}
	return [32]byte(raw), true
}

// PreviousDigest returns the digest a renewal replaced on a lease, with its expiry block, while
// that declaration is still valid. It exists only in pair mode, where version 1 records are kept.
// The listener dials once more with it when the Agent refuses the present digest.
func (in *OwnIntake) PreviousDigest(name string, lease uint64) (digest [32]byte, expiry uint64, ok bool) {
	in.mu.Lock()
	defer in.mu.Unlock()
	if !in.cfg.PairEnabled || !in.verified[dkey(name, lease)] {
		return [32]byte{}, 0, false
	}
	v1, held := in.v1[lease]
	if !held || v1.Prev == "" {
		return [32]byte{}, 0, false
	}
	raw, err := hex.DecodeString(v1.Prev)
	if err != nil || len(raw) != 32 {
		return [32]byte{}, 0, false
	}
	copy(digest[:], raw)
	return digest, v1.PrevExpiry, true
}
