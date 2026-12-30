package tenantobjects

// Where a node is may change. ADR-068 Amendment 3 lets a provider sign its
// address; this is what a tenant does with that: it follows a holder that moved,
// and asks the nodes it knows nothing of whether they would take its objects.

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"fmt"
	mathrand "math/rand/v2"
	"slices"
	"sync"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/openinfra/network/internal/storagedirectory"
)

// Locator says where the newest storage record of an account puts its node.
// storagedirectory.Directory is one.
type Locator interface {
	Locate(ctx context.Context, account [32]byte) (hostPort string, signedAt uint64, err error)
}

// Move is a holder recorded at a new address.
type Move struct {
	From, To string
	// Unmoved and Moved are the digests of the objects the index names, before
	// and after: what Publication compares.
	Unmoved, Moved []byte
}

const (
	// followTimeout bounds one look at a new address.
	followTimeout = 30 * time.Second
	// unansweredFor is how long an address that did not answer for an account
	// is not tried again for it: a record lasts no longer.
	unansweredFor = 24 * time.Hour
	// silentPerPass bounds the looks at one address that come to nothing in one
	// pass, whatever accounts name it: a provider can sign anyone's address.
	// A process that repairs without passes starts over after silentFor.
	silentPerPass = 8
	silentFor     = time.Hour
)

// look is one account's node looked for at one address.
type look struct {
	account [32]byte
	target  string
}

// looks remembers the looks that came to nothing. It is per account: a
// provider signs what address it likes, and its failure there says nothing of
// the node that another account has at it.
type looks struct {
	mu     sync.Mutex
	until  map[look]time.Time
	inPass map[string]silences
}

// silences are the looks at one address that came to nothing, since the first.
type silences struct {
	count int
	since time.Time
}

func newLooks() *looks {
	return &looks{until: map[look]time.Time{}, inPass: map[string]silences{}}
}

// refuse says why a look is not to be made, or nil.
func (l *looks) refuse(at look, now time.Time) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Before(l.until[at]) {
		return fmt.Errorf("%s did not answer before and is not tried again yet", at.target)
	}
	if s := l.inPass[at.target]; s.count >= silentPerPass && now.Sub(s.since) < silentFor {
		return fmt.Errorf("%s did not answer too often", at.target)
	}
	return nil
}

func (l *looks) failed(at look, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.until[at] = now.Add(unansweredFor)
	s := l.inPass[at.target]
	if s.count == 0 || now.Sub(s.since) >= silentFor {
		s = silences{since: now}
	}
	s.count++
	l.inPass[at.target] = s
}

func (l *looks) newPass() {
	l.mu.Lock()
	defer l.mu.Unlock()
	clear(l.inPass)
}

// silent reports an error that says nothing came back from the address.
func silent(err error) bool {
	code := status.Code(err)
	return code == codes.Unavailable || code == codes.DeadlineExceeded
}

// follow looks for a holder of the object name that did not answer. It returns
// nil if no newer record puts it elsewhere. The index takes the new address only
// once the node there has proved it has the account's key, in the TLS
// handshake, and still holds the object's blob.
func (s *Store) follow(ctx context.Context, name string, id Hash, size uint64, holder string) (*Move, error) {
	from, err := ParseNodeAddress(holder)
	if err != nil {
		return nil, err
	}
	hostPort, signedAt, err := s.locator.Locate(ctx, from.Account)
	if errors.Is(err, storagedirectory.ErrNoRecord) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("look up the node: %w", err)
	}
	loaded, err := s.load()
	if err != nil {
		return nil, err
	}
	// A record that is not newer than the one the address came from does not
	// replace it.
	if hostPort == from.HostPort || signedAt <= loaded.RecordDates[holder] {
		return nil, nil
	}
	to := NodeAddress{Account: from.Account, HostPort: hostPort}
	if err := s.prove(ctx, to, id, size); err != nil {
		return nil, fmt.Errorf("its record names %s: %w", hostPort, err)
	}
	return s.recordMove(ctx, name, id, holder, to.String(), signedAt)
}

// prove asks the node at an address from a record for one random leaf of a blob
// it should hold.
func (s *Store) prove(ctx context.Context, to NodeAddress, id Hash, size uint64) error {
	ctx, cancel := context.WithTimeout(ctx, followTimeout)
	defer cancel()
	target, err := storagedirectory.Resolve(ctx, to.HostPort, s.dialer.allowPrivate)
	if err != nil {
		return err
	}
	at := look{to.Account, target}
	if err := s.looks.refuse(at, time.Now()); err != nil {
		return err
	}
	key, err := s.dialer.keys.NodeKey(ctx, to.Account)
	if err != nil {
		return err
	}
	n, err := s.dialer.connect(to, target, pinnedTLSConfig(s.dialer.certificate, key))
	if err != nil {
		return err
	}
	defer n.close()
	count := (blobSize(size) + LeafSize - 1) / LeafSize
	err = n.challenge(ctx, id, mathrand.Uint64N(count), count)
	if silent(err) {
		s.looks.failed(at, time.Now())
	}
	return err
}

// recordMove writes a holder's new address in the object's entry. A move is this
// command's change and not the tenant's: an index that had nothing to publish
// still has nothing, and one that had keeps it.
func (s *Store) recordMove(ctx context.Context, name string, id Hash, from, to string, signedAt uint64) (*Move, error) {
	unlock, err := waitForIndex(ctx, s.indexPath, indexWait)
	if err != nil {
		return nil, err
	}
	defer unlock()
	loaded, err := s.load()
	if err != nil {
		return nil, err
	}
	e, ok := loaded.Objects[name]
	// The object must still have, at from, the blob the new node proved.
	at := -1
	if ok && e.wellFormed() {
		for i, holder := range e.Holders {
			if e.blobID(i) == id && (holder == from || at < 0 && !e.perHolder()) {
				at = i
			}
		}
	}
	if at < 0 {
		return nil, ErrNoSuchObject
	}
	if err := checkEntry(s.root, name, e); err != nil {
		return nil, err
	}
	move := &Move{From: from, To: to, Unmoved: digestOf(loaded.Objects)}
	if e.Holders[at] != from {
		return nil, nil
	}
	if e.perHolder() {
		// One account holds one copy, so to is not already a holder.
		e.Holders = slices.Clone(e.Holders)
		e.Holders[at] = to
	} else {
		holders := make([]string, 0, len(e.Holders))
		for _, holder := range e.Holders {
			if holder == from {
				holder = to
			}
			if !slices.Contains(holders, holder) {
				holders = append(holders, holder)
			}
		}
		e.Holders = holders
	}
	loaded.Objects[name] = e
	move.Moved = digestOf(loaded.Objects)
	if loaded.RecordDates == nil {
		loaded.RecordDates = map[string]uint64{}
	}
	loaded.RecordDates[to] = signedAt
	s.dialer.guard(to)
	loaded.carry(move.Unmoved, move.Moved)
	if err := s.save(&loaded); err != nil {
		return nil, err
	}
	return move, nil
}

// carry moves what was recorded as published, or submitted, from one digest to
// another: a move changes neither into something to publish nor out of it.
func (i *index) carry(from, to []byte) {
	if i.Bucket == nil {
		return
	}
	if bytes.Equal(i.Bucket.Digest, from) {
		i.Bucket.Digest = to
	}
	for n := range i.Bucket.Pending {
		if bytes.Equal(i.Bucket.Pending[n].Digest, from) {
			i.Bucket.Pending[n].Digest = to
		}
	}
}

// Invitation is what a node said when asked whether it takes this tenant.
type Invitation struct {
	// Account is the one of the accounts asked about whose key the node holds.
	Account [32]byte
	// Err is nil for a node that takes the tenant's storage key.
	Err error
}

// ErrNotListed is a node that does not list the tenant's storage key.
var ErrNotListed = errors.New("tenantobjects: the node does not take this storage key")

// Ask contacts target, an address already checked, once, for every account that
// names it, and reports which of them it is and whether it serves this tenant.
// It asks for a blob that nobody has, so a node that serves the tenant says it
// has none.
func (s *Store) Ask(ctx context.Context, target string, accounts [][32]byte) Invitation {
	var answer Invitation
	if s.dialer == nil {
		answer.Err = errors.New("tenantobjects: asking a node needs the storage key")
		return answer
	}
	keys := map[[32]byte][32]byte{}
	for _, account := range accounts {
		key, err := s.dialer.keys.NodeKey(ctx, account)
		if err != nil {
			answer.Err = err
			continue
		}
		keys[key] = account
	}
	if len(keys) == 0 {
		return answer
	}
	var held [32]byte
	config := pinnedTLSConfig(s.dialer.certificate, [32]byte{})
	config.VerifyConnection = func(state tls.ConnectionState) error {
		for key, account := range keys {
			if pinnedTLSConfig(s.dialer.certificate, key).VerifyConnection(state) == nil {
				held = account
				return nil
			}
		}
		return errors.New("the node does not hold the registered key of a provider that names it")
	}
	n, err := s.dialer.connect(NodeAddress{HostPort: target}, target, config)
	if err != nil {
		return Invitation{Err: err}
	}
	defer n.close()
	var nobody Hash
	if _, err := rand.Read(nobody[:]); err != nil {
		return Invitation{Err: err}
	}
	err = n.challenge(ctx, nobody, 0, 1)
	switch status.Code(err) {
	case codes.NotFound:
		return Invitation{Account: held}
	case codes.PermissionDenied:
		return Invitation{Account: held, Err: ErrNotListed}
	}
	if err == nil {
		err = errors.New("tenantobjects: the node serves a blob nobody stored")
	}
	return Invitation{Account: held, Err: err}
}
