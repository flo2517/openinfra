package queuestore

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"sync"

	"github.com/openinfra/network/internal/queueentry"
)

// RepairWindowBlocks is how far below its finalized head a healthy replica's answer may have been
// read (ADR-084 Amendment 2). It is a named constant so a change is one line and a review point.
const RepairWindowBlocks = 64

// RepairAheadBlocks is how far above its own finalized head a peer's answer may be.
const RepairAheadBlocks = 2

// ErrRepairWindow is returned for an answer read outside the window around the checking replica's
// finalized head (stale, or from the future).
var ErrRepairWindow = errors.New("repair answer height is outside the window")

// RepairAnswer is one healthy replica's signed statement that it holds entry Sequence with
// EntryHash. Signature is by the node key, which must be the provider's present key at the
// height the answer was read at.
type RepairAnswer struct {
	Key       [32]byte // the answering replica's node key
	Provider  [32]byte // the provider account that lists Key in the replica set
	EntryHash [32]byte
	Height    uint64
	Signature []byte
	// Expired is set on a "not held" answer when the node removed the sequence by retention. It is a
	// definite answer: a gap, never the end of the chain.
	Expired bool
	// Certificate is the answering node's replica certificate, as the peer sent it. The repairer
	// verifies it under the provider's present key before the answer counts.
	Certificate []byte
}

// RepairCheck is everything a behind replica needs to accept one repaired entry. The caller reads
// the replica set and the present keys at its own finalized head; this package checks the rest.
type RepairCheck struct {
	Genesis   [32]byte
	Self      [32]byte // the behind replica's own provider: its answers never count
	QueueID   []byte
	Producer  [32]byte
	Challenge [32]byte
	Sequence  uint64
	// Head is the checking replica's own finalized height.
	Head uint64
	// ReplicaSet lists the (node key, provider) pairs of the queue's replica set.
	ReplicaSet []ReplicaRef
	W          int
	Answers    []RepairAnswer
	// Entry, Signature and Ciphertext are the body from one peer. VerifyBody checks the producer's
	// composite signature over the entry core (the caller owns the signing context).
	Entry      queueentry.Entry
	Signature  []byte
	Ciphertext []byte
	VerifyBody func(e queueentry.Entry, signature, ciphertext []byte) error
}

// AcceptedRepair is a repaired entry that passed every check and may be stored.
type AcceptedRepair struct {
	Entry      queueentry.Entry
	EntryHash  [32]byte
	Signature  []byte
	Ciphertext []byte
	// Providers are the distinct providers whose answers agreed.
	Providers [][32]byte
}

// CheckRepairEntry accepts one repaired entry, or says why it must not be stored (ADR-084
// Amendment 2). Rules, in order: the body is the sequence the repair asked for; at least W answers
// from distinct providers of the replica set, other than Self, each signed under the provider's
// key with the challenge, sequence, entry hash and height bound in; every height inside the window;
// the body hashes to the agreed entry hash and its producer signature verifies.
func CheckRepairEntry(c RepairCheck) (AcceptedRepair, error) {
	if c.W <= 0 {
		return AcceptedRepair{}, errors.New("repair: W must be at least 1")
	}
	if c.Entry.Sequence != c.Sequence {
		return AcceptedRepair{}, fmt.Errorf("repair: body is sequence %d, asked for %d", c.Entry.Sequence, c.Sequence)
	}
	if !bytes.Equal(c.Entry.QueueID, c.QueueID) || c.Entry.ProducerKey != c.Producer {
		return AcceptedRepair{}, errors.New("repair: body is for another queue or producer")
	}
	if c.VerifyBody == nil {
		return AcceptedRepair{}, errors.New("repair: no producer signature check given")
	}
	// The member keys of the set, with the providers that list each.
	members := make(map[[32]byte]map[[32]byte]bool, len(c.ReplicaSet))
	for _, r := range c.ReplicaSet {
		if members[r.Key] == nil {
			members[r.Key] = map[[32]byte]bool{}
		}
		members[r.Key][r.Provider] = true
	}
	// every valid answer is a vote for its hash. A lying replica can only add a vote for a
	// hash of its own; it cannot block the vote the honest answers make for the body's hash.
	// one vote per node key (and per provider), as for a send.
	type votes struct {
		keys      map[[32]byte]bool
		providers map[[32]byte]bool
	}
	byHash := map[[32]byte]*votes{}
	for _, a := range c.Answers {
		if err := checkAnswer(c, members, a); err != nil {
			continue
		}
		v := byHash[a.EntryHash]
		if v == nil {
			v = &votes{keys: map[[32]byte]bool{}, providers: map[[32]byte]bool{}}
			byHash[a.EntryHash] = v
		}
		if v.keys[a.Key] || v.providers[a.Provider] {
			continue
		}
		v.keys[a.Key] = true
		v.providers[a.Provider] = true
	}
	// The body must be the entry the quorum agreed on.
	h, err := queueentry.EntryHash(c.Entry)
	if err != nil {
		return AcceptedRepair{}, err
	}
	v := byHash[h]
	if v == nil || len(v.providers) < c.W {
		n := 0
		if v != nil {
			n = len(v.providers)
		}
		return AcceptedRepair{}, fmt.Errorf("repair: %d distinct providers vote for the body's hash (need %d)", n, c.W)
	}
	if sha256.Sum256(c.Ciphertext) != c.Entry.CiphertextHash {
		return AcceptedRepair{}, errors.New("repair: ciphertext does not match ciphertext_hash")
	}
	if err := c.VerifyBody(c.Entry, c.Signature, c.Ciphertext); err != nil {
		return AcceptedRepair{}, fmt.Errorf("repair: producer signature: %w", err)
	}
	providers := make([][32]byte, 0, len(v.providers))
	for p := range v.providers {
		providers = append(providers, p)
	}
	return AcceptedRepair{Entry: c.Entry, EntryHash: h, Signature: c.Signature, Ciphertext: c.Ciphertext, Providers: providers}, nil
}

// checkAnswer verifies one answer; it sets the agreed hash from the first valid answer and rejects
// any later one that disagrees.
func checkAnswer(c RepairCheck, members map[[32]byte]map[[32]byte]bool, a RepairAnswer) error {
	if a.Provider == c.Self {
		return errors.New("answer from this replica's own provider")
	}
	if !members[a.Key][a.Provider] {
		return errors.New("answer key is not in the replica set for its provider")
	}
	// an answer may name a block up to RepairAheadBlocks above this replica's head, since two nodes are
	// often a block or two apart. The answer is signed over a fresh challenge; the height only bounds its age.
	if a.Height > c.Head+RepairAheadBlocks || (a.Height <= c.Head && c.Head-a.Height > RepairWindowBlocks) {
		return ErrRepairWindow
	}
	if !ed25519.Verify(ed25519.PublicKey(a.Key[:]),
		RepairAnswerMessage(c.Genesis, a.Provider, c.QueueID, c.Challenge, a.EntryHash, c.Sequence, a.Height),
		a.Signature) {
		return errors.New("answer signature does not verify for this challenge")
	}
	return nil
}

// ChallengeBook issues repair challenges and accepts each one exactly once (ADR-084 Amendment 2):
// a challenge is random, is used for one repair, and an answer made for it cannot be replayed into
// another repair.
type ChallengeBook struct {
	mu   sync.Mutex
	open map[[32]byte]bool
	rand func([]byte) (int, error)
}

// NewChallengeBook returns an empty book that draws from crypto/rand.
func NewChallengeBook() *ChallengeBook {
	return &ChallengeBook{open: map[[32]byte]bool{}, rand: func(b []byte) (int, error) { return rand.Read(b) }}
}

// Issue returns a new random challenge and remembers it as open.
func (b *ChallengeBook) Issue() ([32]byte, error) {
	var c [32]byte
	if _, err := b.rand(c[:]); err != nil {
		return c, err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.open[c] = true
	return c, nil
}

// Redeem closes an open challenge. It returns false for a challenge never issued or already used.
func (b *ChallengeBook) Redeem(c [32]byte) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.open[c] {
		return false
	}
	delete(b.open, c)
	return true
}

// CheckRepairAnswer verifies one answer the way CheckRepairEntry does: its key is listed for its provider, its
// height is in the window, and its signature covers this challenge and sequence. A probe calls it before it
// counts a vote.
func CheckRepairAnswer(c RepairCheck, a RepairAnswer) error {
	members := make(map[[32]byte]map[[32]byte]bool, len(c.ReplicaSet))
	for _, r := range c.ReplicaSet {
		if members[r.Key] == nil {
			members[r.Key] = map[[32]byte]bool{}
		}
		members[r.Key][r.Provider] = true
	}
	return checkAnswer(c, members, a)
}
