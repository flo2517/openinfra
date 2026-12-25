package queuenode

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/openinfra/network/internal/queueentry"
	"github.com/openinfra/network/internal/queuestore"
)

// settledQuorum is how many providers must say the same thing about one entry for it to be settled (ADR-084
// Amendment 5, rule 3 and rule 4).
const settledQuorum = 3

// SettledQuery is one question about a range of sequences, as the asker puts it to a peer.
type SettledQuery struct {
	QueueID     []byte
	Producer    [32]byte
	From        uint64
	Count       int
	Challenge   [32]byte
	ReplicaSet  [][]byte
	Certificate []byte
}

// SettledAnswer is a peer's answer before it is checked: its lines, its signature and its certificate.
type SettledAnswer struct {
	Key         [32]byte
	Provider    [32]byte
	Height      uint64
	First       uint64
	Certificate []byte
	Signature   []byte
	Consumers   [][32]byte
	Lines       []queuestore.SettledLine
}

// SettledPeer is a peer that answers SettledState. A peer without it (an older node, or a test peer that
// does not implement it) counts for nothing: it is undecided.
type SettledPeer interface {
	Settled(ctx context.Context, q SettledQuery) (SettledAnswer, error)
}

// checkSettledShape refuses an answer whose shape is not the one asked for (ADR-084 Amendment 5, limits): one
// line per sequence in order, the same consumers in the same order, a state from the known three, and a hash
// of 32 bytes for each held line. Nothing from a refused answer is counted.
func checkSettledShape(a SettledAnswer, q SettledQuery, consumers [][32]byte) error {
	if q.Count <= 0 || q.Count > maxSettledCount {
		return errors.New("asked count out of range")
	}
	if len(a.Lines) != q.Count {
		return fmt.Errorf("answer has %d lines, asked %d", len(a.Lines), q.Count)
	}
	if len(a.Consumers) != len(consumers) {
		return errors.New("answer lists another set of consumers")
	}
	for i := range consumers {
		if a.Consumers[i] != consumers[i] {
			return errors.New("answer lists another set of consumers")
		}
	}
	for i, l := range a.Lines {
		if l.Sequence != q.From+uint64(i) {
			return fmt.Errorf("line %d is sequence %d, asked %d", i, l.Sequence, q.From+uint64(i))
		}
		if len(l.States) != len(consumers) {
			return errors.New("a line has another number of states than consumers")
		}
		for _, st := range l.States {
			if st > queuestore.SettledDead {
				return errors.New("a line has an unknown state")
			}
		}
	}
	return nil
}

// settledVote is one provider's statement about one consumer and one sequence.
type settledVote struct {
	provider [32]byte
	hash     [32]byte
	state    byte
}

// decideSettled applies rules 3 and 4 to the votes of distinct providers for one consumer and sequence, given
// this replica's own held hash. It returns the state to record, or false when nothing is settled. This
// replica's own answer is never among the votes.
func decideSettled(held [32]byte, votes []settledVote) (state byte, ok bool) {
	acked, dead := 0, 0
	seen := map[[32]byte]bool{}
	for _, v := range votes {
		if v.hash != held || seen[v.provider] {
			continue
		}
		seen[v.provider] = true
		switch v.state {
		case queuestore.SettledAcked:
			acked++
		case queuestore.SettledDead:
			dead++
		}
	}
	switch {
	case acked >= settledQuorum && dead >= settledQuorum:
		return 0, false // a conflict among the providers settles nothing
	case acked >= settledQuorum:
		return queuestore.SettledAcked, true
	case dead >= settledQuorum:
		return queuestore.SettledDead, true
	case acked+dead >= settledQuorum:
		// Rule 3: neither value has three, but three providers say acked or dead for this hash: dead-lettered,
		// so the entry stays readable here.
		return queuestore.SettledDead, true
	}
	return 0, false
}

// providerList names the providers of a set, in hex, sorted, for a log line.
func providerList(set map[[32]byte]bool) string {
	ids := make([]string, 0, len(set))
	for p := range set {
		ids = append(ids, hex.EncodeToString(p[:]))
	}
	sort.Strings(ids)
	return strings.Join(ids, ", ")
}

// verifySettledAnswer checks one answer under the peer's provider and the present key, as a repair answer
// is checked: the provider and the node key of its certificate, the certificate under the present key at this
// head, the height window, and the signature over the exact lines asked.
func (r *Repairer) verifySettledAnswer(a SettledAnswer, asked [32]byte, q SettledQuery, consumers [][32]byte, head uint64) error {
	if a.Provider != asked {
		return errors.New("answer names another provider than the peer it came from")
	}
	if _, err := r.verifyAnswer(queuestore.RepairAnswer{Key: a.Key, Provider: asked, Certificate: a.Certificate}, asked); err != nil {
		return err
	}
	if a.Height < head && head-a.Height > queuestore.RepairWindowBlocks {
		return errors.New("answer is older than the repair window")
	}
	if err := checkSettledShape(a, q, consumers); err != nil {
		return err
	}
	msg := queuestore.SettledMessage(r.Genesis, asked, q.QueueID, q.Producer, q.Challenge, a.Height, a.First,
		consumers, a.Lines)
	if !ed25519.Verify(ed25519.PublicKey(a.Key[:]), msg, a.Signature) {
		return errors.New("settled-state signature does not verify")
	}
	return nil
}

// SettleRound asks every peer that answers SettledState about [from, from+count) and records, for each entry
// this replica holds, the consumer states that three providers agree on (ADR-084 Amendment 5). It writes only
// through Store.ApplySettled, and returns how many states it wrote. Fewer than three agreeing providers write
// nothing.
func (r *Repairer) SettleRound(ctx context.Context, queueID []byte, producer [32]byte, from uint64, count int,
	consumers [][32]byte) (int, error) {
	if count <= 0 || count > maxSettledCount {
		return 0, errors.New("settle round: count out of range")
	}
	if r.Head == nil {
		return 0, errors.New("settle round: no finalized head")
	}
	head, err := r.Head()
	if err != nil {
		return 0, err
	}
	var challenge [32]byte
	if _, err := rand.Read(challenge[:]); err != nil {
		return 0, err
	}
	consumers = queuestore.SortConsumers(consumers)
	q := SettledQuery{QueueID: queueID, Producer: producer, From: from, Count: count, Challenge: challenge,
		ReplicaSet: r.ReplicaSet, Certificate: r.CallerCert}

	type reply struct {
		a   SettledAnswer
		err error
	}
	var peers []SettledPeer
	var provs [][32]byte
	for _, p := range r.Peers {
		sp, ok := p.(SettledPeer)
		if !ok || p.Provider() == r.Self {
			continue
		}
		peers = append(peers, sp)
		provs = append(provs, p.Provider())
	}
	replies := make([]reply, len(peers))
	done := make(chan int, len(peers))
	for i := range peers {
		go func(i int) {
			pctx, cancel := context.WithTimeout(ctx, RepairPeerTimeout)
			defer cancel()
			a, err := peers[i].Settled(pctx, q)
			replies[i] = reply{a: a, err: err}
			done <- i
		}(i)
	}
	for range peers {
		<-done
	}

	// Every peer's own key counts once: a node key that two providers show is kept under the first one.
	keyOwner := map[[32]byte][32]byte{}
	valid := 0
	votes := map[[2]uint64][]settledVote{} // (sequence, consumer index) -> votes
	gone := map[uint64]map[[32]byte]bool{} // sequence -> providers that say it is gone from their replica (rule 4)
	for i := range peers {
		if replies[i].err != nil {
			continue
		}
		a := replies[i].a
		if owner, dup := keyOwner[a.Key]; dup && owner != provs[i] {
			continue
		}
		if err := r.verifySettledAnswer(a, provs[i], q, consumers, head); err != nil {
			continue
		}
		keyOwner[a.Key] = provs[i]
		valid++
		for _, l := range a.Lines {
			if l.Held || l.Sequence < from || l.Sequence >= from+uint64(count) || a.First <= l.Sequence {
				continue
			}
			if gone[l.Sequence] == nil {
				gone[l.Sequence] = map[[32]byte]bool{}
			}
			gone[l.Sequence][provs[i]] = true
		}
		for _, l := range a.Lines {
			if !l.Held {
				continue
			}
			for j := range consumers {
				k := [2]uint64{l.Sequence, uint64(j)}
				votes[k] = append(votes[k], settledVote{provider: provs[i], hash: l.Hash, state: l.States[j]})
			}
		}
	}

	if valid < settledQuorum && r.Logf != nil {
		// QG212: a round with fewer than three valid answers settles nothing, and says so.
		r.Logf("queue settle: %d of %d peer answers valid for sequences %d..%d; fewer than %d, nothing settled",
			valid, len(peers), from, from+uint64(count)-1, settledQuorum)
	}
	written := 0
	for seq := from; seq < from+uint64(count); seq++ {
		st, err := r.Store.Get(queueID, producer, seq)
		if err != nil {
			continue // only entries this replica holds are settled here
		}
		held, err := queueentry.EntryHash(st.Entry)
		if err != nil {
			continue
		}
		if len(gone[seq]) >= settledQuorum {
			// Rule 4: three providers say it is gone from their replicas. It is freed here once retention
			// has passed, and no consumer state is written for it.
			fresh, err := r.Store.MarkFreedElsewhere(queueID, producer, seq)
			if err != nil {
				return written, err
			}
			// QG228: log the mark once, when it is new; later passes over the same entry say nothing.
			if fresh && r.Logf != nil {
				// QG226: say which providers allowed the deletion, so the operator can check them.
				r.Logf("queue settle: sequence %d is gone at %d providers (%s); freed here once retention passes",
					seq, len(gone[seq]), providerList(gone[seq]))
			}
			continue
		}
		for j, con := range consumers {
			state, ok := decideSettled(held, votes[[2]uint64{seq, uint64(j)}])
			if !ok {
				continue
			}
			wrote, err := r.Store.ApplySettled(queueID, producer, con, seq, held, state == queuestore.SettledDead)
			if err != nil {
				return written, err
			}
			if wrote {
				written++
			}
		}
	}
	return written, nil
}
