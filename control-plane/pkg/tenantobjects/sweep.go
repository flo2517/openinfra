package tenantobjects

import (
	"context"
	"errors"
	"slices"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Nothing repairs itself on a node, and nobody but the tenant can: the index and
// the storage key are the tenant's alone (ADR-068 §5, §6). A Sweeper is what
// the tenant leaves running to restore lost copies without being there.

// Sweeper checks every object of a store's index and restores the ones that
// have lost a copy. It deletes nothing. It is not safe for concurrent use.
type Sweeper struct {
	Store *Store
	// Nodes may take a new copy, as for Repair.
	Nodes []NodeAddress
	// Grace is how long an object that still has a quorum of copies is left
	// alone while a holder does not answer, so that a node which restarts costs
	// nothing, and how long a failed repair of such an object waits before the
	// next one. An object below the quorum is repaired at once, and so is one
	// that a holder says it no longer has.
	Grace time.Duration

	now func() time.Time
	// short is what is remembered of each object under Replicas, by name and
	// blob.
	short map[string]shortObject
	// wrote is what a repair sent and to whom; strikes counts the passes in
	// which an account no longer had some of it.
	wrote   map[sentCopy]bool
	strikes map[[32]byte]int
}

type sentCopy struct {
	object  string
	account [32]byte
}

// AsideAfter is after how many passes in which it no longer had a copy written
// to it, or said a copy was gone and then served it whole, a node is sent
// nothing more and its copies are no longer counted. A node that takes copies
// and loses them is then not fed for ever, and one that lies about them does
// not have the tenant read every copy for ever.
const AsideAfter = 3

type shortObject struct {
	// due is when an object with a quorum may next be repaired.
	due    time.Time
	failed bool
	// doubted are the holders whose word that the copy was gone proved wrong:
	// their saying it again waits, another holder's does not.
	doubted []string
}

// SweepAction is what a pass did about an object short of copies.
type SweepAction int

const (
	// SweepRepaired: the object has Replicas good copies again.
	SweepRepaired SweepAction = iota
	// SweepWaiting: it has a quorum, and is left until its grace ends.
	SweepWaiting
	// SweepFailed: it is still short; Err says why.
	SweepFailed
	// SweepIntact: every copy it needs read whole, so nothing was written and
	// nothing is owed to a publication.
	SweepIntact
)

// SweepResult is one object a pass found short of copies.
type SweepResult struct {
	Name string
	// Answering is how many accounts passed the audit before anything was done.
	Answering int
	Action    SweepAction
	// Remaining is what is left of the grace, when the pass waits.
	Remaining time.Duration
	Err       error
	// Failures are the nodes a repair could not use.
	Failures []NodeFailure
	// Doubted are the holders that said their copy was gone or damaged and
	// then served it whole.
	Doubted []string
	// IndexBefore and IndexAfter are RepairResult's Before and After.
	IndexBefore, IndexAfter []byte
}

// SweepReport is what one pass found. Short lists only the objects that did not
// answer from Replicas accounts.
type SweepReport struct {
	Checked int
	Short   []SweepResult
	// Aside are the accounts this pass stopped sending copies to.
	Aside [][32]byte
	// Moved are the holders found at a new address and recorded there.
	Moved []SweepMove
	// changes are the pass's writes of the index, in order.
	changes []indexChange
}

// SweepMove is one object's holder recorded at a new address.
type SweepMove struct {
	Name string
	Move
}

// indexChange is one write of the index, by the digests of its objects before
// and after. owed is what a publication has to record: a repair, not a move.
type indexChange struct {
	before, after []byte
	owed          bool
}

func (r *SweepReport) moved(name string, moves ...Move) {
	for _, move := range moves {
		r.Moved = append(r.Moved, SweepMove{name, move})
		r.changes = append(r.changes, indexChange{before: move.Unmoved, after: move.Moved})
	}
}

// Pass audits each object once, one random leaf per holder, and repairs those
// that need it. An audit that samples one leaf misses a partial loss with that
// probability; Repair, once called, reads every copy in full. The error is for
// the pass as a whole: what happened to one object is in its result.
func (w *Sweeper) Pass(ctx context.Context) (SweepReport, error) {
	var report SweepReport
	if w.Store.root == nil || w.Store.dialer == nil {
		return report, errors.New("tenantobjects: a sweep needs the storage key and the secrets root")
	}
	objects, err := w.Store.List()
	if err != nil {
		return report, err
	}
	clock := w.now
	if clock == nil {
		clock = time.Now
	}
	w.Store.looks.newPass()
	seen := map[string]shortObject{}
	// A node that could not be reached is not dialled again for the audits of
	// this pass: each attempt may take a minute.
	unreachable := map[string]error{}
	if w.wrote == nil {
		w.wrote, w.strikes = map[sentCopy]bool{}, map[[32]byte]int{}
	}
	aside := map[[32]byte]bool{}
	for account, strikes := range w.strikes {
		aside[account] = strikes >= AsideAfter
	}
	// One strike a pass, however many copies a wiped disk lost.
	struck := map[[32]byte]bool{}
	strike := func(account [32]byte) {
		if !struck[account] {
			struck[account] = true
			w.strikes[account]++
			if w.strikes[account] == AsideAfter {
				aside[account] = true
				report.Aside = append(report.Aside, account)
			}
		}
	}
	for _, object := range objects {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		entry, err := w.Store.entry(object.Name)
		if errors.Is(err, ErrNoSuchObject) {
			continue // Removed since the list was read.
		}
		if err != nil {
			report.Short = append(report.Short, SweepResult{Name: object.Name, Action: SweepFailed, Err: err})
			continue
		}
		report.Checked++
		key := object.Name + "\x00" + string(entry.version())
		accounts := map[[32]byte]bool{}
		// gone: the holders that answered that their copy is gone or wrong.
		var gone []string
		// astray are the looks at a new address that came to nothing.
		var astray []NodeFailure
		for i, holder := range entry.Holders {
			address, err := ParseNodeAddress(holder)
			if err != nil {
				continue
			}
			id := entry.blobID(i)
			if err = unreachable[holder]; err == nil {
				err = w.Store.challenge(ctx, holder, id, entry.Size)
			}
			if err == nil {
				accounts[address.Account] = true
				continue
			}
			code := status.Code(err)
			if silent(err) {
				unreachable[holder] = err
				if w.Store.locator == nil {
					continue
				}
				// A node that moved is found at once: each copy proves itself.
				move, followErr := w.Store.follow(ctx, object.Name, id, entry.Size, holder)
				switch {
				case followErr != nil:
					astray = append(astray, NodeFailure{Node: holder, Err: followErr})
				case move != nil:
					report.moved(object.Name, *move)
					accounts[address.Account] = true
				}
				continue
			}
			if sent := (sentCopy{key, address.Account}); w.wrote[sent] {
				delete(w.wrote, sent)
				strike(address.Account)
			}
			if code == codes.NotFound || code == codes.DataLoss || errors.Is(err, ErrCorrupt) {
				gone = append(gone, holder)
			}
		}
		if err := ctx.Err(); err != nil {
			return report, err
		}
		if len(accounts) >= Replicas {
			continue
		}

		result := SweepResult{Name: object.Name, Answering: len(accounts), Failures: astray}
		state, known := w.short[key]
		if !known {
			state.due = clock().Add(w.Grace)
		}
		// What is gone does not come back: only silence is worth waiting for.
		news := slices.ContainsFunc(gone, func(holder string) bool { return !slices.Contains(state.doubted, holder) })
		if news && (!state.failed || len(state.doubted) > 0) {
			state.due = clock()
		}
		if left := state.due.Sub(clock()); len(accounts) >= WriteQuorum && left > 0 {
			seen[key] = state
			result.Action, result.Remaining = SweepWaiting, left
			report.Short = append(report.Short, result)
			continue
		}
		repaired, err := w.Store.repair(ctx, object.Name, w.Nodes, aside)
		result.Failures = repaired.Failures
		result.IndexBefore, result.IndexAfter = repaired.Before, repaired.After
		report.moved(object.Name, repaired.Moved...)
		if repaired.Before != nil {
			report.changes = append(report.changes, indexChange{repaired.Before, repaired.After, true})
		}
		for _, holder := range repaired.Written {
			if address, err := ParseNodeAddress(holder); err == nil {
				w.wrote[sentCopy{key, address.Account}] = true
			}
		}
		switch {
		case errors.Is(err, ErrNoSuchObject):
			continue
		case err != nil:
			// A repair reads every copy in full: with a quorum left, it is not
			// tried again at every pass.
			seen[key] = shortObject{due: clock().Add(w.Grace), failed: true}
			result.Action, result.Err = SweepFailed, err
		case len(repaired.Written) == 0:
			result.Action = SweepIntact
			for _, holder := range gone {
				address, err := ParseNodeAddress(holder)
				if err == nil && slices.Contains(repaired.Good, holder) {
					result.Doubted = append(result.Doubted, holder)
					strike(address.Account)
				}
			}
			// Said once more, it waits the grace before the next full read.
			if len(result.Doubted) > 0 {
				seen[key] = shortObject{due: clock().Add(w.Grace), failed: true, doubted: result.Doubted}
			}
		default:
			result.Action = SweepRepaired
		}
		report.Short = append(report.Short, result)
	}
	// Objects that answer again, or are gone, start over.
	w.short = seen
	return report, nil
}
