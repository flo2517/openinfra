package tenantobjects

import (
	"context"
	"errors"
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
}

type shortObject struct {
	// due is when an object with a quorum may next be repaired.
	due    time.Time
	failed bool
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
}

// SweepReport is what one pass found. Short lists only the objects that did not
// answer from Replicas accounts.
type SweepReport struct {
	Checked int
	Short   []SweepResult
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
	seen := map[string]shortObject{}
	// A node that could not be reached is not dialled again for the audits of
	// this pass: each attempt may take a minute.
	unreachable := map[string]error{}
	for _, object := range objects {
		if err := ctx.Err(); err != nil {
			return report, err
		}
		entry, id, err := w.Store.entry(object.Name)
		if errors.Is(err, ErrNoSuchObject) {
			continue // Removed since the list was read.
		}
		if err != nil {
			report.Short = append(report.Short, SweepResult{Name: object.Name, Action: SweepFailed, Err: err})
			continue
		}
		report.Checked++
		accounts := map[[32]byte]bool{}
		// lost: a holder answered, and its copy is gone or wrong.
		lost := false
		for _, holder := range entry.Holders {
			address, err := ParseNodeAddress(holder)
			if err != nil || unreachable[holder] != nil {
				continue
			}
			err = w.Store.challenge(ctx, holder, id, entry.Size)
			if err == nil {
				accounts[address.Account] = true
				continue
			}
			switch code := status.Code(err); {
			case code == codes.Unavailable || code == codes.DeadlineExceeded:
				unreachable[holder] = err
			case code == codes.NotFound || code == codes.DataLoss || errors.Is(err, ErrCorrupt):
				lost = true
			}
		}
		if err := ctx.Err(); err != nil {
			return report, err
		}
		if len(accounts) >= Replicas {
			continue
		}

		key := object.Name + "\x00" + string(id[:])
		result := SweepResult{Name: object.Name, Answering: len(accounts)}
		state, known := w.short[key]
		if !known {
			state.due = clock().Add(w.Grace)
		}
		// What is gone does not come back: only silence is worth waiting for.
		if lost && !state.failed {
			state.due = clock()
		}
		if left := state.due.Sub(clock()); len(accounts) >= WriteQuorum && left > 0 {
			seen[key] = state
			result.Action, result.Remaining = SweepWaiting, left
			report.Short = append(report.Short, result)
			continue
		}
		repaired, err := w.Store.Repair(ctx, object.Name, w.Nodes)
		result.Failures = repaired.Failures
		switch {
		case errors.Is(err, ErrNoSuchObject):
			continue
		case err != nil:
			// A repair reads every copy in full: with a quorum left, it is not
			// tried again at every pass.
			seen[key] = shortObject{due: clock().Add(w.Grace), failed: true}
			result.Action, result.Err = SweepFailed, err
		default:
			result.Action = SweepRepaired
		}
		report.Short = append(report.Short, result)
	}
	// Objects that answer again, or are gone, start over.
	w.short = seen
	return report, nil
}
