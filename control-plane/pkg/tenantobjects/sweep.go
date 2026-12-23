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
	// alone before it is copied again, so that a node which restarts costs
	// nothing. An object below the quorum is repaired at once.
	Grace time.Duration

	now func() time.Time
	// short is when each object was first seen under Replicas, by name and blob.
	short map[string]time.Time
}

// SweepAction is what a pass did about an object short of copies.
type SweepAction int

const (
	// SweepRepaired: the object has Replicas good copies again.
	SweepRepaired SweepAction = iota
	// SweepWaiting: it has a quorum, and its grace is running.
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
	seen := map[string]time.Time{}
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
			if code := status.Code(err); code == codes.Unavailable || code == codes.DeadlineExceeded {
				unreachable[holder] = err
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
		since, known := w.short[key]
		if !known {
			since = clock()
		}
		if waited := clock().Sub(since); len(accounts) >= WriteQuorum && waited < w.Grace {
			seen[key] = since
			result.Action, result.Remaining = SweepWaiting, w.Grace-waited
			report.Short = append(report.Short, result)
			continue
		}
		repaired, err := w.Store.Repair(ctx, object.Name, w.Nodes)
		result.Failures = repaired.Failures
		switch {
		case errors.Is(err, ErrNoSuchObject):
			continue
		case err != nil:
			// Keeps its date, so that the next pass tries at once.
			seen[key] = since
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
