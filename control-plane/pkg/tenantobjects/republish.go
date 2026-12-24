package tenantobjects

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"
)

// errIndexChanged is a publication refused because the index is not what the
// caller meant to publish.
var errIndexChanged = errors.New("tenantobjects: the index changed")

// ErrUnpublishedChanges means repairs were not published because the index
// also holds changes of the tenant's own, which are theirs to publish.
var ErrUnpublishedChanges = errors.New("tenantobjects: the index holds changes that are not published")

// Republication publishes a bucket again after a Sweeper's repairs, which also
// restores lost copies of the list itself. It publishes only an index that
// differs from the published one by those repairs. It is not safe for
// concurrent use.
type Republication struct {
	Store *Store
	Chain Chain
	Name  string
	Nodes []NodeAddress
	// Spacing is the least time between two attempts, each of which may pay a
	// fee.
	Spacing time.Duration

	now func() time.Time
	// expected is the digest the index has if only repairs touched it since it
	// was last seen published; nil if something else did.
	expected []byte
	owed     bool
	tried    time.Time
}

// Begin is called before each pass.
func (r *Republication) Begin() error {
	state, err := r.Store.Status()
	if err != nil {
		return err
	}
	if !state.Published || state.Name != r.Name {
		return fmt.Errorf("tenantobjects: this index is not the published bucket %q: publish it first", r.Name)
	}
	switch {
	case !state.Unpublished:
		r.expected = state.Digest
	case !bytes.Equal(r.expected, state.Digest):
		r.expected = nil
	}
	return nil
}

// End is called with what the pass did. It returns the publication it made,
// or how long is left before it may make the one it owes.
func (r *Republication) End(ctx context.Context, report SweepReport) (*PublishResult, time.Duration, error) {
	for _, change := range report.changes {
		changed := !bytes.Equal(change.before, change.after)
		if changed && r.expected != nil && bytes.Equal(change.before, r.expected) {
			r.expected = change.after
		} else if changed {
			r.expected = nil
		}
		r.owed = r.owed || (changed && change.owed)
	}
	for _, result := range report.Short {
		r.owed = r.owed || result.Action == SweepRepaired
	}
	if !r.owed {
		return nil, 0, nil
	}
	if r.expected == nil {
		r.owed = false
		return nil, 0, ErrUnpublishedChanges
	}
	clock := r.now
	if clock == nil {
		clock = time.Now
	}
	if left := r.tried.Add(r.Spacing).Sub(clock()); !r.tried.IsZero() && left > 0 {
		return nil, left, nil
	}
	r.tried = clock()
	result, err := r.Store.publish(ctx, r.Chain, r.Name, r.Nodes, r.expected)
	if errors.Is(err, errIndexChanged) {
		r.expected, r.owed = nil, false
		return nil, 0, ErrUnpublishedChanges
	}
	if err != nil {
		return nil, 0, err
	}
	r.owed = false
	return &result, 0, nil
}

// Owed reports repairs that are not published yet.
func (r *Republication) Owed() bool { return r.owed }
