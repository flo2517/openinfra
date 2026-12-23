package tenantobjects

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	storagev1 "github.com/openinfra/network/protocol/generated/go/storage/v1"
)

// The named objects of ADR-068 Amendment 2: what an Agent wrote on a node under
// a write grant of this storage key. The index does not list them, so they are
// asked of each node, and nothing a node answers is taken further than the
// checks here: it can always leave names out.

// MaxNamedPage is the most names a node returns at once.
const MaxNamedPage = 1000

// namedCallBound is the longest one listing or deletion may take.
const namedCallBound = time.Minute

// ErrNotNamed means a node's listing does not have the name.
var ErrNotNamed = errors.New("tenantobjects: the node lists no such name")

// NamedObject is one name a node holds for this storage key.
type NamedObject struct {
	Name   string
	BlobID []byte
	Size   uint64
	// Height is the finalized height at which the node first accepted it.
	Height uint64
	// Held is false once the node no longer holds the bytes.
	Held bool
}

// NamedPage is one page of a node's names, in byte order.
type NamedPage struct {
	Objects []NamedObject
	// More reports names after the last one.
	More            bool
	FinalizedHeight uint64
}

// leasePrefix returns the "observation/<lease>/" that name starts with.
func leasePrefix(name string) (string, error) {
	rest, ok := strings.CutPrefix(name, "observation/")
	lease, _, found := strings.Cut(rest, "/")
	number, err := strconv.ParseUint(lease, 10, 64)
	if !ok || !found || err != nil || strconv.FormatUint(number, 10) != lease {
		return "", fmt.Errorf("tenantobjects: %q does not start with observation/<lease>/", name)
	}
	return "observation/" + lease + "/", nil
}

func (s *Store) namedNode(ctx context.Context, address NodeAddress) (*node, error) {
	if s.dialer == nil {
		return nil, errors.New("tenantobjects: the storage key is needed")
	}
	return s.dialer.dial(ctx, address)
}

// listNamed asks one page and checks that it is one: names under prefix, after
// startAfter and in order.
func (n *node) listNamed(ctx context.Context, prefix, startAfter string) (NamedPage, error) {
	var page NamedPage
	answer, err := n.client.ListNamedBlobs(ctx, &storagev1.ListNamedBlobsRequest{
		Prefix: prefix, StartAfter: startAfter, Limit: MaxNamedPage,
	})
	if err != nil {
		return page, err
	}
	if len(answer.Entries) > MaxNamedPage || answer.More && len(answer.Entries) == 0 {
		return page, fmt.Errorf("%w: a page of %d names", ErrCorrupt, len(answer.Entries))
	}
	last := startAfter
	for _, entry := range answer.Entries {
		if !strings.HasPrefix(entry.Name, prefix) || entry.Name <= last || len(entry.BlobId) != len(Hash{}) {
			return page, fmt.Errorf("%w: the listing is not in order under its prefix", ErrCorrupt)
		}
		last = entry.Name
		page.Objects = append(page.Objects, NamedObject{
			Name: entry.Name, BlobID: entry.BlobId, Size: entry.SizeBytes,
			Height: entry.AcceptedHeight, Held: entry.Held,
		})
	}
	page.More, page.FinalizedHeight = answer.More, answer.FinalizedHeight
	return page, nil
}

// ListNamed returns one page of the names the node at address holds under
// prefix, which starts with "observation/<lease>/", after startAfter. A node
// serves ten pages a minute.
func (s *Store) ListNamed(ctx context.Context, address NodeAddress, prefix, startAfter string) (NamedPage, error) {
	if _, err := leasePrefix(prefix); err != nil {
		return NamedPage{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, namedCallBound)
	defer cancel()
	n, err := s.namedNode(ctx, address)
	if err != nil {
		return NamedPage{}, err
	}
	defer n.close()
	return n.listNamed(ctx, prefix, startAfter)
}

// StoppedError means DeleteNamed did not reach the end of its names, for
// instance because the node serves ten pages a minute. Every name up to After
// was handled: run again, later, with the names that follow it.
type StoppedError struct {
	// After is the last name handled, empty if none was.
	After string
	Err   error
}

func (e *StoppedError) Error() string {
	if e.After == "" {
		return fmt.Sprintf("stopped before the first name: %v", e.Err)
	}
	return fmt.Sprintf("stopped after %q: %v", e.After, e.Err)
}

func (e *StoppedError) Unwrap() error { return e.Err }

// justBefore is a string that sorts before name and after every name of
// printable ASCII that sorts before it, but for name's own beginnings. A
// listing that starts after it starts at name.
func justBefore(name string) string {
	last := len(name) - 1
	return name[:last] + string(rune(name[last]-1)) + "\x7f"
}

// DeleteNamed deletes, on the node at address, the bytes of the given names of
// one lease, and of no other name. The node keeps each name, marked as no
// longer held. It lists from the first wanted name on and deletes page by page,
// in byte order: a failure returns the names already deleted with a
// *StoppedError. A name the node does not list is reported with ErrNotNamed.
// Names that share a longer prefix make shorter listings.
func (s *Store) DeleteNamed(ctx context.Context, address NodeAddress, names []string) (deleted []string, err error) {
	if len(names) == 0 {
		return nil, nil
	}
	wanted := slices.Compact(slices.Sorted(slices.Values(names)))
	lease, err := leasePrefix(wanted[0])
	if err != nil {
		return nil, err
	}
	// What the names share narrows the listing.
	prefix := wanted[0]
	for _, name := range wanted[1:] {
		for !strings.HasPrefix(name, prefix) {
			prefix = prefix[:len(prefix)-1]
		}
	}
	if !strings.HasPrefix(prefix, lease) {
		return nil, errors.New("tenantobjects: delete the names of one lease at a time")
	}
	dialing, cancel := context.WithTimeout(ctx, namedCallBound)
	defer cancel()
	n, err := s.namedNode(dialing, address)
	if err != nil {
		return nil, err
	}
	defer n.close()

	var missing []string
	handled, next := "", 0
	// report adds the names not listed to why the deletion stopped, if it did.
	report := func(stopped error) error {
		if len(missing) == 0 {
			return stopped
		}
		return errors.Join(stopped, fmt.Errorf("%w: %s", ErrNotNamed, strings.Join(missing, ", ")))
	}
	stop := func(cause error) ([]string, error) {
		return deleted, report(&StoppedError{After: handled, Err: cause})
	}
	startAfter := justBefore(wanted[0])
	for next < len(wanted) {
		bounded, cancel := context.WithTimeout(ctx, namedCallBound)
		page, err := n.listNamed(bounded, prefix, startAfter)
		cancel()
		if err != nil {
			return stop(err)
		}
		listed := page.Objects
		// Every wanted name up to the end of the page is settled by it.
		for next < len(wanted) && (!page.More || wanted[next] <= listed[len(listed)-1].Name) {
			name := wanted[next]
			at, found := slices.BinarySearchFunc(listed, name,
				func(object NamedObject, name string) int { return strings.Compare(object.Name, name) })
			switch {
			case !found:
				missing = append(missing, name)
			case listed[at].Held:
				bounded, cancel := context.WithTimeout(ctx, namedCallBound)
				err := n.delete(bounded, Hash(listed[at].BlobID))
				cancel()
				if err != nil {
					return stop(fmt.Errorf("delete %q: %w", name, err))
				}
				deleted = append(deleted, name)
			default:
				deleted = append(deleted, name)
			}
			handled = name
			next++
		}
		if next == len(wanted) || !page.More {
			break
		}
		// Skip the names between this page and the next wanted one.
		startAfter = max(listed[len(listed)-1].Name, justBefore(wanted[next]))
	}
	return deleted, report(nil)
}

// listingsPerMinute is the node's budget of listings per storage key. A listing page counts, so the
// check paces its pages in windows of this size (SG28b).
const listingsPerMinute = 10

// CheckNamedIDs checks, before anything is deleted, that the node holds the bytes the tenant has for
// each name: want maps an object name to the blob id of its local bytes. A name the node lists with
// another id is an error; a name the node does not list is left for the deletion to report (SG28).
// It waits between windows of listings with time.Sleep.
func (s *Store) CheckNamedIDs(ctx context.Context, address NodeAddress, want map[string]Hash) error {
	return s.CheckNamedIDsPaced(ctx, address, want, func(d time.Duration) error {
		time.Sleep(d)
		return nil
	})
}

// CheckNamedIDsPaced is CheckNamedIDs with the wait between windows given: after listingsPerMinute
// listings it calls wait with a minute and starts a new window (SG28b). A check that cannot finish
// returns an error, and the caller deletes nothing.
func (s *Store) CheckNamedIDsPaced(ctx context.Context, address NodeAddress, want map[string]Hash, wait func(time.Duration) error) error {
	used := 0
	list := func(prefix, startAfter string) (NamedPage, error) {
		if used == listingsPerMinute {
			if err := wait(time.Minute); err != nil {
				return NamedPage{}, err
			}
			used = 0
		}
		used++
		return s.ListNamed(ctx, address, prefix, startAfter)
	}
	prefixes := map[string]bool{}
	for name := range want {
		prefixes[name[:strings.LastIndex(name, "/")+1]] = true
	}
	for _, prefix := range slices.Sorted(maps.Keys(prefixes)) {
		startAfter := ""
		for {
			page, err := list(prefix, startAfter)
			if err != nil {
				return fmt.Errorf("check the names of %s on %s: %w", prefix, address, err)
			}
			for _, object := range page.Objects {
				if id, ok := want[object.Name]; ok && !bytes.Equal(object.BlobID, id[:]) {
					return fmt.Errorf("%s holds other bytes under %s than the tenant's: nothing is deleted", address, object.Name)
				}
				startAfter = object.Name
			}
			if !page.More || len(page.Objects) == 0 {
				break
			}
		}
	}
	return nil
}
