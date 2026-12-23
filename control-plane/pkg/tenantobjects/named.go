package tenantobjects

import (
	"context"
	"errors"
	"fmt"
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

// DeleteNamed deletes, on the node at address, the bytes of the given names of
// one lease. The node keeps each name, marked as no longer held. A name the
// node does not list is reported with ErrNotNamed after the others are done.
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
	ctx, cancel := context.WithTimeout(ctx, namedCallBound)
	defer cancel()
	n, err := s.namedNode(ctx, address)
	if err != nil {
		return nil, err
	}
	defer n.close()

	found := map[string]NamedObject{}
	startAfter := ""
	for {
		page, err := n.listNamed(ctx, prefix, startAfter)
		if err != nil {
			return nil, err
		}
		for _, object := range page.Objects {
			if _, ok := slices.BinarySearch(wanted, object.Name); ok {
				found[object.Name] = object
			}
		}
		if !page.More || len(found) == len(wanted) {
			break
		}
		startAfter = page.Objects[len(page.Objects)-1].Name
		if startAfter >= wanted[len(wanted)-1] {
			break
		}
	}
	var missing []string
	for _, name := range wanted {
		object, ok := found[name]
		if !ok {
			missing = append(missing, name)
			continue
		}
		if object.Held {
			if err := n.delete(ctx, Hash(object.BlobID)); err != nil {
				return deleted, fmt.Errorf("delete %q: %w", name, err)
			}
		}
		deleted = append(deleted, name)
	}
	if len(missing) > 0 {
		return deleted, fmt.Errorf("%w: %s", ErrNotNamed, strings.Join(missing, ", "))
	}
	return deleted, nil
}
