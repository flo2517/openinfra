package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/openinfra/network/internal/observationbatch"
	"github.com/openinfra/network/pkg/tenantlogs"
	"github.com/openinfra/network/pkg/tenantobjects"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The contents step of `logs --lease N`: each listed name is read from every node that lists it, the
// copies are grouped by content, and a fork (two contents under one name) is shown with the node that
// gave each one. A node that lists a name and does not serve it is named, and another copy is used.
// Nothing here checks a signature: that step follows, with the provider's key statement.

// Limits on what one node may send, since a node is not trusted (SG77). A download over the per-object
// limit is refused before it starts. The total caps the whole read, and each node may use at most half
// of it, so one node listing many large objects cannot use up the read and hide the others.
const (
	maxObjectBytes = 4 << 20
	maxTotalBytes  = 64 << 20
	maxNodeBytes   = maxTotalBytes / 2
)

// nodeCallTimeout bounds one listing page or one object read from one node (SG93). A node that runs
// one out is not asked again in this read, so one node that hangs cannot stop the others. A variable
// so a test can shorten it.
var nodeCallTimeout = 30 * time.Second

// nodeBudget is the time one node may take over the whole read, its listing and its reads together (SG93).
// A node that uses it up is not asked again; the others are still read. A node answering just in time cannot
// use more than this.
var nodeBudget = 2 * time.Minute

// nodeClock is the time spent on each node in one read. It travels in the context, so the listing and the
// reads of one run share it.
type nodeClock struct{ spent map[string]time.Duration }

type nodeClockKey struct{}

// withNodeClock returns a context that carries one budget for every node of a run.
func withNodeClock(ctx context.Context) context.Context {
	return context.WithValue(ctx, nodeClockKey{}, &nodeClock{spent: map[string]time.Duration{}})
}

func clockFrom(ctx context.Context) *nodeClock {
	if c, ok := ctx.Value(nodeClockKey{}).(*nodeClock); ok {
		return c
	}
	return &nodeClock{spent: map[string]time.Duration{}}
}

// nodeCall starts one call to a node under its limits: the per-call limit, and what is left of the node's
// budget. It reports false when the budget is used up. The returned func ends the call and charges its time.
func nodeCall(ctx context.Context, node string) (context.Context, func(), bool) {
	clock := clockFrom(ctx)
	left := nodeBudget - clock.spent[node]
	if left <= 0 {
		return nil, nil, false
	}
	d := nodeCallTimeout
	if left < d {
		d = left
	}
	cctx, cancel := context.WithTimeout(ctx, d)
	start := time.Now()
	return cctx, func() {
		cancel()
		clock.spent[node] += time.Since(start)
	}, true
}

// copyAccept decides whether one node's copy of a name is what its name says (SG91). A copy it refuses
// is not a content: its node is named as rejected, and the other nodes' copies are still read.
type copyAccept func(c leaseCopy, data []byte) error

// rawReader reads a named object's stored bytes from one node. The store implements it.
type rawReader interface {
	ReadNamedBlob(ctx context.Context, address tenantobjects.NodeAddress, blobID []byte, size, limit uint64, sink io.Writer) error
}

// leaseCopy is one node's listing of one name: where it is, its blob id and its size.
type leaseCopy struct {
	Node    string
	Address tenantobjects.NodeAddress
	Name    string
	BlobID  []byte
	Size    uint64
}

// version is one content found under a name, with the nodes that gave it.
type version struct {
	Digest string
	Nodes  []string
	Data   []byte
}

// namedContents is what the reader knows about one name.
type namedContents struct {
	Name     string
	Versions []version
	// Unserved are the nodes that list the name and did not give a copy of it (or ran out of time).
	Unserved []string
	// TooLarge are the nodes whose copy is over the per-object limit: not downloaded.
	TooLarge []string
	// Rejected are the nodes whose copy failed the check for its name, with the reason.
	Rejected []string
}

// leaseContents is the result of the contents step.
type leaseContents struct {
	Names []namedContents
	// Unreadable counts the names no node gave a copy of.
	Unreadable int
	// Unread are the names not read because the budget ran out: the customer may raise the limit or
	// read them another way. Names listed by more nodes come first.
	Unread []string
	// Rejections are the copies that failed the check, with the reason (SG91).
	Rejections []string
	// Refusals are the copies a node refused to give, with its reason: a customer can tell a refusal from a
	// copy that is not there. They do not change the exit (the node is already named as unserved).
	Refusals []string
}

// incompleteReasons lists what keeps this read from being complete. Each is a piece the reader did not
// get or could not check. An empty list is still not a proof that nothing is missing (SG94).
func (c leaseContents) incompleteReasons() []string {
	var out []string
	if c.Unreadable > 0 {
		out = append(out, fmt.Sprintf("%d name(s) with no readable copy", c.Unreadable))
	}
	for _, name := range c.Unread {
		out = append(out, "not read, the budget ran out: "+name)
	}
	for _, named := range c.Names {
		for _, node := range named.Unserved {
			out = append(out, fmt.Sprintf("%s lists %s and gives no usable copy", node, named.Name))
		}
		for _, node := range named.TooLarge {
			out = append(out, fmt.Sprintf("%s lists %s over the per-object limit", node, named.Name))
		}
		for _, node := range named.Rejected {
			out = append(out, fmt.Sprintf("%s gave a copy of %s that failed its check", node, named.Name))
		}
	}
	return out
}

// listLeaseCopies lists every node's names with the blob id and size of each, under the lease prefix.
// A node is answered only when its listing ends within the page bound; a node that gives a name outside
// the grammar, fails, or runs out of time is not answered, and the other nodes are still listed (SG91,
// SG93, SG94).
func listLeaseCopies(ctx context.Context, lister nodeLister, nodes []tenantobjects.NodeAddress, leaseID uint64) ([]leaseCopy, []string, error) {
	copies, unanswered, _, err := listLeaseCopiesWithReasons(ctx, lister, nodes, leaseID)
	return copies, unanswered, err
}

// listLeaseCopiesWithReasons is listLeaseCopies, and also says why each unanswered node did not answer,
// so that a customer can tell a refusal from a node that is down.
func listLeaseCopiesWithReasons(ctx context.Context, lister nodeLister, nodes []tenantobjects.NodeAddress, leaseID uint64) ([]leaseCopy, []string, map[string]string, error) {
	var copies []leaseCopy
	var unanswered []string
	reasons := map[string]string{}
	for _, node := range nodes {
		mine, err := listOneNode(ctx, lister, node, leaseID)
		if err != nil {
			unanswered = append(unanswered, node.HostPort)
			reasons[node.HostPort] = storageWords(err)
			continue
		}
		copies = append(copies, mine...)
	}
	return copies, unanswered, reasons, nil
}

// storageWords is a storage node's refusal as it is printed. The node is another party, so its text comes out as one
// short line of printable characters, in quotes: it cannot move the cursor or pass for a line of this report.
func storageWords(err error) string {
	return `"` + strings.ReplaceAll(gatewayWords([]byte(err.Error())), `"`, "'") + `"`
}

// listOneNode pages through one node's listing. It returns the reason when the listing does not end.
func listOneNode(ctx context.Context, lister nodeLister, node tenantobjects.NodeAddress, leaseID uint64) ([]leaseCopy, error) {
	prefix := fmt.Sprintf("observation/%d/", leaseID)
	var mine []leaseCopy
	var after string
	for page := 0; page < maxListPages; page++ {
		lctx, done, ok := nodeCall(ctx, node.HostPort)
		if !ok {
			return nil, errors.New("no time left for this node")
		}
		p, err := retryBusy(lctx, func() (tenantobjects.NamedPage, error) {
			return lister.ListNamed(lctx, node, prefix, after)
		})
		done()
		if err != nil {
			return nil, err
		}
		for _, o := range p.Objects {
			if err := tenantlogs.ValidName(o.Name, leaseID); err != nil {
				return nil, err
			}
			mine = append(mine, leaseCopy{Node: node.HostPort, Address: node, Name: o.Name, BlobID: o.BlobID, Size: o.Size})
			after = o.Name
		}
		if !p.More {
			return mine, nil
		}
		if len(p.Objects) == 0 {
			return nil, errors.New("the node pages without names")
		}
	}
	// The page bound was reached without the listing ending: the node is not answered (SG94).
	return nil, errors.New("the listing does not end within the page limit")
}

// busyAttempts bounds the tries of a read or a listing that a node refuses as busy. busyPace is the wait
// before each further try: the node frees a tenant's places only when the connection of the last call closes,
// which is not at once.
const busyAttempts = 5

var busyPace = 200 * time.Millisecond

// retryBusy runs call again, after a growing wait, while the node answers it is busy. Any other answer is
// returned at once, and so is the busy one after the last try.
func retryBusy[T any](ctx context.Context, call func() (T, error)) (T, error) {
	var value T
	var err error
	for attempt := 0; attempt < busyAttempts; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return value, ctx.Err()
			case <-time.After(busyPace * time.Duration(attempt)):
			}
		}
		value, err = call()
		if status.Code(err) != codes.ResourceExhausted {
			return value, err
		}
	}
	return value, err
}

// fetchLeaseContents reads each listed name from every node that lists it, and groups the copies by
// content, with no check of the copies.
func fetchLeaseContents(ctx context.Context, reader rawReader, copies []leaseCopy) (leaseContents, error) {
	return fetchCheckedContents(ctx, reader, copies, nil)
}

// fetchCheckedContents reads each listed name from every node that lists it. A copy that fails the
// check is rejected and its node named, and only copies that pass group into contents (SG91). A copy
// that fails to read, or whose node ran out of time, is not a content; a node that runs out of time is
// not asked again (SG93). A name whose copies all fail is counted as unreadable.
func fetchCheckedContents(ctx context.Context, reader rawReader, copies []leaseCopy, accept copyAccept) (leaseContents, error) {
	byName := map[string][]leaseCopy{}
	var order []string
	for _, c := range copies {
		if _, seen := byName[c.Name]; !seen {
			order = append(order, c.Name)
		}
		byName[c.Name] = append(byName[c.Name], c.clone())
	}
	// Names listed by more nodes are read first, so a name every node lists is not left to one node's
	// large objects. The order is stable within a count, so the output does not change between runs.
	// Batches come before heads (SG112): a run that runs out of budget loses heads, never batches.
	sort.SliceStable(order, func(i, j int) bool {
		hi := strings.HasSuffix(order[i], observationbatch.HeadSuffix)
		hj := strings.HasSuffix(order[j], observationbatch.HeadSuffix)
		if hi != hj {
			return !hi
		}
		return len(byName[order[i]]) > len(byName[order[j]])
	})
	var out leaseContents
	var total uint64
	used := map[string]uint64{}
	timedOut := map[string]bool{}
	for _, name := range order {
		var named namedContents
		named.Name = name
		for _, c := range byName[name] {
			if timedOut[c.Node] {
				named.Unserved = append(named.Unserved, c.Node)
				continue
			}
			if c.Size > maxObjectBytes {
				named.TooLarge = append(named.TooLarge, c.Node)
				continue
			}
			if total+c.Size > maxTotalBytes || used[c.Node]+c.Size > maxNodeBytes {
				out.Unread = append(out.Unread, fmt.Sprintf("%s (from %s)", name, c.Node))
				continue
			}
			var buf bytes.Buffer
			rctx, done, ok := nodeCall(ctx, c.Node)
			if !ok {
				named.Unserved = append(named.Unserved, c.Node)
				continue
			}
			_, err := retryBusy(rctx, func() (struct{}, error) {
				buf.Reset()
				return struct{}{}, reader.ReadNamedBlob(rctx, c.Address, c.BlobID, c.Size, maxObjectBytes, &buf)
			})
			if err != nil && rctx.Err() == context.DeadlineExceeded && ctx.Err() == nil {
				timedOut[c.Node] = true
			}
			done()
			if err != nil {
				named.Unserved = append(named.Unserved, c.Node)
				out.Refusals = append(out.Refusals, fmt.Sprintf("%s from %s: %s", name, c.Node, storageWords(err)))
				continue
			}
			if accept != nil {
				if reason := accept(c, buf.Bytes()); reason != nil {
					named.Rejected = append(named.Rejected, c.Node)
					out.Rejections = append(out.Rejections, fmt.Sprintf("%s from %s: %v", name, c.Node, reason))
					continue
				}
			}
			total += uint64(buf.Len())
			used[c.Node] += uint64(buf.Len())
			addVersion(&named, c.Node, buf.Bytes())
		}
		if len(named.Versions) == 0 {
			out.Unreadable++
		}
		out.Names = append(out.Names, named)
	}
	return out, nil
}

func (c leaseCopy) clone() leaseCopy {
	c.BlobID = append([]byte(nil), c.BlobID...)
	return c
}

// addVersion files a node's copy under its content: the same bytes from two nodes are one version.
func addVersion(named *namedContents, node string, data []byte) {
	sum := sha256.Sum256(data)
	digest := hex.EncodeToString(sum[:])
	for i := range named.Versions {
		if named.Versions[i].Digest == digest {
			named.Versions[i].Nodes = append(named.Versions[i].Nodes, node)
			return
		}
	}
	named.Versions = append(named.Versions, version{Digest: digest, Nodes: []string{node}, Data: append([]byte(nil), data...)})
}

// reportLeaseContents prints each name with its contents. A fork shows every content and the nodes that
// gave it. It never says the logs are complete.
func reportLeaseContents(out io.Writer, contents leaseContents) {
	for _, named := range contents.Names {
		switch len(named.Versions) {
		case 0:
			fmt.Fprintf(out, "%s: no node gave a copy\n", named.Name)
		case 1:
			fmt.Fprintf(out, "%s: %d bytes, sha256 %s, from %v\n", named.Name, len(named.Versions[0].Data), named.Versions[0].Digest, named.Versions[0].Nodes)
		default:
			fmt.Fprintf(out, "%s: FORK, %d contents under one name\n", named.Name, len(named.Versions))
			for _, v := range named.Versions {
				fmt.Fprintf(out, "  %d bytes, sha256 %s, from %v\n", len(v.Data), v.Digest, v.Nodes)
			}
		}
		for _, node := range named.Unserved {
			fmt.Fprintf(out, "  %s lists %s and gives no copy\n", node, named.Name)
		}
		for _, node := range named.TooLarge {
			fmt.Fprintf(out, "  %s lists %s over the %d-byte limit: not read\n", node, named.Name, maxObjectBytes)
		}
		for _, node := range named.Rejected {
			fmt.Fprintf(out, "  %s gave a copy of %s that failed its check: not used\n", node, named.Name)
		}
	}
	for _, refusal := range contents.Refusals {
		fmt.Fprintf(out, "refused: %s\n", refusal)
	}
	for _, r := range contents.Rejections {
		fmt.Fprintf(out, "rejected: %s\n", r)
	}
	if contents.Unreadable > 0 {
		fmt.Fprintf(out, "%d name(s) with no readable copy\n", contents.Unreadable)
	}
	for _, name := range contents.Unread {
		fmt.Fprintf(out, "not read, the budget of %d bytes ran out: %s\n", maxTotalBytes, name)
	}
	fmt.Fprintln(out, "the names read are listed above; this is not a check that nothing is missing")
}
