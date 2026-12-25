package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"sort"

	"github.com/openinfra/network/pkg/tenantlogs"
	"github.com/openinfra/network/pkg/tenantobjects"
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
	// Unserved are the nodes that list the name and did not give a copy of it.
	Unserved []string
	// TooLarge are the nodes whose copy is over the per-object limit: not downloaded.
	TooLarge []string
}

// leaseContents is the result of the contents step.
type leaseContents struct {
	Names []namedContents
	// Unreadable counts the names no node gave a copy of.
	Unreadable int
	// Unread are the names not read because the budget ran out: the customer may raise the limit or
	// read them another way. Names listed by more nodes come first.
	Unread []string
}

// listLeaseCopies lists every node's names with the blob id and size of each, under the lease prefix.
func listLeaseCopies(ctx context.Context, lister nodeLister, nodes []tenantobjects.NodeAddress, leaseID uint64) ([]leaseCopy, []string, error) {
	prefix := fmt.Sprintf("observation/%d/", leaseID)
	var copies []leaseCopy
	var unanswered []string
	for _, node := range nodes {
		var after string
		answered := true
		var mine []leaseCopy
		for page := 0; page < maxListPages; page++ {
			p, err := lister.ListNamed(ctx, node, prefix, after)
			if err != nil {
				answered = false
				break
			}
			for _, o := range p.Objects {
				if err := tenantlogs.ValidName(o.Name, leaseID); err != nil {
					return nil, nil, fmt.Errorf("node %s: %w", node.HostPort, err)
				}
				mine = append(mine, leaseCopy{Node: node.HostPort, Address: node, Name: o.Name, BlobID: o.BlobID, Size: o.Size})
				after = o.Name
			}
			if !p.More {
				break
			}
			if len(p.Objects) == 0 {
				answered = false
				break
			}
		}
		if !answered {
			unanswered = append(unanswered, node.HostPort)
			continue
		}
		copies = append(copies, mine...)
	}
	return copies, unanswered, nil
}

// fetchLeaseContents reads each listed name from every node that lists it, and groups the copies by
// content. A copy that fails is not a content; a name whose copies all fail is counted as unreadable,
// and a node that lists a name and gives no copy is named as unserved.
func fetchLeaseContents(ctx context.Context, reader rawReader, copies []leaseCopy) (leaseContents, error) {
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
	sort.SliceStable(order, func(i, j int) bool { return len(byName[order[i]]) > len(byName[order[j]]) })
	var out leaseContents
	var total uint64
	used := map[string]uint64{}
	for _, name := range order {
		var named namedContents
		named.Name = name
		for _, c := range byName[name] {
			if c.Size > maxObjectBytes {
				named.TooLarge = append(named.TooLarge, c.Node)
				continue
			}
			if total+c.Size > maxTotalBytes || used[c.Node]+c.Size > maxNodeBytes {
				out.Unread = append(out.Unread, fmt.Sprintf("%s (from %s)", name, c.Node))
				continue
			}
			var buf bytes.Buffer
			err := reader.ReadNamedBlob(ctx, c.Address, c.BlobID, c.Size, maxObjectBytes, &buf)
			if err != nil {
				named.Unserved = append(named.Unserved, c.Node)
				continue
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
	}
	if contents.Unreadable > 0 {
		fmt.Fprintf(out, "%d name(s) with no readable copy\n", contents.Unreadable)
	}
	for _, name := range contents.Unread {
		fmt.Fprintf(out, "not read, the budget of %d bytes ran out: %s\n", maxTotalBytes, name)
	}
	fmt.Fprintln(out, "the names read are listed above; this is not a check that nothing is missing")
}
