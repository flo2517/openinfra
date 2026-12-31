package main

import (
	"context"
	"io"
	"testing"

	"github.com/openinfra/network/pkg/tenantobjects"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// busyOnce refuses the first read of each node with the node's own busy answer, as a node does while the
// connections of the reader's last object still hold its places.
type busyOnce struct{ refused map[string]bool }

func (b *busyOnce) ReadNamedBlob(_ context.Context, address tenantobjects.NodeAddress, _ []byte, size, _ uint64, sink io.Writer) error {
	if !b.refused[address.HostPort] {
		b.refused[address.HostPort] = true
		return status.Error(codes.ResourceExhausted, "the node is serving too many calls")
	}
	_, err := sink.Write(make([]byte, size))
	return err
}

// A read that the node refuses as busy waits and tries again, and gets the copy.
func TestABusyReadIsTriedAgain(t *testing.T) {
	copies := []leaseCopy{{Node: "a:1", Address: node("a:1"), Name: "observation/7/stdout/0001", BlobID: []byte{1}, Size: 4}}
	contents, err := fetchLeaseContents(context.Background(), &busyOnce{refused: map[string]bool{}}, copies)
	if err != nil {
		t.Fatal(err)
	}
	if len(contents.Names) != 1 || len(contents.Names[0].Versions) != 1 || len(contents.Names[0].Unserved) != 0 {
		t.Fatalf("the busy read was not tried again: %+v", contents.Names)
	}
}

// A listing the node refuses as busy is tried again too, so that the node is not taken for silent.
type busyListerOnce struct{ refused bool }

func (b *busyListerOnce) ListNamed(_ context.Context, _ tenantobjects.NodeAddress, _, _ string) (tenantobjects.NamedPage, error) {
	if !b.refused {
		b.refused = true
		return tenantobjects.NamedPage{}, status.Error(codes.ResourceExhausted, "the node is serving too many calls")
	}
	return tenantobjects.NamedPage{Objects: []tenantobjects.NamedObject{{Name: "observation/7/stdout/0001", Held: true}}}, nil
}

func TestABusyListingIsTriedAgain(t *testing.T) {
	copies, unanswered, err := listLeaseCopies(context.Background(), &busyListerOnce{}, []tenantobjects.NodeAddress{node("a:1")}, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(unanswered) != 0 || len(copies) != 1 {
		t.Fatalf("the busy listing was taken for a silent node: copies=%d unanswered=%v", len(copies), unanswered)
	}
}
