package main

import (
	"context"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// The CAA advice names the name where the set stands: a parent when the record is there, and the
// name itself when nothing is found anywhere, or when a lookup fails.
func TestCAAAdviceNamesTheParentWhereTheRecordStands(t *testing.T) {
	recordAt := func(holder string) dnsQueryFunc {
		return func(_ context.Context, _ string, n string, _ dnsmessage.Type) ([]dnsmessage.Resource, error) {
			if n == holder {
				return []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Type: typeCAA}}}, nil
			}
			return nil, nil
		}
	}
	ctx := context.Background()
	if got := caaOwnerWith(ctx, "x", "shop.example.test", recordAt("example.test")); got != "example.test" {
		t.Fatalf("the owner of a parent's record: got %q, want example.test", got)
	}
	if got := caaOwnerWith(ctx, "x", "shop.example.test", recordAt("shop.example.test")); got != "shop.example.test" {
		t.Fatalf("the owner of the name's own record: got %q", got)
	}
	if got := caaOwnerWith(ctx, "x", "shop.example.test", recordAt("nowhere")); got != "shop.example.test" {
		t.Fatalf("no record anywhere: got %q, want the name itself", got)
	}
	failing := func(context.Context, string, string, dnsmessage.Type) ([]dnsmessage.Resource, error) {
		return nil, context.DeadlineExceeded
	}
	if got := caaOwnerWith(ctx, "x", "shop.example.test", failing); got != "shop.example.test" {
		t.Fatalf("a failed lookup: got %q, want the name itself", got)
	}
}
