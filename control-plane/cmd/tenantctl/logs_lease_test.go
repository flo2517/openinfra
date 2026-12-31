package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/openinfra/network/pkg/tenantlogs"
	"github.com/openinfra/network/pkg/tenantobjects"
)

// fakeLister answers each node from a map of names, in pages of one. A node missing from the map
// does not answer.
type fakeLister struct {
	names map[string][]string
}

func (f fakeLister) ListNamed(_ context.Context, node tenantobjects.NodeAddress, prefix, startAfter string) (tenantobjects.NamedPage, error) {
	all, ok := f.names[node.HostPort]
	if !ok {
		return tenantobjects.NamedPage{}, errors.New("no answer")
	}
	for i, name := range all {
		if name > startAfter || startAfter == "" {
			more := i+1 < len(all)
			return tenantobjects.NamedPage{Objects: []tenantobjects.NamedObject{{Name: name, Held: true}}, More: more}, nil
		}
	}
	return tenantobjects.NamedPage{}, nil
}

func node(host string) tenantobjects.NodeAddress {
	return tenantobjects.NodeAddress{HostPort: host}
}

func TestListLeaseUnionsEveryNodeAndNamesTheSilentOne(t *testing.T) {
	lister := fakeLister{names: map[string][]string{
		"a:1": {"observation/7/stdout/0001", "observation/7/stdout/0002"},
		"b:1": {"observation/7/stdout/0002", "observation/7/stdout/0003"},
	}}
	nodes := []tenantobjects.NodeAddress{node("a:1"), node("b:1"), node("c:1")}
	listings, err := listLease(context.Background(), lister, nodes, 7)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := reportLeaseListing(&out, 7, len(nodes), mergeForTest(listings), false); err != nil {
		t.Fatal(err)
	}
	text := out.String()
	for _, want := range []string{"observation/7/stdout/0001", "observation/7/stdout/0003", "node did not answer: c:1", "incomplete"} {
		if !strings.Contains(text, want) {
			t.Fatalf("output lacks %q:\n%s", want, text)
		}
	}
	if strings.Count(text, "observation/7/stdout/0002") != 1 {
		t.Fatalf("a name listed by two nodes is printed once:\n%s", text)
	}
}

func TestIncompleteListingExitsSix_OnlyUnderStrict(t *testing.T) {
	lister := fakeLister{names: map[string][]string{"a:1": {"observation/7/stdout/0001"}}}
	nodes := []tenantobjects.NodeAddress{node("a:1"), node("c:1")}
	listings, err := listLease(context.Background(), lister, nodes, 7)
	if err != nil {
		t.Fatal(err)
	}
	union := mergeForTest(listings)
	var out bytes.Buffer
	if err := reportLeaseListing(&out, 7, len(nodes), union, false); err != nil {
		t.Fatalf("without --strict the listing is printed, not failed: %v", err)
	}
	err = reportLeaseListing(&out, 7, len(nodes), union, true)
	var exit exitCodeError
	if !errors.As(err, &exit) || exit.code != 6 {
		t.Fatalf("strict incomplete: want exit 6, got %v", err)
	}
}

func TestNothingStoredIsNotNoLogs(t *testing.T) {
	lister := fakeLister{names: map[string][]string{"a:1": nil, "b:1": nil}}
	listings, err := listLease(context.Background(), lister, []tenantobjects.NodeAddress{node("a:1"), node("b:1")}, 7)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := reportLeaseListing(&out, 7, 2, mergeForTest(listings), true); err != nil {
		t.Fatalf("a complete empty listing is not an error: %v", err)
	}
	if !strings.Contains(out.String(), "nothing stored on these nodes") || strings.Contains(out.String(), "no logs") {
		t.Fatalf("wording: %s", out.String())
	}
}

func TestAMalformedNameRefusesTheListingBeforeAnyFetch(t *testing.T) {
	lister := fakeLister{names: map[string][]string{"a:1": {"observation/7/../escape"}}}
	if _, err := listLease(context.Background(), lister, []tenantobjects.NodeAddress{node("a:1")}, 7); err == nil {
		t.Fatal("a name with a dot segment must refuse the listing")
	}
}

func TestLeaseFlagRoutingLeavesLeaseIDAlone(t *testing.T) {
	if !hasLeaseFlag([]string{"--lease", "7"}) || !hasLeaseFlag([]string{"--lease=7"}) {
		t.Fatal("--lease routes to the lease reader")
	}
	if hasLeaseFlag([]string{"--lease-id", "7"}) {
		t.Fatal("--lease-id must keep going to the batch reader")
	}
}

// mergeForTest is the union the reader prints, built the same way as in runLogsLease.
func mergeForTest(listings []tenantlogs.NodeListing) tenantlogs.Union {
	return tenantlogs.Merge(listings)
}

// A node that did not answer the listing says why: the reason is kept, not only the node's name.
func TestAnUnansweredNodeKeepsItsReason(t *testing.T) {
	lister := fakeLister{names: map[string][]string{"a:1": nil}}
	nodes := []tenantobjects.NodeAddress{node("a:1"), node("c:1")}
	_, unanswered, reasons, err := listLeaseCopiesWithReasons(context.Background(), lister, nodes, 7)
	if err != nil {
		t.Fatal(err)
	}
	if len(unanswered) != 1 || unanswered[0] != "c:1" {
		t.Fatalf("unanswered = %v, want [c:1]", unanswered)
	}
	if !strings.Contains(reasons["c:1"], "no answer") {
		t.Fatalf("the reason for c:1 is %q, want the node's own error", reasons["c:1"])
	}
}

// With no name listed, the read exits 6 only when it cannot rule out a copy: no node answered, or at least the
// write quorum did not. Fewer silent nodes than the quorum cannot hide a name that has a quorum of copies.
func TestZeroNamesExitsSixOnlyWhenACopyCannotBeRuledOut(t *testing.T) {
	cases := []struct {
		name    string
		answers map[string][]string
		nodes   []tenantobjects.NodeAddress
		exit6   bool
	}{
		{"no node answered", map[string][]string{}, []tenantobjects.NodeAddress{node("a:1"), node("c:1")}, true},
		{"quorum silent of two", map[string][]string{"a:1": nil}, []tenantobjects.NodeAddress{node("a:1"), node("c:1"), node("d:1")}, true},
		{"one silent of three", map[string][]string{"a:1": nil, "b:1": nil}, []tenantobjects.NodeAddress{node("a:1"), node("b:1"), node("c:1")}, false},
		{"one silent of two", map[string][]string{"a:1": nil}, []tenantobjects.NodeAddress{node("a:1"), node("c:1")}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			listings, err := listLease(context.Background(), fakeLister{names: tc.answers}, tc.nodes, 7)
			if err != nil {
				t.Fatal(err)
			}
			var out bytes.Buffer
			err = reportLeaseListing(&out, 7, len(tc.nodes), mergeForTest(listings), false)
			var exit exitCodeError
			isSix := errors.As(err, &exit) && exit.code == exitIncomplete
			if tc.exit6 != isSix || (!tc.exit6 && err != nil) {
				t.Fatalf("exit 6 = %v (err %v), want %v:\n%s", isSix, err, tc.exit6, out.String())
			}
			if !tc.exit6 && !strings.Contains(out.String(), "nothing stored") {
				t.Fatalf("an empty read with enough answers must say nothing is stored:\n%s", out.String())
			}
		})
	}
}
