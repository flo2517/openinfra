package main

import (
	"fmt"
	"testing"
)

// SG117: the head limit is per node. A node that lists junk names above the honest heads cannot push the
// other nodes' heads out of the download.
func TestTwelveJunkNamesOfOneNodeDoNotHideTheOtherNodesHeads(t *testing.T) {
	const group = "observation/7/stdout/aa"
	var copies []leaseCopy
	for i := 0; i < 30; i++ {
		copies = append(copies, leaseCopy{Node: "bad:1", Name: fmt.Sprintf("%s/head-%020d-none.head", group, 9_000_000+i)})
	}
	honest := []string{
		group + "/head-00000000000000000003-none.head",
		group + "/head-00000000000000000002-none.head",
	}
	for _, n := range honest {
		copies = append(copies, leaseCopy{Node: "good:1", Name: n})
	}
	kept := selectHeadCopies(copies, headReadLimit)
	got := map[string]map[string]bool{}
	for _, c := range kept {
		if got[c.Node] == nil {
			got[c.Node] = map[string]bool{}
		}
		got[c.Node][c.Name] = true
	}
	if len(got["bad:1"]) != headReadLimit {
		t.Fatalf("the junk node keeps %d names, want %d", len(got["bad:1"]), headReadLimit)
	}
	for _, n := range honest {
		if !got["good:1"][n] {
			t.Fatalf("the honest head %s was pushed out by another node's junk", n)
		}
	}
}
