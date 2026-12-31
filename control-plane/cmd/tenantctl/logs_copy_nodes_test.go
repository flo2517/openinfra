package main

import "testing"

// A renewal's copy keeps every node the earlier copy named, in order, and adds the new ones once. A node that
// moved has its new address.
func TestARenewalCopyKeepsTheEarlierNodes(t *testing.T) {
	earlier := []logGrantNode{{Account: "aa", Address: "a"}, {Account: "bb", Address: "b"}}
	current := []logGrantNode{{Account: "bb", Address: "b2"}, {Account: "cc", Address: "c"}}
	got := mergeCopyNodes(earlier, current)
	want := []string{"aa", "bb", "cc"}
	if len(got) != len(want) {
		t.Fatalf("got %d nodes, want %d: %+v", len(got), len(want), got)
	}
	for i, account := range want {
		if got[i].Account != account {
			t.Fatalf("node %d is %s, want %s", i, got[i].Account, account)
		}
	}
	if got[1].Address != "b2" {
		t.Fatalf("the node that moved has the address %s", got[1].Address)
	}
	if len(mergeCopyNodes(nil, nil)) != 0 {
		t.Fatal("no nodes on either side must give none")
	}
}
