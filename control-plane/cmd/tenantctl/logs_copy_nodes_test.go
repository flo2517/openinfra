package main

import "testing"

// SG128: a renewal's copy keeps every node the earlier copy named, in order, and adds the new ones once.
func TestARenewalCopyKeepsTheEarlierNodes(t *testing.T) {
	earlier := []logGrantNode{{Account: "aa", Address: "a"}, {Account: "bb", Address: "b"}}
	current := []logGrantNode{{Account: "bb", Address: "b"}, {Account: "cc", Address: "c"}}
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
	if len(mergeCopyNodes(nil, nil)) != 0 {
		t.Fatal("no nodes on either side must give none")
	}
}
