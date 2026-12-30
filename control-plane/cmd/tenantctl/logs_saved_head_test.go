package main

import (
	"fmt"
	"path/filepath"
	"testing"

	"github.com/openinfra/network/internal/observationbatch"
)

func headNameAt(height uint64) string {
	return fmt.Sprintf("observation/7/stdout/aa/head-%020d-%020d.head", height, 2)
}

// The name at the saved height is downloaded beside the newest twelve, so a saved head that is older than
// the newest names is still there to be found.
func TestTheSavedHeadIsDownloadedBesideTheNewestTwelve(t *testing.T) {
	var copies []leaseCopy
	for h := uint64(1); h <= 13; h++ {
		copies = append(copies, leaseCopy{Node: "n1:1", Name: headNameAt(h)})
	}
	kept := selectHeadCopies(copies, headReadLimit, map[string]uint64{"stdout": 1})
	got := map[string]bool{}
	for _, c := range kept {
		got[c.Name] = true
	}
	if !got[headNameAt(1)] {
		t.Fatal("the head at the saved height is not downloaded")
	}
	if len(kept) != headReadLimit+1 {
		t.Fatalf("kept %d names, want the newest %d and the saved one", len(kept), headReadLimit)
	}
	if got[headNameAt(0)] {
		t.Fatal("a name that is neither newest nor saved was kept")
	}
}

// Silence counts only for the saved head's own name, a copy that failed its check is an answer, and a node that
// did not answer the listing is silent.
func TestSilenceCountsOnlyForTheSavedHeadsName(t *testing.T) {
	contents := leaseContents{Names: []namedContents{
		{Name: headNameAt(50), Unserved: []string{"n1:1"}},
		{Name: headNameAt(90), Rejected: []string{"n2:1"}},
	}}
	if got := savedSilentNodes(contents, nil, "stdout", 90); len(got) != 0 {
		t.Fatalf("a rejected copy or another head's name made nodes silent: %v", got)
	}
	contents.Names = append(contents.Names, namedContents{Name: headNameAt(90), Unserved: []string{"n3:1"}})
	if got := savedSilentNodes(contents, []string{"n4:1"}, "stdout", 90); fmt.Sprint(got) != "[n3:1 n4:1]" {
		t.Fatalf("silent nodes = %v, want the node that lists the saved name and the node that did not answer", got)
	}
}

// A start head's name ends in none, and its height is still in the name: it is downloaded and counted.
func TestAStartHeadNameCarriesItsHeight(t *testing.T) {
	name := "observation/7/stdout/aa/head-00000000000000000090-none.head"
	if got := headNameHeight(name); got != 90 {
		t.Fatalf("a start head at 90 reads as height %d", got)
	}
	if got := headNameHeight("observation/7/stdout/aa/head-junk.head"); got != 0 {
		t.Fatalf("a junk name reads as height %d", got)
	}
}

// Two holders, one silent: a rollback of the node that served the saved head is still an alarm.
func TestASilentHolderDoesNotHideARollbackOfAnotherHolder(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.batch(wholeStdout, 0, 2, "n1:1", "n2:1")
	link := observationbatch.Link(sealed)
	f.run(leaseContents{Names: []namedContents{b, f.head(f.key, wholeStdout, 90, 2, link, false, "n1:1")}}, nil, false)
	silentHead := f.head(f.key, wholeStdout, 90, 2, link, false)
	silentHead.Unserved = []string{"n1:1"}
	silentHead.Versions = nil
	if _, err := f.run(leaseContents{Names: []namedContents{b, silentHead, f.head(f.key, wholeStdout, 90, 2, link, false, "n2:1")}}, nil, false); err != nil {
		t.Fatalf("the second holder alarmed too early: %v", err)
	}
	silentHead2 := f.head(f.key, wholeStdout, 90, 2, link, false)
	silentHead2.Unserved = []string{"n1:1"}
	silentHead2.Versions = nil
	low := f.head(f.key, wholeStdout, 20, 2, link, false, "n2:1")
	if _, err := f.run(leaseContents{Names: []namedContents{b, silentHead2, low}}, nil, false); err == nil {
		t.Fatal("a rollback of n2 hidden behind the silent n1 did not alarm")
	}
}

// A node silent for silentRunsLimit reads is named for replacement, whatever the early return.
func TestASilentNodeIsNamedForReplacementWhenEverythingIsDown(t *testing.T) {
	f := newWholeFixture(t, 100)
	b, sealed := f.batch(wholeStdout, 0, 2, "n1:1")
	link := observationbatch.Link(sealed)
	f.run(leaseContents{Names: []namedContents{b, f.head(f.key, wholeStdout, 90, 2, link, false, "n1:1")}}, nil, false)
	var incomplete []string
	for i := 0; i < silentRunsLimit+1; i++ {
		h := f.head(f.key, wholeStdout, 90, 2, link, false)
		h.Unserved = []string{"n1:1"}
		h.Versions = nil
		incomplete, _ = f.run(leaseContents{Names: []namedContents{h}}, nil, false)
	}
	if !containsText(incomplete, "replace it") {
		t.Fatalf("no replacement notice after %d reads with everything down: %v", silentRunsLimit+1, incomplete)
	}
}

// The batch reader's own head view (40 here) must not lower the saved head or drop its holders.
func TestTheBatchReaderKeepsTheSavedHead(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pin.progress")
	genesis := [32]byte{7}
	if err := writeProgress(path, progressFile{Version: 1, Points: []verifiedPoint{{
		GenesisHex: hexOf(genesis), LeaseID: 7, Stream: "stdout", LastSequence: 2, HeadHeight: 90,
		Holders: []string{"n1:1"}, HeadBlockHex: "abcd",
	}}}); err != nil {
		t.Fatal(err)
	}
	r := logReport{HeadHeight: 40}
	if err := leaveSavedHeads(&r, path, genesis, 7, "stdout"); err != nil {
		t.Fatal(err)
	}
	if r.HeadHeight != 90 || r.HeadBlockHex != "abcd" {
		t.Fatalf("the batch reader's head view replaced the saved head: %d %s", r.HeadHeight, r.HeadBlockHex)
	}
}
